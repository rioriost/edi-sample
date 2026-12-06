import os
import shutil
import socket
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import delivery_acks
from ack_blob_transport import private_blob_transport
from test_blob_sdk import requests


ACCOUNT = "syntheticack"
HOST = f"{ACCOUNT}.blob.core.windows.net"
IP = "10.80.0.4"
SCOPE = {
    "projection": "delivery_acks", "ledgerId": "a" * 32,
    "blob": {
        "account": ACCOUNT, "container": "audit-ack-worm",
        "writerClientId": "11111111-1111-4111-8111-111111111111",
        "verifyClientId": "22222222-2222-4222-8222-222222222222",
        "reconcileClientId": "33333333-3333-4333-8333-333333333333",
    },
}
CHECKPOINT = delivery_acks.checkpoint
PATH = f"/audit-ack-worm/{SCOPE['ledgerId']}/batch-0000000000000000001.json"


def private_directory():
    work = Path(__file__).parent / (".ack-transport-" + uuid4().hex)
    work.mkdir(mode=0o700)
    return work


def retention_documents(scope, route_sha256, observed):
    resource_id = (
        "/subscriptions/12345678-4321-4321-8321-123456789abc/resourceGroups/rg-ack-test"
        f"/providers/Microsoft.Storage/storageAccounts/{scope['blob']['account']}"
        "/blobServices/default/containers/audit-ack-worm/immutabilityPolicies/default"
    )
    policy = {
        "id": resource_id, "name": "default", "etag": '"8df4d57846dfd2e"',
        "type": "Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies",
        "properties": {
            "state": "Locked", "allowProtectedAppendWrites": False, "allowProtectedAppendWritesAll": False,
            "immutabilityPeriodSinceCreationInDays": 30,
        },
    }
    manifest = scope | {
        "version": 1, "routeSha256": route_sha256, "policyResourceId": resource_id, "retentionDays": 30,
        "observedAt": observed.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expiresAt": (observed + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return manifest, policy


def write_retention(work, manifest, policy, *, policy_pin=None):
    manifest_path, policy_path = work / "ack-retention.json", work / "ack-policy.json"
    policy_raw = policy if type(policy) is bytes else CHECKPOINT.canonical(policy)
    raw = CHECKPOINT.canonical(manifest | {"policySha256": policy_pin or CHECKPOINT.digest(policy_raw)})
    manifest_path.write_bytes(raw)
    policy_path.write_bytes(policy_raw)
    return {"retention": manifest_path, "retention_sha256": CHECKPOINT.digest(raw), "policy": policy_path}


class AckRouteTests(unittest.TestCase):
    def test_bad_route_stops_before_sql_or_sdk_for_export_and_readback(self):
        work = private_directory()
        self.addCleanup(shutil.rmtree, work)
        route, closed = work / "route.json", work / "checkpoint.json"
        closed_raw = CHECKPOINT.canonical(SCOPE | {"batches": []})
        closed.write_bytes(closed_raw)
        doc = SCOPE | {"version": 1, "privateIp": IP}
        raw = CHECKPOINT.canonical(doc)
        pin = CHECKPOINT.digest(raw)
        roster = SCOPE["blob"]
        variations = [
            (raw, None, "invalid_blob_route_digest"),
            (CHECKPOINT.canonical(doc | {"privateIp": "10.80.0.5"}), pin, "blob_route_digest_mismatch"),
            (raw.replace(b'"privateIp":', b'"privateIp":"10.80.0.5","privateIp":'), None, "invalid_blob_route"),
            *((CHECKPOINT.canonical(doc | delta), None, "invalid_blob_route") for delta in (
                {"version": True}, {"extra": "https://alternate.invalid"}, {"projection": "events"},
                {"blob": roster | {"container": "audit-worm"}},
                *({"privateIp": value} for value in (None, "127.0.0.1", "169.254.169.254", "100.64.0.1",
                                                     "192.0.2.4", "8.8.8.8", "::ffff:10.80.0.4", "10.80.0.04")),
            )),
            *((CHECKPOINT.canonical(doc | delta), None, "blob_route_target_mismatch") for delta in (
                {"ledgerId": "b" * 32}, {"blob": roster | {"account": "otheraccount"}},
                {"blob": roster | {"writerClientId": roster["verifyClientId"],
                                   "verifyClientId": roster["writerClientId"]}},
                {"blob": roster | {"reconcileClientId": "44444444-4444-4444-8444-444444444444"}},
            )),
        ]
        with patch.object(delivery_acks, "AckLedger") as ledger, patch.object(delivery_acks, "reconcile_azure") as reader:
            for content, trusted, reason in variations:
                with self.subTest(reason=reason, route=content):
                    route.write_bytes(content)
                    args = {"route": route, "route_sha256": trusted or (
                        "BAD" if reason == "invalid_blob_route_digest" else CHECKPOINT.digest(content))}
                    with self.assertRaisesRegex(CHECKPOINT.IssuanceError, f"^{reason}$"):
                        delivery_acks.export_blob(work, SCOPE, **args, retention=route, retention_sha256=pin, policy=route)
                    with self.assertRaisesRegex(CHECKPOINT.IssuanceError, f"^{reason}$"):
                        delivery_acks.readback_blob(closed, CHECKPOINT.digest(closed_raw), **args)
            ledger.assert_not_called()
            reader.assert_not_called()


class AckRetentionTests(unittest.TestCase):
    def setUp(self):
        self.work = private_directory()
        self.addCleanup(shutil.rmtree, self.work)
        route = self.work / "route.json"
        route_raw = CHECKPOINT.canonical(SCOPE | {"version": 1, "privateIp": IP})
        route.write_bytes(route_raw)
        self.route = {"route": route, "route_sha256": CHECKPOINT.digest(route_raw)}
        self.observed = datetime(2026, 12, 3, 8, 0, tzinfo=timezone.utc)
        self.now = self.observed + timedelta(seconds=1)
        self.manifest, self.policy = retention_documents(SCOPE, self.route["route_sha256"], self.observed)
        self.enterContext(patch.object(delivery_acks, "utc_now", side_effect=lambda: self.now))
        self.ledger = self.enterContext(patch.object(delivery_acks, "AckLedger"))
        self.sdk = self.enterContext(patch.object(delivery_acks, "azure_blob_sink"))

    def export(self, admission):
        return delivery_acks.export_blob(self.work, SCOPE, **self.route, **admission)

    def reject(self, admission, reason):
        with self.assertRaisesRegex(CHECKPOINT.IssuanceError, f"^{reason}$"):
            self.export(admission)
        self.ledger.assert_not_called()
        self.sdk.assert_not_called()

    def test_requires_exact_manifest_policy_and_both_pins_before_sql(self):
        manifest, policy = self.manifest, self.policy
        props = policy["properties"]
        variations = (
            *((manifest | change, policy, "blob_retention_target_mismatch") for change in (
                {"ledgerId": "b" * 32}, {"routeSha256": "b" * 64},
                {"blob": SCOPE["blob"] | {"verifyClientId": "44444444-4444-4444-8444-444444444444"}},
            )),
            (manifest | {"policyResourceId": policy["id"].replace("/audit-ack-worm/", "/audit-worm/")},
             policy, "invalid_blob_retention_resource"),
            (manifest, policy | {"id": policy["id"].replace("/rg-ack-test/", "/rg-other/")},
             "blob_retention_target_mismatch"),
            (manifest | {"retentionDays": True}, policy, "invalid_blob_retention"),
            (manifest | {"retentionDays": 31}, policy, "unsafe_blob_policy"),
            *((manifest, policy | {"properties": props | change}, "unsafe_blob_policy") for change in (
                {"state": "Unlocked"}, {"allowProtectedAppendWrites": True},
                {"allowProtectedAppendWritesAll": True}, {"allowProtectedAppendWritesAll": 0},
            )),
            (manifest, policy | {"properties": {k: v for k, v in props.items() if k != "allowProtectedAppendWritesAll"}},
             "unsafe_blob_policy"),
            (manifest, policy | {"etag": '"*"'}, "invalid_blob_policy"),
            (manifest, CHECKPOINT.canonical(policy).replace(b'"state":', b'"state":"Unlocked","state":'),
             "invalid_blob_policy"),
        )
        for doc, arm, reason in variations:
            with self.subTest(reason=reason, manifest=doc, policy=arm):
                self.reject(write_retention(self.work, doc, arm), reason)
        self.reject(write_retention(self.work, manifest, policy, policy_pin="a" * 64), "blob_policy_digest_mismatch")
        admission = write_retention(self.work, manifest, policy)
        self.reject(admission | {"retention_sha256": "a" * 64}, "blob_retention_digest_mismatch")
        admission["policy"].unlink()
        with self.assertRaises(FileNotFoundError):
            self.export(admission)
        self.ledger.assert_not_called()
        self.sdk.assert_not_called()

    def test_requires_current_bounded_utc_observation_before_claim(self):
        for change, reason in (
            ({"observedAt": "2026-12-03T08:00:02Z"}, "blob_retention_not_yet_observed"),
            ({"observedAt": "2026-12-03T08:00:00+00:00"}, "invalid_blob_retention_time"),
            ({"observedAt": "2026-02-30T08:00:00Z"}, "invalid_blob_retention_time"),
            ({"expiresAt": "2026-12-03T08:05:01Z"}, "invalid_blob_retention_window"),
        ):
            with self.subTest(change=change):
                self.reject(write_retention(self.work, self.manifest | change, self.policy), reason)
        self.now = self.observed + timedelta(minutes=5)
        self.reject(write_retention(self.work, self.manifest, self.policy), "blob_retention_expired")

    def test_claim_cannot_outlive_monotonic_window_and_then_commit_intent(self):
        with patch.object(delivery_acks, "monotonic", side_effect=[0, 0, 0, 299]), \
                patch.object(delivery_acks, "encode_batch", return_value=(1, b"ack")):
            with self.assertRaisesRegex(CHECKPOINT.IssuanceError, "^blob_retention_expired$"):
                self.export(write_retention(self.work, self.manifest, self.policy))
        self.ledger.return_value.claim.assert_called_once_with()
        self.ledger.return_value.record_blob_write_intent.assert_not_called()
        self.sdk.assert_not_called()


@unittest.skipIf(requests is None, "optional audit Blob SDK is not installed")
class AckTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        cls.work = private_directory()
        cls.addClassCleanup(shutil.rmtree, cls.work)
        now = datetime.now(timezone.utc)

        def cert(name, issuer=None, issuer_key=None):
            key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
            builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject if issuer is None else issuer.subject)
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1)))
            if issuer is None:
                builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            else:
                builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            signed = builder.sign(issuer_key or key, hashes.SHA256())
            path = cls.work / name
            path.write_bytes(signed.public_bytes(serialization.Encoding.PEM))
            return signed, key, path

        ca, key, cls.root = cert("ack-root")
        _, _, cls.other_root = cert("other-root")
        cls.leaves = {}
        for name in (HOST, "other.blob.core.windows.net"):
            _, leaf_key, leaf = cert(name, ca, key)
            leaf_key_path = leaf.with_suffix(".key")
            leaf_key_path.write_bytes(leaf_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
            ))
            cls.leaves[name] = (leaf, leaf_key_path)

    def test_real_tls_verifies_name_and_ca_before_request_bytes(self):
        self.exchange()
        self.exchange(server_name="other.blob.core.windows.net", error="(?i)hostname mismatch")
        self.exchange(other_root=True, error="certificate verify failed")
        self.exchange(peer="10.80.0.5", error="unexpected ACK Blob peer")

    def test_tls_peer_cannot_redirect_or_change_token_audience(self):
        for status in (
            b"302 Found\r\nLocation: https://public.invalid/object",
            b"307 Temporary Redirect\r\nLocation: https://" + HOST.encode() + b"/different-object",
            b'401 Unauthorized\r\nWWW-Authenticate: Bearer resource_id="https://public.invalid/"',
        ):
            with self.subTest(status=status):
                self.exchange(status=status, error="redirect or authentication challenge refused")

    def test_rejects_noncanonical_authority_and_transport_overrides_before_connecting(self):
        from azure.core.exceptions import ServiceRequestError
        from azure.core.pipeline.transport import HttpRequest

        url = f"https://{HOST}{PATH}"
        with private_blob_transport(ACCOUNT, IP) as transport, patch.object(socket.socket, "connect") as connect:
            for candidate, headers, options in (
                *((f"{authority}{PATH}", {}, {}) for authority in (
                    f"http://{HOST}", f"https://{HOST}:443", f"https://{HOST.upper()}", f"https://{HOST}@other.invalid",
                    f"https://{IP}", "https://other.blob.core.windows.net",
                )),
                (url + "#", {}, {}), (url, {"Host": "other.invalid"}, {}),
                *((url, {}, options) for options in (
                    {"connection_verify": False}, {"connection_verify": str(self.root)}, {"connection_cert": "client.pem"},
                    {"proxies": {"https": "http://proxy.invalid"}}, {"allow_redirects": True}, {"server_hostname": "other.invalid"},
                )),
            ):
                with self.subTest(url=candidate, options=options), self.assertRaises(ServiceRequestError):
                    transport.send(HttpRequest("GET", candidate, headers=headers), **options)
            connect.assert_not_called()

    def exchange(self, *, server_name=HOST, peer=IP, other_root=False, status=b"200 OK", error=None):
        from azure.core.exceptions import AzureError
        from azure.core.pipeline.transport import HttpRequest

        sni, connections = [], []
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, ThreadPoolExecutor(1) as pool:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(4)
            loopback = listener.getsockname()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*self.leaves[server_name])
            ctx.sni_callback = lambda _sock, name, _ctx: sni.append(name)

            def serve():
                with listener.accept()[0] as tcp:
                    tcp.settimeout(4)
                    try:
                        with ctx.wrap_socket(tcp, server_side=True) as tls:
                            with tls.makefile("rb") as stream:
                                request = b""
                                while not request.endswith(b"\r\n\r\n") and len(request) < 4096:
                                    line = stream.readline(4096 - len(request))
                                    if not line:
                                        break
                                    request += line
                            if request:
                                tls.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            return request
                    except ssl.SSLError:
                        return b""

            connect, getpeer = socket.socket.connect, socket.socket.getpeername

            def dial(sock, endpoint):
                connections.append(endpoint)
                self.assertEqual(endpoint, (IP, 443))
                return connect(sock, loopback)

            def peername(sock):
                address = getpeer(sock)
                return (peer, 443) if address == loopback else address

            server = pool.submit(serve)
            root = self.other_root if other_root else self.root
            with (patch.object(socket.socket, "connect", dial), patch.object(socket.socket, "getpeername", peername),
                  patch.object(socket, "getaddrinfo", side_effect=AssertionError("unexpected DNS")),
                  patch.object(requests.adapters, "DEFAULT_CA_BUNDLE_PATH", str(root)),
                  patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.invalid", "REQUESTS_CA_BUNDLE": "invalid.pem"}),
                  private_blob_transport(ACCOUNT, IP) as transport):
                request = HttpRequest("GET", f"https://{HOST}{PATH}", headers={"Authorization": "Bearer synthetic"})
                if error is None:
                    self.assertEqual(transport.send(request).status_code, 200)
                else:
                    with self.assertRaisesRegex(AzureError, error):
                        transport.send(request)

            wire = server.result(timeout=5)
        self.assertEqual(connections, [(IP, 443)])
        self.assertEqual(sni, [HOST] if peer == IP else [])
        if status != b"200 OK" or error is None:
            self.assertTrue(wire.startswith(f"GET {PATH} HTTP/1.1\r\n".encode()))
            self.assertIn(f"\r\nHost: {HOST}\r\n".encode(), wire)
            self.assertIn(b"\r\nAuthorization: Bearer synthetic\r\n", wire)
        else:
            self.assertEqual(wire, b"")
