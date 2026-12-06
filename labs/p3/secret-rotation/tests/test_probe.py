import contextlib
from email.message import Message
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit


spec = importlib.util.spec_from_file_location("rotation_probe", Path(__file__).parents[1] / "scripts" / "probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

VAULT, HOST, IP = "lab-vault", "lab-vault.vault.azure.net", "10.1.1.7"
WRITER_ID, READER_ID = "10000000-0000-0000-0000-000000000001", "10000000-0000-0000-0000-000000000002"
WRITER_TOKEN, READER_TOKEN = "writer-test-token", "reader-test-token"
OLD, NEW = "o" * 43, "n" * 43
OLD_VERSION, NEW_VERSION = "a" * 32, "b" * 32
ARGS = [VAULT, IP, WRITER_ID, READER_ID]


def forbidden(code):
    return {"error": {"code": "Forbidden", "innererror": {"code": code}, "message": f"{OLD} {WRITER_TOKEN}"}}


class Raw:
    def __init__(self, status, body, **headers):
        self.status = status
        self.body = io.BytesIO(json.dumps(body).encode() if isinstance(body, dict) else body)
        self.read = Mock(side_effect=self.body.read)
        self.headers = Message()
        self.headers["Content-Type"] = "application/json; charset=utf-8"
        for key, value in headers.items():
            self.headers[key.replace("_", "-")] = value

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.body.close()


class LocalVault:
    def __init__(self, test, faults=None, reader_token=READER_TOKEN):
        self.test = test
        self.faults = faults or {}
        self.reader_token = reader_token
        self.events = []
        self.versions = {}
        self.enabled = {}

    def bundle(self, version, with_value=True):
        result = {"id": f"https://{HOST}/secrets/edi-p3-rotation-fixture/{version}",
                  "attributes": {"enabled": self.enabled[version]}}
        if with_value:
            result["value"] = self.versions[version]
        return result

    def exchange(self, conn, method, path, expected, headers, body=None):
        url = urlsplit(path)
        test = self.test
        if conn.host == probe.IMDS:
            test.assertEqual((conn.ip, conn.port, conn.context, method), (probe.IMDS, 80, None, "GET"))
            test.assertEqual((url.path, headers, body), ("/metadata/identity/oauth2/token", {"Metadata": "true"}, None))
            query = parse_qs(url.query)
            identity, = query.pop("client_id")
            test.assertEqual(query, {"resource": ["https://vault.azure.net"], "api-version": ["2018-02-01"]})
            self.events.append(("imds", identity))
            token = {WRITER_ID: WRITER_TOKEN, READER_ID: self.reader_token}[identity]
            return {"token_type": "Bearer", "resource": "https://vault.azure.net", "access_token": token}

        test.assertEqual((conn.host, conn.ip, conn.port), (HOST, IP, 443))
        test.assertTrue(conn.context.check_hostname)
        test.assertEqual(conn.context.verify_mode, ssl.CERT_REQUIRED)
        test.assertEqual(url.query, "api-version=7.4")
        _, directory, name, *versions = url.path.split("/")
        test.assertEqual((directory, name), ("secrets", "edi-p3-rotation-fixture"))
        version = versions[0] if versions else None
        identity = {f"Bearer {WRITER_TOKEN}": "writer", f"Bearer {READER_TOKEN}": "reader"}[headers["Authorization"]]
        self.events.append((identity, method, version))
        if method == "PUT":
            test.assertIsNone(version)
            test.assertEqual(headers["Content-Type"], "application/json")
            data = json.loads(body)
            if identity == "reader":
                test.assertEqual(data, {"attributes": {"enabled": True}, "value": OLD})
                route, status, result = "reader_put", 403, forbidden("ForbiddenByRbac")
            else:
                version, value, route = (NEW_VERSION, NEW, "new_put") if self.versions else (OLD_VERSION, OLD, "old_put")
                test.assertEqual(data, {"attributes": {"enabled": True}, "value": value})
                self.versions[version], self.enabled[version] = value, True
                status, result = 200, self.bundle(version)
        elif method == "PATCH":
            test.assertEqual((identity, version, json.loads(body)),
                             ("writer", OLD_VERSION, {"attributes": {"enabled": False}}))
            self.enabled[version] = False
            route, status, result = "patch", 200, self.bundle(version, with_value=False)
        else:
            test.assertEqual((identity, method, body), ("reader", "GET", None))
            if self.enabled[version]:
                route, status, result = f"get_{version}", 200, self.bundle(version)
            else:
                route, status, result = "disabled_get", 403, forbidden("SecretDisabled")
        fault = self.faults.get(route)
        if isinstance(fault, Exception):
            raise fault
        return probe.response_json(Raw(*(fault or (status, result))), expected)

    def main(self, argv=ARGS):
        stdout, stderr = io.StringIO(), io.StringIO()
        actual = probe.Receiver.request

        def observe(receiver, authorization):
            value = {probe.Receiver.authorization(OLD): "old", probe.Receiver.authorization(NEW): "new"}[authorization]
            result = actual(receiver, authorization)
            self.events.append(("receiver", value, result))
            return result

        with (contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr),
              patch.object(probe, "resolve_private") as dns, patch.object(probe, "exchange", self.exchange),
              patch.object(probe.Receiver, "request", observe),
              patch.object(probe.secrets, "token_urlsafe", side_effect=[OLD, NEW])):
            code = probe.main(argv)
        if self.events:
            dns.assert_called_once_with(HOST, IP)
        return code, stdout.getvalue(), stderr.getvalue()


class DrillTest(unittest.TestCase):
    def assert_failure(self, lab, stage):
        code, stdout, stderr = lab.main()
        self.assertEqual((code, stdout, stderr), (1, "", f"P3_SECRET_ROTATION_FAILED {stage}\n"))

    def test_exact_rotation_sequence_and_redacted_aggregate(self):
        lab = LocalVault(self)
        code, stdout, stderr = lab.main()
        self.assertEqual((code, stderr), (0, ""))
        self.assertTrue(stdout.startswith("P3_SECRET_ROTATION_OK "))
        self.assertEqual(json.loads(stdout.split(" ", 1)[1]), {
            "versions_created": 2, "versions_disabled": 1, "reader_set_denials": 1,
            "disabled_read_denials": 1, "receiver_accepts": 6, "receiver_denials": 1,
        })
        self.assertEqual(lab.events, [
            ("imds", WRITER_ID), ("imds", READER_ID),
            ("writer", "PUT", None), ("reader", "GET", OLD_VERSION), ("receiver", "old", True),
            ("reader", "PUT", None), ("writer", "PUT", None),
            ("reader", "GET", NEW_VERSION), ("receiver", "new", True),
            ("reader", "GET", OLD_VERSION), ("receiver", "old", True),
            ("reader", "GET", NEW_VERSION), ("receiver", "new", True),
            ("reader", "GET", OLD_VERSION), ("receiver", "old", False), ("receiver", "new", True),
            ("writer", "PATCH", OLD_VERSION), ("reader", "GET", OLD_VERSION),
            ("reader", "GET", NEW_VERSION), ("receiver", "new", True),
        ])

    def test_reader_set_must_be_an_rbac_denial(self):
        for response in ((200, {}), (403, forbidden("ForbiddenByFirewall")), (403, forbidden("SecretDisabled"))):
            with self.subTest(status=response[0]):
                lab = LocalVault(self, {"reader_put": response})
                self.assert_failure(lab, "reader_set_denial_unconfirmed")
                self.assertEqual(lab.events[-1], ("reader", "PUT", None))
                self.assertEqual(list(lab.versions), [OLD_VERSION])

    def test_disabled_read_must_be_exact_not_missing_or_unpermitted(self):
        for response in ((404, {"error": {"code": "SecretNotFound"}}), (403, forbidden("ForbiddenByRbac")),
                         (403, {"error": {"code": "SecretDisabled"}}), (200, {"value": OLD})):
            with self.subTest(status=response[0]):
                lab = LocalVault(self, {"disabled_get": response})
                self.assert_failure(lab, "disabled_read_denial_unconfirmed")
                self.assertEqual(lab.events[-1], ("reader", "GET", OLD_VERSION))

    def test_uncertain_write_stops_without_retry_or_leakage(self):
        bad_id = {"id": f"https://wrong.vault.azure.net{probe.SECRET_PATH}/{NEW_VERSION}",
                  "value": NEW, "attributes": {"enabled": True}}
        duplicate = {**bad_id, "id": f"https://{HOST}{probe.SECRET_PATH}/{OLD_VERSION}"}
        for route, stage, attempts, fault in (
            ("old_put", "old_write_unconfirmed", 1, TimeoutError(f"{OLD} {WRITER_TOKEN}")),
            ("new_put", "new_write_unconfirmed", 2, (200, bad_id)),
            ("new_put", "versions_not_distinct", 2, (200, duplicate)),
            ("patch", "disable_write_unconfirmed", 3, OSError(f"{NEW_VERSION} {READER_TOKEN}")),
        ):
            with self.subTest(route=route):
                lab = LocalVault(self, {route: fault})
                self.assert_failure(lab, stage)
                self.assertEqual(sum(event[0] == "writer" for event in lab.events), attempts)
                self.assertEqual(lab.events[-1][0], "writer")

    def test_explicit_read_must_match_requested_version_and_value(self):
        for version, value in ((OLD_VERSION, NEW), (NEW_VERSION, OLD)):
            with self.subTest(version=version):
                result = {"id": f"https://{HOST}{probe.SECRET_PATH}/{version}",
                          "value": value, "attributes": {"enabled": True}}
                lab = LocalVault(self, {f"get_{NEW_VERSION}": (200, result)})
                self.assert_failure(lab, "canary_read")
                self.assertEqual(lab.events[-1], ("reader", "GET", NEW_VERSION))
                self.assertTrue(lab.enabled[OLD_VERSION])

    def test_identity_validation_stops_before_writes_and_does_not_echo_argv(self):
        lab = LocalVault(self)
        for argv in ([OLD, IP, WRITER_ID, READER_ID], [VAULT, IP, WRITER_ID, WRITER_ID.upper()],
                     [VAULT, "8.8.8.8", WRITER_ID, READER_ID]):
            self.assertEqual(lab.main(argv), (1, "", "P3_SECRET_ROTATION_FAILED invalid_arguments\n"))
        self.assertEqual(lab.events, [])
        lab = LocalVault(self, reader_token=WRITER_TOKEN)
        self.assert_failure(lab, "identities_not_distinct")
        self.assertEqual(lab.events, [("imds", WRITER_ID), ("imds", READER_ID)])

    def test_receiver_rejects_bad_auth_even_with_both_slots(self):
        receiver = probe.Receiver(OLD)
        receiver.add_new(NEW)
        self.assertFalse(receiver.request(b"Bearer " + b"x" * 43))
        self.assertFalse(receiver.request(OLD.encode()))


class TransportTest(unittest.TestCase):
    def test_dns_chain_must_end_at_only_the_pinned_address(self):
        def name(value):
            return b"".join(bytes([len(part)]) + part.encode() for part in value.split(".")) + b"\0"

        def rr(owner, kind, value):
            return owner + struct.pack("!HHIH", kind, 1, 60, len(value)) + value

        xid = 26028
        alias = name("lab-vault.privatelink.vaultcore.azure.net")
        data = name(HOST) + b"\0\x01\0\x01" + rr(b"\xc0\x0c", 5, alias) + rr(alias, 1, socket.inet_aton(IP))
        valid = struct.pack("!6H", xid, 0x8180, 1, 2, 0, 0) + data
        probe.verify_dns(valid, xid, HOST, IP)
        extra_address = struct.pack("!6H", xid, 0x8180, 1, 3, 0, 0) + data + rr(alias, 1, b"\x01\x01\x01\x01")
        with self.assertRaises(probe.Failure):
            probe.verify_dns(valid, xid, HOST, "10.1.1.8")
        with self.assertRaises(probe.Failure):
            probe.verify_dns(extra_address, xid, HOST, IP)
        with patch.object(probe, "resolve_private", side_effect=probe.Failure()), patch.object(probe, "imds_token") as imds:
            with self.assertRaisesRegex(probe.Failure, "^private_dns$"):
                probe.run(HOST, IP, WRITER_ID, READER_ID)
            imds.assert_not_called()

    def test_pinned_tls_uses_canonical_name_and_ignores_proxy_and_key_logging(self):
        with (patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:8000", "SSLKEYLOGFILE": "must-not-exist"}),
              patch.object(probe.socket, "socket") as create_socket):
            context = probe.tls_context()
            self.assertIsNone(context.keylog_filename)
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            tls = Mock()
            sock = create_socket.return_value
            sock.getpeername.return_value = (IP, 443)
            conn = probe.DirectConnection(HOST, IP, 443, tls)
            conn.connect()
            sock.connect.assert_called_once_with((IP, 443))
            tls.wrap_socket.assert_called_once_with(sock, server_hostname=HOST)
            self.assertEqual(conn.debuglevel, 0)
            self.assertEqual(conn.timeout, probe.IO_TIMEOUT)

    def test_redirect_is_never_followed_or_read(self):
        raw = Raw(302, {"value": OLD}, Location="https://attacker.invalid/")
        conn = Mock(host=HOST)
        conn.getresponse.return_value = raw
        with self.assertRaises(probe.Failure):
            probe.exchange(conn, "PUT", probe.SECRET_PATH, 200, {"Authorization": f"Bearer {WRITER_TOKEN}"}, b"{}")
        conn.request.assert_called_once()
        conn.close.assert_called_once()
        raw.read.assert_not_called()

    def test_body_cap_and_ambiguous_json_fail_closed(self):
        for raw in (Raw(200, b"{}", Content_Length=str(probe.BODY_LIMIT + 1)),
                    Raw(200, b"x" * (probe.BODY_LIMIT + 1), Transfer_Encoding="chunked"),
                    Raw(200, b"{}", Content_Length="2", Transfer_Encoding="chunked"),
                    Raw(200, b'{"value": "a", "value": "b"}'),
                    Raw(200, b"{}", Content_Encoding="gzip")):
            with self.subTest(headers=list(raw.headers.items())):
                with self.assertRaises(probe.Failure):
                    probe.response_json(raw, 200)
                if raw.read.called:
                    raw.read.assert_called_once_with(probe.BODY_LIMIT + 1)


if __name__ == "__main__":
    unittest.main()
