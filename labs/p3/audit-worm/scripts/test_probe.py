import contextlib
import io
import json
import os
import socket
import ssl
import struct
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import probe


HOST = "wormaldab.blob.core.windows.net"
IP = "10.62.0.68"
WRITER = "11111111-1111-4111-8111-111111111111"
READER = "22222222-2222-4222-8222-222222222222"
RUN = "synthetic-01"
KEY = f"{RUN}/proof.json"
WORM_PATH = f"/audit-worm/{KEY}"
CONTROL_PATH = f"/audit-control/{RUN}/control.json"
DATE = "Sat, 28 Nov 2026 06:35:36 GMT"


def headers(**values):
    result = probe.http.client.HTTPMessage()
    for name, value in values.items():
        result[name.replace("_", "-")] = value
    return result


def response(status, body=b"", **extra):
    return probe.Response(status, headers(x_ms_request_id=WRITER, x_ms_version=probe.REST_VERSION, **extra), body)


def error(status, code, body_code=None):
    return response(status, f"<Error><Code>{body_code or code}</Code><Message>private details</Message></Error>".encode(),
                    x_ms_error_code=code, Content_Type="application/xml")


class FixtureStorage:
    host = HOST

    def __init__(self):
        self.blobs = {}
        self.calls = []
        self.conditions = []
        self.next_etag = 0
        self.overrides = {}
        self.replication_metadata = "<OrMetadata/>"

    def request(self, role, method, uri, body=None, create=False, if_match=None):
        path, _, query = uri.partition("?")
        self.calls.append((role, method, path, body, create))
        if (role, method, path, create) in self.overrides:
            return self.overrides[role, method, path, create]
        if query:
            container = path[1:]
            items = "".join(
                f"<Blob><Name>{name[len(path) + 1:]}</Name><Properties><Last-Modified>{DATE}</Last-Modified>"
                f"<Creation-Time>{DATE}</Creation-Time><Etag>{etag[1:-1]}</Etag><BlobType>BlockBlob</BlobType>"
                f"<Content-Length>{len(content)}</Content-Length></Properties>{self.replication_metadata}</Blob>"
                for name, (content, etag) in self.blobs.items() if name.startswith(path + "/")
            )
            xml = (f'<EnumerationResults ServiceEndpoint="https://{HOST}/" ContainerName="{container}">'
                   f"<MaxResults>2</MaxResults><Blobs>{items}</Blobs><NextMarker/></EnumerationResults>")
            return response(200, xml.encode(), Content_Type="application/xml")
        if method == "GET":
            if path not in self.blobs:
                return error(*probe.MISSING)
            if role == "reader" and path == CONTROL_PATH:
                return error(*probe.DENIED)
            content, etag = self.blobs[path]
            return response(200, content, Content_Type="application/json", x_ms_blob_type="BlockBlob",
                            ETag=etag, Last_Modified=DATE, x_ms_creation_time=DATE)
        if create and path in self.blobs:
            return error(412, "ConditionNotMet") if self.blobs[path][0] == body else error(409, "BlobAlreadyExists")
        if path == WORM_PATH and path in self.blobs:
            if method == "DELETE" and if_match == self.blobs[path][1]:
                self.conditions.append(if_match)
            else:
                return error(*probe.IMMUTABLE)
        if method == "DELETE":
            del self.blobs[path]
            return response(202, x_ms_delete_type_permanent="true")
        self.next_etag += 1
        etag = f'"0x{self.next_etag:X}"'
        self.blobs[path] = body, etag
        return response(201, ETag=etag, Last_Modified=DATE)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.storage = FixtureStorage()

    def invoke(self, mode, baseline=None, args=None, created=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(probe, "Storage", return_value=self.storage) as storage, \
                mock.patch.object(probe, "resolve_private") as dns, \
                mock.patch.object(probe, "token", side_effect=lambda identity: "token-" + identity) as token, \
                mock.patch.dict(os.environ, {"WORM_EXPECTED_ETAG": baseline or "",
                                             "WORM_EXPECTED_CREATION_TIME": created or ""}), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = probe.main([mode, HOST.split(".")[0], WRITER, READER, IP, RUN] if args is None else args)
        output = stdout.getvalue()
        self.assertEqual(stderr.getvalue(), "")
        self.assertLess(len(output.encode()), 3072)
        self.assertNotIn("private details", output)
        self.assertNotIn("token-", output)
        self.assertEqual(len(output.splitlines()), 1)
        self.assertEqual(storage.call_count, dns.call_count)
        if dns.called:
            dns.assert_called_once_with(HOST, IP)
            self.assertEqual(token.call_args_list, [mock.call(WRITER), mock.call(READER)])
        return code, json.loads(output)

    def test_both_modes_prove_rbac_and_keep_exactly_the_original(self):
        code, unlocked = self.invoke("unlocked")
        self.assertEqual(code, 0, unlocked)
        self.assertTrue(unlocked["ok"])
        self.assertEqual(unlocked["blob_key"], KEY)
        proof, etag = self.storage.blobs[WORM_PATH]
        self.assertEqual(set(self.storage.blobs), {WORM_PATH})
        proof_doc = json.loads(proof)
        self.assertEqual(len({record["tenant_id"] for record in proof_doc["records"]}), 2)
        self.assertEqual(proof, json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode())
        self.assertEqual(unlocked["sha256"], probe.hashlib.sha256(proof).hexdigest())
        self.assertEqual(unlocked["last_modified"], DATE)
        self.assertEqual(unlocked["created"], DATE)
        self.assertEqual(unlocked["worm_etag"], etag)
        worm_writes = [(method, payload, create) for role, method, path, payload, create in self.storage.calls
                       if path == WORM_PATH and method != "GET"]
        self.assertEqual(worm_writes[:2], [("PUT", proof, True), ("PUT", proof, True)])
        self.assertEqual([(method, create) for method, _, create in worm_writes],
                         [("PUT", True), ("PUT", True), ("PUT", True), ("PUT", False)])
        self.assertNotEqual(worm_writes[-1][1], proof)
        self.storage.calls.clear()
        code, locked = self.invoke("locked", etag)
        self.assertEqual(code, 0, locked)
        self.assertEqual(self.storage.blobs, {WORM_PATH: (proof, etag)})
        for field in ("blob_key", "sha256", "worm_etag", "last_modified", "created"):
            self.assertEqual(unlocked[field], locked[field])
        for result in (unlocked, locked):
            self.assertEqual(result["checks"]["reader_control_denied"],
                             {"status": 403, "error_code": "AuthorizationPermissionMismatch"})
            self.assertEqual(result["checks"]["worm_final"], {"status": 200, "count": 1})
        self.assertEqual([(role, method, path, create) for role, method, path, _, create in self.storage.calls
                          if method != "GET"],
                         [("writer", "PUT", CONTROL_PATH, True), ("writer", "PUT", CONTROL_PATH, False),
                          ("writer", "DELETE", CONTROL_PATH, False), ("writer", "PUT", WORM_PATH, False),
                          ("writer", "DELETE", WORM_PATH, False)])

    def test_locked_policy_denial_requires_exact_http_header_and_xml_code(self):
        for operation, reply in [
            ("PUT", error(403, "AuthorizationPermissionMismatch")),
            ("PUT", error(409, "BlobImmutableDueToLegalHold")),
            ("PUT", error(412, "ConditionNotMet")),
            ("PUT", error(409, "BlobImmutableDueToPolicy", "AuthorizationFailure")),
            ("DELETE", error(409, "BlobAlreadyExists")),
        ]:
            with self.subTest(operation=operation, status=reply.status, code=reply.header("x-ms-error-code")):
                self.storage = FixtureStorage()
                self.storage.blobs[WORM_PATH] = probe.PROOF, '"0xA"'
                self.storage.overrides["writer", operation, WORM_PATH, False] = reply
                code, result = self.invoke("locked", '"0xA"')
                self.assertEqual(code, 1)
                self.assertFalse(result["ok"])
                self.assertEqual(result["failed_step"], {"PUT": "worm_overwrite", "DELETE": "worm_delete"}[operation])
                self.assertNotIn("worm_final", result["checks"])
                if operation == "PUT":
                    self.assertFalse(any(call[1:3] == ("DELETE", WORM_PATH) for call in self.storage.calls))

    def test_immutability_denial_does_not_count_as_conditional_failure(self):
        real_request = self.storage.request

        def replay(role, method, path, body, create, if_match):
            if path == WORM_PATH and WORM_PATH in self.storage.blobs:
                return error(*probe.IMMUTABLE)
            return real_request(role, method, path, body, create, if_match)

        with mock.patch.object(self.storage, "request", side_effect=replay):
            code, result = self.invoke("unlocked")
        self.assertEqual(code, 1)
        self.assertEqual(result["failed_step"], "worm_replay")
        self.assertNotIn("worm_overwrite", result["checks"])

    def test_locked_rejects_bad_baseline_and_wrong_original_before_any_mutation(self):
        for baseline, body, expected_step in (
            (None, probe.PROOF, "arguments"),
            ('"0xB"', probe.PROOF, "worm_initial_read"),
            ('"0xA"', probe.DIFFERENT_PROOF, "worm_initial_read"),
        ):
            with self.subTest(baseline=baseline, body_matches=body == probe.PROOF):
                self.storage = FixtureStorage()
                self.storage.blobs[WORM_PATH] = body, '"0xA"'
                code, result = self.invoke("locked", baseline)
                self.assertEqual(code, 1)
                self.assertEqual(result["failed_step"], expected_step)
                self.assertTrue(all(call[1] == "GET" for call in self.storage.calls))

    def test_partial_or_nonempty_worm_inventory_stops_unlocked_before_mutations(self):
        for items, marker in (("", "opaque"), ("<Blob/>", ""), ("", None)):
            with self.subTest(items=items, marker=marker):
                terminal = "" if marker is None else f"<NextMarker>{marker}</NextMarker>"
                listing = (f'<EnumerationResults ServiceEndpoint="https://{HOST}/" ContainerName="audit-worm">'
                           f"<MaxResults>2</MaxResults><Blobs>{items}</Blobs>{terminal}</EnumerationResults>").encode()
                self.storage = FixtureStorage()
                self.storage.overrides["reader", "GET", "/audit-worm", False] = response(
                    200, listing, Content_Type="application/xml")
                code, result = self.invoke("unlocked")
                self.assertEqual(code, 1)
                self.assertEqual(result["failed_step"], "worm_initial")
                self.assertTrue(all(call[1] == "GET" for call in self.storage.calls))

    def test_empty_mode_uses_only_read_only_inventory(self):
        code, result = self.invoke("empty")
        self.assertEqual(code, 0, result)
        self.assertEqual(self.storage.calls, [
            ("writer", "GET", "/audit-control", None, False),
            ("reader", "GET", "/audit-worm", None, False),
        ])
        self.storage.blobs[WORM_PATH] = probe.PROOF, '"0xA"'
        code, result = self.invoke("empty")
        self.assertEqual(code, 1)
        self.assertEqual(result["failed_step"], "worm_initial")

    def test_read_only_recheck_rejects_nonempty_replication_metadata(self):
        self.storage.blobs[WORM_PATH] = probe.PROOF, '"0xA"'
        code, result = self.invoke("verify-retained", '"0xA"')
        self.assertEqual(code, 0, result)
        self.assertEqual(result["checks"]["worm_initial"], {"status": 200, "count": 1})
        self.storage.replication_metadata = "<OrMetadata>unexpected</OrMetadata>"
        code, result = self.invoke("verify-retained", '"0xA"')
        self.assertEqual(code, 1)
        self.assertEqual(result["error"], "unexpected_replication_metadata")
        self.assertTrue(all(call[1] == "GET" for call in self.storage.calls))

    def test_expired_cleanup_requires_original_creation_and_conditionally_deletes_only_after_expiry(self):
        self.storage.blobs[WORM_PATH] = probe.PROOF, '"0xA"'
        for date, elapsed, expected_error in (
            ("Sat, 28 Nov 2026 06:35:37 GMT", True, "baseline_creation_mismatch"),
            (DATE, False, "retention_not_elapsed"),
        ):
            with self.subTest(date=date, elapsed=elapsed), mock.patch.object(probe, "retention_elapsed", return_value=elapsed):
                code, result = self.invoke("cleanup-expired", '"0xA"', created=date)
                self.assertEqual(code, 1)
                self.assertEqual(result["error"], expected_error)
                self.assertTrue(all(call[1] == "GET" for call in self.storage.calls))
        with mock.patch.object(probe, "retention_elapsed", return_value=True) as elapsed:
            code, result = self.invoke("cleanup-expired", '"0xA"', created=DATE)
        elapsed.assert_called_once_with(DATE)
        self.assertEqual(code, 0, result)
        self.assertEqual(self.storage.conditions, ['"0xA"'])
        self.assertEqual(self.storage.blobs, {})
        self.assertEqual(result["checks"]["worm_final"], {"status": 200, "count": 0})

    def test_retention_margin_is_measured_from_service_creation(self):
        created = probe.utc_header(DATE)
        edge = created + probe.timedelta(days=1, minutes=10)
        with mock.patch.object(probe, "datetime") as clock:
            clock.now.return_value = edge - probe.timedelta(seconds=1)
            self.assertFalse(probe.retention_elapsed(DATE))
            clock.now.return_value = edge
            self.assertTrue(probe.retention_elapsed(DATE))


class TransportTests(unittest.TestCase):
    def test_dns_matches_one_compressed_chain_and_no_other_ipv4(self):
        def address(ip):
            return b"\xC0\x0C" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)

        question = b"".join(bytes([len(label)]) + label.encode() for label in HOST.split(".")) + b"\0\0\1\0\1"
        alias = b"\x07private\xC0\x0C"
        alias_offset = 12 + len(question) + 12
        cname = b"\xC0\x0C" + struct.pack("!HHIH", 5, 1, 60, len(alias)) + alias
        terminal = struct.pack("!H", 0xC000 | alias_offset) + address(IP)[2:]

        def packet(answers, count, flags=0x8180):
            return struct.pack("!6H", 5, flags, 1, count, 0, 0) + question + answers

        probe.verify_dns(packet(cname + terminal, 2), 5, HOST, IP)
        for invalid in (packet(address("10.62.0.69"), 1), packet(address(IP) + address("8.8.8.8"), 2),
                        packet(address(IP), 1, 0x8380), packet(cname + terminal, 2)[:-1]):
            with self.subTest(packet=invalid), self.assertRaises(probe.Failure):
                probe.verify_dns(invalid, 5, HOST, IP)

    def test_tls_uses_numeric_peer_with_canonical_sni_and_verification(self):
        transport = probe.Storage(HOST, IP, "writer-token", "reader-token")
        self.assertTrue(transport.context.check_hostname)
        self.assertEqual(transport.context.verify_mode, ssl.CERT_REQUIRED)
        ctx, peer = mock.Mock(), mock.Mock()
        peer.getpeername.return_value = (IP, 443)
        conn = probe.DirectConnection(HOST, IP, 443, ctx)
        with mock.patch.object(probe.socket, "socket", return_value=peer) as create_socket:
            conn.connect()
        create_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        peer.connect.assert_called_once_with((IP, 443))
        ctx.wrap_socket.assert_called_once_with(peer, server_hostname=HOST)
        self.assertIs(conn.sock, ctx.wrap_socket.return_value)

    def test_imds_request_uses_exact_identity_and_scope(self):
        reply = response(200, json.dumps({"resource": probe.STORAGE_AUDIENCE, "token_type": "Bearer",
                                          "client_id": READER, "access_token": "fixture"}).encode(),
                         Content_Type="application/json")
        with mock.patch.object(probe, "exchange", return_value=reply) as exchange:
            self.assertEqual(probe.token(READER), "fixture")
        conn, method, url, sent = exchange.call_args.args
        self.assertEqual((conn.host, conn.ipv4, conn.port, method), (probe.IMDS, probe.IMDS, 80, "GET"))
        self.assertEqual(urlsplit(url).path, "/metadata/identity/oauth2/token")
        self.assertEqual(parse_qs(urlsplit(url).query), {"resource": [probe.STORAGE_AUDIENCE],
                         "client_id": [READER], "api-version": ["2018-02-01"]})
        self.assertEqual(sent, {"Metadata": "true"})

    def test_storage_never_follows_redirect_and_only_create_sends_condition(self):
        transport = probe.Storage(HOST, IP, "writer-token", "reader-token")
        redirect = response(307, Location="https://public.invalid/")
        for create in (True, False):
            with self.subTest(create=create), mock.patch.object(probe, "exchange", return_value=redirect) as call:
                self.assertIs(transport.request("writer", "PUT", WORM_PATH, probe.PROOF, create), redirect)
                self.assertEqual(call.call_count, 1)
                conn, method, path, sent, body = call.call_args.args
                self.assertEqual((conn.host, conn.ipv4, conn.port, method), (HOST, IP, 443, "PUT"))
                self.assertEqual(path, WORM_PATH + "?timeout=5")
                self.assertEqual(sent["Host"], HOST)
                self.assertEqual(sent["Authorization"], "Bearer writer-token")
                self.assertEqual(sent.get("If-None-Match"), "*" if create else None)
                self.assertEqual(body, probe.PROOF)

    def test_oversized_and_truncated_bodies_are_rejected(self):
        for content_length, content in (
            (str(probe.BODY_LIMIT + 1), b""),
            ("10", b"short"),
            (None, b"x" * (probe.BODY_LIMIT + 1)),
        ):
            with self.subTest(content_length=content_length):
                framing = (headers(Content_Length=content_length) if content_length is not None
                           else headers(Transfer_Encoding="chunked"))
                raw = mock.Mock(status=200, headers=framing)
                raw.read.return_value = content
                with self.assertRaises(probe.Failure):
                    probe.read_response(raw)
                if content_length == str(probe.BODY_LIMIT + 1):
                    raw.read.assert_not_called()
                else:
                    raw.read.assert_called_once_with(probe.BODY_LIMIT + 1)


if __name__ == "__main__":
    unittest.main()
