import contextlib
from datetime import timedelta
from email.message import Message
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import resource
import shutil
import socket
import ssl
import sys
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit


spec = importlib.util.spec_from_file_location(
    "certificate_expiry_rehearsal", Path(__file__).parents[1] / "scripts" / "rehearse_certificate_expiry.py"
)
rehearsal = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = rehearsal
spec.loader.exec_module(rehearsal)
cert = rehearsal.cert

VAULT, IP = "kvp3crt" + "a" * 13, "10.64.0.68"
HOST = VAULT + ".vault.azure.net"
WRITER_ID, READER_ID = "10000000-0000-0000-0000-000000000001", "10000000-0000-0000-0000-000000000002"
WRITER_TOKEN, READER_TOKEN = "synthetic-writer-token", "synthetic-reader-token"
ARGS = [VAULT, IP, WRITER_ID, READER_ID]
OLD, NEW = "a" * 32, "b" * 32
NAME = "edi-p3-rotation-client"


@contextlib.contextmanager
def macos_pipe(data):
    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(write_fd, False)
        if os.write(write_fd, data) != len(data):
            raise RuntimeError("anonymous test pipe too small")
        os.close(write_fd)
        write_fd = None
        yield f"/dev/fd/{read_fd}", read_fd
    finally:
        if write_fd is not None:
            os.close(write_fd)
        os.close(read_fd)


def forbidden(code):
    return {"error": {"code": "Forbidden", "innererror": {"code": code},
                      "message": f"details should not escape: {WRITER_TOKEN}"}}


def raw_response(status, result):
    body = json.dumps(result).encode("ascii")
    raw = io.BytesIO(body)
    raw.status, raw.headers = status, Message()
    raw.headers["Content-Type"] = "application/json"
    raw.headers["Content-Length"] = str(len(body))
    return raw


class NoIdentity:
    def install(self, _context):
        pass


class MockWire:
    def __init__(self, case, faults=None, *, mirrors=True):
        self.case, self.faults, self.mirrors = case, faults or {}, mirrors
        self.versions, self.enabled, self.events = {}, {}, []

    def certificate(self, version, enabled):
        return {
            "id": f"https://{HOST}/certificates/{NAME}/{version}",
            "sid": f"https://{HOST}/secrets/{NAME}/{version}",
            "kid": f"https://{HOST}/keys/{NAME}/{version}",
            "cer": cert.base64.b64encode(self.versions[version].der).decode("ascii"),
            "attributes": {"enabled": enabled},
        }

    def secret(self, version):
        return {
            "id": f"https://{HOST}/secrets/{NAME}/{version}",
            "kid": f"https://{HOST}/keys/{NAME}/{version}",
            "value": cert.base64.b64encode(self.versions[version].pfx).decode("ascii"),
            "managed": True, "contentType": "application/x-pkcs12",
            "attributes": {"enabled": True},
        }

    def request(self, conn, method, path, body, headers):
        test = self.case
        url = urlsplit(path)
        test.assertEqual({name: headers[name] for name in ("Host", "Connection", "Accept", "Accept-Encoding")},
                         {"Host": conn.host, "Connection": "close", "Accept": "application/json",
                          "Accept-Encoding": "identity"})
        test.assertEqual((url.scheme, url.netloc, url.fragment), ("", "", ""))
        if conn.host == cert.probe.IMDS:
            test.assertEqual((conn.ip, conn.port, conn.context, method), (cert.probe.IMDS, 80, None, "GET"))
            test.assertEqual((url.path, headers["Metadata"], body), ("/metadata/identity/oauth2/token", "true", None))
            query = parse_qs(url.query)
            identity, = query.pop("client_id")
            test.assertEqual(query, {"resource": ["https://vault.azure.net"], "api-version": ["2018-02-01"]})
            self.events.append(("imds", identity))
            token = {WRITER_ID: WRITER_TOKEN, READER_ID: READER_TOKEN}[identity]
            conn.local_response = (200, {"token_type": "Bearer", "resource": "https://vault.azure.net",
                                         "access_token": token})
            return

        test.assertEqual((conn.host, conn.ip, conn.port), (HOST, IP, 443))
        test.assertTrue(conn.context.check_hostname)
        test.assertEqual(conn.context.verify_mode, ssl.CERT_REQUIRED)
        test.assertIsNone(conn.context.keylog_filename)
        test.assertEqual(url.query, "api-version=2025-07-01")
        who = {f"Bearer {WRITER_TOKEN}": "writer", f"Bearer {READER_TOKEN}": "reader"}[headers["Authorization"]]
        self.events.append((who, method, url.path))
        if body is not None:
            test.assertEqual(headers["Content-Type"], "application/json")
            body = json.loads(body)

        if method == "POST":
            test.assertEqual(url.path, f"/certificates/{NAME}/import")
            version, fixture = (NEW, test.new) if self.versions else (OLD, test.old)
            test.assertEqual(body["policy"], {"key_props": {
                "exportable": True, "reuse_key": False, "kty": "RSA", "key_size": 2048,
            }, "secret_props": {"contentType": "application/x-pkcs12"}})
            test.assertEqual(body["attributes"], {"enabled": True})
            test.assertTrue(cert.base64.b64decode(body["value"], validate=True) == fixture.pfx)
            if who == "reader":
                route, status, result = "reader_import", 403, forbidden("ForbiddenByRbac")
            else:
                self.versions[version], self.enabled[version] = fixture, True
                route, status, result = f"import_{version}", 200, self.certificate(version, True)
        elif method == "PATCH":
            test.assertEqual(url.path, f"/certificates/{NAME}/{OLD}")
            test.assertEqual(body, {"attributes": {"enabled": who == "reader"}})
            if who == "reader":
                route, status, result = "reader_patch", 403, forbidden("ForbiddenByRbac")
            else:
                self.enabled[OLD] = False
                route, status, result = "disable", 200, self.certificate(OLD, False)
        else:
            test.assertEqual((who, method, body), ("reader", "GET", None))
            version = url.path.rsplit("/", 1)[-1]
            test.assertEqual(url.path, f"/secrets/{NAME}/{version}")
            test.assertIn(version, self.versions)
            if self.enabled[version]:
                route, status, result = f"read_{version}", 200, self.secret(version)
            elif self.mirrors:
                route, status, result = "disabled_read", 403, forbidden("SecretDisabled")
            else:
                route, status, result = "disabled_read", 200, self.secret(version)

        fault = self.faults.get(route)
        if isinstance(fault, Exception):
            raise fault
        conn.local_response = fault(status, result) if fault else (status, result)

    def run(self, argv=ARGS):
        stdout, stderr = io.StringIO(), io.StringIO()
        original_request = cert.Receiver.request

        def request(conn, *args, **kwargs):
            return self.request(conn, *args, **kwargs)

        def observe(receiver, identity):
            accepted = original_request(receiver, identity)
            peer_der = ssl.PEM_cert_to_DER_cert(identity.pem.decode("ascii"))
            self.case.assertIn(peer_der, (self.case.old.der, self.case.new.der))
            self.events.append(("mtls", "old" if peer_der == self.case.old.der else "new", accepted))
            return accepted

        with (contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr),
              patch.object(cert.probe, "resolve_private") as dns,
              patch.object(cert.probe.DirectConnection, "request", request),
              patch.object(cert.probe.DirectConnection, "getresponse", lambda conn: raw_response(*conn.local_response)),
              patch.object(cert.Receiver, "request", observe),
              patch.object(cert, "fixtures", return_value=self.case.fixtures)):
            code = cert.main(argv)
        if self.events:
            dns.assert_called_once_with(HOST, IP)
        return code, stdout.getvalue(), stderr.getvalue()


class CertificateDrillTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        exe = shutil.which("openssl")
        if not exe:
            raise unittest.SkipTest("OpenSSL command not installed")
        if not hasattr(os, "memfd_create"):
            if sys.platform != "darwin":
                raise unittest.SkipTest("Linux memfd (or macOS test pipes) required")
            cls.enterClassContext(patch.object(cert, "anonymous_file", macos_pipe))
        cls.enterClassContext(patch.object(cert, "OPENSSL", exe))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        cls.fixtures = cls.ca_pem, cls.server, cls.old, cls.new = cert.fixtures()
        cls.ca_der = ssl.PEM_cert_to_DER_cert(cls.ca_pem.decode("ascii"))
        cls.server_der = ssl.PEM_cert_to_DER_cert(cls.server.pem.decode("ascii"))
        cls.server_pin = hashlib.sha256(cls.server_der).hexdigest()

    def failure(self, wire, stage):
        self.assertEqual(wire.run(), (1, "", f"P3_CERTIFICATE_ROTATION_FAILED {stage}\n"))

    def test_refuses_any_other_vault_family_or_endpoint_before_getting_tokens(self):
        for vault, ip in (("kvp3rot" + "a" * 13, IP), (VAULT, "10.64.0.69")):
            with self.subTest(vault=vault, ip=ip):
                wire = MockWire(self)
                self.assertEqual(wire.run([vault, ip, WRITER_ID, READER_ID]),
                                 (1, "", "P3_CERTIFICATE_ROTATION_FAILED invalid_arguments\n"))
                self.assertEqual(wire.events, [])

    def test_exact_pinned_version_rotation_over_mutual_tls(self):
        wire = MockWire(self)
        code, stdout, stderr = wire.run()
        self.assertEqual((code, stderr), (0, ""))
        marker, proof = stdout.split(" ", 1)
        self.assertEqual(marker, "P3_CERTIFICATE_ROTATION_OK")
        self.assertEqual(json.loads(proof), {
            "versions_imported": 2, "certificate_versions_disabled": 1, "reader_patch_denials": 1,
            "reader_import_denials": 1, "disabled_secret_read_denials": 1, "receiver_accepts": 6,
            "receiver_denials": 1,
        })
        old_cert = f"/certificates/{NAME}/{OLD}"
        old_secret, new_secret = (f"/secrets/{NAME}/{version}" for version in (OLD, NEW))
        import_path = f"/certificates/{NAME}/import"
        self.assertEqual(wire.events, [
            ("imds", WRITER_ID), ("imds", READER_ID),
            ("writer", "POST", import_path), ("reader", "GET", old_secret), ("mtls", "old", True),
            ("reader", "PATCH", old_cert), ("reader", "POST", import_path), ("writer", "POST", import_path),
            ("reader", "GET", new_secret), ("mtls", "new", True),
            ("reader", "GET", old_secret), ("mtls", "old", True),
            ("reader", "GET", new_secret), ("mtls", "new", True),
            ("reader", "GET", old_secret), ("mtls", "old", False), ("mtls", "new", True),
            ("writer", "PATCH", old_cert), ("reader", "GET", old_secret),
            ("reader", "GET", new_secret), ("mtls", "new", True),
        ])

    def test_receiver_needs_a_client_cert_and_correct_server_san(self):
        receiver = cert.Receiver(self.ca_pem, self.server, self.old)
        identity = cert.extract_identity(self.old.pfx, self.ca_der, self.old)
        self.assertTrue(receiver.request(identity))

        with self.assertRaises((ssl.SSLError, ConnectionError)):
            receiver.request(NoIdentity())
        with patch.object(cert, "SERVER_NAME", "wrong.p3-rotation.invalid"):
            with self.assertRaises(ssl.SSLCertVerificationError):
                receiver.request(identity)

    def test_expiry_rehearsal_observes_rotated_server_at_same_endpoint(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        presentations = []
        observe = rehearsal.observe

        def trace(receiver, listener, identity, pin, *, timeout):
            if presentations:
                # The old pin must fail even though the endpoint, SAN and CA are unchanged.
                with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^pin_mismatch$"):
                    observe(receiver, listener, identity, presentations[0][1], timeout=timeout)
            observation = observe(receiver, listener, identity, pin, timeout=timeout)
            presentations.append((listener.getsockname(), pin))
            return observation

        with (contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr),
              patch.object(rehearsal, "observe", trace)):
            self.assertEqual(rehearsal.main(["--timeout-seconds", "4"]), 0)
        self.assertEqual(stderr.getvalue(), "")
        marker, text = stdout.getvalue().split(" ", 1)
        self.assertEqual(marker, "P3_CERTIFICATE_ROTATION_EXPIRY_OK")
        proof = json.loads(text)
        baseline, rotated = proof["baseline"], proof["rotated"]
        endpoint = ("127.0.0.1", proof["port"])
        self.assertEqual(presentations, [(endpoint, baseline["sha256"]), (endpoint, rotated["sha256"])])
        self.assertEqual((baseline["status"], rotated["status"]), ("NEAR", "OK"))
        self.assertNotEqual(baseline["sha256"], rotated["sha256"])
        self.assertLess(baseline["not_after"], rotated["not_after"])

    def test_presented_der_feeds_expiry_without_refreshing_stale_or_mismatched_evidence(self):
        receiver = cert.Receiver(self.ca_pem, self.server, self.old)
        identity = cert.extract_identity(self.old.pfx, self.ca_der, self.old)
        with receiver.listener() as listener:
            observation = rehearsal.observe(receiver, listener, identity, self.server_pin, timeout=4)
        self.assertEqual(observation.der, self.server_der)
        self.assertEqual(rehearsal.evaluate_observation(observation, self.server_pin)[:2], ("OK", 0))
        stale = observation.observed_at + timedelta(hours=24, seconds=1)
        with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^stale_observation$"):
            rehearsal.evaluate_observation(observation, self.server_pin, as_of=stale)
        with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^pin_mismatch$"):
            rehearsal.evaluate_observation(observation, self.new.fingerprint.hex())

    def test_observation_requires_loopback_chain_hostname_and_exact_pin(self):
        identity = cert.extract_identity(self.old.pfx, self.ca_der, self.old)
        receiver = cert.Receiver(self.ca_pem, self.server, self.old)
        untrusted_server = cert.leaf(cert.fixture_ca(), "Other Receiver", server=True)
        untrusted_pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(untrusted_server.pem.decode("ascii"))).hexdigest()
        untrusted_receiver = cert.Receiver(self.ca_pem, untrusted_server, self.old)
        with receiver.listener() as listener:
            with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^pin_mismatch$"):
                rehearsal.observe(receiver, listener, identity, self.new.fingerprint.hex(), timeout=4)
            with patch.object(cert, "SERVER_NAME", "wrong.p3-rotation.invalid"):
                with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^tls_verification_failed$"):
                    rehearsal.observe(receiver, listener, identity, self.server_pin, timeout=4)
            with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^tls_verification_failed$"):
                rehearsal.observe(untrusted_receiver, listener, identity, untrusted_pin, timeout=4)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as out_of_scope:
            with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^observation_failed$"):
                rehearsal.observe(receiver, out_of_scope, identity, self.server_pin, timeout=4)

    def test_observation_never_releases_evidence_without_mtls_acceptance(self):
        receiver = cert.Receiver(self.ca_pem, self.server, self.old)
        not_allowlisted = cert.extract_identity(self.new.pfx, self.ca_der, self.new)
        with receiver.listener() as listener:
            with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^observation_failed$"):
                rehearsal.observe(receiver, listener, NoIdentity(), self.server_pin, timeout=4)
            with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^mtls_not_accepted$"):
                rehearsal.observe(receiver, listener, not_allowlisted, self.server_pin, timeout=4)

    def test_observation_times_out_when_the_tls_peer_withholds_its_verdict(self):
        receiver = cert.Receiver(self.ca_pem, self.server, self.old)
        identity = cert.extract_identity(self.old.pfx, self.ca_der, self.old)
        saw_request = threading.Event()

        def withhold(listener, remaining):
            listener.settimeout(remaining())
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(remaining())
                with receiver.server.wrap_socket(connection, server_side=True) as tls:
                    tls.settimeout(2)
                    if tls.recv(1) == b"P":
                        saw_request.set()
                        tls.recv(1)

        with receiver.listener() as listener, patch.object(receiver, "receive", withhold):
            started = time.monotonic()
            with self.assertRaisesRegex(rehearsal.expiry.InvalidEvidence, "^observation_timeout$"):
                rehearsal.observe(receiver, listener, identity, self.server_pin, timeout=0.5)
            self.assertLess(time.monotonic() - started, 1.5)
        self.assertTrue(saw_request.is_set())

    def test_each_reader_mutation_requires_typed_rbac_denial(self):
        for route, stage, method, response in (
            ("reader_patch", "reader_patch_denial_unconfirmed", "PATCH", (403, forbidden("ForbiddenByFirewall"))),
            ("reader_import", "reader_import_denial_unconfirmed", "POST", (200, {})),
        ):
            with self.subTest(route=route):
                wire = MockWire(self, {route: lambda *_: response})
                self.failure(wire, stage)
                self.assertEqual(wire.events[-1][:2], ("reader", method))
                self.assertEqual(list(wire.versions), [OLD])

    def test_unconfirmed_mutation_is_not_retried_or_exposed(self):
        for route, stage, response, attempts in (
            (f"import_{OLD}", "old_import_unconfirmed", TimeoutError(WRITER_TOKEN), 1),
            (f"import_{NEW}", "new_import_unconfirmed",
             lambda status, result: (status, {**result, "sid": f"https://{HOST}/secrets/{NAME}/{OLD}"}), 2),
            (f"import_{NEW}", "new_import_unconfirmed",
             lambda status, result: (status, {**result, "cer": cert.base64.b64encode(self.old.der).decode()}), 2),
            ("disable", "cert_disable_unconfirmed", TimeoutError(READER_TOKEN), 3),
        ):
            with self.subTest(route=route):
                wire = MockWire(self, {route: response})
                self.failure(wire, stage)
                self.assertEqual(sum(event[0] == "writer" for event in wire.events), attempts)
                self.assertEqual(wire.events[-1][0], "writer")

    def test_explicit_secret_rejects_wrong_key_version_bundle_or_spki(self):
        for field, value in (
            ("kid", f"https://{HOST}/keys/{NAME}/{OLD}"),
            ("value", cert.base64.b64encode(self.old.pfx).decode("ascii")),
        ):
            with self.subTest(field=field):
                wire = MockWire(self, {f"read_{NEW}": lambda status, result: (status, {**result, field: value})})
                self.failure(wire, "canary_read")
                self.assertEqual(wire.events[-1], ("reader", "GET", f"/secrets/{NAME}/{NEW}"))
        wrong_spki = cert.Fixture(self.old.der, self.new.spki, self.old.pfx)
        with self.assertRaises(cert.probe.Failure):
            cert.extract_identity(self.old.pfx, self.ca_der, wrong_spki)

    def test_certificate_disable_cannot_imply_backing_secret_denial(self):
        for kwargs, stage in (
            ({"mirrors": False}, "backing_secret_still_readable"),
            ({"faults": {"disabled_read": lambda *_: (403, forbidden("ForbiddenByRbac"))}},
             "backing_secret_denial_unconfirmed"),
            ({"faults": {"disabled_read": lambda *_: (404, {"error": {"code": "SecretNotFound"}})}},
             "backing_secret_denial_unconfirmed"),
        ):
            with self.subTest(stage=stage):
                wire = MockWire(self, **kwargs)
                self.failure(wire, stage)
                self.assertFalse(wire.enabled[OLD])
                self.assertEqual(wire.events[-2:], [
                    ("writer", "PATCH", f"/certificates/{NAME}/{OLD}"), ("reader", "GET", f"/secrets/{NAME}/{OLD}"),
                ])


class DeadlineTest(unittest.TestCase):
    def test_request_deadline_cannot_extend_guest_turn_deadline(self):
        with self.assertRaises(TimeoutError), cert.probe.wall_deadline(0.05):
            with cert.probe.wall_deadline(cert.probe.REQUEST_TIMEOUT):
                time.sleep(0.2)


if __name__ == "__main__":
    unittest.main()
