"""Loopback mutual TLS and custody checks for the separately held partner."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import timedelta
import os
import select
import shutil
import socket
import ssl
import stat
import subprocess
from threading import Event
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from arm_observer import SUBSCRIPTION
import held_partner as partner
from p2_evidence import P2, config_fingerprint
from test_private_progress import mutual_tls_fixtures
from test_watch import Fixture, uid, workspace
from watch import Rejected, utc_now, wall_text


_IP = "127.0.0.1"
_INVOCATION = uid(1100)


@unittest.skipUnless(shutil.which("openssl") and ssl.HAS_TLSv1_3 and os.geteuid() != 0,
                     "requires local OpenSSL TLS 1.3 and a non-root test owner")
class HeldPartnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        files = cls.files = cls.enterClassContext(workspace())
        cls.pins = mutual_tls_fixtures(files, "writer.held.test", "partner.held.test")
        (files / "observer.ext").write_text(
            "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n",
            encoding="ascii",
        )
        subprocess.run(["openssl", "x509", "-req", "-in", "observer.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                        "-set_serial", "3", "-days", "1", "-extfile", "observer.ext", "-out", "observer.pem"],
                       cwd=files, capture_output=True, check=True, timeout=5)

    def setUp(self):
        self.archive = self.enterContext(workspace())
        self.pool = self.enterContext(ThreadPoolExecutor(1))
        self.fixture = Fixture(SUBSCRIPTION)
        self.fixture.cfg.update(db_ip="10.66.0.68", blob_ip="10.66.0.69", bus_ip="10.66.0.70")
        now = utc_now()
        self.fixture.plan.update(
            version=2, config_sha256=config_fingerprint(self.fixture.cfg),
            start_utc=wall_text(now - timedelta(seconds=1)),
            request_by_utc=wall_text(now + timedelta(seconds=20)),
            finish_by_utc=wall_text(now + timedelta(seconds=30)),
            sql_observer={"client_id": uid(1101), "object_id": uid(1102)},
            data_observers={kind: {"client_id": uid(number), "object_id": uid(number + 1)}
                            for kind, number in (("blob", 1103), ("bus", 1105))},
        )
        self.enterContext(patch.dict(os.environ, {"INVOCATION_ID": _INVOCATION.replace("-", "")}))

    def options(self):
        return {
            "invocation_id": _INVOCATION, "uid": os.geteuid(), "writer_uid": os.geteuid() + 1,
            "cgroup": "/system.slice/held-partner-test.service", "lease_deadline": time.monotonic() + 15,
            "archive": self.archive, "ca": self.files / "ca.pem", "cert": self.files / "observer.pem",
            "key": self.files / "observer.key", "writer_leaf_sha256": self.pins["sender"],
        }

    @contextmanager
    def server(self, **overrides):
        with patch.object(partner, "protected_runtime", autospec=True):
            with partner.accept_held_partner(P2.json_bytes(self.fixture.plan), self.fixture.cfg,
                                             **(self.options() | overrides)) as server:
                yield server

    @contextmanager
    def client(self, url, *, cert=True):
        port = urlsplit(url).port
        self.assertEqual(url, f"https://{_IP}:{port}/deliveries")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(self.files / "ca.pem")
        if cert:
            ctx.load_cert_chain(self.files / "sender.pem", self.files / "sender.key")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(3)
            raw.connect((_IP, port))
            with ctx.wrap_socket(raw, server_hostname=_IP) as tls:
                self.assertEqual(tls.version(), "TLSv1.3")
                yield tls

    def request(self, ordinal=1, *, delivery_id=None, route=b"/deliveries", body=None, omit_id=False):
        if body is None:
            order = self.fixture.p2.order(self.fixture.key(ordinal))
            currency = order.pop("currency")
            body = P2.json_bytes({**order, "total_minor": order["quantity"] * order["unit_price_minor"],
                                  "currency": currency})
        delivery_id = delivery_id or uid(1200 + ordinal)
        echo = b"X-EDI-Delivery-ID: " + delivery_id.encode("ascii") + b"\r\n"
        request = (b"POST " + route + b" HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                   + (b"" if omit_id else echo) + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
        return request, b"HTTP/1.1 204 No Content\r\nConnection: close\r\n" + echo + b"\r\n"

    def record(self, ordinal):
        path = self.archive / f"{ordinal:02d}.partner.jsonl"
        self.assertEqual(path.read_bytes(), P2.json_bytes({
            "delivery_id": uid(1200 + ordinal), "sha256": self.fixture.p2.outbox_hash(self.fixture.key(ordinal)),
        }) + b"\n")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
        self.assertEqual(path.stat().st_uid, os.geteuid())

    @staticmethod
    def read_reply(tls):
        response = bytearray()
        while chunk := tls.recv(256):
            response.extend(chunk)
        return bytes(response)

    def rejects(self, url, accept_one, request, reason, *, cert=True, tolerate_tls_close=False):
        running = self.pool.submit(accept_one)
        try:
            with self.client(url, cert=cert) as tls:
                tls.sendall(request)
                self.assertEqual(self.read_reply(tls), b"")
        except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
            if not tolerate_tls_close:
                raise
        with self.assertRaisesRegex(Rejected, f"^{reason}$"):
            running.result(timeout=3)
        with self.assertRaisesRegex(Rejected, "^held-partner-session$"):
            accept_one()

    def test_seals_native_original_before_204_and_uses_next_ordinal(self):
        waiting, proceed = Event(), Event()
        real_seal = partner.seal_record

        def guarded_seal(fd, name, raw):
            if name == "01.partner.jsonl":
                waiting.set()
                if not proceed.wait(2):
                    raise TimeoutError
            real_seal(fd, name, raw)

        with self.server() as (url, accept_one), patch.object(partner, "seal_record", guarded_seal):
            for ordinal in (1, 2):
                request, response = self.request(ordinal)
                running = self.pool.submit(accept_one)
                with self.client(url) as tls:
                    tls.sendall(request)
                    if ordinal == 1:
                        try:
                            self.assertTrue(waiting.wait(2))
                            self.assertEqual(list(self.archive.iterdir()), [])
                            self.assertFalse(select.select([tls], [], [], 0.05)[0])
                        finally:
                            proceed.set()
                    self.assertEqual(self.read_reply(tls), response)
                    self.record(ordinal)
                self.assertIsNone(running.result(timeout=3))

    def test_needs_the_exact_client_leaf_and_standard_client_auth(self):
        for cert, options, reason in (
            (True, {"writer_leaf_sha256": "b" * 64}, "held-partner-peer"),
            (False, {}, "held-partner-exchange"),
        ):
            with self.subTest(cert=cert), self.server(**options) as (url, accept_one):
                self.rejects(url, accept_one, self.request()[0], reason, cert=cert, tolerate_tls_close=True)
                self.assertEqual(list(self.archive.iterdir()), [])

    def test_rejects_wrong_payload_route_and_missing_or_zero_id_without_retry(self):
        for inputs, reason in (
            ({"ordinal": 2}, "held-partner-delivery"),
            ({"body": b"not-json"}, "held-partner-request"),
            ({"route": b"/deliveries?extra"}, "held-partner-request"),
            ({"omit_id": True}, "held-partner-request"),
            ({"delivery_id": uid(0)}, "held-partner-delivery"),
        ):
            with self.subTest(inputs=inputs), self.server() as (url, accept_one):
                self.rejects(url, accept_one, self.request(**inputs)[0], reason)
                self.assertEqual(list(self.archive.iterdir()), [])

    def test_rejects_repeated_id_for_next_payload_and_preserves_original(self):
        with self.server() as (url, accept_one):
            running = self.pool.submit(accept_one)
            request, response = self.request()
            with self.client(url) as tls:
                tls.sendall(request)
                self.assertEqual(self.read_reply(tls), response)
            running.result(timeout=3)
            self.rejects(url, accept_one, self.request(2, delivery_id=uid(1201))[0], "held-partner-delivery")
            self.record(1)
            self.assertFalse((self.archive / "02.partner.jsonl").exists())

    def test_response_io_failure_keeps_durable_unconfirmed_original_and_closes(self):
        sendall = ssl.SSLSocket.sendall

        def fail_response(tls, data, *args):
            if tls.server_side:
                self.record(1)
                raise BrokenPipeError
            return sendall(tls, data, *args)

        with self.server() as (url, accept_one), patch.object(ssl.SSLSocket, "sendall", fail_response):
            self.rejects(url, accept_one, self.request()[0], "held-partner-exchange")
        self.record(1)
        with self.assertRaisesRegex(Rejected, "^held-partner-archive$"), self.server():
            self.fail("opened a new session over retained original evidence")

    def test_archive_replacement_stops_exchange_before_seal(self):
        with self.server() as (url, accept_one):
            moved = self.archive.with_name(self.archive.name + "-moved")
            self.archive.rename(moved)
            self.addCleanup(shutil.rmtree, moved)
            self.archive.mkdir(mode=0o700)
            self.rejects(url, accept_one, self.request()[0], "held-partner-archive")
            self.assertEqual(list(moved.iterdir()), [])
            self.assertEqual(list(self.archive.iterdir()), [])

    def test_lease_bounds_accept_and_wait_timeout_is_terminal(self):
        with self.server(lease_deadline=time.monotonic() + 1) as (_, accept_one):
            with self.assertRaisesRegex(Rejected, "^held-partner-exchange$"):
                accept_one()
            with self.assertRaisesRegex(Rejected, "^held-partner-session$"):
                accept_one()
        self.assertEqual(list(self.archive.iterdir()), [])

    def test_enrollment_before_start_does_not_spend_the_first_sample_window(self):
        start = utc_now() + timedelta(seconds=1.5)
        self.fixture.plan.update(start_utc=wall_text(start), sample_limit_s=1)
        with self.server() as (url, accept_one):
            running = self.pool.submit(accept_one)
            time.sleep(max(0, (start - utc_now()).total_seconds()) + 0.02)
            with self.client(url) as tls:
                tls.sendall(self.request()[0])
                self.assertEqual(self.read_reply(tls), self.request()[1])
            running.result(timeout=3)
        self.record(1)

    def test_real_runtime_and_same_uid_or_invocation_reject_before_listening(self):
        original_uid = os.geteuid()
        with self.assertRaisesRegex(Rejected, "^observer-runtime-uid$"), partner.accept_held_partner(
            P2.json_bytes(self.fixture.plan), self.fixture.cfg, **(self.options() | {"uid": original_uid + 2}),
        ):
            self.fail("opened without the exact Linux service runtime")
        for overrides, reason in (({"writer_uid": original_uid}, "uid"), ({"invocation_id": uid(1107)}, "invocation")):
            with self.assertRaisesRegex(Rejected, f"^held-partner-{reason}$"), self.server(**overrides):
                self.fail("opened with an invalid service binding")


if __name__ == "__main__":
    unittest.main()
