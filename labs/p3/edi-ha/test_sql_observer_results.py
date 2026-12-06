"""Use real mutual TLS on loopback; SQL results and all credentials are fixtures."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import os
import shutil
import socket
import ssl
from threading import Event
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from p2_evidence import P2
from private_calibration import tls_context
import sql_observer_results as results
from test_guest_preflight import fixture
from test_inventory import Bundle, SQL_OBSERVER, fill_sql_tables
from test_private_progress import LOOPBACK, mutual_tls_fixtures
from test_watch import uid, workspace
from watch import Rejected, utc_now, wall_text


@unittest.skipUnless(shutil.which("openssl") and ssl.HAS_TLSv1_3, "requires local OpenSSL TLS 1.3")
class SqlObserverResultsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = cls.enterClassContext(workspace())
        cls.pins = mutual_tls_fixtures(cls.files, results.WRITER_NAME, results.OBSERVER_NAME)

    def setUp(self):
        self.fixture = value = fixture(current=True)
        value.route["writer"]["ip"] = value.cfg["db_ip"]
        value.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
        self.empty = Bundle(value, "ready").artifacts["sql"]
        self.complete = deepcopy(self.empty)
        for i in range(1, results.MAX_ATTEMPTS + 1):
            entry = value.ack(i)
            fill_sql_tables(self.complete["result"]["tables"], value.p2.role, entry["key"], entry["sql"])
        self.raw = value.raw()
        self.binding = results.ResultChannelBinding(P2.digest(self.raw), uid(901), uid(902))
        self.lease = time.monotonic() + 10
        self.reader = SimpleNamespace(
            plan_sha256=self.binding.plan_sha256, invocation_id=self.binding.observer_invocation,
            lease_deadline=self.lease, observe=Mock(side_effect=lambda count, **_: (
                self.complete if count else self.empty, {},
            )),
        )
        self.ready = Event()
        self.enterContext(patch.object(results, "WRITER_IP", LOOPBACK))
        self.enterContext(patch.object(results, "OBSERVER_IP", LOOPBACK))
        self.enterContext(patch.object(results, "PORT", 0))
        listen = socket.socket.listen

        def capture_port(sock, count):
            listen(sock, count)
            results.PORT = sock.getsockname()[1]
            self.ready.set()

        self.enterContext(patch.object(socket.socket, "listen", capture_port))

    def tls(self, server, pin=None):
        role, peer = ("observer", "sender") if server else ("sender", "observer")
        return {"ca": self.files / "ca.pem", "cert": self.files / f"{role}.pem",
                "key": self.files / f"{role}.key", "peer_sha256": pin or self.pins[peer]}

    def invocation(self, server):
        own = self.binding.observer_invocation if server else self.binding.writer_invocation
        return patch.dict(os.environ, {"INVOCATION_ID": own.replace("-", "")})

    def start_server(self, reader=None):
        with self.invocation(True):
            return self.enterContext(results.accept_sql_results(
                self.raw, self.fixture.cfg, binding=self.binding, reader=reader or self.reader, **self.tls(True),
            ))

    def client(self, *, pin=None, **options):
        with self.invocation(False):
            return results.SqlResultReads(self.raw, self.fixture.cfg, **self.tls(False, pin),
                                          **({"binding": self.binding, "lease_deadline": self.lease} | options))

    def observe(self, client, count=0, **options):
        return client.observe(count, **({
            "current": None if count else (self.fixture.key(1), "absent"),
            "deadline": time.monotonic() + 2,
        } | options))

    def request(self, **overrides):
        return {
            "version": 1, "run_id": self.fixture.run_id, "plan_sha256": self.binding.plan_sha256,
            "writer_invocation": self.binding.writer_invocation,
            "observer_invocation": self.binding.observer_invocation, "nonce": str(uuid4()), "orders": 0,
            "state": "absent", "not_after_utc": wall_text(utc_now() + timedelta(seconds=3)), **overrides,
        }

    def wire_request(self, request, *, response=False):
        ctx = tls_context(False, self.files / "ca.pem", self.files / "sender.pem",
                          self.files / "sender.key", self.pins["observer"])
        clock, end = results._Clock(), utc_now() + timedelta(seconds=2)
        with socket.create_connection((LOOPBACK, results.PORT), timeout=2) as conn:
            with ctx.wrap_socket(conn, server_hostname=results.OBSERVER_NAME, suppress_ragged_eofs=False) as tls:
                results._send(tls, clock, end, results.MAX_REQUEST, request)
                if response:
                    reply = results._read(tls, clock, end, results.MAX_INPUT)
                    self.assertEqual(tls.recv(1), b"")
                    results.close_tls(tls, clock, end)
                    return reply

    def test_exact_absent_pending_applied_and_maximum_completed_observations(self):
        prefix = []
        key = self.fixture.key(1)
        for state in ("pending", "applied"):
            artifact = deepcopy(self.empty)
            fill_sql_tables(artifact["result"]["tables"], self.fixture.p2.role, key,
                            self.fixture.snapshot(key, state=state))
            prefix.append((1, (key, state), artifact))
        cases = [(0, (key, "absent"), self.empty), *prefix, (results.MAX_ATTEMPTS, None, self.complete)]
        self.reader.observe.side_effect = [(artifact, {}) for _, _, artifact in cases]
        accept = self.start_server()
        client = self.client()
        with ThreadPoolExecutor(1) as pool:
            for count, current, artifact in cases:
                with self.subTest(count=count, current=current):
                    accepted = pool.submit(accept)
                    returned, rows = self.observe(client, count, current=current)
                    accepted.result(timeout=2)
                    self.assertEqual(returned, artifact)
                    self.assertEqual(list(rows), [self.fixture.key(i) for i in range(1, count + 1)])
        self.assertEqual([(call.args[0], call.kwargs["current"]) for call in self.reader.observe.call_args_list],
                         [(count, current) for count, current, _ in cases])

    def test_wrong_leaf_pin_closes_client_without_contacting_sql(self):
        accept = self.start_server()
        client = self.client(pin="f" * 64)
        with ThreadPoolExecutor(1) as pool:
            accepted = pool.submit(accept)
            with self.assertRaisesRegex(Rejected, "^sql-results-client$"):
                self.observe(client)
            with self.assertRaises(Rejected):
                accepted.result(timeout=2)
        self.reader.observe.assert_not_called()
        with self.assertRaisesRegex(Rejected, "^sql-results-session$"):
            self.observe(client)

    def test_replayed_request_cannot_repeat_an_observation(self):
        accept = self.start_server()
        request = self.request()
        with ThreadPoolExecutor(1) as pool:
            accepted = pool.submit(accept)
            self.assertEqual(self.wire_request(request, response=True)["request"], request)
            accepted.result(timeout=2)
            rejected = pool.submit(accept)
            self.wire_request(request)
            with self.assertRaisesRegex(Rejected, "^sql-results-replay$"):
                rejected.result(timeout=2)
        self.assertEqual(self.reader.observe.call_count, 1)
        with self.assertRaisesRegex(Rejected, "^sql-results-session$"):
            accept()

    def test_wrong_invocation_request_never_reaches_observer(self):
        accept = self.start_server()
        with ThreadPoolExecutor(1) as pool:
            rejected = pool.submit(accept)
            self.wire_request(self.request(writer_invocation=uid(999)))
            with self.assertRaisesRegex(Rejected, "^sql-results-binding$"):
                rejected.result(timeout=2)
        self.reader.observe.assert_not_called()

    def test_wrong_reader_plan_rejects_before_socket_creation(self):
        self.reader.plan_sha256 = "f" * 64
        with patch.object(socket, "socket") as unopened:
            with self.assertRaisesRegex(Rejected, "^sql-results-reader$"):
                self.start_server()
            with self.assertRaisesRegex(Rejected, "^sql-results-plan-pin$"):
                self.client(binding=replace(self.binding, plan_sha256="e" * 64))
            unopened.assert_not_called()

    def test_late_sql_is_not_accepted_under_writer_deadline(self):
        admitted, release = Event(), Event()

        def late(count, *, current, deadline):
            admitted.set()
            if not release.wait(3):
                raise AssertionError("late reader was not released")
            return self.empty, {}

        self.reader.observe.side_effect = late
        accept = self.start_server()
        client = self.client()
        with ThreadPoolExecutor(2) as pool:
            server = pool.submit(accept)
            writer = pool.submit(self.observe, client, deadline=time.monotonic() + 1)
            try:
                self.assertTrue(admitted.wait(1))
                with self.assertRaises(Rejected):
                    writer.result(timeout=2)
            finally:
                release.set()
            with self.assertRaisesRegex(Rejected, "^sql-results-server$"):
                server.result(timeout=2)

    def test_authenticated_malformed_oversized_and_stale_results_are_rejected(self):
        options = self.tls(True)
        ctx = tls_context(True, options["ca"], options["cert"], options["key"], options["peer_sha256"])

        def serve(listener, label):
            clock, end = results._Clock(), utc_now() + timedelta(seconds=2)
            conn, _ = listener.accept()
            with conn, ctx.wrap_socket(conn, server_side=True) as tls:
                request = results._read(tls, clock, end, results.MAX_REQUEST)
                if label == "oversized":
                    tls.sendall((results.MAX_INPUT + 1).to_bytes(4, "big"))
                elif label == "duplicate":
                    raw = b'{"request":null,"request":null,"observation":null}'
                    tls.sendall(len(raw).to_bytes(4, "big") + raw)
                elif label == "stale":
                    results._send(tls, clock, end, results.MAX_INPUT, {
                        "request": {**request, "nonce": uid(999)}, "observation": self.empty,
                    })
                elif label == "extra-field":
                    results._send(tls, clock, end, results.MAX_INPUT, {
                        "request": request, "observation": {**self.empty, "payload": "must-not-be-accepted"},
                    })
                else:
                    results._send(tls, clock, end, results.MAX_INPUT, {
                        "request": request, "observation": self.empty,
                    })

        for label, reason in (("oversized", "sql-results-frame"), ("duplicate", "sql-results-client"),
                              ("stale", "sql-results-binding"), ("extra-field", "fields"),
                              ("no-tls-close", "sql-results-client")):
            with self.subTest(label=label), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind((LOOPBACK, 0))
                listener.listen(1)
                listener.settimeout(3)
                with ThreadPoolExecutor(1) as pool:
                    future = pool.submit(serve, listener, label)
                    with self.assertRaisesRegex(Rejected, f"^{reason}$"):
                        self.observe(self.client())
                    future.result(timeout=2)


if __name__ == "__main__":
    unittest.main()
