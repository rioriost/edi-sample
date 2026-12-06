"""Exercise the private mTLS result boundary with a synthetic Blob reader."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
import shutil
import socket
import ssl
from threading import Event
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import blob_observer_results as results
import observer_result_wire as wire
from observer_result_wire import ResultChannelBinding, ResultClock
from p2_evidence import P2
from private_calibration import close_tls, tls_context
from test_guest_preflight import fixture
from test_inventory import SQL_OBSERVER, b64
from test_private_progress import LOOPBACK, mutual_tls_fixtures
from test_watch import uid, workspace
from watch import Rejected, utc_now, wall_text


@unittest.skipUnless(shutil.which("openssl") and ssl.HAS_TLSv1_3, "requires local OpenSSL TLS 1.3")
class BlobObserverResultsTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = cls.enterClassContext(workspace())
        cls.pins = mutual_tls_fixtures(cls.files, results.WRITER_NAME, results.OBSERVER_NAME)

    def setUp(self):
        self.fixture = value = fixture(current=True)
        value.route["writer"]["ip"] = value.cfg["db_ip"]
        value.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
        self.raw = value.raw()
        self.binding = ResultChannelBinding(P2.digest(self.raw), uid(901), uid(902))
        self.identity = "a" * 64
        self.lease = time.monotonic() + 10
        self.reader = SimpleNamespace(
            plan_sha256=self.binding.plan_sha256, identity_sha256=self.identity,
            invocation_id=self.binding.observer_invocation, lease_deadline=self.lease,
            blob_inventory=AsyncMock(side_effect=self.artifact),
        )
        self.enterContext(patch.object(results, "WRITER_IP", LOOPBACK))
        self.enterContext(patch.object(results, "OBSERVER_IP", LOOPBACK))
        self.enterContext(patch.object(results, "PORT", 0))
        listen = socket.socket.listen

        def capture_port(sock, count):
            listen(sock, count)
            results.PORT = sock.getsockname()[1]

        self.enterContext(patch.object(socket.socket, "listen", capture_port))
        self.pool = self.enterContext(ThreadPoolExecutor(1))

    def artifact(self, orders, *, deadline):
        assert utc_now() < deadline
        at = wall_text(utc_now())
        items, reads = [], []
        for i in range(1, orders + 1):
            body = P2.json_bytes(self.fixture.p2.order(self.fixture.key(i)))
            tag = f'"0x8DE0{i:X}"'
            row = {"name": P2.digest(body), "etag": tag}
            items.append({**row, "size": len(body), "kind": "BlockBlob"})
            reads.append({**row, "if_match": tag, "http_status": 206, "body_b64": b64(body), "at": at})
        return {"before": {"items": list(reversed(items)), "next": None, "at": at},
                "after": {"items": items, "next": None, "at": at}, "reads": reads}

    def tls(self, server):
        own, peer = ("observer", "sender") if server else ("sender", "observer")
        return {"ca": self.files / "ca.pem", "cert": self.files / f"{own}.pem",
                "key": self.files / f"{own}.key", "peer_sha256": self.pins[peer]}

    def invocation(self, server):
        own = self.binding.observer_invocation if server else self.binding.writer_invocation
        return patch.dict(os.environ, {"INVOCATION_ID": own.replace("-", "")})

    def server(self):
        with self.invocation(True):
            return self.enterContext(results.accept_blob_results(
                self.raw, self.fixture.cfg, binding=self.binding, identity_sha256=self.identity, reader=self.reader,
                **self.tls(True),
            ))

    def client(self, **overrides):
        with self.invocation(False):
            return results.BlobResultReads(
                self.raw, self.fixture.cfg, binding=self.binding, lease_deadline=self.lease,
                **({"identity_sha256": self.identity, **self.tls(False)} | overrides),
            )

    async def verify_wire(self, request, *, response):
        def exchange():
            opts = self.tls(False)
            ctx = tls_context(False, opts["ca"], opts["cert"], opts["key"], opts["peer_sha256"])
            clock, end = ResultClock(), utc_now() + timedelta(seconds=2)
            with socket.create_connection((LOOPBACK, results.PORT), timeout=2) as conn:
                with ctx.wrap_socket(conn, server_hostname=results.OBSERVER_NAME, suppress_ragged_eofs=False) as tls:
                    wire.send(tls, clock, end, results.MAX_REQUEST, request, label=results._LABEL)
                    if response:
                        reply = wire.read(tls, clock, end, results.MAX_RESULT, label=results._LABEL)
                        close_tls(tls, clock, end)
                        return reply
        return await asyncio.to_thread(exchange)

    async def test_result_is_exact_for_empty_and_maximum_inventory_without_bodies(self):
        accept = self.server()
        client = self.client()
        for count in (0, results.MAX_ATTEMPTS):
            with self.subTest(count=count):
                served = self.pool.submit(accept)
                result = await client.blob_inventory(count, deadline=utc_now() + timedelta(seconds=2))
                served.result(timeout=2)
                self.assertEqual(result["reads"], [
                    {"name": self.fixture.p2.raw_sha256(self.fixture.key(i)), "etag": f'"0x8DE0{i:X}"'}
                    for i in range(1, count + 1)
                ])
                self.assertEqual(set(result), {"before_at", "after_at", "reads"})

    async def test_wrong_identity_manifest_pin_stops_before_read_or_listen(self):
        original = self.reader.identity_sha256
        self.reader.identity_sha256 = "b" * 64
        with patch.object(socket, "socket") as unopened:
            with self.assertRaisesRegex(Rejected, "^blob-results-reader$"):
                self.server()
            unopened.assert_not_called()
        self.reader.identity_sha256 = original

        accept, client = self.server(), self.client(identity_sha256="b" * 64)
        attempt = self.pool.submit(accept)
        with self.assertRaises(Rejected):
            await client.blob_inventory(0, deadline=utc_now() + timedelta(seconds=2))
        with self.assertRaisesRegex(Rejected, "^blob-results-binding$"):
            attempt.result(timeout=2)
        self.reader.blob_inventory.assert_not_awaited()

    async def test_wrong_peer_leaf_closes_without_reading(self):
        accept, client = self.server(), self.client(peer_sha256="b" * 64)
        attempt = self.pool.submit(accept)
        with self.assertRaisesRegex(Rejected, "^blob-results-client$"):
            await client.blob_inventory(1, deadline=utc_now() + timedelta(seconds=2))
        with self.assertRaises(Rejected):
            attempt.result(timeout=2)
        self.reader.blob_inventory.assert_not_awaited()

    async def test_observer_rejects_mismatched_bytes_instead_of_attesting_digest(self):
        def wrong_body(orders, *, deadline):
            source = self.artifact(orders, deadline=deadline)
            row = source["reads"][0]
            row["body_b64"] = "A" + row["body_b64"][1:]
            return source

        self.reader.blob_inventory.side_effect = wrong_body
        accept, client = self.server(), self.client()
        attempt = self.pool.submit(accept)
        deadline = utc_now() + timedelta(seconds=2)
        with self.assertRaises(Rejected):
            await client.blob_inventory(1, deadline=deadline)
        with self.assertRaisesRegex(Rejected, "^blob-body$"):
            attempt.result(timeout=2)
        with self.assertRaisesRegex(Rejected, "^blob-results-session$"):
            await client.blob_inventory(1, deadline=deadline)

    async def test_replayed_request_cannot_repeat_provider_read(self):
        accept = self.server()
        request = {
            "version": 1, "run_id": self.fixture.run_id, "plan_sha256": self.binding.plan_sha256,
            "identity_sha256": self.identity, "writer_invocation": self.binding.writer_invocation,
            "observer_invocation": self.binding.observer_invocation, "orders": 0, "nonce": str(uuid4()),
            "not_after_utc": wall_text(utc_now() + timedelta(seconds=3)),
        }
        served = self.pool.submit(accept)
        self.assertEqual((await self.verify_wire(request, response=True))["request"], request)
        served.result(timeout=2)
        attempt = self.pool.submit(accept)
        await self.verify_wire(request, response=False)
        with self.assertRaisesRegex(Rejected, "^blob-results-replay$"):
            attempt.result(timeout=2)
        self.assertEqual(self.reader.blob_inventory.await_count, 1)

    async def test_cancelled_writer_cannot_request_another_observation(self):
        admitted, release, finished = Event(), Event(), Event()

        def delayed(orders, *, deadline):
            admitted.set()
            self.assertTrue(release.wait(2))
            return self.artifact(orders, deadline=deadline)

        self.reader.blob_inventory.side_effect = delayed
        accept, client = self.server(), self.client()
        exchange = client._exchange

        def finish_exchange(*args):
            try:
                return exchange(*args)
            finally:
                finished.set()

        served = self.pool.submit(accept)
        deadline = utc_now() + timedelta(seconds=3)
        with patch.object(client, "_exchange", finish_exchange):
            pending = asyncio.create_task(client.blob_inventory(0, deadline=deadline))
            try:
                self.assertTrue(await asyncio.to_thread(admitted.wait, 1))
                pending.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await pending
            finally:
                release.set()
            await asyncio.wait_for(asyncio.wrap_future(served), timeout=2)
            self.assertTrue(await asyncio.to_thread(finished.wait, 1))
        with self.assertRaisesRegex(Rejected, "^blob-results-session$"):
            await client.blob_inventory(0, deadline=deadline)
        self.assertEqual(self.reader.blob_inventory.await_count, 1)
