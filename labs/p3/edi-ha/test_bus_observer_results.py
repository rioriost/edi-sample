"""Verify that the Bus result boundary carries evidence, never queue payloads."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
import shutil
import socket
import ssl
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import bus_observer_results as results
import observer_result_wire as wire
from p2_evidence import P2
from test_guest_preflight import fixture
from test_inventory import SQL_OBSERVER, b64
from test_private_progress import LOOPBACK, mutual_tls_fixtures
from test_watch import uid, workspace
from watch import Rejected, utc_now, wall_text


@unittest.skipUnless(shutil.which("openssl") and ssl.HAS_TLSv1_3, "requires local OpenSSL TLS 1.3")
class BusObserverResultsTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = cls.enterClassContext(workspace())
        cls.pins = mutual_tls_fixtures(cls.files, results.WRITER_NAME, results.OBSERVER_NAME)

    def setUp(self):
        self.fixture = value = fixture(current=True)
        value.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
        self.plan = value.raw()
        self.binding = wire.ResultChannelBinding(P2.digest(self.plan), uid(901), uid(902))
        self.identity, self.lease = "c" * 64, time.monotonic() + 10
        self.reader = SimpleNamespace(
            plan_sha256=self.binding.plan_sha256, identity_sha256=self.identity,
            invocation_id=self.binding.observer_invocation, lease_deadline=self.lease,
            provider_peek=AsyncMock(side_effect=self.receipt), closed_peeks=AsyncMock(side_effect=self.empty),
        )
        self.enterContext(patch.multiple(results, WRITER_IP=LOOPBACK, OBSERVER_IP=LOOPBACK, PORT=0))
        listen = socket.socket.listen

        def capture_port(sock, count):
            listen(sock, count)
            results.PORT = sock.getsockname()[1]

        self.enterContext(patch.object(socket.socket, "listen", capture_port))
        self.pool = self.enterContext(ThreadPoolExecutor(1))

    def options(self, server):
        own, peer = ("observer", "sender") if server else ("sender", "observer")
        return dict(binding=self.binding, identity_sha256=self.identity, ca=self.files / "ca.pem",
                    cert=self.files / f"{own}.pem", key=self.files / f"{own}.key", peer_sha256=self.pins[peer])

    def start(self):
        with patch.dict(os.environ, {"INVOCATION_ID": self.binding.observer_invocation.replace("-", "")}):
            accept = self.enterContext(results.accept_bus_results(
                self.plan, self.fixture.cfg, reader=self.reader, **self.options(True),
            ))
        with patch.dict(os.environ, {"INVOCATION_ID": self.binding.writer_invocation.replace("-", "")}):
            client = results.BusResultReads(self.plan, self.fixture.cfg, lease_deadline=self.lease, **self.options(False))
        return accept, client

    def receipt(self, ordinal, *, deadline):
        now = utc_now()
        self.assertLess(now, deadline)
        name, body = self.fixture.p2.broker_event(self.fixture.key(ordinal))
        return {"message_id": name, "sequence": 65, "body_b64": b64(body), "body_type": "DATA",
                "enqueued_at": wall_text(now), "peeked_at": wall_text(now)}

    def empty(self, *, deadline):
        now = utc_now()
        self.assertLess(now, deadline)
        return {"at": wall_text(now), "peek": {"active": [], "dead_letter": []}}

    async def drive(self, accept, callback, *args):
        served = self.pool.submit(accept)
        result = await callback(*args, deadline=utc_now() + timedelta(seconds=2))
        await asyncio.wait_for(asyncio.wrap_future(served), timeout=2)
        return result

    async def test_result_wire_contains_only_checked_digest_and_queue_status(self):
        accept, client = self.start()
        with patch.object(wire, "send", wraps=wire.send) as sent:
            row = await self.drive(accept, client.provider_peek, 1)
            queue = await self.drive(accept, client.closed_peeks)
        body = self.fixture.p2.broker_event(self.fixture.key(1))[1]
        self.assertEqual(row["body_b64"], b64(body))
        self.assertEqual(row["body_type"], "DATA")
        self.assertEqual(row["sequence"], 65)
        replies = [call.args[4]["observation"] for call in sent.call_args_list if "observation" in call.args[4]]
        self.assertEqual(replies, [{"message_id": row["message_id"], "sequence": row["sequence"],
                                   "sha256": P2.digest(body), "enqueued_at": row["enqueued_at"],
                                   "peeked_at": row["peeked_at"]}, queue])
        self.assertEqual(queue["peek"], {"active": [], "dead_letter": []})
        self.reader.provider_peek.assert_awaited_once()
        self.reader.closed_peeks.assert_awaited_once()

    async def test_wrong_provider_bytes_and_nonempty_dlq_fail_before_result(self):
        for operation, reason in (("body", "provider-body"), ("dlq", "bus-results-queue")):
            with self.subTest(operation=operation):
                if operation == "body":
                    async def wrong(ordinal, *, deadline):
                        return {**self.receipt(ordinal, deadline=deadline), "body_b64": b64(b"wrong fixture")}
                    self.reader.provider_peek.side_effect = wrong
                else:
                    async def nonempty(*, deadline):
                        return {**self.empty(deadline=deadline), "peek": {"active": [], "dead_letter": [1]}}
                    self.reader.closed_peeks.side_effect = nonempty
                results.PORT = 0
                accept, client = self.start()
                served = self.pool.submit(accept)
                end = utc_now() + timedelta(seconds=2)
                with self.assertRaises(Rejected):
                    if operation == "body":
                        await client.provider_peek(1, deadline=end)
                    else:
                        await client.closed_peeks(deadline=end)
                with self.assertRaisesRegex(Rejected, f"^{reason}$"):
                    await asyncio.wait_for(asyncio.wrap_future(served), timeout=2)
