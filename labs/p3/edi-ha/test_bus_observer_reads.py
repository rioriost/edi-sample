"""Verify that the bus observer can only use its separate, deadline-bound grant."""

from datetime import timedelta
import os
import time
import unittest
from unittest.mock import AsyncMock, patch

import bus_observer_reads as observer
import data_observer_access
from p2_evidence import P2
from test_guest_preflight import TENANT, fixture, imds_reply
from test_watch import uid
from watch import Rejected, utc_now


class BusObserverReadsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.value = fixture(current=True)
        self.value.plan.update(version=2, sql_observer={"client_id": uid(700), "object_id": uid(701)})
        self.raw = self.value.raw()
        self.invocation, self.client, self.object = uid(600), uid(601), uid(602)
        self.enterContext(patch.dict(os.environ, {"INVOCATION_ID": self.invocation.replace("-", "")}))
        self.runtime = self.enterContext(patch.object(data_observer_access, "protected_runtime"))
        self.sdk = self.enterContext(patch.object(observer, "_BusPeek"))
        self.sdk.return_value.closed_peeks = AsyncMock(return_value={"peek": {"active": [], "dead_letter": []}})
        self.identity = {"version": 1, "plan_sha256": P2.digest(self.raw), "tenant_id": TENANT,
                         "client_id": self.client, "object_id": self.object}
        self.blob = {**self.identity, "client_id": uid(604), "object_id": uid(605)}
        self.lease = time.monotonic() + 10
        self.deadline = utc_now() + timedelta(seconds=15)
        self.acquire = AsyncMock(return_value=self.grant())

    def grant(self, *, principal=None, audience=observer.BUS):
        return imds_reply(self.client, principal or self.object, audience, int(time.time()))["access_token"]

    def reader(self, blob=None, identity=None):
        raw = P2.json_bytes(self.identity if identity is None else identity)
        blob_raw = P2.json_bytes(self.blob if blob is None else blob)
        return observer.BusObserverReads(
            self.raw, self.value.cfg, raw, identity_sha256=P2.digest(raw),
            blob_identity_raw=blob_raw, blob_identity_sha256=P2.digest(blob_raw),
            invocation_id=self.invocation, lease_deadline=self.lease,
            uid=61745, cgroup="/system.slice/edi-held-bus-observer.service", acquire_token=self.acquire,
        )

    async def test_no_grant_for_same_observer_writer_or_plan(self):
        for blob, identity, reason in (
            (self.blob | {"object_id": self.object}, self.identity, "bus-observer-identity"),
            (self.blob | {"tenant_id": uid(999)}, self.identity, "bus-observer-blob-tenant"),
            (self.blob, self.identity | {"plan_sha256": "0" * 64}, "bus-observer-identity"),
            (self.blob, self.identity | {"client_id": self.value.cfg["receiver_client_id"]}, "bus-observer-identity"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(Rejected, f"^{reason}$"):
                self.reader(blob=blob, identity=identity)
        reader = self.reader()
        with self.assertRaisesRegex(Rejected, "^bus-observer-selector$"):
            await reader.provider_peek(True, deadline=self.deadline)
        self.acquire.assert_not_awaited()

    async def test_only_exact_service_bus_grant_reaches_provider(self):
        try:
            import azure.servicebus
        except ImportError:
            self.skipTest("requires the pinned Service Bus SDK")
        if azure.servicebus.__version__ != observer._SDK_VERSION:
            self.skipTest("requires the pinned Service Bus SDK")
        reader = self.reader()
        for credential in (self.grant(principal=self.blob["object_id"]), self.grant(audience=P2.DB_RESOURCE)):
            self.acquire.return_value = credential
            with self.assertRaisesRegex(Rejected, "^bus-observer-credential$"):
                await reader.closed_peeks(deadline=self.deadline)
        self.sdk.assert_not_called()
        self.acquire.return_value = self.grant()
        await reader.closed_peeks(deadline=self.deadline)
        request, = self.acquire.await_args.args
        self.assertEqual((request.client_id, request.object_id, request.identity_sha256, request.audience),
                         (self.client, self.object, reader.identity_sha256, observer.BUS))
        scoped = self.sdk.call_args.args[-1]
        with self.assertRaisesRegex(Rejected, "^bus-observer-credential$"):
            await scoped.get_token("https://storage.azure.com/.default")
        self.assertEqual((await scoped.get_token("https://servicebus.azure.net//.default")).token,
                         self.acquire.return_value)
