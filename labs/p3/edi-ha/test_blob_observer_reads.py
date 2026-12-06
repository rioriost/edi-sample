"""Verify the observer cannot reuse a writer identity or exceed its grant window."""

from contextlib import ExitStack
from datetime import timedelta
import os
import time
import unittest
from unittest.mock import AsyncMock, patch

import blob_observer_reads as observer
import data_observer_access
from p2_evidence import P2
from test_guest_preflight import TENANT, fixture, imds_reply
from test_watch import uid
from watch import Rejected, utc_now


class BlobObserverReadsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.runtime = stack.enter_context(patch.object(data_observer_access, "protected_runtime"))
        self.sdk = stack.enter_context(patch.object(observer, "_BoundBlobSdk"))
        self.reads = stack.enter_context(patch.object(observer, "AzureReads"))
        self.reads.return_value.blob_inventory = AsyncMock(return_value={"reads": []})
        self.value = fixture(current=True)
        self.value.plan.update(version=2, sql_observer={"client_id": uid(700), "object_id": uid(701)})
        self.raw = self.value.raw()
        self.invocation, self.client, self.object = uid(600), uid(601), uid(602)
        stack.enter_context(patch.dict(os.environ, {"INVOCATION_ID": self.invocation.replace("-", "")}))
        self.identity = {"version": 1, "plan_sha256": P2.digest(self.raw), "tenant_id": TENANT,
                         "client_id": self.client, "object_id": self.object}
        self.lease = time.monotonic() + 10
        self.deadline = utc_now() + timedelta(seconds=15)
        self.acquire = AsyncMock(return_value=self.grant())

    def grant(self, *, client=None, overrides=None):
        return imds_reply(client or self.client, self.object, observer.BLOB,
                          int(time.time()), overrides)["access_token"]

    def reader(self, identity=None, **options):
        identity = P2.json_bytes(self.identity if identity is None else identity)
        return observer.BlobObserverReads(self.raw, self.value.cfg, identity, **({
            "identity_sha256": P2.digest(identity), "invocation_id": self.invocation, "lease_deadline": self.lease,
            "uid": 61744, "cgroup": "/system.slice/edi-held-blob-observer.service", "acquire_token": self.acquire,
        } | options))

    async def test_only_a_distinct_bound_grant_valid_past_the_effective_deadline_reaches_sdk(self):
        reader = self.reader()
        self.acquire.assert_not_awaited()
        self.assertEqual(await reader.blob_inventory(0, deadline=self.deadline), {"reads": []})
        request, = self.acquire.await_args.args
        self.assertEqual((request.plan_sha256, request.invocation_id, request.client_id, request.object_id,
                          request.audience),
                         (P2.digest(self.raw), self.invocation, self.client, self.object, observer.BLOB))
        self.assertAlmostEqual(request.deadline_monotonic, self.lease, places=6)
        credential, = self.sdk.call_args.args
        self.assertEqual(credential._token, self.acquire.return_value)
        self.assertLess(self.reads.return_value.blob_inventory.await_args.kwargs["deadline"], self.deadline)
        self.assertEqual(self.runtime.call_args_list[0].kwargs, {"seal": True})

    async def test_wrong_observer_or_short_grant_never_reaches_a_client(self):
        reader = self.reader()
        for token in (
            self.grant(client=self.value.cfg["raw_reader_client_id"]),
            self.grant(overrides={"exp": int(time.time()) + 2}),
            self.grant(overrides={"aud": P2.DB_RESOURCE}),
        ):
            self.acquire.return_value = token
            with self.assertRaisesRegex(Rejected, "^blob-observer-credential$"):
                await reader.blob_inventory(1, deadline=self.deadline)
        self.sdk.assert_not_called()
        self.reads.assert_not_called()

    async def test_bad_manifest_invocation_or_selector_requests_no_token(self):
        for invalid in (
            {"client_id": self.value.cfg["raw_reader_client_id"]},
            {"object_id": self.value.plan["sql_observer"]["object_id"]},
            {"plan_sha256": "0" * 64},
        ):
            with self.assertRaisesRegex(Rejected, "^blob-observer-identity$"):
                self.reader(self.identity | invalid)
        reader = self.reader()
        with patch.dict(os.environ, {"INVOCATION_ID": uid(603).replace("-", "")}):
            with self.assertRaisesRegex(Rejected, "^blob-observer-binding$"):
                await reader.blob_inventory(1, deadline=self.deadline)
        with self.assertRaisesRegex(Rejected, "^blob-observer-selector$"):
            await reader.blob_inventory(True, deadline=self.deadline)
        with self.assertRaisesRegex(Rejected, "^blob-observer-deadline$"):
            await reader.blob_inventory(1, deadline=utc_now() - timedelta(seconds=1))
        self.acquire.assert_not_awaited()
