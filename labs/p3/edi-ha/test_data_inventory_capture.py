"""Verify local scoped v2 capture without a cloud client or writer credentials."""

import asyncio
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import os
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from azure_reads import COUNTERS
from blob_observer_reads import BlobObserverReads
from bus_observer_reads import BusObserverReads
from bus_observer_results import _observe as bus_result_observe
from data_inventory_capture import BlobInventoryCapture, BusInventoryCapture
from data_observer_access import DataObserverTokenRequest
from guest_preflight import BLOB, BUS
import inventory
import inventory_custody
from inventory_source import encode_source
from observer_result_wire import ResultClock
from p2_evidence import P2
from test_guest_preflight import TENANT, fixture
from test_inventory import Bundle, DATA_OBSERVERS, SQL_OBSERVER, b64
from test_watch import sealed, uid, workspace
from watch import Rejected, decode, evidence_directory, load_sealed, plan_for, utc_now, wall_text


class DataInventoryCaptureTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.value = fixture(current=True)
        self.value.plan.update(version=2, sql_observer=SQL_OBSERVER.copy(), data_observers=deepcopy(DATA_OBSERVERS))
        self.raw, self.cfg = self.value.raw(), self.value.cfg
        self.lease = time.monotonic() + 10
        self.opened, self.deadline = utc_now(), utc_now() + timedelta(seconds=5)
        self.work = self.enterContext(workspace())
        archive = self.work / "observer-archive"
        archive.mkdir(mode=0o700)
        self.archive, self.fd = archive, self.enterContext(evidence_directory(archive))
        self.enterContext(patch("data_observer_access.protected_runtime"))
        self.identity = {
            who: P2.json_bytes({"version": 1, "plan_sha256": P2.digest(self.raw), "tenant_id": TENANT, **ids})
            for who, ids in DATA_OBSERVERS.items()
        }
        self.acquire = AsyncMock(side_effect=AssertionError("unexpected grant"))
        self.blob, self.blob_approval = self.reader("blob")
        self.bus, self.bus_approval = self.reader("bus")
        self.blob.blob_inventory = AsyncMock(side_effect=self.blobs)
        self.bus.provider_peek = AsyncMock(side_effect=self.provider_row)
        self.bus.closed_peeks = AsyncMock(side_effect=self.empty_peek)

    def reader(self, who):
        blob = who == "blob"
        cls, audience, invocation = (BlobObserverReads, BLOB, uid(601)) if blob else (BusObserverReads, BUS, uid(602))
        raw = self.identity[who]
        pin = P2.digest(raw)
        kwargs = {} if blob else {"blob_identity_raw": self.identity["blob"],
                                  "blob_identity_sha256": P2.digest(self.identity["blob"])}
        with patch.dict(os.environ, {"INVOCATION_ID": invocation.replace("-", "")}):
            reader = cls(self.raw, self.cfg, raw, identity_sha256=pin, invocation_id=invocation,
                         lease_deadline=self.lease, uid=61744, cgroup="/system.slice/edi-held-observer.service",
                         acquire_token=self.acquire, **kwargs)
        approval = DataObserverTokenRequest(self.value.run_id, P2.digest(self.raw), pin, invocation, TENANT,
                                            **DATA_OBSERVERS[who], deadline_monotonic=self.lease, audience=audience)
        return reader, approval

    def bus_capture(self):
        return BusInventoryCapture(self.raw, self.cfg, self.bus, approved=self.bus_approval, archive_fd=self.fd)

    def blobs(self, orders, *, deadline):
        rows, reads = [], []
        first = wall_text(utc_now())
        for i in range(1, orders + 1):
            body = P2.json_bytes(self.value.p2.order(self.value.key(i)))
            entry = {"name": P2.digest(body), "etag": f'"0xAB{i}"'}
            rows.append({**entry, "size": len(body), "kind": "BlockBlob"})
            reads.append({**entry, "if_match": entry["etag"], "http_status": 206,
                          "at": wall_text(utc_now()), "body_b64": b64(body)})
        return {"before": {"at": first, "next": None, "items": rows}, "reads": reads,
                "after": {"at": wall_text(utc_now()), "next": None, "items": list(reversed(rows))}}

    def provider_row(self, ordinal, *, deadline):
        name, body = self.value.p2.broker_event(self.value.key(ordinal))
        return {"message_id": name, "sequence": ordinal + 50, "body_type": "DATA", "body_b64": b64(body),
                "enqueued_at": wall_text(self.opened), "peeked_at": wall_text(utc_now())}

    def empty_peek(self, *, deadline):
        return {"at": wall_text(utc_now()), "peek": {"active": [], "dead_letter": []}}

    def arm_get(self, url, *, deadline, counts=None, at=None):
        rid = url.removeprefix("https://management.azure.com").split("?")[0]
        return P2.json_bytes({"method": "GET", "url": url, "http_status": 200, "at": wall_text(at or utc_now()),
                              "body": {"id": rid, "name": "outbox-a", "type": "Microsoft.ServiceBus/namespaces/queues",
                                       "properties": {"status": "Active",
                                                      "countDetails": counts or dict.fromkeys(COUNTERS.values(), 0)}}})

    async def test_ready_and_final_captures_feed_custody_and_reconciliation(self):
        bus, arm = self.bus_capture(), AsyncMock(side_effect=self.arm_get)
        blob = BlobInventoryCapture(self.raw, self.cfg, self.blob, approved=self.blob_approval)
        _, _, writer = plan_for(self.raw, self.cfg)
        for phase, orders in (("ready", 0), ("final", 3)):
            with self.subTest(phase=phase):
                for ordinal in range(1, orders + 1):
                    observed = await bus.provider_peek(ordinal, deadline=self.deadline)
                    self.assertEqual(load_sealed(self.archive / f"provider-{ordinal:04}.json"), P2.json_bytes(observed))
                opened = utc_now()
                captures = {
                    "blob": await blob.capture(orders, opened=opened, deadline=self.deadline),
                    "provider": await bus.provider_inventory(orders, opened=opened, deadline=self.deadline),
                    "queue": await bus.queue_inventory(opened=opened, deadline=self.deadline,
                                                       arm_observer_id=uid(603), observe_arm=arm),
                }
                bundle = Bundle(self.value, phase)
                bundle.metadata["fence"].update({"from": wall_text(opened), "to": wall_text(utc_now())})
                bundle.artifacts["sql"]["writer"] = writer
                scopes = inventory.scopes(self.cfg, writer, self.value.run_id, sql_observer=SQL_OBSERVER,
                                          data_observers=DATA_OBSERVERS)
                for kind, source in bundle.metadata["sources"].items():
                    source.update(scope=scopes[kind], captured_at=wall_text(opened))
                inputs = self.work / f"{phase}-sources"
                inputs.mkdir(mode=0o700)
                fence = bundle.metadata["fence"]
                plan_pin = P2.digest(self.raw)
                pins = {}
                for kind, artifact in bundle.artifacts.items():
                    if kind in captures:
                        raw = captures[kind].envelope(phase=phase, fence_epoch=fence["epoch"])
                    else:
                        payload = artifact if isinstance(artifact, bytes) else P2.json_bytes(artifact)
                        meta = {**bundle.metadata["sources"][kind], "sha256": P2.digest(payload)}
                        raw = encode_source(plan_sha256=plan_pin, phase=phase, fence_epoch=fence["epoch"],
                                            kind=kind, source=meta, artifact=payload)
                    sealed(inputs / f"{kind}.source.json", raw)
                    pins[kind] = P2.digest(raw)
                custody = P2.json_bytes({"version": 1, "plan_sha256": plan_pin, "phase": phase,
                                         "fence": fence, "source_sha256": pins})
                output = self.work / phase
                result = inventory_custody.publish(self.raw, self.cfg, custody, P2.digest(custody), inputs, output)
                self.assertEqual(result["type"], phase)
                self.assertEqual(len(result["data"]["inventory"]["broker"]), orders)
                self.assertEqual(result["provenance"]["sources"]["queue"]["scope"]["peek_identity"],
                                 DATA_OBSERVERS["bus"])
                self.assertEqual(result["provenance"]["sources"]["provider"]["observer_id"], uid(602))
                with evidence_directory(output / "verified") as fd:
                    self.assertEqual(inventory.produce(self.raw, self.cfg, fd,
                                                       result["provenance"]["manifest_sha256"]), result)
        self.assertEqual(arm.await_count, 4)
        self.assertEqual(self.bus.closed_peeks.await_count, 4)
        self.acquire.assert_not_awaited()

    async def test_bus_result_projects_digest_after_original_has_been_sealed(self):
        bus = self.bus_capture()
        clock = ResultClock()
        scope = SimpleNamespace(p2=self.value.p2, request={"run_id": self.value.run_id},
                                start=plan_for(self.raw, self.cfg)[1][0])
        summary = await asyncio.to_thread(bus_result_observe, bus, scope, 1, self.opened, self.deadline, clock)
        raw_archived = load_sealed(self.archive / "provider-0001.json")
        self.assertNotIn("body_b64", summary)
        self.assertEqual(decode(raw_archived)["body_b64"], b64(self.value.p2.broker_event(self.value.key(1))[1]))
        self.assertEqual(summary["sequence"], decode(raw_archived)["sequence"])
        self.assertEqual(summary["sha256"], P2.digest(self.value.p2.broker_event(self.value.key(1))[1]))

    async def test_writer_receipt_adapter_wrong_approval_and_unscoped_plan_read_nothing(self):
        for reader, approval in (
            (SimpleNamespace(provider_peek=self.bus.provider_peek), self.bus_approval),
            (self.bus, replace(self.bus_approval, invocation_id=uid(604))),
            (self.bus, replace(self.bus_approval, identity_sha256="b" * 64)),
            (self.bus, self.blob_approval),
        ):
            with self.subTest(approval=approval), self.assertRaisesRegex(Rejected, "^capture-observer$"):
                BusInventoryCapture(self.raw, self.cfg, reader, approved=approval, archive_fd=self.fd)
        for old in ({"version": 1}, {"version": 2, "sql_observer": SQL_OBSERVER}):
            old_plan = {k: v for k, v in self.value.plan.items() if k not in ("data_observers", "sql_observer")} | old
            with self.subTest(old=old), self.assertRaisesRegex(Rejected, "^capture-plan$"):
                BlobInventoryCapture(P2.json_bytes(old_plan), self.cfg, self.blob, approved=self.blob_approval)
        self.bus.provider_peek.assert_not_awaited()
        self.blob.blob_inventory.assert_not_awaited()

    async def test_archive_rejects_repeated_or_missing_rows_and_valid_but_changed_bytes(self):
        bus = self.bus_capture()
        with self.assertRaisesRegex(Rejected, "^capture-provider-sequence$"):
            await bus.provider_peek(2, deadline=self.deadline)
        row = await bus.provider_peek(1, deadline=self.deadline)
        with self.assertRaisesRegex(Rejected, "^capture-provider-sequence$"):
            await bus.provider_peek(1, deadline=self.deadline)
        self.bus.provider_peek.assert_awaited_once()
        with self.assertRaisesRegex(Rejected, "^capture-archive$"):
            await bus.provider_inventory(0, opened=self.opened, deadline=self.deadline)
        path = self.archive / "provider-0001.json"
        path.chmod(0o600)
        path.write_bytes(P2.json_bytes({**row, "sequence": row["sequence"] + 1}))
        path.chmod(0o400)
        with self.assertRaisesRegex(Rejected, "^capture-archive$"):
            await bus.provider_inventory(1, opened=self.opened, deadline=self.deadline)

    async def test_provider_archive_never_replaces_an_existing_record(self):
        bus = self.bus_capture()
        path = self.archive / "provider-0001.json"
        path.write_bytes(b"occupied")
        path.chmod(0o400)
        with self.assertRaisesRegex(Rejected, "^capture-read$"):
            await bus.provider_peek(1, deadline=self.deadline)
        self.assertEqual(list(self.archive.iterdir()), [path])
        self.assertEqual(load_sealed(path), b"occupied")
        with self.assertRaisesRegex(Rejected, "^capture-provider-sequence$"):
            await bus.provider_peek(1, deadline=self.deadline)

    async def test_provider_timeout_never_emits_an_artifact_or_retries(self):
        attempted = asyncio.Event()

        async def stalled(*args, **kwargs):
            attempted.set()
            await asyncio.Event().wait()

        bus = self.bus_capture()
        self.bus.provider_peek.side_effect = stalled
        with self.assertRaisesRegex(Rejected, "^capture-deadline$"):
            await bus.provider_peek(1, deadline=utc_now() + timedelta(milliseconds=50))
        self.assertTrue(attempted.is_set())
        with self.assertRaisesRegex(Rejected, "^capture-provider-sequence$"):
            await bus.provider_peek(1, deadline=self.deadline)
        self.bus.provider_peek.assert_awaited_once()
        with self.assertRaisesRegex(Rejected, "^capture-archive$"):
            await bus.provider_inventory(0, opened=self.opened, deadline=self.deadline)
        self.assertEqual(list(self.archive.iterdir()), [])

    async def test_blob_drift_and_missing_fence_are_rejected(self):
        capture = BlobInventoryCapture(self.raw, self.cfg, self.blob, approved=self.blob_approval)

        def drifting(orders, *, deadline):
            value = self.blobs(orders, deadline=deadline)
            value["after"]["items"] = [{**value["after"]["items"][0], "etag": '"0x110"'}]
            return value

        self.blob.blob_inventory.side_effect = drifting
        with self.assertRaisesRegex(Rejected, "^capture-deadline$"):
            await capture.capture(1, opened=None, deadline=self.deadline)
        self.blob.blob_inventory.assert_not_awaited()
        with self.assertRaisesRegex(Rejected, "^blob-drift$"):
            await capture.capture(1, opened=self.opened, deadline=self.deadline)
        self.blob.blob_inventory.assert_awaited_once()

    async def test_queue_requires_independent_fresh_exact_arm_get_and_empty_peek(self):
        bus = self.bus_capture()
        arm = AsyncMock(side_effect=self.arm_get)
        with self.assertRaisesRegex(Rejected, "^capture-arm-observer$"):
            await bus.queue_inventory(opened=self.opened, deadline=self.deadline,
                                      arm_observer_id=bus.invocation_id, observe_arm=arm)
        arm.assert_not_awaited()
        counts = dict.fromkeys(COUNTERS.values(), 0)
        for mutate, reason in (
            (lambda url, end: self.arm_get(url + "-other", deadline=end), "capture-read"),
            (lambda url, end: self.arm_get(url, deadline=end, at=self.opened), "capture-arm-observation"),
            (lambda url, end: self.arm_get(url, deadline=end, counts={**counts, "scheduledMessageCount": 1}),
             "capture-arm-observation"),
        ):
            with self.subTest(reason=reason):
                arm = AsyncMock(side_effect=lambda url, *, deadline: mutate(url, deadline))
                with self.assertRaisesRegex(Rejected, f"^{reason}$"):
                    await bus.queue_inventory(opened=self.opened, deadline=self.deadline,
                                              arm_observer_id=uid(603), observe_arm=arm)
                arm.assert_awaited_once()
        self.bus.closed_peeks.assert_not_awaited()
        self.bus.closed_peeks.side_effect = lambda *, deadline: {
            **self.empty_peek(deadline=deadline), "peek": {"active": [], "dead_letter": [1]},
        }
        arm = AsyncMock(side_effect=self.arm_get)
        with self.assertRaisesRegex(Rejected, "^capture-queue-peek$"):
            await bus.queue_inventory(opened=self.opened, deadline=self.deadline,
                                      arm_observer_id=uid(603), observe_arm=arm)
        arm.assert_awaited_once()
        self.bus.closed_peeks.assert_awaited_once()

        self.bus.closed_peeks.reset_mock()
        self.bus.closed_peeks.side_effect = self.empty_peek
        first = None

        def replay(url, *, deadline):
            nonlocal first
            if first is None:
                first = self.arm_get(url, deadline=deadline)
            return first

        arm = AsyncMock(side_effect=replay)
        with self.assertRaisesRegex(Rejected, "^capture-arm-observation$"):
            await bus.queue_inventory(opened=self.opened, deadline=self.deadline,
                                      arm_observer_id=uid(603), observe_arm=arm)
        self.assertEqual(arm.await_count, 2)
        self.bus.closed_peeks.assert_awaited_once()
