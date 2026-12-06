"""Verify that the released writer can use only the planned, distinct result peers."""

import asyncio
from contextlib import nullcontext
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from threading import Event
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import held_attempt as held
from held_writer import _partner
from test_guest_preflight import TENANT, fixture
from test_inventory import DATA_OBSERVERS, SQL_OBSERVER
from test_watch import uid
from watch import P2, Rejected, utc_now
from writer_credential_channel import _ROLES


class HeldAttemptTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fixture = value = fixture(current=True)
        value.plan.update(version=2, sql_observer=SQL_OBSERVER, data_observers=DATA_OBSERVERS)
        self.plan, self.config = value.raw(), P2.json_bytes(value.cfg)
        self.pin, self.invocation, self.lease = P2.digest(self.plan), uid(810), time.monotonic() + 8
        self.preflight = held.HeldPreflight(value.run_id, self.pin, self.invocation, self.lease)
        self.writer_ids = {"version": 1, "plan_sha256": self.pin, "tenant_id": TENANT,
                           "object_ids": {role: uid(811 + i) for i, role in enumerate(_ROLES)}}
        self.apply_ids = {"version": 1, "plan_sha256": self.pin, "tenant_id": TENANT,
                          "client_id": value.cfg["raw_reader_client_id"], "object_id": uid(816)}
        self.peers = {
            kind: held.HeldResultPeer(held.ResultChannelBinding(self.pin, self.invocation, uid(820 + i)),
                                      Path(f"/test/{kind}-ca"), Path(f"/test/{kind}-cert"),
                                      Path(f"/test/{kind}-key"), hex(10 + i)[2:] * 64)
            for i, kind in enumerate(("sql", "blob", "bus"))
        }
        self.writer, self.apply = Mock(), Mock()
        self.writer.fileno.return_value, self.apply.fileno.return_value = 40, 41
        self.inodes = {40: 6, 41: 7}
        self.enterContext(patch.object(held.os, "fstat", side_effect=lambda fd: SimpleNamespace(
            st_dev=1, st_ino=self.inodes[fd],
        )))
        self.acquire_writer, self.acquire_apply = Mock(), Mock()
        self.open_writer = self.enterContext(patch.object(held, "writer_token_client",
                                                          return_value=nullcontext(self.acquire_writer)))
        self.open_apply = self.enterContext(patch.object(held, "blob_reader_token_client",
                                                         return_value=nullcontext(self.acquire_apply)))
        self.sdk_raw, self.sdk_pin = b"sealed-sdk-manifest", "b" * 64
        self.sdk_python = Path("/opt/edi/held-sdk") / ("c" * 64) / "venv/bin/python"
        self.sdk_source = self.enterContext(patch.object(held, "read_sdk_manifest", return_value=self.sdk_raw))
        self.sdk = self.enterContext(patch.object(held, "verify_worker", return_value=self.sdk_python))
        self.loopback = self.enterContext(patch.object(held, "bind_loopback"))
        self.partner_store = self.enterContext(patch.object(held, "verify_partner_credentials"))
        self.sql = self.enterContext(patch.object(held, "SqlResultReads", return_value=SimpleNamespace(
            run_id=value.run_id, p2=value.p2,
        )))
        self.blob = self.enterContext(patch.object(held, "BlobResultReads"))
        self.blob.return_value.blob_inventory = AsyncMock(return_value="blob-evidence")
        self.bus = self.enterContext(patch.object(held, "BusResultReads"))
        self.bus.return_value.provider_peek = AsyncMock(return_value="broker-evidence")
        self.bus.return_value.closed_peeks = AsyncMock(return_value="queue-evidence")
        self.egress = self.enterContext(patch.object(held, "HeldEgress", return_value=SimpleNamespace(
            cfg=value.cfg, run_id=value.run_id, p2=value.p2,
        )))

    def bind(self, **overrides):
        writer_ids, apply_ids = (P2.json_bytes(ids) for ids in (self.writer_ids, self.apply_ids))
        opts = dict(
            writer_identity_raw=writer_ids, writer_identity_sha256=P2.digest(writer_ids),
            blob_reader_identity_raw=apply_ids, blob_reader_identity_sha256=P2.digest(apply_ids),
            writer_peer=self.writer, blob_reader_peer=self.apply, supervisor_pid=309, uid=61736,
            cgroup="/system.slice/edi-held.service", unit="edi-held.service", loopback_manifest_sha256="e" * 64,
            work=Path("/test/work"), binary_dir=Path("/test/bin"), ca=Path("/test/db-ca"),
            bus_ca=Path("/test/bus-ca"), sdk_runtime_sha256=self.sdk_pin,
            sha256={}, **self.peers,
        )
        return held.bind_held_attempt(self.plan, self.config, self.preflight, **(opts | overrides))

    async def test_result_peers_are_pinned_to_the_same_attempt_and_not_the_mutation_grants(self):
        async with self.bind() as attempt:
            for kind, adapter in (("blob", self.blob), ("bus", self.bus)):
                opts = adapter.call_args.kwargs
                self.assertEqual(opts["binding"], self.peers[kind].binding)
                self.assertEqual(opts["lease_deadline"], self.lease)
                self.assertEqual(opts["identity_sha256"], P2.digest(P2.json_bytes({
                    "version": 1, "plan_sha256": self.pin, "tenant_id": TENANT, **DATA_OBSERVERS[kind],
                })))
            self.acquire_writer.assert_not_called()
            self.acquire_apply.assert_not_called()
            self.blob.return_value.blob_inventory.assert_not_awaited()
            self.bus.return_value.closed_peeks.assert_not_awaited()
            deadline = utc_now() + timedelta(seconds=2)
            self.assertEqual(await attempt.provider.blob_inventory(0, deadline=deadline), "blob-evidence")
            self.assertEqual(await attempt.provider.provider_peek(1, deadline=deadline), "broker-evidence")
            self.assertEqual(await attempt.provider.closed_peeks(deadline=deadline), "queue-evidence")
            self.assertIs(attempt.egress, self.egress.return_value)
            self.assertEqual(self.egress.call_args.kwargs["bus_ca"], Path("/test/bus-ca"))
            self.sdk_source.assert_called_once_with(unit="edi-held.service", uid=61736, invocation_id=self.invocation,
                                                    independent_partner=False)
            self.partner_store.assert_not_called()
            self.sdk.assert_called_once_with(self.sdk_raw, self.sdk_pin, uid=61736)
            self.assertEqual(self.egress.call_args.kwargs["python"], self.sdk_python)
        self.writer.close.assert_called_once()
        self.apply.close.assert_called_once()

    async def test_pinned_partner_activation_cannot_reuse_an_observer(self):
        approval = {
            "url": "https://127.0.0.1:23456/deliveries", "observer_invocation": uid(990),
            "ca": "/test/partner-ca", "ca_sha256": "a" * 64,
            "client_pem": "/test/partner-client", "client_sha256": "b" * 64,
        }
        endpoint = _partner(approval)
        with self.assertRaisesRegex(Rejected, "^held-dispatch-partner-endpoint$"):
            _partner({**approval, "url": "https://10.66.0.5:23456/deliveries"})
        with self.assertRaisesRegex(Rejected, "^held-attempt-partner-peer$"):
            async with self.bind(partner=replace(endpoint, observer_invocation=uid(820))):
                self.fail("partner and SQL supplied by the same invocation")
        self.sdk_source.assert_not_called()
        self.open_writer.assert_not_called()

        def verify_partner(*args, **kwargs):
            self.open_writer.assert_not_called()
            self.open_apply.assert_not_called()

        self.partner_store.side_effect = verify_partner
        async with self.bind(partner=endpoint):
            self.partner_store.assert_called_once_with(endpoint, unit="edi-held.service", uid=61736,
                                                       invocation_id=self.invocation)
            self.assertTrue(self.sdk_source.call_args.kwargs["independent_partner"])
            self.assertTrue(self.loopback.call_args.kwargs["independent_partner"])
            self.assertIs(self.egress.call_args.kwargs["partner"], endpoint)

    async def test_unavailable_partner_store_prevents_admission_without_legacy_fallback(self):
        endpoint = _partner({
            "url": "https://127.0.0.1:23456/deliveries", "observer_invocation": uid(990),
            "ca": "/test/partner-ca", "ca_sha256": "a" * 64,
            "client_pem": "/test/partner-client", "client_sha256": "b" * 64,
        })
        self.partner_store.side_effect = Rejected("partner-credential-pin")
        with self.assertRaisesRegex(Rejected, "^partner-credential-pin$"):
            async with self.bind(partner=endpoint):
                self.fail("admitted without the pinned partner credential store")
        self.open_writer.assert_not_called()
        self.open_apply.assert_not_called()
        self.egress.assert_not_called()

    async def test_attempt_passes_the_original_local_enrollment_gate_to_mutation_leaves(self):
        enroll = Mock()
        async with self.bind(enroll_leaf=enroll):
            self.assertIs(self.egress.call_args.kwargs["enroll_leaf"], enroll)
            enroll.assert_not_called()

    async def test_missing_systemd_manifest_never_verifies_tree_or_opens_credential_clients(self):
        self.sdk_source.side_effect = Rejected("held-credential-files")
        with self.assertRaisesRegex(Rejected, "^held-attempt-sdk-runtime$"):
            async with self.bind():
                self.fail("admitted without the systemd SDK manifest")
        self.sdk.assert_not_called()
        self.open_writer.assert_not_called()
        self.open_apply.assert_not_called()
        self.writer.close.assert_called_once()
        self.apply.close.assert_called_once()

    async def test_sdk_rejection_closes_sockets_before_opening_credential_clients(self):
        self.sdk.side_effect = ValueError("manifest-drift")
        with self.assertRaisesRegex(Rejected, "^held-attempt-sdk-runtime$"):
            async with self.bind():
                self.fail("admitted with SDK drift")
        self.open_writer.assert_not_called()
        self.open_apply.assert_not_called()
        self.loopback.assert_not_called()
        self.egress.assert_not_called()
        self.writer.close.assert_called_once()
        self.apply.close.assert_called_once()

    async def test_sdk_read_finishing_at_the_lease_cutoff_cannot_admit_clients(self):
        clock = SimpleNamespace(monotonic=Mock(side_effect=(self.lease - 0.1, self.lease)))
        with patch.object(held, "time", clock), self.assertRaisesRegex(Rejected, "^held-attempt-lease$"):
            async with self.bind():
                self.fail("admitted at expired lease")
        self.sdk.assert_called_once()
        self.open_writer.assert_not_called()
        self.open_apply.assert_not_called()
        self.writer.close.assert_called_once()
        self.apply.close.assert_called_once()

    async def test_sdk_cancellation_cannot_open_credential_clients_after_the_read(self):
        reading, finish, read = Event(), Event(), Event()

        def delayed(*_args, **_kwargs):
            reading.set()
            self.assertTrue(finish.wait(2))
            read.set()
            return self.sdk_python

        self.sdk.side_effect = delayed

        async def open_attempt():
            async with self.bind():
                self.fail("admitted after SDK verification cancellation")

        pending = asyncio.create_task(open_attempt())
        try:
            self.assertTrue(await asyncio.to_thread(reading.wait, 1))
            pending.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await pending
        finally:
            finish.set()
            self.assertTrue(await asyncio.to_thread(read.wait, 2))
        self.open_writer.assert_not_called()
        self.open_apply.assert_not_called()
        self.writer.close.assert_called_once()
        self.apply.close.assert_called_once()

    async def test_shared_peer_or_grant_identity_fails_before_client_setup(self):
        for case, reason in (("same-peer", "held-attempt-observer-peers"), ("writer", "writer-credential-pins"),
                             ("apply", "blob-reader-pins"), ("alias", "held-attempt-socket-alias")):
            with self.subTest(case=case):
                kwargs = {}
                if case == "same-peer":
                    kwargs["bus"] = replace(self.peers["bus"], binding=self.peers["blob"].binding)
                elif case == "writer":
                    self.writer_ids["object_ids"][_ROLES[0]] = DATA_OBSERVERS["blob"]["object_id"]
                elif case == "apply":
                    self.apply_ids["object_id"] = DATA_OBSERVERS["bus"]["object_id"]
                else:
                    self.inodes[41] = self.inodes[40]
                with self.assertRaisesRegex(Rejected, f"^{reason}$"):
                    async with self.bind(**kwargs):
                        self.fail("admitted without separation")
                self.writer_ids["object_ids"][_ROLES[0]] = uid(811)
                self.apply_ids["object_id"] = uid(816)
        self.loopback.assert_not_called()
        self.open_writer.assert_not_called()
        self.open_apply.assert_not_called()
        self.assertEqual(self.writer.close.call_count, 4)
        self.assertEqual(self.apply.close.call_count, 4)

    async def test_cancellation_of_asset_loading_closes_grant_channels_without_admission(self):
        reading, finish, read = Event(), Event(), Event()

        def delayed(*_args, **_kwargs):
            reading.set()
            self.assertTrue(finish.wait(2))
            read.set()

        self.loopback.side_effect = delayed

        async def open_attempt():
            async with self.bind():
                self.fail("asset loading completed after cancellation")

        pending = asyncio.create_task(open_attempt())
        try:
            self.assertTrue(await asyncio.to_thread(reading.wait, 1))
            pending.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await pending
            self.writer.close.assert_called_once()
            self.apply.close.assert_called_once()
            self.acquire_writer.assert_not_called()
            self.acquire_apply.assert_not_called()
        finally:
            finish.set()
            self.assertTrue(await asyncio.to_thread(read.wait, 2))
