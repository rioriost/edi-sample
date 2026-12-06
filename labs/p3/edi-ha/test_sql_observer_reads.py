"""Verify plan-bound reader orchestration without real credentials or Azure."""

from datetime import timedelta
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from inventory_source import decode_source
import observer_result_wire
import private_calibration
import sql_observer_reads as observer
import sql_reads
from p2_evidence import P2
from test_guest_preflight import NOW, TENANT, fixture, imds_reply
from test_inventory import Bundle, DATA_OBSERVERS, SQL_OBSERVER
from test_watch import START, uid, workspace
from watch import Rejected, decode, time_utc, wall_text


INVOCATION = uid(201)
UID = 61732
CGROUP = "/system.slice/edi-observer.service"
BINARY = Path("/opt/edi-observer/edi-p3-sql-observer")
CA = Path("/opt/edi-observer/horizondb.pem")


class SqlObserverReadsTest(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture()
        self.fixture.route["writer"]["ip"] = self.fixture.cfg["db_ip"]
        self.fixture.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
        self.mono = 21
        self.enterContext(patch.object(observer, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(observer.os, "getresuid", return_value=(UID, UID, UID), create=True))
        self.enterContext(patch.dict(os.environ, {"INVOCATION_ID": INVOCATION.replace("-", "")}))
        self.enterContext(patch.object(observer.time, "monotonic", side_effect=lambda: self.mono))
        self.enterContext(patch.object(observer.time, "time", return_value=NOW))
        self.enterContext(patch.object(sql_reads, "utc_now", return_value=START))
        self.assets = self.enterContext(patch.object(observer, "_verified_assets"))
        self.runtime = self.enterContext(patch.object(observer, "protected_runtime"))
        self.command = self.enterContext(patch.object(P2, "command"))
        self.result = Bundle(self.fixture, "ready").artifacts["sql"]["result"]
        del self.result["session"]["tls"]
        self.command.side_effect = lambda *_, **_options: (0, P2.json_bytes(self.result), b"")
        self.grants = []

    def token(self, **claims):
        return imds_reply(SQL_OBSERVER["client_id"], SQL_OBSERVER["object_id"], P2.DB_RESOURCE,
                          NOW, overrides=claims)["access_token"]

    def issue(self, request):
        self.grants.append(request)
        return self.token()

    def reader(self, work, **overrides):
        plan = self.fixture.raw()
        options = dict(uid=UID, cgroup=CGROUP, invocation_id=INVOCATION, lease_deadline=24.75, plan_sha256=P2.digest(plan),
                       binary_sha256="b" * 64, entra_tenant_id=TENANT, acquire_token=self.issue)
        return observer.ObserverSqlReads(plan, self.fixture.cfg, CA, work, BINARY, **(options | overrides))

    def test_only_the_exact_observer_bearer_is_supplied_via_stdin(self):
        with workspace() as work:
            reader = self.reader(work)
            self.assets.assert_called_once_with(BINARY, "b" * 64, CA, work)
            self.assertEqual(self.grants, [])
            result, snapshots = reader.observe(0, deadline=25)
            self.assertEqual(self.grants, [observer.ObserverTokenRequest(
                self.fixture.run_id, P2.digest(self.fixture.raw()), INVOCATION, TENANT,
                SQL_OBSERVER["client_id"], SQL_OBSERVER["object_id"], "edi_observer_a", 24.75,
            )])
            self.command.assert_called_once_with(
                [BINARY, "a", self.fixture.cfg["db_host"], self.fixture.cfg["db_ip"], CA, "3750"],
                work, stdin=self.token().encode("ascii"), env=P2.CLEAN_ENV, timeout=3.75,
            )
            self.assertEqual(result["result"]["session"]["user"], "edi_observer_a")
            self.assertEqual(result["result"]["session"]["scope"], "edi_tenant_a")
            self.assertEqual(result["db_tls"], "TLSv1.3")
            self.assertEqual(snapshots, {})

    def test_wrong_principal_resource_or_expiry_never_starts_the_transport(self):
        for claims in ({"appid": self.fixture.cfg["db_client_id"]}, {"oid": uid(202)},
                       {"tid": uid(204)}, {"aud": "https://management.azure.com"}, {"exp": NOW + 3}):
            with self.subTest(claims=claims), workspace() as work:
                reader = self.reader(work, acquire_token=lambda _: self.token(**claims))
                with self.assertRaisesRegex(Rejected, "^observer-credential$"):
                    reader.observe(0, deadline=25)
        self.command.assert_not_called()

    def test_late_credential_and_closed_lease_never_start_the_transport(self):
        def late(request):
            self.mono = request.deadline_monotonic
            return self.issue(request)

        with workspace() as work:
            reader = self.reader(work, acquire_token=late)
            for _ in range(2):
                with self.assertRaisesRegex(Rejected, "^observer-deadline$"):
                    reader.observe(0, deadline=25)
        self.assertEqual(len(self.grants), 1)
        self.command.assert_not_called()

    def test_invocation_plan_and_runtime_pins_precede_acquisition(self):
        with workspace() as work:
            for changed in ({"invocation_id": uid(202)}, {"plan_sha256": "0" * 64}, {"uid": 0}):
                with self.subTest(changed=changed), self.assertRaises(Rejected):
                    self.reader(work, **changed)
            self.fixture.plan["version"] = 1
            del self.fixture.plan["sql_observer"]
            with self.assertRaisesRegex(Rejected, "^observer-plan$"):
                self.reader(work)
        self.assertEqual(self.grants, [])
        self.assets.assert_not_called()
        self.command.assert_not_called()

    def test_runtime_protection_must_hold_before_acquisition_and_transport(self):
        error = Rejected("observer-runtime-swap")
        with workspace() as work:
            self.runtime.side_effect = error
            with self.assertRaisesRegex(Rejected, "^observer-runtime-swap$"):
                self.reader(work)
            self.runtime.assert_called_once_with(UID, CGROUP, seal=True)
            self.runtime.side_effect = None
            reader = self.reader(work)
            self.runtime.side_effect = error
            with self.assertRaisesRegex(Rejected, "^observer-runtime-swap$"):
                reader.observe(0, deadline=25)
            self.assertEqual(self.grants, [])
            self.runtime.side_effect = [None, error]
            with self.assertRaisesRegex(Rejected, "^observer-runtime-swap$"):
                reader.observe(0, deadline=25)
            self.assertEqual(len(self.grants), 1)
        self.command.assert_not_called()

    def test_a_writer_session_or_transport_failure_is_not_an_observation(self):
        with workspace() as work:
            reader = self.reader(work)
            self.result["session"].update(user="edi_tenant_a", session_user="edi_tenant_a")
            with self.assertRaisesRegex(Rejected, "^sql-session$"):
                reader.observe(0, deadline=25)
            self.command.side_effect = None
            self.command.return_value = (1, b"", b"opaque provider failure")
            with self.assertRaisesRegex(Rejected, "^observer-transport$"):
                reader.observe(0, deadline=25)
        self.assertEqual(self.command.call_count, 2)

    def set_capture_clock(self, now):
        self.capture_time = now
        self.enterContext(patch.object(observer_result_wire, "utc_now", side_effect=lambda: self.capture_time))
        self.enterContext(patch.object(private_calibration, "utc_now", side_effect=lambda: self.capture_time))

    def test_inventory_preserves_the_sql_snapshot_for_both_fences(self):
        self.fixture.plan["data_observers"] = DATA_OBSERVERS
        self.set_capture_clock(START)
        with workspace() as work:
            reader = self.reader(work)
            for phase, orders in (("ready", 0), ("final", 3)):
                with self.subTest(phase=phase):
                    bundle = Bundle(self.fixture, phase)
                    fence = bundle.metadata["fence"]
                    self.capture_time = time_utc(fence["to"])
                    expected = bundle.artifacts["sql"]
                    self.result = {**expected["result"], "session": {
                        key: value for key, value in expected["result"]["session"].items() if key != "tls"
                    }}
                    capture = reader.capture_inventory(orders, opened=time_utc(fence["from"]),
                                                       deadline=self.capture_time + timedelta(seconds=1))
                    meta, raw = decode_source(capture.envelope(phase=phase, fence_epoch=fence["epoch"]),
                                              plan_sha256=reader.plan_sha256, phase=phase,
                                              fence_epoch=fence["epoch"], kind="sql")
                    self.assertEqual(decode(raw), expected)
                    self.assertEqual(meta, {"observer_id": INVOCATION, "scope": bundle.metadata["sources"]["sql"]["scope"],
                                            "captured_at": wall_text(self.capture_time), "sha256": P2.digest(raw)})
        self.assertEqual(self.command.call_count, 2)

    def test_inventory_needs_a_scoped_plan_and_fresh_fence(self):
        self.set_capture_clock(START + timedelta(seconds=6))
        with workspace() as work:
            reader = self.reader(work)
            with self.assertRaisesRegex(Rejected, "^sql-capture-plan$"):
                reader.capture_inventory(0, opened=START, deadline=self.capture_time + timedelta(seconds=1))
            self.fixture.plan["data_observers"] = DATA_OBSERVERS
            reader = self.reader(work)
            with self.assertRaisesRegex(Rejected, "^sql-capture-window$"):
                reader.capture_inventory(0, opened=START, deadline=self.capture_time + timedelta(seconds=1))
        self.assertEqual(self.grants, [])
        self.command.assert_not_called()

    def test_inventory_discards_a_snapshot_returned_after_the_wall_deadline(self):
        self.fixture.plan["data_observers"] = DATA_OBSERVERS
        self.set_capture_clock(START)
        deadline = START + timedelta(milliseconds=100)

        def late_read(*_args, **_kwargs):
            self.capture_time = deadline
            return 0, P2.json_bytes(self.result), b""

        self.command.side_effect = late_read
        with workspace() as work, self.assertRaisesRegex(Rejected, "^sql-capture-window$"):
            self.reader(work).capture_inventory(0, opened=START, deadline=deadline)
        self.command.assert_called_once()


if __name__ == "__main__":
    unittest.main()
