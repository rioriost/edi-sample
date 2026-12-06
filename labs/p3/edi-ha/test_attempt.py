from contextlib import ExitStack
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch

import held_egress
from attempt import Attempt
from egress import Egress, dispatch_record
from guest_driver import HeldPreflight
from ingest_apply import Outcome, Result
from p2_evidence import P2
from test_guest_preflight import fixture as scoped_fixture
from test_watch import Fixture, START, uid, workspace
from watch import Rejected, decode, load_sealed, time_utc


class AttemptTests(unittest.IsolatedAsyncioTestCase):
    async def drive(self, *, resume, ingress, apply, held=False):
        fixture = scoped_fixture() if held else Fixture()
        if held:
            fixture.plan.update(version=2, sql_observer={"client_id": uid(901), "object_id": uid(902)})
        key = fixture.key(1)
        events = []
        admissions = []
        deadline = time_utc(fixture.at(20))

        def ingress_call(*args, **kwargs):
            events.append("ingress")
            return Result("ingress", key, ingress)

        def apply_call(*args, **kwargs):
            events.append("apply")
            return Result("apply", key, apply, sqlstate="08007")

        def observe(orders, *, current, deadline):
            state = "completed" if current is None else current[1]
            events.append(state)
            if not orders:
                return {}, {}
            if state == "completed":
                return {}, {key: fixture.ack(1)["sql"]}
            return {}, {key: fixture.snapshot(key, state=state)}

        async def blob(count, *, deadline):
            return {"reads": [{"name": fixture.p2.raw_sha256(key)}] if count else []}

        async def peek(*args, **kwargs):
            return {"sequence": 1}

        async def closed(*, deadline):
            return {"peek": {"active": [], "dead_letter": []}}

        def publish(*args, **kwargs):
            events.append("publish")

        def consume(*args, **kwargs):
            return fixture.ack(1)["broker"]

        def deliver(*args, **kwargs):
            row = fixture.ack(1)
            return {field: row[field] for field in ("dispatch", "partner")}

        def functional_ack(*args, **kwargs):
            return fixture.ack(1)["functional_ack"]

        def admit(operation, *args, deadline):
            admissions.append(operation.__name__)
            return operation(*args, deadline=deadline)

        with workspace() as work, patch("attempt.utc_now", return_value=START), ExitStack() as assets:
            if held:
                adapters = {
                    "HeldGateway": SimpleNamespace(ingress=ingress_call, functional_ack=functional_ack),
                    "HeldApply": SimpleNamespace(apply=apply_call),
                    "HeldBroker": SimpleNamespace(publish=publish, consume=consume),
                    "HeldDispatch": SimpleNamespace(deliver=deliver),
                }
                for name, adapter in adapters.items():
                    assets.enter_context(patch.object(held_egress, name, return_value=adapter))
                config_raw, plan_raw = P2.json_bytes(fixture.cfg), fixture.raw()
                preflight = HeldPreflight(fixture.run_id, P2.digest(plan_raw), uid(900), time.monotonic() + 10)
                egress = held_egress.HeldEgress(
                    plan_raw, config_raw, preflight,
                    scope=None, blob_scope=None, acquire_writer=None, acquire_blob_read=None,
                    loopback=None, uid=123, cgroup="/system.slice/test.service",
                    work=work, binary_dir=work, ca=None, bus_ca=None, python=None,
                    sha256=dict.fromkeys(held_egress._ASSETS, "a" * 64),
                )
                self.assertEqual((egress.plan_raw, egress.config_raw, events), (plan_raw, config_raw, []))
            else:
                egress = SimpleNamespace(run_id=fixture.run_id, cfg=fixture.cfg, p2=fixture.p2, root=work,
                                         gateway=SimpleNamespace(ingress=ingress_call, apply=apply_call,
                                                                 functional_ack=functional_ack),
                                         publish=publish, consume=consume, deliver=deliver)
            sql = SimpleNamespace(run_id=fixture.run_id, p2=fixture.p2, start=START,
                                  finish=time_utc(fixture.at(25)), limit=10, observe=observe)
            provider = SimpleNamespace(blob_inventory=blob, closed_peeks=closed, provider_peek=peek)
            attempt = Attempt(egress, sql, provider)
            if ingress is Outcome.UNCLASSIFIED:
                with self.assertRaisesRegex(Rejected, "attempt-unclassified"):
                    await attempt.drive(1, resume, deadline=deadline, mutate=admit)
                return events, None, admissions
            result = await attempt.drive(1, resume, deadline=deadline, mutate=admit)
            return events, result, admissions

    async def test_unclassified_ingress_stops_and_typed_apply_requires_committed_unpublished(self):
        events, result, admissions = await self.drive(resume="ingress", ingress=Outcome.UNCLASSIFIED, apply=None)
        self.assertEqual((events, result), (["absent", "ingress"], None))
        self.assertEqual(admissions, ["ingress_call"])
        events, result, admissions = await self.drive(resume="ingress", ingress=Outcome.REPORTED_SUCCESS,
                                                      apply=Outcome.TYPED_ERROR)
        self.assertEqual(events, ["absent", "ingress", "pending", "apply", "applied"])
        self.assertEqual(admissions, ["ingress_call", "apply_call"])
        self.assertEqual((result[0], result[1]["sqlstate"]), ("transient", "08007"))
        self.assertEqual(result[1]["broker"], [])

    async def test_reconciled_publish_does_not_repeat_ingress_or_apply(self):
        events, result, admissions = await self.drive(resume="publish", ingress=None, apply=None)
        self.assertEqual(events, ["applied", "publish", "completed"])
        self.assertEqual(admissions, ["publish", "consume", "deliver", "functional_ack"])
        self.assertEqual((result[0], result[1]["functional_ack"]["http_status"]), ("ack", 204))

    async def test_held_composition_runs_each_mutation_only_through_admission(self):
        events, result, admissions = await self.drive(resume="ingress", ingress=Outcome.REPORTED_SUCCESS,
                                                      apply=Outcome.REPORTED_SUCCESS, held=True)
        self.assertEqual(events, ["absent", "ingress", "pending", "apply", "applied", "publish", "completed"])
        self.assertEqual(admissions, ["ingress", "apply", "publish", "consume", "deliver", "functional_ack"])
        self.assertEqual((result[0], result[1]["functional_ack"]["http_status"]), ("ack", 204))

    def test_dispatch_requires_one_exact_intent_line(self):
        fixture = Fixture()
        key = fixture.key(1)
        digest = fixture.p2.outbox_hash(key)
        did = uid(12)
        raw = f"edi-p3-edi-ha/v1 dispatch-started key={key} delivery_id={did} sha256={digest}\n".encode()
        self.assertEqual(dispatch_record(raw, fixture.p2, key), {
            "stage": "dispatch-started", "delivery_id": did, "sha256": digest,
        })
        for bad in (raw[:-1], raw + raw, raw.replace(digest.encode(), b"0" * 64)):
            with self.assertRaisesRegex(Rejected, "dispatch-intent"):
                dispatch_record(bad, fixture.p2, key)

    def test_unknown_broker_exit_preserves_reservation_and_refuses_second_send(self):
        fixture = Fixture()
        key = fixture.key(1)
        calls = []

        def disconnected(args, work, deadline):
            self.assertEqual(decode(load_sealed(work / "broker-attempt.json")), {
                "action": "publish", "plan_sha256": P2.digest(fixture.raw()), "ordinal": 1,
                "key": key, "sequence": None,
            })
            calls.append(args)
            return 1, b"", b"transport disconnected"

        with workspace() as work:
            egress = Egress.__new__(Egress)
            egress.root, egress.run_id, egress.p2 = work, fixture.run_id, fixture.p2
            egress.plan_raw, egress.config_raw = fixture.raw(), P2.json_bytes(fixture.cfg)
            egress.flow = SimpleNamespace(worker=lambda _: [P2.BRIDGE])
            egress.gateway = SimpleNamespace(_deadline=lambda _, limit: limit)
            egress._invoke = disconnected
            end = time.monotonic() + 2
            with self.assertRaisesRegex(Rejected, "broker-outcome-unknown"):
                egress.publish(1, deadline=end)
            with self.assertRaises(FileExistsError):
                egress.publish(1, deadline=end)
            self.assertEqual(len(calls), 1)
