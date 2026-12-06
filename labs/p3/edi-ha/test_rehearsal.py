"""Verify the offline rehearsal gate using unmodified v1 guest outputs."""

from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import io
import json
import unittest
from unittest.mock import patch

from arm_observer import SUBSCRIPTION
from guest_driver import FenceProof
from inventory import FILES
from p2_evidence import P2, config_fingerprint
from private_progress import SCOPE as PROGRESS_SCOPE
import rehearsal
from test_guest_driver import Session
from test_inventory import Bundle, SQL_OBSERVER
from test_process_fence import A, Proof
from test_watch import Fixture, sealed, uid, workspace
from watch import Rejected, decode, evidence_directory, record_name, time_utc, wall_text


class Evidence:
    async def prepare(self, work, case=None, *, observer=False):
        f = self.fixture = Fixture(SUBSCRIPTION)
        f.cfg["db_ip"] = f.route["writer"]["ip"] = "10.66.0.68"
        f.plan["config_sha256"] = config_fingerprint(f.cfg)
        if observer:
            f.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
        s = self.session = Session(work, case or [(i, "ingress", "ack") for i in range(1, 4)], fixture=f)

        peeks = []

        async def sample(*args, **kwargs):
            result = await s.drive(*args, **kwargs)
            if result[2] is not None:
                peeks.append(deepcopy(result[2]))
            return result

        s.attempt.drive = sample
        self.handoff = await s.run()
        self.rows = list(map(decode, s.rows()))
        (line, _, _), = s.progress
        self.marker = dict(field.split("=", 1) for field in line.split()[1:])
        emitted = time_utc(self.marker["begin_utc"])
        self.marker.update(version=1, scope=PROGRESS_SCOPE, status="observed", tls="TLSv1.3",
                           attempt=int(self.marker["attempt"]), emitted_utc=wall_text(emitted),
                           received_utc=wall_text(emitted + timedelta(milliseconds=1)),
                           validated_utc=wall_text(emitted + timedelta(milliseconds=2)), age_us=1000)

        final = self.final = Bundle(f)
        opened, closed = self.handoff["fenced_at"], f.at(4)
        final.metadata["fence"].update(epoch=self.handoff["fence_epoch"], **{"from": opened, "to": closed})
        for source in final.metadata["sources"].values():
            source["captured_at"] = closed
        final.artifacts["provider"] = peeks
        for name in ("queue", "blob"):
            final.artifacts[name]["before"]["at"] = opened
            final.artifacts[name]["after"]["at"] = closed
        for row in final.artifacts["blob"]["reads"]:
            row["at"] = f.at(3.5)

        arm = {"version": 1, "status": "arm-observed", "plan_sha256": P2.digest(f.raw()),
               "run_id": f.run_id, "deployment_run": "p3-ediha-20300101t0000z",
               "writer": f.route["writer"], "nodes": f.events[0][2]["nodes"]}
        self.before = deepcopy({**arm, "at": f.at(0)})
        self.after = deepcopy({**arm, "at": f.at(4.5)})
        self.final_path, self.before_path, self.after_path = (work / name for name in ("final", "before", "after"))
        self.progress_path = work / "progress.json"
        self.head_pin = self.handoff["guest_head_sha256"]
        return self

    def seal(self):
        final_pin = self.final.seal(self.final_path)
        arm_pins = []
        for path, row in ((self.before_path, self.before), (self.after_path, self.after),
                          (self.progress_path, self.marker)):
            raw = P2.json_bytes(row)
            sealed(path, raw)
            arm_pins.append(P2.digest(raw))
        s = self.session
        return ["--project-fence-gate", *(str(path) for path in (s.plan, s.config, s.receipts, s.ready, self.final_path,
                                                                self.before_path, self.after_path, self.progress_path)),
                self.head_pin, s.pin, final_pin, *arm_pins]

    def rechain(self):
        directory = self.session.receipts
        for path in directory.iterdir():
            path.unlink()
        previous = P2.digest(self.fixture.raw())
        for n, row in enumerate(self.rows, 1):
            row["previous_sha256"] = previous
            raw = P2.json_bytes(row)
            sealed(directory / record_name(n), raw)
            previous = P2.digest(raw)
        self.head_pin = previous


class RehearsalTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        for target in ("socket.getaddrinfo", "socket.create_connection", "subprocess.Popen"):
            self.enterContext(patch(target, side_effect=AssertionError("unexpected external action")))

    def verdict(self, args):
        with redirect_stdout(io.StringIO()) as out:
            status = rehearsal.main(args)
        return status, json.loads(out.getvalue())

    def rejects(self, args, step=None):
        status, receipt = self.verdict(args)
        self.assertEqual((status, receipt["status"]), (1, "rejected"), receipt)
        if step is not None:
            self.assertEqual(receipt["step"], step)

    async def test_v2_observer_plan_replays_both_pinned_inventories(self):
        with workspace() as work:
            item = await Evidence().prepare(work, observer=True)
            status, receipt = self.verdict(item.seal())
            self.assertEqual((status, receipt["status"]), (0, "rehearsal-fence-gate-projected"), receipt)
            self.assertEqual(receipt["reconciled"], {"effects": 3, "publications": 3, "deliveries": 3})

    def build_held(self, e, *, ack=None, proof_changes=None, **changes):
        s = e.session
        ack = ack or e.rows[-1]["previous_sha256"]
        before, progress = map(P2.json_bytes, (e.before, e.marker))
        proof = FenceProof(e.fixture.run_id, P2.digest(e.fixture.raw()), ack,
                           e.handoff["fence_epoch"], time_utc(e.handoff["fenced_at"]))
        inputs = {"before_sha256": P2.digest(before), "ready_sha256": s.pin, "progress_sha256": P2.digest(progress),
                  "ack_sha256": ack, "proof": replace(proof, **(proof_changes or {})), "handoff_utc": e.rows[-1]["at"],
                  "fence_by_utc": wall_text(s.fence_at), **changes}
        with evidence_directory(s.receipts) as records, evidence_directory(s.ready) as ready:
            return rehearsal.build_held_handoff(e.fixture.raw(), e.fixture.cfg, records, ready,
                                                 before, progress, **inputs)

    async def test_collector_can_build_canonical_handoff_from_an_ack_only_snapshot(self):
        with workspace() as work:
            e = await Evidence().prepare(work)
            path = e.session.receipts / record_name(len(e.rows))
            original = path.read_bytes()
            path.unlink()
            name, raw = self.build_held(e)
            self.assertEqual((name, raw), (path.name, original))
            self.assertFalse(path.exists())
            sealed(path, raw)
            status, receipt = self.verdict(e.seal())
            self.assertEqual((status, receipt["status"]), (0, "rehearsal-fence-gate-projected"))

    async def test_collector_rejects_extra_records_wrong_proof_and_late_handoff(self):
        with workspace() as work:
            e = await Evidence().prepare(work)
            with self.assertRaisesRegex(Rejected, "^guest-unexpected-record$"):
                self.build_held(e)
            (e.session.receipts / record_name(len(e.rows))).unlink()
            with self.assertRaisesRegex(Rejected, "^guest-incomplete$"):
                self.build_held(e, ack=P2.digest(e.session.rows()[-3]))
            with self.assertRaisesRegex(Rejected, "^guest-head-pin$"):
                self.build_held(e, ack="0" * 64)
            with self.assertRaisesRegex(Rejected, "^held-fence-proof$"):
                self.build_held(e, proof_changes={"guest_head_sha256": "0" * 64})
            epoch = decode((e.session.ready / "manifest.json").read_bytes())["fence"]["epoch"]
            with self.assertRaisesRegex(Rejected, "^held-fence-proof$"):
                self.build_held(e, proof_changes={"epoch": epoch})
            with self.assertRaisesRegex(Rejected, "^held-fence-time$"):
                self.build_held(e, handoff_utc=e.handoff["inventory_before"])

    async def test_v1_guest_handoff_projects_but_does_not_qualify_using_six_pins(self):
        with workspace() as work:
            e = await Evidence().prepare(work)
            args = e.seal()
            status, receipt = self.verdict(args)
            self.assertEqual((status, receipt["status"]), (0, "rehearsal-fence-gate-projected"), receipt)
            self.assertEqual(receipt["mode"], "no-failover-rehearsal")
            self.assertIn("operator-handoff", receipt["not_established"])
            self.assertIn("live-process-fence", receipt["not_established"])
            self.assertEqual(receipt["reconciled"], {"effects": 3, "publications": 3, "deliveries": 3})
            self.assertEqual(receipt["progress_sha256"], args[-1])
            self.assertEqual(receipt["progress_attempt"], 2)
            self.assertEqual(receipt["progress_received_utc"], e.marker["received_utc"])
            for name in ("guest_head_sha256", "fence_epoch", "acknowledged_orders", "attempts"):
                self.assertEqual(receipt[name], e.handoff[name])
            gate = receipt["process_fence_gate"]
            last_ack = (e.session.receipts / record_name(len(e.rows) - 1)).read_bytes()
            self.assertEqual((gate["ack_sha256"], gate["ack_at"]), (P2.digest(last_ack), e.rows[-2]["at"]))
            self.assertEqual((gate["guest_head_sha256"], gate["handoff_at"]), (e.head_pin, e.rows[-1]["at"]))
            self.assertNotEqual(gate["ack_sha256"], gate["guest_head_sha256"])
            ready = decode((e.session.ready / "manifest.json").read_bytes())
            self.assertEqual(gate["ready_epoch"], ready["fence"]["epoch"])
            self.assertEqual((gate["fence_epoch"], gate["final_from"], gate["final_to"]),
                             tuple(e.final.metadata["fence"][key] for key in ("epoch", "from", "to")))
            self.assertNotIn("request_id", receipt)
            self.assertNotIn("cutover_ack_bracket_ms", receipt)
            for index in range(-6, 0):
                with self.subTest(pin=index):
                    wrong = args[:]
                    wrong[index] = "0" * 64
                    self.rejects(wrong)
            self.rejects(args[:-1], "arguments")
            self.rejects(args[1:], "arguments")

    def seal_fence(self, work, proof, name):
        scope, gate, evidence = proof.raws()
        scope_path, evidence_path = work / f"{name}-scope.json", work / f"{name}-os.json"
        sealed(scope_path, scope)
        sealed(evidence_path, evidence)
        return ["--process-fence", str(scope_path), str(evidence_path), *map(P2.digest, (scope, gate, evidence))]

    async def test_combined_gate_requires_independent_fence_for_the_exact_rehearsal(self):
        with workspace() as work:
            e = await Evidence().prepare(work)
            args = e.seal()
            status, projection = self.verdict(args)
            self.assertEqual(status, 0)
            proof = Proof(version=2)
            proof.gate = projection["process_fence_gate"]
            proof.scope.update({key: e.fixture.plan[key] for key in ("start_utc", "finish_by_utc", "sample_limit_s")})
            proof.scope["plan_sha256"] = projection["plan_sha256"]
            proof.evidence["scope_sha256"] = P2.digest(P2.json_bytes(proof.scope))
            proof.evidence["gate"] = deepcopy(proof.gate)
            ack, fenced, final = (time_utc(proof.gate[key]) for key in ("ack_at", "fenced_at", "final_to"))
            step = (fenced - ack) / 10
            for host in proof.evidence["hosts"].values():
                host.update(closed_at=wall_text(ack + step), held_through=wall_text(final + step))
            for unit in proof.evidence["units"].values():
                if unit["launch_count"] == 0:
                    unit["ledger_committed_at"] = wall_text(ack + 2 * step)
            unit = proof.evidence["units"][A]
            unit["terminal"]["at"] = wall_text(ack + 6 * step)
            unit["ledger"].update(started={"321:54321": e.fixture.at(0.7)}, reaped={"321:54321": wall_text(ack + 3 * step)},
                                  committed_at=wall_text(ack + 9 * step), writes_drained_at=wall_text(ack + 7 * step))
            group = unit["cgroup_removal"]
            group["bound"]["at"] = e.fixture.at(0.6)
            group["removed"].update(at=wall_text(ack + 4 * step), fence_epoch=proof.gate["fence_epoch"],
                                    ack_sha256=proof.gate["ack_sha256"])
            full = args[1:] + self.seal_fence(work, proof, "good")
            status, receipt = self.verdict(full)
            self.assertEqual((status, receipt["status"]), (0, "qualified-edi-rehearsal-only-evidence"), receipt)
            self.assertEqual(receipt["process_fence"], {
                "version": 2, "fenced_units": 1, "not_launched_units": 2,
                **dict(zip(("scope_sha256", "gate_sha256", "evidence_sha256"), full[-3:], strict=True)),
            })
            for i, step_name in zip(range(-3, 0), ("scope-pin", "gate-pin", "evidence-pin"), strict=True):
                wrong = full[:]
                wrong[i] = P2.digest(b"wrong pin")
                self.rejects(wrong, step_name)

            old_gate = proof.gate.copy()
            proof.gate = {**old_gate, "ack_sha256": P2.digest(b"old ack")}
            proof.evidence["gate"] = deepcopy(proof.gate)
            group["removed"]["ack_sha256"] = proof.gate["ack_sha256"]
            wrong = self.seal_fence(work, proof, "replay")
            self.rejects(args[1:] + wrong, "gate-pin")
            wrong[-2] = full[-2]  # Trust the current independent gate, not the old report.
            self.rejects(args[1:] + wrong, "evidence-binding")

            proof.gate = old_gate
            proof.evidence["gate"] = deepcopy(old_gate)
            group["removed"]["ack_sha256"] = old_gate["ack_sha256"]
            proof.scope["finish_by_utc"] = e.fixture.at(24)
            proof.evidence["scope_sha256"] = P2.digest(P2.json_bytes(proof.scope))
            self.rejects(args[1:] + self.seal_fence(work, proof, "wrong-scope"), "process-scope-window")

    async def test_pinned_marker_must_match_the_actual_ack_begin_and_attempt_window(self):
        cases = (
            (lambda e: e.marker.update(ack_sha256="b" * 64), "progress-guest-binding"),
            (lambda e: e.marker.update(begin_sha256="c" * 64), "progress-guest-binding"),
            (lambda e: e.marker.update(attempt=3), "progress-guest-binding"),
            (lambda e: e.marker.update(age_us=-1), "progress-receipt"),
            (lambda e: e.marker.update(valid_before_utc=e.marker["received_utc"]), "progress-receipt"),
            (lambda e: e.marker.update(validated_utc=e.marker["emitted_utc"]), "progress-receipt"),
            (lambda e: e.marker.update(run_id=uid(998)), "progress-receipt"),
        )
        for change, step in cases:
            with self.subTest(step=step), workspace() as work:
                e = await Evidence().prepare(work)
                change(e)
                self.rejects(e.seal(), step)
        with workspace() as work:
            e = await Evidence().prepare(work)
            ack_at = e.rows[4]["at"]
            received = time_utc(ack_at) - timedelta(milliseconds=1)
            age = received - time_utc(e.marker["emitted_utc"])
            e.marker.update(received_utc=wall_text(received), validated_utc=ack_at,
                            age_us=age // timedelta(microseconds=1))
            self.rejects(e.seal(), "progress-attempt-window")

    async def test_hash_chain_terminal_pin_and_closed_directory_are_required(self):
        for change in ("record-bytes", "head-bytes", "missing", "extra", "mode", "source-bytes"):
            with self.subTest(change=change), workspace() as work:
                e = await Evidence().prepare(work)
                args = e.seal()
                guest = e.session.receipts
                ack = guest / record_name(3)
                if change == "missing":
                    ack.unlink()
                elif change == "extra":
                    sealed(guest / record_name(len(e.rows) + 1), b"{}")
                elif change == "mode":
                    ack.chmod(0o600)
                else:
                    path = {"head-bytes": guest / record_name(len(e.rows)), "record-bytes": ack,
                            "source-bytes": e.final_path / FILES["provider"]}[change]
                    raw = path.read_bytes()
                    path.unlink()
                    sealed(path, raw + b"\n")
                self.rejects(args, {"record-bytes": "guest-record-chain", "head-bytes": "guest-head-pin",
                                    "extra": "guest-unexpected-record", "mode": "sealed-file",
                                    "source-bytes": "source-pin"}.get(change))

    async def test_validly_rechained_transient_failover_and_unknown_records_do_not_qualify(self):
        transient = [(1, "ingress", "ack"), (2, "ingress", "ingress"),
                     (2, "apply", "ack"), (3, "ingress", "ack")]
        for kind in ("transient", "request", "reversal", "unrecognized"):
            with self.subTest(kind=kind), workspace() as work:
                e = await Evidence().prepare(work, transient if kind == "transient" else None)
                if kind != "transient":
                    e.rows[3]["type"] = kind
                    e.rechain()
                self.rejects(e.seal(), "guest-record-type")

    async def test_incomplete_or_resumed_runs_do_not_qualify(self):
        for resumed in (False, True):
            with self.subTest(resumed=resumed), workspace() as work:
                e = await Evidence().prepare(work)
                if resumed:
                    e.rows[3]["data"]["resume"] = "apply"
                else:
                    del e.rows[-3:-1]
                    e.rows[-1]["data"].update(acknowledged_orders=2, attempts=2)
                e.rechain()
                self.rejects(e.seal(), "attempt-sequence" if resumed else "guest-incomplete")

    async def test_guest_requires_bound_baseline_provider_and_sample_times(self):
        cases = (
            (lambda rows: rows[0]["data"].update(ready_manifest_sha256="0" * 64), "guest-baseline"),
            (lambda rows: rows[2].pop("provider"), "fields"),
            (lambda rows: rows[2].update(at=Fixture.at(5.7)), "guest-sample-time"),
        )
        for change, step in cases:
            with self.subTest(change=change), workspace() as work:
                e = await Evidence().prepare(work)
                change(e.rows)
                e.rechain()
                self.rejects(e.seal(), step)

    async def test_missing_extra_or_corrupt_effects_fail_even_with_valid_pins(self):
        for change in ("missing", "extra", "corrupt"):
            with self.subTest(change=change), workspace() as work:
                e = await Evidence().prepare(work)
                effects = e.final.tables["effect_ledger"]
                if change == "missing":
                    effects.pop()
                elif change == "extra":
                    effects.append(effects[-1][:])
                else:
                    effects[-1][-1] = "wrong-order"
                self.rejects(e.seal())

    async def test_matches_the_exact_archived_peek_not_a_normalized_broker_summary(self):
        for change in ("sequence", "timestamp"):
            with self.subTest(change=change), workspace() as work:
                e = await Evidence().prepare(work)
                provider = e.final.artifacts["provider"][0]
                if change == "sequence":
                    provider["sequence"] = 44
                else:
                    provider["peeked_at"] = provider["enqueued_at"]
                self.rejects(e.seal(), "reconciliation" if change == "sequence" else "provider-observation-mismatch")

    async def test_arm_requires_same_scoped_nodes_roles_paths_and_fresh_receipts(self):
        def reverse_roles(r):
            for node in r["nodes"]:
                node["role"] = "reader" if node["role"] == "writer" else "writer"

        cases = (
            (lambda r: r["nodes"][0].update(id=r["nodes"][0]["id"] + "-new"), "arm-drift"),
            (reverse_roles, "arm-drift"),
            (lambda r: r["writer"].update(private_endpoint_id=r["writer"]["private_endpoint_id"] + "-other"),
             "arm-observation"),
            (lambda r: r.update(deployment_run="p3-ediha-20300101t0001z"), "arm-drift"),
            (lambda r: r.update(post={}), "fields"),
            (lambda r: r.update(at=Fixture.at(3.5)), "arm-timeline"),
            (lambda r: r.update(at=Fixture.at(9.1)), "arm-timeline"),
        )
        for change, step in cases:
            with self.subTest(change=change), workspace() as work:
                e = await Evidence().prepare(work)
                change(e.after)
                self.rejects(e.seal(), step)

    async def test_fence_must_follow_last_ack_and_cover_the_independent_final_window(self):
        for change in ("early-proof", "wrong-epoch", "early-final", "late-final"):
            with self.subTest(change=change), workspace() as work:
                e = await Evidence().prepare(work)
                if change == "early-proof":
                    e.rows[-1]["data"]["fenced_at"] = e.rows[-3]["at"]
                    e.rechain()
                elif change == "wrong-epoch":
                    e.final.metadata["fence"]["epoch"] = uid(999)
                elif change == "early-final":
                    e.final.metadata["fence"]["from"] = e.rows[-2]["at"]
                else:
                    e.final.metadata["fence"]["to"] = e.handoff["inventory_before"]
                self.rejects(e.seal(), "guest-fence" if change == "early-proof" else "final-fence")
