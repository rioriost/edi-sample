import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from verify_recovery import SYSTEMS, InvalidEvidence, derive_checkpoints, evaluate, evaluate_pre_resume


VERIFY = [sys.executable, "-I", "-B", str(Path(__file__).with_name("verify_recovery.py"))]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_verify(*args):
    return subprocess.run([*VERIFY, *args], capture_output=True, text=True, timeout=5)


def dispatch(marker, sent="2026-11-28T04:31:00Z"):
    return {"deliveryId": marker * 64, "sentUtc": sent}


def system_digests(marker):
    return {system: prefix + marker * 63 for system, prefix in
            (("db", "1"), ("blob", "2"), ("audit", "3"), ("partner", "4"))}


class RecoveryEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.source = {
            "incidentUtc": "2026-11-28T01:00:00Z",
            "routingEpoch": 10,
            "checkpoints": [
                {"sequence": index, "committedUtc": committed, "digests": system_digests(char)}
                for index, (committed, char) in enumerate((
                    ("2026-11-28T00:40:00Z", "1"),
                    ("2026-11-28T00:45:00Z", "2"),
                    ("2026-11-28T01:00:00Z", "3"),
                ), 1)
            ],
            "unknownDeliveries": ["a" * 64],
            "confirmedDeliveries": ["b" * 64],
        }
        self.recovery = {
            "previousEpoch": 10,
            "routingEpoch": 11,
            "oldFenceUtc": {
                "ingress": "2026-11-28T01:01:00Z",
                "writes": "2026-11-28T01:02:00Z",
                "egress": "2026-11-28T01:03:00Z",
            },
            "restoreStartedUtc": "2026-11-28T01:04:00Z",
            "restoreReadyUtc": "2026-11-28T02:45:00Z",
            "newEgressFencedUtc": "2026-11-28T01:04:00Z",
            "newEgressEnabledUtc": "2026-11-28T04:31:00Z",
            "reconciledUtc": "2026-11-28T03:00:00Z",
            "approvedUtc": "2026-11-28T03:30:00Z",
            "routedUtc": "2026-11-28T04:30:00Z",
            "probeDeliveryId": "c" * 64,
            "intakeSucceededUtc": "2026-11-28T04:30:01Z",
            "deliveryAckedUtc": "2026-11-28T05:00:00Z",
            "checkpoints": copy.deepcopy(self.source["checkpoints"][:2]),
            "heldUnknownDeliveries": ["a" * 64],
            "retainedConfirmedDeliveries": ["b" * 64],
            "emittedDeliveries": [dispatch("c")],
        }

    def test_exact_limits_use_the_contiguous_prefix_and_resume_time(self):
        self.assertEqual(evaluate(self.source, self.recovery), {
            "result": "pass",
            "recoveredCheckpoints": 2,
            "missingSuffixCheckpoints": 1,
            "rpoSeconds": 900.0,
            "rtoSeconds": 14400.0,
            "rpoTargetMet": True,
            "rtoTargetMet": True,
        })

    def test_reports_each_exceeded_target_independently(self):
        self.recovery["checkpoints"].pop()
        report = evaluate(self.source, self.recovery)
        self.assertEqual((report["result"], report["rpoTargetMet"], report["rtoTargetMet"]),
                         ("fail", False, True))
        self.recovery["checkpoints"] = self.source["checkpoints"]
        self.recovery["deliveryAckedUtc"] = "2026-11-28T05:00:00.000001Z"
        report = evaluate(self.source, self.recovery)
        self.assertEqual((report["result"], report["rpoTargetMet"], report["rtoTargetMet"]),
                         ("fail", True, False))

    def test_a_later_recovered_row_does_not_hide_a_gap_or_wrong_effect(self):
        a, b, c = self.source["checkpoints"]
        mismatched = dict(b, digests=dict(b["digests"], partner="f" * 64))
        for rows in ([a, c], [a, a], [a, mismatched], [a, b, c, dict(c, sequence=4)]):
            with self.subTest(rows=len(rows)), self.assertRaises(InvalidEvidence):
                evaluate(self.source, dict(self.recovery, checkpoints=rows))

    def test_source_must_cover_the_incident_boundary(self):
        self.source["checkpoints"].pop()
        with self.assertRaisesRegex(InvalidEvidence, "incident boundary"):
            evaluate(self.source, self.recovery)

    def test_fence_or_approval_omission_and_out_of_order_cutover_fail(self):
        for override in (
            {"oldFenceUtc": {"ingress": self.source["incidentUtc"], "writes": self.source["incidentUtc"]}},
            {"restoreStartedUtc": "2026-11-28T01:02:59Z"},
            {"reconciledUtc": "2026-11-28T02:44:59Z"},
            {"routedUtc": "2026-11-28T03:29:59Z"},
            {"newEgressFencedUtc": "2026-11-28T01:04:01Z"},
            {"newEgressEnabledUtc": "2026-11-28T03:29:59Z"},
            {"deliveryAckedUtc": "2026-11-28T04:30:59Z"},
            {"intakeSucceededUtc": "2026-11-28T04:29:59Z"},
            {"intakeSucceededUtc": "2026-11-28T05:00:01Z"},
            {"previousEpoch": 9},
            {"routingEpoch": self.source["routingEpoch"]},
        ):
            with self.subTest(override=override), self.assertRaises(InvalidEvidence):
                evaluate(self.source, self.recovery | override)

    def test_incomplete_cross_system_evidence_is_rejected(self):
        del self.recovery["checkpoints"][0]["digests"]["audit"]
        with self.assertRaisesRegex(InvalidEvidence, "checkpoint must cover"):
            evaluate(self.source, self.recovery)

    def test_unknowns_stay_held_and_confirmed_deliveries_are_not_repeated(self):
        for override in (
            {"heldUnknownDeliveries": []},
            {"emittedDeliveries": []},
            {"probeDeliveryId": "d" * 64},
            {"emittedDeliveries": [dispatch("c"), dispatch("a")]},
            {"emittedDeliveries": [dispatch("c"), dispatch("b")]},
            {"emittedDeliveries": [dispatch("c"), dispatch("c", "2026-11-28T04:32:00Z")]},
        ):
            with self.subTest(override=override), self.assertRaises(InvalidEvidence):
                evaluate(self.source, self.recovery | override)

    def test_confirmed_effects_survive_the_restore_even_if_none_were_reemitted(self):
        self.source["confirmedDeliveries"].append("d" * 64)
        with self.assertRaisesRegex(InvalidEvidence, "recovered suppression record"):
            evaluate(self.source, self.recovery)

        self.recovery["retainedConfirmedDeliveries"].append("d" * 64)
        self.assertEqual(evaluate(self.source, self.recovery)["result"], "pass")
        for invalid in (["b" * 64, "d" * 64, "e" * 64], ["b" * 64, "d" * 64, "b" * 64]):
            with self.subTest(invalid=invalid), self.assertRaises(InvalidEvidence):
                evaluate(self.source, self.recovery | {"retainedConfirmedDeliveries": invalid})

    def test_outbound_attempt_not_just_ack_must_follow_fence_release(self):
        for attempts, detail in (
            ([dispatch("c", "2026-11-28T04:30:59.999999Z")], "outside the enabled resumption window"),
            ([dispatch("c"), dispatch("d", "2026-11-28T04:30:59.999999Z")],
             "outside the enabled resumption window"),
            ([dispatch("c", "2026-11-28T05:00:00.000001Z")], "outside the enabled resumption window"),
            (["c" * 64], "must include delivery ID and send time"),
        ):
            with self.subTest(detail=detail), self.assertRaisesRegex(InvalidEvidence, detail):
                evaluate(self.source, self.recovery | {"emittedDeliveries": attempts})

    def test_fresh_probe_cannot_have_been_sent_before_its_intake_succeeded(self):
        with self.assertRaisesRegex(InvalidEvidence, "sent before successful intake"):
            evaluate(self.source, self.recovery | {"intakeSucceededUtc": "2026-11-28T04:31:00.000001Z"})
        same_time = self.recovery | {"intakeSucceededUtc": self.recovery["newEgressEnabledUtc"],
                                     "emittedDeliveries": [dispatch("c", self.recovery["deliveryAckedUtc"])]}
        self.assertEqual(evaluate(self.source, same_time)["result"], "pass")

    def reconciliation(self):
        return {key: value for key, value in self.recovery.items() if key not in (
            "approvedUtc", "routedUtc", "newEgressEnabledUtc", "probeDeliveryId",
            "intakeSucceededUtc", "deliveryAckedUtc", "emittedDeliveries")}

    def test_pre_resume_requires_reconciliation_without_post_resume_fields(self):
        reconciled = self.reconciliation()
        self.assertEqual(evaluate_pre_resume(self.source, reconciled), {
            "check": "pre-resume-reconciliation", "result": "pass", "rpoSeconds": 900.0,
            "rpoTargetMet": True, "recoveredCheckpoints": 2, "missingSuffixCheckpoints": 1,
        })
        for invalid, reason in (
            (reconciled | {"retainedConfirmedDeliveries": []}, "recovered suppression record"),
            (reconciled | {"heldUnknownDeliveries": []}, "UNKNOWN deliveries"),
            (reconciled | {"reconciledUtc": "2026-11-28T02:44:59Z"}, "out of order"),
            (self.recovery, "unexpected pre-resume evidence fields"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(InvalidEvidence, reason):
                evaluate_pre_resume(self.source, invalid)
        with self.assertRaisesRegex(InvalidEvidence, "unexpected recovery evidence fields"):
            evaluate(self.source, reconciled)

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source, recovery = path / "source.json", path / "recovery.json"
            source.write_text(json.dumps(self.source))
            recovery.write_text(json.dumps(reconciled | {"checkpoints": reconciled["checkpoints"][:1]}))
            result = run_verify("--pre-resume", source, recovery)
            self.assertEqual(result.returncode, 1)
            report = json.loads(result.stdout)
            self.assertFalse(report["rpoTargetMet"])
            self.assertNotIn("reconciliationSha256", report)

    def approval_fixture(self, path):
        source, reconciliation, recovery, approval = (
            path / name for name in ("source", "reconciliation", "recovery", "approval"))
        source.write_text(json.dumps(self.source))
        reconciliation.write_text(json.dumps(self.reconciliation()))
        recovery.write_text(json.dumps(self.recovery))
        approval.write_text(json.dumps({
            "sourceSha256": sha256(source), "reconciliationSha256": sha256(reconciliation),
            "approvedUtc": self.recovery["approvedUtc"],
        }))
        return source, reconciliation, recovery, approval

    def test_cli_rejects_duplicate_fields_without_echoing_input(self):
        with tempfile.TemporaryDirectory() as temp:
            source, reconciliation, recovery, approval = self.approval_fixture(Path(temp))
            command = ("--reconciliation", reconciliation, "--approval", approval,
                       "--approval-sha256", sha256(approval), source, recovery)
            recovery.write_text('{"sensitive-value":0,"sensitive-value":1}')
            result = run_verify(*command)
            self.assertEqual(result.returncode, 2)
            self.assertIn("duplicate JSON field", result.stderr)
            self.assertNotIn("sensitive-value", result.stderr + result.stdout)
            recovery.write_text(json.dumps(dict(self.recovery, deliveryAckedUtc="2026-11-28T05:00:01Z")))
            result = run_verify(*command)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(json.loads(result.stdout)["rtoTargetMet"])

    def test_final_cli_requires_independent_pin_and_preserves_approved_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            source, reconciliation, recovery, approval = self.approval_fixture(Path(temp))
            pin = sha256(approval)
            options = ("--reconciliation", reconciliation, "--approval", approval, "--approval-sha256", pin)
            preview = run_verify("--pre-resume", source, reconciliation)
            self.assertEqual(preview.returncode, 0, preview.stderr)
            report = json.loads(preview.stdout)
            self.assertEqual(report["sourceSha256"], sha256(source))
            self.assertEqual(report["reconciliationSha256"], sha256(reconciliation))

            def blocked(result, reason):
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(result.stdout)
                self.assertIn(reason, result.stderr)

            blocked(run_verify(source, recovery), "final verification requires")
            blocked(run_verify("--pre-resume", *options, source, reconciliation),
                    "does not accept final approval inputs")
            genuine = run_verify(*options, source, recovery)
            self.assertEqual(genuine.returncode, 0, genuine.stderr)
            self.assertEqual(json.loads(genuine.stdout)["approvalSha256"], pin)

            for file, reason in ((source, "source evidence differs"),
                                 (reconciliation, "reconciliation differs"),
                                 (approval, "approval does not match")):
                with self.subTest(file=file.name):
                    original = file.read_bytes()
                    file.write_bytes(original + b"\n")
                    blocked(run_verify(*options, source, recovery), reason)
                    file.write_bytes(original)

            for changed, reason in (
                ({"checkpoints": self.source["checkpoints"]}, "approved reconciliation"),
                ({"reconciledUtc": "2026-11-28T03:01:00Z"}, "approved reconciliation"),
                ({"approvedUtc": "2026-11-28T03:31:00Z"}, "independent approval"),
            ):
                with self.subTest(changed=changed):
                    substitute = self.recovery | changed
                    self.assertEqual(evaluate(self.source, substitute)["result"], "pass")
                    recovery.write_text(json.dumps(substitute))
                    blocked(run_verify(*options, source, recovery), reason)

            stale = self.reconciliation() | {"checkpoints": self.recovery["checkpoints"][:1]}
            reconciliation.write_text(json.dumps(stale))
            recovery.write_text(json.dumps(self.recovery | stale))
            approval.write_text(json.dumps({
                "sourceSha256": sha256(source), "reconciliationSha256": sha256(reconciliation),
                "approvedUtc": self.recovery["approvedUtc"],
            }))
            blocked(run_verify(*options[:-1], sha256(approval), source, recovery),
                    "did not meet the pre-resume checks")


class PinnedRecoveryFixture(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.fixture = RecoveryEvidenceTests()
        self.fixture.setUp()

    def write_fixture(self, *, rpo_limit=901, rto_limit=14401,
                      restored_at="2026-11-28T00:44:59Z", ack_at="2026-11-28T05:00:01Z"):
        source, recovery = self.fixture.source, self.fixture.recovery
        last = len(recovery["checkpoints"]) - 1
        source["checkpoints"][last]["committedUtc"] = recovery["checkpoints"][last]["committedUtc"] = restored_at
        recovery["deliveryAckedUtc"] = ack_at
        return self.write_pinned_receipts(rpo_limit, rto_limit)

    def write_pinned_receipts(self, rpo_limit, rto_limit):
        source, recovery = self.fixture.source, self.fixture.recovery
        self.source, self.reconciliation, self.recovery, self.approval = self.fixture.approval_fixture(self.root)
        binding = {"version": 1, "sourceSha256": sha256(self.source), "routingEpoch": recovery["routingEpoch"]}
        readback_options, readback_hashes = [], {}
        self.readbacks = {}
        for system in SYSTEMS:
            path = self.root / system
            self.readbacks[system] = path
            rows = recovery["checkpoints"] if system == "partner" else source["checkpoints"]
            path.write_text(json.dumps({
                **binding, "system": system,
                "checkpoints": [{"sequence": row["sequence"], "digest": row["digests"][system]} for row in rows],
            }))
            readback_options.extend((f"--{system}", path))
            readback_hashes[system] = sha256(path)
        self.checkpoint_approval = self.root / "checkpoint-approval"
        self.checkpoint_approval.write_text(json.dumps(binding | {"readbackSha256": readback_hashes}))
        self.checkpoint_pin = sha256(self.checkpoint_approval)
        self.checkpoint_options = ("--checkpoint-approval", self.checkpoint_approval,
                                   "--checkpoint-approval-sha256", self.checkpoint_pin, *readback_options)
        self.approval_data = json.loads(self.approval.read_text()) | {
            "checkpointInputApprovalSha256": self.checkpoint_pin,
        }
        self.approval.write_text(json.dumps(self.approval_data))
        self.objectives = self.root / "objectives"
        self.objective_data = binding | {
            "scope": "same-region", "rpoLimitSeconds": rpo_limit, "rtoLimitSeconds": rto_limit,
        }
        self.objectives.write_text(json.dumps(self.objective_data))
        return self.objective_options()

    def objective_options(self):
        return "--objectives", self.objectives, "--objectives-sha256", sha256(self.objectives)

    def pre_resume(self, *options):
        return run_verify("--pre-resume", *self.checkpoint_options, *options, self.source, self.reconciliation)

    def final_options(self):
        return ("--reconciliation", self.reconciliation, "--approval", self.approval,
                "--approval-sha256", sha256(self.approval), self.source, self.recovery)

    def final(self, *options):
        return run_verify(*self.checkpoint_options, *options, *self.final_options())

    def approve(self, pin):
        self.approval.write_text(json.dumps(self.approval_data | {"objectivesSha256": pin}))

    def assert_rejected(self, result, detail):
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(result.stdout)
        self.assertIn(detail, result.stderr)


class ApprovedObjectivesTests(PinnedRecoveryFixture):
    def test_inclusive_approved_limits_and_fractional_rto_miss(self):
        options = self.write_fixture()
        pin = options[-1]
        candidate = self.pre_resume()
        self.assertEqual(candidate.returncode, 1, candidate.stderr)
        measured = {"recoveredCheckpoints": 2, "missingSuffixCheckpoints": 1, "rpoSeconds": 901.0}
        self.assertEqual(json.loads(candidate.stdout), measured | {
            "check": "pre-resume-reconciliation", "result": "fail", "rpoTargetMet": False,
        })

        preview = self.pre_resume(*options)
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(json.loads(preview.stdout), measured | {
            "check": "pre-resume-reconciliation", "result": "pass", "rpoTargetMet": True,
            "sourceSha256": sha256(self.source), "reconciliationSha256": sha256(self.reconciliation),
            "checkpointInputApprovalSha256": self.checkpoint_pin, "objectivesSha256": pin,
        })
        self.approve(pin)
        exact = self.final(*options)
        self.assertEqual(exact.returncode, 0, exact.stderr)
        self.assertEqual(json.loads(exact.stdout), measured | {
            "result": "pass", "rpoTargetMet": True, "rtoSeconds": 14401.0, "rtoTargetMet": True,
            "approvalSha256": sha256(self.approval), "checkpointInputApprovalSha256": self.checkpoint_pin,
            "objectivesSha256": pin,
        })

        self.recovery.write_text(json.dumps(self.fixture.recovery | {
            "deliveryAckedUtc": "2026-11-28T05:00:01.000001Z",
        }))
        missed = self.final(*options)
        self.assertEqual(missed.returncode, 1, missed.stderr)
        self.assertEqual(json.loads(missed.stdout), json.loads(exact.stdout) | {
            "result": "fail", "rtoSeconds": 14401.000001, "rtoTargetMet": False,
        })

    def test_fractional_rpo_miss_blocks_final_approval_even_if_candidate_would_pass_rpo(self):
        options = self.write_fixture(rpo_limit=899, restored_at="2026-11-28T00:45:00.999999Z")
        candidate = self.pre_resume()
        self.assertEqual(candidate.returncode, 0, candidate.stderr)
        missed = self.pre_resume(*options)
        self.assertEqual(missed.returncode, 1, missed.stderr)
        self.assertEqual(json.loads(missed.stdout), {
            "check": "pre-resume-reconciliation", "result": "fail", "rpoTargetMet": False,
            "rpoSeconds": 899.000001, "recoveredCheckpoints": 2, "missingSuffixCheckpoints": 1,
            "objectivesSha256": options[-1],
        })
        self.approve(options[-1])
        self.assert_rejected(self.final(*options), "did not meet the pre-resume checks")

    def test_tighter_rto_cannot_fall_back_to_the_candidate_limit(self):
        options = self.write_fixture(rpo_limit=900, rto_limit=14399,
                                     restored_at="2026-11-28T00:45:00Z", ack_at="2026-11-28T05:00:00Z")
        candidate = self.final()
        self.assertEqual(candidate.returncode, 0, candidate.stderr)
        self.approve(options[-1])
        missed = self.final(*options)
        self.assertEqual(missed.returncode, 1, missed.stderr)
        self.assertEqual(json.loads(missed.stdout), json.loads(candidate.stdout) | {
            "result": "fail", "rtoTargetMet": False, "objectivesSha256": options[-1],
            "approvalSha256": sha256(self.approval),
        })

    def test_objectives_require_both_options_all_readbacks_and_their_own_pin(self):
        options = self.write_fixture()
        for partial in (options[:2], options[2:]):
            with self.subTest(option=partial[0]):
                self.assert_rejected(self.pre_resume(*partial), "must be supplied together")
        for readbacks in ((), self.checkpoint_options[:-2]):
            with self.subTest(checkpoint_option_count=len(readbacks)):
                self.assert_rejected(
                    run_verify("--pre-resume", *options, *readbacks, self.source, self.reconciliation), "all four")
        for wrong_pin in (self.checkpoint_pin, "A" * 64):
            with self.subTest(pin=wrong_pin):
                self.assert_rejected(self.pre_resume(*options[:-1], wrong_pin), "independent SHA-256 pin")
        self.assert_rejected(self.final(*options), "approval fields do not match the requested verification mode")

    def test_pinned_objective_schema_is_strict_and_bound_to_scope_source_and_epoch(self):
        self.write_fixture()
        objective = self.objective_data
        encoded = self.objectives.read_bytes()
        for raw, reason in (
            (b"\xff", "could not be read as JSON"),
            (encoded + b"{}", "could not be read as JSON"),
            (encoded[:-1] + b', "scope": "same-region"}', "duplicate JSON field"),
        ):
            with self.subTest(reason=reason):
                self.objectives.write_bytes(raw)
                self.assert_rejected(self.pre_resume(*self.objective_options()), reason)
        for data, reason in (
            ([objective], "unexpected recovery objectives fields"),
            (objective | {"approved": True}, "unexpected recovery objectives fields"),
            ({k: v for k, v in objective.items() if k != "scope"}, "unexpected recovery objectives fields"),
            (objective | {"version": True}, "invalid recovery objectives version"),
            (objective | {"scope": "regional-dr"}, "same-region scope"),
            (objective | {"sourceSha256": hashlib.sha256(self.source.read_bytes() + b"\n").hexdigest()},
             "exact source receipt"),
            (objective | {"routingEpoch": self.fixture.source["routingEpoch"]}, "recovery routing epoch"),
            (objective | {"routingEpoch": float(objective["routingEpoch"])}, "recovery routing epoch"),
            (objective | {"rpoLimitSeconds": float("nan")}, "invalid JSON constant"),
        ):
            with self.subTest(data=data):
                self.objectives.write_text(json.dumps(data))
                self.assert_rejected(self.pre_resume(*self.objective_options()), reason)
        for key in ("rpoLimitSeconds", "rtoLimitSeconds"):
            for value in (0, -1, True, 901.0, "901", 2**31):
                with self.subTest(key=key, value=value):
                    self.objectives.write_text(json.dumps(objective | {key: value}))
                    self.assert_rejected(self.pre_resume(*self.objective_options()), f"{key} must be an integer")

    def test_final_approval_rejects_re_pinned_passing_objective_substitutions(self):
        original = self.write_fixture()
        self.approve(original[-1])
        self.assertEqual(self.final(*original).returncode, 0)
        self.assert_rejected(self.final(), "approval fields do not match the requested verification mode")

        for substitute in (
            self.objectives.read_bytes() + b"\n",
            json.dumps(self.objective_data | {"rpoLimitSeconds": 2**31 - 1, "rtoLimitSeconds": 2**31 - 1}).encode(),
        ):
            with self.subTest(substitute=substitute):
                self.objectives.write_bytes(substitute)
                self.assert_rejected(self.final(*original), "independent SHA-256 pin")
                updated = self.objective_options()
                still_passes = self.pre_resume(*updated)
                self.assertEqual(still_passes.returncode, 0, still_passes.stderr)
                self.assertEqual(json.loads(still_passes.stdout)["objectivesSha256"], updated[-1])
                self.assert_rejected(self.final(*updated), "objectives differ from the final approval")
                self.approve(updated[-1])
                reapproved = self.final(*updated)
                self.assertEqual(reapproved.returncode, 0, reapproved.stderr)
                self.approve(original[-1])


class MeasuredSourceTests(PinnedRecoveryFixture):
    def setUp(self):
        super().setUp()
        source, recovery = self.fixture.source, self.fixture.recovery
        source.update(version=2, sourceClosedUtc=recovery["oldFenceUtc"]["egress"],
                      checkpointCount=len(source["checkpoints"]))
        source["checkpoints"][-1]["committedUtc"] = "2026-11-28T00:59:59Z"
        recovery["checkpoints"] = copy.deepcopy(source["checkpoints"])

    def derive(self):
        return derive_checkpoints(self.source.read_bytes(), self.checkpoint_approval.read_bytes(),
                                  self.checkpoint_pin, {name: path.read_bytes() for name, path in self.readbacks.items()})

    def check_approval(self, *options, current_epoch=10, pin=None):
        return run_verify("--check-approval", "--current-routing-epoch", str(current_epoch),
                          *self.checkpoint_options, *options, "--approval", self.approval,
                          "--approval-sha256", sha256(self.approval) if pin is None else pin,
                          self.source, self.reconciliation)

    def test_check_pinned_cutover_without_outbound_evidence(self):
        options = self.write_pinned_receipts(1, 14400)
        self.approve(options[-1])
        self.recovery.unlink()
        checked = self.check_approval(*options)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        report = json.loads(checked.stdout)
        checked_at = datetime.fromisoformat(report.pop("checkedUtc"))
        self.assertGreaterEqual(checked_at, datetime.fromisoformat(self.approval_data["approvedUtc"]))
        self.assertTrue(report.get("rpoTargetMet"))
        self.assertEqual(report, {
            **json.loads(self.pre_resume(*options).stdout),
            "check": "cutover-approval", "approvalSha256": sha256(self.approval),
            "approvedUtc": self.approval_data["approvedUtc"], "previousEpoch": 10, "routingEpoch": 11,
        })

    def test_validly_pinned_approval_does_not_cover_another_epoch_or_receipt(self):
        options = self.write_pinned_receipts(1, 14400)
        self.approve(options[-1])
        pin = sha256(self.approval)
        self.assert_rejected(self.check_approval(*options, current_epoch=11), "current routing epoch differs")
        for approved in ("2026-11-28T02:59:59.999999Z", "9999-12-31T23:59:59Z"):
            with self.subTest(approved=approved):
                self.approval.write_text(json.dumps(self.approval_data | {
                    "approvedUtc": approved, "objectivesSha256": options[-1],
                }))
                self.assert_rejected(self.check_approval(*options, pin=pin), "independent SHA-256 pin")
                self.assert_rejected(self.check_approval(*options), "must follow reconciliation")
        self.approve(options[-1])
        self.reconciliation.write_text(json.dumps(self.fixture.reconciliation() | {
            "reconciledUtc": "2026-11-28T03:00:00.000001Z",
        }))
        self.assertEqual(self.pre_resume(*options).returncode, 0)
        self.assert_rejected(self.check_approval(*options), "differs from the approved bytes")

    def test_complete_measured_journal_has_nonzero_rpo_at_inclusive_limits(self):
        options = self.write_pinned_receipts(1, 14400)
        projected = self.derive()
        self.assertEqual(projected["sourceVersion"], 2)
        self.assertEqual(projected["checkpoints"], self.fixture.source["checkpoints"])
        self.assertEqual(projected["readbackCounts"], dict.fromkeys(SYSTEMS, 3))

        measured = {
            "sourceVersion": 2, "result": "pass", "rpoSeconds": 1.0, "rpoTargetMet": True,
            "recoveredCheckpoints": 3, "missingSuffixCheckpoints": 0,
            "checkpointInputApprovalSha256": self.checkpoint_pin, "objectivesSha256": options[-1],
        }
        preview = self.pre_resume(*options)
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(json.loads(preview.stdout), measured | {
            "check": "pre-resume-reconciliation", "sourceSha256": sha256(self.source),
            "reconciliationSha256": sha256(self.reconciliation),
        })
        self.approve(options[-1])
        final = self.final(*options)
        self.assertEqual(final.returncode, 0, final.stderr)
        self.assertEqual(json.loads(final.stdout), measured | {
            "rtoSeconds": 14400.0, "rtoTargetMet": True, "approvalSha256": sha256(self.approval),
        })
        self.recovery.write_text(json.dumps(self.fixture.recovery | {
            "deliveryAckedUtc": "2026-11-28T05:00:00.000001Z",
        }))
        missed = self.final(*options)
        self.assertEqual(missed.returncode, 1, missed.stderr)
        self.assertEqual(json.loads(missed.stdout), json.loads(final.stdout) | {
            "result": "fail", "rtoSeconds": 14400.000001, "rtoTargetMet": False,
        })

    def test_verified_common_prefix_drives_exact_approved_rpo_even_if_source_tail_would_pass(self):
        self.fixture.recovery["checkpoints"].pop()
        options = self.write_fixture(rpo_limit=1, rto_limit=14400, restored_at="2026-11-28T00:59:58.999999Z",
                                     ack_at="2026-11-28T05:00:00Z")
        self.assertEqual(self.derive()["checkpoints"], self.fixture.source["checkpoints"][:2])
        missed = self.pre_resume(*options)
        self.assertEqual(missed.returncode, 1, missed.stderr)
        self.assertEqual(json.loads(missed.stdout), {
            "sourceVersion": 2, "check": "pre-resume-reconciliation", "result": "fail",
            "rpoSeconds": 1.000001, "rpoTargetMet": False, "recoveredCheckpoints": 2, "missingSuffixCheckpoints": 1,
            "objectivesSha256": options[-1],
        })
        self.approve(options[-1])
        self.assert_rejected(self.final(*options), "did not meet the pre-resume checks")
        self.assert_rejected(self.check_approval(*options), "did not meet the pre-resume checks")
        self.reconciliation.write_text(json.dumps(self.fixture.reconciliation() | {
            "checkpoints": self.fixture.source["checkpoints"],
        }))
        self.assert_rejected(self.pre_resume(*options), "independently read back checkpoint prefix")

    def test_even_pinned_measured_source_must_have_strict_closure_and_complete_count(self):
        source = self.fixture.source
        for key in ("version", "sourceClosedUtc", "checkpointCount"):
            with self.subTest(missing=key):
                self.fixture.source = {name: value for name, value in source.items() if name != key}
                self.write_pinned_receipts(1, 14400)
                with self.assertRaisesRegex(InvalidEvidence, "unexpected source evidence fields"):
                    self.derive()
        for override, reason in (
            ({"extra": None}, "unexpected source evidence fields"),
            ({"version": 2.0}, "invalid source evidence version"),
            ({"version": 1}, "invalid source evidence version"),
            ({"sourceClosedUtc": "2026-11-28T01:03:00+00:00"}, "invalid UTC timestamp"),
            ({"sourceClosedUtc": "2026-11-28T00:59:59Z"}, "closure precedes the incident"),
            ({"checkpointCount": 0}, "checkpointCount"),
            ({"checkpointCount": True}, "checkpointCount"),
            ({"checkpointCount": 3.0}, "checkpointCount"),
            ({"checkpointCount": 2}, "checkpointCount"),
            ({"checkpoints": source["checkpoints"][:-1]}, "checkpointCount"),
            ({"checkpoints": source["checkpoints"][:-1] + [
                source["checkpoints"][-1] | {"committedUtc": "2026-11-28T01:00:00.000001Z"}
            ]}, "pre-incident commit order"),
        ):
            with self.subTest(override=override), self.assertRaisesRegex(InvalidEvidence, reason):
                self.fixture.source = source | override
                self.write_pinned_receipts(1, 14400)
                self.derive()

    def test_closure_must_follow_every_old_fence_and_not_exceed_reconciliation(self):
        for closed in ("2026-11-28T01:02:59.999999Z", "2026-11-28T03:00:00.000001Z"):
            with self.subTest(closed=closed):
                self.fixture.source["sourceClosedUtc"] = closed
                options = self.write_pinned_receipts(1, 14400)
                self.approve(options[-1])
                for verify in (self.pre_resume, self.final):
                    self.assert_rejected(verify(*options), "between the latest old-cell fence and reconciliation")

    def test_v2_cannot_downgrade_to_optional_pins_in_either_phase(self):
        options = self.write_pinned_receipts(1, 14400)
        for verify in (self.pre_resume, self.final):
            self.assert_rejected(verify(), "requires pinned same-region objectives")
        preview = ("--pre-resume", self.source, self.reconciliation)
        for command in (preview, self.final_options()):
            self.assert_rejected(run_verify(*options, *command), "require all four pinned system readbacks")
            self.assert_rejected(run_verify(*options, *self.checkpoint_options[:-2], *command), "all four")
        del self.approval_data["checkpointInputApprovalSha256"]
        self.approval.write_text(json.dumps(self.approval_data))
        for command in (preview, self.final_options()):
            self.assert_rejected(run_verify(*command), "requires pinned same-region objectives")

    def test_closure_count_and_source_mode_cannot_be_substituted_under_existing_pins(self):
        options = self.write_pinned_receipts(1, 14400)
        self.approve(options[-1])
        original_approval = self.approval.read_bytes()
        source = self.fixture.source
        later = source | {"sourceClosedUtc": self.fixture.recovery["reconciledUtc"]}
        short = source | {"checkpointCount": 2, "checkpoints": source["checkpoints"][:2]}
        legacy = {key: value for key, value in source.items()
                  if key not in ("version", "sourceClosedUtc", "checkpointCount")}
        legacy["checkpoints"] = source["checkpoints"][:-1] + [
            source["checkpoints"][-1] | {"committedUtc": source["incidentUtc"]},
        ]
        for substitute in (later, short, legacy):
            with self.subTest(substitute=substitute):
                self.source.write_text(json.dumps(substitute))
                for verify in (self.pre_resume, self.final):
                    self.assert_rejected(verify(*options), "source evidence differs from the checkpoint approval")

        self.fixture.source = later
        updated = self.write_pinned_receipts(1, 14400)
        changed = self.pre_resume(*updated)
        self.assertEqual(changed.returncode, 0, changed.stderr)
        self.approval.write_bytes(original_approval)
        self.assert_rejected(self.final(*updated), "source evidence differs from the approved bytes")

        self.fixture.source = legacy
        self.fixture.recovery["checkpoints"] = copy.deepcopy(legacy["checkpoints"])
        updated = self.write_pinned_receipts(1, 14400)
        self.approve(updated[-1])
        for verify in (self.pre_resume, self.final):
            legacy_result = verify(*updated)
            self.assertEqual(legacy_result.returncode, 0, legacy_result.stderr)
            self.assertNotIn("sourceVersion", json.loads(legacy_result.stdout))
        self.assertNotIn("sourceVersion", self.derive())
        self.assert_rejected(self.check_approval(*updated), "requires measured source version 2")


if __name__ == "__main__":
    unittest.main()
