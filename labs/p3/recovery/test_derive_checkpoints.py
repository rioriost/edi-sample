import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import test_verify_recovery as recovery_fixture
from verify_recovery import SYSTEMS, InvalidEvidence, derive_checkpoints, digest


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


class CheckpointReadbacksTests(unittest.TestCase):
    def setUp(self):
        fixture = recovery_fixture.RecoveryEvidenceTests()
        fixture.setUp()
        self.source = fixture.source
        self.reconciliation = fixture.reconciliation()
        self.recovery = fixture.recovery
        self.source_raw = encode(self.source)
        self.readbacks = {
            system: {"version": 1, "system": system, "sourceSha256": digest(self.source_raw), "routingEpoch": 11,
                     "checkpoints": [{"sequence": row["sequence"], "digest": row["digests"][system]}
                                     for row in self.source["checkpoints"]]}
            for system in SYSTEMS
        }

    def pinned(self):
        raw = {name: encode(value) for name, value in self.readbacks.items()}
        approval = encode({"version": 1, "sourceSha256": digest(self.source_raw), "routingEpoch": 11,
                           "readbackSha256": {name: digest(value) for name, value in raw.items()}})
        return approval, digest(approval), raw

    def write_inputs(self, root):
        approval, pin, raw = self.pinned()
        approval_path = root / "checkpoint-inputs.json"
        approval_path.write_bytes(approval)
        args = ["--checkpoint-approval", approval_path, "--checkpoint-approval-sha256", pin]
        for system in SYSTEMS:
            path = root / f"{system}.json"
            path.write_bytes(raw[system])
            args.extend((f"--{system}", path))
        return args, pin

    def test_exact_common_prefix_drives_existing_rpo_gate(self):
        script = str(Path(__file__).with_name("derive_checkpoints.py"))
        with TemporaryDirectory() as work:
            root = Path(work)
            source, reconciliation = root / "source.json", root / "reconciled.json"
            source.write_bytes(self.source_raw)
            for length, state, rpo in ((2, "pass", 900), (1, "fail", 1200)):
                with self.subTest(length=length):
                    self.readbacks["partner"]["checkpoints"] = self.readbacks["partner"]["checkpoints"][:length]
                    args, pin = self.write_inputs(root)
                    result = subprocess.run([sys.executable, "-EsB", script, source, *args],
                                            capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    projected = json.loads(result.stdout)
                    self.assertEqual(projected["checkpoints"], self.source["checkpoints"][:length])
                    self.assertEqual(projected["readbackCounts"], dict.fromkeys(SYSTEMS, 3) | {"partner": length})
                    reconciliation.write_bytes(encode(self.reconciliation | {"checkpoints": projected["checkpoints"]}))
                    verdict = recovery_fixture.run_verify("--pre-resume", *args, source, reconciliation)
                    self.assertEqual(verdict.returncode, int(state == "fail"), verdict.stderr)
                    decision = json.loads(verdict.stdout)
                    self.assertEqual((decision["result"], decision["rpoSeconds"]), (state, rpo))
                    self.assertEqual(decision.get("checkpointInputApprovalSha256"), pin if state == "pass" else None)

            reconciliation.write_bytes(encode(self.reconciliation | {"checkpoints": self.source["checkpoints"]}))
            for options, reason in ((args, "independently read back checkpoint prefix"), (args[:-2], "all four")):
                rejected = recovery_fixture.run_verify("--pre-resume", *options, source, reconciliation)
                self.assertEqual(rejected.returncode, 2, rejected.stderr)
                self.assertIn(reason, rejected.stderr)
                self.assertFalse(rejected.stdout)

    def test_final_approval_binds_the_original_readbacks_even_if_prefix_is_unchanged(self):
        self.readbacks["partner"]["checkpoints"].pop()
        with TemporaryDirectory() as work:
            root = Path(work)
            source, reconciliation, recovery, approval = (
                root / f"{name}.json" for name in ("source", "reconciliation", "recovery", "approval"))
            source.write_bytes(self.source_raw)
            reconciliation.write_bytes(encode(self.reconciliation))
            recovery.write_bytes(encode(self.recovery))
            args, pin = self.write_inputs(root)
            approval.write_bytes(encode({"sourceSha256": digest(self.source_raw),
                                         "reconciliationSha256": digest(reconciliation.read_bytes()),
                                         "checkpointInputApprovalSha256": pin,
                                         "approvedUtc": self.recovery["approvedUtc"]}))
            final = ["--reconciliation", reconciliation, "--approval", approval, "--approval-sha256",
                     digest(approval.read_bytes()), source, recovery]
            verified = recovery_fixture.run_verify(*args, *final)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(json.loads(verified.stdout)["checkpointInputApprovalSha256"], pin)

            self.readbacks["db"]["checkpoints"].pop()
            substituted, _ = self.write_inputs(root)
            for options, reason in (([], "verification mode"), (substituted, "differ from the final approval")):
                rejected = recovery_fixture.run_verify(*options, *final)
                self.assertEqual(rejected.returncode, 2, rejected.stderr)
                self.assertIn(reason, rejected.stderr)
                self.assertFalse(rejected.stdout)

    def test_refuses_a_gap_or_conflict_even_after_another_systems_shorter_prefix(self):
        self.readbacks["partner"]["checkpoints"] = self.readbacks["partner"]["checkpoints"][:1]
        rows = self.readbacks["db"]["checkpoints"]
        for bad, reason in (([rows[0], rows[2]], "contiguous"), (rows[:2] + [rows[2] | {"digest": "f" * 64}], "effect")):
            with self.subTest(reason=reason):
                self.readbacks["db"]["checkpoints"] = bad
                with self.assertRaisesRegex(InvalidEvidence, reason):
                    derive_checkpoints(self.source_raw, *self.pinned())

    def test_refuses_crossed_roles_stale_epoch_and_empty_prefix(self):
        saved = self.readbacks["audit"]
        for fields, reason in (
            ({"system": "blob"}, "epoch"), ({"routingEpoch": 12}, "epoch"),
            ({"sourceSha256": "0" * 64}, "epoch"), ({"checkpoints": []}, "no common"),
        ):
            with self.subTest(fields=fields):
                self.readbacks["audit"] = saved | fields
                with self.assertRaisesRegex(InvalidEvidence, reason):
                    derive_checkpoints(self.source_raw, *self.pinned())

    def test_exact_input_pins_reject_substitution(self):
        approval, pin, raw = self.pinned()
        for source, approved, readbacks, reason in (
            (self.source_raw + b"\n", approval, raw, "source"),
            (self.source_raw, approval + b"\n", raw, "approval"),
            (self.source_raw, approval, raw | {"blob": raw["blob"] + b"\n"}, "blob readback"),
            (self.source_raw, approval, {key: raw[key] for key in raw if key != "db"}, "four"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(InvalidEvidence, reason):
                derive_checkpoints(source, approved, pin, readbacks)
