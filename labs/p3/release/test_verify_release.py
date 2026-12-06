import copy
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import verify_attested_release as combined
from verify_release import GateError, fingerprint, verify


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.plan = {
            "sourceCommit": "1" * 40,
            "imageRepository": "edilab.azurecr.io/edi/app",
            "candidateDigest": "sha256:" + "2" * 64,
            "knownGoodDigest": "sha256:" + "3" * 64,
            "expandSha256": "4" * 64,
            "targets": {"dev": "a" * 64, "staging": "b" * 64, "production": "c" * 64},
        }
        sha = fingerprint(self.plan)
        self.request = {
            "planSha256": sha,
            "action": "promote",
            "environment": "production",
            "targetSha256": self.plan["targets"]["production"],
            "desiredDigest": self.plan["candidateDigest"],
            "observedDigest": self.plan["knownGoodDigest"],
            "observedRevision": "edi-app--baseline",
            "observedExpandSha256": self.plan["expandSha256"],
            "candidateCompatible": True,
            "knownGoodCompatible": True,
            "backfill": "verified",
            "workerFence": "verified",
            "previousStages": [
                {"environment": stage, "planSha256": sha, "observedDigest": self.plan["candidateDigest"],
                 "targetSha256": self.plan["targets"][stage], "result": "verified"} for stage in ("dev", "staging")
            ],
        }

    def evidence(self, **overrides):
        request = self.request | overrides
        return {"request": request, "approval": {"decision": "approved", "requestSha256": fingerprint(request)}}

    def test_promotion_uses_exact_candidate_for_every_environment(self):
        for index, stage in enumerate(("dev", "staging", "production")):
            with self.subTest(stage=stage):
                result = verify(self.plan, self.evidence(
                    environment=stage, targetSha256=self.plan["targets"][stage],
                    previousStages=self.request["previousStages"][:index]))
                self.assertEqual(result["requestedImage"], f"{self.plan['imageRepository']}@{self.plan['candidateDigest']}")
                self.assertEqual(result["expectedRevision"], self.request["observedRevision"])

    def test_approval_is_bound_to_the_exact_target_revision_and_plan(self):
        evidence = self.evidence()
        evidence["request"]["observedRevision"] = "edi-app--new-baseline"
        with self.assertRaisesRegex(GateError, "approval does not match"):
            verify(self.plan, evidence)
        changed_plan = self.plan | {"sourceCommit": "5" * 40}
        with self.assertRaisesRegex(GateError, "does not match the release plan"):
            verify(changed_plan, self.evidence())

    def test_blocks_skipped_reordered_failed_or_substituted_prior_stages(self):
        dev, staging = self.request["previousStages"]
        for receipts in ([dev], [staging, dev], [dev, staging | {"result": "failed"}],
                         [dev, staging | {"targetSha256": self.plan["targets"]["dev"]}],
                         [dev, staging | {"observedDigest": self.plan["knownGoodDigest"]}]):
            with self.subTest(receipts=receipts), self.assertRaisesRegex(GateError, "prior stage"):
                verify(self.plan, self.evidence(previousStages=receipts))

    def test_valid_approval_cannot_use_another_environments_target(self):
        with self.assertRaisesRegex(GateError, "not for the planned environment target"):
            verify(self.plan, self.evidence(targetSha256=self.plan["targets"]["staging"]))
        targets = self.plan["targets"] | {"production": self.plan["targets"]["staging"]}
        with self.assertRaisesRegex(GateError, "targets must be distinct"):
            verify(self.plan | {"targets": targets}, self.evidence())

    def test_promotion_stops_on_bad_migration_health_or_uncertain_worker_state(self):
        for overrides in ({"observedExpandSha256": "0" * 64}, {"candidateCompatible": False},
                          {"knownGoodCompatible": False}, {"knownGoodCompatible": 1},
                          {"backfill": "incomplete"}, {"workerFence": "unknown"},
                          {"observedDigest": self.plan["candidateDigest"]},
                          {"desiredDigest": "latest"}):
            with self.subTest(overrides=overrides), self.assertRaises(GateError):
                verify(self.plan, self.evidence(**overrides))

    def test_rollback_uses_only_known_good_and_preserves_compatible_expand(self):
        request = {
            "action": "rollback",
            "desiredDigest": self.plan["knownGoodDigest"],
            "observedDigest": self.plan["candidateDigest"],
            "observedRevision": "edi-app--candidate",
            "candidateCompatible": False,
            "backfill": "failed",
        }
        result = verify(self.plan, self.evidence(**request))
        self.assertEqual(result["requestedImage"], f"{self.plan['imageRepository']}@{self.plan['knownGoodDigest']}")
        for overrides in ({"desiredDigest": "sha256:" + "9" * 64}, {"knownGoodCompatible": False},
                          {"workerFence": "not-fenced"}):
            with self.subTest(overrides=overrides), self.assertRaises(GateError):
                verify(self.plan, self.evidence(**(request | overrides)))

    def test_cli_fails_closed_without_echoing_malformed_evidence(self):
        command = [sys.executable, "-I", "-B", str(Path(__file__).with_name("verify_release.py"))]
        with tempfile.TemporaryDirectory() as temp:
            plan = Path(temp, "plan.json")
            evidence = Path(temp, "evidence.json")
            plan.write_text(json.dumps(self.plan), encoding="utf-8")
            valid = self.evidence()
            evidence.write_text(json.dumps(valid), encoding="utf-8")
            result = subprocess.run(command + [str(plan), str(evidence)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)["action"], "promote")
            invalid = copy.deepcopy(valid)
            invalid["request"]["workerFence"] = "SYNTHETIC_PRIVATE_INPUT"
            evidence.write_text(json.dumps(invalid), encoding="utf-8")
            result = subprocess.run(command + [str(plan), str(evidence)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("SYNTHETIC_PRIVATE_INPUT", result.stderr)

    def combined_inputs(self, evidence, **pin_overrides):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        pins = {
            "planSha256": fingerprint(self.plan), "requestSha256": evidence["approval"]["requestSha256"],
            "repository": "example/edi", "repositoryId": "123456789",
            "workflow": ".github/workflows/release.yml", "releaseRef": "refs/tags/v1.2.3",
            "releaseCommit": self.plan["sourceCommit"], "trustedRootSha256": "f" * 64,
        } | pin_overrides
        raw = json.dumps(pins).encode("ascii")
        for name, data in (("plan", json.dumps(self.plan).encode("ascii")),
                           ("evidence", json.dumps(evidence).encode("ascii")), ("pins", raw)):
            (directory / f"{name}.json").write_bytes(data)
        argv = [str(directory / f"{name}.json") for name in ("plan", "evidence", "pins", "manifest")]
        return argv + ["--approved-pins-sha256", hashlib.sha256(raw).hexdigest(),
                       "--trusted-root", str(directory / "root.jsonl"),
                       "--provenance-bundle", str(directory / "provenance.json"),
                       "--sbom-bundle", str(directory / "sbom.json")]

    def run_combined(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = combined.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_attested_preview_uses_selected_digest_and_its_own_signer_commit(self):
        rollback = self.evidence(action="rollback", desiredDigest=self.plan["knownGoodDigest"],
                                 observedDigest=self.plan["candidateDigest"], observedRevision="edi-app--candidate",
                                 candidateCompatible=False, backfill="failed")
        for evidence, commit in ((self.evidence(), self.plan["sourceCommit"]), (rollback, "9" * 40)):
            with self.subTest(action=evidence["request"]["action"]):
                argv = self.combined_inputs(evidence, releaseCommit=commit)
                with patch.object(combined.intake, "verify", return_value={"result": "attestations-verified"}) as check:
                    code, out, err = self.run_combined(argv)
                self.assertEqual((code, err), (0, ""))
                report = json.loads(out)
                check.assert_called_once()
                inputs = check.call_args.args[0]
                desired = evidence["request"]["desiredDigest"]
                self.assertEqual((inputs.image_repository, inputs.digest, inputs.release_commit),
                                 (self.plan["imageRepository"], desired, commit))
                self.assertEqual(report["release"]["requestedImage"], f"{inputs.image_repository}@{desired}")
                self.assertEqual(report["requestSha256"], evidence["approval"]["requestSha256"])

    def test_combined_gate_rejects_reapproved_revision_or_wrong_candidate_signer(self):
        approved = self.evidence()
        for evidence, pins, reason in (
            (self.evidence(observedRevision="edi-app--replaced"),
             {"requestSha256": approved["approval"]["requestSha256"]}, "not independently pinned"),
            (approved, {"releaseCommit": "9" * 40}, "candidate signing commit differs"),
        ):
            with self.subTest(reason=reason):
                argv = self.combined_inputs(evidence, **pins)
                with patch.object(combined.intake, "verify") as check:
                    code, out, err = self.run_combined(argv)
                check.assert_not_called()
                self.assertEqual((code, out), (1, ""))
                self.assertIn(reason, err)

    def test_combined_gate_cannot_emit_preview_on_pin_tampering_or_attestation_failure(self):
        argv = self.combined_inputs(self.evidence())
        with patch.object(combined.intake, "verify", side_effect=combined.intake.IntakeError(
                "SBOM attestation verification failed")) as check:
            code, out, err = self.run_combined(argv)
            self.assertEqual((code, out), (1, ""))
            self.assertIn("SBOM attestation verification failed", err)
            pins = Path(argv[2])
            pins.write_bytes(pins.read_bytes() + b"\n")
            code, out, err = self.run_combined(argv)
            self.assertEqual((code, out), (1, ""))
            self.assertIn("approved pins hash differs", err)
        check.assert_called_once()

    def test_composed_attestation_rejects_a_different_manifest_before_running_gh(self):
        argv = self.combined_inputs(self.evidence())
        manifest = b'{"schemaVersion":2,"mediaType":"' + combined.intake.OCI_MANIFEST.encode("ascii") + \
            b'","config":{},"layers":[]}\n'
        Path(argv[3]).write_bytes(manifest)
        with patch.object(combined.intake.shutil, "which") as find_gh:
            code, out, err = self.run_combined(argv)
        find_gh.assert_not_called()
        self.assertEqual((code, out), (1, ""))
        self.assertIn("manifest bytes do not match the approved digest", err)


if __name__ == "__main__":
    unittest.main()
