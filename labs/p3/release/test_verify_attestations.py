import contextlib
import copy
import io
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

import verify_attestations as intake


class AttestationIntakeTests(unittest.TestCase):
    def setUp(self):
        self.inputs = self.enterContext(intake.private_workspace())
        self.manifest = self.inputs / "input.json"
        self.manifest_data = b'{"schemaVersion":2,"mediaType":"' + intake.OCI_MANIFEST.encode() + b'","config":{},"layers":[]}\n'
        self.manifest.write_bytes(self.manifest_data)
        self.root = self.inputs / "trusted_root.jsonl"
        self.root_data = b"fixture root, not trust material\n"
        self.root.write_bytes(self.root_data)
        self.provenance = self.inputs / "provenance.json"
        self.provenance.write_bytes(b"fixture provenance, not a signature")
        self.sbom = self.inputs / "sbom.jsonl"
        self.sbom.write_bytes(b"fixture SBOM, not a signature\n")
        self.repo = "example/edi"
        self.repo_id = "123456789"
        self.workflow = ".github/workflows/release.yml"
        self.ref = "refs/tags/v1.2.3"
        self.commit = "1" * 40
        self.repo_uri = f"https://github.com/{self.repo}"
        self.identity = f"{self.repo_uri}/{self.workflow}@{self.ref}"
        self.image = "registry.example/edi/app"
        self.digest = intake.hash_hex(self.manifest_data)
        self.argv = [
            str(self.manifest), "--trusted-root", str(self.root), "--root-sha256", intake.hash_hex(self.root_data),
            "--repository", self.repo, "--repository-id", self.repo_id, "--workflow", self.workflow,
            "--release-ref", self.ref, "--release-commit", self.commit, "--image-repository", self.image,
            "--digest", "sha256:" + self.digest, "--provenance-bundle", str(self.provenance),
            "--sbom-bundle", str(self.sbom),
        ]
        self.version = b"gh version 2.106.0 (2026-11-25)\n"
        self.help = b"\n".join(b"      " + flag.encode() + b" string" for flag in sorted(intake.VERIFY_FLAGS))
        self.gh = self.enterContext(patch.object(intake.shutil, "which", return_value="/approved/bin/gh"))
        self.run = self.enterContext(patch.object(intake.subprocess, "run"))
        self.run.side_effect = self.fake_gh
        self.responses = {kind: (0, json.dumps([self.row(kind)]).encode()) for kind in (intake.PROVENANCE, intake.SBOM)}

    def row(self, predicate):
        body = ({"buildDefinition": {"buildType": "https://example.test/build"},
                 "runDetails": {"builder": {"id": "https://example.test/runner"}}}
                if predicate == intake.PROVENANCE else
                {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "dataLicense": "CC0-1.0",
                 "name": "Fixture", "documentNamespace": "https://example.test/spdx/fixture"})
        return {
            "attestation": {"bundle": "intentionally not a real bundle"},
            "verificationResult": {
                "signature": {"certificate": {
                    "issuer": intake.OIDC_ISSUER, "sourceRepositoryURI": self.repo_uri,
                    "subjectAlternativeName": self.identity, "sourceRepositoryIdentifier": self.repo_id,
                    "sourceRepositoryRef": self.ref, "sourceRepositoryDigest": self.commit,
                    "buildSignerURI": self.identity, "buildSignerDigest": self.commit, "buildConfigURI": self.identity,
                    "buildConfigDigest": self.commit,
                }},
                "verifiedTimestamps": [{"type": "TimestampAuthority"}],
                "statement": {
                    "_type": intake.STATEMENT, "subject": [{"name": self.image, "digest": {"sha256": self.digest}}],
                    "predicateType": predicate, "predicate": body,
                },
            },
        }

    def fake_gh(self, command, **settings):
        del settings
        if command[1:] == ["--version"]:
            code, payload = 0, self.version
        elif command[1:] == ["attestation", "verify", "--help"]:
            code, payload = 0, self.help
        else:
            code, payload = self.responses[command[command.index("--predicate-type") + 1]]
        return subprocess.CompletedProcess(command, code, payload)

    def run_intake(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = intake.main(self.argv)
        return code, out.getvalue(), err.getvalue()

    def test_both_predicates_use_the_same_pinned_manifest_and_root_snapshots(self):
        seen = []

        def verify_snapshot(command, **settings):
            if "--predicate-type" in command:
                options = dict(zip(command[4::2], command[5::2]))
                manifest = Path(command[3])
                self.assertTrue(manifest.is_absolute())
                self.assertNotEqual(manifest, self.manifest)
                self.assertEqual(manifest.read_bytes(), self.manifest_data)
                self.assertEqual(Path(options["--custom-trusted-root"]).read_bytes(), self.root_data)
                self.assertEqual(options["--hostname"], "github.com")
                self.assertEqual(options["--repo"], self.repo)
                self.assertEqual(options["--cert-identity"], self.identity)
                self.assertEqual(options["--source-ref"], self.ref)
                self.assertEqual(options["--source-digest"], self.commit)
                self.assertEqual(options["--signer-digest"], self.commit)
                self.assertNotIn("--bundle-from-oci", options)
                self.assertNotIn("GH_TOKEN", settings["env"])
                self.assertNotIn("HTTPS_PROXY", settings["env"])
                self.assertEqual(settings["env"]["GH_NO_UPDATE_NOTIFIER"], "1")
                self.assertEqual(settings["env"]["GH_TELEMETRY"], "false")
                seen.append((options["--predicate-type"], manifest, Path(options["--bundle"]).read_bytes()))
                self.manifest.write_bytes(b"mutated import")
                self.root.write_bytes(b"mutated root import")
            return self.fake_gh(command, **settings)

        self.run.side_effect = verify_snapshot
        with patch.dict(os.environ, {"GH_TOKEN": "fixture", "HTTPS_PROXY": "fixture"}):
            code, out, err = self.run_intake()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([item[0] for item in seen], [intake.PROVENANCE, intake.SBOM])
        self.assertEqual(seen[0][1], seen[1][1])
        self.assertEqual([item[2] for item in seen], [self.provenance.read_bytes(), self.sbom.read_bytes()])
        self.assertFalse(seen[0][1].exists())
        self.assertEqual(json.loads(out)["image"], f"{self.image}@sha256:{self.digest}")

    def test_blocks_wrong_manifest_or_trusted_root_bytes_before_starting_gh(self):
        for path, data, message in (
            (self.manifest, self.manifest_data, "manifest bytes do not match"),
            (self.root, self.root_data, "trusted root bytes do not match"),
        ):
            with self.subTest(path=path.name):
                path.write_bytes(data + b" ")
                code, out, err = self.run_intake()
                path.write_bytes(data)
                self.assertEqual((code, out), (1, ""))
                self.assertIn(message, err)
                self.run.assert_not_called()

    def test_unreviewed_gh_or_missing_offline_flag_never_reaches_verification(self):
        original_version = self.version
        self.version = b"gh version 2.107.0\n"
        self.assertEqual(self.run_intake()[:2], (1, ""))
        self.assertEqual(self.run.call_count, 1)
        self.run.reset_mock()
        self.version = original_version
        self.help = self.help.replace(b"--custom-trusted-root", b"--unsupported")
        code, out, err = self.run_intake()
        self.assertEqual((code, out), (1, ""))
        self.assertIn("required flags", err)
        self.assertEqual(self.run.call_count, 2)

    def test_good_provenance_cannot_substitute_for_failed_sbom_verification(self):
        verified_shape = self.responses[intake.SBOM][1]
        self.responses[intake.SBOM] = (1, verified_shape + b" fixture diagnostic")
        code, out, err = self.run_intake()
        self.assertEqual((code, out), (1, ""))
        self.assertIn("SBOM attestation verification failed", err)
        self.assertNotIn("fixture diagnostic", err)
        self.assertEqual(self.run.call_count, 4)

    def test_requires_matching_certificate_predicate_and_single_named_subject_in_verified_result(self):
        original = self.row(intake.SBOM)
        altered = []
        for field, value in (("sourceRepositoryIdentifier", "987654321"),
                             ("buildSignerDigest", "2" * 40),
                             ("buildSignerURI", self.identity.replace("release.yml", "other.yml")),
                             ("subjectAlternativeName", self.identity + "-other")):
            row = copy.deepcopy(original)
            row["verificationResult"]["signature"]["certificate"][field] = value
            altered.append((field, row))
        missing_signer = copy.deepcopy(original)
        del missing_signer["verificationResult"]["signature"]["certificate"]["buildSignerURI"]
        altered.append(("missing buildSignerURI", missing_signer))
        for field, value in (("predicateType", intake.PROVENANCE), ("predicate", {}),
                             ("subject", [{"name": self.image + "-other", "digest": {"sha256": self.digest}},
                                          {"name": self.image, "digest": {"sha256": "0" * 64}}])):
            row = copy.deepcopy(original)
            row["verificationResult"]["statement"][field] = value
            altered.append((field, row))
        for field, row in altered:
            with self.subTest(field=field):
                self.responses[intake.SBOM] = (0, json.dumps([row]).encode())
                code, out, err = self.run_intake()
                self.assertEqual((code, out), (1, ""))
                self.assertIn("no verified SBOM statement", err)

    def test_signed_predicate_label_does_not_substitute_for_document_metadata(self):
        for predicate, label, changes in (
            (intake.SBOM, "SBOM", {"spdxVersion": "SPDX-2.2"}),
            (intake.SBOM, "SBOM", {"SPDXID": None}),
            (intake.PROVENANCE, "provenance", {"runDetails": {"builder": {"id": " "}}}),
            (intake.PROVENANCE, "provenance", {"buildDefinition": {"buildType": 42}}),
        ):
            with self.subTest(changes=changes):
                row = self.row(predicate)
                row["verificationResult"]["statement"]["predicate"].update(changes)
                original = self.responses[predicate]
                self.responses[predicate] = (0, json.dumps([row]).encode())
                code, out, err = self.run_intake()
                self.responses[predicate] = original
                self.assertEqual((code, out), (1, ""))
                self.assertIn(f"no verified {label} statement", err)


if __name__ == "__main__":
    unittest.main()
