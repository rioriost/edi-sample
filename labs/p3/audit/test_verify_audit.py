import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import verify_audit

FIXTURES = Path(__file__).with_name("fixtures")
SENTINEL = "DO_NOT_PRINT_INPUT"


class AuditVerifierTest(unittest.TestCase):
    def setUp(self):
        self.manifest = (FIXTURES / "manifest.json").read_bytes()
        self.evidence = (FIXTURES / "evidence.json").read_bytes()
        self.records = json.loads(self.evidence)

    def run_cli(self, evidence, manifest=None):
        if manifest is None:
            manifest = self.manifest
        if not isinstance(evidence, bytes):
            evidence = json.dumps(evidence).encode("utf-8")
        out, err = io.StringIO(), io.StringIO()
        with patch.object(verify_audit, "open", create=True,
                          side_effect=[io.BytesIO(manifest), io.BytesIO(evidence)]):
            with redirect_stdout(out), redirect_stderr(err):
                status = verify_audit.main([f"{SENTINEL}-manifest", f"{SENTINEL}-evidence"])
        return status, out.getvalue(), err.getvalue()

    def assert_rejected(self, evidence, reason, manifest=None):
        status, out, err = self.run_cli(evidence, manifest)
        self.assertEqual(status, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, f"audit verification failed: {reason}\n")

    def test_matching_two_tenant_export(self):
        out = io.StringIO()
        with redirect_stdout(out):
            status = verify_audit.main([str(FIXTURES / "manifest.json"), str(FIXTURES / "evidence.json")])
        self.assertEqual(status, 0)
        self.assertEqual(out.getvalue(), "audit verification passed\n")

    def test_reformatted_records_match(self):
        reformatted = json.dumps(self.records, sort_keys=True, separators=(",", ":")).encode("ascii")
        status, _, error = self.run_cli(reformatted)
        self.assertEqual(status, 0)
        self.assertEqual(error, "")

    def test_gap_duplicate_reorder_missing_tail_and_extra(self):
        records = self.records
        cases = {
            "gap": (records[:1] + records[2:], "invalid evidence sequence at position 2"),
            "duplicate": (records[:1] + records[:1] + records[2:], "invalid evidence sequence at position 2"),
            "reorder": (records[1::-1] + records[2:], "invalid evidence sequence at position 1"),
            "missing tail": (records[:-1], "evidence record count differs from manifest"),
            "extra": (records + [dict(records[-1], sequence=6)], "evidence record count differs from manifest"),
        }
        for case, (evidence, reason) in cases.items():
            with self.subTest(case=case):
                self.assert_rejected(evidence, reason)

    def test_well_formed_tenant_tampering(self):
        modified = dict(self.records[0], tenant_id=self.records[1]["tenant_id"])
        self.assert_rejected([modified, *self.records[1:]], "evidence digest differs at position 1")

    def test_evidence_has_only_exact_metadata_fields(self):
        unexpected = dict(self.records[0], **{SENTINEL: SENTINEL})
        missing = dict(self.records[0])
        del missing["ack_id"]
        for modified in (unexpected, missing):
            with self.subTest(keys=modified.keys()):
                self.assert_rejected([modified, *self.records[1:]], "invalid evidence fields at position 1")

    def test_rejects_noncanonical_values(self):
        cases = [
            ("sequence", True),
            ("sequence", 1.0),
            ("sequence", 0),
            ("sequence", verify_audit.MAX_RECORDS + 1),
            ("actor_id", self.records[0]["actor_id"].upper()),
            ("trace_id", "00000000-0000-0000-0000-000000000000"),
            ("message_sha256", "z" * 64),
            ("new_state", SENTINEL),
            ("approval_id", {"data": SENTINEL}),
        ]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                modified = dict(self.records[0], **{field: value})
                violation = "sequence" if field == "sequence" else "metadata"
                self.assert_rejected([modified, *self.records[1:]], f"invalid evidence {violation} at position 1")

    def test_malformed_json_and_duplicate_keys_do_not_echo_input(self):
        duplicate = self.evidence.replace(b'"sequence": 1', b'"sequence": 1, "sequence": 1', 1)
        for malformed in (duplicate, f'["{SENTINEL}'.encode("ascii"), b"\xff"):
            self.assert_rejected(malformed, "invalid evidence JSON")

    def test_manifest_validation(self):
        misordered = json.loads(self.manifest)
        misordered[0]["sequence"] = 2
        invalid_digest = json.loads(self.manifest)
        invalid_digest[0]["record_sha256"] = SENTINEL
        self.assert_rejected(self.evidence, "invalid manifest sequence at position 1",
                             json.dumps(misordered).encode("ascii"))
        self.assert_rejected(self.evidence, "invalid manifest digest at position 1",
                             json.dumps(invalid_digest).encode("ascii"))

    def test_oversized_input(self):
        self.assert_rejected(b" " * (verify_audit.MAX_INPUT_BYTES + 1), "evidence exceeds the byte limit")

    def test_file_read_failure_does_not_echo_path(self):
        err = io.StringIO()
        with patch.object(verify_audit, "open", create=True, side_effect=OSError(SENTINEL)), redirect_stderr(err):
            status = verify_audit.main([SENTINEL, SENTINEL])
        self.assertEqual(status, 1)
        self.assertEqual(err.getvalue(), "audit verification failed: cannot read manifest\n")


if __name__ == "__main__":
    unittest.main()
