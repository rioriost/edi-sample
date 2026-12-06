from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import hashlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from reconcile_blob import CheckpointMismatch, ObservationError
from scheduled_readback import main
from test_reconcile_blob import DIGEST, FIRST, LEDGER, PAYLOAD


READER = "33333333-3333-4333-8333-333333333333"
NOW = datetime(2026, 12, 3, 6, tzinfo=timezone.utc)
EXPIRES = datetime(2026, 12, 3, 6, 1, tzinfo=timezone.utc)


class ScheduledReadbackTests(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(TemporaryDirectory(dir=".")))
        self.approval = work / "approval.json"
        self.pin = work / "approval.sha256"
        self.checkpoint = work / "checkpoint.json"
        self.argv = ["--approval", str(self.approval), "--approval-pin", str(self.pin),
                     "--checkpoint", str(self.checkpoint)]
        checkpoint = json.dumps({
            "schemaVersion": 1,
            "target": {"account": "syntheticaudit", "ledgerId": LEDGER},
            "batches": [{"batchId": 1, "size": len(PAYLOAD), "sha256": DIGEST}],
        }).encode()
        self.checkpoint.write_bytes(checkpoint)
        self.approved = {
            "schemaVersion": 1,
            "checkpointSha256": hashlib.sha256(checkpoint).hexdigest(),
            "readerClientId": READER,
            "expiresUtc": "2026-12-03T06:01:00Z",
        }
        self.stage(json.dumps(self.approved).encode())
        self.clock = self.enterContext(patch("scheduled_readback.utc_now", return_value=NOW))
        self.observe = self.enterContext(patch("scheduled_readback.reconcile_azure"))

    def stage(self, raw):
        self.approval.write_bytes(raw)
        self.approval_sha256 = hashlib.sha256(raw).hexdigest()
        self.checkpoint_sha256 = json.loads(raw)["checkpointSha256"]
        self.pin.write_text(self.approval_sha256 + "\n", encoding="ascii")

    def assert_run(self, code, status, reason, argv=None):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(self.argv if argv is None else argv), code)
        expected = {"status": status, "reason": reason}
        if reason not in {"invalid_arguments", "approval_unverifiable"}:
            expected.update(approvalSha256=self.approval_sha256, checkpointSha256=self.checkpoint_sha256)
        self.assertEqual(out.getvalue(), json.dumps(expected, separators=(",", ":")) + "\n")
        self.assertEqual(err.getvalue(), "")

    def test_approval_selects_exact_checkpoint_and_reader(self):
        self.assert_run(0, "healthy", "checkpoint_verified")
        self.observe.assert_called_once_with("syntheticaudit", LEDGER, {FIRST: (len(PAYLOAD), DIGEST)}, READER)

    def test_missing_pin_approval_or_checkpoint_fails_before_observation(self):
        self.assert_run(2, "invalid", "invalid_arguments", [*self.argv, "--reader-client-id", "untrusted-reader"])
        for path, reason in ((self.pin, "approval_unverifiable"), (self.approval, "approval_unverifiable"),
                             (self.checkpoint, "checkpoint_unverifiable")):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.unlink()
                self.assert_run(2, "invalid", reason)
                path.write_bytes(original)
        self.pin.write_bytes(b"not-a-digest\n")
        self.assert_run(2, "invalid", "approval_unverifiable")
        self.observe.assert_not_called()

    def test_unpinned_or_invalid_approval_cannot_change_reader(self):
        self.approval.write_text(json.dumps({**self.approved, "readerClientId": "11111111-1111-4111-8111-111111111111"}))
        self.assert_run(2, "invalid", "approval_unverifiable")
        for raw in (
            json.dumps({**self.approved, "readerClientId": "00000000-0000-0000-0000-000000000000"}).encode(),
            json.dumps({**self.approved, "expiresUtc": "2026-12-03T06:01:00"}).encode(),
            json.dumps(self.approved).replace('"schemaVersion": 1', '"schemaVersion": 1, "schemaVersion": 1').encode(),
        ):
            with self.subTest(raw=raw):
                self.stage(raw)
                self.assert_run(2, "invalid", "approval_unverifiable")
        self.observe.assert_not_called()

    def test_checkpoint_substitution_or_invalid_pinned_checkpoint_fails_closed(self):
        other = self.checkpoint.read_bytes().replace(b"syntheticaudit", b"unapproved")
        self.checkpoint.write_bytes(other)
        self.assert_run(2, "invalid", "checkpoint_unverifiable")
        invalid = other.replace(b'"schemaVersion": 1', b'"schemaVersion": 2')
        self.checkpoint.write_bytes(invalid)
        self.stage(json.dumps({**self.approved, "checkpointSha256": hashlib.sha256(invalid).hexdigest()}).encode())
        self.assert_run(2, "invalid", "checkpoint_unverifiable")
        target = self.checkpoint.rename(self.checkpoint.with_name("regular.json"))
        self.checkpoint.symlink_to(target)
        self.stage(json.dumps({**self.approved, "checkpointSha256": hashlib.sha256(other).hexdigest()}).encode())
        target.write_bytes(other)
        self.assert_run(2, "invalid", "checkpoint_unverifiable")
        self.observe.assert_not_called()

    def test_drift_and_observation_errors_emit_fixed_approval_bound_verdicts(self):
        for failure, code, status, reason in (
            (CheckpointMismatch("private object name"), 1, "alert", "checkpoint_drift"),
            (ObservationError("private account"), 2, "invalid", "blob_observation_failed"),
        ):
            with self.subTest(failure=type(failure)):
                self.observe.side_effect = failure
                self.assert_run(code, status, reason)

    def test_internal_error_does_not_emit_a_checkpoint_verdict(self):
        self.observe.side_effect = RuntimeError("internal failure")
        with redirect_stdout(out := StringIO()), self.assertRaises(RuntimeError):
            main(self.argv)
        self.assertEqual(out.getvalue(), "")

    def test_expiry_at_entry_or_completion_never_returns_healthy(self):
        self.clock.return_value = EXPIRES
        self.assert_run(2, "invalid", "approval_expired")
        self.observe.assert_not_called()

        def finish_after_expiry(*_args):
            self.clock.return_value = EXPIRES

        self.clock.return_value = NOW
        self.observe.side_effect = finish_after_expiry
        self.assert_run(2, "invalid", "approval_expired")
        self.observe.assert_called_once()

    def test_inflight_clock_rollback_does_not_extend_expiry(self):
        elapsed = 0

        def finish_after_rollback(*_args):
            nonlocal elapsed
            elapsed = 60
            self.clock.return_value = NOW - timedelta(seconds=10)

        self.observe.side_effect = finish_after_rollback
        with patch("scheduled_readback.monotonic", side_effect=lambda: elapsed):
            self.assert_run(2, "invalid", "approval_expired")
        self.observe.assert_called_once()
