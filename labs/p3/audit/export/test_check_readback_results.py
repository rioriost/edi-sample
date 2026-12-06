from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import hashlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from check_readback_results import MAX_RECORD_BYTES, MAX_RECORDS, UNIT, evaluate, main
from scheduled_readback import Approval, GateError


NOW = datetime(2026, 12, 3, 6, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=30)
TICK = timedelta(microseconds=1)
MACHINE = "1" * 32
READER = "33333333-3333-4333-8333-333333333333"
APPROVAL = Approval("a" * 64, "b" * 64, READER, NOW + LIMIT)


def message(status="healthy", reason="checkpoint_verified", approval=APPROVAL):
    item = {"status": status, "reason": reason}
    if approval is not None:
        item.update(approvalSha256=approval.sha256, checkpointSha256=approval.checkpoint_sha256)
    return item


def event(age=timedelta(seconds=5), invocation="2" * 32, result=None, *, now=NOW):
    recorded_at = now - age
    return {
        "_MACHINE_ID": MACHINE,
        "_SYSTEMD_UNIT": UNIT,
        "_TRANSPORT": "stdout",
        "_SYSTEMD_INVOCATION_ID": invocation,
        "__REALTIME_TIMESTAMP": str(int(recorded_at.timestamp()) * 1_000_000 + recorded_at.microsecond),
        "MESSAGE": json.dumps(message() if result is None else result),
    }


def jsonl(*records):
    return b"".join(json.dumps(record).encode("ascii") + b"\n" for record in records)


class ReadbackResultsTests(unittest.TestCase):
    def verdict(self, *records, as_of=NOW, not_before=None):
        return evaluate(jsonl(*records), MACHINE, APPROVAL, as_of, LIMIT, not_before)

    def test_replays_do_not_extend_freshness_or_satisfy_a_new_run_window(self):
        self.assertEqual(self.verdict(), ("alert", "readback_result_missing"))
        recent = event(age=LIMIT)
        self.assertEqual(self.verdict(recent, recent), ("healthy", "checkpoint_verified"))
        stale = event(age=LIMIT + TICK) | {"receivedAtUtc": NOW.isoformat()}
        self.assertEqual(self.verdict(stale, stale), ("alert", "readback_result_overdue"))
        self.assertEqual(self.verdict(recent, not_before=NOW - LIMIT), ("healthy", "checkpoint_verified"))
        self.assertEqual(self.verdict(recent, recent, not_before=NOW - LIMIT + TICK),
                         ("alert", "readback_result_before_window"))
        for conflict in (recent | {"MESSAGE": json.dumps(message("alert", "checkpoint_drift"))}, event()):
            with self.subTest(conflict=conflict), self.assertRaisesRegex(GateError, "^conflicting_readback_replay$"):
                self.verdict(recent, conflict)

    def test_latest_invocation_wins_by_origin_time_and_distinguishes_failures(self):
        old_healthy = event(age=LIMIT)
        for status, reason in (("alert", "checkpoint_drift"), ("invalid", "blob_observation_failed"),
                               ("invalid", "checkpoint_unverifiable")):
            with self.subTest(reason=reason):
                failed = event(invocation="3" * 32, result=message(status, reason))
                self.assertEqual(self.verdict(failed, old_healthy, old_healthy), (status, reason))
                recovered = event(age=timedelta(seconds=1), invocation="4" * 32)
                self.assertEqual(self.verdict(recovered, failed), ("healthy", "checkpoint_verified"))
        with self.assertRaisesRegex(GateError, "^ambiguous_readback_result$"):
            self.verdict(event(), event(invocation="3" * 32))

    def test_latest_verdict_must_match_both_current_pins(self):
        previous = event(age=LIMIT)
        for status, reason in (("healthy", "checkpoint_verified"), ("alert", "checkpoint_drift"),
                               ("invalid", "blob_observation_failed")):
            for field in ("approvalSha256", "checkpointSha256"):
                with self.subTest(reason=reason, field=field):
                    wrong = event(invocation="3" * 32, result=message(status, reason) | {field: "c" * 64})
                    self.assertEqual(self.verdict(wrong, previous), ("alert", "readback_result_binding_mismatch"))

    def test_preapproval_and_legacy_results_are_unbound(self):
        old_healthy = event(age=LIMIT)
        for status, reason in (("invalid", "approval_unverifiable"), ("healthy", "checkpoint_verified"),
                               ("alert", "checkpoint_drift")):
            with self.subTest(reason=reason):
                unbound = event(invocation="3" * 32, result=message(status, reason, approval=None))
                self.assertEqual(self.verdict(old_healthy, unbound), ("invalid", "readback_result_unbound"))
                self.assertEqual(self.verdict(event(age=timedelta(0)), unbound), ("healthy", "checkpoint_verified"))

    def test_fresh_results_do_not_survive_approval_expiry(self):
        last = APPROVAL.expires - TICK
        fresh = event(age=timedelta(0), now=last)
        self.assertEqual(self.verdict(fresh, as_of=last), ("healthy", "checkpoint_verified"))
        self.assertEqual(self.verdict(fresh, fresh, as_of=APPROVAL.expires), ("alert", "readback_approval_expired"))
        late = event(age=timedelta(0), now=APPROVAL.expires)
        self.assertEqual(self.verdict(late, as_of=APPROVAL.expires), ("alert", "readback_approval_expired"))

    def test_source_time_and_status_are_validated(self):
        for change, reason in (
            ({"_MACHINE_ID": "f" * 32}, "readback_source_mismatch"),
            ({"_SYSTEMD_UNIT": "another.service"}, "readback_source_mismatch"),
            ({"_TRANSPORT": "syslog"}, "readback_source_mismatch"),
            ({"_SYSTEMD_INVOCATION_ID": "0" * 32}, "invalid_readback_record"),
            ({"__REALTIME_TIMESTAMP": "9" * 19}, "invalid_readback_record"),
            ({"__REALTIME_TIMESTAMP": event(age=-TICK)["__REALTIME_TIMESTAMP"]}, "future_readback_record"),
            ({"MESSAGE": json.dumps(message("healthy", "checkpoint_drift"))}, "invalid_readback_message"),
            ({"MESSAGE": json.dumps(message() | {"approvalSha256": None})}, "invalid_readback_message"),
            ({"MESSAGE": '{"status":"healthy","status":"alert"}'}, "invalid_readback_message"),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(GateError, f"^{reason}$"):
                self.verdict(event() | change)

    def test_snapshot_is_bounded_even_when_it_only_contains_replays(self):
        row = jsonl(event())
        for data in (row * (MAX_RECORDS + 1), row[:-1], row[:-1] + b" " * MAX_RECORD_BYTES + b"\n",
                     row.replace(b'"_MACHINE_ID":', b'"_MACHINE_ID": "ignored", "_MACHINE_ID":')):
            with self.subTest(size=len(data)), self.assertRaisesRegex(GateError, "^invalid_readback_snapshot$"):
                evaluate(data, MACHINE, APPROVAL, NOW, LIMIT)

    def test_cli_loads_independent_pin_and_distinguishes_missing_from_unreadable(self):
        with TemporaryDirectory(dir=".") as work, patch("check_readback_results.utc_now", return_value=NOW):
            root = Path(work)
            snapshot, approval, pin = (root / name for name in ("results.jsonl", "approval.json", "approval.sha256"))
            args = ["--snapshot", str(snapshot), "--machine-id", MACHINE, "--approval", str(approval),
                    "--approval-pin", str(pin), "--max-age-seconds", "30"]

            def check(code, status, reason, extra=()):
                out, err = StringIO(), StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(main([*args, *extra]), code)
                self.assertEqual(json.loads(out.getvalue()), {"status": status, "reason": reason})
                self.assertEqual(err.getvalue(), "")

            document = json.dumps({
                "schemaVersion": 1, "checkpointSha256": APPROVAL.checkpoint_sha256,
                "readerClientId": READER, "expiresUtc": "2026-12-03T06:00:30Z",
            }).encode()
            digest = hashlib.sha256(document).hexdigest()
            approval.write_bytes(document)
            pin.write_text(digest + "\n", encoding="ascii")
            check(2, "invalid", "unreadable_readback_snapshot")
            snapshot.touch()
            check(1, "alert", "readback_result_missing")
            snapshot.write_bytes(jsonl(event(result=message() | {"approvalSha256": digest})))
            check(0, "healthy", "checkpoint_verified")
            check(1, "alert", "readback_result_before_window",
                  ("--not-before-utc", "2026-12-03T05:59:55.000001Z"))
            approval.write_bytes(document + b"\n")
            check(2, "invalid", "approval_unverifiable")
            pin.write_text(hashlib.sha256(document + b"\n").hexdigest() + "\n", encoding="ascii")
            check(1, "alert", "readback_result_binding_mismatch")
            original = snapshot.rename(root / "original.jsonl")
            snapshot.symlink_to(original.name)
            check(2, "invalid", "unreadable_readback_snapshot")
