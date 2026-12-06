from contextlib import closing, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

import check_local_reconciliation_heartbeat as heartbeat
import read_local_reconciliation_notices as handoff
import receive_local_reconciliation_notices as recipient
import stage_local_reconciliation as stage
from evaluate_reconciliation import InvalidInput


class NoticeStagingTest(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.directory = Path(private.name)
        self.path = self.directory / stage.STATE_FILE
        self.started = datetime(2026, 12, 1, tzinfo=timezone.utc)

    def sample(self, offset, status, reason):
        stage.record(stage.state_path(self.directory), status, reason, self.started + timedelta(seconds=offset))

    def notices(self):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            return db.execute("""SELECT notification_id, reason, closed_utc IS NULL
                FROM notices ORDER BY opened_utc""").fetchall()

    def test_collection_failure_does_not_close_or_duplicate_audit_notices(self):
        self.sample(0, "alert", "backlog_age_exceeded")
        original, reason, active = self.notices()[0]
        self.assertEqual((UUID(original).version, reason, active), (4, "backlog_age_exceeded", 1))
        self.sample(1, "alert", "backlog_age_exceeded")
        self.sample(2, "invalid", "collection_failed")
        self.sample(3, "invalid", "collection_timeout")
        backlog, failure = self.notices()
        self.assertEqual(backlog, (original, "backlog_age_exceeded", 1))
        self.assertEqual(failure[1:], ("collector_unavailable", 1))

        self.sample(4, "alert", "reconciliation_anomaly")
        self.sample(5, "alert", "backlog_age_exceeded")
        current_backlog, current_failure, anomaly = self.notices()
        self.assertEqual(current_backlog, backlog)
        self.assertEqual(current_failure, (*failure[:2], 0))
        self.assertEqual(anomaly[1:], ("reconciliation_anomaly", 1))
        self.sample(6, "healthy", "within_limits")
        self.assertEqual([row[2] for row in self.notices()], [0, 0, 0])
        self.sample(7, "alert", "backlog_age_exceeded")
        self.assertEqual(self.notices()[-1][1:], ("backlog_age_exceeded", 1))
        self.assertNotEqual(self.notices()[-1][0], original)

    def test_out_of_order_samples_do_not_resolve_a_newer_failure(self):
        self.sample(2, "invalid", "collection_failed")
        for offset in (0, 2):
            with self.assertRaisesRegex(InvalidInput, "notice_sample_out_of_order"):
                self.sample(offset, "healthy", "within_limits")
        self.assertEqual([row[1:] for row in self.notices()], [("collector_unavailable", 1)])

    def test_storage_error_is_not_a_healthy_result(self):
        self.path.write_bytes(b"corrupt lab state")
        self.path.chmod(0o600)
        out = io.StringIO()
        with patch.object(stage, "collect_status", return_value=("healthy", "within_limits")), redirect_stdout(out):
            self.assertEqual(stage.main([str(self.directory), "/fixture/psql", "/fixture", "60"]), 2)
        self.assertEqual(out.getvalue(), '{"status":"invalid","reason":"notice_state_unavailable"}\n')
        self.assertEqual(self.path.read_bytes(), b"corrupt lab state")

    def test_state_symlink_and_insecure_mode_are_denied_before_capture(self):
        target = self.directory / "fixture"
        target.write_bytes(b"unchanged")
        target.chmod(0o600)
        self.path.symlink_to(target)
        with patch.object(stage, "collect_status") as collect:
            for symlink in (True, False):
                if not symlink:
                    self.path.unlink()
                    self.path.touch()
                    self.path.chmod(0o644)
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(stage.main([str(self.directory), "/fixture/psql", "/fixture", "60"]), 2)
                self.assertEqual(out.getvalue(), '{"status":"invalid","reason":"unsafe_notice_state"}\n')
            collect.assert_not_called()
        self.assertEqual(target.read_bytes(), b"unchanged")

    def test_missing_heartbeat_does_not_create_state(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(heartbeat.main([str(self.directory), "60"]), 1)
        self.assertEqual(out.getvalue(), '{"status":"alert","reason":"heartbeat_missing"}\n')
        self.assertFalse(self.path.exists())
        stage.state_path(self.directory)
        self.assertIsNone(heartbeat.read_heartbeat(self.directory))
        self.assertEqual(self.path.stat().st_size, 0)

    def test_heartbeat_grace_is_inclusive_even_during_a_collection_failure(self):
        self.sample(0, "invalid", "collection_failed")
        original = self.path.read_bytes()
        started = heartbeat.read_heartbeat(self.directory)
        limit = timedelta(minutes=1)
        self.assertEqual(heartbeat.evaluate_heartbeat(started, self.started + limit, limit),
                         ("healthy", "heartbeat_current"))
        self.assertEqual(heartbeat.evaluate_heartbeat(started, self.started + limit + timedelta(microseconds=1), limit),
                         ("alert", "heartbeat_overdue"))
        with self.assertRaisesRegex(InvalidInput, "future_heartbeat"):
            heartbeat.evaluate_heartbeat(started, self.started - timedelta(microseconds=1), limit)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual([row[1:] for row in self.notices()], [("collector_unavailable", 1)])

    def test_invalid_stored_timestamp_never_appears_in_output(self):
        self.sample(0, "healthy", "within_limits")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE last_sample SET started_utc = 'DO_NOT_PRINT_STATE'")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(heartbeat.main([str(self.directory), "60"]), 2)
        self.assertEqual(out.getvalue(), '{"status":"invalid","reason":"invalid_heartbeat"}\n')

    def test_notice_handoff_pages_closed_episodes_without_marking_them_delivered(self):
        for i in range(17):
            self.sample(i * 2, "alert", "backlog_age_exceeded")
            self.sample(i * 2 + 1, "healthy", "within_limits")
        past = self.notices()
        self.assertTrue(all(not active for _, _, active in past))
        original = self.path.read_bytes()
        clock = self.started + timedelta(minutes=1)
        first = handoff.read_notices(self.directory, None, clock)
        self.assertEqual(first, {
            "notices": [{"notificationId": ident, "reason": reason} for ident, reason, _ in past[:16]],
            "after": past[15][0],
            "hasMore": True,
        })
        self.assertEqual(handoff.read_notices(self.directory, None, clock), first)
        second = handoff.read_notices(self.directory, first["after"], clock)
        self.assertEqual(second, {
            "notices": [{"notificationId": past[-1][0], "reason": "backlog_age_exceeded"}],
            "after": past[-1][0],
            "hasMore": False,
        })
        self.assertEqual(handoff.read_notices(self.directory, second["after"], clock),
                         {"notices": [], "after": second["after"], "hasMore": False})
        self.assertEqual(self.path.read_bytes(), original)
        self.sample(40, "invalid", "collection_failed")
        later = handoff.read_notices(self.directory, second["after"], clock)
        self.assertEqual(later["notices"], [
            {"notificationId": self.notices()[-1][0], "reason": "collector_unavailable"}])

    def test_notice_handoff_rejects_missing_state_unknown_cursor_and_invalid_rows(self):
        clock = self.started + timedelta(minutes=1)
        with self.assertRaisesRegex(InvalidInput, "notice_state_not_initialized"):
            handoff.read_notices(self.directory, None, clock)
        self.assertFalse(self.path.exists())
        self.sample(0, "alert", "backlog_age_exceeded")
        with self.assertRaisesRegex(InvalidInput, "unknown_notice_cursor"):
            handoff.read_notices(self.directory, "00000000-0000-4000-8000-000000000000", clock)
        with self.assertRaisesRegex(InvalidInput, "invalid_notice_cursor"):
            handoff.read_notices(self.directory, "not-a-notice", clock)
        with self.assertRaisesRegex(InvalidInput, "invalid_notice_sample"):
            handoff.read_notices(self.directory, None, self.started - timedelta(microseconds=1))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE notices SET reason='DO_NOT_PRINT_STATE'")
        out = io.StringIO()
        with patch.object(handoff, "datetime", wraps=datetime) as local, redirect_stdout(out):
            local.now.return_value = clock
            self.assertEqual(handoff.main([str(self.directory)]), 2)
        self.assertEqual(out.getvalue(), '{"status":"invalid","reason":"invalid_notice"}\n')

    def test_inbox_durably_advances_only_after_the_entire_page_commits(self):
        destination = self.directory / "inbox"
        destination.mkdir(mode=0o700)
        inbox = destination / recipient.INBOX_FILE

        def clock():
            return self.started + timedelta(minutes=1)

        self.sample(0, "healthy", "within_limits")
        self.assertEqual(recipient.receive_once(self.directory, destination, clock),
                         {"received": 0, "hasMore": False})
        self.sample(1, "alert", "backlog_age_exceeded")
        self.sample(2, "invalid", "collection_failed")
        self.sample(3, "healthy", "within_limits")
        expected = [(ident, reason) for ident, reason, _ in self.notices()]
        original = self.path.read_bytes()
        with closing(sqlite3.connect(inbox)) as db, db:
            db.execute("""CREATE TRIGGER fail_second BEFORE INSERT ON received
                WHEN NEW.reason = 'collector_unavailable'
                BEGIN SELECT RAISE(ABORT, 'fixture failed receipt'); END""")
        with self.assertRaisesRegex(InvalidInput, "inbox_state_unavailable"):
            recipient.receive_once(self.directory, destination, clock)
        with closing(sqlite3.connect(inbox)) as db, db:
            self.assertEqual(db.execute("SELECT notification_id FROM received").fetchall(), [])
            db.execute("DROP TRIGGER fail_second")

        self.assertEqual(recipient.receive_once(self.directory, destination, clock),
                         {"received": 2, "hasMore": False})
        self.assertEqual(recipient.receive_once(self.directory, destination, clock),
                         {"received": 0, "hasMore": False})
        with closing(sqlite3.connect(inbox.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT notification_id, reason, received_utc FROM received ORDER BY sequence").fetchall()
        self.assertEqual(rows, [(ident, reason, "2026-12-01T00:01:00.000000Z") for ident, reason in expected])
        self.assertEqual(self.path.read_bytes(), original)

    def test_inbox_refuses_same_directory_and_a_different_notice_stream(self):
        destination = self.directory / "inbox"
        different = self.directory / "unrelated"
        for directory in (destination, different):
            directory.mkdir(mode=0o700)
        self.sample(0, "alert", "backlog_age_exceeded")
        stage.record(stage.state_path(different), "alert", "reconciliation_anomaly", self.started)

        def clock():
            return self.started + timedelta(seconds=1)

        with self.assertRaisesRegex(InvalidInput, "inbox_directory_not_separate"):
            recipient.receive_once(self.directory, self.directory, clock)
        self.assertFalse((self.directory / recipient.INBOX_FILE).exists())
        self.assertEqual(recipient.receive_once(self.directory, destination, clock)["received"], 1)
        with self.assertRaisesRegex(InvalidInput, "inbox_source_mismatch"):
            recipient.receive_once(different, destination, clock)
        self.assertEqual(recipient.receive_once(self.directory, destination, clock)["received"], 0)


if __name__ == "__main__":
    unittest.main()
