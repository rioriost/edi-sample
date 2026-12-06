from contextlib import closing, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from evaluate_reconciliation import InvalidInput
from read_local_reconciliation_notices import read_notices
from stage_local_reconciliation import record, state_path
import sql_queue_notices as sql_queue
import transfer_reconciliation_notices as transfer


NAMESPACE = "fixture-audit.servicebus.windows.net"
OTHER_NAMESPACE = "other-fixture.servicebus.windows.net"
AS_OF = datetime(2026, 12, 1, tzinfo=timezone.utc)


class NoticeTransferTest(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name)
        self.source, self.journal, self.inbox = (root / name for name in ("source", "journal", "inbox"))
        for directory in (self.source, self.journal, self.inbox):
            directory.mkdir(mode=0o700)
        self.source_path = state_path(self.source)
        self.cursor_path = self.journal / transfer.CURSOR_FILE
        self.inbox_path = self.inbox / transfer.INBOX_FILE
        record(self.source_path, "alert", "backlog_age_exceeded", AS_OF - timedelta(seconds=2))
        record(self.source_path, "invalid", "collection_failed", AS_OF - timedelta(seconds=1))
        self.expected = [(item["notificationId"], item["reason"].encode("ascii"))
                         for item in read_notices(self.source, None, AS_OF)["notices"]]

    def publish(self, send, *, namespace=NAMESPACE, source=None):
        return transfer.publish_once(source or self.source, self.journal, namespace, AS_OF, send)

    def settle(self, message, complete, *, namespace=NAMESPACE, received_at=AS_OF):
        return transfer.settle_notice(self.inbox, namespace, *message, received_at, complete)

    def read_rows(self, path, query):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            return db.execute(query).fetchall()

    def test_ambiguous_send_and_settlement_retry_keep_the_original_notice(self):
        broker = []
        original = self.source_path.read_bytes()

        def accepted_but_reply_lost(*message):
            broker.append(message)
            raise TimeoutError("fixture lost send response")

        with self.assertRaises(TimeoutError):
            self.publish(accepted_but_reply_lost)
        self.assertEqual(self.read_rows(self.cursor_path, "SELECT accepted_id FROM checkpoint"), [(None,)])
        unused = Mock()
        with self.assertRaisesRegex(InvalidInput, "publisher_binding_mismatch"):
            self.publish(unused, namespace=OTHER_NAMESPACE)
        unused.assert_not_called()

        self.assertEqual(self.publish(lambda *m: broker.append(m)), {"brokerAccepted": 1, "hasMore": True})
        self.assertEqual(self.publish(lambda *m: broker.append(m)), {"brokerAccepted": 1, "hasMore": False})
        self.assertEqual(self.publish(unused), {"brokerAccepted": 0, "hasMore": False})
        unused.assert_not_called()
        self.assertEqual(broker, [self.expected[0], *self.expected])
        first_id = self.expected[0][0]
        receipt_query = "SELECT notification_id, reason, received_utc FROM received ORDER BY received_utc"
        first_receipt = (first_id, "backlog_age_exceeded", "2026-12-01T00:00:00.000000Z")

        def receipt_committed_but_complete_reply_lost():
            self.assertEqual(self.read_rows(self.inbox_path, receipt_query), [first_receipt])
            raise TimeoutError("fixture lost completion response")

        with self.assertRaises(TimeoutError):
            self.settle(broker[0], receipt_committed_but_complete_reply_lost)
        complete = Mock()
        later = AS_OF + timedelta(seconds=1)
        self.assertEqual(self.settle(broker[1], complete, received_at=later), "duplicate")
        self.assertEqual(self.settle(broker[2], complete, received_at=later), "stored")
        self.assertEqual(complete.call_count, 2)
        self.assertEqual(self.read_rows(self.inbox_path, receipt_query), [
            first_receipt, (self.expected[1][0], "collector_unavailable", "2026-12-01T00:00:01.000000Z"),
        ])
        self.assertEqual(self.source_path.read_bytes(), original)

    def test_failed_journal_write_after_send_retries_the_same_id(self):
        send = Mock()

        def reject_first_send(*_message):
            raise TimeoutError("fixture unavailable")

        with self.assertRaises(TimeoutError):
            self.publish(reject_first_send)
        with closing(sqlite3.connect(self.cursor_path)) as db, db:
            db.execute("""CREATE TRIGGER fail_cursor BEFORE UPDATE ON checkpoint
                BEGIN SELECT RAISE(ABORT, 'fixture failed checkpoint'); END""")
        with self.assertRaisesRegex(InvalidInput, "publisher_journal_unavailable"):
            self.publish(send)
        send.assert_called_once_with(*self.expected[0])
        with closing(sqlite3.connect(self.cursor_path)) as db, db:
            self.assertIsNone(db.execute("SELECT accepted_id FROM checkpoint").fetchone()[0])
            db.execute("DROP TRIGGER fail_cursor")
        self.publish(send)
        send.assert_called_with(*self.expected[0])
        self.assertEqual(send.call_count, 2)

    def test_inbox_write_failure_leaves_the_message_unsettled(self):
        complete = Mock()
        self.settle(self.expected[0], complete)
        complete.reset_mock()
        with closing(sqlite3.connect(self.inbox_path)) as db, db:
            db.execute("""CREATE TRIGGER fail_receipt BEFORE INSERT ON received
                BEGIN SELECT RAISE(ABORT, 'fixture failed receipt'); END""")
        with self.assertRaisesRegex(InvalidInput, "broker_inbox_unavailable"):
            self.settle(self.expected[1], complete)
        complete.assert_not_called()
        with closing(sqlite3.connect(self.inbox_path)) as db, db:
            self.assertEqual(db.execute("SELECT notification_id FROM received").fetchall(), [(self.expected[0][0],)])
            db.execute("DROP TRIGGER fail_receipt")
        self.assertEqual(self.settle(self.expected[1], complete), "stored")
        complete.assert_called_once_with()

    def test_invalid_or_conflicting_delivery_is_not_settled(self):
        complete = Mock()
        notice_id, reason = self.expected[0]
        for message in (("bad-id", reason), (notice_id, b"raw-observation"), (notice_id, reason + b"\n")):
            with self.assertRaisesRegex(InvalidInput, "invalid_broker_notice"):
                self.settle(message, complete)
        with self.assertRaisesRegex(InvalidInput, "invalid_broker_receipt_time"):
            self.settle(self.expected[0], complete, received_at=AS_OF.replace(tzinfo=None))
        complete.assert_not_called()
        self.assertFalse(self.inbox_path.exists())
        self.settle(self.expected[0], complete)
        complete.reset_mock()
        with self.assertRaisesRegex(InvalidInput, "broker_notice_conflict"):
            self.settle((notice_id, self.expected[1][1]), complete)
        with self.assertRaisesRegex(InvalidInput, "broker_inbox_binding_mismatch"):
            self.settle(self.expected[1], complete, namespace=OTHER_NAMESPACE)
        complete.assert_not_called()
        self.assertEqual(self.read_rows(self.inbox_path, "SELECT notification_id, reason FROM received"),
                         [(notice_id, reason.decode("ascii"))])

    def test_publisher_does_not_follow_replaced_source(self):
        self.publish(Mock())
        self.source_path.rename(self.source / "old.sqlite3")
        record(state_path(self.source), "alert", "reconciliation_anomaly", AS_OF)
        send = Mock()
        with self.assertRaisesRegex(InvalidInput, "publisher_binding_mismatch"):
            self.publish(send)
        send.assert_not_called()

    def sql_health(self, queue_id, now=AS_OF):
        output = io.StringIO()
        with patch.object(sql_queue, "datetime") as clock, patch.object(sql_queue, "query") as query, \
                redirect_stdout(output):
            clock.now.return_value = now
            code = sql_queue.main(["publisher-health", str(self.source), str(self.journal), queue_id, "60"])
        query.assert_not_called()
        return code, json.loads(output.getvalue())

    def sql_publish(self, queue_id):
        with patch.object(sql_queue, "datetime") as clock, patch.object(sql_queue, "query", return_value=b"t"), \
                redirect_stdout(io.StringIO()):
            clock.now.return_value = AS_OF
            self.assertEqual(sql_queue.main(["publish", str(self.source), str(self.journal), queue_id]), 0)

    def test_sql_health_reads_only_committed_matching_progress_and_enforces_exact_age(self):
        queue_id = str(uuid4())
        self.assertEqual(self.sql_health(queue_id), (1, {"status": "alert", "reason": "heartbeat_missing"}))
        self.assertFalse(self.cursor_path.exists())
        self.sql_publish(queue_id)
        deadline = AS_OF + timedelta(seconds=60)
        cursor = self.cursor_path.read_bytes()
        with closing(sqlite3.connect(self.cursor_path)) as writer:
            writer.execute("UPDATE successful_poll SET started_utc = '2099-12-01T00:00:00.000000Z'")
            self.assertEqual(self.sql_health(queue_id, deadline),
                             (0, {"status": "healthy", "reason": "heartbeat_current"}))
            self.assertEqual(self.sql_health(queue_id, deadline + timedelta(microseconds=1)),
                             (1, {"status": "alert", "reason": "heartbeat_overdue"}))
        self.assertEqual(self.cursor_path.read_bytes(), cursor)

    def test_sql_health_rejects_another_queue_or_a_recreated_source(self):
        queue_id = str(uuid4())
        self.publish(Mock())
        mismatch = (2, {"status": "invalid", "reason": "notice_heartbeat_binding_mismatch"})
        self.assertEqual(self.sql_health(queue_id), mismatch)  # A non-SQL journal must not qualify.
        self.cursor_path.unlink()
        self.sql_publish(queue_id)
        self.assertEqual(self.sql_health(str(uuid4())), mismatch)
        self.source_path.rename(self.source / "old.sqlite3")
        record(state_path(self.source), "alert", "reconciliation_anomaly", AS_OF)
        self.assertEqual(self.sql_health(queue_id), mismatch)
