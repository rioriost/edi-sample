from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

from check_local_reconciliation_heartbeat import evaluate_heartbeat
from evaluate_reconciliation import InvalidInput
from notice_poll_progress import PUBLISHER_FILE, RECIPIENT_FILE, read_poll_success
import pull_reconciliation_notices as feed
from read_local_reconciliation_notices import read_notices
from stage_local_reconciliation import record, state_path
from transfer_reconciliation_notices import CURSOR_FILE


AS_OF = datetime(2026, 12, 1, tzinfo=timezone.utc)


class NoticeFeedTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source, self.journal, self.ledger = (root / name for name in ("source", "journal", "feed"))
        for directory in (self.source, self.journal, self.ledger):
            directory.mkdir(mode=0o700)
        self.state = state_path(self.source)
        record(self.state, "healthy", "within_limits", AS_OF - timedelta(minutes=5))

    def publish(self, as_of=AS_OF):
        return feed.publish_once(self.source, self.journal, self.ledger, as_of)

    def test_quiet_feed_has_independent_poll_heartbeats_that_expire(self):
        inbox = self.ledger.parent / "inbox"
        inbox.mkdir(mode=0o700)
        polls = ((self.journal, PUBLISHER_FILE), (inbox, RECIPIENT_FILE))
        limit = timedelta(seconds=60)
        for directory, name in polls:
            self.assertEqual(evaluate_heartbeat(read_poll_success(directory, name), AS_OF, limit),
                             ("alert", "heartbeat_missing"))
            self.assertEqual(list(directory.iterdir()), [])

        self.assertEqual(self.publish(), {"published": 0, "hasMore": False})
        self.assertEqual(feed.receive_once(self.ledger, inbox, lambda: AS_OF), {"received": 0, "hasMore": False})
        for directory, name in polls:
            path = directory / name
            before = path.read_bytes()
            started = read_poll_success(directory, name)
            self.assertEqual(started, AS_OF)
            self.assertEqual(evaluate_heartbeat(started, AS_OF + limit, limit), ("healthy", "heartbeat_current"))
            self.assertEqual(evaluate_heartbeat(started, AS_OF + limit + timedelta(microseconds=1), limit),
                             ("alert", "heartbeat_overdue"))
            self.assertEqual(path.read_bytes(), before)

        earlier = AS_OF - timedelta(seconds=1)
        with self.assertRaisesRegex(InvalidInput, "poll_clock_regressed"):
            self.publish(earlier)
        with self.assertRaisesRegex(InvalidInput, "poll_clock_regressed"):
            feed.receive_once(self.ledger, inbox, lambda: earlier)
        self.assertEqual([read_poll_success(*poll) for poll in polls], [AS_OF, AS_OF])

    def test_published_record_survives_failed_checkpoint_without_overwrite(self):
        self.assertEqual(self.publish(), {"published": 0, "hasMore": False})
        record(self.state, "alert", "backlog_age_exceeded", AS_OF - timedelta(seconds=2))
        record(self.state, "invalid", "collection_failed", AS_OF - timedelta(seconds=1))
        expected = read_notices(self.source, None, AS_OF)["notices"]
        original = self.state.read_bytes()
        journal = self.journal / CURSOR_FILE
        with closing(sqlite3.connect(journal)) as db, db:
            db.execute("""CREATE TRIGGER fail_cursor BEFORE UPDATE ON checkpoint
                BEGIN SELECT RAISE(ABORT, 'fixture failed checkpoint'); END""")
        later = AS_OF + timedelta(seconds=1)
        with self.assertRaisesRegex(InvalidInput, "publisher_journal_unavailable"):
            self.publish(later)
        self.assertEqual(read_poll_success(self.journal, PUBLISHER_FILE), AS_OF)
        self.assertEqual(feed.read_page(self.ledger)["notices"], expected[:1])
        first = self.ledger / "start.json"
        original_object = (first.stat().st_ino, first.read_bytes())
        with closing(sqlite3.connect(journal)) as db, db:
            self.assertIsNone(db.execute("SELECT accepted_id FROM checkpoint").fetchone()[0])
            db.execute("DROP TRIGGER fail_cursor")
        receipt_cursor = feed.read_page(self.ledger)["after"]
        self.assertEqual(self.publish(later), {"published": 1, "hasMore": True})
        self.assertEqual((first.stat().st_ino, first.read_bytes()), original_object)
        self.assertEqual(self.publish(later), {"published": 1, "hasMore": False})
        self.assertEqual(self.publish(later), {"published": 0, "hasMore": False})
        self.assertEqual(read_poll_success(self.journal, PUBLISHER_FILE), later)
        self.assertEqual(feed.read_page(self.ledger, receipt_cursor)["notices"], expected[1:])
        self.assertEqual(feed.read_page(self.ledger)["notices"], expected)
        self.assertEqual(self.state.read_bytes(), original)

    def test_conflict_blocks_publication_and_malformed_record_is_not_an_empty_page(self):
        record(self.state, "alert", "backlog_age_exceeded", AS_OF)
        path = self.ledger / "start.json"
        unrelated = b'{"notificationId":"not-a-uuid","reason":"backlog_age_exceeded"}\n'
        path.touch(mode=0o600)
        path.write_bytes(unrelated)
        with self.assertRaisesRegex(InvalidInput, "notice_feed_append_failed"):
            self.publish()
        self.assertEqual(path.read_bytes(), unrelated)
        with self.assertRaisesRegex(InvalidInput, "invalid_notice_feed_record"):
            feed.read_page(self.ledger)
        with closing(sqlite3.connect(self.journal / CURSOR_FILE)) as db:
            self.assertIsNone(db.execute("SELECT accepted_id FROM checkpoint").fetchone()[0])

    def test_monitor_pages_ahead_without_listing_or_mutating_the_feed(self):
        start = AS_OF - timedelta(minutes=1)
        for offset in range(18):
            record(self.state, "alert", "backlog_age_exceeded", start + timedelta(seconds=2 * offset))
            record(self.state, "healthy", "within_limits", start + timedelta(seconds=2 * offset + 1))
            self.assertEqual(self.publish(), {"published": 1, "hasMore": False})
        snapshot = {entry.name: entry.read_bytes() for entry in self.ledger.iterdir()}
        page = feed.read_page(self.ledger)
        self.assertEqual(len(page["notices"]), 16)
        self.assertTrue(page["hasMore"])
        self.assertEqual(page["notices"], read_notices(self.source, None, AS_OF)["notices"])
        tail = feed.read_page(self.ledger, page["after"])
        self.assertFalse(tail["hasMore"])
        expected = read_notices(self.source, page["notices"][-1]["notificationId"], AS_OF)["notices"]
        self.assertEqual(tail["notices"], expected)
        self.assertEqual(feed.read_page(self.ledger, tail["after"]),
                         {"notices": [], "after": tail["after"], "hasMore": False})
        self.assertEqual({entry.name: entry.read_bytes() for entry in self.ledger.iterdir()}, snapshot)
        with self.assertRaisesRegex(InvalidInput, "unknown_notice_feed_cursor"):
            feed.read_page(self.ledger, [None, str(uuid4())])

    def test_journal_refuses_a_replaced_feed_and_reader_rejects_a_symlink(self):
        record(self.state, "alert", "backlog_age_exceeded", AS_OF)
        self.publish()
        old = self.ledger.rename(self.ledger.with_name("old-feed"))
        self.ledger.mkdir(mode=0o700)
        with self.assertRaisesRegex(InvalidInput, "publisher_binding_mismatch"):
            self.publish()
        self.assertEqual(list(self.ledger.iterdir()), [])
        (self.ledger / "start.json").symlink_to(old / "start.json")
        with self.assertRaisesRegex(InvalidInput, "notice_feed_unavailable"):
            feed.read_page(self.ledger)
