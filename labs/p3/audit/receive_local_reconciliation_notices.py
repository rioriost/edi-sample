#!/usr/bin/env python3
"""Pull one page into a separate disposable inbox; do not send or acknowledge alerts."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import sqlite3
import sys

from evaluate_reconciliation import InvalidInput, report, require
from notice_poll_progress import RECIPIENT_FILE as INBOX_FILE, begin_poll, record_poll_success
from read_local_reconciliation_notices import read_notices
from stage_local_reconciliation import existing_state_path, notice_state_path, state_path


def source_identity(path):
    info = path.stat()
    return f"{info.st_dev}:{info.st_ino}"


def receive_once(source, destination, clock):
    source_path = existing_state_path(source, "inbox_source_unavailable")
    require(source_path is not None, "notice_state_not_initialized")
    destination_path = notice_state_path(destination, INBOX_FILE)
    try:
        source_path = source_path.resolve(strict=True)
        require(destination_path.parent.resolve(strict=True) != source_path.parent, "inbox_directory_not_separate")
        identity = source_identity(source_path)

        def read(recent, read_at):
            page = read_notices(source_path.parent, recent[0] if recent else None, read_at)
            require(source_identity(source_path) == identity, "inbox_source_mismatch")
            return page

        return receive_page(destination, (str(source_path), identity), clock, read)
    except OSError:
        raise InvalidInput("inbox_source_unavailable") from None


def utc_now(clock):
    observed = clock()
    require(isinstance(observed, datetime) and observed.utcoffset() == timedelta(0), "invalid_inbox_clock")
    return observed


def receive_page(destination, wanted, clock, read):
    """Commit a validated page; read receives up to two committed IDs, newest first."""
    path = state_path(destination, INBOX_FILE)
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=2)) as db, db:
            db.execute("PRAGMA synchronous = FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS source_binding (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                source_path TEXT NOT NULL,
                file_identity TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS received (
                sequence INTEGER PRIMARY KEY,
                notification_id TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                received_utc TEXT NOT NULL
            )""")
            binding = db.execute("SELECT source_path, file_identity FROM source_binding WHERE singleton = 1").fetchone()
            require(binding is None or binding == wanted, "inbox_source_mismatch")
            recent = [row[0] for row in db.execute("SELECT notification_id FROM received ORDER BY sequence DESC LIMIT 2")]
            require(binding is not None or not recent, "inbox_source_mismatch")
            read_at = utc_now(clock)
            stamp = begin_poll(db, read_at)
            page = read(recent, read_at)
            received_at = utc_now(clock)
            require(received_at >= read_at, "inbox_clock_regressed")
            if binding is None:
                db.execute("INSERT INTO source_binding VALUES (1, ?, ?)", wanted)
            received = received_at.isoformat(timespec="microseconds").replace("+00:00", "Z")
            db.executemany("INSERT INTO received (notification_id, reason, received_utc) VALUES (?, ?, ?)",
                           [(row["notificationId"], row["reason"], received) for row in page["notices"]])
            record_poll_success(db, stamp)
        return {"received": len(page["notices"]), "hasMore": page["hasMore"]}
    except sqlite3.Error:
        raise InvalidInput("inbox_state_unavailable") from None


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        require(len(argv) == 2, "invalid_arguments")
        result = receive_once(*argv, lambda: datetime.now(timezone.utc))
    except InvalidInput as exc:
        return report("invalid", str(exc))
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
