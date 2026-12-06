#!/usr/bin/env python3
"""Stage synthetic on-call notices from the socket-only P3 lab; never send them."""

from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import stat
import sys
from uuid import uuid4

from collect_local_reconciliation import arguments, collect_status
from evaluate_reconciliation import InvalidInput, report, require


STATE_FILE = "reconciliation-notices.sqlite3"
COLLECTOR_FAILURE = "collector_unavailable"
AUDIT_REASONS = ("backlog_age_exceeded", "reconciliation_anomaly")


def notice_state_path(value, filename=STATE_FILE):
    directory = Path(value)
    require(directory.is_absolute() and os.getuid() != 0, "unsafe_notice_state")
    try:
        info = directory.lstat()
    except (OSError, ValueError):
        raise InvalidInput("unsafe_notice_state") from None
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(),
            "unsafe_notice_state")
    return directory / filename


def check_state_mode(info):
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.getuid() and info.st_nlink == 1, "unsafe_notice_state")


def existing_state_path(value, error, filename=STATE_FILE):
    path = notice_state_path(value, filename)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        raise InvalidInput(error) from None
    check_state_mode(info)
    return path if info.st_size else None


def state_path(value, filename=STATE_FILE):
    path = notice_state_path(value, filename)
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            check_state_mode(os.fstat(fd))
        finally:
            os.close(fd)
    except InvalidInput:
        raise
    except (OSError, ValueError):
        raise InvalidInput("unsafe_notice_state") from None
    return path


def record(path, status, reason, started):
    require(status in ("healthy", "alert", "invalid") and (status != "alert" or reason in AUDIT_REASONS),
            "invalid_notice_status")
    observed = started.isoformat(timespec="microseconds").replace("+00:00", "Z")
    try:
        with closing(sqlite3.connect(path, timeout=2, isolation_level=None)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS last_sample (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                started_utc TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS notices (
                notification_id TEXT PRIMARY KEY NOT NULL,
                reason TEXT NOT NULL,
                opened_utc TEXT NOT NULL,
                closed_utc TEXT
            )""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS one_open_notice_per_reason
                ON notices(reason) WHERE closed_utc IS NULL""")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS notice_opened_once ON notices(opened_utc)")
            previous = db.execute("SELECT started_utc FROM last_sample WHERE singleton = 1").fetchone()
            require(previous is None or previous[0] < observed, "notice_sample_out_of_order")
            db.execute("""INSERT INTO last_sample VALUES (1, ?)
                ON CONFLICT(singleton) DO UPDATE SET started_utc = excluded.started_utc""", (observed,))

            if status != "invalid":
                db.execute("UPDATE notices SET closed_utc = ? WHERE reason = ? AND closed_utc IS NULL",
                           (observed, COLLECTOR_FAILURE))
                if status == "healthy":
                    db.execute("UPDATE notices SET closed_utc = ? WHERE reason IN (?, ?) AND closed_utc IS NULL",
                               (observed, *AUDIT_REASONS))
            if status != "healthy":
                notice = COLLECTOR_FAILURE if status == "invalid" else reason
                db.execute("""INSERT INTO notices (notification_id, reason, opened_utc)
                    SELECT ?, ?, ? WHERE NOT EXISTS (
                        SELECT 1 FROM notices WHERE reason = ? AND closed_utc IS NULL
                    )""", (str(uuid4()), notice, observed, notice))
    except sqlite3.Error:
        raise InvalidInput("notice_state_unavailable") from None


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        require(len(argv) == 4, "invalid_arguments")
        source = arguments(argv[1:])
        path = state_path(argv[0])
        started = datetime.now(timezone.utc)
        status, reason = collect_status(*source)
        record(path, status, reason, started)
    except InvalidInput as exc:
        status, reason = "invalid", str(exc)
    return report(status, reason)


if __name__ == "__main__":
    sys.exit(main())
