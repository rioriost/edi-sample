"""Persist and inspect the start of the last successful notice poll."""

from contextlib import closing
from datetime import datetime, timedelta
import sqlite3

from evaluate_reconciliation import InvalidInput, SQL_UTC, require, timestamp
from stage_local_reconciliation import existing_state_path


PUBLISHER_FILE = "reconciliation-publisher.sqlite3"
RECIPIENT_FILE = "reconciliation-inbox.sqlite3"


def poll_timestamp(db):
    rows = db.execute("SELECT singleton, started_utc FROM main.successful_poll LIMIT 2").fetchall()
    if not rows:
        return None
    require(len(rows) == 1 and rows[0][0] == 1, "invalid_heartbeat")
    return timestamp(rows[0][1], "invalid_heartbeat", SQL_UTC)


def begin_poll(db, started):
    require(isinstance(started, datetime) and started.utcoffset() == timedelta(0), "invalid_poll_time")
    db.execute("""CREATE TABLE IF NOT EXISTS successful_poll (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        started_utc TEXT NOT NULL
    )""")
    previous = poll_timestamp(db)
    require(previous is None or started >= previous, "poll_clock_regressed")
    return started.isoformat(timespec="microseconds").replace("+00:00", "Z")


def record_poll_success(db, stamp):
    db.execute("""INSERT INTO successful_poll VALUES (1, ?)
        ON CONFLICT(singleton) DO UPDATE SET started_utc = excluded.started_utc""", (stamp,))


def read_poll_success(directory, filename, *, verify_binding=None):
    path = existing_state_path(directory, "heartbeat_state_unavailable", filename)
    if path is None:
        return None
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("BEGIN")
            initialized = db.execute("""SELECT 1 FROM main.sqlite_schema
                WHERE name = 'successful_poll' AND type = 'table'""").fetchone()
            started = poll_timestamp(db) if initialized else None
            if started is not None and verify_binding is not None:
                verify_binding(db)
            return started
    except sqlite3.Error:
        raise InvalidInput("heartbeat_state_unavailable") from None
