#!/usr/bin/env python3
"""Check persisted liveness without starting the collector, publisher, or reader."""

from contextlib import closing
from datetime import datetime, timezone
import sqlite3
import sys

from evaluate_reconciliation import InvalidInput, SQL_UTC, parse_seconds_limit, report, require, timestamp
from notice_poll_progress import PUBLISHER_FILE, RECIPIENT_FILE, read_poll_success
from stage_local_reconciliation import existing_state_path


def read_heartbeat(directory):
    path = existing_state_path(directory, "heartbeat_state_unavailable")
    if path is None:
        return None
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            rows = db.execute("SELECT singleton, started_utc FROM main.last_sample LIMIT 2").fetchall()
    except sqlite3.Error:
        raise InvalidInput("heartbeat_state_unavailable") from None
    require(len(rows) == 1 and rows[0][0] == 1, "invalid_heartbeat")
    return timestamp(rows[0][1], "invalid_heartbeat", SQL_UTC)


def evaluate_heartbeat(started, as_of, limit):
    if started is None:
        return "alert", "heartbeat_missing"
    require(started <= as_of, "future_heartbeat")
    if as_of - started > limit:
        return "alert", "heartbeat_overdue"
    return "healthy", "heartbeat_current"


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        poll_files = {"--publisher": PUBLISHER_FILE, "--recipient": RECIPIENT_FILE}
        require(len(argv) == 2 or (len(argv) == 3 and argv[0] in poll_files), "invalid_arguments")
        directory, seconds = argv[-2:]
        limit = parse_seconds_limit(seconds, "invalid_heartbeat_limit")
        started = (read_heartbeat(directory) if len(argv) == 2
                   else read_poll_success(directory, poll_files[argv[0]]))
        status, reason = evaluate_heartbeat(started, datetime.now(timezone.utc), limit)
    except InvalidInput as exc:
        status, reason = "invalid", str(exc)
    return report(status, reason)


if __name__ == "__main__":
    sys.exit(main())
