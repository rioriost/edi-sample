#!/usr/bin/env python3
"""Read a bounded batch of staged notices; do not send or acknowledge them."""

from contextlib import closing
from datetime import datetime, timezone
import json
import re
import sqlite3
import sys

from evaluate_reconciliation import InvalidInput, SQL_UTC, report, require, timestamp
from stage_local_reconciliation import AUDIT_REASONS, COLLECTOR_FAILURE, existing_state_path


PAGE_SIZE = 16
NOTICE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
REASONS = (*AUDIT_REASONS, COLLECTOR_FAILURE)


def notice(row, last_sample, after):
    notification_id, reason, opened_utc, closed_utc = row
    require(type(notification_id) is str and NOTICE_ID.fullmatch(notification_id)
            and reason in REASONS, "invalid_notice")
    opened = timestamp(opened_utc, "invalid_notice", SQL_UTC)
    require(opened_utc > after and opened <= last_sample, "invalid_notice")
    if closed_utc is not None:
        closed = timestamp(closed_utc, "invalid_notice", SQL_UTC)
        require(opened < closed <= last_sample, "invalid_notice")
    return {"notificationId": notification_id, "reason": reason}


def read_notices(directory, cursor, as_of):
    require(cursor is None or (type(cursor) is str and NOTICE_ID.fullmatch(cursor)), "invalid_notice_cursor")
    path = existing_state_path(directory, "notice_state_unavailable")
    require(path is not None, "notice_state_not_initialized")
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            db.execute("BEGIN")
            sample = db.execute("SELECT started_utc FROM main.last_sample WHERE singleton = 1").fetchone()
            require(sample is not None, "notice_state_not_initialized")
            latest = timestamp(sample[0], "invalid_notice_sample", SQL_UTC)
            require(latest <= as_of, "invalid_notice_sample")
            after = ""
            if cursor is not None:
                row = db.execute("""SELECT notification_id, reason, opened_utc, closed_utc
                    FROM main.notices WHERE notification_id = ?""", (cursor,)).fetchone()
                require(row is not None, "unknown_notice_cursor")
                notice(row, latest, "")
                after = row[2]
            rows = db.execute("""SELECT notification_id, reason, opened_utc, closed_utc
                FROM main.notices INDEXED BY notice_opened_once
                WHERE opened_utc > ? ORDER BY opened_utc LIMIT ?""", (after, PAGE_SIZE + 1)).fetchall()
    except sqlite3.Error:
        raise InvalidInput("notice_state_unavailable") from None

    notices = []
    for row in rows:
        notices.append(notice(row, latest, after))
        after = row[2]
    has_more = len(notices) > PAGE_SIZE
    page = notices[:PAGE_SIZE]
    return {"notices": page, "after": page[-1]["notificationId"] if page else cursor, "hasMore": has_more}


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        require(len(argv) == 1 or (len(argv) == 3 and argv[1] == "--after"), "invalid_arguments")
        page = read_notices(argv[0], argv[2] if len(argv) == 3 else None, datetime.now(timezone.utc))
    except InvalidInput as exc:
        return report("invalid", str(exc))
    print(json.dumps(page, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
