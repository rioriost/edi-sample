"""Durable notice publishing cursor and dedicated queue settlement boundary."""

from contextlib import closing
from datetime import datetime, timedelta
import re
import sqlite3

from evaluate_reconciliation import InvalidInput, require
from notice_poll_progress import PUBLISHER_FILE as CURSOR_FILE, begin_poll, read_poll_success, record_poll_success
from read_local_reconciliation_notices import NOTICE_ID, REASONS, read_notices
from stage_local_reconciliation import existing_state_path, notice_state_path, state_path


QUEUE = "p3-audit-notices"
NAMESPACE = re.compile(r"[a-z][a-z0-9-]{4,48}[a-z0-9]\.servicebus\.windows\.net")
INBOX_FILE = "reconciliation-broker-inbox.sqlite3"
REASON_BODY = {reason.encode("ascii"): reason for reason in REASONS}
MAX_REASON_BYTES = max(map(len, REASON_BODY))


def queue_scope(namespace):
    require(type(namespace) is str and NAMESPACE.fullmatch(namespace), "invalid_notice_namespace")
    return f"{namespace}/{QUEUE}"


def file_identity(path):
    try:
        info = path.stat()
    except OSError:
        raise InvalidInput("publisher_source_unavailable") from None
    return f"{info.st_dev}:{info.st_ino}"


def publish_once(source, journal, namespace, as_of, send):
    """Call send(id, bytes) for one notice; it must return only on broker acceptance."""
    def accept(_, notice):
        send(notice["notificationId"], notice["reason"].encode("ascii"))

    count, more = publish_next(source, journal, queue_scope(namespace), as_of, accept)
    return {"brokerAccepted": count, "hasMore": more}


def bound_source(source):
    source_path = existing_state_path(source, "publisher_source_unavailable")
    require(source_path is not None, "notice_state_not_initialized")
    try:
        source_path = source_path.resolve(strict=True)
    except OSError:
        raise InvalidInput("publisher_source_unavailable") from None
    return source_path, file_identity(source_path)


def read_publisher_progress(source, journal, scope):
    def verify_binding(db):
        source_path, source_id = bound_source(source)
        rows = db.execute("""SELECT singleton, queue_scope, source_path, file_identity
            FROM main.checkpoint LIMIT 2""").fetchall()
        require(rows == [(1, scope, str(source_path), source_id)], "notice_heartbeat_binding_mismatch")

    return read_poll_success(journal, CURSOR_FILE, verify_binding=verify_binding)


def publish_next(source, journal, scope, as_of, accept, *, guard=None, confirm_empty=None):
    """Advance after acceptance; optionally verify the destination before recording an empty poll."""
    source_path, source_id = bound_source(source)
    journal_path = notice_state_path(journal, CURSOR_FILE)
    try:
        journal_directory = journal_path.parent.resolve(strict=True)
    except OSError:
        raise InvalidInput("publisher_journal_unavailable") from None
    require(source_path.parent != journal_directory, "publisher_directory_not_separate")
    binding = (scope, str(source_path), source_id)
    path = state_path(journal, CURSOR_FILE)
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=2)) as db, db:
            db.execute("PRAGMA synchronous = FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS checkpoint (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                queue_scope TEXT NOT NULL,
                source_path TEXT NOT NULL,
                file_identity TEXT NOT NULL,
                accepted_id TEXT
            )""")
            select_checkpoint = "SELECT queue_scope, source_path, file_identity, accepted_id FROM checkpoint"
            previous = db.execute(select_checkpoint).fetchone()
            if previous is None:
                # Persist the binding even if the first send has an ambiguous outcome.
                db.execute("INSERT INTO checkpoint VALUES (1, ?, ?, ?, NULL)", binding)
                db.commit()
                db.execute("BEGIN IMMEDIATE")
                previous = db.execute(select_checkpoint).fetchone()
            require(previous is not None and previous[:3] == binding, "publisher_binding_mismatch")
            stamp = begin_poll(db, as_of)
            cursor = previous[3]
            page = read_notices(source_path.parent, cursor, as_of)
            require(file_identity(source_path) == binding[2], "publisher_binding_mismatch")
            if guard is not None:
                guard()
            notices = page["notices"]
            if notices:
                accept(cursor, notices[0])
            elif confirm_empty is not None:
                confirm_empty()
            if notices or confirm_empty is not None:
                require(file_identity(source_path) == binding[2], "publisher_binding_mismatch")
                if guard is not None:
                    guard()
            if notices:
                db.execute("UPDATE checkpoint SET accepted_id = ? WHERE singleton = 1", (notices[0]["notificationId"],))
            record_poll_success(db, stamp)
        return (1, page["hasMore"] or len(notices) > 1) if notices else (0, False)
    except sqlite3.Error:
        raise InvalidInput("publisher_journal_unavailable") from None


def settle_notice(inbox, namespace, message_id, body, received_at, complete):
    """Commit a decoded Peek-Lock delivery before calling its completion operation."""
    scope = queue_scope(namespace)
    require(type(message_id) is str and NOTICE_ID.fullmatch(message_id)
            and type(body) is bytes and len(body) <= MAX_REASON_BYTES and body in REASON_BODY,
            "invalid_broker_notice")
    require(isinstance(received_at, datetime) and received_at.utcoffset() == timedelta(0),
            "invalid_broker_receipt_time")
    reason = REASON_BODY[body]
    path = state_path(inbox, INBOX_FILE)
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=2)) as db, db:
            db.execute("PRAGMA synchronous = FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS queue_binding (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                queue_scope TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS received (
                notification_id TEXT PRIMARY KEY NOT NULL,
                reason TEXT NOT NULL,
                received_utc TEXT NOT NULL
            )""")
            db.execute("INSERT INTO queue_binding VALUES (1, ?) ON CONFLICT(singleton) DO NOTHING", (scope,))
            binding = db.execute("SELECT queue_scope FROM queue_binding WHERE singleton = 1").fetchone()
            require(binding == (scope,), "broker_inbox_binding_mismatch")
            previous = db.execute("SELECT reason FROM received WHERE notification_id = ?", (message_id,)).fetchone()
            require(previous is None or previous == (reason,), "broker_notice_conflict")
            if previous is None:
                received = received_at.isoformat(timespec="microseconds").replace("+00:00", "Z")
                db.execute("INSERT INTO received VALUES (?, ?, ?)", (message_id, reason, received))
    except sqlite3.Error:
        raise InvalidInput("broker_inbox_unavailable") from None
    complete()
    return "stored" if previous is None else "duplicate"
