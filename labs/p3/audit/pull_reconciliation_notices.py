#!/usr/bin/env python3
"""Rehearse publishing and polling an append-only notice feed without a broker."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sys

from evaluate_reconciliation import InvalidInput, report, require
from export.export_batch import ExportError, publish_file
from read_local_reconciliation_notices import NOTICE_ID, PAGE_SIZE, REASONS
from receive_local_reconciliation_notices import receive_page
from stage_local_reconciliation import notice_state_path
from transfer_reconciliation_notices import publish_next


MAX_RECORD_BYTES = 128


def valid_id(value):
    return type(value) is str and NOTICE_ID.fullmatch(value) is not None


def link_name(previous):
    return "start.json" if previous is None else f"after-{previous}.json"


def payload(notice):
    return (json.dumps(notice, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")


@contextmanager
def open_ledger(ledger):
    directory = Path(ledger)
    require(directory.is_absolute() and os.getuid() != 0, "unsafe_notice_feed")
    try:
        fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, ValueError):
        raise InvalidInput("notice_feed_unavailable") from None
    try:
        info = os.fstat(fd)
        require(stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(), "unsafe_notice_feed")
        yield fd, info
    except OSError:
        raise InvalidInput("notice_feed_unavailable") from None
    finally:
        os.close(fd)


def read_link(fd, previous):
    try:
        entry = os.open(link_name(previous), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return None
    with os.fdopen(entry, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600, "unsafe_notice_feed_record")
        return decode_link(stream.read(MAX_RECORD_BYTES + 1), previous)


def decode_link(raw, previous):
    require(len(raw) <= MAX_RECORD_BYTES, "invalid_notice_feed_record")
    try:
        notice = json.loads(raw.decode("ascii"))
    except (UnicodeError, ValueError):
        raise InvalidInput("invalid_notice_feed_record") from None
    require(type(notice) is dict and notice.keys() == {"notificationId", "reason"}
            and valid_id(notice["notificationId"]) and notice["reason"] in REASONS
            and notice["notificationId"] != previous and payload(notice) == raw, "invalid_notice_feed_record")
    return notice


def publish_once(source, journal, ledger, as_of):
    with open_ledger(ledger) as (fd, info):
        for directory in (source, journal):
            require(not os.path.samestat(notice_state_path(directory).parent.stat(), info),
                    "notice_feed_directory_not_separate")
        scope = json.dumps(["local-notice-feed", str(Path(ledger)), info.st_dev, info.st_ino])

        def append(previous, notice):
            try:
                publish_file(fd, link_name(previous), payload(notice))
            except (ExportError, OSError):
                raise InvalidInput("notice_feed_append_failed") from None
            require(read_link(fd, previous) == notice, "notice_feed_readback_failed")

        count, more = publish_next(source, journal, scope, as_of, append)
    return {"published": count, "hasMore": more}


def read_page(ledger, after=None):
    with open_ledger(ledger) as (fd, _):
        return read_feed_page(lambda previous: read_link(fd, previous), after)


def read_feed_page(read, after):
    previous = None
    seen = set()
    if after is not None:
        require(type(after) is list and len(after) == 2 and (after[0] is None or valid_id(after[0]))
                and valid_id(after[1]) and after[0] != after[1], "invalid_notice_feed_cursor")
        predecessor, previous = after
        anchored = read(predecessor)
        require(anchored is not None and anchored["notificationId"] == previous, "unknown_notice_feed_cursor")
        seen.update(after)

    notices = []
    while True:
        notice = read(previous)
        if notice is None:
            return {"notices": notices, "after": after, "hasMore": False}
        identity = notice["notificationId"]
        require(identity not in seen, "invalid_notice_feed_order")
        if len(notices) == PAGE_SIZE:
            return {"notices": notices, "after": after, "hasMore": True}
        notices.append(notice)
        after = [previous, identity]
        seen.add(identity)
        previous = identity


def receive_linked_page(destination, binding, clock, read):
    def resume(recent, _):
        cursor = [recent[1] if len(recent) == 2 else None, recent[0]] if recent else None
        return read(cursor)

    return receive_page(destination, binding, clock, resume)


def receive_once(ledger, destination, clock):
    with open_ledger(ledger) as (fd, info):
        require(not os.path.samestat(notice_state_path(destination).parent.stat(), info),
                "inbox_directory_not_separate")
        binding = (f"file-feed:{Path(ledger)}", f"{info.st_dev}:{info.st_ino}")

        def read(after):
            return read_feed_page(lambda previous: read_link(fd, previous), after)

        return receive_linked_page(destination, binding, clock, read)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        if len(argv) == 4 and argv[0] == "publish":
            result = publish_once(*argv[1:], datetime.now(timezone.utc))
        elif len(argv) == 3 and argv[0] == "receive":
            result = receive_once(*argv[1:], lambda: datetime.now(timezone.utc))
        elif len(argv) in (2, 4) and argv[0] == "read" and (len(argv) == 2 or argv[2] == "--after"):
            after = None
            if len(argv) == 4:
                try:
                    require(len(argv[3]) <= MAX_RECORD_BYTES, "invalid_notice_feed_cursor")
                    after = json.loads(argv[3])
                except (ValueError, RecursionError):
                    raise InvalidInput("invalid_notice_feed_cursor") from None
                require(after is not None, "invalid_notice_feed_cursor")
            result = read_page(argv[1], after)
        else:
            raise InvalidInput("invalid_arguments")
    except InvalidInput as exc:
        return report("invalid", str(exc))
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
