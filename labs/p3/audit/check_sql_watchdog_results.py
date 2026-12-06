#!/usr/bin/env python3
"""Check freshness of SQL watchdog results at an independent journal sink."""

import os
import re
import stat
import sys
from datetime import datetime, timedelta, timezone

from evaluate_reconciliation import (
    MAX_BYTES, InvalidInput, decode_observation, parse_seconds_limit, report, require, timestamp,
)
from notice_host_probe import SQL_PUBLISH_ROLE


UNIT = "edi-notice-sql-watchdog.service"
MAX_RECORDS = 64
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
JOURNAL_ID = re.compile(r"[0-9a-f]{32}")
REALTIME_US = re.compile(r"[1-9][0-9]{0,18}")
REASON = re.compile(r"[a-z][a-z0-9_]{0,63}")


def matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def valid_id(value):
    return matches(JOURNAL_ID, value) and value != "0" * 32


def check_message(message):
    require(type(message) is str and message.isascii(), "invalid_watchdog_message")
    result = decode_observation(message.encode("ascii"))
    require(type(result) is dict, "invalid_watchdog_message")
    status = result.get("status")
    if status == "invalid":
        require(result.keys() == {"status", "reason"} and matches(REASON, result["reason"]),
                "invalid_watchdog_message")
        return result
    require(status in ("healthy", "alert") and result.keys() == {"status", "roles"},
            "invalid_watchdog_message")
    roles = result["roles"]
    require(type(roles) is dict and roles.keys() == {SQL_PUBLISH_ROLE}, "invalid_watchdog_message")
    item = roles[SQL_PUBLISH_ROLE]
    require(type(item) is dict and item.keys() == {"status", "reason"} and matches(REASON, item["reason"]),
            "invalid_watchdog_message")
    if status == "healthy":
        require(item == {"status": "healthy", "reason": "health_sample_current"}, "invalid_watchdog_message")
    else:
        require(item["status"] in ("alert", "unknown"), "invalid_watchdog_message")
    return result


def evaluate(snapshot, machine_id, as_of, max_age):
    require(valid_id(machine_id), "invalid_watchdog_machine_id")
    require(as_of > EPOCH and max_age > timedelta(0), "invalid_watchdog_window")
    seen = {}
    for index in range(MAX_RECORDS + 1):
        line = snapshot.readline(MAX_BYTES + 2)
        if not line:
            break
        require(index < MAX_RECORDS and line.endswith(b"\n"), "invalid_watchdog_snapshot")
        event = decode_observation(line[:-1])
        require(type(event) is dict and event.get("_MACHINE_ID") == machine_id
                and event.get("_SYSTEMD_UNIT") == UNIT and event.get("_TRANSPORT") == "stdout",
                "watchdog_source_mismatch")
        invocation = event.get("_SYSTEMD_INVOCATION_ID")
        micros = event.get("__REALTIME_TIMESTAMP")
        require(valid_id(invocation) and matches(REALTIME_US, micros), "invalid_watchdog_record")
        try:
            recorded_at = EPOCH + timedelta(microseconds=int(micros))
        except OverflowError:
            raise InvalidInput("invalid_watchdog_record") from None
        require(recorded_at <= as_of, "future_watchdog_record")
        record = recorded_at, check_message(event.get("MESSAGE"))
        require(invocation not in seen or seen[invocation] == record, "conflicting_watchdog_replay")
        seen[invocation] = record

    if not seen:
        return "alert", "watchdog_result_missing"
    latest = max(recorded_at for recorded_at, _ in seen.values())
    if as_of - latest > max_age:
        return "alert", "watchdog_result_overdue"
    current = [result for recorded_at, result in seen.values() if recorded_at == latest]
    require(len(current) == 1, "ambiguous_watchdog_result")
    if current[0]["status"] != "healthy":
        return "alert", "watchdog_result_unhealthy"
    return "healthy", "watchdog_result_current"


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        require(len(argv) == 4, "invalid_arguments")
        path, machine_id, as_of_utc, age_seconds = argv
        as_of = timestamp(as_of_utc, "invalid_as_of_time")
        age = parse_seconds_limit(age_seconds, "invalid_watchdog_window")
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as snapshot:
                require(stat.S_ISREG(os.fstat(snapshot.fileno()).st_mode), "unreadable_watchdog_snapshot")
                verdict = evaluate(snapshot, machine_id, as_of, age)
        except OSError:
            raise InvalidInput("unreadable_watchdog_snapshot") from None
    except InvalidInput as exc:
        verdict = "invalid", str(exc)
    return report(*verdict)


if __name__ == "__main__":
    sys.exit(main())
