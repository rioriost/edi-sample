#!/usr/bin/env python3
"""Evaluate one offline P3 reconciliation observation."""

import json
import re
import sys
from datetime import datetime, timedelta

MAX_BYTES = 4096
MAX_COUNT = 2**63 - 1
MAX_OBSERVATION_AGE = timedelta(minutes=5)
UTC_SECONDS = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
UTC = re.compile(UTC_SECONDS + r"(?:\.[0-9]{1,6})?Z")
SQL_UTC = re.compile(UTC_SECONDS + r"\.[0-9]{6}Z")
LIMIT_SECONDS = re.compile(r"0|[1-9][0-9]{0,11}")
EVENT_STATES = ("unassignedEvents", "pendingEvents", "verifiedEvents", "inconsistentEvents")
ANOMALIES = ("inconsistentEvents", "orphanedAssignments", "inconsistentBatches")
COUNTS = {*EVENT_STATES, *ANOMALIES, "sourceEvents"}
AGGREGATE_FIELDS = COUNTS | {"schemaVersion", "oldestUnverifiedEventAtUtc"}


class InvalidInput(ValueError):
    """A failure with a fixed, input-independent reason code."""


def require(condition, reason):
    if not condition:
        raise InvalidInput(reason)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def reject_constant(_value):
    raise InvalidInput("invalid_json")


def read_observation(path):
    try:
        with open(path, "rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    except (OSError, ValueError):
        raise InvalidInput("unreadable_observation") from None
    return decode_observation(data)


def decode_observation(data):
    require(len(data) <= MAX_BYTES, "oversized_observation")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields,
                          parse_constant=reject_constant)
    except InvalidInput:
        raise
    except (ValueError, RecursionError):
        raise InvalidInput("invalid_json") from None


def timestamp(value, reason, pattern=UTC):
    require(type(value) is str and pattern.fullmatch(value), reason)
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise InvalidInput(reason) from None


def evaluate(observation, as_of, backlog_limit):
    require(type(observation) is dict and observation.keys() == {"observedAtUtc", "aggregate"},
            "invalid_envelope")
    observed = timestamp(observation["observedAtUtc"], "invalid_observation_time")
    aggregate = observation["aggregate"]
    require(type(aggregate) is dict and aggregate.keys() == AGGREGATE_FIELDS, "invalid_aggregate")
    version = aggregate["schemaVersion"]
    require(type(version) is int and version == 1, "invalid_schema_version")
    require(all(type(aggregate[key]) is int and 0 <= aggregate[key] <= MAX_COUNT for key in COUNTS),
            "invalid_counts")
    require(aggregate["sourceEvents"] == sum(aggregate[state] for state in EVENT_STATES),
            "mismatched_totals")

    oldest = aggregate["oldestUnverifiedEventAtUtc"]
    has_backlog = aggregate["sourceEvents"] > aggregate["verifiedEvents"]
    require((oldest is not None) == has_backlog, "invalid_backlog_time")
    if has_backlog:
        oldest = timestamp(oldest, "invalid_backlog_time", SQL_UTC)

    require(observed <= as_of, "future_observation")
    require(as_of - observed <= MAX_OBSERVATION_AGE, "stale_observation")
    require(oldest is None or oldest <= observed, "future_backlog_time")

    if any(aggregate[key] for key in ANOMALIES):
        return "alert", "reconciliation_anomaly"
    if oldest is not None and as_of - oldest > backlog_limit:
        return "alert", "backlog_age_exceeded"
    return "healthy", "within_limits"


def parse_seconds_limit(value, reason):
    require(LIMIT_SECONDS.fullmatch(value), reason)
    return timedelta(seconds=int(value))


def report(status, reason):
    print(json.dumps({"status": status, "reason": reason}, separators=(",", ":")))
    return {"healthy": 0, "alert": 1, "invalid": 2}[status]


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        require(len(argv) == 3, "invalid_arguments")
        path, as_of_utc, backlog_seconds = argv
        as_of = timestamp(as_of_utc, "invalid_as_of_time")
        backlog_limit = parse_seconds_limit(backlog_seconds, "invalid_backlog_limit")
        status, reason = evaluate(read_observation(path), as_of, backlog_limit)
    except InvalidInput as exc:
        status, reason = "invalid", str(exc)
    return report(status, reason)


if __name__ == "__main__":
    sys.exit(main())
