#!/usr/bin/env python3
"""Evaluate a trusted journal JSONL snapshot of the scheduled WORM readback."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys

from export_batch import SHA256, matches
from reconcile_blob import unique_fields
from scheduled_readback import BOUND_STATUS, UNBOUND_REASONS, GateError, Parser, load_approval, read_regular, utc_now


UNIT = "edi-p3-audit-readback.service"
MAX_RECORDS = 64
MAX_RECORD_BYTES = 4096
MAX_SNAPSHOT_BYTES = MAX_RECORDS * (MAX_RECORD_BYTES + 1)
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
JOURNAL_ID = re.compile(r"[0-9a-f]{32}")
REALTIME_US = re.compile(r"[1-9][0-9]{0,18}")
AGE_SECONDS = re.compile(r"[1-9][0-9]{0,8}")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")
BINDING_FIELDS = {"approvalSha256", "checkpointSha256"}
JOURNAL_FIELDS = (
    "_MACHINE_ID", "_SYSTEMD_UNIT", "_TRANSPORT", "_SYSTEMD_INVOCATION_ID", "__REALTIME_TIMESTAMP", "MESSAGE",
)


@dataclass(frozen=True)
class JournalRecord:
    event: dict
    recorded_at: datetime
    verdict: dict

    def same_observation(self, other):
        return (self.recorded_at, self.verdict) == (other.recorded_at, other.verdict)


def require(condition, reason):
    if not condition:
        raise GateError(reason)


def valid_id(value):
    return matches(JOURNAL_ID, value) and value != "0" * 32


def reject_constant(_value):
    raise ValueError()


def decode_object(data, reason):
    try:
        item = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise GateError(reason) from None
    require(type(item) is dict, reason)
    return item


def check_message(message):
    invalid = "invalid_readback_message"
    require(type(message) is str and message.isascii(), invalid)
    result = decode_object(message.encode("ascii"), invalid)
    status, reason = result.get("status"), result.get("reason")
    require(type(status) is str and type(reason) is str, invalid)
    fields = {"status", "reason"}
    if result.keys() == fields:
        # Older verdicts and pre-approval errors cannot establish a current readback.
        require(BOUND_STATUS.get(reason) == status or (status == "invalid" and reason in UNBOUND_REASONS), invalid)
    else:
        require(result.keys() == fields | BINDING_FIELDS and BOUND_STATUS.get(reason) == status
                and all(matches(SHA256, result[key]) for key in BINDING_FIELDS), invalid)
    return result


def check_record(line, machine_id, as_of):
    require(0 < len(line) <= MAX_RECORD_BYTES, "invalid_readback_snapshot")
    event = decode_object(line, "invalid_readback_snapshot")
    require(event.get("_MACHINE_ID") == machine_id and event.get("_SYSTEMD_UNIT") == UNIT
            and event.get("_TRANSPORT") == "stdout", "readback_source_mismatch")
    invocation = event.get("_SYSTEMD_INVOCATION_ID")
    micros = event.get("__REALTIME_TIMESTAMP")
    require(valid_id(invocation) and matches(REALTIME_US, micros), "invalid_readback_record")
    try:
        recorded_at = EPOCH + timedelta(microseconds=int(micros))
    except OverflowError:
        raise GateError("invalid_readback_record") from None
    require(recorded_at <= as_of, "future_readback_record")
    result = check_message(event.get("MESSAGE"))
    return invocation, JournalRecord({key: event[key] for key in JOURNAL_FIELDS}, recorded_at, result)


def snapshot_records(snapshot, machine_id, as_of):
    require(len(snapshot) <= MAX_SNAPSHOT_BYTES and (not snapshot or snapshot.endswith(b"\n")),
            "invalid_readback_snapshot")
    lines = snapshot.split(b"\n", MAX_RECORDS + 1)[:-1]
    require(len(lines) <= MAX_RECORDS, "invalid_readback_snapshot")
    seen = {}
    for line in lines:
        invocation, record = check_record(line, machine_id, as_of)
        if invocation in seen:
            require(record.same_observation(seen[invocation]), "conflicting_readback_replay")
        else:
            seen[invocation] = record
    return seen


def check_window(as_of, max_age, not_before):
    require(as_of > EPOCH and max_age > timedelta(0) and (not_before is None or EPOCH <= not_before <= as_of),
            "invalid_readback_window")


def matches_binding(result, approval):
    return (result.get("approvalSha256") == approval.sha256
            and result.get("checkpointSha256") == approval.checkpoint_sha256)


def evaluate_records(seen, approval, as_of, max_age, not_before):
    if as_of >= approval.expires:
        return "alert", "readback_approval_expired"
    if not seen:
        return "alert", "readback_result_missing"
    latest = max(record.recorded_at for record in seen.values())
    if as_of - latest > max_age:
        return "alert", "readback_result_overdue"
    if not_before is not None and latest < not_before:
        return "alert", "readback_result_before_window"
    current = [record.verdict for record in seen.values() if record.recorded_at == latest]
    require(len(current) == 1, "ambiguous_readback_result")
    result = current[0]
    if "approvalSha256" not in result:
        return "invalid", "readback_result_unbound"
    if not matches_binding(result, approval):
        return "alert", "readback_result_binding_mismatch"
    return result["status"], result["reason"]


def evaluate(snapshot, machine_id, approval, as_of, max_age, not_before=None):
    require(valid_id(machine_id), "invalid_readback_machine_id")
    check_window(as_of, max_age, not_before)
    return evaluate_records(snapshot_records(snapshot, machine_id, as_of), approval, as_of, max_age, not_before)


def parse_window(age_seconds, not_before):
    require(matches(AGE_SECONDS, age_seconds), "invalid_readback_window")
    if not_before is not None:
        require(matches(UTC, not_before), "invalid_readback_window")
        try:
            not_before = datetime.fromisoformat(not_before)
        except ValueError:
            raise GateError("invalid_readback_window") from None
    return timedelta(seconds=int(age_seconds)), not_before


def main(argv=None):
    try:
        parser = Parser(description=__doc__, allow_abbrev=False)
        parser.add_argument("--snapshot", required=True, type=Path, help="trusted journal JSONL snapshot")
        parser.add_argument("--machine-id", required=True, help="independently pinned reader machine ID")
        parser.add_argument("--approval", required=True, type=Path)
        parser.add_argument("--approval-pin", required=True, type=Path)
        parser.add_argument("--max-age-seconds", required=True, help="maximum age from original journal time")
        parser.add_argument("--not-before-utc", help="trusted inclusive lower bound for journal time")
        args = parser.parse_args(argv)
        age, not_before = parse_window(args.max_age_seconds, args.not_before_utc)
        approval = load_approval(args.approval, args.approval_pin)
        try:
            snapshot = read_regular(args.snapshot, MAX_SNAPSHOT_BYTES)
        except OSError:
            raise GateError("unreadable_readback_snapshot") from None
        status, reason = evaluate(snapshot, args.machine_id, approval, utc_now(), age, not_before)
    except GateError as exc:
        status, reason = "invalid", str(exc)
    print(json.dumps({"status": status, "reason": reason}, separators=(",", ":")))
    return {"healthy": 0, "alert": 1, "invalid": 2}[status]


if __name__ == "__main__":
    sys.exit(main())
