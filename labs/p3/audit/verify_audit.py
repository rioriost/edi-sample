#!/usr/bin/env python3
"""Verify a synthetic P3 audit export against a trusted offline manifest."""

import hashlib
import json
import re
import sys

MAX_RECORDS = 4096
MAX_INPUT_BYTES = 4 * 1024 * 1024
USAGE = "usage: verify_audit.py MANIFEST.json EVIDENCE.json"

UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
SHA256 = re.compile(r"[0-9a-f]{64}")
STATES = {"LEASED", "APPLIED", "SENDING", "TRANSPORT_CONFIRMED", "UNKNOWN"}
ID_FIELDS = {
    "actor_id", "tenant_id", "trace_id", "message_id",
    "mapping_version_id", "certificate_version_id",
}
NULLABLE_ID_FIELDS = {"ack_id", "approval_id"}
EVIDENCE_FIELDS = ID_FIELDS | NULLABLE_ID_FIELDS | {
    "sequence", "message_sha256", "old_state", "new_state",
}
MANIFEST_FIELDS = {"sequence", "record_sha256"}


class AuditError(Exception):
    """A failure containing only verifier-defined text and positions."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _read_records(path, role, fields):
    try:
        with open(path, "rb") as source:
            data = source.read(MAX_INPUT_BYTES + 1)
    except (OSError, ValueError):
        raise AuditError(f"cannot read {role}") from None
    if len(data) > MAX_INPUT_BYTES:
        raise AuditError(f"{role} exceeds the byte limit")
    try:
        records = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise AuditError(f"invalid {role} JSON") from None
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        raise AuditError(f"invalid {role} record count or format")
    for position, row in enumerate(records, 1):
        if not isinstance(row, dict) or row.keys() != fields:
            raise AuditError(f"invalid {role} fields at position {position}")
        sequence = row["sequence"]
        if type(sequence) is not int or sequence != position:
            raise AuditError(f"invalid {role} sequence at position {position}")
    return records


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _valid_metadata(row):
    return (
        all(_matches(UUID4, row[field]) for field in ID_FIELDS)
        and all(row[field] is None or _matches(UUID4, row[field]) for field in NULLABLE_ID_FIELDS)
        and _matches(SHA256, row["message_sha256"])
        and all(isinstance(row[field], str) and row[field] in STATES for field in ("old_state", "new_state"))
    )


def verify(manifest_path, evidence_path):
    manifest = _read_records(manifest_path, "manifest", MANIFEST_FIELDS)
    for position, row in enumerate(manifest, 1):
        if not _matches(SHA256, row["record_sha256"]):
            raise AuditError(f"invalid manifest digest at position {position}")

    evidence = _read_records(evidence_path, "evidence", EVIDENCE_FIELDS)
    if len(evidence) != len(manifest):
        raise AuditError("evidence record count differs from manifest")
    for position, (expected, row) in enumerate(zip(manifest, evidence), 1):
        if not _valid_metadata(row):
            raise AuditError(f"invalid evidence metadata at position {position}")
        canonical = json.dumps(row, sort_keys=True, separators=(",", ":")).encode("ascii")
        if hashlib.sha256(canonical).hexdigest() != expected["record_sha256"]:
            raise AuditError(f"evidence digest differs at position {position}")


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    if len(argv) != 2:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        verify(*argv)
    except AuditError as exc:
        print(f"audit verification failed: {exc}", file=sys.stderr)
        return 1
    print("audit verification passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
