#!/usr/bin/env python3
"""Issue v1 checkpoint metadata from a trusted, closed SQL observation (offline)."""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime
from pathlib import Path

MAX_BATCHES = 32
MAX_RECORDS = 100
MAX_EVENTS = MAX_BATCHES * MAX_RECORDS
MAX_BATCH_BYTES = 64 * 1024  # exclusive: reconcile_blob.load_checkpoint
MAX_SEAL_BYTES = 4096
MAX_OBSERVATION_BYTES = 3 * 1024 * 1024
KEY = ("tenant_id", "agreement_id", "message_key", "event")
SOURCE_FIELDS = {*KEY, "actor_role", "message_sha256", "occurred_at"}
TENANTS = {
    "stock": frozenset(("edi_tenant_a", "edi_tenant_b")),
    "managed-audit-ddl": frozenset(("id-edi-horizondb-p3-audit-ddl-tenant-a", "id-edi-horizondb-p3-audit-ddl-tenant-b")),
}
SHA256 = re.compile(r"[0-9a-f]{64}")
LEDGER = re.compile(r"[0-9a-f]{32}")
ACCOUNT = re.compile(r"[a-z0-9]{3,24}")
MESSAGE_KEY = re.compile(r"[A-Za-z0-9_-]{1,64}")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")


class IssuanceError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise IssuanceError(reason)


def match(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def fields(value, names):
    return type(value) is dict and value.keys() == names


def versioned(value, names):
    return fields(value, {*names, "schemaVersion"}) and type(value["schemaVersion"]) is int and value["schemaVersion"] == 1


def valid_target(value):
    return (fields(value, {"account", "ledgerId"}) and match(ACCOUNT, value["account"])
            and match(LEDGER, value["ledgerId"]) and value["ledgerId"] != "0" * 32)


def valid_batch_id(value):
    return type(value) is int and 0 < value < 2**63


def parse_json(raw, limit, reason):
    require(type(raw) is bytes and 0 < len(raw) <= limit, reason)

    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, reason)
            result[key] = value
        return result

    def invalid(_value):
        raise IssuanceError(reason)

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
    except (ValueError, RecursionError):
        raise IssuanceError(reason) from None


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def seal_scope(seal):
    require(versioned(seal, {"target", "profile", "batchIds", "sourceEvents"}), "invalid_seal")
    ids, total, profile = seal["batchIds"], seal["sourceEvents"], seal["profile"]
    require(valid_target(seal["target"]) and type(profile) is str and profile in TENANTS
            and type(ids) is list and len(ids) <= MAX_BATCHES and all(map(valid_batch_id, ids))
            and ids == sorted(set(ids)) and type(total) is int and len(ids) <= total <= len(ids) * MAX_RECORDS,
            "invalid_seal")
    return seal["target"], ids, total, TENANTS[profile]


def event_key(row, tenants, reason):
    require(type(row["tenant_id"]) is str and row["tenant_id"] in tenants and row["agreement_id"] == "order-v1"
            and match(MESSAGE_KEY, row["message_key"]) and row["event"] in ("received", "applied", "rejected"), reason)
    return tuple(row[name] for name in KEY)


def validate_source(source, tenants):
    by_key = {}
    for row in source:
        require(fields(row, SOURCE_FIELDS), "invalid_source")
        key = event_key(row, tenants, "invalid_source")
        require(row["actor_role"] == row["tenant_id"] and match(SHA256, row["message_sha256"])
                and match(UTC, row["occurred_at"]), "invalid_source")
        try:
            datetime.fromisoformat(row["occurred_at"][:-1])
        except ValueError:
            raise IssuanceError("invalid_source") from None
        require(key not in by_key, "duplicate_source")
        by_key[key] = row
    return by_key


def issue(seal, observation):
    """Return exact checkpoint v1 bytes and their SHA-256; input trust is external."""
    target, ids, total, tenants = seal_scope(seal)
    require(versioned(observation, {"targets", "batches", "source", "memberships"}), "invalid_observation")
    require(type(observation["targets"]) is list and len(observation["targets"]) == 1
            and valid_target(observation["targets"][0]) and observation["targets"][0] == target, "target_mismatch")
    output = close_prefix(
        ids, total, observation, key_fields=KEY,
        source_index=lambda source: validate_source(source, tenants),
        membership_key=lambda row: event_key(row, tenants, "invalid_membership"),
        encode=lambda bid, rows: canonical({"batchId": bid, "records": rows}),
    )
    checkpoint = canonical({"schemaVersion": 1, "target": target, "batches": output})
    return checkpoint, digest(checkpoint)


def close_prefix(ids, total, observation, *, key_fields, source_index, membership_key, encode):
    """Reconstruct every batch from observed native rows, never from the writer's copy."""
    batches, source, memberships = (observation[key] for key in ("batches", "source", "memberships"))
    require(all(type(rows) is list for rows in (batches, source, memberships)), "invalid_observation")
    require(len(batches) == len(ids), "batch_set_mismatch")
    require(len(source) == len(memberships) == total, "source_count_mismatch")
    attested = {}
    allowed = set(ids)
    for row in batches:
        require(fields(row, {"batchId", "verifiedSha256", "recordsMatch"}) and valid_batch_id(row["batchId"]),
                "invalid_batch")
        bid = row["batchId"]
        require(bid in allowed and bid not in attested, "batch_set_mismatch")
        require(row["verifiedSha256"] is not None, "pending_batch")
        require(match(SHA256, row["verifiedSha256"]), "invalid_batch")
        require(row["recordsMatch"] is True, "ledger_records_mismatch")
        attested[bid] = row["verifiedSha256"]

    native = source_index(source)
    assigned = set()
    grouped = {bid: [] for bid in ids}
    for row in memberships:
        require(fields(row, {*key_fields, "batchId"}) and valid_batch_id(row["batchId"]), "invalid_membership")
        key = membership_key(row)
        bid = row["batchId"]
        require(key not in assigned, "duplicate_membership")
        require(key in native and bid in grouped, "unexpected_membership")
        assigned.add(key)
        grouped[bid].append(key)
    require(assigned == native.keys(), "unassigned_source")

    output = []
    for bid in ids:
        keys = grouped[bid]
        require(1 <= len(keys) <= MAX_RECORDS, "batch_size_mismatch")
        payload = encode(bid, [native[key] for key in sorted(keys)])
        observed = digest(payload)
        require(len(payload) < MAX_BATCH_BYTES, "batch_size_mismatch")
        require(observed == attested[bid], "verified_digest_mismatch")
        output.append({"batchId": bid, "size": len(payload), "sha256": observed})
    return output


def read_pinned_json(path, trusted_sha256, limit, label):
    require(match(SHA256, trusted_sha256), f"invalid_{label}_digest")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), f"invalid_{label}")
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit and digest(raw) == trusted_sha256, f"{label}_digest_mismatch")
    return parse_json(raw, limit, f"invalid_{label}")


def read_seal(path, trusted_sha256):
    return read_pinned_json(path, trusted_sha256, MAX_SEAL_BYTES, "seal")


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise IssuanceError("invalid_arguments")


def main(argv=None):
    try:
        parser = Parser(description=__doc__)
        parser.add_argument("--seal", type=Path, required=True)
        parser.add_argument("--seal-sha256", required=True)
        args = parser.parse_args(argv)
        seal = read_seal(args.seal, args.seal_sha256)
        raw = sys.stdin.buffer.read(MAX_OBSERVATION_BYTES + 1)
        checkpoint, sha256 = issue(seal, parse_json(raw, MAX_OBSERVATION_BYTES, "invalid_observation"))
        sys.stdout.buffer.write(checkpoint)
        sys.stdout.buffer.flush()
        print(f"P3_AUDIT_CHECKPOINT_PASS sha256={sha256}", file=sys.stderr)
        return 0
    except IssuanceError as error:
        print(f"P3_AUDIT_CHECKPOINT_FAIL reason={error}", file=sys.stderr)
    except OSError:
        print("P3_AUDIT_CHECKPOINT_FAIL reason=local_io", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
