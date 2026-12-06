#!/usr/bin/env python3
"""Export and independently reconcile delivery ACKs in a disposable local lab."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import partial
import json
import os
from pathlib import Path
import re
import stat
import sys
from time import monotonic

from ack_blob_transport import private_blob_transport, valid_private_ipv4
from checkpoint import issue as checkpoint
from export_batch import (
    ExportError, LabLedger, azure_blob_sink, publish_file, require as export_require, require_private_directory,
    transfer_once,
)
from reconcile_blob import reconcile_azure


PROJECTION = "delivery_acks"
KEY = ("tenant_id", "agreement_id", "message_key", "kind")
FIELDS = {*KEY, "delivery_id", "ack_id", "accepted", "actor_role", "message_sha256", "received_at"}
KINDS = ("business", "functional", "transport")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ZERO_UUID = "00000000-0000-0000-0000-000000000000"
ROOT_FIELDS = {"projection", "ledgerId"}
ACK_CONTAINER = "audit-ack-worm"
BLOB_IDENTITIES = ("writerClientId", "verifyClientId", "reconcileClientId")
POLICY_TYPE = "Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies"
POLICY_ETAG = re.compile(r'"[!#-~]{1,128}"')
MAX_RETENTION_AGE = timedelta(minutes=5)
MAX_RETENTION_DAYS = 146000
fields, match, require = checkpoint.fields, checkpoint.match, checkpoint.require


def valid_ledger(value):
    return match(checkpoint.LEDGER, value) and value != "0" * 32


def valid_blob(value):
    if not (fields(value, {"account", "container", *BLOB_IDENTITIES})
            and match(checkpoint.ACCOUNT, value["account"]) and value["container"] == ACK_CONTAINER):
        return False
    ids = tuple(value[key] for key in BLOB_IDENTITIES)
    return all(match(UUID, identity) and identity != ZERO_UUID for identity in ids) and len(set(ids)) == 3


def valid_scope(value, keys):
    scope_keys = ROOT_FIELDS | keys
    return ((fields(value, scope_keys) or fields(value, scope_keys | {"blob"}) and valid_blob(value["blob"]))
            and value["projection"] == PROJECTION and valid_ledger(value["ledgerId"]))


def record_key(row, reason):
    require(type(row["tenant_id"]) is str and row["tenant_id"] in checkpoint.TENANTS["stock"]
            and row["agreement_id"] == "order-v1" and row["kind"] in KINDS
            and match(checkpoint.MESSAGE_KEY, row["message_key"]), reason)
    return tuple(row[name] for name in KEY)


def source_index(rows):
    by_key, ack_ids = {}, set()
    for row in rows:
        require(fields(row, FIELDS), "invalid_source")
        key = record_key(row, "invalid_source")
        require(type(row["accepted"]) is bool and row["actor_role"] == row["tenant_id"]
                and match(checkpoint.SHA256, row["message_sha256"])
                and match(checkpoint.UTC, row["received_at"])
                and all(match(UUID, row[name]) and row[name] != ZERO_UUID for name in ("ack_id", "delivery_id")),
                "invalid_source")
        try:
            datetime.fromisoformat(row["received_at"][:-1])
        except ValueError:
            raise checkpoint.IssuanceError("invalid_source") from None
        require(key not in by_key and row["ack_id"] not in ack_ids, "duplicate_source")
        by_key[key] = row
        ack_ids.add(row["ack_id"])
    return by_key


def batch_bytes(ledger_id, batch_id, rows):
    return checkpoint.canonical(
        {"projection": PROJECTION, "ledgerId": ledger_id, "batchId": batch_id, "records": rows},
    )


def encode_batch(ledger_id, batch):
    require(fields(batch, {"batchId", "records"}) and checkpoint.valid_batch_id(batch["batchId"]), "invalid_batch")
    rows = batch["records"]
    require(type(rows) is list and 1 <= len(rows) <= checkpoint.MAX_RECORDS, "batch_size_mismatch")
    keys = list(source_index(rows))
    require(keys == sorted(keys), "unordered_source")
    payload = batch_bytes(ledger_id, batch["batchId"], rows)
    require(len(payload) < checkpoint.MAX_BATCH_BYTES, "batch_size_mismatch")
    return batch["batchId"], payload


def issue_checkpoint(seal, observation):
    require(valid_scope(seal, {"batchIds", "sourceAcks"}), "invalid_seal")
    ledger_id, ids, total = seal["ledgerId"], seal["batchIds"], seal["sourceAcks"]
    require(type(ids) is list and len(ids) <= checkpoint.MAX_BATCHES
            and all(map(checkpoint.valid_batch_id, ids)) and ids == sorted(set(ids))
            and type(total) is int and len(ids) <= total <= len(ids) * checkpoint.MAX_RECORDS, "invalid_seal")
    require(valid_scope(observation, {"batches", "source", "memberships"}), "invalid_observation")
    require(observation["ledgerId"] == ledger_id and observation.get("blob") == seal.get("blob"), "target_mismatch")
    batches = checkpoint.close_prefix(
        ids, total, observation, key_fields=KEY, source_index=source_index,
        membership_key=partial(record_key, reason="invalid_membership"),
        encode=partial(batch_bytes, ledger_id),
    )
    scope = {field: seal[field] for field in ROOT_FIELDS | {"blob"} if field in seal}
    return checkpoint.canonical({**scope, "batches": batches})


class AckLedger(LabLedger):
    def __init__(self, socket, ledger_id, blob=None):
        super().__init__(socket, username="edi_p3_ack_export_runner")
        self.pins = (f"ledger_id={ledger_id}",)
        self.blob_arg = ""
        if blob is not None:
            self.pins += (f"blob_binding={json.dumps(blob, separators=(',', ':'))}",)
            self.blob_arg = ", :'blob_binding'::jsonb"

    def claim(self):
        return json.loads(self.query(
            f"SELECT edi_p3_audit_ack_export.claim_batch(:'ledger_id'::uuid, {checkpoint.MAX_RECORDS}{self.blob_arg});",
            *self.pins,
        ))

    def record_blob_write_intent(self, batch_id, payload):
        # A true result authorizes a create only after psql has confirmed the commit.
        result = self.query("""
BEGIN;
SET LOCAL synchronous_commit = on;
SELECT edi_p3_audit_ack_export.record_blob_write_intent(
    :'ledger_id'::uuid, :'blob_binding'::jsonb, :'batch_id'::bigint, :'size'::integer, :'digest'::text
);
COMMIT;
""", *self.pins, f"batch_id={batch_id}", f"size={len(payload)}", f"digest={checkpoint.digest(payload)}")
        export_require(result in (b"t\n", b"f\n"), "ACK Blob write-intent result unknown")
        return result == b"t\n"

    def acknowledge(self, batch_id, digest):
        return self.query(f"""
SELECT edi_p3_audit_ack_export.mark_verified(:'ledger_id'::uuid, :'batch_id'::bigint, :'digest'::text{self.blob_arg});
""", *self.pins, f"batch_id={batch_id}", f"digest={digest}") == b"t\n"


def _bound_blob_transport(path, trusted_sha256, scope):
    route = checkpoint.read_pinned_json(path, trusted_sha256, checkpoint.MAX_SEAL_BYTES, "blob_route")
    require(valid_scope(route, {"version", "privateIp"}) and "blob" in route
            and type(route["version"]) is int and route["version"] == 1
            and valid_private_ipv4(route["privateIp"]), "invalid_blob_route")
    require(all(route[key] == scope[key] for key in ROOT_FIELDS | {"blob"}), "blob_route_target_mismatch")
    return partial(private_blob_transport, route["blob"]["account"], route["privateIp"])


def utc_now():
    return datetime.now(timezone.utc)


def _retention_timestamp(value):
    reason = "invalid_blob_retention_time"
    require(type(value) is str and value.endswith("Z"), reason)
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        raise checkpoint.IssuanceError(reason) from None
    require(stamp.isoformat(timespec="seconds") == value[:-1] + "+00:00", reason)
    return stamp


def _retention_guard(path, trusted_sha256, policy_path, scope, route_sha256):
    manifest = checkpoint.read_pinned_json(path, trusted_sha256, checkpoint.MAX_SEAL_BYTES, "blob_retention")
    keys = {"version", "routeSha256", "policyResourceId", "policySha256", "retentionDays", "observedAt", "expiresAt"}
    require(fields(manifest, ROOT_FIELDS | {"blob"} | keys)
            and type(manifest["version"]) is int and manifest["version"] == 1
            and type(manifest["retentionDays"]) is int and 1 <= manifest["retentionDays"] <= MAX_RETENTION_DAYS,
            "invalid_blob_retention")
    require(manifest["routeSha256"] == route_sha256 and all(manifest[key] == scope[key] for key in scope),
            "blob_retention_target_mismatch")
    resource_id = manifest["policyResourceId"]
    resource = re.fullmatch(
        rf"/subscriptions/({UUID.pattern})/resourceGroups/[A-Za-z0-9._()-]{{1,90}}(?<!\.)"
        rf"/providers/Microsoft\.Storage/storageAccounts/{scope['blob']['account']}"
        rf"/blobServices/default/containers/{ACK_CONTAINER}/immutabilityPolicies/default",
        resource_id if type(resource_id) is str else "",
    )
    require(resource is not None and resource[1] != ZERO_UUID, "invalid_blob_retention_resource")
    observed, expires = (_retention_timestamp(manifest[key]) for key in ("observedAt", "expiresAt"))
    require(timedelta(0) < expires - observed <= MAX_RETENTION_AGE, "invalid_blob_retention_window")
    policy = checkpoint.read_pinned_json(policy_path, manifest["policySha256"], checkpoint.MAX_SEAL_BYTES,
                                         "blob_policy")
    require(fields(policy, {"etag", "id", "name", "properties", "type"}) and policy["name"] == "default"
            and policy["type"] == POLICY_TYPE and match(POLICY_ETAG, policy["etag"])
            and policy["etag"] != '"*"', "invalid_blob_policy")
    require(policy["id"] == resource_id, "blob_retention_target_mismatch")
    props = policy["properties"]
    require(fields(props, {"allowProtectedAppendWrites", "allowProtectedAppendWritesAll",
                           "immutabilityPeriodSinceCreationInDays", "state"})
            and props["state"] == "Locked" and props["allowProtectedAppendWrites"] is False
            and props["allowProtectedAppendWritesAll"] is False
            and type(props["immutabilityPeriodSinceCreationInDays"]) is int
            and props["immutabilityPeriodSinceCreationInDays"] == manifest["retentionDays"],
            "unsafe_blob_policy")
    deadline = monotonic() + (expires - utc_now()).total_seconds()

    def require_current():
        now = utc_now()
        require(observed <= now, "blob_retention_not_yet_observed")
        require(now < expires and monotonic() < deadline, "blob_retention_expired")

    require_current()
    return require_current


def export_blob(socket, scope, *, route, route_sha256, retention, retention_sha256, policy):
    """Run the offline Blob candidate with separately pinned route and retention evidence."""
    require(valid_scope(scope, set()) and "blob" in scope, "invalid_blob_scope")
    ledger_id, blob = scope["ledgerId"], dict(scope["blob"])
    scope = {"projection": PROJECTION, "ledgerId": ledger_id, "blob": blob}
    transport = _bound_blob_transport(route, route_sha256, scope)
    check_retention = _retention_guard(retention, retention_sha256, policy, scope, route_sha256)
    target = {"account": blob["account"], "ledgerId": ledger_id}
    ledger = AckLedger(socket, ledger_id, blob)

    def publish(bid, payload):
        check_retention()
        fresh = ledger.record_blob_write_intent(bid, payload)
        check_retention()
        with azure_blob_sink(target, blob["writerClientId"], blob["verifyClientId"], container_name=ACK_CONTAINER,
                             blob_transport=partial(transport, before_put=check_retention)) as sink:
            if fresh:
                sink.publish(bid, payload)
            else:
                export_require(sink.verify(f"{ledger_id}/{filename(bid)}", payload, allow_missing=True) is True,
                               "pending ACK Blob is absent after write intent")

    check_retention()
    return transfer_once(ledger, publish, encode=partial(encode_batch, ledger_id))


def filename(batch_id):
    return f"batch-{batch_id:019d}.json"


@contextmanager
def local_prefix(path):
    ledger_id = path.name
    require(valid_ledger(ledger_id), "invalid_sink_prefix")
    dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require_private_directory(os.fstat(dir_fd))
        yield ledger_id, dir_fd
    finally:
        os.close(dir_fd)


def load_expected(path, trusted_sha256):
    doc = checkpoint.read_pinned_json(path, trusted_sha256, checkpoint.MAX_BATCH_BYTES, "checkpoint")
    require(valid_scope(doc, {"batches"}) and type(doc["batches"]) is list
            and len(doc["batches"]) <= checkpoint.MAX_BATCHES, "invalid_checkpoint")
    expected, previous = {}, 0
    for row in doc["batches"]:
        require(fields(row, {"batchId", "size", "sha256"}) and checkpoint.valid_batch_id(row["batchId"])
                and row["batchId"] > previous and type(row["size"]) is int
                and 0 < row["size"] < checkpoint.MAX_BATCH_BYTES and match(checkpoint.SHA256, row["sha256"]),
                "invalid_checkpoint")
        previous = row["batchId"]
        expected[filename(previous)] = (row["size"], row["sha256"])
    return doc["ledgerId"], doc.get("blob"), expected


def readback_blob(path, trusted_sha256, *, route, route_sha256):
    """Verify an independently pinned ACK checkpoint and matching pinned route."""
    ledger_id, blob, expected = load_expected(path, trusted_sha256)
    require(blob is not None, "target_mismatch")
    scope = {"projection": PROJECTION, "ledgerId": ledger_id, "blob": blob}
    transport = _bound_blob_transport(route, route_sha256, scope)
    reconcile_azure(blob["account"], ledger_id, {f"{ledger_id}/{name}": attrs for name, attrs in expected.items()},
                    blob["reconcileClientId"], container_name=ACK_CONTAINER, blob_transport=transport)
    return len(expected)


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def inventory(dir_fd, expected):
    found = {}
    with os.scandir(dir_fd) as entries:
        for entry in entries:
            require(entry.name in expected, "unexpected_sink_entry")
            info = entry.stat(follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077
                    and info.st_size == expected[entry.name][0], "sink_metadata_mismatch")
            found[entry.name] = file_identity(info)
    require(found.keys() == expected.keys(), "missing_sink_entry")
    return found


def readback(dir_fd, expected):
    before = inventory(dir_fd, expected)
    for name, (size, digest) in expected.items():
        with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd), "rb") as stream:
            require(file_identity(os.fstat(stream.fileno())) == before[name], "sink_inventory_changed")
            data = stream.read(size + 1)
            require(len(data) == size and checkpoint.digest(data) == digest, "sink_bytes_mismatch")
            require(file_identity(os.fstat(stream.fileno())) == before[name], "sink_inventory_changed")
    require(inventory(dir_fd, expected) == before, "sink_inventory_changed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    export = modes.add_parser("export")
    export.add_argument("--socket", type=Path, required=True)
    export.add_argument("--sink", type=Path, required=True)
    issue = modes.add_parser("issue")
    issue.add_argument("--seal", type=Path, required=True)
    issue.add_argument("--seal-sha256", required=True)
    verify = modes.add_parser("readback")
    verify.add_argument("--sink", type=Path, required=True)
    verify.add_argument("--checkpoint", type=Path, required=True)
    verify.add_argument("--checkpoint-sha256", required=True)
    args = parser.parse_args(argv)
    label = f"P3_ACK_{args.mode.upper()}"

    try:
        if args.mode == "export":
            with local_prefix(args.sink) as (ledger_id, dir_fd):
                transferred = transfer_once(
                    AckLedger(args.socket, ledger_id),
                    lambda bid, payload: publish_file(dir_fd, filename(bid), payload),
                    encode=partial(encode_batch, ledger_id),
                )
            print(f"{label}_PASS result={'verified' if transferred else 'no_pending_batch'}")
        elif args.mode == "issue":
            seal = checkpoint.read_seal(args.seal, args.seal_sha256)
            raw = sys.stdin.buffer.read(checkpoint.MAX_OBSERVATION_BYTES + 1)
            closed = issue_checkpoint(
                seal, checkpoint.parse_json(raw, checkpoint.MAX_OBSERVATION_BYTES, "invalid_observation"),
            )
            sys.stdout.buffer.write(closed)
            sys.stdout.buffer.flush()
            print(f"{label}_PASS sha256={checkpoint.digest(closed)}", file=sys.stderr)
        else:
            ledger, blob, expected = load_expected(args.checkpoint, args.checkpoint_sha256)
            require(blob is None, "target_mismatch")
            with local_prefix(args.sink) as (ledger_id, dir_fd):
                require(ledger_id == ledger, "target_mismatch")
                readback(dir_fd, expected)
            print(f"{label}_PASS batches={len(expected)}")
        return 0
    except (ExportError, checkpoint.IssuanceError) as error:
        print(f"{label}_FAIL reason={error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print(f"{label}_FAIL reason=invalid_input_or_local_io", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
