"""Verify the fresh Rust fixture via independent native SQL, never via its stdout."""

import hashlib
import json
import re
from datetime import datetime
from uuid import UUID

import managed


TABLES = {
    "inbox": "state,raw_hash,fence,lease_until IS NULL",
    "dedup_conflict": "observed_hash",
    "orders": "order_id,quantity,unit_price_minor,total_minor,currency",
    "effect_ledger": "effect_type,business_key",
    "outbox": "published,encode(sha256(payload),'hex')",
    "audit": "event",
    "consumer_ledger": "consumer",
    "delivery": "state",
    "delivery_attempt": "delivery_id::text",
    "ack": "kind,accepted",
}
BATCH_ID = 1  # Fresh identity sequence; exactly one claim of the four sealed events.
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")


def canonical(doc, *, sort=True):
    return json.dumps(doc, separators=(",", ":"), sort_keys=sort, allow_nan=False).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, stage):
    if not condition:
        raise managed.Failure(stage)


def expected(run_id, label):
    try:
        require(managed._uuid(run_id) and label in ("tenant-a", "tenant-b"), "fixture-identity")
    except ValueError:
        raise managed.Failure("fixture-identity") from None
    suffix = label[-1]
    run = UUID(run_id).hex
    key = f"p3worm-{run}-{suffix}"
    order_id = f"audit-{suffix}-{run}"
    envelope = dict(message_key=key, order_id=order_id, quantity=2, unit_price_minor=125, currency="USD")
    payload = dict(message_key=key, order_id=order_id, quantity=2, unit_price_minor=125,
                   total_minor=250, currency="USD")
    return key, order_id, digest(canonical(envelope)), digest(canonical(payload, sort=False))


def _tenant_statement(label):
    role = managed.LOGIN[label]
    tables = ",\n".join(
        f"'{table}', (SELECT COALESCE(jsonb_agg(row_data ORDER BY row_data),'[]'::jsonb) FROM "
        f"(SELECT jsonb_build_array(tenant_id,agreement_id,message_key,{columns}) AS row_data "
        f"FROM edi.{table} LIMIT 3) bounded)" for table, columns in TABLES.items()
    )
    rls = " AND ".join(f"row_security_active('edi.{table}'::regclass)" for table in TABLES)
    return ("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n"
            f"SET LOCAL edi.tenant_id = '{role}';\n"
            + managed.guard(f"current_setting('transaction_read_only') = 'on' AND {rls}")
            + f"SELECT jsonb_build_object({tables});\nROLLBACK;\n")


def verify_tenants(guest, run_id, *, empty=False):
    for label in ("tenant-a", "tenant-b"):
        key, order_id, raw, effect = expected(run_id, label)
        actual, = managed._sql(guest, f"fixture-read-{label}", label, _tenant_statement(label),
                               read_only=True, rows=1)
        want = {table: [] for table in TABLES}
        if not empty:
            prefix = [managed.LOGIN[label], "order-v1", key]
            want.update(inbox=[prefix + ["applied", raw, 1, True]],
                        orders=[prefix + [order_id, 2, 125, 250, "USD"]],
                        effect_ledger=[prefix + ["create_order", order_id]],
                        outbox=[prefix + [False, effect]],
                        audit=[prefix + ["applied"], prefix + ["received"]])
        require(canonical(actual) == canonical(want), "fixture-tenant-inventory")


def verify_source(observation, run_id, target, *, transferred):
    """Check all four native events; the independent issuer later checks verified bytes."""
    require(type(observation) is dict and set(observation) == {"schemaVersion", "targets", "source",
                                                               "batches", "memberships"}
            and canonical(observation["schemaVersion"]) == b"1" and observation["targets"] == [target],
            "fixture-observation-scope")
    want = {}
    for label in ("tenant-a", "tenant-b"):
        key, _, raw, _ = expected(run_id, label)
        role = managed.LOGIN[label]
        for event in ("received", "applied"):
            want[role, key, event] = raw
    source = observation["source"]
    fields = {"tenant_id", "agreement_id", "message_key", "event", "message_sha256", "actor_role", "occurred_at"}
    require(type(source) is list and len(source) == len(want), "fixture-source-total")
    times = {}
    for row in source:
        require(type(row) is dict and set(row) == fields
                and all(type(value) is str for value in row.values()), "fixture-source-row")
        role, key, event = (row[field] for field in ("tenant_id", "message_key", "event"))
        require(row["agreement_id"] == "order-v1" and row["actor_role"] == role
                and want.pop((role, key, event), None) == row["message_sha256"], "fixture-source-event")
        try:
            require(UTC.fullmatch(row["occurred_at"]), "fixture-source-time")
            times[role, event] = datetime.fromisoformat(row["occurred_at"])
        except ValueError:
            raise managed.Failure("fixture-source-time") from None
    require(all(times[managed.LOGIN[label], "received"] < times[managed.LOGIN[label], "applied"]
                for label in ("tenant-a", "tenant-b")), "fixture-source-order")
    if not transferred:
        require(observation["batches"] == observation["memberships"] == [], "fixture-already-claimed")
    return canonical({"schemaVersion": 1, "profile": "stock", "target": target,
                      "batchIds": [BATCH_ID], "sourceEvents": 4}) + b"\n"
