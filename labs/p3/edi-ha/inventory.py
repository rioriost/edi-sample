#!/usr/bin/env python3
"""Reconcile sealed, separately sourced read-only inventory observations."""

import base64
import os
import re
from pathlib import Path

from p2_evidence import Evidence, P2, fixture_key
from watch import (
    MAX_ATTEMPTS, Parser, Rejected, check, decode, emit, evidence_directory,
    load_sealed, object_fields, plan_for, same, time_utc,
)


FILES = {
    "sql": "sql.json",
    "blob": "blob.json",
    "queue": "queue.json",
    "provider": "provider.json",
    "dispatch": "dispatch.jsonl",
    "partner": "partner.jsonl",
}
DIGEST = re.compile(r"[0-9a-f]{64}")
ETAG = re.compile(r'"0x[0-9A-Fa-f]{1,32}"')
METRICS = dict.fromkeys(("active", "dead_letter", "scheduled", "transfer", "transfer_dead_letter"), 0)
# Bound enough rows to distinguish a complete healthy inventory from overflow.
CAP = 2 * MAX_ATTEMPTS
SQL_COLUMNS = {
    "inbox": (7, "state,raw_hash,fence,lease_until IS NULL"),
    "dedup_conflict": (4, "observed_hash"),
    "orders": (8, "order_id,quantity,unit_price_minor,total_minor,currency"),
    "effect_ledger": (5, "effect_type,business_key"),
    "outbox": (5, "published,encode(sha256(payload),'hex')"),
    "audit": (4, "event"),
    "consumer_ledger": (4, "consumer"),
    "delivery": (4, "state"),
    "delivery_attempt": (4, "delivery_id::text"),
    "ack": (5, "kind,accepted"),
}
SCALAR = {
    "inbox": "inbox", "orders": "order", "outbox": "outbox",
    "delivery": "delivery", "delivery_attempt": "attempt",
}


def sql_statement(*, observer=False):
    """One bounded MVCC inventory statement; no IDs or key filters."""
    if observer:
        return Path(__file__).with_name("sql-observer").joinpath("inventory.sql").read_text(encoding="ascii").strip()
    tables = ",\n".join(
        f"'{table}', (SELECT coalesce(json_agg(row_data),'[]'::json) FROM "
        f"(SELECT json_build_array(tenant_id,agreement_id,message_key,{SQL_COLUMNS[table][1]}) AS row_data "
        f"FROM edi.{table} LIMIT {CAP + 1}) AS bounded)"
        for table in P2.TABLES
    )
    row_security = ", ".join(f"'{table}', row_security_active('edi.{table}'::regclass)" for table in P2.TABLES)
    return f"""SELECT json_build_object(
        'session', json_build_object(
            'database', current_database(), 'user', current_user, 'session_user', session_user,
            'scope', current_setting('edi.tenant_id', true),
            'server_major', current_setting('server_version_num')::integer / 10000,
            'read_only', current_setting('transaction_read_only') = 'on',
            'row_security', json_build_object({row_security})),
        'tables', json_build_object({tables}))"""


def string_matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def bounded_list(value, limit):
    check(isinstance(value, list) and len(value) <= limit, "inventory-bound")
    return value


def row_list(rows, width):
    for row in bounded_list(rows, CAP):
        check(isinstance(row, list) and len(row) == width, "sql-row")
        yield row


def observer_login(tenant):
    check(tenant in ("a", "b"), "observer-tenant")
    return f"edi_observer_{tenant}"


def sql_inventory(result, p2, run_id, *, current=None, observer=False):
    object_fields(result, "session", "tables")
    role = p2.role
    login = observer_login(p2.tenant) if observer else role
    session = {
        "database": "edi_p2", "user": login, "session_user": login, "scope": role,
        "server_major": 17, "read_only": True, "tls": "TLSv1.3", "row_security": dict.fromkeys(P2.TABLES, True),
    }
    check(same(result["session"], session), "sql-session")
    tables = result["tables"]
    object_fields(tables, *P2.TABLES)
    allowed = [fixture_key(run_id, ordinal) for ordinal in range(1, MAX_ATTEMPTS + 1)]
    snapshots = {}
    for table in P2.TABLES:
        for row in row_list(tables[table], SQL_COLUMNS[table][0]):
            tenant, agreement, key, *detail = row
            check(tenant == role and agreement == "order-v1" and key in allowed, "sql-scope")
            snap = snapshots.setdefault(key, {
                **dict.fromkeys(SCALAR.values()), "conflicts": 0, "effects": [], "audit": [],
                "consumers": [], "acks": {},
            })
            if table in SCALAR:
                field = SCALAR[table]
                check(snap[field] is None, "sql-duplicate")
                snap[field] = [role, *detail]
            elif table == "dedup_conflict":
                raise Rejected("sql-conflict")
            elif table == "effect_ledger":
                snap["effects"].append([role, *detail])
            elif table == "audit":
                check(detail[0] in ("received", "applied"), "sql-audit")
                snap["audit"].append(detail[0])
            elif table == "consumer_ledger":
                snap["consumers"].append([role, *detail])
            else:
                kind, accepted = detail
                check(kind in ("transport", "functional") and kind not in snap["acks"]
                      and accepted is True, "sql-ack")
                snap["acks"][kind] = True
    keys = allowed[:len(snapshots)]
    check(snapshots.keys() == set(keys), "sql-key-set")
    if current is not None:
        key, state = current
        expected = {"pending": keys[-1:], "applied": keys[-1:], "absent": allowed[len(keys):len(keys) + 1]}
        check(state in expected and expected[state] == [key], "sql-observation-key")
    delivery_ids = set()
    for key in keys:
        snap = snapshots[key]
        snap["audit"].sort()
        if current == (key, "pending") or current == (key, "applied"):
            p2.snapshot(key, snap, state=current[1])
            continue
        attempt = snap["attempt"]
        check(attempt is not None and P2.uuid_is_canonical(attempt[1])
              and attempt[1] not in delivery_ids, "sql-delivery")
        delivery_ids.add(attempt[1])
        p2.snapshot(key, snap, state="applied", delivery_id=attempt[1])
    return {key: snapshots[key] for key in keys}


def bytes_for(value, expected, reason):
    check(isinstance(value, str) and len(value) == 4 * ((len(expected) + 2) // 3), reason)
    body = base64.b64decode(value, validate=True)
    check(body == expected and base64.b64encode(body).decode("ascii") == value, reason)
    return body


def blob_inventory(data, p2, keys, opened, captured):
    object_fields(data, "before", "after", "reads")
    expected = {p2.raw_sha256(key): P2.json_bytes(p2.order(key)) for key in keys}

    def listing(raw):
        object_fields(raw, "at", "next", "items")
        check(raw["next"] is None, "blob-incomplete")
        seen = {}
        for row in bounded_list(raw["items"], MAX_ATTEMPTS):
            object_fields(row, "name", "etag", "size", "kind")
            name, tag = row["name"], row["etag"]
            check(string_matches(DIGEST, name) and name in expected and name not in seen
                  and string_matches(ETAG, tag) and type(row["size"]) is int
                  and row["size"] == len(expected[name]) and row["kind"] == "BlockBlob", "blob-list")
            seen[name] = tag
        check(seen.keys() == expected.keys(), "blob-missing")
        return seen, time_utc(raw["at"])

    before, first = listing(data["before"])
    after, last = listing(data["after"])
    check(opened <= first <= last <= captured and before == after, "blob-drift")
    reads = set()
    for row in bounded_list(data["reads"], MAX_ATTEMPTS):
        object_fields(row, "name", "if_match", "etag", "http_status", "at", "body_b64")
        name = row["name"]
        check(string_matches(DIGEST, name) and name in before and name not in reads
              and row["if_match"] == row["etag"] == before[name]
              and type(row["http_status"]) is int and row["http_status"] == 206
              and first <= time_utc(row["at"]) <= last, "blob-read")
        check(P2.digest(bytes_for(row["body_b64"], expected[name], "blob-body")) == name, "blob-body")
        reads.add(name)
    check(reads == expected.keys(), "blob-missing")
    return list(expected)


def queue_inventory(data, opened, captured):
    object_fields(data, "before", "after")
    times = []
    for phase in ("before", "after"):
        observation = data[phase]
        object_fields(observation, "at", "metrics", "peek")
        check(same(observation["metrics"], METRICS)
              and same(observation["peek"], {"active": [], "dead_letter": []}), "queue-not-empty")
        times.append(time_utc(observation["at"]))
    check(opened <= times[0] <= times[1] <= captured, "queue-time")
    return {"active": 0, "dead_letter": 0}


def broker_inventory(rows, p2, keys, start, captured):
    expected = dict(p2.broker_event(key) for key in keys)
    receipts, sequences = {}, set()
    for row in bounded_list(rows, MAX_ATTEMPTS):
        object_fields(row, "message_id", "sequence", "body_b64", "body_type", "enqueued_at", "peeked_at")
        name, seq = row["message_id"], row["sequence"]
        check(isinstance(name, str) and name in expected and name not in receipts
              and type(seq) is int and 1 <= seq < 2**63 and seq not in sequences
              and row["body_type"] == "DATA", "provider-receipt")
        enqueued, peeked = time_utc(row["enqueued_at"]), time_utc(row["peeked_at"])
        check(start <= enqueued <= peeked <= captured, "provider-time")
        body = bytes_for(row["body_b64"], expected[name], "provider-body")
        receipts[name] = {"message_id": name, "sha256": P2.digest(body), "sequence": seq}
        sequences.add(seq)
    check(receipts.keys() == expected.keys(), "provider-missing")
    return [receipts[name] for name in expected]


def journal(raw):
    if not raw:
        return []
    check(raw.endswith(b"\n"), "journal-partial")
    rows = raw[:-1].split(b"\n")
    return [decode(line) for line in bounded_list(rows, MAX_ATTEMPTS)]


def scopes(cfg, writer, run_id, *, sql_observer=None, data_observers=None):
    tenant = cfg["tenant"]
    queue = {"fqdn": cfg["bus_host"], "private_ip": cfg["bus_ip"], "queue": f"outbox-{tenant}"}
    sql = {"writer": writer, "database": "edi_p2"}
    if sql_observer is None:
        sql["client_id"] = cfg["db_client_id"]
    else:
        sql.update(login=observer_login(tenant), client_id=sql_observer["client_id"],
                   object_id=sql_observer["object_id"])
    result = {
        "sql": sql,
        "blob": {"account": cfg["storage_account"], "private_ip": cfg["blob_ip"],
                 "container": f"raw-{tenant}", "client_id": cfg["raw_reader_client_id"]},
        "queue": queue,
        "provider": {**queue, "client_id": cfg["receiver_client_id"]},
        "dispatch": {"run_id": run_id, "tenant": tenant},
        "partner": {"run_id": run_id, "tenant": tenant},
    }
    if data_observers is not None:
        result["blob"].update(data_observers["blob"])
        result["provider"].update(data_observers["bus"])
        result["queue"] = {**queue, "peek_identity": data_observers["bus"].copy()}
    return result


def check_bundle_files(fd):
    remaining = {"manifest.json", *FILES.values()}
    with os.scandir(fd) as entries:
        for entry in entries:
            check(entry.name in remaining, "bundle-files")
            remaining.remove(entry.name)
    check(not remaining, "bundle-files")


def fence_window(fence, phase, times, limit):
    start, request_by, finish = times
    object_fields(fence, "epoch", "from", "to")
    opened, closed = time_utc(fence["from"]), time_utc(fence["to"])
    check(P2.uuid_is_canonical(fence["epoch"]) and start <= opened <= closed <= finish
          and (closed - opened).total_seconds() <= limit
          and (phase != "ready" or closed < request_by), "fence-window")
    return opened, closed


def produce(plan_raw, cfg, directory_fd, pinned_sha):
    plan, times, writer = plan_for(plan_raw, cfg)
    start = times[0]
    p2 = Evidence(cfg["tenant"])
    check_bundle_files(directory_fd)
    name = "manifest.json"
    raw_manifest = load_sealed(name, dir_fd=directory_fd, limit=8192)
    check(string_matches(DIGEST, pinned_sha) and P2.digest(raw_manifest) == pinned_sha, "manifest-pin")
    manifest = decode(raw_manifest)
    object_fields(manifest, "version", "plan_sha256", "phase", "fence", "sources")
    check(type(manifest["version"]) is int and manifest["version"] == plan["version"]
          and manifest["plan_sha256"] == P2.digest(plan_raw)
          and manifest["phase"] in ("ready", "final"), "manifest-binding")
    fence = manifest["fence"]
    opened, closed = fence_window(fence, manifest["phase"], times, plan["sample_limit_s"])

    sources = manifest["sources"]
    object_fields(sources, *FILES)
    sql_observer = plan.get("sql_observer")
    expected_scopes = scopes(cfg, writer, plan["run_id"], sql_observer=sql_observer,
                             data_observers=plan.get("data_observers"))
    observers, artifacts, captured = set(), {}, {}
    for kind, filename in FILES.items():
        meta = sources[kind]
        object_fields(meta, "observer_id", "scope", "captured_at", "sha256")
        observer, captured[kind] = meta["observer_id"], time_utc(meta["captured_at"])
        check(P2.uuid_is_canonical(observer) and observer not in observers
              and same(meta["scope"], expected_scopes[kind]) and opened <= captured[kind] <= closed,
              "source-binding")
        observers.add(observer)
        artifacts[kind] = load_sealed(filename, dir_fd=directory_fd, allow_empty=kind in ("dispatch", "partner"))
        check(P2.digest(artifacts[kind]) == meta["sha256"], "source-pin")

    sql = decode(artifacts["sql"])
    object_fields(sql, "writer", "db_tls", "result")
    check(sql["writer"] == writer and sql["db_tls"] == "TLSv1.3", "sql-route")
    snapshots = sql_inventory(sql["result"], p2, plan["run_id"], observer=sql_observer is not None)
    keys = list(snapshots)
    check(bool(keys) == (manifest["phase"] == "final"), "inventory-phase")
    queue = queue_inventory(decode(artifacts["queue"]), opened, captured["queue"])
    broker = broker_inventory(decode(artifacts["provider"]), p2, keys, start, captured["provider"])
    blobs = blob_inventory(decode(artifacts["blob"]), p2, keys, opened, captured["blob"])
    partner = journal(artifacts["partner"])
    dispatch = journal(artifacts["dispatch"])
    expected_partner = [{"delivery_id": snapshots[key]["attempt"][1], "sha256": p2.outbox_hash(key)} for key in keys]
    expected_dispatch = [{"stage": "dispatch-started", **row} for row in expected_partner]
    check(partner == expected_partner and dispatch == expected_dispatch, "delivery-journals")
    check(raw_manifest == load_sealed(name, dir_fd=directory_fd, limit=8192)
          and all(artifacts[kind] == load_sealed(path, dir_fd=directory_fd,
                                                allow_empty=kind in ("dispatch", "partner"))
                  for kind, path in FILES.items()), "inventory-changed")
    check_bundle_files(directory_fd)
    return {
        "version": 1, "status": "inventory-produced", "type": manifest["phase"], "at": fence["to"],
        "data": {"writer": writer, "db_tls": "TLSv1.3", "inventory": {
            "sql": snapshots, "blobs": blobs, "broker": broker,
            "dispatch": dispatch, "partner": partner, "queue": queue,
        }},
        "provenance": {"manifest_sha256": pinned_sha, "plan_sha256": manifest["plan_sha256"],
                       "fence": fence, "sources": sources},
    }


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("p2_config", type=Path)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("manifest_sha256")
    try:
        args = parser.parse_args(argv)
        plan = load_sealed(args.plan, limit=8192)
        raw_cfg = load_sealed(args.p2_config, limit=8192)
        cfg = P2.config(args.p2_config)
        check(cfg == decode(raw_cfg), "p2-binding")
        with evidence_directory(args.bundle) as fd:
            receipt = produce(plan, cfg, fd, args.manifest_sha256)
        check(plan == load_sealed(args.plan, limit=8192)
              and raw_cfg == load_sealed(args.p2_config, limit=8192), "changed-input")
        emit(receipt)
        return 0
    except Rejected as error:
        emit({"version": 1, "status": "rejected", "step": str(error)})
    except (OSError, ValueError, P2.Failure, RecursionError, KeyboardInterrupt):
        emit({"version": 1, "status": "rejected", "step": "input-or-p2-evidence"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
