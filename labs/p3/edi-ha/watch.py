#!/usr/bin/env python3
"""Local, bounded evidence watcher. No Azure, network, or pipeline commands."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

from p2_evidence import Evidence, P2, config_fingerprint, fixture_key


GROUP = "rg-edi-horizondb-p3-edi-ha"
API = "2026-10-01-preview"
MAX_ATTEMPTS = 32
MAX_RECORDS = 2 * MAX_ATTEMPTS + 4
MAX_WINDOW = 300
MAX_START_DELAY = 120
MAX_INPUT = 96 * 1024
UUID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
SCOPE = re.compile(
    rf"(/subscriptions/({UUID})/resourceGroups/{GROUP})"
    r"/providers/Microsoft.HorizonDb/clusters/(azhdp3ediha([a-z0-9]{13}))"
)
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
TRANSIENT = {"08006", "08007", "57P01"}
EMPTY = {
    "sql": {}, "blobs": [], "broker": [], "dispatch": [], "partner": [],
    "queue": {"active": 0, "dead_letter": 0},
}


class Rejected(Exception):
    pass


def check(condition, reason):
    if not condition:
        raise Rejected(reason)


def object_fields(value, *names):
    check(isinstance(value, dict) and value.keys() == set(names), "fields")


def time_utc(value):
    check(isinstance(value, str) and UTC.fullmatch(value), "timestamp")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def utc_now():
    return datetime.now(timezone.utc)


def wall_text(dt):
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def reject_constant(_):
    raise Rejected("json")


def decode(raw):
    return json.loads(raw.decode("ascii"), object_pairs_hook=P2.unique_fields, parse_constant=reject_constant)


def same(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def load_sealed(path, *, dir_fd=None, limit=MAX_INPUT, allow_empty=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
              and stat.S_IMODE(info.st_mode) == 0o400 and (allow_empty or info.st_size > 0)
              and info.st_size <= limit, "sealed-file")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        check(len(raw) == info.st_size == after.st_size and after.st_mtime_ns == info.st_mtime_ns
              and after.st_ctime_ns == info.st_ctime_ns, "changed-file")
    return raw


def seal_record(dir_fd, name, raw):
    stage = f".stage-{secrets.token_hex(12)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(stage, flags, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), 0o400)
            os.fsync(stream.fileno())
        os.link(stage, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
    finally:
        os.unlink(stage, dir_fd=dir_fd)
    os.fsync(dir_fd)


@contextmanager
def evidence_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "directory")
        yield fd
    finally:
        os.close(fd)


def data_observer_ids(plan):
    return tuple(value for identity in plan.get("data_observers", {}).values() for value in identity.values())


def plan_for(raw, cfg):
    plan = decode(raw)
    check(isinstance(plan, dict) and type(plan.get("version")) is int
          and plan["version"] in (1, 2), "plan")
    observer_fields = ("sql_observer",) if plan["version"] == 2 else ()
    if observer_fields and "data_observers" in plan:
        observer_fields += ("data_observers",)
    object_fields(plan, "version", "run_id", "cluster_id", "config_sha256",
                  "start_utc", "request_by_utc", "finish_by_utc", "sample_limit_s", *observer_fields)
    check(P2.uuid_is_canonical(plan["run_id"]), "plan")
    if observer_fields:
        observer = plan["sql_observer"]
        object_fields(observer, "client_id", "object_id")
        known_ids = {cfg[key] for key in P2.FIELDS if key.endswith("_id")}
        check(all(P2.uuid_is_canonical(value) and value not in known_ids for value in observer.values())
              and observer["client_id"] != observer["object_id"], "plan-sql-observer")
        if "data_observers" in plan:
            data = plan["data_observers"]
            object_fields(data, "blob", "bus")
            for identity in data.values():
                object_fields(identity, "client_id", "object_id")
            ids = data_observer_ids(plan)
            known_ids.update(observer.values())
            check(all(P2.uuid_is_canonical(value) and value not in known_ids for value in ids)
                  and len(set(ids)) == 4, "plan-data-observers")
    scope = SCOPE.fullmatch(plan["cluster_id"]) if isinstance(plan["cluster_id"], str) else None
    check(scope is not None and P2.uuid_is_canonical(scope[2]), "cluster-scope")
    check(cfg["db_host"].split(".")[0] == scope[3] and cfg["storage_account"] == f"stp3ediha{scope[4]}"
          and cfg["bus_host"].split(".")[0] == f"sb-edi-horizondb-p3-edi-ha-{scope[2][:8]}"
          and config_fingerprint(cfg) == plan["config_sha256"], "p2-binding")
    start, request_by, finish = (time_utc(plan[k]) for k in ("start_utc", "request_by_utc", "finish_by_utc"))
    check(start < request_by < finish <= start + timedelta(seconds=MAX_WINDOW), "plan-window")
    sample_limit = plan["sample_limit_s"]
    check(type(sample_limit) is int and 1 <= sample_limit <= 45, "sample-limit")
    writer = {
        "fqdn": cfg["db_host"], "ip": cfg["db_ip"],
        "private_endpoint_id": f"{scope[1]}/providers/Microsoft.Network/privateEndpoints/pe-edi-horizondb-p3-edi-ha-db",
    }
    return plan, (start, request_by, finish), writer


def node_roles(rows, cluster_id):
    check(isinstance(rows, list) and len(rows) == 2, "nodes")
    result = {}
    prefix = cluster_id + "/pools/defaultpool/nodes/"
    for row in rows:
        object_fields(row, "id", "zone", "role")
        node = row["id"]
        check(isinstance(node, str) and node.startswith(prefix)
              and re.fullmatch(P2.LABEL, node[len(prefix):])
              and node not in result and row["zone"] in ("1", "2", "3")
              and row["role"] in ("writer", "reader"), "nodes")
        result[node] = (row["zone"], row["role"])
    check(len({zone for zone, _ in result.values()}) == 2
          and {role for _, role in result.values()} == {"writer", "reader"}, "nodes")
    return result


class Watch:
    def __init__(self, plan_raw, cfg):
        self.plan, (self.start, self.request_by, self.finish), self.writer = plan_for(plan_raw, cfg)
        self.cluster = self.plan["cluster_id"]
        self.run_id = self.plan["run_id"]
        self.limit = timedelta(seconds=self.plan["sample_limit_s"])
        self.p2 = Evidence(cfg["tenant"])
        self.hashes = [P2.digest(plan_raw)]
        self.last = self.ready_at = None
        self.nodes = None
        self.request = self.reversal = self.request_id = None
        self.activity = self.active = None
        self.started = None
        self.attempts = self.transients = 0
        self.resume = "ingress"
        self.samples = []
        self.crosses_failover = False
        self.inventory = json.loads(json.dumps(EMPTY))
        self.receipt = None

    def feed(self, raw):
        row = decode(raw)
        object_fields(row, "type", "at", "previous_sha256", "data")
        kind, at, data = row["type"], time_utc(row["at"]), row["data"]
        check(self.receipt is None and len(self.hashes) <= MAX_RECORDS
              and row["previous_sha256"] == self.hashes[-1], "record-chain")
        check(self.start <= at <= self.finish and (self.last is None or self.last < at), "record-time")
        self.last = at
        if self.nodes is None:
            check(kind == "ready", "ready-required")
            self.ready(data, at)
        elif kind == "begin":
            self.begin(data, at)
        elif kind == "request":
            self.failover_request(data, at)
        elif kind == "reversal":
            self.roles_reversed(data, at)
        elif kind in ("ack", "transient"):
            self.result(kind, data, at)
        elif kind == "final":
            self.final(data, at)
        else:
            raise Rejected("unknown-outcome")
        self.hashes.append(P2.digest(raw))
        return kind

    def check_route(self, data):
        check(data["writer"] == self.writer and data["db_tls"] == "TLSv1.3", "writer-route")

    def ready(self, data, at):
        object_fields(data, "writer", "db_tls", "nodes", "inventory")
        self.check_route(data)
        check(same(data["inventory"], EMPTY) and at < self.request_by, "baseline")
        self.nodes = node_roles(data["nodes"], self.cluster)
        self.activity = self.ready_at = at

    def begin(self, data, at):
        object_fields(data, "key", "attempt", "resume", "writer", "db_tls")
        self.check_route(data)
        check(self.active is None and self.attempts < MAX_ATTEMPTS and at - self.activity <= self.limit,
              "attempt-bound")
        key = fixture_key(self.run_id, len(self.samples) + 1)
        check(data["key"] == key and type(data["attempt"]) is int and data["attempt"] == self.attempts + 1
              and data["resume"] == self.resume, "attempt-sequence")
        self.attempts += 1
        if self.resume == "ingress":
            self.started = at
        self.active = (key, at)

    def failover_request(self, data, at):
        object_fields(data, "method", "path", "api_version", "mode", "http_status", "request_id")
        check(self.request is None and self.samples and at - self.samples[-1][1] <= self.limit
              and at <= self.request_by and data["method"] == "POST"
              and data["path"] == f"{self.cluster}/failover" and data["api_version"] == API
              and data["mode"] == "planned" and type(data["http_status"]) is int and data["http_status"] == 202
              and P2.uuid_is_canonical(data["request_id"]), "failover-request")
        self.request = at
        self.request_id = data["request_id"]

    def roles_reversed(self, data, at):
        object_fields(data, "request_id", "lro_http_status", "lro_status", "writer", "nodes")
        check(self.request is not None and self.reversal is None and data["request_id"] == self.request_id
              and data["writer"] == self.writer and type(data["lro_http_status"]) is int
              and data["lro_http_status"] == 200 and data["lro_status"] == "Succeeded", "failover-result")
        expected = {node: (zone, "reader" if role == "writer" else "writer")
                    for node, (zone, role) in self.nodes.items()}
        check(node_roles(data["nodes"], self.cluster) == expected, "role-reversal")
        self.reversal = at

    def result(self, kind, data, at):
        check(self.active is not None and at - self.active[1] <= self.limit, "attempt-result")
        key, began = self.active
        if self.request is not None and (self.reversal is None or began < self.reversal):
            self.crosses_failover = True
        if kind == "ack":
            self.ack(key, data, at)
        else:
            self.transient(key, data)
        self.activity = at
        self.active = None

    def transient(self, key, data):
        object_fields(data, "key", "at_stage", "sqlstate", "sql", "blob_sha256", "broker", "dispatch", "partner")
        stage = data["at_stage"]
        allowed = {"ingress": ("ingress", "apply"), "apply": ("apply",), "publish": ()}
        check(data["key"] == key and stage in allowed[self.resume]
              and isinstance(data["sqlstate"], str) and data["sqlstate"] in TRANSIENT
              and data["broker"] == data["dispatch"] == data["partner"] == [], "unsafe-resume")
        check(data["blob_sha256"] == self.p2.raw_sha256(key), "blob-readback")
        self.p2.snapshot(key, data["sql"], state="pending" if stage == "ingress" else "applied")
        self.transients += 1
        self.resume = "apply" if stage == "ingress" else "publish"

    def ack(self, key, data, at):
        object_fields(data, "key", "sql", "blob_sha256", "broker", "sequence", "dispatch", "partner", "functional_ack")
        check(data["key"] == key and data["blob_sha256"] == self.p2.raw_sha256(key), "blob-readback")
        functional = data["functional_ack"]
        object_fields(functional, "delivery_id", "auth", "http_status")
        delivery_id = functional["delivery_id"]
        check(P2.uuid_is_canonical(delivery_id) and functional["auth"] == "partner"
              and type(functional["http_status"]) is int and functional["http_status"] == 204, "functional-ack")
        self.p2.snapshot(key, data["sql"], state="applied", delivery_id=delivery_id)
        broker = self.p2.verify_broker(key, data["broker"], data["sequence"])
        partner = {"delivery_id": delivery_id, "sha256": self.p2.outbox_hash(key)}
        dispatch = {"stage": "dispatch-started", **partner}
        check(data["dispatch"] == [dispatch] and data["partner"] == [partner]
              and not any(p["delivery_id"] == delivery_id for p in self.inventory["partner"])
              and not any(b["sequence"] == broker["sequence"] for b in self.inventory["broker"]), "egress")
        self.inventory["sql"][key] = data["sql"]
        self.inventory["blobs"].append(data["blob_sha256"])
        self.inventory["broker"].append(broker)
        self.inventory["dispatch"].append(dispatch)
        self.inventory["partner"].append(partner)
        self.samples.append((self.started, at))
        self.resume = "ingress"

    def final(self, data, at):
        object_fields(data, "writer", "db_tls", "inventory")
        self.check_route(data)
        check(self.active is None and self.resume == "ingress" and self.reversal is not None
              and self.crosses_failover and at - self.activity <= self.limit, "incomplete-watch")
        before = [end for _, end in self.samples if end < self.request]
        after = [end for began, end in self.samples if began > self.reversal]
        check(before and after, "ack-bracket")
        check(same(data["inventory"], self.inventory), "reconciliation")
        acks = [end for _, end in self.samples]
        self.receipt = {
            "version": 1, "status": "verified-local-receipt", "run_id": self.run_id,
            "cluster_id": self.cluster, "request_id": self.request_id, "writer": self.writer,
            "request_utc": wall_text(self.request), "roles_reversed_utc": wall_text(self.reversal),
            "last_pre_request_ack_utc": wall_text(before[-1]), "first_fresh_post_reversal_ack_utc": wall_text(after[0]),
            "cutover_ack_bracket_ms": millis(after[0] - before[-1]),
            "max_sampled_ack_interval_ms": max(millis(b - a) for a, b in zip(acks, acks[1:])),
            "acknowledged_orders": len(acks), "attempts": self.attempts, "verified_transients": self.transients,
            "reconciled": {
                "effects": len(self.inventory["sql"]), "publications": len(self.inventory["broker"]),
                "deliveries": len(self.inventory["partner"]),
            },
        }

    def read(self, fd, *, follow=False, notify=lambda _: None, clock=utc_now, sleep=time.sleep):
        if follow:
            now = clock()
            check(self.start - timedelta(seconds=MAX_START_DELAY) <= now < self.start, "watch-start")
            with os.scandir(fd) as entries:
                check(next(entries, None) is None, "nonempty-live-stream")
            deadline = time.monotonic() + (self.finish - now).total_seconds()
        announced = False
        for number in range(1, MAX_RECORDS + 1):
            name = record_name(number)
            while True:
                try:
                    check(not follow or (clock() < self.finish and time.monotonic() < deadline), "watch-cutoff")
                    raw = load_sealed(name, dir_fd=fd)
                    break
                except FileNotFoundError:
                    check(follow, "missing-record")
                    now = clock()
                    check(self.request is not None or now < self.request_by, "request-cutoff")
                    cursor = self.active[1] if self.active else self.activity or self.start
                    check(now - cursor <= self.limit, "sample-cutoff")
                    sleep(0.1)
            kind = self.feed(raw)
            if follow:
                now = clock()
                check(self.last <= now + timedelta(seconds=2), "future-record")
                if kind == "ack" and self.request is None and not announced:
                    check(now < self.request_by and now - self.last <= timedelta(seconds=5), "stale-readiness")
                    notify({"version": 1, "status": "ready", "run_id": self.run_id,
                            "first_ack_utc": wall_text(self.last), "plan_sha256": self.hashes[0]})
                    announced = True
            if self.receipt is not None:
                check(not follow or announced, "ready-required")
                names = [record_name(n) for n in range(1, number + 1)]
                remaining = set(names)
                with os.scandir(fd) as entries:
                    for entry in entries:
                        check(entry.name in remaining, "unexpected-record")
                        remaining.remove(entry.name)
                check(not remaining, "missing-record")
                check(all(P2.digest(load_sealed(name, dir_fd=fd)) == sha
                          for name, sha in zip(names, self.hashes[1:], strict=True)), "record-changed")
                check(not follow or (clock() < self.finish and time.monotonic() < deadline), "watch-cutoff")
                return {**self.receipt, "plan_sha256": self.hashes[0], "final_record_sha256": self.hashes[-1]}
        raise Rejected("record-bound")


def millis(delta):
    return delta // timedelta(milliseconds=1)


def record_name(number):
    return f"{number:06d}.json"


class Parser(argparse.ArgumentParser):
    def error(self, _):
        raise Rejected("arguments")


def emit(receipt):
    print(P2.json_bytes(receipt).decode("ascii"), flush=True)


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "watch"))
    parser.add_argument("plan", type=Path)
    parser.add_argument("p2_config", type=Path)
    parser.add_argument("records", type=Path)
    try:
        args = parser.parse_args(argv)
        plan = load_sealed(args.plan, limit=8192)
        # Reuse the full P2 validator. The sealed config must not change between reads.
        config_raw = load_sealed(args.p2_config, limit=8192)
        cfg = P2.config(args.p2_config)
        check(load_sealed(args.p2_config, limit=8192) == config_raw and cfg == decode(config_raw), "changed-config")

        def checked_emit(value):
            check(load_sealed(args.plan, limit=8192) == plan
                  and load_sealed(args.p2_config, limit=8192) == config_raw, "changed-input")
            emit(value)

        with evidence_directory(args.records) as fd:
            receipt = Watch(plan, cfg).read(fd, follow=args.mode == "watch", notify=checked_emit)
        checked_emit(receipt)
        return 0
    except Rejected as error:
        emit({"version": 1, "status": "rejected", "step": str(error)})
    except (OSError, ValueError, P2.Failure, RecursionError, KeyboardInterrupt):
        emit({"version": 1, "status": "rejected", "step": "input-or-p2-evidence"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
