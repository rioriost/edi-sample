#!/usr/bin/env python3
"""Project pinned native delivery journals for a caller-supplied fence."""

import os
from pathlib import Path

from egress import dispatch_record
import inventory
from inventory_source import CapturedInventory
from p2_evidence import Evidence, P2, fixture_key
from watch import (MAX_ATTEMPTS, Parser, Rejected, check, decode, emit, evidence_directory, load_sealed,
                   object_fields, plan_for, seal_record, time_utc)


_SUFFIX = {"dispatch": "dispatch-intent.raw", "partner": "partner.jsonl"}
_RECORD_LIMIT = 256
_CAPTURE_LIMIT = 8192


def _check_files(fd, expected):
    remaining = set(expected)
    with os.scandir(fd) as entries:
        for entry in entries:
            check(entry.name in remaining, "delivery-snapshot-files")
            remaining.remove(entry.name)
    check(not remaining, "delivery-snapshot-files")


def project(plan_raw, cfg, capture_raw, capture_sha256, snapshot_fd):
    """Convert one frozen collector-owned snapshot; do not read a live writer directory."""
    check(type(capture_raw) is bytes and 0 < len(capture_raw) <= _CAPTURE_LIMIT
          and inventory.string_matches(inventory.DIGEST, capture_sha256)
          and P2.digest(capture_raw) == capture_sha256, "delivery-capture-pin")
    capture = decode(capture_raw)
    object_fields(capture, "version", "plan_sha256", "kind", "phase", "fence",
                  "observer_id", "captured_at", "record_sha256")
    plan, times, writer = plan_for(plan_raw, cfg)
    plan_sha256 = P2.digest(plan_raw)
    kind, phase = capture["kind"], capture["phase"]
    check(plan["version"] == 2 and cfg["tenant"] == "a" and "data_observers" in plan
          and type(capture["version"]) is int and capture["version"] == 1
          and capture["plan_sha256"] == plan_sha256 and isinstance(kind, str) and kind in _SUFFIX
          and phase in ("ready", "final") and P2.uuid_is_canonical(capture["observer_id"]), "delivery-capture-scope")
    fence = capture["fence"]
    opened, closed = inventory.fence_window(fence, phase, times, plan["sample_limit_s"])
    check(opened <= time_utc(capture["captured_at"]) <= closed, "delivery-capture-time")
    pins = capture["record_sha256"]
    check(isinstance(pins, list) and len(pins) <= MAX_ATTEMPTS and bool(pins) == (phase == "final")
          and all(inventory.string_matches(inventory.DIGEST, pin) and pin != "0" * 64 for pin in pins)
          and len(set(pins)) == len(pins), "delivery-record-pins")

    p2 = Evidence(cfg["tenant"])
    files = {f"{i:02d}.{_SUFFIX[kind]}": (fixture_key(plan["run_id"], i), pin)
             for i, pin in enumerate(pins, 1)}
    _check_files(snapshot_fd, files)
    output, ids = [], set()
    for name, (key, pin) in files.items():
        raw = load_sealed(name, dir_fd=snapshot_fd, limit=_RECORD_LIMIT)
        check(P2.digest(raw) == pin, "delivery-record-pin")
        if kind == "dispatch":
            row = dispatch_record(raw, p2, key)
            output.append(P2.json_bytes(row) + b"\n")
        else:
            rows = inventory.journal(raw)
            check(len(rows) == 1, "partner-record-count")
            row, = rows
            object_fields(row, "delivery_id", "sha256")
            check(P2.uuid_is_canonical(row["delivery_id"]) and row["sha256"] == p2.outbox_hash(key),
                  "partner-record-binding")
            output.append(raw)
        check(row["delivery_id"] not in ids, "delivery-record-duplicate")
        ids.add(row["delivery_id"])
    for name, (_, pin) in files.items():
        check(P2.digest(load_sealed(name, dir_fd=snapshot_fd, limit=_RECORD_LIMIT)) == pin, "delivery-record-changed")
    _check_files(snapshot_fd, files)

    raw = b"".join(output)
    scope = inventory.scopes(cfg, writer, plan["run_id"])[kind]
    source = CapturedInventory(kind, plan_sha256, raw, {
        "observer_id": capture["observer_id"], "scope": scope, "captured_at": capture["captured_at"],
        "sha256": P2.digest(raw),
    })
    return kind, source.envelope(phase=phase, fence_epoch=fence["epoch"])


def main(argv=None):
    parser = Parser(description=__doc__)
    for field in ("plan", "p2_config", "capture"):
        parser.add_argument(field, type=Path)
    parser.add_argument("capture_sha256")
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("sources", type=Path)
    try:
        args = parser.parse_args(argv)
        os.umask(0o077)
        plan = load_sealed(args.plan, limit=8192)
        config_raw = load_sealed(args.p2_config, limit=8192)
        cfg = P2.config(args.p2_config)
        check(cfg == decode(config_raw), "p2-binding")
        capture_raw = load_sealed(args.capture, limit=_CAPTURE_LIMIT)
        with evidence_directory(args.snapshot) as snapshot_fd, evidence_directory(args.sources) as sources_fd:
            snapshot, sources = os.fstat(snapshot_fd), os.fstat(sources_fd)
            check((snapshot.st_dev, snapshot.st_ino) != (sources.st_dev, sources.st_ino), "delivery-source-directory")
            kind, envelope = project(plan, cfg, capture_raw, args.capture_sha256, snapshot_fd)
            seal_record(sources_fd, f"{kind}.source.json", envelope)
        emit({"version": 1, "status": "delivery-source-produced", "kind": kind,
              "capture_sha256": args.capture_sha256, "sha256": P2.digest(envelope)})
        return 0
    except Rejected as exc:
        emit({"version": 1, "status": "rejected", "step": str(exc)})
    except FileExistsError:
        emit({"version": 1, "status": "rejected", "step": "delivery-source-exists"})
    except (OSError, ValueError, P2.Failure, RecursionError):
        emit({"version": 1, "status": "rejected", "step": "delivery-source-input"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
