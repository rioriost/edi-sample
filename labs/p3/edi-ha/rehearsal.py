#!/usr/bin/env python3
"""Verify sealed local evidence for a no-failover EDI rehearsal, not HA acceptance."""

from datetime import datetime, timedelta
from ipaddress import IPv4Address
import os
from pathlib import Path

from arm_observer import PE_NET, RUN, SUBSCRIPTION
from guest_driver import FenceProof
from inventory import DIGEST, FILES, broker_inventory, produce, string_matches
from private_progress import Rejected as ProgressRejected, verify_observation
from process_fence import EVIDENCE_LIMIT, SCOPE_LIMIT, verify as verify_process_fence
from watch import (MAX_ATTEMPTS, P2, Parser, Rejected, SCOPE, Watch, check, decode, emit,
                   evidence_directory, load_sealed, node_roles, object_fields, record_name, same, time_utc, wall_text)


def arm_observation(watch, row):
    object_fields(row, "version", "status", "at", "plan_sha256", "run_id", "deployment_run", "writer", "nodes")
    check(SCOPE.fullmatch(watch.cluster)[2] == SUBSCRIPTION and IPv4Address(watch.writer["ip"]) in PE_NET
          and type(row["version"]) is int and row["version"] == 1 and row["status"] == "arm-observed"
          and row["plan_sha256"] == watch.hashes[0] and row["run_id"] == watch.run_id
          and string_matches(RUN, row["deployment_run"]) and row["writer"] == watch.writer, "arm-observation")
    return time_utc(row["at"]), row["deployment_run"], node_roles(row["nodes"], watch.cluster)


def read_guest(watch, fd, ready, head_pin, progress, progress_validated_at, *, through_ack=False):
    check(string_matches(DIGEST, head_pin), "guest-head-pin")
    previous, last = watch.hashes[0], None
    hashes, peeks = {}, {}
    marker_binding, marker_result_at = None, None
    for number in range(1, 2 * MAX_ATTEMPTS + 3):
        name = record_name(number)
        try:
            raw = load_sealed(name, dir_fd=fd)
        except FileNotFoundError:
            if through_ack:
                raise Rejected("guest-head-pin") from None
            raise
        row = decode(raw)
        check(isinstance(row, dict), "fields")
        kind = row.get("type")
        check(kind in ("open", "begin", "ack", "handoff"), "guest-record-type")
        fields = ("provider",) if kind == "ack" else ()
        object_fields(row, "version", "type", "at", "run_id", "plan_sha256", "previous_sha256", "data", *fields)
        check(type(row["version"]) is int and row["version"] == 1 and row["run_id"] == watch.run_id
              and row["plan_sha256"] == watch.hashes[0] and row["previous_sha256"] == previous, "guest-record-chain")
        at, data = time_utc(row["at"]), row["data"]
        check(watch.start <= at < watch.finish and (last is None or last < at), "guest-record-time")
        check((kind == "open") == (number == 1), "guest-record-order")
        hashes[name] = previous = P2.digest(raw)
        last = at
        if kind == "open":
            object_fields(data, "baseline_utc", "ready_manifest_sha256")
            check(data["baseline_utc"] == ready["at"]
                  and data["ready_manifest_sha256"] == ready["provenance"]["manifest_sha256"], "guest-baseline")
            check(watch.ready_at <= at < watch.request_by and at - watch.ready_at < watch.limit, "guest-baseline-time")
            opened = at
        elif kind == "begin":
            check(at - watch.activity < watch.limit, "guest-sample-time")
            watch.begin(data, at)
            if watch.attempts == progress["attempt"] and watch.samples:
                marker_binding = (wall_text(watch.samples[-1][1]), row["previous_sha256"], row["at"], previous)
        elif kind == "ack":
            watch.result(kind, data, at)
            began, _ = watch.samples[-1]
            check(at - began < watch.limit, "guest-sample-time")
            provider = row["provider"]
            peek, = broker_inventory([provider], watch.p2, [data["key"]], began, at)
            check(peek == watch.inventory["broker"][-1], "guest-provider-binding")
            peeks[peek["message_id"]] = provider
            if watch.attempts == progress["attempt"]:
                marker_result_at = at
        if kind == "handoff" or (through_ack and previous == head_pin):
            check(kind == ("ack" if through_ack else "handoff"), "guest-terminal-record")
            count = len(watch.samples)
            check(watch.active is None and 3 <= count == watch.attempts, "guest-incomplete")
            if not through_ack:
                object_fields(data, "fence_epoch", "fenced_at", "inventory_before", "acknowledged_orders", "attempts")
                check(type(data["acknowledged_orders"]) is int and data["acknowledged_orders"] == count
                      and type(data["attempts"]) is int and data["attempts"] == count, "guest-incomplete")
                fenced, cutoff = time_utc(data["fenced_at"]), time_utc(data["inventory_before"])
                check(P2.uuid_is_canonical(data["fence_epoch"])
                      and data["fence_epoch"] != ready["provenance"]["fence"]["epoch"]
                      and watch.activity <= fenced <= at < cutoff == min(watch.finish, watch.activity + watch.limit),
                      "guest-fence")
            check(marker_binding == tuple(progress[name] for name in (
                "ack_utc", "ack_sha256", "begin_utc", "begin_sha256",
            )), "progress-guest-binding")
            check(marker_result_at is not None and progress_validated_at < marker_result_at, "progress-attempt-window")
            check(previous == head_pin, "guest-head-pin")
            remaining = set(hashes)
            with os.scandir(fd) as entries:
                for entry in entries:
                    check(entry.name in remaining, "guest-unexpected-record")
                    remaining.remove(entry.name)
            check(not remaining and all(P2.digest(load_sealed(name, dir_fd=fd)) == sha
                                        for name, sha in hashes.items()), "guest-record-changed")
            return opened, at, data, peeks, previous if through_ack else row["previous_sha256"]
    raise Rejected("guest-record-bound")


def _replay_inputs(watch, plan, cfg, ready_fd, before_row, progress_raw, *, ready_sha256, progress_sha256):
    ready = produce(plan, cfg, ready_fd, ready_sha256)
    check(ready["type"] == "ready", "ready-inventory")
    watch.ready({**ready["data"], "nodes": before_row["nodes"]}, time_utc(ready["at"]))
    check(P2.digest(progress_raw) == progress_sha256, "progress-pin")
    progress = decode(progress_raw)
    try:
        validated_at = verify_observation(progress, plan, watch.hashes[0])
    except (ProgressRejected, ValueError):
        raise Rejected("progress-receipt") from None
    return ready, progress, validated_at


def build_held_handoff(plan, cfg, records_fd, ready_fd, before_raw, progress_raw, *, before_sha256, ready_sha256,
                       progress_sha256, ack_sha256, proof, handoff_utc, fence_by_utc):
    """Build the unchanged v1 handoff in a trusted collector, never inside the writer.

    Provide a collector-owned snapshot of the worker journal ending at the
    independently pinned final ACK, copied only after physical writer removal
    and independent reconciliation of in-flight work. The caller must receive
    ``proof`` and the fence deadline from the independent live supervisor, not
    the worker or its stop request. Return the filename and exact bytes for
    exclusive sealing in the snapshot; this function does not attest Linux
    observations, close a latch, publish anything, or qualify the rehearsal.
    """
    watch = Watch(plan, cfg)
    check(P2.digest(before_raw) == before_sha256, "arm-pin")
    before_row = decode(before_raw)
    before, _, _ = arm_observation(watch, before_row)
    ready, progress, validated = _replay_inputs(
        watch, plan, cfg, ready_fd, before_row, progress_raw, ready_sha256=ready_sha256, progress_sha256=progress_sha256,
    )
    opened, ack_at, _, _, ack = read_guest(watch, records_fd, ready, ack_sha256, progress, validated, through_ack=True)
    check(watch.start <= before <= watch.ready_at and opened - before <= watch.limit, "arm-timeline")
    check(isinstance(proof, FenceProof) and (proof.run_id, proof.plan_sha256, proof.guest_head_sha256)
          == (watch.run_id, watch.hashes[0], ack) and isinstance(proof.at, datetime)
          and proof.at.utcoffset() == timedelta(0) and P2.uuid_is_canonical(proof.epoch)
          and proof.epoch != ready["provenance"]["fence"]["epoch"], "held-fence-proof")
    at, fence_by = time_utc(handoff_utc), time_utc(fence_by_utc)
    cutoff = min(watch.finish, ack_at + watch.limit)
    check(watch.request_by < fence_by < watch.finish
          and ack_at < proof.at <= at < min(fence_by, cutoff), "held-fence-time")
    data = {"fence_epoch": proof.epoch, "fenced_at": wall_text(proof.at), "inventory_before": wall_text(cutoff),
            "acknowledged_orders": len(watch.samples), "attempts": watch.attempts}
    row = {"version": 1, "type": "handoff", "at": handoff_utc, "run_id": watch.run_id,
           "plan_sha256": watch.hashes[0], "previous_sha256": ack, "data": data}
    return record_name(2 * watch.attempts + 2), P2.json_bytes(row)


def verify(plan, cfg, records_fd, ready_fd, final_fd, before_raw, after_raw, progress_raw, *, guest_head_sha256,
           ready_sha256, final_sha256, before_sha256, after_sha256, progress_sha256):
    watch = Watch(plan, cfg)
    check(P2.digest(before_raw) == before_sha256 and P2.digest(after_raw) == after_sha256, "arm-pin")
    before_row, after_row = decode(before_raw), decode(after_raw)
    before, run, start_nodes = arm_observation(watch, before_row)
    after, after_run, end_nodes = arm_observation(watch, after_row)
    check(run == after_run and start_nodes == end_nodes, "arm-drift")
    ready, progress, validated_at = _replay_inputs(
        watch, plan, cfg, ready_fd, before_row, progress_raw, ready_sha256=ready_sha256, progress_sha256=progress_sha256,
    )
    opened, handed_off, handoff, peeks, ack_sha256 = read_guest(
        watch, records_fd, ready, guest_head_sha256, progress, validated_at,
    )
    final = produce(plan, cfg, final_fd, final_sha256)
    check(final["type"] == "final" and same(final["data"]["inventory"], watch.inventory), "reconciliation")
    fence = final["provenance"]["fence"]
    closed = time_utc(fence["to"])
    check(fence["epoch"] == handoff["fence_epoch"]
          and time_utc(handoff["fenced_at"]) <= time_utc(fence["from"]) <= closed
          < time_utc(handoff["inventory_before"]), "final-fence")
    check(watch.start <= before <= watch.ready_at and opened - before <= watch.limit
          and max(handed_off, closed) <= after < watch.finish and after - closed <= watch.limit, "arm-timeline")

    # The normalized broker inventory omits timestamps; bind the original archived observations as well.
    raw_provider = load_sealed(FILES["provider"], dir_fd=final_fd)
    check(P2.digest(raw_provider) == final["provenance"]["sources"]["provider"]["sha256"], "provider-source-pin")
    check(same({row["message_id"]: row for row in decode(raw_provider)}, peeks), "provider-observation-mismatch")
    process_gate = {
        "version": 1, "run_id": watch.run_id, "plan_sha256": watch.hashes[0],
        "ready_epoch": ready["provenance"]["fence"]["epoch"], "fence_epoch": fence["epoch"],
        "ack_sha256": ack_sha256, "ack_at": wall_text(watch.samples[-1][1]),
        "guest_head_sha256": guest_head_sha256, "handoff_at": wall_text(handed_off),
        "fenced_at": handoff["fenced_at"], "inventory_before": handoff["inventory_before"],
        "final_from": fence["from"], "final_to": fence["to"],
    }
    return {
        "version": 1, "status": "rehearsal-fence-gate-projected", "mode": "no-failover-rehearsal",
        "not_established": ["failover", "rto", "absence-of-external-posts", "operator-handoff", "live-process-fence"],
        "run_id": watch.run_id, "cluster_id": watch.cluster, "plan_sha256": watch.hashes[0],
        "deployment_run": run, "role_observations": "same-ids-zones-and-roles-at-both-observations",
        "guest_head_sha256": guest_head_sha256, "ready_sha256": ready_sha256, "final_sha256": final_sha256,
        "before_sha256": before_sha256, "after_sha256": after_sha256, **handoff,
        "progress_sha256": progress_sha256, "progress_attempt": progress["attempt"],
        "progress_received_utc": progress["received_utc"], "progress_validated_utc": progress["validated_utc"],
        "progress_age_us": progress["age_us"],
        "process_fence_gate": process_gate,
        "reconciled": {"effects": len(watch.inventory["sql"]), "publications": len(watch.inventory["broker"]),
                       "deliveries": len(watch.inventory["partner"])},
    }


def join_process_fence(receipt, plan_raw, scope_raw, evidence_raw, *, scope_sha256, gate_sha256, evidence_sha256):
    gate = receipt["process_fence_gate"]
    fence = verify_process_fence(scope_raw, P2.json_bytes(gate), evidence_raw, scope_sha256=scope_sha256,
                                 gate_sha256=gate_sha256, evidence_sha256=evidence_sha256)
    scope, plan = decode(scope_raw), decode(plan_raw)
    check(all(scope[key] == plan[key] for key in ("start_utc", "finish_by_utc", "sample_limit_s")),
          "process-scope-window")
    summary = {key: fence[key] for key in ("scope_sha256", "gate_sha256", "evidence_sha256",
                                          "fenced_units", "not_launched_units")}
    return {**receipt, "status": "qualified-edi-rehearsal-only-evidence",
            "not_established": ["failover", "rto", "absence-of-external-posts", "operator-handoff"],
            "process_fence": {**summary, "version": fence.get("evidence_version", 1)}}


def main(argv=None):
    parser = Parser(description=__doc__)
    for name in ("plan", "p2_config", "records", "ready", "final", "before", "after", "progress"):
        parser.add_argument(name, type=Path)
    pins = ("guest_head_sha256", "ready_sha256", "final_sha256", "before_sha256", "after_sha256", "progress_sha256")
    for name in pins:
        parser.add_argument(name)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--project-fence-gate", action="store_true")
    modes.add_argument("--process-fence", nargs=5, metavar=("SCOPE", "EVIDENCE", "SCOPE_SHA", "GATE_SHA", "EVIDENCE_SHA"))
    try:
        args = parser.parse_args(argv)
        paths = (args.plan, args.p2_config, args.before, args.after, args.progress)
        sealed = tuple(load_sealed(path, limit=8192) for path in paths)
        plan, raw_cfg, before, after, progress = sealed
        cfg = P2.config(args.p2_config)
        check(cfg == decode(raw_cfg), "p2-binding")
        with (evidence_directory(args.records) as records_fd, evidence_directory(args.ready) as ready_fd,
              evidence_directory(args.final) as final_fd):
            receipt = verify(plan, cfg, records_fd, ready_fd, final_fd, before, after, progress,
                             **{name: getattr(args, name) for name in pins})
        if args.process_fence is not None:
            scope_path, evidence_path = map(Path, args.process_fence[:2])
            scope_sha, gate_sha, evidence_sha = args.process_fence[2:]
            scope = load_sealed(scope_path, limit=SCOPE_LIMIT)
            evidence = load_sealed(evidence_path, limit=EVIDENCE_LIMIT)
            receipt = join_process_fence(receipt, plan, scope, evidence, scope_sha256=scope_sha,
                                         gate_sha256=gate_sha, evidence_sha256=evidence_sha)
            check(scope == load_sealed(scope_path, limit=SCOPE_LIMIT)
                  and evidence == load_sealed(evidence_path, limit=EVIDENCE_LIMIT), "changed-fence-input")
        check(sealed == tuple(load_sealed(path, limit=8192) for path in paths), "changed-input")
        emit(receipt)
        return 0
    except Rejected as error:
        emit({"version": 1, "status": "rejected", "step": str(error)})
    except (OSError, ValueError, P2.Failure, TypeError, KeyError, OverflowError, RecursionError, KeyboardInterrupt):
        emit({"version": 1, "status": "rejected", "step": "input-or-evidence"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
