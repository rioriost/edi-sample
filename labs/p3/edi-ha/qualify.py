#!/usr/bin/env python3
"""Join sealed, independently pinned EDI, inventory, and HorizonDB ARM evidence."""

from datetime import timedelta
from pathlib import Path
import re

from arm_observer import RUN, SUBSCRIPTION
from inventory import produce
from watch import (API, EMPTY, P2, Parser, Rejected, SCOPE, Watch, check, decode,
                   emit, evidence_directory, load_sealed, node_roles, object_fields, same, time_utc)


def verify_arm(watch, control):
    object_fields(control, "version", "plan_sha256", "deployment_run", "before", "after", "post", "terminal")
    scope = SCOPE.fullmatch(watch.cluster)
    run = control["deployment_run"]
    check(scope[2] == SUBSCRIPTION and type(control["version"]) is int and control["version"] == 1
          and control["plan_sha256"] == watch.hashes[0]
          and isinstance(run, str) and RUN.fullmatch(run), "control-scope")

    observations = []
    for phase in ("before", "after"):
        row = control[phase]
        object_fields(row, "version", "status", "at", "plan_sha256", "run_id", "deployment_run", "writer", "nodes")
        check(type(row["version"]) is int and row["version"] == 1 and row["status"] == "arm-observed"
              and row["plan_sha256"] == watch.hashes[0] and row["run_id"] == watch.run_id
              and row["deployment_run"] == run and row["writer"] == watch.writer, "control-observation")
        observations.append((time_utc(row["at"]), node_roles(row["nodes"], watch.cluster)))
    (before, starts), (after, ends) = observations
    expected = {node: (zone, "reader" if role == "writer" else "writer")
                for node, (zone, role) in starts.items()}
    check(starts == watch.nodes and ends == expected, "control-roles")

    post, terminal = control["post"], control["terminal"]
    object_fields(post, "sent_at", "at", "method", "path", "api_version", "mode", "http_status",
                  "request_id", "operation_path")
    object_fields(terminal, "at", "method", "operation_path", "api_version", "request_id", "http_status", "status")
    op_path = (f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.HorizonDb/locations/japaneast"
               f"/azureAsyncOperation/{watch.request_id}")
    check(same({key: post[key] for key in ("method", "path", "api_version", "mode", "http_status", "request_id",
                                          "operation_path")},
               {"method": "POST", "path": watch.cluster + "/failover", "api_version": API, "mode": "planned",
                "http_status": 202, "request_id": watch.request_id, "operation_path": op_path})
          and same({key: value for key, value in terminal.items() if key != "at"},
                   {"method": "GET", "operation_path": op_path, "api_version": API, "request_id": watch.request_id,
                    "http_status": 200, "status": "Succeeded"}), "control-request")
    sent, accepted, completed = time_utc(post["sent_at"]), time_utc(post["at"]), time_utc(terminal["at"])
    check(watch.start <= before <= watch.ready_at <= sent == watch.request <= accepted <= watch.request_by
          and accepted <= completed <= after <= watch.reversal <= watch.finish
          and watch.ready_at - before <= watch.limit
          and watch.reversal - after <= timedelta(seconds=5), "control-timeline")


def verify_inventories(watch, ready, final):
    check(ready["type"] == "ready" and final["type"] == "final"
          and time_utc(ready["at"]) == watch.ready_at and time_utc(final["at"]) == watch.last
          and same(ready["data"]["inventory"], EMPTY) and same(final["data"]["inventory"], watch.inventory),
          "independent-inventory")
    first, last = ready["provenance"]["fence"], final["provenance"]["fence"]
    check(first["epoch"] != last["epoch"] and watch.samples[-1][1] <= time_utc(last["from"]),
          "inventory-fence")


def main(argv=None):
    parser = Parser(description=__doc__)
    for field in ("plan", "p2_config", "records", "arm", "ready", "final"):
        parser.add_argument(field, type=Path)
    for field in ("arm_sha256", "ready_sha256", "final_sha256"):
        parser.add_argument(field)
    try:
        args = parser.parse_args(argv)
        plan = load_sealed(args.plan, limit=8192)
        raw_cfg = load_sealed(args.p2_config, limit=8192)
        cfg = P2.config(args.p2_config)
        check(cfg == decode(raw_cfg), "p2-binding")
        control = load_sealed(args.arm, limit=8192)
        check(P2.digest(control) == args.arm_sha256, "control-pin")
        with evidence_directory(args.ready) as fd:
            ready = produce(plan, cfg, fd, args.ready_sha256)
        with evidence_directory(args.final) as fd:
            final = produce(plan, cfg, fd, args.final_sha256)
        watch = Watch(plan, cfg)
        with evidence_directory(args.records) as fd:
            receipt = watch.read(fd)
        verify_arm(watch, decode(control))
        verify_inventories(watch, ready, final)
        check(plan == load_sealed(args.plan, limit=8192)
              and raw_cfg == load_sealed(args.p2_config, limit=8192)
              and control == load_sealed(args.arm, limit=8192), "changed-input")
        emit({**receipt, "status": "qualified-edi-ha-evidence",
              "arm_sha256": args.arm_sha256, "ready_sha256": args.ready_sha256, "final_sha256": args.final_sha256})
        return 0
    except Rejected as error:
        emit({"version": 1, "status": "rejected", "step": str(error)})
    except (OSError, ValueError, P2.Failure, RecursionError, KeyboardInterrupt):
        emit({"version": 1, "status": "rejected", "step": "input-or-evidence"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
