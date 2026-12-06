#!/usr/bin/env python3
"""Verify pinned, post-ACK Linux writer-process fence evidence offline."""

from datetime import timedelta
from pathlib import Path
import re

from watch import (MAX_INPUT, MAX_WINDOW, P2, Parser, Rejected, check, decode,
                   emit, load_sealed, object_fields, time_utc)


_PATHS = ("tenant-a/probe", "tenant-b/write", "bootstrap")
SCOPE_LIMIT = 16 * 1024
EVIDENCE_LIMIT = MAX_INPUT
_LIMITS = {"scope": SCOPE_LIMIT, "gate": 8192, "evidence": EVIDENCE_LIMIT}
_DIGEST = re.compile(r"[0-9a-f]{64}")
_UNIT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,119}\.(?:service|scope)")
_CGROUP = re.compile(r"(?:/[A-Za-z0-9_][A-Za-z0-9_.@-]*)+")
_CHILD = re.compile(r"[1-9][0-9]{0,9}:[1-9][0-9]{0,19}")


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _int(value, expected):
    return type(value) is int and value == expected


def _utc(value):
    try:
        return time_utc(value)
    except ValueError:
        raise Rejected("timestamp") from None


def _pinned(raw, pin, kind):
    check(isinstance(raw, bytes) and 0 < len(raw) <= _LIMITS[kind], f"{kind}-size")
    check(P2.digest(raw) == pin, f"{kind}-pin")
    try:
        return decode(raw)
    except (ValueError, P2.Failure, RecursionError):
        raise Rejected(f"{kind}-json") from None


def _scope(scope):
    object_fields(scope, "version", "run_id", "plan_sha256", "start_utc", "finish_by_utc",
                  "sample_limit_s", "hosts", "paths")
    check(_int(scope["version"], 1) and P2.uuid_is_canonical(scope["run_id"])
          and _matches(_DIGEST, scope["plan_sha256"]), "scope-run")
    start, finish = _utc(scope["start_utc"]), _utc(scope["finish_by_utc"])
    sample_limit = scope["sample_limit_s"]
    check(timedelta(0) < finish - start <= timedelta(seconds=MAX_WINDOW)
          and type(sample_limit) is int and 1 <= sample_limit <= 45, "scope-window")

    hosts = scope["hosts"]
    check(isinstance(hosts, dict) and 1 <= len(hosts) <= 3, "scope-hosts")
    for host_id, host in hosts.items():
        object_fields(host, "boot_id", "supervisor_invocation_id")
        check(all(P2.uuid_is_canonical(value) for value in (host_id, *host.values())), "scope-host")

    object_fields(scope["paths"], *_PATHS)
    units = {}
    for path, group in scope["paths"].items():
        check(isinstance(group, dict) and 1 <= len(group) <= 16, "scope-path")
        for unit, item in group.items():
            object_fields(item, "host_id", "cgroup")
            host, cgroup = item["host_id"], item["cgroup"]
            check(_matches(_UNIT, unit) and unit not in units
                  and isinstance(host, str) and host in hosts
                  and isinstance(cgroup, str) and len(cgroup) <= 512
                  and _matches(_CGROUP, cgroup) and cgroup.rsplit("/", 1)[1] == unit, "scope-unit")
            check(not any(other_host == host and (cgroup.startswith(other + "/") or other.startswith(cgroup + "/"))
                          for _, other_host, other in units.values()), "scope-cgroup-overlap")
            units[unit] = path, host, cgroup
    check(len(units) <= 16 and {host for _, host, _ in units.values()} == hosts.keys(), "scope-coverage")
    return start, finish, timedelta(seconds=sample_limit), units


def _gate(gate, scope, start, finish, limit):
    object_fields(gate, "version", "run_id", "plan_sha256", "ready_epoch", "fence_epoch",
                  "ack_sha256", "ack_at", "guest_head_sha256", "fenced_at", "handoff_at",
                  "inventory_before", "final_from", "final_to")
    check(_int(gate["version"], 1)
          and all(gate[key] == scope[key] for key in ("run_id", "plan_sha256"))
          and all(P2.uuid_is_canonical(gate[key]) for key in ("ready_epoch", "fence_epoch"))
          and gate["ready_epoch"] != gate["fence_epoch"]
          and all(_matches(_DIGEST, gate[key]) for key in ("ack_sha256", "guest_head_sha256"))
          and gate["ack_sha256"] != gate["guest_head_sha256"], "gate-binding")
    ack, fenced, handoff, cutoff, opened, closed = (
        _utc(gate[key]) for key in ("ack_at", "fenced_at", "handoff_at", "inventory_before", "final_from", "final_to")
    )
    check(start <= ack < fenced <= handoff < cutoff <= finish
          and fenced <= opened <= closed < cutoff
          and cutoff - ack == min(limit, finish - ack), "gate-window")
    return ack, fenced, max(handoff, closed), cutoff


def _closure(row, expected, start, ack, fenced, through, cutoff):
    object_fields(row, "boot_id", "supervisor_invocation_id", "launch_control",
                  "audit_from", "closed_at", "held_through", "pending_launches")
    check(all(row[key] == expected[key] for key in expected), "host-binding")
    check(row["launch_control"] == "durable-run-latch" and _int(row["pending_launches"], 0),
          "launch-closure")
    closed = _utc(row["closed_at"])
    check(_utc(row["audit_from"]) == start and ack <= closed <= fenced
          and through <= _utc(row["held_through"]) < cutoff, "closure-window")
    return closed


def _removal(proof, identity, start, closed, terminal_at, gate):
    object_fields(proof, "ownership", "bound", "removed")
    check(proof["ownership"] == "supervisor-exclusive", "cgroup-ownership")
    bound, removed = proof["bound"], proof["removed"]
    object_fields(bound, "at", "kernel_id", *identity)
    object_fields(removed, "at", "kernel_id", *identity, "operation", "result", "fence_epoch", "ack_sha256")
    kernel_id = bound["kernel_id"]
    check(type(kernel_id) is int and 0 < kernel_id < 2**64 and _int(removed["kernel_id"], kernel_id)
          and all(record[key] == expected for record in (bound, removed) for key, expected in identity.items()),
          "cgroup-removal-binding")
    check(removed["operation"] == "cgroup-v2-rmdir" and _int(removed["result"], 0), "cgroup-not-removed")
    check(all(removed[key] == gate[key] for key in ("fence_epoch", "ack_sha256")), "cgroup-removal-gate")
    bound_at, removed_at = _utc(bound["at"]), _utc(removed["at"])
    check(start <= bound_at <= closed <= removed_at <= terminal_at, "cgroup-removal-window")
    return bound_at, kernel_id


def _writer(row, host, cgroup, closed, fenced, *, version, start, host_scope, gate):
    check(isinstance(row, dict) and row.get("host_id") == host and row.get("cgroup") == cgroup, "unit-binding")
    if _int(row.get("launch_count"), 0):
        object_fields(row, "host_id", "cgroup", "launch_count", "ledger_committed_at")
        check(closed <= _utc(row["ledger_committed_at"]) <= fenced, "launch-ledger")
        return None

    group_field = "cgroup_v2" if version == 1 else "cgroup_removal"
    object_fields(row, "host_id", "cgroup", "launch_count", "invocation_id", "terminal", group_field, "ledger")
    invocation = row["invocation_id"]
    check(_int(row["launch_count"], 1) and P2.uuid_is_canonical(invocation), "unit-invocation")
    terminal, group, ledger = row["terminal"], row[group_field], row["ledger"]
    object_fields(terminal, "at", "invocation_id", "active_state", "sub_state")
    object_fields(ledger, "committed_at", "writes_drained_at", "started", "reaped")
    check(terminal["invocation_id"] == invocation
          and terminal["active_state"] == "inactive" and terminal["sub_state"] == "dead", "unit-not-terminal")
    terminal_at = _utc(terminal["at"])
    if version == 1:
        object_fields(group, "at", "populated", "nr_descendants")
        check(_int(group["populated"], 0) and _int(group["nr_descendants"], 0), "cgroup-not-empty")
        observed_at, child_from, kernel_id = _utc(group["at"]), start, None
    else:
        identity = {"host_id": host, **host_scope, "invocation_id": invocation, "cgroup": cgroup}
        child_from, kernel_id = _removal(group, identity, start, closed, terminal_at, gate)
        observed_at = terminal_at
    committed, drained = _utc(ledger["committed_at"]), _utc(ledger["writes_drained_at"])
    check(closed <= terminal_at <= observed_at <= committed <= fenced
          and closed <= drained <= committed, "unit-window")

    started, reaped = ledger["started"], ledger["reaped"]
    check(isinstance(started, dict) and isinstance(reaped, dict)
          and started.keys() == reaped.keys() and len(started) <= 256, "child-ledger")
    return invocation, started, reaped, drained, child_from, kernel_id


def verify(scope_raw, gate_raw, evidence_raw, *, scope_sha256, gate_sha256, evidence_sha256):
    """Verify three exact-byte pins obtained independently of the files under review."""
    scope = _pinned(scope_raw, scope_sha256, "scope")
    gate = _pinned(gate_raw, gate_sha256, "gate")
    evidence = _pinned(evidence_raw, evidence_sha256, "evidence")
    start, finish, limit, units = _scope(scope)
    ack, fenced, through, cutoff = _gate(gate, scope, start, finish, limit)

    object_fields(evidence, "version", "scope_sha256", "gate", "hosts", "units")
    version = evidence["version"]
    observed_gate = evidence["gate"]
    check(type(version) is int and version in (1, 2) and evidence["scope_sha256"] == scope_sha256
          and isinstance(observed_gate, dict) and _int(observed_gate.get("version"), 1)
          and observed_gate == gate, "evidence-binding")
    object_fields(evidence["hosts"], *scope["hosts"])
    object_fields(evidence["units"], *units)
    closed = {host: _closure(evidence["hosts"][host], expected, start, ack, fenced, through, cutoff)
              for host, expected in scope["hosts"].items()}

    invocations, children, cgroups = set(), set(), set()
    probe_observed = False
    for unit, (path, host, cgroup) in units.items():
        host_scope = scope["hosts"][host]
        result = _writer(evidence["units"][unit], host, cgroup, closed[host], fenced,
                         version=version, start=start, host_scope=host_scope, gate=gate)
        if result is None:
            continue
        invocation, started, reaped, drained, child_from, kernel_id = result
        identity = host, invocation
        check(identity not in invocations and invocation != host_scope["supervisor_invocation_id"],
              "unit-invocation")
        invocations.add(identity)
        if kernel_id is not None:
            cgroup_identity = host, kernel_id
            check(cgroup_identity not in cgroups, "cgroup-removal-reuse")
            cgroups.add(cgroup_identity)
        for child, began in started.items():
            began = _utc(began)
            check(_matches(_CHILD, child) and (host, child) not in children
                  and child_from <= began <= closed[host] and began <= _utc(reaped[child]) <= drained,
                  "child-ledger")
            children.add((host, child))
        if path == "tenant-a/probe" and started:
            probe_observed = True
    check(probe_observed, "probe-child-evidence")

    return {
        **gate, "status": "process-fence-evidence-verified",
        **({"evidence_version": version} if version == 2 else {}),
        "scope_sha256": scope_sha256, "gate_sha256": gate_sha256, "evidence_sha256": evidence_sha256,
        "fenced_units": len(invocations), "not_launched_units": len(units) - len(invocations),
    }


def main(argv=None):
    parser = Parser(description=__doc__)
    for name in _LIMITS:
        parser.add_argument(name, type=Path)
    for name in _LIMITS:
        parser.add_argument(f"{name}_sha256")
    try:
        args = parser.parse_args(argv)
        raws = [load_sealed(getattr(args, name), limit=limit) for name, limit in _LIMITS.items()]
        emit(verify(*raws, **{f"{name}_sha256": getattr(args, f"{name}_sha256") for name in _LIMITS}))
        return 0
    except Rejected as error:
        emit({"version": 1, "status": "rejected", "step": str(error)})
    except (OSError, KeyboardInterrupt):
        emit({"version": 1, "status": "rejected", "step": "input-or-evidence"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
