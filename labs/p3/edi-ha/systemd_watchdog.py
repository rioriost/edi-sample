"""Verify manager-owned fallback stops before releasing a held writer."""

from dataclasses import dataclass
import math
import os
import re
import sys
import time

from cgroup_identity import read_kernel_id
from systemd_binding import _CGROUP, _SERVICE, _dbus, _invocation, _manager, _no_hooks, _process, _show
from watch import P2, check


_KILL = {"KillMode": "control-group", "KillSignal": "9", "SendSIGKILL": "yes", "FinalKillSignal": "9"}
_LIFETIME = {
    "LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Type": "exec",
    "NotifyAccess": "none", "Restart": "no", "RestartForceExitStatus": "", "RemainAfterExit": "no",
    "Delegate": "no", "TriggeredBy": "", "NRestarts": "0",
}
_DRAIN_RESERVE_NS = 500_000_000


@dataclass(frozen=True)
class WatchdogUnits:
    supervisor: str
    deadline: str
    deadline_invocation: str


def _active(unit, invocation, boot_id, deadline, *, watchdog):
    props = _show(unit, (*_LIFETIME, *_KILL, "Id", "InvocationID", "MainPID", "ControlGroup", "User"), deadline)
    cgroup, main = props["ControlGroup"], props["MainPID"]
    check(all(props[key] == value for key, value in _LIFETIME.items())
          and all(props[key] == value for key, value in _KILL.items())
          and props["Id"] == unit and props["InvocationID"] == invocation.replace("-", "")
          and len(cgroup) <= 512 and _CGROUP.fullmatch(cgroup) and cgroup.rsplit("/", 1)[-1] == unit
          and re.fullmatch(r"[1-9][0-9]{0,9}", main) and 1 < int(main) < 2**31, "systemd-watchdog-unit")
    if watchdog:
        # ExecStart can override the configured User; check the actual main process.
        with open(f"/proc/{int(main)}/status", "rb") as stream:
            ids = re.findall(rb"^Uid:\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)$",
                             stream.read(8192), re.MULTILINE)
        check(props["User"] not in ("", "0", "root") and len(ids) == 1
              and len(set(ids[0])) == 1 and int(ids[0][0]) > 0, "systemd-watchdog-user")
    else:
        check(int(main) == os.getpid() and props["User"] in ("", "0", "root"), "systemd-watchdog-owner")
    _no_hooks(unit, deadline)
    return {"unit": unit, "invocation": invocation, "main_pid": int(main),
            "start_ticks": _process(int(main), cgroup), "cgroup": cgroup,
            "kernel_id": read_kernel_id(cgroup, boot_id=boot_id)}


def _usec(raw, count):
    fields = raw.splitlines(keepends=True)
    check(len(fields) == count and all(re.fullmatch(rb"t (?:0|[1-9][0-9]{0,19})\n", row) for row in fields),
          "systemd-watchdog-clock")
    values = tuple(int(row[2:]) for row in fields)
    check(all(n < 2**64 - 1 for n in values), "systemd-watchdog-clock")
    return values


def verify_watchdog(binding, units, supervisor_invocation, *, receive_by, stop_by, deadline):
    """Observe the two independent manager dependencies in the current boot.

    The supervisor is the current process; the deadline is a separate
    unprivileged Type=exec unit with no notify socket and finite runtime.
    Only the exclusive unit owner may change these settings or start jobs.
    A healthy manager and kernel are prerequisites; this is not stop proof.
    """
    check(sys.platform == "linux" and os.geteuid() == 0 and isinstance(units, WatchdogUnits)
          and all(isinstance(s, str) and _SERVICE.fullmatch(s) for s in (units.supervisor, units.deadline))
          and len({binding.unit, units.supervisor, units.deadline}) == 3
          and all(P2.uuid_is_canonical(s) for s in (units.deadline_invocation, supervisor_invocation))
          and len({binding.invocation_id, supervisor_invocation, units.deadline_invocation}) == 3
          and all(type(t) in (float, int) and 0 < t < math.inf for t in (receive_by, stop_by, deadline))
          and time.monotonic() < deadline <= receive_by < stop_by, "systemd-watchdog-input")
    _invocation(_manager(binding.unit, deadline), binding.unit, binding.cgroup, binding.pid)
    links = _show(binding.unit, ("BindsTo", "After", *_KILL), deadline)
    deps = {units.supervisor, units.deadline}
    check(set(links["BindsTo"].split()) == deps
          and deps.issubset(links["After"].split()) and all(links[k] == v for k, v in _KILL.items()),
          "systemd-watchdog-dependencies")
    supervisor = _active(units.supervisor, supervisor_invocation, binding.boot_id, deadline, watchdog=False)
    guard = _active(units.deadline, units.deadline_invocation, binding.boot_id, deadline, watchdog=True)
    groups = (binding.cgroup, supervisor["cgroup"], guard["cgroup"])
    check(not any(right.startswith(left + "/") for left in groups for right in groups)
          and len({binding.kernel_id, supervisor["kernel_id"], guard["kernel_id"]}) == 3, "systemd-watchdog-cgroups")
    active_at, = _usec(_dbus(units.deadline, "Unit", ("ActiveEnterTimestampMonotonic",), deadline), 1)
    runtime, extra = _usec(_dbus(units.deadline, "Service", ("RuntimeMaxUSec", "RuntimeRandomizedExtraUSec"),
                                deadline), 2)
    now = time.monotonic_ns()
    expires = (active_at + runtime) * 1000
    check(0 < active_at * 1000 <= now < deadline * 10**9 and extra == 0 and runtime > 0
          and receive_by * 10**9 < expires <= stop_by * 10**9 - _DRAIN_RESERVE_NS, "systemd-watchdog-window")
    return {"supervisor": supervisor, "deadline": guard, "deadline_active_monotonic_us": active_at,
            "deadline_runtime_us": runtime, "deadline_expires_monotonic_ns": expires}
