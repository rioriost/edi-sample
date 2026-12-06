"""Bind an activating service to its live local socket peer and cgroup."""

from dataclasses import dataclass
import errno
import math
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys
import time
import uuid

from cgroup_identity import read_kernel_id
from watch import P2, Rejected, check, utc_now, wall_text


_SERVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,119}\.service")
_CGROUP = re.compile(r"(?:/[A-Za-z0-9_][A-Za-z0-9_.@-]*)+")
_SO_PEERPIDFD = 77  # Linux asm-generic on x86_64 and aarch64.
_SO_COOKIE = 57
_UCred = struct.Struct("=iII")
_Int = struct.Struct("=i")
_U64 = struct.Struct("=Q")
_EXPECTED = {
    "LoadState": "loaded", "ActiveState": "activating", "SubState": "start",
    "Type": "notify", "NotifyAccess": "main", "Delegate": "no", "Restart": "no", "NRestarts": "0",
    "RestartForceExitStatus": "",
    "KillMode": "control-group", "NoNewPrivileges": "yes", "ProtectControlGroups": "yes",
    "TriggeredBy": "",
}
_PROPERTIES = (*_EXPECTED, "Id", "ControlGroup", "InvocationID", "MainPID")
_HOOKS = ("ExecCondition", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost")


@dataclass(frozen=True)
class ServiceBinding:
    boot_id: str
    unit: str
    cgroup: str
    invocation_id: str
    kernel_id: int
    pid: int
    start_ticks: int
    at: str
    worker_uid: int
    socket_cookie: int


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    check(remaining > 0, "systemd-binding-deadline")
    return remaining


def _read_manager(args, deadline):
    reply = subprocess.run(args, timeout=min(5, _remaining(deadline)), stdin=subprocess.DEVNULL,
                           capture_output=True, check=False, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    check(reply.returncode == 0 and not reply.stderr and 0 < len(reply.stdout) <= 8192, "systemd-read")
    return reply.stdout


def _show(unit, properties, deadline):
    args = ["/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", "show", "--all",
            f"--property={','.join(properties)}", "--", unit]
    props = {}
    for line in _read_manager(args, deadline).decode("ascii").splitlines():
        key, separator, value = line.partition("=")
        check(separator and key in properties and key not in props, "systemd-properties")
        props[key] = value
    check(props.keys() == set(properties), "systemd-properties")
    return props


def _dbus(unit, interface, properties, deadline):
    label = "".join(c if c.isalnum() else f"_{ord(c):02x}" for c in unit)
    args = ["/usr/bin/busctl", "--system", "--no-pager", "get-property", "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/" + label, "org.freedesktop.systemd1." + interface, *properties]
    return _read_manager(args, deadline)


def _manager(unit, deadline):
    return _show(unit, _PROPERTIES, deadline)


def _no_hooks(unit, deadline):
    # systemctl suppresses some empty Exec* arrays even with --all.
    reply = _dbus(unit, "Service", _HOOKS, deadline)
    check(reply == b"a(sasbttttuii) 0\n" * len(_HOOKS), "systemd-service-hooks")


def _invocation(props, unit, cgroup, pid):
    check(all(props.get(key) == value for key, value in _EXPECTED.items())
          and props.get("Id") == unit and props.get("ControlGroup") == cgroup
          and props.get("MainPID") == str(pid), "systemd-service-binding")
    value = props["InvocationID"]
    check(re.fullmatch(r"[a-f0-9]{32}", value) and value != "0" * 32, "systemd-invocation")
    return str(uuid.UUID(hex=value))


def _read(path):
    with path.open("rb") as stream:
        raw = stream.read(8193)
    check(0 < len(raw) <= 8192, "systemd-proc-size")
    return raw


def _start_ticks(raw, pid):
    leader, separator, after = raw.rpartition(b") ")
    fields = after.split()
    check(separator and leader.startswith(f"{pid} (".encode("ascii")) and len(fields) >= 20
          and fields[0] not in (b"X", b"Z") and re.fullmatch(rb"[1-9][0-9]{0,19}", fields[19]),
          "systemd-process-stat")
    return int(fields[19])


def _process(pid, cgroup):
    proc = Path("/proc") / str(pid)
    check(_read(proc / "cgroup") == b"0::" + cgroup.encode("ascii") + b"\n", "systemd-process-cgroup")
    return _start_ticks(_read(proc / "stat"), pid)


def _peer_pidfd(peer):
    try:
        raw = peer.getsockopt(socket.SOL_SOCKET, _SO_PEERPIDFD, _Int.size)
    except OSError as error:
        if error.errno in (errno.ESRCH, errno.ENODATA):
            raise Rejected("systemd-peer-not-live") from None
        if error.errno in (errno.ENOPROTOOPT, errno.EINVAL, errno.EOPNOTSUPP):
            raise Rejected("systemd-peer-pidfd-unavailable") from None
        raise
    check(len(raw) == _Int.size, "systemd-peer-pidfd")
    fd, = _Int.unpack(raw)
    check(fd >= 0, "systemd-peer-pidfd")
    return fd


def bind_activating_peer(peer, *, boot_id, unit, cgroup, worker_uid, deadline):
    """Observe one connection from the scoped service before its READY signal.

    The supervisor owns the socket and launch path. The audited ExecStart
    must wait for a separate one-shot grant before making any writes. This
    function never issues that grant, marks a writer drained or stops a unit.
    Requires a Linux host with SO_PEERPIDFD (no numeric-PID fallback).
    """
    check(sys.platform == "linux" and os.uname().machine in ("aarch64", "x86_64"), "systemd-linux")
    check(peer.family == socket.AF_UNIX and peer.type in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET)
          and isinstance(unit, str) and _SERVICE.fullmatch(unit)
          and P2.uuid_is_canonical(boot_id) and isinstance(cgroup, str) and len(cgroup) <= 512
          and _CGROUP.fullmatch(cgroup) and cgroup.rsplit("/", 1)[-1] == unit
          and type(worker_uid) is int and 0 < worker_uid < 2**32 - 1
          and type(deadline) in (float, int) and 0 < deadline < math.inf, "systemd-binding-input")
    _remaining(deadline)
    credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCred.size)
    check(len(credentials) == _UCred.size, "systemd-peer-credentials")
    pid, uid, _ = _UCred.unpack(credentials)
    check(pid > 1 and uid == worker_uid, "systemd-peer-credentials")
    raw_cookie = peer.getsockopt(socket.SOL_SOCKET, _SO_COOKIE, _U64.size)
    check(len(raw_cookie) == _U64.size, "systemd-socket-cookie")
    cookie, = _U64.unpack(raw_cookie)
    check(cookie > 0, "systemd-socket-cookie")

    fd = _peer_pidfd(peer)
    try:
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        info = _read(Path("/proc/self/fdinfo") / str(fd))
        pids = re.findall(rb"^Pid:[ \t]+([1-9][0-9]*)$", info, flags=re.MULTILINE)
        check(pids == [str(pid).encode("ascii")] and not poll.poll(0), "systemd-peer-not-live")
        before = _invocation(_manager(unit, deadline), unit, cgroup, pid)
        _no_hooks(unit, deadline)
        ticks = _process(pid, cgroup)
        kernel_id = read_kernel_id(cgroup, boot_id=boot_id)
        _no_hooks(unit, deadline)
        after = _invocation(_manager(unit, deadline), unit, cgroup, pid)
        check(before == after and _process(pid, cgroup) == ticks and not poll.poll(0), "systemd-binding-changed")
        at = wall_text(utc_now())
        _remaining(deadline)
        return ServiceBinding(boot_id, unit, cgroup, before, kernel_id, pid, ticks, at, uid, cookie)
    finally:
        os.close(fd)


def queue_bound_stop(binding, *, deadline):
    """Request a manager stop for the bound unit under exclusive supervision.

    The supervisor owns all manager mutations for this unit. The status
    reads and StopUnit are not an atomic compare-and-stop operation.
    """
    check(isinstance(binding, ServiceBinding) and _SERVICE.fullmatch(binding.unit)
          and _CGROUP.fullmatch(binding.cgroup) and binding.cgroup.rsplit("/", 1)[-1] == binding.unit
          and P2.uuid_is_canonical(binding.invocation_id)
          and type(deadline) in (float, int) and 0 < deadline < math.inf, "systemd-stop-input")
    props = _manager(binding.unit, deadline)
    check(all(props.get(key) == value for key, value in _EXPECTED.items() if key not in ("ActiveState", "SubState"))
          and (props["ActiveState"], props["SubState"]) in (("activating", "start"), ("active", "running"))
          and (props["Id"], props["ControlGroup"], props["InvocationID"])
          == (binding.unit, binding.cgroup, binding.invocation_id.replace("-", ""))
          and read_kernel_id(binding.cgroup, boot_id=binding.boot_id) == binding.kernel_id, "systemd-stop-binding")
    reply = subprocess.run(
        ["/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", "--no-block",
         "stop", "--", binding.unit], timeout=min(5, _remaining(deadline)), stdin=subprocess.DEVNULL,
        capture_output=True, check=False, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    check(reply.returncode == 0 and not reply.stdout and not reply.stderr, "systemd-stop-queue")
    _remaining(deadline)
