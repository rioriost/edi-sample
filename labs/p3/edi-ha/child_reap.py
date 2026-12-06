"""Observe reaping of already enumerated Linux children from trusted pidfds."""

from enum import Enum
import math
import os
from pathlib import Path
import re
import select
import sys
import time

from cgroup_identity import read_kernel_id
from systemd_binding import ServiceBinding, _process, _read
from watch import check, utc_now, wall_text


_PID = re.compile(rb"^Pid:[ \t]+(-1|[1-9][0-9]*)$", flags=re.MULTILINE)
_TGID = re.compile(rb"^Tgid:[ \t]+([1-9][0-9]{0,9})$", flags=re.MULTILINE)
_LIMIT = 256
_INTERVAL = 0.01


class ChildState(Enum):
    LIVE = "live"
    EXITED = "exited-not-reaped"
    REAPED = "pidfd-reaped"


def _pid(fd):
    got = _PID.findall(_read(Path("/proc/self/fdinfo") / str(fd)))
    check(len(got) == 1, "child-pidfd-target")
    return int(got[0])


def _state(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    events = poll.poll(0)
    if not events:
        return ChildState.LIVE
    check(len(events) == 1 and events[0][0] == fd, "child-pidfd-event")
    event = events[0][1]
    check(event & select.POLLIN and not event & ~(select.POLLIN | select.POLLHUP), "child-pidfd-event")
    if not event & select.POLLHUP:
        return ChildState.EXITED
    check(_pid(fd) == -1, "child-pidfd-reap")
    return ChildState.REAPED


def _tgid(tid):
    values = _TGID.findall(_read(Path("/proc") / str(tid) / "status"))
    check(len(values) == 1, "child-reap-thread-group")
    return int(values[0])


def _remaining(deadline):
    check(type(deadline) in (float, int) and 0 < deadline < math.inf, "child-reap-deadline")
    remaining = deadline - time.monotonic()
    check(remaining > 0, "child-reap-deadline")
    return remaining


class ReapObserver:
    """Track children while live, using an independently complete launch inventory.

    Neither attaching these handles nor seeing a cgroup disappear proves
    that no other process started. Run in the privileged host's PID and
    cgroup namespaces. The caller must enforce child admission and supply
    the exact set from the independent ledger. This class does not wait on
    behalf of a parent, signal processes, or claim external writes drained.
    """

    def __init__(self, binding):
        check(sys.platform == "linux" and os.geteuid() == 0 and hasattr(os, "pidfd_open")
              and isinstance(binding, ServiceBinding), "child-reap-linux")
        self._binding = binding
        self._fds = {}
        self._owner = os.getpid()
        self._sealed = self._closed = False

    def _active(self):
        check(not self._closed and os.getpid() == self._owner, "child-reap-owner")

    def bind(self, pid, start_ticks, *, deadline, tgid=None):
        """Bind a live process, or an explicitly classified Linux task."""
        self._active()
        b = self._binding
        check(not self._sealed and type(pid) is int and 1 < pid < 2**31 and pid not in (b.pid, self._owner)
              and type(start_ticks) is int and 0 < start_ticks < 2**64
              and (tgid is None or type(tgid) is int and 1 < tgid < 2**31), "child-reap-input")
        key = f"{pid}:{start_ticks}"
        check(key not in self._fds and len(self._fds) < _LIMIT, "child-reap-admission")
        _remaining(deadline)
        # Linux PIDFD_THREAD is O_EXCL; the runtime must support thread pidfds.
        fd = os.pidfd_open(pid, os.O_EXCL if tgid is not None and tgid != pid else 0)
        try:
            check(not os.get_inheritable(fd) and _pid(fd) == pid and _state(fd) is ChildState.LIVE,
                  "child-reap-live")
            check(read_kernel_id(b.cgroup, boot_id=b.boot_id) == b.kernel_id
                  and _process(pid, b.cgroup) == start_ticks
                  and (tgid is None or _tgid(pid) == tgid)
                  and _state(fd) is ChildState.LIVE and _pid(fd) == pid, "child-reap-binding")
            _remaining(deadline)
        except BaseException:
            os.close(fd)
            raise
        self._fds[key] = fd
        return key

    def state(self, key):
        self._active()
        check(isinstance(key, str) and key in self._fds, "child-reap-unknown")
        return _state(self._fds[key])

    def observe_reaped(self, expected, *, deadline):
        """Seal registration and return observation times for exactly the audited set.

        An exit (POLLIN only), missing PID/cgroup, or readiness at or after
        the deadline never becomes a reap timestamp. `POLLHUP|POLLIN` and
        pidfd Pid -1 are required for an already pinned process. Call once
        from the supervisor after external launch admission has closed.
        """
        self._active()
        check(not self._sealed, "child-reap-spent")
        self._sealed = True
        _remaining(deadline)
        check(isinstance(expected, (set, frozenset)) and len(expected) <= _LIMIT
              and expected == self._fds.keys(), "child-reap-coverage")
        pending = set(expected)
        seen = {}
        while pending:
            for key in sorted(pending):
                _remaining(deadline)
                if self.state(key) is ChildState.REAPED:
                    at = wall_text(utc_now())
                    _remaining(deadline)
                    seen[key] = at
            pending.difference_update(seen)
            if pending:
                # Exit readiness may already be level-triggered without HUP.
                time.sleep(min(_INTERVAL, _remaining(deadline)))
        return seen

    def __enter__(self):
        self._active()
        return self

    def __exit__(self, *_):
        self._active()
        self._closed = True
        for fd in self._fds.values():
            os.close(fd)
        self._fds.clear()
