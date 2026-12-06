"""Reconcile live-bound cgroup tasks with an independent, complete fork trace."""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import time

from cgroup_identity import cgroup_absent, open_cgroup
from child_reap import ChildState, ReapObserver, _LIMIT, _pid, _remaining, _state, _tgid
from fork_inventory import verify_coverage
from systemd_binding import ServiceBinding, _process, _read
from watch import Rejected, check, utc_now, wall_text


_TID = re.compile(rb"[1-9][0-9]{0,9}")
_PPID = re.compile(rb"^PPid:[ \t]+([1-9][0-9]{0,9})$", flags=re.MULTILINE)
_LIST_LIMIT = 11 * (_LIMIT + 1)


def _boot_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _tasks(fd):
    listing = os.open("cgroup.threads", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    with os.fdopen(listing, "rb") as stream:
        raw = stream.read(_LIST_LIMIT + 1)
    lines = raw.split(b"\n")
    check(0 < len(raw) <= _LIST_LIMIT and lines[-1] == b""
          and all(_TID.fullmatch(tid) for tid in lines[:-1]), "host-tasks-list")
    tids = set(map(int, lines[:-1]))
    check(1 <= len(tids) == len(lines) - 1 <= _LIMIT + 1
          and all(1 < tid < 2**31 for tid in tids), "host-tasks-list")
    return tids


@dataclass(frozen=True)
class _Task:
    key: str
    tgid: int
    bound_ns: int
    at: str


class _Inventory:
    def __init__(self, binding, main_fd, reaper, launch_after_ns, deadline):
        self._binding, self._main, self._reaper = binding, main_fd, reaper
        self._owner, self._spent, self._closed = os.getpid(), False, False
        self._inventory = {}
        _remaining(deadline)
        self._live_main()
        self._launch, self._bound = launch_after_ns, _boot_ns()
        check(type(launch_after_ns) is int and 0 < launch_after_ns < self._bound, "host-tasks-launch")
        _remaining(deadline)

    @property
    def binding(self):
        self._active()
        return self._binding

    def _active(self):
        check(not self._spent and not self._closed and os.getpid() == self._owner and os.geteuid() == 0,
              "host-tasks-spent")

    def _live_main(self):
        b = self._binding
        check(_state(self._main) is ChildState.LIVE and _pid(self._main) == b.pid
              and _process(b.pid, b.cgroup) == b.start_ticks
              and _state(self._main) is ChildState.LIVE, "host-tasks-main")

    def sample(self, *, deadline):
        """Discover tasks outside the writer; an ambiguous sample poisons the run."""
        self._active()
        self._spent = True
        b = self._binding
        try:
            _remaining(deadline)
            self._live_main()
            with open_cgroup(b.cgroup, boot_id=b.boot_id) as (fd, kernel_id):
                check(kernel_id == b.kernel_id, "host-tasks-cgroup")
                tids = _tasks(fd)
                check(b.pid in tids and len(tids.union(self._inventory)) <= _LIMIT + 1, "host-tasks-coverage")
                for tid in sorted(tids - {b.pid}):
                    _remaining(deadline)
                    if tid in self._inventory:
                        check(self._reaper.state(self._inventory[tid].key) is ChildState.LIVE, "host-tasks-reuse")
                        continue
                    group = _tgid(tid)
                    ticks = _process(tid, b.cgroup)
                    key = self._reaper.bind(tid, ticks, tgid=group, deadline=deadline)
                    self._inventory[tid] = _Task(key, group, _boot_ns(), wall_text(utc_now()))
            self._live_main()
            _remaining(deadline)
        except OSError:
            raise Rejected("host-tasks-observation") from None
        self._spent = False

    def enroll_child(self, pid, *, deadline):
        """Confirm the held direct child from the host, without trusting a reported start time."""
        self._active()
        check(type(pid) is int and 1 < pid < 2**31 and pid != self._binding.pid, "host-tasks-direct-child")
        self.sample(deadline=deadline)
        self._spent = True
        task = self._inventory.get(pid)
        try:
            check(task is not None and task.tgid == pid, "host-tasks-direct-child")
            parent = _PPID.findall(_read(Path("/proc") / str(pid) / "status"))
            ticks = int(task.key.split(":")[1])
            check(parent == [str(self._binding.pid).encode("ascii")]
                  and _process(pid, self._binding.cgroup) == ticks
                  and self._reaper.state(task.key) is ChildState.LIVE, "host-tasks-direct-child")
            self._live_main()
            _remaining(deadline)
        except OSError:
            raise Rejected("host-tasks-observation") from None
        self._spent = False
        return ticks

    def reconcile(self, stream_raw, *, stream_sha256, deadline):
        """After admission and capture close, return only corroborated task evidence.

        ``stream_sha256`` must come from the separate continuous all-CPU
        capture and include the launch, all forks, and positive removal.
        The supervisor must prohibit external attachment and migration.
        This result is not closure, unit terminal state, or write drain.
        """
        self._active()
        self._spent = True
        b = self._binding
        _remaining(deadline)
        births = verify_coverage(stream_raw, set(self._inventory), stream_sha256=stream_sha256,
                                 cgroup=b.cgroup, kernel_id=b.kernel_id, main_tid=b.pid,
                                 launch_after_ns=self._launch, bound_before_ns=self._bound)
        for tid, task in self._inventory.items():
            group = self._inventory.get(task.tgid)
            check(births[tid]["boot_ns"] <= task.bound_ns
                  and (task.tgid in (b.pid, tid)
                       or (group is not None and group.tgid == task.tgid
                           and births[task.tgid]["boot_ns"] < births[tid]["boot_ns"])), "host-tasks-thread-group")
        reaped = self._reaper.observe_reaped({task.key for task in self._inventory.values()}, deadline=deadline)
        check(_state(self._main) is ChildState.REAPED
              and cgroup_absent(b.cgroup, boot_id=b.boot_id), "host-tasks-main-not-terminal")
        _remaining(deadline)
        return {
            "started": {task.key: task.at for task in self._inventory.values()},
            "reaped": reaped,
            "thread_groups": {task.key: task.tgid for task in self._inventory.values()},
        }


@contextmanager
def observe_tasks(binding, *, original_main_pidfd, launch_after_ns, deadline):
    """Start before release with the supervisor's original held-peer pidfd."""
    check(isinstance(binding, ServiceBinding) and type(original_main_pidfd) is int
          and original_main_pidfd >= 0, "host-tasks-input")
    with ReapObserver(binding) as reaper:
        fd = os.dup(original_main_pidfd)
        inventory = None
        try:
            inventory = _Inventory(binding, fd, reaper, launch_after_ns, deadline)
            inventory.sample(deadline=deadline)
            yield inventory
        finally:
            if inventory is not None:
                inventory._closed = True
            os.close(fd)
