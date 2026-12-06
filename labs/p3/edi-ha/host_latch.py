"""Durable launch admission for one trusted, single-run host supervisor."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
import math
import os
import socket
from threading import Event, Lock
import time

from host_stop import StopMonitor
from process_fence import _pinned, _scope
from systemd_binding import ServiceBinding, bind_activating_peer
from systemd_watchdog import verify_watchdog
from watch import P2, Rejected, check, evidence_directory, time_utc, utc_now, wall_text
from worker_release import _cutoff_ns, release_frame


_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW


def _commit(directory, name, data):
    with os.fdopen(os.open(name, _FLAGS, 0o400, dir_fd=directory), "wb") as stream:
        stream.write(P2.json_bytes(data))
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(directory)


def _is_utc(value):
    offset = value.utcoffset() if isinstance(value, datetime) else None
    return offset is not None and offset.total_seconds() == 0


class HostLatch:
    """Only for launch paths exclusively owned by an independent supervisor.

    The private parent must persist across supervisor restarts and must not
    be writable by workers. Factories are trusted, synchronous one-shot
    launchers; they start a held service, not an EDI writer, and must never
    queue work after returning or retain the latch in a forked process.
    They take an absolute monotonic deadline and return the actual binding
    while the worker is still held. This is not a process or write drain.
    """

    def __init__(self, parent, scope_raw, scope_sha256, *, host_id, boot_id, supervisor_invocation_id,
                 launchers, clock=utc_now, monotonic=time.monotonic):
        scope = _pinned(scope_raw, scope_sha256, "scope")
        self._start, self._finish, self._limit, units = _scope(scope)
        host = {"boot_id": boot_id, "supervisor_invocation_id": supervisor_invocation_id}
        check(isinstance(host_id, str) and scope["hosts"].get(host_id) == host, "latch-host")
        self._units = {name: cgroup for name, (_, owner, cgroup) in units.items() if owner == host_id}
        self._credential_units = {name for name, (path, owner, _) in units.items()
                                  if path == "tenant-a/probe" and owner == host_id}
        check(isinstance(launchers, dict) and self._units.keys() == launchers.keys()
              and all(callable(fn) for fn in launchers.values()), "latch-launchers")
        self._bind = {**host, "host_id": host_id, "run_id": scope["run_id"], "plan_sha256": scope["plan_sha256"],
                      "scope_sha256": scope_sha256}
        self._launchers = dict(launchers)
        self._clock, self._mono = clock, monotonic
        self._origin = self._last = clock(), monotonic()
        check(_is_utc(self._origin[0]) and math.isfinite(self._origin[1])
              and self._origin[0] < self._start, "latch-arm-window")
        self._pid = os.getpid()
        self._lock = Lock()
        self._close_once = Lock()
        self._stopping = Event()
        self._used, self._invocations = set(), {supervisor_invocation_id}
        self._objects = set()
        self._bound, self._release_attempts = {}, set()
        self._channel_cookies = {}
        self._channel_release_ns = 0
        self._uncertain = False
        self._directory = None
        self._stop = None
        self._watchdog = None

        with evidence_directory(parent) as fd:
            try:
                # The directory name itself is the durable, non-reusable claim.
                os.mkdir(scope["run_id"], mode=0o700, dir_fd=fd)
            except FileExistsError:
                raise Rejected("latch-already-armed") from None
            os.fsync(fd)
            directory = os.open(scope["run_id"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                os.fchmod(directory, 0o700)
                now, _ = self._sample()
                check(now < self._start, "latch-arm-window")
                _commit(directory, "armed.json", {"version": 1, **self._bind, "armed_at": wall_text(now),
                                                   "start_utc": scope["start_utc"], "units": self._units})
            except BaseException:
                os.close(directory)
                raise
        self._directory = directory

    def _sample(self):
        wall, tick = self._clock(), self._mono()
        check(_is_utc(wall) and wall >= self._last[0] and self._last[1] <= tick < math.inf
              and abs((wall - self._origin[0]).total_seconds() - (tick - self._origin[1])) <= 1, "latch-clock")
        self._last = wall, tick
        return wall, tick

    def _deadline(self, deadline):
        check(os.getpid() == self._pid and self._directory is not None, "latch-owner")
        check(type(deadline) in (float, int) and 0 <= deadline < math.inf, "latch-deadline")
        return min(deadline, self._origin[1] + (self._finish - self._origin[0]).total_seconds())

    def launch(self, unit, *, deadline):
        """Bind one still-held unit and seal its identity, without granting writes."""
        limit = self._deadline(deadline)
        check(isinstance(unit, str) and unit in self._units, "latch-unit")
        check(not self._stopping.is_set() and self._lock.acquire(blocking=False), "latch-admission")
        try:
            wall, tick = self._sample()
            check(not self._stopping.is_set() and self._stop is None and unit not in self._used
                  and self._start <= wall < self._finish
                  and tick < limit and tick >= self._origin[1] + (self._start - self._origin[0]).total_seconds(),
                  "latch-admission")
            limit = min(limit, tick + self._limit.total_seconds())
            self._used.add(unit)
            self._uncertain = True
            try:
                data = {"version": 1, **self._bind, "unit": unit, "cgroup": self._units[unit]}
                _commit(self._directory, f"{unit}.intent.json", {**data, "admitted_at": wall_text(wall)})
                wall, tick = self._sample()
                check(wall < self._finish and tick < limit, "latch-launch-deadline")
                observation_start = wall
                binding = self._launchers[unit](limit)
                wall, tick = self._sample()
                check(isinstance(binding, ServiceBinding)
                      and (binding.unit, binding.cgroup, binding.boot_id) == (unit, data["cgroup"], data["boot_id"])
                      and P2.uuid_is_canonical(binding.invocation_id) and binding.invocation_id not in self._invocations
                      and type(binding.kernel_id) is int and 0 < binding.kernel_id < 2**64
                      and binding.kernel_id not in self._objects
                      and type(binding.pid) is int and 1 < binding.pid < 2**31
                      and type(binding.start_ticks) is int and 0 < binding.start_ticks < 2**64
                      and type(binding.worker_uid) is int and 0 < binding.worker_uid < 2**32 - 1
                      and type(binding.socket_cookie) is int and 0 < binding.socket_cookie < 2**64
                      and observation_start <= time_utc(binding.at) <= wall
                      and tick < limit and wall < self._finish, "latch-launch-result")
                _commit(self._directory, f"{unit}.started.json", {
                    **data, "invocation_id": binding.invocation_id, "kernel_id": binding.kernel_id,
                    "main_process": f"{binding.pid}:{binding.start_ticks}", "bound_at": binding.at,
                    "worker_uid": binding.worker_uid, "socket_cookie": binding.socket_cookie, "confirmed_at": wall_text(wall),
                })
                wall, tick = self._sample()
                check(wall < self._finish and tick < limit, "latch-launch-deadline")
                self._invocations.add(binding.invocation_id)
                self._objects.add(binding.kernel_id)
                self._bound[unit] = binding, limit
                self._uncertain = False
                return binding.invocation_id
            finally:
                if self._uncertain:
                    self._stopping.set()
        finally:
            self._lock.release()

    def arm_stop(self, unit, peer, *, receive_by, stop_by, fence_epoch, watchdog):
        """Verify manager fallback and own the distinct stop socket before release."""
        check(all(type(t) in (int, float) and 0 < t < math.inf for t in (receive_by, stop_by))
              and stop_by == self._deadline(stop_by) and isinstance(unit, str), "latch-stop-window")
        check(not self._stopping.is_set() and self._lock.acquire(blocking=False), "latch-stop-admission")
        try:
            check(not self._stopping.is_set() and self._stop is None and not self._release_attempts
                  and self._used == {unit} and unit in self._bound, "latch-stop-admission")
            binding, launched_until = self._bound[unit]
            bind_by = min(receive_by, launched_until)
            manager_guard = verify_watchdog(binding, watchdog, self._bind["supervisor_invocation_id"],
                                            receive_by=receive_by, stop_by=stop_by, deadline=bind_by)
            monitor = StopMonitor(peer, binding, run_id=self._bind["run_id"], plan_sha256=self._bind["plan_sha256"],
                                  bind_by=bind_by, receive_by=receive_by, stop_by=stop_by,
                                  fence_epoch=fence_epoch, close_admission=self.close_admission)
            self._stop = unit, monitor
            self._watchdog = watchdog, manager_guard, stop_by
            try:
                _commit(self._directory, f"{unit}.stop-armed.json", {
                    "version": 1, **self._bind, "unit": unit, "invocation_id": binding.invocation_id,
                    "stop_socket_cookie": monitor.socket_cookie, "fence_epoch": fence_epoch,
                    "receive_by_monotonic": receive_by, "stop_by_monotonic": stop_by,
                    "systemd_watchdog": manager_guard,
                })
            except BaseException:
                self._stopping.set()
                raise
            return monitor
        finally:
            self._lock.release()

    def release(self, unit, peer, *, deadline, calibration_only=False):
        """Queue one release; only the credential-free calibration may omit the stop monitor."""
        limit = self._deadline(deadline)
        check(isinstance(unit, str) and unit in self._units and type(calibration_only) is bool, "latch-unit")
        check(not self._stopping.is_set() and self._lock.acquire(blocking=False), "latch-release-admission")
        try:
            wall, tick = self._sample()
            check(not self._stopping.is_set() and unit in self._bound and unit not in self._release_attempts
                  and (self._stop is None or self._stop[0] == unit), "latch-release-admission")
            check((self._stop is None) == calibration_only, "latch-release-stop-monitor")
            binding, launch_limit = self._bound[unit]
            limit = min(limit, launch_limit)
            if self._stop is not None:
                limit = min(limit, self._stop[1].receive_by)
            check(self._start <= wall < self._finish and tick < limit, "latch-release-deadline")
            self._release_attempts.add(unit)
            self._uncertain = True
            try:
                details = {"version": 1, **self._bind, "unit": unit, "invocation_id": binding.invocation_id,
                           "socket_cookie": binding.socket_cookie}
                _commit(self._directory, f"{unit}.release-intent.json", {**details, "intended_at": wall_text(wall)})
                check(peer.family == socket.AF_UNIX and peer.type == socket.SOCK_SEQPACKET, "latch-release-socket")
                fresh = bind_activating_peer(peer, boot_id=binding.boot_id, unit=unit, cgroup=binding.cgroup,
                                            worker_uid=binding.worker_uid, deadline=limit)
                if self._stop is not None:
                    watchdog, original, stop_by = self._watchdog
                    check(verify_watchdog(binding, watchdog, self._bind["supervisor_invocation_id"],
                                          receive_by=self._stop[1].receive_by, stop_by=stop_by, deadline=limit)
                          == original, "latch-watchdog-changed")
                now, tick = self._sample()
                check(replace(fresh, at=binding.at) == binding
                      and wall <= time_utc(fresh.at) <= now, "latch-release-binding")
                frame = release_frame(run_id=self._bind["run_id"], plan_sha256=self._bind["plan_sha256"],
                                      invocation_id=binding.invocation_id, deadline=limit)
                check(not self._stopping.is_set() and now < self._finish and self._mono() < limit,
                      "latch-release-deadline")
                # The close record cannot be committed while an admitted send is in flight.
                check(peer.send(frame, socket.MSG_DONTWAIT) == len(frame), "latch-release-send")
                now, tick = self._sample()
                check(now < self._finish and tick < limit, "latch-release-deadline")
                _commit(self._directory, f"{unit}.release-queued.json", {**details, "queued_at": wall_text(now)})
                now, tick = self._sample()
                check(now < self._finish and tick < limit, "latch-release-deadline")
                if self._stop is not None:
                    self._stop[1].mark_released()
                    if self._channel_cookies:
                        self._channel_release_ns = _cutoff_ns(limit)
                self._uncertain = False
            finally:
                if self._uncertain:
                    self._stopping.set()
        finally:
            self._lock.release()

    def bind_writer_credential_socket(self, binding, socket_cookie, *, bind_by, wait_until):
        """Claim the single writer credential socket while the original service is held."""
        self._bind_channel("writer", binding, socket_cookie, bind_by=bind_by, wait_until=wait_until)

    def bind_blob_reader_credential_socket(self, binding, socket_cookie, *, bind_by, wait_until):
        """Claim the distinct read-only Blob socket for the original service."""
        self._bind_channel("blob-reader", binding, socket_cookie, bind_by=bind_by, wait_until=wait_until)

    def bind_task_socket(self, binding, socket_cookie, *, bind_by, wait_until):
        """Claim a distinct task confirmation socket before protected release."""
        self._bind_channel("tasks", binding, socket_cookie, bind_by=bind_by, wait_until=wait_until)

    def _bind_channel(self, channel, binding, socket_cookie, *, bind_by, wait_until):
        reason = "latch-task-gate" if channel == "tasks" else "latch-credential"
        limit = self._deadline(bind_by)
        check(isinstance(binding, ServiceBinding) and isinstance(binding.unit, str)
              and binding.unit in self._credential_units and type(socket_cookie) is int
              and 0 < socket_cookie < 2**64 and type(wait_until) in (float, int), reason + "-scope")
        check(not self._stopping.is_set() and self._lock.acquire(blocking=False), reason + "-bind")
        try:
            wall, tick = self._sample()
            check(not self._stopping.is_set() and channel not in self._channel_cookies
                  and (channel != "blob-reader" or "writer" in self._channel_cookies)
                  and not self._release_attempts and self._stop is not None and self._stop[0] == binding.unit
                  and self._bound[binding.unit][0] == binding
                  and socket_cookie not in (binding.socket_cookie, self._stop[1].socket_cookie)
                  and socket_cookie not in self._channel_cookies.values()
                  and self._start <= wall < self._finish and tick < limit < wait_until <= self._stop[1].receive_by,
                  reason + "-bind")
            self._channel_cookies[channel] = socket_cookie
        finally:
            self._lock.release()

    def admit_writer_credential(self, binding, *, socket_cookie, run_id, plan_sha256, deadline):
        return self._admit_channel("writer", binding, socket_cookie, run_id, plan_sha256, deadline)

    def admit_blob_reader_credential(self, binding, *, socket_cookie, run_id, plan_sha256, deadline):
        return self._admit_channel("blob-reader", binding, socket_cookie, run_id, plan_sha256, deadline)

    def admit_task_confirmation(self, binding, *, socket_cookie, run_id, plan_sha256, deadline, request_ns):
        """Bind both the local operation deadline and the worker's wire lease."""
        check(type(request_ns) is int and 0 < request_ns < 2**64, "latch-task-gate-scope")
        return self._admit_channel("tasks", binding, socket_cookie, run_id, plan_sha256, deadline, request_ns)

    @contextmanager
    def _admit_channel(self, channel, binding, socket_cookie, run_id, plan_sha256, deadline, request_ns=None):
        """Serialize a short admitted send with closure, not provider or observation I/O."""
        reason = "latch-task-gate" if channel == "tasks" else "latch-credential"
        limit = self._deadline(deadline)
        check(isinstance(binding, ServiceBinding) and isinstance(binding.unit, str)
              and binding.unit in self._credential_units
              and type(socket_cookie) is int and 0 < socket_cookie < 2**64
              and (run_id, plan_sha256) == (self._bind["run_id"], self._bind["plan_sha256"])
              and 0 < deadline == limit, reason + "-scope")
        # Compare with the exact nanosecond cutoff sent to the worker.
        numerator, denominator = deadline.as_integer_ratio()
        check(not self._stopping.is_set() and self._lock.acquire(timeout=max(0, limit - self._mono())),
              reason + "-admission")
        try:
            wall, tick = self._sample()
            check(not self._stopping.is_set() and not self._uncertain and self._stop is not None
                  and self._stop[0] == binding.unit and self._bound[binding.unit][0] == binding
                  and socket_cookie == self._channel_cookies.get(channel)
                  and numerator * 10**9 <= self._channel_release_ns * denominator
                  and (request_ns is None or numerator * 10**9 <= request_ns * denominator
                       and request_ns <= self._channel_release_ns)
                  and self._start <= wall < self._finish
                  and tick < limit, reason + "-admission")
            try:
                yield
                wall, tick = self._sample()
                check(wall < self._finish and tick < limit, reason + "-deadline")
            except BaseException:
                self._uncertain = True
                self._stopping.set()
                raise
        finally:
            self._lock.release()

    def close_admission(self, *, fence_epoch, guest_head_sha256, aborted, deadline):
        """Stop launches and seal closure without claiming that writers drained."""
        limit = self._deadline(deadline)
        check(P2.uuid_is_canonical(fence_epoch) and type(aborted) is bool
              and isinstance(guest_head_sha256, str) and len(guest_head_sha256) == 64
              and all(c in "0123456789abcdef" for c in guest_head_sha256)
              and guest_head_sha256 != "0" * 64, "latch-close-binding")
        check(self._close_once.acquire(blocking=False), "latch-close-spent")
        self._stopping.set()
        # A concurrent factory may already have admitted work. New requests
        # fail immediately while closure waits for that factory, not its child.
        check(self._lock.acquire(timeout=max(0, limit - self._mono())), "latch-close-timeout")
        try:
            check(self._directory is not None, "latch-owner")
            wall, tick = self._sample()
            record = {"version": 1, **self._bind, "fence_epoch": fence_epoch,
                      "guest_head_sha256": guest_head_sha256, "closed_at": wall_text(wall),
                      "status": ("closed-aborted" if aborted or self._uncertain or tick >= limit
                                 or not self._start <= wall < self._finish else "closed-admission-only")}
            _commit(self._directory, "closed.json", record)
            wall, tick = self._sample()
            check(wall < self._finish and tick < limit, "latch-close-deadline")
            return {**record, "confirmed_at": wall_text(wall)}
        finally:
            self._lock.release()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, error, _traceback):
        check(os.getpid() == self._pid, "latch-owner")
        self._stopping.set()
        try:
            if self._stop is not None:
                try:
                    self._stop[1].finish_on_exit()
                except Exception as stop_error:
                    if exc_type is None:
                        raise
                    if error is not stop_error:
                        error.add_note("The stop monitor did not confirm a queued stop on supervisor exit.")
        finally:
            with self._lock:
                os.close(self._directory)
                self._directory = None
