"""Own one private tracefs instance and seal its stopped snapshot, not continuity."""

from contextlib import contextmanager, ExitStack
from datetime import timedelta
import errno
import math
import os
import stat
import sys
from threading import get_ident
import time

from process_fence import _pinned, _scope
from tracefs_snapshot import (
    AZURE_LINUX_7_FORK, _CONTROLS, _MAX_RAW, _PAGE_SIZE, _controls, _entries, _event_types, _events, decode_snapshot,
)
from watch import P2, check, decode, evidence_directory, time_utc, utc_now, wall_text


_DIR = os.O_DIRECTORY | os.O_NOFOLLOW
_TRACEFS = "/sys/kernel/tracing"
_ONLINE = "/sys/devices/system/cpu/online"
_BOOT = "/proc/sys/kernel/random/boot_id"
_ANCHOR_NS = 2_000_000
_BUFFER_KB = 16


def _read(path, maximum, *, fd=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), "rb") as source:
        raw = source.read(maximum + 1)
    check(len(raw) <= maximum, "trace-capture-input-size")
    return raw


def _write(fd, name, value):
    control = os.open(name, os.O_WRONLY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        check(os.write(control, value) == len(value), "trace-capture-control-write")
    finally:
        os.close(control)


def _seal(fd, name, raw):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, 0o400, dir_fd=fd), "wb") as target:
        target.write(raw)
        target.flush()
        os.fsync(target.fileno())
    os.fsync(fd)


def _anchor():
    before = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    wall = utc_now()
    after = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    check(0 < before <= after and after - before <= _ANCHOR_NS, "trace-capture-clock-sample")
    return {"boot_before_ns": before, "at": wall_text(wall), "boot_after_ns": after}


def _deadline(value):
    check(type(value) in (float, int) and 0 < value < math.inf and time.monotonic() < value,
          "trace-capture-deadline")


def _read_pages(fd, path, budget, deadline):
    source = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
    result = bytearray()
    try:
        while True:
            _deadline(deadline)
            try:
                page = os.read(source, _PAGE_SIZE)
            except OSError as error:
                if error.errno == errno.EAGAIN:
                    break
                raise
            if not page:
                break
            check(len(page) == _PAGE_SIZE and len(result) + len(page) <= budget, "trace-capture-raw-size")
            result.extend(page)
    finally:
        os.close(source)
    return bytes(result)


def _trace_mount(raw):
    exact = []
    for line in raw.splitlines():
        left, sep, right = line.partition(b" - ")
        fields = left.split()
        if len(fields) >= 5 and fields[4] == _TRACEFS.encode("ascii"):
            exact.append(bool(sep and fields[3] == b"/" and right.split()[:1] == [b"tracefs"]))
    check(exact == [True], "trace-capture-mount")


def _private_tracefs(fd):
    info = os.fstat(fd)
    check(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700, "trace-capture-mount-permissions")


class _Capture:
    def __init__(self, fd, evidence, identity, start, finish, online, include_forks=False, *, profile=None):
        self._fd, self._evidence, self._identity = fd, evidence, identity
        self._start, self._finish, self._online = start, finish, online
        self._owner = (os.getpid(), get_ident())
        self._spent = False
        self._include_forks = include_forks
        self._abi_profile = profile
        self._event_paths = {name: f"events/{group}/{name}/" for name, group in _events(include_forks).items()}

    def _layout(self):
        layout = {name: _read("events/" + name, 512, fd=self._fd) for name in ("header_page", "header_event")}
        formats = {event: _read(prefix + "format", 2048, fd=self._fd) for event, prefix in self._event_paths.items()}
        return layout, formats

    def _profile(self, running):
        result = {name: _read(name, 256, fd=self._fd) for name in _CONTROLS}
        check(result["tracing_on"] == (b"1\n" if running else b"0\n")
              and result["timestamp_mode"] == b"[delta] absolute\n", "trace-capture-mode")
        # Reuse the stopped snapshot validator for the rest of the profile.
        cpus, _ = _controls({**result, "tracing_on": b"0\n"}, self._online, self._include_forks)
        for name in ("set_event_pid", "set_event_notrace_pid"):
            check(_read(name, 256, fd=self._fd) in (b"", b"no pid\n"), "trace-capture-pid-filter")
        for prefix in self._event_paths.values():
            trigger = _read(prefix + "trigger", 1024, fd=self._fd)
            check(_read(prefix + "filter", 1024, fd=self._fd) == b"none\n"
                  and trigger.startswith(b"# Available triggers:")
                  and all(line.startswith(b"#") for line in trigger.splitlines()), "trace-capture-event-filter")
        check(_read(_ONLINE, 256) == self._online, "trace-capture-cpu-change")
        return result, cpus

    def arm(self):
        _write(self._fd, "tracing_on", b"0\n")
        _write(self._fd, "current_tracer", b"nop\n")
        _write(self._fd, "trace_clock", b"boot\n")
        _write(self._fd, "buffer_size_kb", f"{_BUFFER_KB}\n".encode("ascii"))
        _write(self._fd, "buffer_percent", b"0\n")
        for prefix in self._event_paths.values():
            _write(self._fd, prefix + "enable", b"1\n")
        self._controls, self._cpus = self._profile(False)
        if self._abi_profile is not None:
            layout, formats = self._layout()
            _event_types(**layout, event_formats=formats, include_forks=True, dynamic_fork=True)
            self._armed_layout = layout, formats
        check(all(_entries(_read(f"per_cpu/cpu{cpu}/stats", 512, fd=self._fd)) == 0
                  for cpu in self._cpus), "trace-capture-initial-buffer")
        _seal(self._evidence, "armed.json", P2.json_bytes(self._identity))
        before = _anchor()
        check(time_utc(before["at"]) < self._start, "trace-capture-start-window")
        _write(self._fd, "tracing_on", b"1\n")
        after = _anchor()
        check(time_utc(after["at"]) < self._start and before["boot_after_ns"] <= after["boot_before_ns"]
              and _read("tracing_on", 8, fd=self._fd) == b"1\n", "trace-capture-start-window")
        self._started = {"before": before, "after": after}
        _seal(self._evidence, "started.json", P2.json_bytes({**self._identity, "enabled": self._started}))
        check(utc_now() < self._start, "trace-capture-start-window")

    def finish(self, *, deadline):
        """Stop once and seal originals, decoder output, and edge-clock brackets."""
        check(self._owner == (os.getpid(), get_ident()) and not self._spent, "trace-capture-owner")
        self._spent = True
        _deadline(deadline)
        running, cpus = self._profile(True)
        check(cpus == self._cpus and all(running[name] == self._controls[name] for name in _CONTROLS
                                        if name != "tracing_on"), "trace-capture-changed")
        check(_read(_BOOT, 37) == self._identity["boot_id"].encode("ascii") + b"\n", "trace-capture-boot")
        before = _anchor()
        _write(self._fd, "tracing_on", b"0\n")
        after = _anchor()
        _deadline(deadline)
        started = self._started["after"]
        wall_elapsed = (time_utc(before["at"]) - time_utc(started["at"])) // timedelta(microseconds=1) * 1000
        check(self._start <= time_utc(before["at"]) <= time_utc(after["at"]) < self._finish
              and started["boot_after_ns"] <= before["boot_before_ns"] <= before["boot_after_ns"]
              <= after["boot_before_ns"], "trace-capture-end-window")
        check(before["boot_before_ns"] - started["boot_after_ns"] - _ANCHOR_NS <= wall_elapsed
              <= before["boot_after_ns"] - started["boot_before_ns"] + _ANCHOR_NS, "trace-capture-clock-drift")
        controls, cpus = self._profile(False)
        check(controls == self._controls and cpus == self._cpus, "trace-capture-changed")
        layout, formats = self._layout()
        if self._abi_profile is not None:
            check((layout, formats) == self._armed_layout, "trace-capture-abi-changed")
        disabled = {"before": before, "after": after}
        _seal(self._evidence, "stopped.json", P2.json_bytes({**self._identity, "disabled": disabled}))

        pages = {}
        meta = {}

        def preserve(name, raw):
            _deadline(deadline)
            _seal(self._evidence, name, raw)
            meta[name] = P2.digest(raw)
            return raw

        for name, value in controls.items():
            preserve(name, value)
        preserve("cpu-online", self._online)
        for name, value in layout.items():
            preserve(name, value)
        for event, value in formats.items():
            preserve(event + ".format", value)
        stats = {cpu: preserve(f"cpu-{cpu}.stats", _read(f"per_cpu/cpu{cpu}/stats", 512, fd=self._fd))
                 for cpu in cpus}
        budget = _MAX_RAW
        for cpu in cpus:
            raw = _read_pages(self._fd, f"per_cpu/cpu{cpu}/trace_pipe_raw", budget, deadline)
            pages[cpu] = preserve(f"cpu-{cpu}.raw", raw)
            budget -= len(raw)
        stream = decode_snapshot(controls=controls, online_cpus=self._online, **layout, event_formats=formats,
                                 per_cpu_stats=stats, per_cpu_raw=pages, include_forks=self._include_forks,
                                 profile=self._abi_profile)
        check(all(self._started["before"]["boot_before_ns"] <= row["boot_ns"] <= after["boot_after_ns"]
                  for row in decode(stream)), "trace-capture-event-window")
        preserve("stream.json", stream)
        manifest = {**self._identity, "status": "trace-snapshot-decoded", "enabled": self._started,
                    "disabled": disabled, "files": meta}
        _deadline(deadline)
        _seal(self._evidence, "snapshot.json", P2.json_bytes(manifest))
        _deadline(deadline)
        return manifest


@contextmanager
def capture_trace(parent, scope_raw, scope_sha256, *, host_id, capture_id, include_forks=False, profile=None):
    """Run on a reviewed dedicated Linux host in its initial namespaces.

    A trusted, independently controlled supervisor must exclude other
    privileged access to tracing, the host clock and CPU state. Edge
    samples are observations, not an attestation of continuous UTC
    correlation or uninterrupted coverage. Optional fork tracing is host-wide,
    including unrelated tasks: use only on an isolated synthetic host. This
    does not start or stop EDI or establish child or process coverage.
    The nondefault Azure Linux 7.0 profile requires the exact reviewed
    runtime and include_forks=True. The caller must attest the image/build.
    """
    scope = _pinned(scope_raw, scope_sha256, "scope")
    start, finish, _, _ = _scope(scope)
    check(isinstance(host_id, str) and host_id in scope["hosts"] and P2.uuid_is_canonical(capture_id),
          "trace-capture-scope")
    boot = scope["hosts"][host_id]["boot_id"]
    check(sys.platform == "linux" and os.geteuid() == 0 and sys.byteorder == "little"
          and sys.maxsize == (1 << 63) - 1 and os.sysconf("SC_PAGE_SIZE") == _PAGE_SIZE,
          "trace-capture-linux")
    runtime = os.uname()
    check(profile is None or (type(profile) is str and profile == AZURE_LINUX_7_FORK and include_forks is True
                              and runtime.machine == "x86_64" and runtime.release == "7.0.0-1020-azure"),
          "trace-capture-abi-profile")
    check(utc_now() < start and _read(_BOOT, 37) == boot.encode("ascii") + b"\n", "trace-capture-boot-or-window")
    _trace_mount(_read("/proc/self/mountinfo", 512 * 1024))
    name = "p3-edi-" + capture_id
    identity = {"version": 1, "scope_sha256": scope_sha256, "run_id": scope["run_id"], "host_id": host_id,
                "boot_id": boot, "capture_id": capture_id, "kernel_release": runtime.release}
    if include_forks is not False:
        check(include_forks is True, "trace-profile")
        identity["include_forks"] = True
    if profile is not None:
        identity["abi_profile"] = profile
    with ExitStack() as stack:
        root = os.open(_TRACEFS, _DIR)
        stack.callback(os.close, root)
        _private_tracefs(root)
        instances = os.open("instances", _DIR, dir_fd=root)
        stack.callback(os.close, instances)
        state = stack.enter_context(evidence_directory(parent))
        os.mkdir(capture_id, mode=0o700, dir_fd=state)
        os.fsync(state)
        evidence = os.open(capture_id, _DIR, dir_fd=state)
        stack.callback(os.close, evidence)
        os.mkdir(name, dir_fd=instances)
        stack.callback(os.rmdir, name, dir_fd=instances)
        fd = os.open(name, _DIR, dir_fd=instances)
        stack.callback(os.close, fd)
        stack.callback(_write, fd, "tracing_on", b"0\n")
        capture = _Capture(fd, evidence, identity, start, finish, _read(_ONLINE, 256), include_forks, profile=profile)
        capture.arm()
        try:
            yield capture
        finally:
            capture._spent = True
