#!/usr/bin/python3 -I
"""Export only the committed records of four synthetic tracefs events."""

import base64
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import struct
import sys
import tempfile
import zlib


_EVENTS = {"cgroup_mkdir": "cgroup", "cgroup_rmdir": "cgroup", "sched_process_fork": "sched"}
_CONTROLS = ("current_tracer", "set_event", "timestamp_mode", "trace_clock", "tracing_cpumask", "tracing_on")
_NAMES = (b"edi-a", b"edi-probe-long")
_LIBC = ctypes.CDLL(None, use_errno=True)


class ProbeError(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise ProbeError(reason)


def read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "read-limit")
    return raw


def write(path, text):
    with path.open("w", encoding="ascii") as stream:
        stream.write(text + "\n")


def mount_tracefs(path):
    require(_LIBC.unshare(0x00020000) == 0  # CLONE_NEWNS
            and _LIBC.mount(None, b"/", None, (1 << 14) | (1 << 18), None) == 0
            and _LIBC.mount(b"tracefs", os.fsencode(path), b"tracefs", 2 | 4 | 8, None) == 0, "private-mount")


def cgroup_id(path):
    class Handle(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint), ("kind", ctypes.c_int), ("value", ctypes.c_uint64)]

    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        handle, mount_id = Handle(size=8), ctypes.c_int()
        require(_LIBC.name_to_handle_at(fd, b"", ctypes.byref(handle), ctypes.byref(mount_id), 0x1000) == 0
                and handle.size == 8 and handle.kind == 0xFE and handle.value > 0, "cgroup-handle")
        return handle.value
    finally:
        os.close(fd)


def event_ids(formats):
    ids = {}
    for event, value in formats.items():
        match = re.match(rb"name: " + event.encode("ascii") + rb"\nID: ([1-9][0-9]{0,4})\nformat:\n", value)
        require(match is not None and 0 < int(match[1]) <= 65535 and int(match[1]) not in ids, "event-format")
        require(all(byte in (9, 10) or 32 <= byte <= 126 for byte in value), "event-format")
        ids[int(match[1])] = event
    return ids


def sanitize(page, ids, parent, children, ident, target):
    """Keep ring headers and known synthetic bytes; zero kernel alignment bytes."""
    _, commit = struct.unpack_from("<QQ", page)
    require(0 < commit <= 4080 and commit % 4 == 0, "page-commit")
    result = bytearray(page[:16 + commit])
    cursor, seen = 16, []
    while cursor < len(result):
        kind = struct.unpack_from("<I", result, cursor)[0] & 31
        cursor += 4
        if kind in (30, 31):
            require(cursor + 4 < len(result), "time-record")
            cursor += 4
            continue
        require(kind != 29, "padding-record")
        if kind == 0:
            require(cursor + 4 < len(result), "record-length")
            size = struct.unpack_from("<I", result, cursor)[0] - 4
            cursor += 4
        else:
            size = kind * 4
        end = cursor + size
        require(24 <= size and size % 4 == 0 and end <= len(result), "record-length")
        payload = memoryview(result)[cursor:end]
        event = ids.get(struct.unpack_from("<H", payload)[0])
        require(event and struct.unpack_from("<i", payload, 4)[0] == parent, "unexpected-event")
        if event == "sched_process_fork":
            parent_loc, parent_pid, child_loc, child = struct.unpack_from("<IiIi", payload, 8)
            name = children.get(child, b"")
            require(parent_pid == parent and name, "fork-identity")
            name += b"\0"
            used = 24 + 2 * len(name)
            require(parent_loc == (len(name) << 16 | 24)
                    and child_loc == (len(name) << 16 | (24 + len(name)))
                    and used <= size and payload[24:used] == name * 2, "fork-payload")
            seen.append((event, child))
        else:
            require(size >= 28, "cgroup-payload")
            root, level, kernel_id, loc = struct.unpack_from("<iiQI", payload, 8)
            used = 28 + len(target)
            require(root == 0 and level == 1 and kernel_id == ident and loc == (len(target) << 16 | 28)
                    and used <= size and payload[28:used] == target, "cgroup-payload")
            seen.append((event, ident))
        payload[used:] = b"\0" * (size - used)
        cursor = end
    return bytes(result), seen


def pages(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        for _ in range(3):
            try:
                page = os.read(fd, 4096)
            except OSError as exc:
                if exc.errno == errno.EAGAIN:
                    return
                raise
            if not page:
                return
            require(len(page) == 4096, "page-size")
            yield page
        raise ProbeError("page-limit")
    finally:
        os.close(fd)


def observe(instance, run):
    parent = os.getpid()
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    online_path = Path("/sys/devices/system/cpu/online")
    online = read(online_path, 256)
    require(re.fullmatch(rb"[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*\n", online), "cpu-layout")
    cpus = []
    for part in online.split(b","):
        first, _, last = part.strip().partition(b"-")
        start, end = int(first), int(last or first)
        require(0 <= start <= end < 32, "cpu-limit")
        cpus.extend(range(start, end + 1))
    require(cpu in cpus, "cpu-layout")
    write(instance / "tracing_on", "0")
    write(instance / "current_tracer", "nop")
    write(instance / "trace_clock", "boot")
    write(instance / "buffer_size_kb", "16")
    write(instance / "buffer_percent", "0")
    paths = {event: instance / "events" / group / event for event, group in _EVENTS.items()}
    formats = {event: read(path / "format", 2048) for event, path in paths.items()}
    ids = event_ids(formats)
    for path in paths.values():
        write(path / "filter", f"common_pid == {parent}")
        trigger = read(path / "trigger", 1024)
        require(read(path / "filter", 256) == f"common_pid == {parent}\n".encode("ascii")
                and trigger.startswith(b"# Available triggers:")
                and all(line.startswith(b"#") for line in trigger.splitlines()), "event-filter")
        write(path / "enable", "1")
    cpu_paths = {i: instance / "per_cpu" / f"cpu{i}" for i in cpus}
    require(all(read(path / "stats", 512).startswith(b"entries: 0\n") for path in cpu_paths.values()), "not-empty")
    target = Path("/sys/fs/cgroup") / ("edi-abi-" + run)
    require(read(Path("/sys/fs/cgroup/cgroup.controllers"), 256), "cgroup-v2")
    children = {}
    write(instance / "tracing_on", "1")
    try:
        target.mkdir(mode=0o700)
        try:
            ident = cgroup_id(target)
            for name in _NAMES:
                require(_LIBC.prctl(15, ctypes.c_char_p(name), 0, 0, 0) == 0, "comm")
                child = os.fork()
                if child == 0:
                    os._exit(0)
                require(os.waitpid(child, 0) == (child, 0) and child not in children, "waitpid")
                children[child] = name
        finally:
            target.rmdir()
    finally:
        write(instance / "tracing_on", "0")
    require(read(online_path, 256) == online, "cpu-change")
    stats = {i: read(path / "stats", 512).decode("ascii") for i, path in cpu_paths.items()}
    exported, seen = {}, []
    for page in pages(cpu_paths[cpu] / "trace_pipe_raw"):
        prefix, rows = sanitize(page, ids, parent, children, ident, b"/" + target.name.encode("ascii") + b"\0")
        exported.setdefault(cpu, []).append(prefix.hex())
        seen.extend(rows)
    require(seen == [("cgroup_mkdir", ident), *(("sched_process_fork", child) for child in children),
                     ("cgroup_rmdir", ident)], "synthetic-inventory")
    return {
        "schema": 1, "run_id": run, "kernel": os.uname().release, "machine": os.uname().machine,
        "producer": {"pid": parent, "children": list(children), "cgroup_id": ident, "cpu": cpu},
        "online_cpus": online.decode("ascii"), "per_cpu_stats": stats, "pages": exported,
        "controls": {name: read(instance / name, 256).decode("ascii") for name in _CONTROLS},
        "event_formats": {event: raw.decode("ascii") for event, raw in formats.items()},
        **{name: read(instance / "events" / name, 512).decode("ascii") for name in ("header_page", "header_event")},
    }


def capture(run):
    require(sys.platform == "linux" and os.geteuid() == 0 and os.uname().machine == "x86_64"
            and os.sysconf("SC_PAGE_SIZE") == 4096 and sys.byteorder == "little", "platform")
    with tempfile.TemporaryDirectory(prefix="edi-abi-", dir="/run") as temp:
        mount_tracefs(temp)
        try:
            instance = Path(temp) / "instances" / "edi-abi"
            instance.mkdir()
            try:
                return observe(instance, run)
            finally:
                instance.rmdir()
        finally:
            require(_LIBC.umount2(os.fsencode(temp), 0) == 0, "unmount")


def publish(text):
    with open("/dev/ttyS0", "w", encoding="ascii") as serial:
        serial.write("\n" + text)


def main():
    signal.alarm(30)
    run = "invalid"
    try:
        raw = base64.b64decode("__P3_RUNTIME_RUN_ID_B64__", validate=True)
        require(re.fullmatch(rb"p3-runtime-[0-9]{8}t[0-9]{4}z", raw), "run-id")
        run = raw.decode("ascii")
        result = json.dumps(capture(run), sort_keys=True, separators=(",", ":")).encode("ascii")
        require(len(result) <= 16384, "result-size")
        packed = base64.b64encode(zlib.compress(result)).decode("ascii")
        chunks = [packed[i:i + 640] for i in range(0, len(packed), 640)]
        require(0 < len(chunks) <= 6, "wire-size")
    except ProbeError as exc:
        publish(f"P3_EDI_TRACE_ERROR {run} {exc}\n")
        return 1
    except (OSError, ValueError, UnicodeError, struct.error):
        publish(f"P3_EDI_TRACE_ERROR {run} io-or-layout\n")
        return 1
    digest = hashlib.sha256(result).hexdigest()
    publish("".join(
        f"P3_EDI_TRACE {run} {i}/{len(chunks)} {digest} {chunk}\n" for i, chunk in enumerate(chunks, 1)
    ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
