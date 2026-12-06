"""Decode an offline, stopped tracefs export; never open files or operate tracing.

Upstream Linux v6.12 (adc218676eef25575469234709c2d87185ca223a) is the
reference ABI: little-endian 64-bit, 4 KiB ring sub-buffers. Its `trace`
printer renders `boot` timestamps to six fractional digits and inserts raw
paths without escaping. No textual event format is accepted.
An explicit Azure Linux 7.0 profile decodes dynamic fork names on the same
ring ABI. It is not selected by the live capture path.
"""

import re
import struct

from watch import MAX_INPUT, P2, Rejected, check


_EVENTS = {"cgroup_mkdir": "cgroup", "cgroup_rmdir": "cgroup"}
_FORK = "sched_process_fork"
AZURE_LINUX_7_FORK = "azure-linux-7.0-fork"
_CONTROLS = ("current_tracer", "set_event", "timestamp_mode", "trace_clock", "tracing_cpumask", "tracing_on")
_MAX_CPUS = 32
_CPU_ID_LIMIT = 256
_PAGE_SIZE = 4096
_PAGE_HEADER = 16
_MAX_RAW = 512 * 1024
_MAX_EVENTS = 512
_MAX_BOOT_NS = (1 << 59) - 1
_PATH = re.compile(rb"(?:/[A-Za-z0-9_][A-Za-z0-9_.@-]{0,254})+")
_CLOCK = re.compile(rb"(?:[a-z0-9_-]+ )*\[boot\](?: [a-z0-9_-]+)*\n")
_CPU_LIST = re.compile(rb"[0-9]{1,3}(?:-[0-9]{1,3})?(?:,[0-9]{1,3}(?:-[0-9]{1,3})?)*\n")
_CPU_MASK = re.compile(rb"[0-9a-f]{1,8}(?:,[0-9a-f]{8}){0,7}\n")
_HEADER_PAGE = re.compile(
    rb"\tfield: u64 timestamp;\toffset:0;\tsize:8;\tsigned:0;\n"
    rb"\tfield: local_t commit;\toffset:8;\tsize:8;\tsigned:1;\n"
    rb"\tfield: int overwrite;\toffset:8;\tsize:1;\tsigned:1;\n"
    rb"\tfield: char data;\toffset:16;\tsize:4080;\tsigned:([01]);\n"
)
_HEADER_EVENT = (
    b"# compressed entry header\n"
    b"\ttype_len    :    5 bits\n\ttime_delta  :   27 bits\n\tarray       :   32 bits\n\n"
    b"\tpadding     : type == 29\n\ttime_extend : type == 30\n\ttime_stamp : type == 31\n"
    b"\tdata max type_len  == 28\n"
)
_EVENT_HEAD = (
    rb"name: ([a-z_]+)\nID: ([1-9][0-9]{0,4})\nformat:\n"
    rb"\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n"
    rb"\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n"
    rb"\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;\n"
    rb"\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\n"
)
_CGROUP_FORMAT = re.compile(
    _EVENT_HEAD +
    rb"\tfield:int root;\toffset:8;\tsize:4;\tsigned:1;\n"
    rb"\tfield:int level;\toffset:12;\tsize:4;\tsigned:1;\n"
    rb"\tfield:u64 id;\toffset:16;\tsize:8;\tsigned:0;\n"
    rb"\tfield:__data_loc char\[\] path;\toffset:24;\tsize:4;\tsigned:([01]);\n\n"
    rb"print fmt: [ -~]+\n"
)
_FORK_FORMAT = re.compile(
    _EVENT_HEAD +
    rb"\tfield:char parent_comm\[16\];\toffset:8;\tsize:16;\tsigned:([01]);\n"
    rb"\tfield:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;\n"
    rb"\tfield:char child_comm\[16\];\toffset:28;\tsize:16;\tsigned:([01]);\n"
    rb"\tfield:pid_t child_pid;\toffset:44;\tsize:4;\tsigned:1;\n\n"
    rb"print fmt: [ -~]+\n"
)
_AZURE_7_FORK_FORMAT = re.compile(
    _EVENT_HEAD +
    rb"\tfield:__data_loc char\[\] parent_comm;\toffset:8;\tsize:4;\tsigned:0;\n"
    rb"\tfield:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;\n"
    rb"\tfield:__data_loc char\[\] child_comm;\toffset:16;\tsize:4;\tsigned:0;\n"
    rb"\tfield:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;\n\n"
    rb"print fmt: [ -~]+\n"
)
_N = rb"(0|[1-9][0-9]{0,18})"
_STATS = re.compile(
    rb"entries: " + _N + rb"\noverrun: " + _N + rb"\ncommit overrun: " + _N + rb"\nbytes: " + _N
    + rb"\noldest event ts: {1,5}[0-9]{1,12}\.[0-9]{6}\nnow ts: {1,5}[0-9]{1,12}\.[0-9]{6}"
    + rb"\ndropped events: " + _N + rb"\nread events: " + _N + rb"\n"
)


def _match(pattern, raw, limit, error):
    check(type(raw) is bytes and 0 < len(raw) <= limit, error)
    match = pattern.fullmatch(raw)
    check(match is not None, error)
    return match


def _keys(mapping, keys, key_type, error):
    check(type(mapping) is dict and len(mapping) == len(keys)
          and all(type(key) is key_type for key in mapping) and mapping.keys() == set(keys), error)


def _events(include_forks):
    check(type(include_forks) is bool, "trace-profile")
    return {**_EVENTS, _FORK: "sched"} if include_forks else _EVENTS


def _controls(controls, online_cpus, include_forks=False):
    _keys(controls, _CONTROLS, str, "trace-controls")
    check(all(type(value) is bytes and len(value) <= 256 for value in controls.values())
          and controls["tracing_on"] == b"0\n" and controls["current_tracer"] == b"nop\n"
          and controls["timestamp_mode"] in (b"[delta] absolute\n", b"delta [absolute]\n"), "trace-controls")
    enabled = controls["set_event"].splitlines(keepends=True)
    expected = [f"{group}:{name}\n".encode("ascii") for name, group in _events(include_forks).items()]
    check(sorted(enabled) == sorted(expected), "trace-controls")
    clock = controls["trace_clock"]
    _match(_CLOCK, clock, 256, "trace-clock")
    clocks = clock.replace(b"[boot]", b"boot").split()
    check(len(set(clocks)) == len(clocks), "trace-clock")

    match = _match(_CPU_LIST, online_cpus, 256, "trace-cpus")
    cpus = []
    for token in match[0][:-1].split(b","):
        first, _, last = token.partition(b"-")
        start, end = int(first), int(last or first)
        check(first == str(start).encode() and (not last or (last == str(end).encode() and start < end))
              and (not cpus or start > cpus[-1]) and start <= end < _CPU_ID_LIMIT
              and len(cpus) + end - start + 1 <= _MAX_CPUS, "trace-cpus")
        cpus.extend(range(start, end + 1))
    mask = _match(_CPU_MASK, controls["tracing_cpumask"], 72, "trace-cpus")
    bits = int(mask[0][:-1].replace(b",", b""), 16)
    check(bits == sum(1 << cpu for cpu in cpus), "trace-cpus")
    return cpus, controls["timestamp_mode"] == b"delta [absolute]\n"


def _event_types(header_page, header_event, event_formats, include_forks, dynamic_fork):
    page = _match(_HEADER_PAGE, header_page, 512, "trace-page-format")
    check(type(header_event) is bytes and header_event == _HEADER_EVENT, "trace-entry-format")
    events = _events(include_forks)
    _keys(event_formats, events, str, "trace-event-format")
    event_types = {}
    fork_format = _AZURE_7_FORK_FORMAT if dynamic_fork else _FORK_FORMAT
    for name in events:
        event = _match(fork_format if name == _FORK else _CGROUP_FORMAT, event_formats[name], 2048, "trace-event-format")
        type_id = int(event[2])
        signed = event.groups()[2:]
        check(event[1] == name.encode() and all(value == page[1] for value in signed)
              and type_id <= 65535 and type_id not in event_types, "trace-event-format")
        event_types[type_id] = name
    return event_types


def _entries(raw):
    stats = _match(_STATS, raw, 512, "trace-stats")
    entries, overrun, commit_overrun, recorded_bytes, dropped, read = map(int, stats.groups())
    check(entries <= _MAX_EVENTS and recorded_bytes < (1 << 63), "trace-stats")
    check(overrun == commit_overrun == dropped == read == 0, "trace-loss-or-prior-read")
    return entries


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _record_size(length, size, extended, azure_x64):
    align4, align8 = (size + 3) & ~3, (size + 7) & ~7
    if azure_x64:
        check(extended == (size > 112) and length == align4, "trace-record-length")
    elif extended:
        check(length == align8 or (size > 112 and length == align4), "trace-record-length")
    else:
        check(size <= 112 and length == align4, "trace-record-length")


def _dynamic_fork(payload, extended):
    check(len(payload) >= 24, "trace-record-length")
    parent_loc, parent, child_loc, child = struct.unpack_from("<IiIi", payload, 8)
    first, first_len = parent_loc & 0xFFFF, parent_loc >> 16
    second, second_len = child_loc & 0xFFFF, child_loc >> 16
    end = second + second_len
    check(first == 24 and second == first + first_len
          and 1 <= first_len <= 16 and 1 <= second_len <= 16 and end <= len(payload), "trace-fork-comm")
    _record_size(len(payload), end, extended, True)
    for name in (payload[first:second], payload[second:end]):
        check(name.endswith(b"\0") and b"\0" not in name[:-1], "trace-fork-comm")
    return parent, child


def _payload(payload, extended_length, event_types, stamp, dynamic_fork):
    check(len(payload) >= 8, "trace-record-length")
    (type_id,) = struct.unpack_from("<H", payload)
    check(type_id in event_types, "trace-event")
    name = event_types[type_id]
    if name == _FORK:
        if dynamic_fork:
            parent, child = _dynamic_fork(payload, extended_length)
        else:
            check(len(payload) == 48, "trace-record-length")
            (parent,) = struct.unpack_from("<i", payload, 24)
            (child,) = struct.unpack_from("<i", payload, 44)
        (current,) = struct.unpack_from("<i", payload, 4)
        check(0 <= current == parent and child > 0 and parent != child, "trace-fork-task")
        return {"boot_ns": stamp, "event": name, "parent_tid": parent, "child_tid": child}
    check(len(payload) >= 32, "trace-record-length")
    root, level, ident, loc = struct.unpack_from("<iiQI", payload, 8)
    path_start, path_length = loc & 0xFFFF, loc >> 16
    # 512 bytes is below the kernel's 1024-byte path buffer truncation boundary.
    check(path_start == 28 and 3 <= path_length <= 513 and path_start + path_length <= len(payload),
          "trace-path")
    # __data begins at offset 28, but sizeof the kernel struct includes 4 bytes of tail padding.
    _record_size(len(payload), 32 + path_length, extended_length, dynamic_fork)
    path = payload[path_start:path_start + path_length]
    check(path[-1:] == b"\0" and _PATH.fullmatch(path[:-1]) is not None
          and level == path.count(b"/"), "trace-path")
    check(root == 0 and ident > 0, "trace-event")
    return {"boot_ns": stamp, "event": name, "root": root, "level": level,
            "id": ident, "path": path[:-1].decode("ascii")}


def _page_events(page, event_types, absolute, previous, dynamic_fork):
    stamp, commit = struct.unpack_from("<QQ", page)
    check(not commit & (3 << 30), "trace-page-loss")
    check(0 < commit <= _PAGE_SIZE - _PAGE_HEADER and commit % 4 == 0, "trace-page-length")
    check(previous <= stamp <= _MAX_BOOT_NS, "trace-clock-order")
    end = _PAGE_HEADER + commit
    check(not any(page[end:]), "trace-page-length")
    pos = _PAGE_HEADER
    pending = None
    while pos < end:
        record = _u32(page, pos)
        kind, delta = record & 31, record >> 5
        pos += 4
        if kind >= 29:
            # Padding can encode a discarded event. Swapped raw pages already trim end padding.
            check(kind != 29, "trace-padding")
            check(pending is None and end - pos >= 8 and (kind == 31 or not absolute), "trace-time-record")
            extended = (_u32(page, pos) << 27) | delta
            pending = stamp + extended if kind == 30 else extended
            check(stamp <= pending <= _MAX_BOOT_NS, "trace-clock-order")
            pos += 4
            continue

        check((pending is None or delta == 0) and (not absolute or pending is not None), "trace-time-record")
        stamp = stamp + delta if pending is None else pending
        pending = None
        check(stamp <= _MAX_BOOT_NS, "trace-clock-order")
        if kind == 0:
            check(end - pos >= 4, "trace-record-length")
            length = _u32(page, pos) - 4
            pos += 4
        else:
            length = kind * 4
        check(0 < length <= end - pos and length % 4 == 0, "trace-record-length")
        yield _payload(page[pos:pos + length], kind == 0, event_types, stamp, dynamic_fork)
        pos += length


def decode_snapshot(*, controls, online_cpus, header_page, header_event, event_formats, per_cpu_stats, per_cpu_raw,
                    include_forks=False, profile=None):
    """Return canonical JSON stream bytes or raise Rejected.

    Supply exact file bytes for `controls` (current_tracer, set_event,
    timestamp_mode, trace_clock, tracing_cpumask, tracing_on), host
    `/sys/devices/system/cpu/online`, `events/header_page`, `events/header_event`,
    each enabled event's `format` (by event name), and `per_cpu/cpuN/stats` (by integer
    CPU). Use a fresh, quiesced dedicated instance; stats must be captured after
    stopping but before the first binary extraction. `per_cpu_raw` maps every
    online CPU to consecutive full 4 KiB pages (including b"" for an idle CPU)
    exported from that same buffer, in kernel order, with no compression or
    file wrapper. For example, an approved collector can preserve stopped
    `per_cpu/cpuN/trace_pipe_raw` reads; that kernel interface consumes data,
    while this decoder does not. Do not mix snapshot-buffer pages and stats
    from the active buffer.

    By default only the two unfiltered v2 lifecycle events belong in the
    export, for cgroup_observation.collect. `include_forks=True` requires
    those same events plus sched:sched_process_fork in the same capture.
    Its task IDs include threads and are not lifetime or cgroup identities.
    Pass `profile=AZURE_LINUX_7_FORK` only for independently pinned Azure
    Linux 7.0 fork captures; the default refuses their dynamic layout.
    The custodian must verify capture provenance, reviewed
    kernel semantics, controls/filters, continuous sampling and CPU
    coverage, reset/read/transport history, capture edges and clock anchors
    independently. This function issues no loss or continuity attestation;
    export sequence numbers are not kernel sequence numbers.
    """
    check(profile is None or (type(profile) is str and profile == AZURE_LINUX_7_FORK and include_forks is True),
          "trace-profile")
    dynamic_fork = profile == AZURE_LINUX_7_FORK
    cpus, absolute = _controls(controls, online_cpus, include_forks)
    event_types = _event_types(header_page, header_event, event_formats, include_forks, dynamic_fork)
    _keys(per_cpu_stats, cpus, int, "trace-cpus")
    _keys(per_cpu_raw, cpus, int, "trace-cpus")
    counts = {cpu: _entries(per_cpu_stats[cpu]) for cpu in cpus}
    check(sum(counts.values()) <= _MAX_EVENTS, "trace-event-limit")
    check(all(type(raw) is bytes and len(raw) % _PAGE_SIZE == 0 for raw in per_cpu_raw.values())
          and sum(map(len, per_cpu_raw.values())) <= _MAX_RAW, "trace-raw-size")

    rows = []
    for cpu in cpus:
        raw = per_cpu_raw[cpu]
        count = previous = 0
        for offset in range(0, len(raw), _PAGE_SIZE):
            page = raw[offset:offset + _PAGE_SIZE]
            for event in _page_events(page, event_types, absolute, previous, dynamic_fork):
                count += 1
                check(count <= counts[cpu], "trace-entry-count")
                previous = event["boot_ns"]
                rows.append((previous, cpu, event))
        check(count == counts[cpu], "trace-entry-count")
    rows.sort(key=lambda row: row[0])
    stream = []
    last_ns, last_cpu = -1, -1
    for seq, (stamp, cpu, event) in enumerate(rows, 1):
        check(stamp != last_ns or cpu == last_cpu, "trace-cross-cpu-order")
        stream.append({"seq": seq, **event})
        last_ns, last_cpu = stamp, cpu
    result = P2.json_bytes(stream)
    check(len(result) <= MAX_INPUT, "trace-stream-size")
    return result
