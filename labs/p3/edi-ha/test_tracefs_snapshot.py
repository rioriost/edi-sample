"""Synthetic Linux v6.12 ABI fixtures, not a Linux capture or continuity test."""

import struct
import unittest

from cgroup_observation import collect
from test_cgroup_observation import Capture
from test_process_fence import AT
from tracefs_snapshot import AZURE_LINUX_7_FORK, Rejected, decode_snapshot
from watch import P2, decode


_MKDIR = 372
_RMDIR = 373
_FORK = 421
_IDENT = 0xFEDCBA9876543210
_PATH = b"/system.slice/edi-probe.service\0"
_HEADER_PAGE = (
    b"\tfield: u64 timestamp;\toffset:0;\tsize:8;\tsigned:0;\n"
    b"\tfield: local_t commit;\toffset:8;\tsize:8;\tsigned:1;\n"
    b"\tfield: int overwrite;\toffset:8;\tsize:1;\tsigned:1;\n"
    b"\tfield: char data;\toffset:16;\tsize:4080;\tsigned:1;\n"
)
_HEADER_EVENT = (
    b"# compressed entry header\n"
    b"\ttype_len    :    5 bits\n\ttime_delta  :   27 bits\n\tarray       :   32 bits\n\n"
    b"\tpadding     : type == 29\n\ttime_extend : type == 30\n\ttime_stamp : type == 31\n"
    b"\tdata max type_len  == 28\n"
)


def event_format(name, ident):
    return (
        f"name: {name}\nID: {ident}\nformat:\n".encode()
        + b"\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n"
        b"\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n"
        b"\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;\n"
        b"\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\n"
        b"\tfield:int root;\toffset:8;\tsize:4;\tsigned:1;\n"
        b"\tfield:int level;\toffset:12;\tsize:4;\tsigned:1;\n"
        b"\tfield:u64 id;\toffset:16;\tsize:8;\tsigned:0;\n"
        b"\tfield:__data_loc char[] path;\toffset:24;\tsize:4;\tsigned:1;\n\n"
        b'print fmt: "root=%d id=%llu level=%d path=%s", REC->root, REC->id, REC->level, __get_str(path)\n'
    )


def stats(count, *, overrun=0, commit_overrun=0, dropped=0, read=0):
    return (
        f"entries: {count}\noverrun: {overrun}\ncommit overrun: {commit_overrun}\nbytes: {count * 68}\n"
        f"oldest event ts: {100.1 if count else 0:12.6f}\nnow ts: {121:12.6f}\n"
        f"dropped events: {dropped}\nread events: {read}\n"
    ).encode()


def timestamp_word(kind, ns):
    return struct.pack("<II", ((ns & ((1 << 27) - 1)) << 5) | kind, ns >> 27)


def fork_record(parent, child, *, current=None, delta=0):
    payload = struct.pack("<HBBi16si16si", _FORK, 2, 1, parent if current is None else current,
                          b"parent\nworker", parent, b"child worker", child)
    return struct.pack("<I", (delta << 5) | (len(payload) // 4)) + payload


def record(kind, *, path=_PATH, ident=_IDENT, root=0, delta=0, level=None, loc=None, explicit=False):
    level = path.count(b"/") if level is None else level
    loc = ((len(path) << 16) | 28) if loc is None else loc
    payload = struct.pack("<HBBiiiQI", kind, 2, 1, 107, root, level, ident, loc) + path
    width = 8 if explicit else 4
    size = ((32 + len(path) + width - 1) // width) * width
    payload = payload.ljust(size, b"\xaa")  # Structure/alignment padding need not be zero.
    prefix = b""
    if delta >= 1 << 27:
        prefix, delta = timestamp_word(30, delta), 0
    if explicit or size > 112:
        return prefix + struct.pack("<II", delta << 5, size + 4) + payload
    return prefix + struct.pack("<I", (delta << 5) | (size // 4)) + payload


def page(stamp, *records, flags=0):
    data = b"".join(records)
    return (struct.pack("<QQ", stamp, len(data) | flags) + data).ljust(4096, b"\0")


def snapshot(*pages, counts=None):
    counts = {0: 1, 2: 0, 33: 1} if counts is None else counts
    return {
        "controls": {
            "current_tracer": b"nop\n", "set_event": b"cgroup:cgroup_rmdir\ncgroup:cgroup_mkdir\n",
            "timestamp_mode": b"[delta] absolute\n",
            "trace_clock": b"local global counter uptime perf mono mono_raw [boot] tai x86-tsc\n",
            "tracing_cpumask": b"2,00000005\n", "tracing_on": b"0\n",
        },
        "online_cpus": b"0,2,33\n",
        "header_page": _HEADER_PAGE,
        "header_event": _HEADER_EVENT,
        "event_formats": {"cgroup_mkdir": event_format("cgroup_mkdir", _MKDIR),
                          "cgroup_rmdir": event_format("cgroup_rmdir", _RMDIR)},
        "per_cpu_stats": {cpu: stats(count) for cpu, count in counts.items()},
        "per_cpu_raw": dict(zip(counts, pages or (page(100_100_000_013, record(_MKDIR)),
                                                 b"", page(100_100_000_017, record(_RMDIR))), strict=True)),
    }


def fork_snapshot(*pages, counts=None):
    bundle = snapshot(*pages, counts=counts)
    bundle["controls"]["set_event"] += b"sched:sched_process_fork\n"
    common = event_format("sched_process_fork", _FORK).split(b"\tfield:int root;", 1)[0]
    bundle["event_formats"]["sched_process_fork"] = (
        common + b"\tfield:char parent_comm[16];\toffset:8;\tsize:16;\tsigned:1;\n"
        b"\tfield:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;\n"
        b"\tfield:char child_comm[16];\toffset:28;\tsize:16;\tsigned:1;\n"
        b"\tfield:pid_t child_pid;\toffset:44;\tsize:4;\tsigned:1;\n\n"
        b'print fmt: "comm=%s pid=%d child_comm=%s child_pid=%d", '
        b"REC->parent_comm, REC->parent_pid, REC->child_comm, REC->child_pid\n"
    )
    return bundle


def dynamic_fork_record(parent=17, child=21, *, names=(b"edi\nA\0", b"edi-longer\0"), locations=None, excess=b""):
    first, second = names
    if locations is None:
        locations = (len(first) << 16 | 24, len(second) << 16 | (24 + len(first)))
    raw = struct.pack("<HBBiIiIi", _FORK, 2, 1, parent, locations[0], parent, locations[1], child)
    raw += first + second + excess
    raw = raw.ljust((len(raw) + 3) & ~3, b"\xaa")
    return struct.pack("<I", len(raw) // 4) + raw


def dynamic_fork_snapshot(*pages, counts=None):
    bundle = fork_snapshot(*pages, counts=counts)
    common = event_format("sched_process_fork", _FORK).split(b"\tfield:int root;", 1)[0]
    bundle["event_formats"]["sched_process_fork"] = (
        common + b"\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;\n"
        b"\tfield:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;\n"
        b"\tfield:__data_loc char[] child_comm;\toffset:16;\tsize:4;\tsigned:0;\n"
        b"\tfield:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;\n\n"
        b'print fmt: "comm=%s pid=%d child_comm=%s child_pid=%d", '
        b"__get_str(parent_comm), REC->parent_pid, __get_str(child_comm), REC->child_pid\n"
    )
    return bundle


class SnapshotTests(unittest.TestCase):
    def test_dynamic_fork_requires_an_explicit_profile_and_does_not_export_names(self):
        boot = 100_100_000_013
        bundle = dynamic_fork_snapshot(page(boot, dynamic_fork_record()), b"", b"", counts={0: 1, 2: 0, 33: 0})
        actual = decode_snapshot(**bundle, include_forks=True, profile=AZURE_LINUX_7_FORK)
        self.assertEqual(decode(actual), [
            {"seq": 1, "boot_ns": boot, "event": "sched_process_fork", "parent_tid": 17, "child_tid": 21},
        ])
        with self.assertRaisesRegex(Rejected, "^trace-event-format$"):
            decode_snapshot(**bundle, include_forks=True)
        with self.assertRaisesRegex(Rejected, "^trace-event-format$"):
            decode_snapshot(**fork_snapshot(), include_forks=True, profile=AZURE_LINUX_7_FORK)

    def test_dynamic_fork_refuses_invalid_locations_lengths_and_name_boundaries(self):
        for kwargs, error in (
            ({"locations": (6 << 16 | 20, 11 << 16 | 30)}, "trace-fork-comm"),
            ({"locations": (6 << 16 | 24, 11 << 16 | 29)}, "trace-fork-comm"),
            ({"locations": (6 << 16 | 24, 16 << 16 | 30)}, "trace-fork-comm"),
            ({"names": (b"", b"ok\0")}, "trace-fork-comm"),
            ({"names": (b"bad\0suffix\0", b"ok\0")}, "trace-fork-comm"),
            ({"names": (b"a" * 16 + b"\0", b"ok\0")}, "trace-fork-comm"),
            ({"names": (b"no terminator", b"ok\0")}, "trace-fork-comm"),
            ({"excess": b"\x00" * 4}, "trace-record-length"),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(Rejected, f"^{error}$"):
                bundle = dynamic_fork_snapshot(page(100_100_000_013, dynamic_fork_record(**kwargs)), b"", b"",
                                               counts={0: 1, 2: 0, 33: 0})
                decode_snapshot(**bundle, include_forks=True, profile=AZURE_LINUX_7_FORK)

    def test_azure_x64_ring_requires_short_forks_and_four_byte_extended_alignment(self):
        boot = 100_100_000_013
        fork = dynamic_fork_record()[4:]
        wide_path = b"/" + b"x" * 90 + b"\0"

        def decode_azure(event):
            bundle = dynamic_fork_snapshot(page(boot, event), b"", b"", counts={0: 1, 2: 0, 33: 0})
            return decode_snapshot(**bundle, include_forks=True, profile=AZURE_LINUX_7_FORK)

        self.assertIn(b'"event":"cgroup_mkdir"', decode_azure(record(_MKDIR, path=wide_path)))
        for event in (struct.pack("<II", 0, len(fork) + 4) + fork,
                      record(_MKDIR, path=wide_path, explicit=True)):
            with self.assertRaisesRegex(Rejected, "^trace-record-length$"):
                decode_azure(event)

    def test_exact_stream_joins_to_existing_observation(self):
        capture = Capture()
        kernel_id = capture.binding["kernel_id"] = _IDENT
        path = capture.binding["cgroup"].encode() + b"\0"
        capture.events[1]["id"] = capture.events[2]["id"] = kernel_id
        for event, remainder in zip(capture.events, (9, 41, 942, 83), strict=True):
            event["boot_ns"] += remainder
        stamps = [event["boot_ns"] for event in capture.events]
        cpu0 = page(stamps[0], record(_MKDIR, ident=20, path=b"/other.slice\0"),
                    record(_MKDIR, path=path, delta=stamps[1] - stamps[0]))
        cpu0 += page(stamps[3], record(_RMDIR, ident=20, path=b"/other.slice\0"))
        raw = snapshot(cpu0, b"", page(stamps[2], record(_RMDIR, path=path, explicit=True)),
                       counts={0: 3, 2: 0, 33: 1})
        stream = decode_snapshot(**raw)
        expected, continuity, binding = capture.documents()
        self.assertEqual(stream, expected)
        receipt = collect(stream, continuity, binding, continuity_sha256=P2.digest(continuity),
                          binding_sha256=P2.digest(binding))
        self.assertEqual(receipt["removed"]["kernel_id"], _IDENT)
        self.assertEqual(receipt["removed"]["at"], AT(18.201001))

    def test_absolute_mode_long_paths_and_per_cpu_ties(self):
        base = 100_100_000_000
        stamp = base + 976
        path = b"/" + b"x" * 255 + b"/" + b"Y" * 255 + b"\0"
        data = page(base, timestamp_word(31, stamp), record(_MKDIR, path=path),
                    timestamp_word(31, stamp), record(_RMDIR, path=path))
        bundle = snapshot(data, b"", b"", counts={0: 2, 2: 0, 33: 0})
        bundle["controls"]["timestamp_mode"] = b"delta [absolute]\n"
        events = [
            {"seq": seq, "boot_ns": stamp, "event": kind, "root": 0, "level": 2, "id": _IDENT,
             "path": path[:-1].decode()}
            for seq, kind in enumerate(("cgroup_mkdir", "cgroup_rmdir"), 1)
        ]
        self.assertEqual(decode_snapshot(**bundle), P2.json_bytes(events))

    def test_profile_and_abi_reject_unsupported_sources(self):
        for key, value, error in (
            ("tracing_on", b"1\n", "trace-controls"),
            ("current_tracer", b"function\n", "trace-controls"),
            ("timestamp_mode", b"absolute\n", "trace-controls"),
            ("set_event", b"cgroup:cgroup_mkdir\n", "trace-controls"),
            ("trace_clock", b"[mono] boot\n", "trace-clock"),
            ("trace_clock", b"boot [boot]\n", "trace-clock"),
        ):
            with self.subTest(key=key, value=value), self.assertRaisesRegex(Rejected, f"^{error}$"):
                bundle = snapshot()
                bundle["controls"][key] = value
                decode_snapshot(**bundle)
        for key, value, error in (
            ("header_page", _HEADER_PAGE.replace(b"size:4080", b"size:65520"), "trace-page-format"),
            ("header_event", _HEADER_EVENT[:-1], "trace-entry-format"),
            ("event_formats", {"cgroup_mkdir": event_format("cgroup_mkdir", _MKDIR),
                               "cgroup_rmdir": event_format("cgroup_rmdir", _MKDIR)}, "trace-event-format"),
            ("event_formats", {"cgroup_mkdir": event_format("cgroup_mkdir", _MKDIR),
                               "cgroup_rmdir": event_format("cgroup_rmdir", _RMDIR).replace(
                                   b"\tsize:8;\tsigned:0;", b"\tsize:4;\tsigned:0;")}, "trace-event-format"),
        ):
            with self.subTest(key=key), self.assertRaisesRegex(Rejected, f"^{error}$"):
                decode_snapshot(**{**snapshot(), key: value})

    def test_all_cpu_exports_and_real_loss_counters_are_required(self):
        for expected_loss in ({"overrun": 1}, {"commit_overrun": 1}, {"dropped": 1}, {"read": 1}):
            with self.subTest(expected_loss=expected_loss), self.assertRaisesRegex(
                Rejected, "^trace-loss-or-prior-read$"
            ):
                bundle = snapshot()
                bundle["per_cpu_stats"][2] = stats(0, **expected_loss)
                decode_snapshot(**bundle)

        for key in ("per_cpu_raw", "per_cpu_stats"):
            with self.subTest(key=key), self.assertRaisesRegex(Rejected, "^trace-cpus$"):
                bundle = snapshot()
                del bundle[key][2]
                decode_snapshot(**bundle)
        for online in (b"0,33\n", b"0-2,33\n", b"0,02,33\n", b"0,2,2,33\n"):
            with self.subTest(online=online), self.assertRaisesRegex(Rejected, "^trace-cpus$"):
                decode_snapshot(**{**snapshot(), "online_cpus": online})
        for raw, error in ((stats(0).replace(b"dropped events: 0\n", b""), "trace-stats"),
                           (stats(1), "trace-entry-count")):
            with self.subTest(error=error), self.assertRaisesRegex(Rejected, f"^{error}$"):
                bundle = snapshot()
                bundle["per_cpu_stats"][2] = raw
                decode_snapshot(**bundle)

    def test_bad_pages_and_clock_order_fail_closed(self):
        stamp = 100_100_000_000
        good = page(stamp, record(_MKDIR))
        for raw, error in (
            (b"# tracer: nop\n", "trace-raw-size"),
            (good[:-1], "trace-raw-size"),
            (good[:-1] + b"!", "trace-page-length"),
            (b"\0" * 4096, "trace-page-length"),
            (page(stamp, record(_MKDIR), flags=1 << 31), "trace-page-loss"),
            (page(stamp, record(_MKDIR), flags=1 << 30), "trace-page-loss"),
            (page(stamp, record(_MKDIR)[:-4]), "trace-record-length"),
            (page(stamp, record(_MKDIR), b"\x1d\0\0\0"), "trace-padding"),
            (page(stamp, timestamp_word(30, 200_000_000)), "trace-time-record"),
            (page(stamp, timestamp_word(30, 200_000_000), record(_MKDIR, delta=2)), "trace-time-record"),
            (page(stamp, timestamp_word(31, stamp - 1), record(_MKDIR)), "trace-clock-order"),
            (page(stamp, record(_MKDIR)) + page(stamp - 1, record(_RMDIR)), "trace-clock-order"),
        ):
            with self.subTest(error=error, size=len(raw)), self.assertRaisesRegex(Rejected, f"^{error}$"):
                decode_snapshot(**snapshot(raw, b"", b"", counts={0: 1, 2: 0, 33: 0}))
        with self.assertRaisesRegex(Rejected, "^trace-cross-cpu-order$"):
            decode_snapshot(**snapshot(good, b"", page(stamp, record(_RMDIR))))

    def test_payload_rejects_ambiguous_path_and_identity(self):
        for event, error in (
            (record(_MKDIR, path=b"/x\ny\0"), "trace-path"),
            (record(_MKDIR, path=b"/x\0y\0"), "trace-path"),
            (record(_MKDIR, path=b"/x-no-nul"), "trace-path"),
            (record(_MKDIR, path=b"/../probe.service\0"), "trace-path"),
            (record(_MKDIR, path=b"/" + b"a" * 255 + b"/" + b"b" * 255 + b"/c\0"), "trace-path"),
            (record(_MKDIR, loc=(513 << 16) | 28), "trace-path"),
            (record(_MKDIR, loc=(len(_PATH) << 16) | 32), "trace-path"),
            (record(_MKDIR, level=1), "trace-path"),
            (record(_MKDIR, ident=0), "trace-event"),
            (record(_MKDIR, root=1), "trace-event"),
            (record(374), "trace-event"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(Rejected, f"^{error}$"):
                decode_snapshot(**snapshot(page(100_100_000_013, event), b"", b"", counts={0: 1, 2: 0, 33: 0}))

    def test_export_is_bounded_even_when_counts_match(self):
        for raw, counts, error in (
            (b"\0" * (4096 * 129), {0: 1, 2: 0, 33: 0}, "trace-raw-size"),
            (b"", {0: 512, 2: 0, 33: 1}, "trace-event-limit"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(Rejected, f"^{error}$"):
                decode_snapshot(**snapshot(raw, b"", b"", counts=counts))
        path = b"/" + b"a" * 255 + b"/" + b"b" * 255 + b"\0"
        capture = b"".join(page(100_100_000_013 + index, *[record(_MKDIR, path=path)] * 7) for index in range(24))
        with self.assertRaisesRegex(Rejected, "^trace-stream-size$"):
            decode_snapshot(**snapshot(capture, b"", b"", counts={0: 168, 2: 0, 33: 0}))

    def test_opt_in_records_nested_task_births_in_original_order(self):
        boot = 100_100_000_000
        bundle = fork_snapshot(page(boot, record(_MKDIR), fork_record(77, 78, delta=100)),
                               page(boot + 201, fork_record(78, 79)), page(boot + 301, record(_RMDIR)),
                               counts={0: 2, 2: 1, 33: 1})
        with self.assertRaisesRegex(Rejected, "^trace-controls$"):
            decode_snapshot(**bundle)
        with self.assertRaisesRegex(Rejected, "^trace-controls$"):
            decode_snapshot(**snapshot(), include_forks=True)
        rows = decode(decode_snapshot(**bundle, include_forks=True))
        self.assertEqual(rows[1:3], [
            {"seq": 2, "boot_ns": boot + 100, "event": "sched_process_fork", "parent_tid": 77, "child_tid": 78},
            {"seq": 3, "boot_ns": boot + 201, "event": "sched_process_fork", "parent_tid": 78, "child_tid": 79},
        ])

    def test_fork_layout_and_task_identity_must_match(self):
        boot = 100_100_000_000
        for event, error in (
            (fork_record(77, 78, current=79), "trace-fork-task"),
            (fork_record(77, 77), "trace-fork-task"),
            (fork_record(77, 0), "trace-fork-task"),
            (fork_record(77, 78)[:-4], "trace-record-length"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(Rejected, f"^{error}$"):
                decode_snapshot(**fork_snapshot(page(boot, event), b"", b"", counts={0: 1, 2: 0, 33: 0}),
                                include_forks=True)
        bundle = fork_snapshot(page(boot, fork_record(77, 78)), b"", b"", counts={0: 1, 2: 0, 33: 0})
        fmt = bundle["event_formats"]
        fmt["sched_process_fork"] = fmt["sched_process_fork"].replace(b"offset:44", b"offset:40")
        with self.assertRaisesRegex(Rejected, "^trace-event-format$"):
            decode_snapshot(**bundle, include_forks=True)


if __name__ == "__main__":
    unittest.main()
