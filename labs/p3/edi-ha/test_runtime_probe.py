import base64
import hashlib
import json
from pathlib import Path
import runpy
import unittest
import zlib

from runtime.read_probe import read_probe, trace_format_bytes
from runtime.read_trace_records import qualify, read_records
from test_tracefs_snapshot import dynamic_fork_record, dynamic_fork_snapshot, page, record


_RUN = "p3-runtime-20261129t0504z"
_FORMAT = (
    b"name: sched_process_fork\nID: 304\nformat:\n"
    b"\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;\n"
    b"\nprint fmt: synthetic fixture\n"
)


def _pack(raw):
    return base64.b64encode(zlib.compress(raw)).decode("ascii")


def _receipt():
    return {
        "schema": 1, "run_id": _RUN, "kernel": "7.0.0-1020-azure", "machine": "x86_64",
        "systemd": "255.4-1ubuntu8.18",
        "checks": {
            "peer_pidfd": True, "pidfd_reap": True, "cgroup_v2_handle": True, "tracefs_abi": False,
            "credential_mount": True, "private_noswap_stage": True,
        },
        "reasons": {"tracefs_abi": "tracefs-event"},
        "trace_format": {
            "event": "sched_process_fork", "kernel_package_version": "7.0.0-1020.21~24.04.2",
            "format_sha256": hashlib.sha256(_FORMAT).hexdigest(), "format_zlib_b64": _pack(_FORMAT),
        },
    }


def _line(data):
    return b"P3_EDI_RUNTIME " + json.dumps(data, separators=(",", ":")).encode("ascii") + b"\r\n"


class RuntimeReceiptTests(unittest.TestCase):
    def test_exact_static_bytes_do_not_qualify_the_guest(self):
        data = _receipt()
        raw = _line(data)
        cli = repr(raw[:200]).encode("ascii") + b"\n" + repr(raw[200:] + b"\0").encode("ascii") + b"\n"
        self.assertEqual(read_probe(cli, _RUN), (data, False))
        self.assertEqual(trace_format_bytes(data["trace_format"]), _FORMAT)

    def test_refuses_wrong_run_duplicate_and_unsolicited_diagnostic(self):
        data = _receipt()
        raw = _line(data)
        with self.assertRaisesRegex(ValueError, "wrong schema or run"):
            read_probe(raw, "p3-runtime-20261129t0503z")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            read_probe(raw + raw, _RUN)
        data["checks"]["tracefs_abi"] = True
        del data["reasons"]
        with self.assertRaisesRegex(ValueError, "unexpected ABI diagnostic"):
            read_probe(_line(data), _RUN)

    def test_refuses_misattributed_corrupted_or_overlong_format(self):
        good = _receipt()["trace_format"]
        trailing = base64.b64encode(base64.b64decode(good["format_zlib_b64"]) + b"trailing").decode("ascii")
        for change in (
            {"event": "cgroup_mkdir"}, {"format_sha256": "0" * 64},
            {"format_zlib_b64": trailing}, {"format_zlib_b64": _pack(b"x" * 2049)},
        ):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "diagnostic integrity"):
                trace_format_bytes({**good, **change})


class TraceRecordReceiptTests(unittest.TestCase):
    def test_exact_azure_fixture_reconciles_four_kernel_records(self):
        fixture = Path(__file__).parent / "runtime/fixtures/azure-linux-7.0-fork.json"
        data = json.loads(fixture.read_bytes())
        rows = json.loads(qualify(data))
        self.assertEqual([(row["event"], row.get("child_tid"), row.get("id"), row["boot_ns"]) for row in rows], [
            ("cgroup_mkdir", None, 4362, 58719113825),
            ("sched_process_fork", 1148, None, 58719584094),
            ("sched_process_fork", 1149, None, 58720897771),
            ("cgroup_rmdir", None, 4362, 58721879237),
        ])
        self.assertEqual([row.get("parent_tid") for row in rows], [None, 1147, 1147, None])

    def test_wire_receipt_and_synthetic_inventory_must_both_match(self):
        boot = 100_100_000_013
        path = f"/edi-abi-{_RUN}\0".encode("ascii")
        raw = page(boot, record(372, path=path, ident=88), dynamic_fork_record(child=21),
                   dynamic_fork_record(child=22), record(373, path=path, ident=88))
        snapshot = dynamic_fork_snapshot(raw, b"", b"", counts={0: 4, 2: 0, 31: 0})
        snapshot.pop("per_cpu_raw")
        data = {
            "schema": 1, "run_id": _RUN, "kernel": "7.0.0-1020-azure", "machine": "x86_64",
            "producer": {"pid": 17, "children": [21, 22], "cgroup_id": 88, "cpu": 0},
            "pages": {"0": [raw[:16 + int.from_bytes(raw[8:16], "little")].hex()]},
            **{key: ({i: value.decode("ascii") for i, value in item.items()} if isinstance(item, dict)
                     else item.decode("ascii")) for key, item in snapshot.items()},
        }
        data["online_cpus"] = "0,2,31\n"
        data["controls"]["tracing_cpumask"] = "80000005\n"
        body = json.dumps(data).encode("ascii")
        packed = _pack(body)
        chunks = [packed[i:i + 640] for i in range(0, len(packed), 640)]
        digest = hashlib.sha256(body).hexdigest()
        lines = [f"P3_EDI_TRACE {_RUN} {i}/{len(chunks)} {digest} {chunk}\r\n".encode("ascii")
                 for i, chunk in enumerate(chunks, 1)]
        loaded, original = read_records(b"".join(lines), _RUN)
        self.assertEqual(original, body)
        self.assertEqual([row.get("child_tid") for row in json.loads(qualify(loaded))], [None, 21, 22, None])
        with self.assertRaisesRegex(ValueError, "order or run"):
            read_records(b"".join(reversed(lines)), _RUN)
        with self.assertRaisesRegex(ValueError, "order or run"):
            read_records(b"".join(lines[:-1]), _RUN)
        loaded["producer"]["children"][1] = 23
        with self.assertRaisesRegex(ValueError, "decoded event identity"):
            qualify(loaded)

    def test_guest_sanitizer_removes_alignment_and_refuses_unrelated_records(self):
        probe = runpy.run_path(str(Path(__file__).parent / "runtime/infra/boot-trace-records.py"))
        raw = page(100_100_000_013, dynamic_fork_record(names=(b"edi-a\0", b"edi-a\0")))
        prefix, rows = probe["sanitize"](raw, {421: "sched_process_fork"}, 17, {21: b"edi-a"}, 88, b"/edi\0")
        self.assertEqual(rows, [("sched_process_fork", 21)])
        self.assertLess(len(prefix), len(raw))
        with self.assertRaisesRegex(probe["ProbeError"], "unexpected-event"):
            probe["sanitize"](raw, {421: "sched_process_fork"}, 18, {21: b"edi-a"}, 88, b"/edi\0")
        raw = page(100_100_000_013, dynamic_fork_record(names=(b"edi-probe-long\0", b"edi-probe-long\0")))
        prefix, _ = probe["sanitize"](raw, {421: "sched_process_fork"}, 17, {21: b"edi-probe-long"}, 88, b"/edi\0")
        self.assertEqual(prefix[-2:], b"\0\0")
