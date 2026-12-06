from contextlib import ExitStack
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_process_fence import AT, HOST_A, Proof
from test_tracefs_snapshot import (
    dynamic_fork_record, dynamic_fork_snapshot, fork_record, fork_snapshot, page, snapshot, stats,
)
from test_watch import uid, workspace
import tracefs_capture as capture
from tracefs_snapshot import AZURE_LINUX_7_FORK
from watch import P2, Rejected, decode, evidence_directory, load_sealed, time_utc


class Fixture:
    def __init__(self, path, evidence, *, include_forks=False, profile=None):
        self.path = path
        self.data = (fork_snapshot(page(100_100_000_013, fork_record(77, 78)), b"", b"", counts={0: 1, 2: 0, 33: 0})
                     if include_forks else snapshot())
        if profile == AZURE_LINUX_7_FORK:
            self.data = dynamic_fork_snapshot(page(100_100_000_013, dynamic_fork_record(77, 78)), b"", b"",
                                              counts={0: 1, 2: 0, 33: 0})
        self.enabled = False
        self.have_events = False
        self.filter = b"none\n"
        self.fork_filter = b"none\n"
        self.read_stats = set()
        proof = Proof()
        self.boot = proof.scope["hosts"][HOST_A]["boot_id"]
        self.identity = {"host_id": HOST_A, "boot_id": self.boot, "capture_id": uid(60)}
        if profile is not None:
            self.identity["abi_profile"] = profile
        self.capture = capture._Capture(42, evidence, self.identity, time_utc(AT(0)), time_utc(AT(30)),
                                        self.data["online_cpus"], include_forks=include_forks, profile=profile)

    def write(self, fd, path, value):
        if path == "tracing_on":
            self.enabled = value == b"1\n"

    def read(self, path, maximum, *, fd=None):
        if path == capture._ONLINE:
            return self.data["online_cpus"]
        if path == capture._BOOT:
            return self.boot.encode() + b"\n"
        if path == "tracing_on":
            return b"1\n" if self.enabled else b"0\n"
        if path in self.data["controls"]:
            return self.data["controls"][path]
        if path in ("set_event_pid", "set_event_notrace_pid"):
            return b"no pid\n"
        if path.endswith("/trigger"):
            return b"# Available triggers:\n# traceoff snapshot\n"
        if path.endswith("/filter"):
            return self.fork_filter if "/sched/" in path else self.filter
        if path.endswith("/format"):
            return self.data["event_formats"][path.split("/")[-2]]
        if path.endswith("/stats"):
            cpu = int(path.split("/")[1][3:])
            if self.have_events:
                self.read_stats.add(cpu)
                return self.data["per_cpu_stats"][cpu]
            return stats(0)
        return self.data[path.removeprefix("events/")]

    def read_pages(self, fd, path, budget, deadline):
        if self.enabled or self.read_stats != self.data["per_cpu_stats"].keys():
            raise AssertionError("extraction preceded stopping or stats")
        return self.data["per_cpu_raw"][int(path.split("/")[1][3:])]

    @staticmethod
    def anchor(at, ns):
        return {"at": AT(at), "boot_before_ns": ns, "boot_after_ns": ns + 100}

    def patched(self, *, end_ns=102_000_000_000):
        stack = ExitStack()
        stack.enter_context(patch.object(capture, "_read", side_effect=self.read))
        stack.enter_context(patch.object(capture, "_write", side_effect=self.write))
        self.pages = stack.enter_context(patch.object(capture, "_read_pages", side_effect=self.read_pages))
        stack.enter_context(patch.object(capture, "utc_now", return_value=time_utc(AT(-0.2))))
        stack.enter_context(patch.object(capture, "_anchor", side_effect=[
            self.anchor(-0.21, 99_790_000_000), self.anchor(-0.2, 99_800_000_000),
            self.anchor(2, end_ns), self.anchor(2.01, end_ns + 10_000_000),
        ]))
        return stack

    def finish(self):
        return self.capture.finish(deadline=time.monotonic() + 3)


class TraceCaptureTests(unittest.TestCase):
    def test_azure_profile_refuses_wrong_runtime_before_reading_tracefs(self):
        scope, _, _ = Proof().raws()
        cases = (("aarch64", "7.0.0-1020-azure", True), ("x86_64", "7.0.0-1021-azure", True),
                 ("x86_64", "7.0.0-1020-azure", False))
        for machine, release, include_forks in cases:
            with self.subTest(machine=machine, release=release, include_forks=include_forks), ExitStack() as stack:
                stack.enter_context(patch.object(capture.sys, "platform", "linux"))
                stack.enter_context(patch.object(capture.os, "geteuid", return_value=0))
                stack.enter_context(patch.object(capture.os, "sysconf", return_value=4096))
                stack.enter_context(patch.object(capture.os, "uname",
                                                 return_value=SimpleNamespace(machine=machine, release=release)))
                read = stack.enter_context(patch.object(capture, "_read"))
                with self.assertRaisesRegex(Rejected, "^trace-capture-abi-profile$"):
                    with capture.capture_trace("unused", scope, P2.digest(scope), host_id=HOST_A, capture_id=uid(60),
                                               include_forks=include_forks, profile=AZURE_LINUX_7_FORK):
                        self.fail("unsupported Azure runtime")
                read.assert_not_called()

    def test_explicit_azure_profile_checks_layout_before_arming_and_before_extraction(self):
        for scenario in ("matching", "legacy", "changed"):
            with self.subTest(scenario=scenario), workspace() as path, evidence_directory(path) as evidence:
                f = Fixture(path, evidence, include_forks=True, profile=AZURE_LINUX_7_FORK)
                name = "sched_process_fork"
                if scenario == "legacy":
                    f.data["event_formats"][name] = fork_snapshot()["event_formats"][name]
                with f.patched():
                    if scenario == "legacy":
                        with self.assertRaisesRegex(Rejected, "^trace-event-format$"):
                            f.capture.arm()
                        self.assertFalse(f.enabled)
                        self.assertFalse((path / "armed.json").exists())
                        continue
                    f.capture.arm()
                    f.have_events = True
                    if scenario == "changed":
                        f.data["event_formats"][name] = f.data["event_formats"][name].replace(
                            b"\nID: 421\n", b"\nID: 422\n",
                        )
                        with self.assertRaisesRegex(Rejected, "^trace-capture-abi-changed$"):
                            f.finish()
                        f.pages.assert_not_called()
                        self.assertFalse((path / "snapshot.json").exists())
                    else:
                        receipt = f.finish()
                        self.assertEqual(receipt["abi_profile"], AZURE_LINUX_7_FORK)
                        [event] = decode(load_sealed(path / "stream.json"))
                        self.assertEqual((event["parent_tid"], event["child_tid"]), (77, 78))

    def test_seals_exact_raw_and_decoded_bytes_without_claiming_continuity(self):
        with workspace() as path, evidence_directory(path) as evidence:
            f = Fixture(path, evidence)
            with f.patched():
                f.capture.arm()
                f.have_events = True
                result = f.finish()
                with self.assertRaisesRegex(Rejected, "trace-capture-owner"):
                    f.finish()
            self.assertFalse(f.enabled)
            self.assertEqual(result["status"], "trace-snapshot-decoded")
            self.assertEqual(decode(load_sealed(path / "snapshot.json")), result)
            self.assertNotIn("coverage", result)
            self.assertEqual(load_sealed(path / "cpu-33.raw"), f.data["per_cpu_raw"][33])
            self.assertEqual([row["event"] for row in decode(load_sealed(path / "stream.json"))],
                             ["cgroup_mkdir", "cgroup_rmdir"])
            for name, pin in result["files"].items():
                self.assertEqual(P2.digest(load_sealed(path / name, allow_empty=True)), pin)

    def test_positive_loss_preserves_originals_but_no_snapshot(self):
        with workspace() as path, evidence_directory(path) as evidence:
            f = Fixture(path, evidence)
            with f.patched():
                f.capture.arm()
                f.have_events = True
                f.data["per_cpu_stats"][0] = stats(1, overrun=1)
                with self.assertRaisesRegex(Rejected, "trace-loss-or-prior-read"):
                    f.finish()
            self.assertFalse(f.enabled)
            self.assertEqual(load_sealed(path / "cpu-0.stats"), stats(1, overrun=1))
            self.assertFalse((path / "stream.json").exists())
            self.assertFalse((path / "snapshot.json").exists())

    def test_fork_probe_requires_no_scheduler_filter_before_sealing(self):
        for filtered in (False, True):
            with self.subTest(filtered=filtered), workspace() as path, evidence_directory(path) as evidence:
                f = Fixture(path, evidence, include_forks=True)
                with f.patched():
                    f.capture.arm()
                    f.have_events = True
                    if filtered:
                        f.fork_filter = b"parent_pid == 77\n"
                        with self.assertRaisesRegex(Rejected, "trace-capture-event-filter"):
                            f.finish()
                        f.pages.assert_not_called()
                    else:
                        receipt = f.finish()
                        self.assertIn("sched_process_fork.format", receipt["files"])
                        [event] = decode(load_sealed(path / "stream.json"))
                        self.assertEqual((event["parent_tid"], event["child_tid"]), (77, 78))

    def test_changed_filter_or_clock_step_never_extracts_pages(self):
        for case in ("filter", "clock"):
            with self.subTest(case=case), workspace() as path, evidence_directory(path) as evidence:
                f = Fixture(path, evidence)
                end_ns = 102_000_000_000 if case == "filter" else 102_180_000_000
                with f.patched(end_ns=end_ns):
                    f.capture.arm()
                    f.have_events = True
                    if case == "filter":
                        f.filter = b"level == 3\n"
                    with self.assertRaisesRegex(Rejected, f"trace-capture-{'event-filter' if case == 'filter' else 'clock-drift'}"):
                        f.finish()
                f.pages.assert_not_called()
                self.assertFalse((path / "snapshot.json").exists())

    def test_mount_is_not_inferred_from_the_path_or_a_bind_view(self):
        mount = b"12 1 0:32 / /sys/kernel/tracing rw - tracefs tracefs rw\n"
        capture._trace_mount(mount)
        for raw in (b"", mount + mount, mount.replace(b" / /sys/", b" /other /sys/"),
                    mount.replace(b" - tracefs", b" - tmpfs")):
            with self.subTest(raw=raw), self.assertRaisesRegex(Rejected, "trace-capture-mount"):
                capture._trace_mount(raw)
