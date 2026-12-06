"""Use fixed simulated kernel files; real systemd has a separate rehearsal."""

import os
import resource
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import observer_runtime as runtime
from watch import Rejected


CGROUP = "/system.slice/edi-observer.service"
UID = 61733


class RuntimeProtectionTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(runtime, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(os, "getresuid", return_value=(UID, UID, UID), create=True))
        self.files = {
            "/proc/self/status": b"".join(cap + b":\t" + b"0" * 16 + b"\n" for cap in sorted(runtime._CAPS)),
            "/proc/self/cgroup": ("0::" + CGROUP + "\n").encode(),
            "/proc/self/mountinfo": b"27 26 0:27 / /sys/fs/cgroup ro,nosuid,nodev,noexec - cgroup2 cgroup rw\n",
            f"/sys/fs/cgroup{CGROUP}/memory.swap.max": b"0\n",
            f"/sys/fs/cgroup{CGROUP}/memory.swap.current": b"0\n",
        }
        self.enterContext(patch.object(runtime, "_read", side_effect=lambda path, _: self.files[str(path)]))
        self.dumpable = self.no_new_privs = 1
        self.enterContext(patch.object(runtime, "_prctl", side_effect=self.prctl))
        self.limit = (0, 0)
        self.setlimit = self.enterContext(patch.object(resource, "setrlimit"))
        self.enterContext(patch.object(resource, "getrlimit", side_effect=lambda _: self.limit))

    def prctl(self, option):
        if option == 39:
            return self.no_new_privs
        if option == 4:
            self.dumpable = 0
            return 0
        if option == 3:
            return self.dumpable
        raise AssertionError(option)

    def test_seals_dumps_and_rejects_restored_dumpability_before_use(self):
        runtime.protected_runtime(UID, CGROUP, seal=True)
        self.setlimit.assert_called_once_with(resource.RLIMIT_CORE, (0, 0))
        runtime.protected_runtime(UID, CGROUP)
        self.dumpable = 1
        with self.assertRaisesRegex(Rejected, "^observer-runtime-dump$"):
            runtime.protected_runtime(UID, CGROUP)

    def test_rejects_changed_group_caps_swap_or_readonly_mount(self):
        changes = (
            ("/proc/self/cgroup", b"0::/system.slice/unapproved.service\n", "cgroup"),
            ("/proc/self/status", self.files["/proc/self/status"].replace(b"0000000000000000", b"0000000000000001", 1),
             "privileges"),
            ("/proc/self/mountinfo", self.files["/proc/self/mountinfo"].replace(b" ro,", b" rw,"),
             "cgroup-mount"),
            (f"/sys/fs/cgroup{CGROUP}/memory.swap.max", b"max\n", "swap"),
            (f"/sys/fs/cgroup{CGROUP}/memory.swap.current", b"4096\n", "swap"),
        )
        for path, replacement, code in changes:
            with self.subTest(path=path), patch.dict(self.files, {path: replacement}):
                with self.assertRaisesRegex(Rejected, f"^observer-runtime-{code}$"):
                    runtime.protected_runtime(UID, CGROUP, seal=True)
        self.no_new_privs = 0
        with self.assertRaisesRegex(Rejected, "^observer-runtime-privileges$"):
            runtime.protected_runtime(UID, CGROUP, seal=True)
        self.setlimit.assert_not_called()

    def test_unavailable_kernel_control_fails_closed(self):
        with patch.object(runtime, "_read", side_effect=FileNotFoundError("/not-for-the-receipt")):
            with self.assertRaisesRegex(Rejected, "^observer-runtime-unavailable$"):
                runtime.protected_runtime(UID, CGROUP, seal=True)
        self.setlimit.assert_not_called()
