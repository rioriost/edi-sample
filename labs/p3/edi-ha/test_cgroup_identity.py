import io
import os
import unittest
from unittest.mock import patch

import cgroup_identity
from test_watch import uid, workspace
from watch import Rejected


class CgroupIdentityTests(unittest.TestCase):
    def test_requires_single_unified_mount_at_host_root(self):
        blob = b"27 9 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
        self.assertEqual(cgroup_identity._mount_id(blob), 27)
        for bad in (b"", blob + blob, blob.replace(b"/ /sys/fs", b"/delegated /sys/fs"),
                    blob.replace(b"cgroup2", b"cgroup")):
            with self.subTest(bad=bad), self.assertRaisesRegex(Rejected, "cgroup-v2-mount"):
                cgroup_identity._mount_id(bad)

    def test_rejects_another_boot_symlink_and_other_mount_without_path_fallback(self):
        with workspace() as root:
            unit = root / "probe.service"
            unit.mkdir()
            (root / "replace.service").symlink_to(unit, target_is_directory=True)
            boot = uid(400)
            info = f"27 9 0:27 / {root} rw - cgroup2 cgroup rw\n".encode("ascii")

            def proc_open(path, mode):
                self.assertEqual(mode, "rb")
                if path == "/proc/sys/kernel/random/boot_id":
                    return io.BytesIO(boot.encode("ascii") + b"\n")
                self.assertEqual(path, "/proc/self/mountinfo")
                return io.BytesIO(info)

            with (patch.object(cgroup_identity, "_MOUNT", str(root)),
                  patch.object(cgroup_identity.sys, "platform", "linux"),
                  patch.object(cgroup_identity.os, "O_PATH", os.O_RDONLY, create=True),
                  patch("cgroup_identity.open", side_effect=proc_open, create=True),
                  patch.object(cgroup_identity, "_handle", return_value=(27, 2**57 + 3)) as handle):
                with self.assertRaisesRegex(Rejected, "cgroup-boot"):
                    cgroup_identity.read_kernel_id("/probe.service", boot_id=uid(401))
                with self.assertRaises(OSError):
                    cgroup_identity.read_kernel_id("/replace.service", boot_id=boot)
                self.assertEqual(handle.call_count, 0)
                self.assertEqual(cgroup_identity.read_kernel_id("/probe.service", boot_id=boot), 2**57 + 3)
                self.assertFalse(cgroup_identity.cgroup_absent("/probe.service", boot_id=boot))
                self.assertTrue(cgroup_identity.cgroup_absent("/gone.service", boot_id=boot))
                with self.assertRaises(OSError):
                    cgroup_identity.cgroup_absent("/replace.service", boot_id=boot)
                handle.return_value = (28, 2**57 + 3)
                with self.assertRaisesRegex(Rejected, "cgroup-live-object"):
                    cgroup_identity.read_kernel_id("/probe.service", boot_id=boot)
                with self.assertRaisesRegex(Rejected, "cgroup-live-object"):
                    cgroup_identity.cgroup_absent("/gone.service", boot_id=boot)
                handle.side_effect = OSError("kernel handle unavailable")
                with self.assertRaisesRegex(OSError, "kernel handle unavailable"):
                    cgroup_identity.read_kernel_id("/probe.service", boot_id=boot)
