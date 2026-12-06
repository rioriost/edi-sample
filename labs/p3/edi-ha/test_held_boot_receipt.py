from contextlib import redirect_stderr, redirect_stdout
import errno
import io
import os
import pty
import select
import stat
import subprocess
import termios
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import held_boot_receipt as receipt


_CHALLENGE = "0123456789abcdef0123456789abcdef"
_BOOT = b"cd1868c0-7299-4395-a3f7-019409265e54\n"
_LINE = (b"p3-edi-held-boot-v1 0123456789abcdef0123456789abcdef "
         b"cd1868c0-7299-4395-a3f7-019409265e54 9071045 11542142\n")
_GUARD = "edi-held-imds.service"
_NETWORKD = "systemd-networkd.service"


class BootReceiptTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(receipt.sys, "platform", "linux"))
        self.uid = self.enterContext(patch.object(receipt.os, "getresuid", create=True, return_value=(0, 0, 0)))
        self.env = self.enterContext(patch.object(receipt, "_ENV_FILE"))
        self.env.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0)
        self.boot = self.enterContext(patch.object(receipt, "_BOOT_ID"))
        self.boot.open.side_effect = lambda _: io.BytesIO(_BOOT)
        self.run_command = self.enterContext(patch.object(receipt.subprocess, "run", side_effect=self.command))
        common = dict(
            LoadState="loaded", ActiveState="active", Result="success", NeedDaemonReload="no",
            NRestarts="0", ExecMainStatus="0", InactiveEnterTimestampMonotonic="0",
            ActiveExitTimestampMonotonic="0",
        )
        self.units = {
            _GUARD: dict(
                common, Id=_GUARD, SubState="exited", Type="oneshot", RemainAfterExit="yes",
                FragmentPath="/etc/systemd/system/edi-held-imds.service", DropInPaths="",
                InvocationID="77713bfcde544780812dbde61b609654", MainPID="0", ExecMainPID="238",
                ExecMainCode="1", InactiveExitTimestampMonotonic="7573183",
                ExecMainStartTimestampMonotonic="7570999", ExecMainExitTimestampMonotonic="9068505",
                ActiveEnterTimestampMonotonic="9071045",
                ExecStart=("{ path=/usr/bin/python3 ; "
                           "argv[]=/usr/bin/python3 -IB /opt/edi/held-host/host_imds_firewall.py --install ; "
                           "ignore_errors=no ; pid=238 ; code=exited ; status=0 }"),
            ),
            _NETWORKD: dict(
                common, Id=_NETWORKD, SubState="running", Type="notify-reload", RemainAfterExit="no",
                Requires=f"system.slice -.mount {_GUARD}",
                After=f"network-pre.target {_GUARD} systemd-networkd.socket",
                FragmentPath="/usr/lib/systemd/system/systemd-networkd.service",
                DropInPaths="/etc/systemd/system/systemd-networkd.service.d/10-edi-held-imds.conf",
                InvocationID="6c4c2fff1558466f9249fc26f553ca1a", MainPID="436", ExecMainPID="436",
                ExecMainCode="0", InactiveExitTimestampMonotonic="11542605",
                ExecMainStartTimestampMonotonic="11542142", ExecMainExitTimestampMonotonic="0",
                ActiveEnterTimestampMonotonic="11743786",
                ExecStart=("{ path=/usr/lib/systemd/systemd-networkd ; "
                           "argv[]=/usr/lib/systemd/systemd-networkd ; ignore_errors=no ; "
                           "pid=436 ; code=(null) ; status=0/0 }"),
            ),
        }
        self.commands = []
        self.verify = lambda cmd: subprocess.CompletedProcess(cmd, 0, b"held-imds-firewall: verified\n", b"")
        self.connect_results = iter(())
        self.alter_show = lambda data: data

    def command(self, cmd, **kwargs):
        self.assertEqual(kwargs["cwd"], "/")
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["env"], {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
        self.assertTrue(kwargs["capture_output"])
        self.assertGreater(kwargs["timeout"], 0)
        self.assertLessEqual(kwargs["timeout"], 8)
        if cmd[0] == "/usr/bin/systemctl":
            self.assertEqual(tuple(cmd[1:6]), ("--system", "--no-pager", "--no-ask-password", "show", "--all"))
            self.assertTrue(cmd[6].startswith("--property="))
            self.assertEqual(cmd[7], "--")
            unit = cmd[8]
            self.commands.append(unit)
            self.assertEqual(set(cmd[6].split("=", 1)[1].split(",")), set(self.units[unit]))
            data = "".join(f"{key}={value}\n" for key, value in self.units[unit].items()).encode("ascii")
            return subprocess.CompletedProcess(cmd, 0, self.alter_show(data), b"")
        if cmd[:3] == ("/usr/bin/python3", "-IB", "-c"):
            uid = int(cmd[-1])
            self.assertEqual((kwargs["user"], kwargs["group"], kwargs["extra_groups"]), (uid, uid, ()))
            self.commands.append(f"connect:{uid}")
            outcome = next(self.connect_results)
            if isinstance(outcome, Exception):
                raise outcome
            return subprocess.CompletedProcess(cmd, outcome, b"", b"")
        self.assertEqual(tuple(cmd), ("/usr/bin/python3", "-IB", "/opt/edi/held-host/host_imds_firewall.py"))
        self.commands.append("readback")
        return self.verify(cmd)

    def invoke(self, argv=None, *, expect_cli_error=False):
        stderr = io.StringIO()
        with io.TextIOWrapper(io.BytesIO(), encoding="ascii") as stdout:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                args = ["--challenge", _CHALLENGE] if argv is None else argv
                if expect_cli_error:
                    with self.assertRaises(SystemExit) as exc:
                        receipt.main(args)
                    result = exc.exception.code
                else:
                    result = receipt.main(args)
            return result, stdout.buffer.getvalue(), stderr.getvalue()

    def reject(self, message, argv=None):
        result, output, error = self.invoke(argv)
        self.assertEqual((result, output), (1, b""))
        self.assertIn(message, error)

    def test_exact_receipt_after_two_snapshots_and_read_only_verification(self):
        self.assertEqual(self.invoke(), (0, _LINE, ""))
        self.assertEqual(self.commands, [_GUARD, _NETWORKD, "readback", _GUARD, _NETWORKD])
        self.assertEqual(self.boot.open.call_count, 2)

    def test_opt_in_probe_brackets_unprivileged_timeout_and_revalidates_the_guard(self):
        self.connect_results = iter((0, 7, 0))
        with patch.object(receipt.time, "monotonic_ns", return_value=13012345000):
            status, line, stderr = self.invoke(["--challenge", _CHALLENGE, "--probe-imds"])
        self.assertEqual((status, line, stderr), (0, _LINE.replace(b"boot-v1", b"boot-v2").rstrip()
                                                  + b" 13012345\n", ""))
        self.assertEqual(self.commands, [_GUARD, _NETWORKD, "readback", "connect:0", "connect:65534",
                                         "connect:0", "readback", _GUARD, _NETWORKD])

    def test_opt_in_never_emits_a_receipt_on_a_connect_or_later_rule_failure(self):
        argv = ["--challenge", _CHALLENGE, "--probe-imds"]
        for results in ((5,), (0, 0), (0, 5), (0, 7, 5)):
            with self.subTest(results=results):
                self.connect_results = iter(results)
                self.reject("did not show root access and non-root timeout", argv)
        self.connect_results = iter((0, 7, 0))
        self.verify = Mock(side_effect=[
            subprocess.CompletedProcess([], 0, b"held-imds-firewall: verified\n", b""),
            subprocess.CompletedProcess([], 1, b"", b"drift\n"),
        ])
        self.reject("firewall readback failed", argv)

    def test_subprocess_failure_is_not_an_unprivileged_connection_timeout(self):
        argv = ["--challenge", _CHALLENGE, "--probe-imds"]
        for outcome, message in (
            (PermissionError(errno.EACCES, "denied"), f"subprocess failed (UID 65534, errno {errno.EACCES})"),
            (subprocess.TimeoutExpired("/usr/bin/python3", 3), "subprocess timed out (UID 65534)"),
            (4, "could not establish verified credentials (UID 65534)"),
        ):
            with self.subTest(message=message):
                self.commands.clear()
                self.connect_results = iter((0, outcome))
                self.reject(message, argv)
                self.assertEqual(self.commands[-2:], ["connect:0", "connect:65534"])

    def test_serial_receipt_is_readable_without_changing_terminal_flags(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        with os.fdopen(slave, "w", encoding="ascii") as serial:
            original = termios.tcgetattr(slave)
            original[1] |= termios.OPOST | termios.ONLCR
            termios.tcsetattr(slave, termios.TCSANOW, original)
            with redirect_stdout(serial):
                self.assertEqual(receipt.main(["--challenge", _CHALLENGE]), 0)
            ready, _, _ = select.select([master], [], [], 1)
            self.assertEqual(ready, [master])
            self.assertEqual(os.read(master, 8192), _LINE.removesuffix(b"\n") + b"\r\n")
            self.assertEqual(termios.tcgetattr(slave), original)

    def test_invalid_or_repeated_challenge_and_nonroot_do_not_run_commands(self):
        for args in ([], ["--challenge", "0" * 32], ["--challenge", _CHALLENGE.upper()],
                     ["--challenge", _CHALLENGE + "\n"], ["--challenge", _CHALLENGE] * 2):
            with self.subTest(args=args):
                result, output, _ = self.invoke(args, expect_cli_error=True)
                self.assertEqual((result, output), (2, b""))
        self.uid.return_value = (1000, 0, 0)
        self.reject("UID 0")
        self.run_command.assert_not_called()

    def test_nonprivate_environment_or_noncanonical_boot_id_produces_nothing(self):
        self.env.lstat.return_value.st_mode = stat.S_IFREG | 0o644
        self.reject("private root:root")
        self.env.lstat.return_value.st_mode = stat.S_IFREG | 0o600
        for boot in (_BOOT.upper(), _BOOT.rstrip(), _BOOT + b"\n", b"00000000-0000-0000-0000-000000000000\n"):
            with self.subTest(boot=boot):
                self.boot.open.side_effect = lambda _: io.BytesIO(boot)
                self.reject("invalid kernel boot ID")
        self.run_command.assert_not_called()

    def test_failed_stale_restarted_or_other_units_cannot_pass(self):
        for unit, key, value, error in (
            (_GUARD, "Result", "exit-code", "not active and successful"),
            (_GUARD, "ExecMainCode", "2", "did not exit successfully"),
            (_GUARD, "MainPID", "238", "did not exit successfully"),
            (_GUARD, "ExecMainExitTimestampMonotonic", "7571900", "stale exit status"),
            (_GUARD, "FragmentPath", "/run/systemd/system/edi-held-imds.service", "not loaded as reviewed"),
            (_GUARD, "NeedDaemonReload", "yes", "not loaded as reviewed"),
            (_GUARD, "InactiveEnterTimestampMonotonic", "7500000", "previous stop or restart"),
            (_NETWORKD, "FragmentPath", "/etc/systemd/system/systemd-networkd.service", "not loaded as reviewed"),
            (_NETWORKD, "DropInPaths", "/run/systemd/system/10-edi-held-imds.conf", "not loaded as reviewed"),
            (_NETWORKD, "Requires", "system.slice -.mount", "missing guard dependency"),
            (_NETWORKD, "After", _GUARD + ".bak", "missing guard dependency"),
            (_NETWORKD, "MainPID", "612", "not running"),
            (_NETWORKD, "ExecStart", self.units[_NETWORKD]["ExecStart"].replace(" ; ignore", " --fake ; ignore"),
             "unexpected ExecStart"),
            (_NETWORKD, "NRestarts", "1", "previous stop or restart"),
        ):
            with self.subTest(unit=unit, key=key), patch.dict(self.units[unit], {key: value}):
                self.commands.clear()
                self.reject(error)
                self.assertNotIn("readback", self.commands)

    def test_only_strictly_ordered_positive_canonical_timestamps_pass(self):
        for value, error in (("0", "invalid ActiveEnter"), ("09071045", "invalid ActiveEnter"),
                             ("11542142", "did not precede"), ("11700000", "did not precede")):
            with self.subTest(value=value), patch.dict(self.units[_GUARD], ActiveEnterTimestampMonotonic=value):
                self.reject(error)
        self.assertNotIn("readback", self.commands)

    def test_malformed_systemctl_results_are_rejected(self):
        for transform, error in (
            (lambda data: data + b"MainPID=0\n", "malformed systemctl properties"),
            (lambda data: data.replace(b"Result=success\n", b""), "incomplete systemctl properties"),
            (lambda data: data.rstrip(), "malformed systemctl reply"),
            (lambda data: data + b"x" * 8192, "systemctl show failed"),
        ):
            with self.subTest(error=error):
                self.alter_show = transform
                self.reject(error)
        self.assertNotIn("readback", self.commands)

    def test_missing_drifted_or_timed_out_firewall_readback_never_emits(self):
        failures = (
            FileNotFoundError(), subprocess.TimeoutExpired("/usr/bin/python3", 8),
            subprocess.CompletedProcess([], 1, b"", b"nft table missing or drifted\n"),
            subprocess.CompletedProcess([], 0, b"unexpected output\n", b""),
        )
        for outcome in failures:
            with self.subTest(outcome=outcome):
                self.commands.clear()
                self.verify = Mock(side_effect=[outcome])
                self.reject("firewall readback")
                self.assertEqual(self.commands, [_GUARD, _NETWORKD, "readback"])

    def test_unit_invocation_or_boot_change_during_readback_rejects_receipt(self):
        for changed in (_GUARD, _NETWORKD, "boot"):
            def readback(cmd):
                if changed == "boot":
                    self.boot.open.side_effect = lambda _: io.BytesIO(b"0" + _BOOT[1:])
                else:
                    self.units[changed]["InvocationID"] = "ab" * 16
                return subprocess.CompletedProcess(cmd, 0, b"held-imds-firewall: verified\n", b"")

            with self.subTest(changed=changed), patch.dict(self.units.get(changed, {})):
                self.verify = readback
                self.commands.clear()
                self.reject("changed during readback")
                self.assertEqual(self.commands, [_GUARD, _NETWORKD, "readback", _GUARD, _NETWORKD])


if __name__ == "__main__":
    unittest.main()
