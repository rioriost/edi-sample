import ast
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID

import held_boot_install as guest
import held_closed_readback as closed
import prepare_held_boot as prep
from watch import P2, Rejected


_BY = "2026-12-03T08:00:00.000000Z"
_HOST = "vm-edi-horizondb-p3-edi-ha-a"
_PIN = "01" * 16


class PrepareHeldBootTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.scope = {
            "version": 2, "deployment_run": "p3-ediha-20261203t0650z", "expires_at": "2026-12-03T10:00:00Z",
            "not_before": _BY, "not_after": "2026-12-03T08:15:00.000000Z",
            "endpoint_ips": {"db": "10.66.0.68", "blob": "10.66.0.69", "bus": "10.66.0.70"},
            "hosts": {role: {"vm_id": str(UUID(int=100 + index)), "challenge": f"{index:032x}"}
                      for index, role in enumerate(closed.HOST_IPS, 1)},
        }

    def save_scope(self):
        raw = P2.json_bytes(self.scope)
        path = self.root / "scope.json"
        path.unlink(missing_ok=True)
        path.write_bytes(raw)
        path.chmod(0o400)
        return path, P2.digest(raw)

    def test_exact_role_assets_and_hashes_survive_rendering(self):
        path, pin = self.save_scope()
        a, b = self.root / "a", self.root / "b"
        output = prep.prepare(path, pin, a)
        self.assertEqual(prep.prepare(path, pin, b), output)
        self.assertEqual(json.loads((a / "manifest.json").read_bytes()), output)
        expected_assets = {name: (prep._LAB / name).read_bytes() for name in guest._FILES}
        self.assertEqual(output["assets"], {name: P2.digest(raw) for name, raw in expected_assets.items()})
        for role, expected in self.scope["hosts"].items():
            script = (a / f"{role}.sh").read_bytes()
            self.assertEqual(script, (b / f"{role}.sh").read_bytes())
            self.assertEqual(output["hosts"][role], {"vm_id": expected["vm_id"], "size": len(script),
                                                     "sha256": P2.digest(script)})
            body = script.removeprefix(prep._PROLOGUE).removesuffix(b"PY_HELD_BOOT_INSTALL\n")
            call = ast.parse(body).body[-1].exc.args[0]
            self.assertEqual([ast.literal_eval(arg) for arg in call.args],
                             [closed._vm_name(role), _BY, expected["challenge"], pin, expected_assets])
        with self.assertRaises(FileExistsError):
            prep.prepare(path, pin, a)

    def test_rejects_non_v2_changed_scope_and_shared_challenge_before_publication(self):
        output = self.root / "absent"
        path, pin = self.save_scope()
        with self.assertRaisesRegex(Rejected, "closed-scope-digest"):
            prep.prepare(path, "ab" * 32, output)
        self.scope["version"] = 1
        with self.assertRaisesRegex(Rejected, "install-requires-v2-scope"):
            prep.prepare(*self.save_scope(), output)
        self.scope["version"] = 2
        self.scope["hosts"]["a"]["challenge"] = self.scope["hosts"]["b"]["challenge"]
        with self.assertRaisesRegex(Rejected, "closed-duplicate-host-pin"):
            prep.prepare(*self.save_scope(), output)
        self.assertFalse(output.exists())


class HeldBootInstallTests(unittest.TestCase):
    def setUp(self):
        for name in ("getresuid", "getresgid"):
            self.enterContext(patch.object(guest.os, name, create=True, return_value=(0, 0, 0)))
        self.enterContext(patch.object(guest.sys, "platform", "linux"))
        self.clock = self.enterContext(patch.object(guest, "datetime", wraps=datetime))
        self.clock.now.return_value = datetime(2026, 12, 3, 7, tzinfo=timezone.utc)
        self.hostname = self.enterContext(patch.object(guest.socket, "gethostname", return_value=_HOST))
        self.run = self.enterContext(patch.object(guest, "_run", side_effect=self.run_tool))
        self.check_file = self.enterContext(patch.object(guest, "_check_file", return_value=True))
        self.enablement = self.enterContext(patch.object(guest, "_enabled", side_effect=[False, True]))
        self.write = self.enterContext(patch.object(guest, "_install_file"))
        self.assets = {name: name.encode() for name in guest._FILES}

    def run_tool(self, *args, **kwargs):
        if "show" in args:
            return b"inactive\n"
        if args == ("/usr/sbin/nft", "--version"):
            return b"nftables v1.0.9\n"
        return b""

    def install(self):
        guest._install(_HOST, _BY, _PIN, self.assets)

    def test_only_enablement_is_allowed_in_the_install_boot(self):
        self.install()
        changes = [args for args, _ in self.run.call_args_list if "enable" in args]
        self.assertEqual(changes, [(*guest._SYSTEMCTL, "--no-reload", "enable", "--", guest._RECEIPT)])
        self.assertFalse(any({"--now", "start", "restart", "daemon-reload"}.intersection(args)
                             for args, _ in self.run.call_args_list))

    def test_wrong_host_or_expired_media_never_runs_system_tools(self):
        self.hostname.return_value = _HOST + "-other"
        with self.assertRaisesRegex(guest.InstallError, "unexpected-host"):
            self.install()
        self.hostname.return_value = _HOST
        self.clock.now.return_value = datetime.fromisoformat(_BY)
        with self.assertRaisesRegex(guest.InstallError, "install-window-ended"):
            self.install()
        self.run.assert_not_called()
        self.write.assert_not_called()

    def test_drift_rejects_the_install_before_writing_even_with_missing_files(self):
        self.check_file.side_effect = [False, guest.InstallError("existing-file-drift")]
        with self.assertRaisesRegex(guest.InstallError, "existing-file-drift"):
            self.install()
        self.write.assert_not_called()
        self.enablement.assert_not_called()


if __name__ == "__main__":
    unittest.main()
