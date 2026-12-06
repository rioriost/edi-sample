from copy import deepcopy
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID

import held_closed_readback as closed
import prepare_held_boot as prepare
import verify_held_install as install
from watch import P2, Rejected, wall_text


_RUN = datetime(2026, 12, 3, 7, tzinfo=timezone.utc)


def _at(offset):
    return wall_text(_RUN + timedelta(seconds=offset))


class HeldInstallReadbackTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        scope_path = root / "scope.json"
        self.dir = root / "evidence"
        self.scope = {
            "version": 2, "deployment_run": "p3-ediha-20261203t0700z", "expires_at": "2026-12-03T09:00:00Z",
            "not_before": _at(600), "not_after": _at(900),
            "endpoint_ips": {"db": "10.66.0.68", "blob": "10.66.0.69", "bus": "10.66.0.70"},
            "hosts": {role: {"vm_id": str(UUID(int=index + 256)), "challenge": f"{index:032x}"}
                      for index, role in enumerate(closed.HOST_IPS, 1)},
        }
        raw = P2.json_bytes(self.scope)
        scope_path.write_bytes(raw)
        scope_path.chmod(0o400)
        self.scope_pin = P2.digest(raw)
        self.manifest = prepare.prepare(scope_path, self.scope_pin, self.dir)
        self.manifest_pin = P2.digest((self.dir / "manifest.json").read_bytes())
        self.put("scope.json", raw)
        self.group = {
            "id": closed._GROUP, "name": f"rg-{closed.ENVIRONMENT}", "location": "japaneast",
            "tags": {"azd-env-name": closed.ENVIRONMENT, "workload": "edi-horizondb", "purpose": "p3-edi-ha-lab",
                     "topology": "held", "ediHaStage": "install", "runId": self.scope["deployment_run"],
                     "expiresAt": self.scope["expires_at"]},
        }
        self.views = {}
        self.responses = {}
        self.record = {
            "version": 2, "scope_sha256": self.scope_pin, "manifest_sha256": self.manifest_pin,
            "baseline_at": _at(1), "group_sha256": self.put("group.json", self.group), "hosts": {},
        }
        for index, (role, host) in enumerate(self.scope["hosts"].items(), 1):
            name = closed._vm_name(role)
            self.views[role] = view = {
                "id": f"{closed._COMPUTE}/{name}", "name": name, "vmId": host["vm_id"].upper(),
                "location": "japaneast", "provisioningState": "Succeeded",
                "networkProfile": {"networkInterfaces": [{"id": closed._nic_id(role)}]},
                "diagnosticsProfile": {"bootDiagnostics": {"enabled": True}},
                "instanceView": {"statuses": [{"code": "PowerState/running"}]},
            }
            line = f"p3-held-boot-install-ok host={name} challenge={host['challenge']} scope_sha256={self.scope_pin}"
            if index % 2:
                status = [{"code": install._STDOUT, "level": "Info", "message": line + "\n"},
                          {"code": install._STDERR, "level": "Info", "message": ""}]
            else:
                status = [{"code": install._COMBINED, "level": "Info",
                           "message": f"Enable succeeded: \r\n[stdout]\r\n{line}\r\n\r\n[stderr]\r\n"}]
            self.responses[role] = {"value": status}
            self.record["hosts"][role] = {
                "before_at": _at(2), "action_started_at": _at(3), "action_returned_at": _at(4), "after_at": _at(5),
                "exit_code": 0, "script_sha256": self.manifest["hosts"][role]["sha256"],
                "before_sha256": self.put(f"{role}.before.json", view),
                "response_sha256": self.put(f"{role}.result.json", self.responses[role]),
                "after_sha256": self.put(f"{role}.after.json", view),
            }
        self.record["inventory_sha256"] = self.put("inventory.json", list(self.views.values()))

    def put(self, name, data):
        raw = data if isinstance(data, bytes) else P2.json_bytes(data)
        path = self.dir / name
        path.unlink(missing_ok=True)
        path.write_bytes(raw)
        path.chmod(0o400)
        return P2.digest(raw)

    def verify(self, *, pin=None):
        actual = self.put("install.json", self.record)
        return install.verify(self.dir, self.scope_pin, self.manifest_pin, actual if pin is None else pin)

    def test_exact_pinned_media_and_both_terminal_wrappers_for_all_hosts(self):
        result = self.verify()
        self.assertEqual(result["status"], "held-install-readbacks-verified")
        self.assertEqual(result["deployment_run"], self.scope["deployment_run"])
        self.assertEqual(result["hosts"], {
            role: {"vm_id": host["vm_id"], "script_sha256": self.manifest["hosts"][role]["sha256"],
                   "response_sha256": self.record["hosts"][role]["response_sha256"]}
            for role, host in self.scope["hosts"].items()
        })

    def test_swapped_output_failed_status_truncation_and_stderr_cannot_pass(self):
        role = "a"
        for change in ("swap", "warning", "extra-stdout", "stderr", "partial", "duplicate", "azure-error"):
            result = deepcopy(self.responses[role])
            with self.subTest(change=change):
                if change == "swap":
                    result = self.responses["b"]
                elif change == "warning":
                    result["value"][0]["level"] = "Warning"
                elif change == "extra-stdout":
                    result["value"][0]["message"] += "another line\n"
                elif change == "stderr":
                    result["value"][-1]["message"] += "bad"
                elif change == "partial":
                    result["value"][0]["message"] = result["value"][0]["message"][20:]
                elif change == "duplicate":
                    result["value"][-1] = result["value"][0]
                else:
                    result["error"] = {"code": "Conflict"}
                self.record["hosts"][role]["response_sha256"] = self.put(f"{role}.result.json", result)
                with self.assertRaisesRegex(Rejected, "a:install-action-"):
                    self.verify()
        self.record["hosts"][role]["response_sha256"] = self.put(f"{role}.result.json", self.responses[role])
        combined = next(role for role, response in self.responses.items() if len(response["value"]) == 1)
        result = deepcopy(self.responses[combined])
        result["value"][0]["message"] += "\r\n"
        self.record["hosts"][combined]["response_sha256"] = self.put(f"{combined}.result.json", result)
        with self.assertRaisesRegex(Rejected, f"{combined}:install-action-receipt"):
            self.verify()

    def test_install_scope_requires_same_running_identity_free_vm_before_and_after(self):
        role = "sql-observer"
        for phase, update, reason in (
            ("before", {"vmId": self.scope["hosts"]["a"]["vm_id"]}, "closed-vm"),
            ("after", {"identity": {"type": "SystemAssigned"}}, "closed-vm-identity"),
            ("after", {"instanceView": {"statuses": [{"code": "PowerState/deallocated"}]}}, "closed-vm-power"),
            ("after", {"instanceView": {"statuses": [
                {"code": "PowerState/running"}, {"code": "provisioningState/failed"}]}}, "install-vm-status-conflict"),
        ):
            with self.subTest(phase=phase, reason=reason):
                view = {**self.views[role], **update}
                self.record["hosts"][role][f"{phase}_sha256"] = self.put(f"{role}.{phase}.json", view)
                with self.assertRaisesRegex(Rejected, f"{role}:{reason}"):
                    self.verify()
                self.record["hosts"][role][f"{phase}_sha256"] = self.put(f"{role}.{phase}.json", self.views[role])
        self.group["tags"]["ediHaStage"] = "closed"
        self.record["group_sha256"] = self.put("group.json", self.group)
        with self.assertRaisesRegex(Rejected, "closed-group"):
            self.verify()

    def test_after_cutoff_failed_cli_and_modified_media_or_observation_fail(self):
        role = "a"
        original = self.record["hosts"][role].copy()
        for field, value, reason in (
            ("before_at", _at(0), "install-action-window"),
            ("action_started_at", _at(4), "install-action-window"),
            ("after_at", self.scope["not_before"], "install-action-window"),
            ("exit_code", 1, "install-action-exit"),
            ("exit_code", False, "install-action-exit"),
            ("script_sha256", self.manifest["hosts"]["b"]["sha256"], "install-media"),
        ):
            with self.subTest(field=field, value=value):
                self.record["hosts"][role] = {**original, field: value}
                with self.assertRaisesRegex(Rejected, f"{role}:{reason}"):
                    self.verify()
        self.record["hosts"][role] = original
        path = self.dir / f"{role}.sh"
        self.put(path.name, path.read_bytes() + b"\n")
        with self.assertRaisesRegex(Rejected, "a:install-record-digest"):
            self.verify()
        with self.assertRaisesRegex(Rejected, "install-record-digest"):
            self.verify(pin="f" * 64)

    def test_missing_host_fails_cli_without_echoing_capture(self):
        del self.record["hosts"]["bus-observer"]
        install_pin = self.put("install.json", self.record)
        command = [sys.executable, "-EsB", install.__file__, self.dir, self.scope_pin, self.manifest_pin, install_pin]
        result = subprocess.run(command, env={"PATH": os.defpath}, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'"status":"rejected"', result.stdout)
        self.assertNotIn(b"p3-held-boot-install-ok", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
