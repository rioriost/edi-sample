from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID

import held_closed_readback as closed
from test_held_effective_nsg import response_for
from watch import P2, Rejected, wall_text


_START = datetime(2026, 11, 30, 5, tzinfo=timezone.utc)
_PINS = {"db": "10.66.0.68", "blob": "10.66.0.69", "bus": "10.66.0.70"}


def _at(offset):
    return wall_text(_START + timedelta(seconds=offset))


class HeldClosureReadbackTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(TemporaryDirectory()))
        self.scope = {
            "version": 1, "deployment_run": "p3-ediha-20261130t0500z", "expires_at": "2026-11-30T07:00:00Z",
            "not_before": _at(0), "not_after": _at(90), "endpoint_ips": _PINS,
            "hosts": {role: {"vm_id": str(UUID(int=0xf0ff + index)), "challenge": f"{index:032x}"}
                      for index, role in enumerate(closed.HOST_IPS, 1)},
        }
        name = f"rg-{closed.ENVIRONMENT}"
        self.group_body = {"id": closed._GROUP, "name": name, "location": "japaneast", "tags": {
            "azd-env-name": closed.ENVIRONMENT, "workload": "edi-horizondb", "purpose": "p3-edi-ha-lab",
            "topology": "held", "ediHaStage": "closed", "runId": self.scope["deployment_run"],
            "expiresAt": self.scope["expires_at"],
        }}
        self.vms = {}
        self.boottimes = {}
        for index, (role, host) in enumerate(self.scope["hosts"].items(), 100):
            name = f"vm-{closed.ENVIRONMENT}-{role}"
            self.vms[role] = vm = {
                "id": f"{closed._COMPUTE}/{name}", "name": name, "vmId": host["vm_id"].upper(),
                "location": "japaneast", "provisioningState": "Succeeded",
                "networkProfile": {"networkInterfaces": [
                    {"id": f"{closed._NETWORK}/networkInterfaces/nic-{closed.ENVIRONMENT}-{role}-runner"}]},
                "diagnosticsProfile": {"bootDiagnostics": {"enabled": True}},
            }
            self.put(f"{role}.before.json", self.power(vm, "deallocated"))
            self.put(f"{role}.before.boot.log", b"earlier boot log\r\n")
            self.put(f"{role}.running.json", self.power(vm, "running"))
            self.put(f"{role}.running-confirmed.json", self.power(vm, "running"))
            self.put(f"{role}.deallocated.json", self.power(vm, "deallocated"))
            self.put(f"{role}.effective-nsg.json", response_for(role, _PINS))
            self.put(f"{role}.timeline.json", {"serial_before": _at(0), "before": _at(1), "running": _at(2), "effective_nsg": _at(4),
                                               "serial": _at(3), "running_confirmed": _at(5), "deallocated": _at(6)})
            self.boottimes[role] = str(UUID(int=index))
            self.boot_log(role)
        for phase in ("before", "running", "deallocated"):
            self.put(f"{phase}.group.json", self.group_body)
            self.put(f"{phase}.inventory.json", list(self.vms.values()))
        self.scope_pin = self.put("scope.json", self.scope)

    def put(self, name, data):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode("ascii")
        path = self.dir / name
        path.unlink(missing_ok=True)
        path.write_bytes(raw)
        path.chmod(0o400)
        return P2.digest(raw)

    def boot_log(self, role, *, boot_id=None, challenge=None, guard=120, networkd=122, ending=b"\r\n",
                 version=None, probe=124):
        boot = boot_id or self.boottimes[role]
        challenge = challenge or self.scope["hosts"][role]["challenge"]
        version = self.scope["version"] if version is None else version
        proof = f" {probe}" if version == 2 else ""
        receipt = f"p3-edi-held-boot-v{version} {challenge} {boot} {guard} {networkd}{proof}".encode("ascii") + ending
        self.put(f"{role}.boot.log", b"earlier boot log\r\n" + receipt)

    @staticmethod
    def power(vm, power):
        code = "ProvisioningState/succeeded" if power is None else f"PowerState/{power}"
        return {**vm, "instanceView": {"statuses": [{"code": code}]}}

    def verify(self):
        return closed.verify(self.dir, self.scope_pin)

    def test_exact_seven_hosts_bind_own_subnet_nic_check_and_receipts(self):
        result = self.verify()
        self.assertEqual(result["status"], "closed-boot-readbacks-verified")
        self.assertEqual(result["scope_sha256"], self.scope_pin)
        self.assertEqual({key: host["boot_id"] for key, host in result["hosts"].items()}, self.boottimes)
        self.put("a.effective-nsg.json", response_for("b", _PINS))
        with self.assertRaisesRegex(Rejected, "a:closed-effective-nsg"):
            self.verify()
        wrong_pe = response_for("a", {**_PINS, "bus": "10.66.0.71"})
        self.put("a.effective-nsg.json", wrong_pe)
        with self.assertRaisesRegex(Rejected, "a:closed-effective-nsg"):
            self.verify()

    def test_probe_scope_rejects_an_order_only_receipt_or_unordered_probe_on_any_host(self):
        self.scope["version"] = 2
        self.scope_pin = self.put("scope.json", self.scope)
        for role in self.scope["hosts"]:
            self.boot_log(role)
        result = self.verify()
        self.assertEqual(result["version"], 2)
        self.assertEqual({host["imds_probe_completed_us"] for host in result["hosts"].values()}, {124})
        self.boot_log("b", version=1)
        with self.assertRaisesRegex(Rejected, "b:closed-boot-receipt"):
            self.verify()
        self.boot_log("b", probe=121)
        with self.assertRaisesRegex(Rejected, "b:closed-imds-probe-order"):
            self.verify()

    def test_wrong_role_stale_or_truncated_boot_cannot_pass(self):
        for inputs, step in (
            ({"challenge": self.scope["hosts"]["a"]["challenge"]}, "closed-boot-receipt"),
            ({"ending": b""}, "closed-boot-receipt"),
            ({"guard": 122}, "closed-boot-order"),
            ({"boot_id": self.boottimes["a"]}, "closed-duplicate-boot"),
        ):
            with self.subTest(inputs=inputs):
                self.boot_log("b", **inputs)
                with self.assertRaisesRegex(Rejected, step):
                    self.verify()
        self.boot_log("b")
        path = self.dir / "b.boot.log"
        self.put(path.name, path.read_bytes() * 2)
        with self.assertRaisesRegex(Rejected, "b:closed-boot-receipt-count"):
            self.verify()

    def test_refuses_a_preexisting_boot_receipt_and_requires_both_running_views(self):
        boot = (self.dir / "a.boot.log").read_bytes()
        self.put("a.before.boot.log", boot)
        with self.assertRaisesRegex(Rejected, "a:closed-boot-baseline"):
            self.verify()
        self.put("a.before.boot.log", b"earlier boot log\r\n")
        for state in ("deallocated", None):
            with self.subTest(state=state):
                self.put("a.running-confirmed.json", self.power(self.vms["a"], state))
                with self.assertRaisesRegex(Rejected, "a:closed-vm-power"):
                    self.verify()

    def test_identity_change_or_missing_deallocation_blocks_the_entire_set(self):
        role = "sql-observer"
        running = self.power(self.vms[role], "running")
        for changes, step in (
            ({"identity": {"type": "None", "userAssignedIdentities": {"/other": {}}}}, "closed-vm-identity"),
            ({"vmId": self.scope["hosts"]["a"]["vm_id"]}, "closed-vm"),
        ):
            with self.subTest(changes=changes):
                self.put(f"{role}.running.json", {**running, **changes})
                with self.assertRaisesRegex(Rejected, f"{role}:{step}"):
                    self.verify()
        self.put(f"{role}.running.json", running)
        self.put(f"{role}.deallocated.json", running)
        with self.assertRaisesRegex(Rejected, f"{role}:closed-vm-power"):
            self.verify()

    def test_capture_time_and_independently_pinned_scope_are_enforced(self):
        changed = deepcopy(self.scope)
        changed["endpoint_ips"]["db"] = "10.66.0.71"
        self.put("scope.json", changed)
        with self.assertRaisesRegex(Rejected, "closed-scope-digest"):
            self.verify()
        self.put("scope.json", self.scope)
        path = self.dir / "a.timeline.json"
        timeline = json.loads(path.read_bytes())
        self.put(path.name, {**timeline, "serial": _at(0)})
        with self.assertRaisesRegex(Rejected, "a:closed-capture-order"):
            self.verify()
        self.put(path.name, {**timeline, "deallocated": _at(90)})
        with self.assertRaisesRegex(Rejected, "a:closed-capture-order"):
            self.verify()

    def test_requires_exact_inventory_and_managed_boot_diagnostics(self):
        inventory = list(self.vms.values())
        self.put("deallocated.inventory.json", [*inventory[:-1], inventory[0]])
        with self.assertRaisesRegex(Rejected, "closed-vm-inventory"):
            self.verify()
        vm = inventory[0]
        inventory[0] = {**vm, "diagnosticsProfile": {"bootDiagnostics": {"enabled": True, "storageUri": "x"}}}
        self.put("deallocated.inventory.json", inventory)
        with self.assertRaisesRegex(Rejected, "closed-vm"):
            self.verify()
