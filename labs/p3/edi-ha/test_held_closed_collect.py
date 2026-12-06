from collections import Counter
from datetime import timedelta
import subprocess
from unittest import TestCase
from unittest.mock import patch

import held_closed_collect as collector
import test_held_closed_readback as fixture
from test_held_effective_nsg import cli_response_for
from watch import P2, Rejected


class HeldClosureCollectorTests(TestCase):
    def setUp(self):
        source = fixture.HeldClosureReadbackTests()
        self.addCleanup(source.doCleanups)
        source.setUp()
        self.source = source
        self.dir = source.dir / "new-closure"
        self.scope_path = source.dir / "scope.json"
        source.scope["not_after"] = fixture._at(600)
        self.pin = source.put("scope.json", source.scope)
        self.now = fixture._START
        self.power = "deallocated"
        self.logs = {}
        self.calls = []
        self.serial_calls = Counter()
        self.request_tick = 0

    def fake_az(self, command, target, *, timeout, limit, output):
        self.calls.append((command, target, output))
        self.assertGreater(timeout, 0)
        if command == ("group", "show"):
            self.assertEqual(target, ("--name", f"rg-{collector.ENVIRONMENT}"))
            return P2.json_bytes(self.source.group_body)
        if command == ("vm", "list"):
            self.assertEqual(target, ("--resource-group", f"rg-{collector.ENVIRONMENT}"))
            return P2.json_bytes(list(self.source.vms.values()))
        self.assertEqual(target[0], "--ids")
        for role, vm in self.source.vms.items():
            if target[1] == vm["id"]:
                if command == ("vm", "get-instance-view"):
                    return P2.json_bytes(self.source.power(vm, self.power))
                self.assertEqual(command, ("vm", "boot-diagnostics", "get-boot-log"))
                self.assertEqual(output, "tsv")
                self.serial_calls[role] += 1
                if role in self.logs:
                    return self.logs[role](self.serial_calls[role])
                name = "boot.log" if self.power == "running" else "before.boot.log"
                raw = (self.source.dir / f"{role}.{name}").read_bytes()
                return repr(raw).encode("ascii") + b"\n"
            if target[1] == collector._nic_id(role):
                self.assertEqual(command, ("network", "nic", "list-effective-nsg"))
                self.assertEqual(output, "json")
                return (self.source.dir / f"{role}.effective-nsg.json").read_bytes()
        self.fail(f"unexpected Azure target {target!r}")

    def phase(self, phase, seconds=0, **kwargs):
        self.now = fixture._START + timedelta(seconds=seconds)
        defaults = {"az": self.fake_az, "clock": lambda: self.now,
                    "monotonic": lambda: self.request_tick, "sleep": lambda _: None}
        if phase == "before":
            defaults["scope_path"] = self.scope_path
        return collector.collect(phase, self.dir, self.pin, **{**defaults, **kwargs})

    def test_exact_three_phase_readbacks_are_published_after_final_read(self):
        self.source.scope["version"] = 2
        self.pin = self.source.put("scope.json", self.source.scope)
        for role in self.source.vms:
            self.source.put(f"{role}.effective-nsg.json", cli_response_for(role, self.source.scope["endpoint_ips"]))
            self.source.boot_log(role)
        self.assertEqual(self.phase("before")["status"], "closed-before-captured")
        self.assertFalse((self.dir / "verified").exists())
        self.power = "running"
        role = "a"
        log = (self.source.dir / f"{role}.boot.log").read_bytes()
        interim = b"startup in progress\n"
        self.logs[role] = lambda count: interim if count == 2 else log
        self.assertEqual(self.phase("running", 20)["status"], "closed-running-captured")
        self.assertEqual(self.serial_calls[role], 3)
        self.assertFalse((self.dir / "verified").exists())
        self.power = "deallocated"
        receipt = self.phase("deallocated", 100)
        self.assertEqual(receipt["status"], "closed-boot-readbacks-verified")
        self.assertEqual(receipt["version"], 2)
        self.assertEqual([host["imds_probe_completed_us"] for host in receipt["hosts"].values()], [124] * 7)
        verified = self.dir / "verified"
        self.assertFalse((self.dir / "pending").exists())
        self.assertTrue((verified / "b.boot-cli.tsv").read_bytes().startswith(b"b'"))
        self.assertEqual((verified / "a.boot-first-cli.tsv").read_bytes(), interim)
        self.assertEqual((verified / "b.boot.log").read_bytes(), (self.source.dir / "b.boot.log").read_bytes())
        self.assertEqual((verified / "b.boot.log").stat().st_mode & 0o777, 0o400)
        self.assertEqual(Counter(call[0] for call in self.calls), {
            ("group", "show"): 3, ("vm", "list"): 3, ("vm", "get-instance-view"): 28,
            ("network", "nic", "list-effective-nsg"): 7, ("vm", "boot-diagnostics", "get-boot-log"): 15,
        })

    def test_administrative_allow_on_one_host_blocks_publication(self):
        self.phase("before")
        self.power = "running"
        response = cli_response_for("b", self.source.scope["endpoint_ips"])
        response["value"][2]["effectiveSecurityRules"][0]["access"] = "AlwaysAllow"
        name = "b.effective-nsg.json"
        self.source.put(name, response)
        expected = (self.source.dir / name).read_bytes()
        with self.assertRaisesRegex(Rejected, "b:closed-effective-nsg"):
            self.phase("running", 20)
        pending = self.dir / "pending"
        self.assertEqual((pending / name).read_bytes(), expected)
        self.assertEqual((pending / name).stat().st_mode & 0o777, 0o400)
        self.assertEqual((pending / "b.running.json").read_bytes(),
                         P2.json_bytes(self.source.power(self.source.vms["b"], "running")))
        self.assertFalse((pending / "running.complete.json").exists())
        with self.assertRaises(FileExistsError):
            self.phase("running", 21)
        self.assertEqual((pending / name).read_bytes(), expected)
        self.power = "deallocated"
        with self.assertRaisesRegex(Rejected, "closed-running-capture-required"):
            self.phase("deallocated", 100)
        self.assertFalse((self.dir / "verified").exists())

    def test_bad_receipt_keeps_original_serial_for_diagnosis_only(self):
        self.phase("before")
        self.power = "running"
        bad_log = (self.source.dir / "a.boot.log").read_bytes()
        raw = repr(bad_log).encode("ascii") + b"\n"
        self.logs["b"] = lambda _: raw
        with self.assertRaisesRegex(Rejected, "b:closed-boot-receipt"):
            self.phase("running", 20)
        pending = self.dir / "pending"
        self.assertEqual((pending / "b.boot-cli.tsv").read_bytes(), raw)
        self.assertFalse((pending / "running.complete.json").exists())
        self.assertFalse((self.dir / "verified").exists())

    def test_preexisting_receipt_blocks_start_and_failed_phase_not_replaced(self):
        self.logs["a"] = lambda _: (self.source.dir / "a.boot.log").read_bytes()
        with self.assertRaisesRegex(Rejected, "a:closed-boot-baseline"):
            self.phase("before")
        with self.assertRaises(FileExistsError):
            self.phase("before")
        with self.assertRaisesRegex(Rejected, "closed-before-capture-required"):
            self.phase("running", 20)
        self.assertFalse((self.dir / "verified").exists())

    def test_running_waits_for_exact_vm_that_temporarily_has_no_power_state(self):
        self.phase("before")
        self.power = "running"
        host = self.source.vms["a"]
        updating = {**host, "provisioningState": "Updating"}
        lists = [updating]
        views = [self.source.power(updating, None), self.source.power(host, "deallocated"),
                 self.source.power(host, "starting"), self.source.power(updating, "running"),
                 self.source.power(updating, "running")]

        def during_start(command, target, **kwargs):
            if command == ("vm", "list"):
                return P2.json_bytes([lists.pop(0), *(vm for vm in self.source.vms.values() if vm != host)])
            if command == ("vm", "get-instance-view") and target[1] == host["id"]:
                return P2.json_bytes(views.pop(0))
            if command == ("network", "nic", "list-effective-nsg") and target[1] == collector._nic_id("a"):
                self.assertEqual(views, [self.source.power(updating, "running")])
            return self.fake_az(command, target, **kwargs)

        self.assertEqual(self.phase("running", 20, az=during_start)["status"], "closed-running-captured")
        self.assertEqual((lists, views), ([], []))
        self.assertFalse((self.dir / "verified").exists())
        self.power = "deallocated"
        self.assertEqual(self.phase("deallocated", 100)["status"], "closed-boot-readbacks-verified")

    def test_pending_start_does_not_poll_wrong_identity_ambiguous_or_stopping_vm(self):
        role = "a"
        host = self.source.vms[role]
        no_power = self.source.power(host, None)
        for view, step in (
            ({**no_power, "identity": {"type": "UserAssigned"}}, "closed-vm-identity"),
            ({**no_power, "vmId": self.source.scope["hosts"]["b"]["vm_id"]}, "closed-vm"),
            ({**no_power, "instanceView": {"statuses": [{"code": "PowerState/running"}] * 2}}, "closed-vm-power"),
            (self.source.power(host, "stopping"), "closed-vm-power"),
        ):
            with self.subTest(step=step, view=view):
                def read(command, *_args, **_kwargs):
                    self.assertEqual(command, ("vm", "get-instance-view"))
                    return P2.json_bytes(view), self.now

                with self.assertRaisesRegex(Rejected, f"a:{step}"):
                    collector._capture_host("running", role, self.source.scope["hosts"][role],
                                            self.source.scope["endpoint_ips"], read,
                                            lambda: self.fail("unexpected retry"),
                                            lambda *_: self.fail("sealed invalid VM readback"))

    def test_no_running_proof_if_power_state_stays_unavailable(self):
        self.phase("before")
        self.power = "running"
        host = self.source.vms["a"]

        def unavailable(command, target, **kwargs):
            if command == ("vm", "get-instance-view") and target[1] == host["id"]:
                return P2.json_bytes(self.source.power(host, None))
            if command == ("network", "nic", "list-effective-nsg") and target[1] == collector._nic_id("a"):
                self.fail("effective rules requested before VM running")
            return self.fake_az(command, target, **kwargs)

        def until_cutoff(seconds):
            self.request_tick += seconds

        with self.assertRaisesRegex(Rejected, "closed-collector-cutoff"):
            self.phase("running", 479, az=unavailable, sleep=until_cutoff)
        pending = self.dir / "pending"
        self.assertTrue((pending / "running.attempted").is_file())
        self.assertFalse((pending / "running.complete.json").exists())
        self.assertFalse((self.dir / "verified").exists())

    def test_wrong_window_and_late_probe_do_not_publish_success(self):
        with self.assertRaisesRegex(Rejected, "closed-collector-window"):
            self.phase("before", 480)
        self.assertEqual(self.calls, [])
        self.phase("before")
        self.power = "running"

        def late_read(*args, **kwargs):
            raw = self.fake_az(*args, **kwargs)
            self.request_tick = 500
            return raw

        with self.assertRaisesRegex(Rejected, "closed-collector-cutoff"):
            self.phase("running", 15, az=late_read)
        with self.assertRaises(FileExistsError):
            self.phase("running", 15)
        self.assertFalse((self.dir / "verified").exists())

    def test_no_final_output_without_explicit_deallocation(self):
        self.phase("before")
        self.power = "running"
        self.phase("running", 20)
        self.power = None
        with self.assertRaisesRegex(Rejected, "closed-vm-power"):
            self.phase("deallocated", 100)
        self.assertFalse((self.dir / "verified").exists())

    def test_cli_shape_and_failure_do_not_use_unpinned_defaults(self):
        command = ("network", "nic", "list-effective-nsg")
        target = ("--ids", collector._nic_id("a"))
        result = subprocess.CompletedProcess([], 0, stdout=b"[]", stderr=b"")
        with patch.object(collector.subprocess, "run", return_value=result) as run:
            self.assertEqual(collector._read_az(command, target, timeout=1, output="json", limit=2), b"[]")
            run.assert_called_once_with(
                ("az", *command, *target, "--subscription", collector.SUBSCRIPTION, "--only-show-errors", "--output",
                 "json"), stdin=subprocess.DEVNULL, capture_output=True, timeout=1, check=True,
            )
        with patch.object(collector.subprocess, "run", side_effect=subprocess.TimeoutExpired("az", 1)):
            with self.assertRaisesRegex(Rejected, "closed-azure-network-nic-list-effective-nsg"):
                collector._read_az(command, target, timeout=1, output="json", limit=2)
