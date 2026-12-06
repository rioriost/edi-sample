from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import closed_boot as boot
from test_verify_azure_readback import CHALLENGE, PE, admin_ipv6_profile, closed_profile, ready_profiles
from verify_azure_readback import BOOTSTRAP, READY_MODELS, check_verified_boot


START = ("vm", "start", "--no-wait")
STATE = ("vm", "get-instance-view")
RULES = ("network", "nic", "list-effective-nsg")
LOG = ("vm", "boot-diagnostics", "get-boot-log")
STOP = ("vm", "deallocate")
DEPLOYMENT = ("deployment", "sub", "show")
ARM_GET = ("rest", "--method", "get")
BASELINE = b"Azure runner console login:\r\n"
RECEIPT = f"\np3-sqldiag-early:{CHALLENGE}\n".encode("ascii")
RESULT = (f"p3-sqldiag:{CHALLENGE} observer-capability-observed owner-bootstrap=0 owner-catalog=1"
          " owner-superuser=1 public-execute=1 public-usage=1\n").encode("ascii")
OBJECT = "f43b198a-d53e-4ab1-9547-9075d07d284b"
CLIENT = "0cb42315-ba6b-467a-9b59-e43ca914b939"
VM_ID = "2dd82495-6074-4d35-8ff3-41850ceb9e5e"
OTHER_VM_ID = "9789b08a-45f1-41c5-8135-fb2ae484f64e"


def instance_view(state, *, provisioning="Succeeded", **overrides):
    statuses = [{"code": f"ProvisioningState/{provisioning.lower()}"}]
    if state is not None:
        statuses.append({"code": f"PowerState/{state}"})
    return json.dumps({"id": boot.VM, "vmId": VM_ID, "provisioningState": provisioning,
                       "instanceView": {"statuses": statuses}, **overrides}).encode("ascii")


def ready_view(state, *, client=CLIENT, populated=True):
    user = {"principalId": OBJECT, "clientId": client} if populated else {}
    return instance_view(state, identity={"type": "UserAssigned", "userAssignedIdentities": {
        BOOTSTRAP: user,
    }})


class ClosedBootTests(unittest.TestCase):
    def setUp(self):
        self.now = 1800000000
        self.not_before = self.now + boot.START_MARGIN + 30
        directory = self.enterContext(TemporaryDirectory())
        self.out = Path(directory) / "closed-boot"
        self.enterContext(patch.object(boot, "time", SimpleNamespace(
            time=lambda: self.now, monotonic=lambda: self.now, sleep=self.advance,
        )))
        self.cli = self.enterContext(patch.object(boot, "az"))

    def advance(self, seconds):
        self.now += seconds

    def capture(self):
        return boot.capture(self.out, self.not_before, PE, CHALLENGE, vm_id=VM_ID)

    def commands(self):
        return [call.args for call in self.cli.call_args_list]

    def test_waits_for_running_then_publishes_only_after_deallocation(self):
        self.not_before = self.now + 900
        nsg = closed_profile()
        nsg["effectiveSecurityRules"][0]["sourceAddressPrefixes"] = ["0.0.0.0/0", "::/0"]
        rules = json.dumps({"value": [nsg, admin_ipv6_profile()]}).encode("ascii")
        no_power = instance_view(None, provisioning="Updating")
        updating_running = instance_view("running", provisioning="Updating")
        updating_confirmed = instance_view("running", provisioning="Updating", vmId=VM_ID.upper())
        self.cli.side_effect = [instance_view("deallocated"), repr(BASELINE).encode("ascii"), b"",
                                no_power, instance_view("deallocated"),
                                instance_view("starting"), updating_running,
                                rules, b"booting\n", repr(RECEIPT).encode("ascii"),
                                updating_confirmed, b"",
                                instance_view("deallocating", provisioning="Updating"),
                                instance_view("deallocated", provisioning="Updating"), instance_view("deallocated")]
        verified = self.capture()
        self.assertEqual(self.commands(),
                         [STATE, LOG, START, STATE, STATE, STATE, STATE, RULES, LOG, LOG, STATE, STOP,
                          STATE, STATE, STATE])
        self.assertEqual(self.cli.call_args_list[7].kwargs["target"], ("--ids", boot.NIC))
        self.assertEqual(self.cli.call_args_list[9].kwargs["output"], "tsv")
        self.assertEqual(verified, self.out / "verified")
        self.assertEqual((verified / "before.log").read_bytes(), repr(BASELINE).encode("ascii"))
        self.assertEqual((verified / "boot-first.log").read_bytes(), b"booting\n")
        self.assertEqual((verified / "start-power-unavailable.json").read_bytes(), no_power)
        self.assertEqual((verified / "running.json").read_bytes(), updating_running)
        self.assertEqual((verified / "running-confirmed.json").read_bytes(), updating_confirmed)
        self.assertEqual((verified / "deallocated.json").read_bytes(), instance_view("deallocated"))
        self.assertFalse((verified / "start-last-pending.json").exists())
        self.assertEqual((verified / "effective.json").read_bytes(), rules)
        self.assertEqual((verified / "closed-ok").read_text(),
                         f"p3-sqldiag-closed-ok challenge={CHALLENGE} vm-id={VM_ID}\n")
        proof = verified.resolve()
        check_verified_boot(proof / "effective.json", proof / "boot.log",
                            f"p3-sqldiag-closed-ok challenge={CHALLENGE}", VM_ID)
        with self.assertRaises(FileExistsError):
            self.capture()
        self.assertEqual(self.commands().count(START), 1)

    def test_closed_boot_refuses_preexisting_receipt_before_start(self):
        stale = repr(RECEIPT).encode("ascii")
        self.cli.side_effect = [instance_view("deallocated"), stale]
        with self.assertRaisesRegex(ValueError, "closed boot baseline"):
            self.capture()
        self.assertEqual(self.commands(), [STATE, LOG])
        self.assertEqual((self.out / "pending" / "before.log").read_bytes(), stale)
        self.assertFalse((self.out / "verified").exists())

    def test_missing_power_until_cutoff_deallocates_without_retry(self):
        def late_state(*args, timeout, **_kwargs):
            if args == STATE and START in self.commands() and STOP not in self.commands():
                self.now = self.not_before - boot.STOP_RESERVE
                return instance_view(None)
            return {STATE: instance_view("deallocated"), LOG: BASELINE, START: b"", STOP: b""}[args]

        self.cli.side_effect = late_state
        with self.assertRaisesRegex(ValueError, "observation cutoff"):
            self.capture()
        self.assertEqual(self.commands(), [STATE, LOG, START, STATE, STOP, STATE])
        self.assertFalse((self.out / "verified").exists())

    def test_starting_at_deadline_preserves_first_and_last_transient_views(self):
        self.not_before = self.now + 900
        initial = self.now
        first = instance_view(None, provisioning="Updating")
        last = instance_view("starting", provisioning="Updating")

        def delayed(*args, **_kwargs):
            if args == STATE and START in self.commands() and STOP not in self.commands():
                return first if self.now == initial else last
            return {STATE: instance_view("deallocated"), LOG: BASELINE, START: b"", STOP: b""}[args]

        self.cli.side_effect = delayed
        with self.assertRaisesRegex(ValueError, "observation cutoff"):
            self.capture()
        self.assertEqual(self.commands().count(START), 1)
        self.assertEqual(self.commands().count(STOP), 1)
        self.assertNotIn(RULES, self.commands())
        self.assertEqual(self.commands().count(LOG), 1)
        pending = self.out / "pending"
        self.assertEqual((pending / "start-power-unavailable.json").read_bytes(), first)
        self.assertEqual((pending / "start-last-pending.json").read_bytes(), last)
        self.assertEqual((pending / "start-last-pending-utc").read_text(),
                         boot.utc(initial + boot.OBSERVATION_LIMIT - 5) + "\n")
        self.assertFalse((self.out / "verified").exists())

    def test_start_request_failure_is_not_replayed(self):
        self.cli.side_effect = [instance_view("deallocated"), BASELINE, boot.ClosureError("start uncertain"), b"",
                                instance_view("deallocated")]
        with self.assertRaisesRegex(ValueError, "start uncertain"):
            self.capture()
        self.assertEqual(self.commands(), [STATE, LOG, START, STOP, STATE])
        self.assertFalse((self.out / "verified").exists())

    def test_invalid_isolation_or_receipt_never_publishes_evidence(self):
        rules = json.dumps([closed_profile()]).encode("ascii")
        for name, response, wanted, error in (
            ("wrong-vm", [instance_view(None, id=boot.VM + "-other")], [START, STATE], "unexpected instance view VM"),
            ("replacement-vm", [instance_view(None, vmId=OTHER_VM_ID)], [START, STATE], "generation changed"),
            ("ambiguous", [instance_view("unused", instanceView={"statuses": [
                {"code": "PowerState/starting"}, {"code": "PowerState/running"},
            ]})], [START, STATE], "missing or ambiguous VM power state"),
            ("malformed", [instance_view("unused", instanceView={"statuses": {}})], [START, STATE],
             "invalid VM instance statuses"),
            ("failed", [instance_view("running", provisioning="Failed")], [START, STATE],
             "unexpected diagnostic VM provisioning state"),
            ("conflicting", [instance_view("running", instanceView={"statuses": [
                {"code": "PowerState/running"}, {"code": "ProvisioningState/updating"},
            ]})], [START, STATE], "conflicting diagnostic VM provisioning states"),
            ("bad-rules", [instance_view("running"), b"[]"], [START, STATE, RULES],
             "effective rules differ from the approved closed network profile"),
            ("duplicate", [instance_view("running"), rules, RECEIPT * 2], [START, STATE, RULES, LOG],
             "expected exactly one receipt"),
        ):
            with self.subTest(name=name):
                self.out = self.out.with_name(name)
                self.cli.reset_mock()
                self.cli.side_effect = [instance_view("deallocated"), BASELINE, b"", *response, b"",
                                        instance_view("deallocated")]
                with self.assertRaisesRegex(ValueError, error):
                    self.capture()
                self.assertEqual(self.commands(), [STATE, LOG, *wanted, STOP, STATE])
                self.assertFalse((self.out / "verified").exists())
                if name == "duplicate":
                    self.assertEqual((self.out / "pending" / "boot.log").read_bytes(), RECEIPT * 2)

    def test_late_deallocation_does_not_publish_pre_window_proof(self):
        def late_stop(*args, **_kwargs):
            if args == STOP:
                self.now = self.not_before
            state = "running" if START in self.commands() and STOP not in self.commands() else "deallocated"
            return {START: b"", STATE: instance_view(state),
                    RULES: json.dumps([closed_profile()]).encode("ascii"),
                    LOG: RECEIPT if START in self.commands() else BASELINE, STOP: b""}[args]

        self.cli.side_effect = late_stop
        with patch.object(boot.time, "monotonic", return_value=self.now), self.assertRaisesRegex(
                ValueError, "not verified before not_before"):
            self.capture()
        self.assertTrue((self.out / "pending" / "deallocated.json").is_file())
        self.assertFalse((self.out / "verified").exists())

    def runtime(self, *, starts=None, expires=None, reapply_evidence=None):
        return boot.capture(self.out, self.now if starts is None else starts, PE, CHALLENGE,
                            vm_id=VM_ID, expires_at=self.now + 900 if expires is None else expires,
                            identity=(OBJECT, CLIENT), reapply_evidence=reapply_evidence)

    def test_runtime_publishes_exact_observation_only_after_running_rules_and_deallocation(self):
        rules = json.dumps([closed_profile()]).encode("ascii")
        self.cli.side_effect = [ready_view("deallocated"), RECEIPT, b"", ready_view("starting"),
                                ready_view("running"), rules, RECEIPT, RECEIPT + RESULT, ready_view("running"), b"",
                                ready_view("deallocated")]
        evidence = {"ready-applied.json": b'{"apply":1}', "ready-reapplied.json": b'{"apply":2}',
                    "ready-state-sha256": b"approved-digest\n"}
        verified = self.runtime(reapply_evidence=evidence)
        self.assertEqual(self.commands(), [STATE, LOG, START, STATE, STATE, RULES, LOG, LOG, STATE, STOP, STATE])
        self.assertEqual((verified / "observation.txt").read_bytes(), RESULT)
        self.assertEqual((verified / "before.log").read_bytes(), RECEIPT)
        for name, raw in evidence.items():
            self.assertEqual((verified / name).read_bytes(), raw)
        with self.assertRaises(FileExistsError):
            self.runtime()
        self.assertEqual(self.commands().count(START), 1)

    def test_runtime_rejects_outside_window_and_rechecks_after_baseline(self):
        for starts, expires in ((self.now + 1, self.now + 400), (self.now - 1, self.now + boot.START_MARGIN)):
            with self.assertRaisesRegex(ValueError, "requires an open window"):
                self.runtime(starts=starts, expires=expires)
        self.cli.assert_not_called()

        def late_preflight(*args, **_kwargs):
            if args == LOG:
                self.advance(10)
                return RECEIPT
            return ready_view("deallocated")

        self.cli.side_effect = late_preflight
        with self.assertRaisesRegex(ValueError, "requires an open window"):
            self.runtime(expires=self.now + boot.START_MARGIN + 5)
        self.assertEqual(self.commands(), [STATE, LOG])

    def test_runtime_rejects_prior_observation_and_unexpected_identity_before_start(self):
        for name, response, wanted, reason in (
            ("stale", [ready_view("deallocated"), RECEIPT + RESULT], [STATE, LOG], "runtime baseline"),
            ("identity", [ready_view("deallocated", client=OBJECT)], [STATE], "unexpected runtime VM identity"),
            ("missing-power", [ready_view(None)], [STATE], "missing or ambiguous VM power state"),
        ):
            with self.subTest(name=name):
                self.out = self.out.with_name(name)
                self.cli.reset_mock()
                self.cli.side_effect = response
                with self.assertRaisesRegex(ValueError, reason):
                    self.runtime()
                self.assertEqual(self.commands(), wanted)
                self.assertFalse((self.out / "verified").exists())

    def test_runtime_keeps_observation_pending_on_unconfirmed_deallocation(self):
        def reply(*args, **_kwargs):
            if STOP in self.commands() and args == STATE:
                self.advance(boot.DEALLOCATION_LIMIT - 3)
                return ready_view(None)
            if args == STATE:
                return ready_view("running" if START in self.commands() else "deallocated")
            return {LOG: RECEIPT + RESULT if START in self.commands() else RECEIPT,
                    START: b"", RULES: json.dumps([closed_profile()]).encode("ascii"), STOP: b""}[args]

        self.cli.side_effect = reply
        with self.assertRaisesRegex(ValueError, "deallocation unconfirmed at cutoff"):
            self.runtime()
        self.assertEqual(self.commands(), [STATE, LOG, START, STATE, RULES, LOG, STATE, STOP, STATE])
        self.assertFalse((self.out / "pending" / "deallocated.json").exists())
        self.assertFalse((self.out / "verified").exists())

    def test_uncertain_deallocate_is_never_replayed_or_certified(self):
        rules = json.dumps([closed_profile()]).encode("ascii")
        terminal = instance_view("deallocated")
        replies = iter([terminal, BASELINE, b"", instance_view("running"), rules, RECEIPT,
                        instance_view("running"), instance_view("deallocating", provisioning="Updating"), terminal])

        def delayed(*args, timeout, **_kwargs):
            if args == STOP:
                self.advance(timeout)
                raise boot.ClosureError("Azure vm deallocate failed (TimeoutExpired)")
            return next(replies)

        self.cli.side_effect = delayed
        with self.assertRaisesRegex(ValueError, "request uncertain .*TimeoutExpired.*same VM observed deallocated"):
            self.capture()
        self.assertEqual(self.commands(), [STATE, LOG, START, STATE, RULES, LOG, STATE, STOP, STATE, STATE])
        self.assertEqual([call.kwargs["timeout"] for call in self.cli.call_args_list[-3:]],
                         [boot.DEALLOCATION_REQUEST_LIMIT, 18, 14])
        self.assertEqual((self.out / "pending" / "deallocated.json").read_bytes(), terminal)
        self.assertFalse((self.out / "verified").exists())

    def test_failed_provisioning_after_receipt_retains_rejected_bracket(self):
        terminal = instance_view("deallocated")
        rejected = instance_view("running", provisioning="Failed")
        rules = json.dumps([closed_profile()]).encode("ascii")
        self.cli.side_effect = [terminal, BASELINE, b"", instance_view("running"), rules, RECEIPT, rejected, b"", terminal]
        with self.assertRaisesRegex(ValueError, "unexpected diagnostic VM provisioning state"):
            self.capture()
        pending = self.out / "pending"
        self.assertEqual((pending / "running-confirmation.json").read_bytes(), rejected)
        self.assertFalse((pending / "running-confirmed.json").exists())
        self.assertFalse((self.out / "verified").exists())

    def test_deallocation_does_not_certify_replacement_vm(self):
        terminal = instance_view("deallocated")
        self.cli.side_effect = [terminal, BASELINE, boot.ClosureError("start uncertain"), b"",
                                instance_view("deallocating", provisioning="Updating"),
                                instance_view("deallocated", vmId=OTHER_VM_ID)]
        with self.assertRaisesRegex(ValueError, "VM generation changed"):
            self.capture()
        self.assertEqual(self.commands(), [STATE, LOG, START, STOP, STATE, STATE])
        self.assertFalse((self.out / "pending" / "deallocated.json").exists())
        self.assertFalse((self.out / "verified").exists())

    def test_replacement_vm_cannot_start_even_when_deallocated(self):
        self.cli.side_effect = [instance_view("deallocated", vmId=OTHER_VM_ID)]
        with self.assertRaisesRegex(ValueError, "VM generation changed"):
            self.capture()
        self.assertEqual(self.commands(), [STATE])

    def test_no_publication_if_same_running_vm_is_not_confirmed_after_receipt(self):
        rules = json.dumps([closed_profile()]).encode("ascii")
        for state, reason in ((instance_view("stopping"), "stopped before readbacks were confirmed"),
                              (instance_view("running", vmId=OTHER_VM_ID), "VM generation changed"),
                              (instance_view(None, provisioning="Updating"), "missing or ambiguous VM power state")):
            with self.subTest(reason=reason):
                self.out = self.out.with_name(reason.split()[0])
                self.cli.reset_mock()
                self.cli.side_effect = [instance_view("deallocated"), BASELINE, b"", instance_view("running"), rules,
                                        RECEIPT, state, b"", instance_view("deallocated")]
                with self.assertRaisesRegex(ValueError, reason):
                    self.capture()
                self.assertEqual(self.commands(), [STATE, LOG, START, STATE, RULES, LOG, STATE, STOP, STATE])
                self.assertFalse((self.out / "verified").exists())

    def test_snapshot_ready_brackets_exact_models_with_deallocated_views(self):
        run = "p3-sqldiag-20270115t0755z"
        models = {label: json.dumps(model).encode("ascii") for label, model in ready_profiles(run, VM_ID).items()}
        state = ready_view("deallocated")
        self.cli.side_effect = [state, *models.values(), state]
        verified = boot.snapshot_ready(self.out, run, VM_ID, (OBJECT, CLIENT))
        self.assertEqual(verified, self.out / "verified")
        self.assertEqual(self.commands(), [STATE, *([ARM_GET] * 4), STATE])
        self.assertEqual((verified / "before.instance.json").read_bytes(), state)
        self.assertEqual((verified / "after.instance.json").read_bytes(), state)
        for label, raw in models.items():
            self.assertEqual((verified / f"{label}.json").read_bytes(), raw)

    def test_snapshot_ready_does_not_publish_when_vm_no_longer_deallocated(self):
        run = "p3-sqldiag-20270115t0755z"
        self.cli.side_effect = [ready_view("deallocated"),
                                *(json.dumps(model).encode("ascii") for model in ready_profiles(run, VM_ID).values()),
                                ready_view("running")]
        with self.assertRaisesRegex(ValueError, "requires the same deallocated VM throughout"):
            boot.snapshot_ready(self.out, run, VM_ID, (OBJECT, CLIENT))
        self.assertEqual(self.commands(), [STATE, *([ARM_GET] * 4), STATE])
        self.assertFalse(self.out.exists())

    def test_runtime_entry_requires_the_same_scope_closure_and_applied_ready_guard(self):
        root = self.out.parent.resolve()
        start, end = self.now - 10, self.now + 880
        scope_path = root / "scope.json"
        scope = {"resource_group": boot.GROUP, "runner": boot.RUNNER, "database": "postgres", "phase": "runtime",
                 "bootstrap_tenant_id": boot.TENANT, "bootstrap_object_id": OBJECT, "bootstrap_client_id": CLIENT,
                 "writer": "azhdp3sqldiag0123456789abc.rw.fixture.japaneast.horizondb.azure.com",
                 "private_endpoint_ipv4": PE, "not_before": boot.utc(start), "expires_at": boot.utc(end)}
        raw = json.dumps(scope).encode("ascii")
        scope_path.write_bytes(raw)
        pin = hashlib.sha256(raw).hexdigest()
        closed = root / "closed-boot" / "verified"
        closed.mkdir(parents=True)
        (closed / "deallocated-utc").write_text(boot.utc(start - 500) + "\n", encoding="ascii")
        result = root / "install.json"
        result.write_text(json.dumps({"value": [
            {"code": "ComponentStatus/StdOut/succeeded", "level": "Info",
             "message": f"p3-sqldiag-install-ok challenge={CHALLENGE}\n"},
            {"code": "ComponentStatus/StdErr/succeeded", "level": "Info", "message": ""},
        ]}), encoding="ascii")
        run = "p3-sqldiag-20270115t0755z"
        expiry = boot.utc(end + 3600)
        ssh_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + 43 * "A"
        env = {boot.PREFIX + key: value for key, value in {
            "BOOTSTRAP_OBJECT_ID": OBJECT, "BOOTSTRAP_CLIENT_ID": CLIENT, "WRITER_FQDN": scope["writer"], "PE_IPV4": PE,
            "RESULT_CHALLENGE": CHALLENGE, "INSTALL_RESULT": str(result), "EXPIRES_AT": expiry,
            "CLOSED_BOOT_LOG": str(closed / "boot.log"), "EFFECTIVE_NSG": str(closed / "effective.json"),
            "RUN_ID": run, "SSH_PUBLIC_KEY": ssh_key,
        }.items()}
        names = (f"{boot.ENVIRONMENT}-1799999700", f"{boot.ENVIRONMENT}-1799999900")
        template = "10176002009625211831"
        models = ready_profiles(run, VM_ID)
        readbacks = root / "ready-applied", root / "ready-reapplied"
        for directory in readbacks:
            directory.mkdir()
            for label, model in models.items():
                (directory / f"{label}.json").write_text(json.dumps(model), encoding="ascii")
        digest = boot.compare_ready_state(*readbacks, run, VM_ID)
        options = {"runtime": True, "ready_deployments": names, "ready_template_hash": template,
                   "ready_readbacks": readbacks, "ready_state_sha256": digest}

        def deployment(name, offset):
            return {"id": f"/subscriptions/{boot.SUB}/providers/Microsoft.Resources/deployments/{name}",
                    "name": name, "location": "japaneast", "properties": {
                        "mode": "Incremental", "provisioningState": "Succeeded", "templateHash": template,
                        "timestamp": datetime.fromtimestamp(start + offset, timezone.utc).isoformat(),
                        "parameters": {key: {"type": "String", "value": value} for key, value in {
                            "environmentName": boot.ENVIRONMENT, "location": "japaneast", "deploymentStage": "ready",
                            "runId": run, "expiresAt": expiry, "sshPublicKey": ssh_key,
                            "bootstrapPrincipalId": "", "endpointIpv4": "",
                        }.items()},
                    }}

        applied, reapplied = deployment(names[0], -300), deployment(names[1], -100)

        def wire(record):
            return json.dumps(record).encode("ascii")

        with (patch.object(boot.subprocess, "run", return_value=SimpleNamespace(stdout=VM_ID + "\n")) as guard,
              patch.object(boot, "capture") as capture, patch.object(boot, "snapshot_ready") as snapshot):
            with self.assertRaisesRegex(ValueError, "must stay in the private scope directory"):
                boot.run(scope_path, pin, env, snapshot_out=root.parent / "wrong")
            guard.assert_not_called()
            self.assertEqual(boot.run(scope_path, pin, env, snapshot_out=root / "capture"), snapshot.return_value)
            snapshot.assert_called_once_with(root / "capture", run, VM_ID, (OBJECT, CLIENT))
            guard.assert_called_once_with(["bash", boot.HERE / "infra/check-scope.sh", "--verify-ready"],
                                          env=env, timeout=120, check=True, stdout=boot.subprocess.PIPE, text=True)
            self.cli.assert_not_called()
            guard.reset_mock()
            with self.assertRaisesRegex(ValueError, "requires both ready deployment names"):
                boot.run(scope_path, pin, env, runtime=True)
            with self.assertRaisesRegex(ValueError, "same scope directory"):
                boot.run(scope_path, pin, {**env, boot.PREFIX + "EFFECTIVE_NSG": str(root / "copied.json")}, **options)
            with self.assertRaisesRegex(ValueError, "distinct original and reapplied"):
                boot.run(scope_path, pin, env, **{**options, "ready_deployments": (names[0], names[0])})
            self.cli.assert_not_called()
            for change, reason in (
                (lambda record: record.update(id=record["id"] + "-wrong"), "unexpected ready deployment scope"),
                (lambda record: record["properties"].update(provisioningState="Failed"), "Incremental and Succeeded"),
                (lambda record: record["properties"].update(templateHash="123"), "template hash or inputs differ"),
                (lambda record: record["properties"]["parameters"]["runId"].update(value=run + "-old"),
                 "template hash or inputs differ"),
                (lambda record: record["properties"]["parameters"]["sshPublicKey"].update(value=ssh_key + "x"),
                 "template hash or inputs differ"),
                (lambda record: record["properties"].update(timestamp=applied["properties"]["timestamp"]),
                 "strictly increasing order"),
            ):
                with self.subTest(reason=reason):
                    bad = deepcopy(reapplied)
                    change(bad)
                    self.cli.side_effect = [wire(applied), wire(bad)]
                    with self.assertRaisesRegex(ValueError, reason):
                        boot.run(scope_path, pin, env, **options)
            guard.assert_not_called()
            capture.assert_not_called()
            self.cli.reset_mock()
            deployment_proof = [wire(applied), wire(reapplied)]
            self.cli.side_effect = deployment_proof
            with self.assertRaisesRegex(ValueError, "independent ready readbacks do not match"):
                boot.run(scope_path, pin, env, **{**options, "ready_state_sha256": "0" * 64})
            self.assertEqual(self.commands(), [DEPLOYMENT, DEPLOYMENT])
            capture.assert_not_called()
            self.cli.reset_mock()
            guard.reset_mock()
            drift = deepcopy(models)
            drift["disk"]["properties"]["uniqueId"] = "new-disk"
            self.cli.side_effect = [*deployment_proof, *(wire(model) for model in drift.values())]
            with self.assertRaisesRegex(ValueError, "current ARM state does not match"):
                boot.run(scope_path, pin, env, **options)
            self.assertEqual(self.commands(), [DEPLOYMENT, DEPLOYMENT] + [ARM_GET] * 4)
            capture.assert_not_called()
            self.cli.reset_mock()
            guard.reset_mock()
            proof = {"ready-applied.json": deployment_proof[0], "ready-reapplied.json": deployment_proof[1],
                     **{f"ready-current-{label}.json": wire(model) for label, model in models.items()},
                     "ready-state-sha256": (digest + "\n").encode("ascii")}
            self.cli.side_effect = [*deployment_proof, *(wire(model) for model in models.values())]
            boot.run(scope_path, pin, env, **options)
            self.assertEqual(self.commands(), [DEPLOYMENT, DEPLOYMENT] + [ARM_GET] * 4)
            self.assertEqual([call.kwargs["target"] for call in self.cli.call_args_list],
                             [("--name", name) for name in names] + [
                                 ("--url", f"https://management.azure.com{resource}?api-version={version}")
                                 for resource, version in READY_MODELS.values()
                             ])
            guard.assert_called_once_with(["bash", boot.HERE / "infra/check-scope.sh", "--verify-ready"],
                                          env=env, timeout=120, check=True, stdout=boot.subprocess.PIPE, text=True)
            capture.assert_called_once_with(root / "runtime-boot", start, PE, CHALLENGE, expires_at=end,
                                            vm_id=VM_ID, identity=(OBJECT, CLIENT), reapply_evidence=proof)


if __name__ == "__main__":
    unittest.main()
