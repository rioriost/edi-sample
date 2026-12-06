from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import prepare_held_foundation as prepare
import verify_held_foundation as foundation
from watch import P2, Rejected, wall_text


_START = datetime(2026, 12, 3, 8, tzinfo=timezone.utc)
_STOP = _START + timedelta(hours=2)
_ENV = "edi-horizondb-p3-edi-ha"
_SUB = foundation.SUBSCRIPTION
_GROUP = f"/subscriptions/{_SUB}/resourceGroups/rg-{_ENV}"
_SB = f"{_GROUP}/providers/Microsoft.ServiceBus/namespaces/sb-{_ENV}-{_SUB[:8]}"
_ID_TYPE = "Microsoft.ManagedIdentity/userAssignedIdentities"
_DEPLOY = "Microsoft.Resources/deployments"
_PARAMS = {
    "environmentName": "edi-horizondb-p3-edi-ha", "location": "japaneast", "deploymentStage": "foundation",
    "topology": "held", "bootstrapPrincipalId": "", "sshPublicKey": "", "serviceBusPrivateDnsZones": [],
    "allowInstallHttps": False, "heldEndpointIps": {"db": "", "blob": "", "bus": ""}, "heldPrincipalIds": {},
    "runId": "p3-ediha-20261203t0800z", "expiresAt": "2026-12-03T10:00:00Z",
}
_TAGS = {"azd-env-name": _ENV, "workload": "edi-horizondb", "purpose": "p3-edi-ha-lab", "topology": "held",
         "runId": _PARAMS["runId"], "expiresAt": _PARAMS["expiresAt"]}


class HeldFoundationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.dir = root / "captures"
        self.dir.mkdir(mode=0o700)
        self.template_pin = self.put("template.json", {"metadata": {"_generator": {
            "name": "bicep", "templateHash": "1961285019825589951"}}})
        self.params = {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
                       "contentVersion": "1.0.0.0",
                       "parameters": {k: {"value": v} for k, v in deepcopy(_PARAMS).items()}}
        identities = ("bootstrap", "db-a", "db-b", "blob-reader-a", "blob-reader-b", "blob-writer-a", "blob-writer-b",
                      "bus-sender-a", "bus-sender-b", "bus-receiver-a", "bus-receiver-b", "sql-observer-a",
                      "blob-observer-a", "bus-observer-a")
        specs = [
            (_GROUP, "Microsoft.Resources/resourceGroups", "2025-04-01", {}),
            *((f"{_GROUP}/providers/{_ID_TYPE}/id-{_ENV}-{role}", _ID_TYPE, "2024-11-30", {}) for role in identities),
            (_SB, "Microsoft.ServiceBus/namespaces", "2024-01-01",
             {"sku": {"name": "Premium", "capacity": 1}, "properties": {"disableLocalAuth": True,
              "publicNetworkAccess": "Disabled", "premiumMessagingPartitions": 1, "minimumTlsVersion": "1.2"}}),
            (_SB + "/networkRuleSets/default", "Microsoft.ServiceBus/namespaces/networkRuleSets", "2024-01-01",
             {"properties": {"defaultAction": "Deny", "trustedServiceAccessEnabled": False,
                             "publicNetworkAccess": "Disabled"}}),
        ]
        changes = []
        for path, kind, api, props in specs:
            after = {"id": path, "type": kind, "apiVersion": api, "name": path.rsplit("/", 1)[-1], **props}
            if not path.endswith("/default"):
                after |= {"location": "japaneast", "tags": _TAGS.copy()}
            if path != _GROUP:
                after["resourceGroup"] = f"rg-{_ENV}"
            changes.append({"resourceId": path, "changeType": "Create", "before": None, "after": after,
                            "delta": None, "unsupportedReason": None})
        self.what_if = {"status": "Succeeded", "diagnostics": None, "potentialChanges": None, "changes": changes}
        name = "p3-held-foundation-validate"
        value_types = {str: "String", list: "Array", dict: "Object", bool: "Bool"}
        self.validation = {"name": name, "id": f"/subscriptions/{_SUB}/providers/{_DEPLOY}/{name}",
                           "location": "japaneast", "type": _DEPLOY, "properties": {
            "mode": "Incremental", "templateHash": "1961285019825589951", "validationLevel": "Provider",
            "provisioningState": "Succeeded", "timestamp": (_START + timedelta(minutes=1)).isoformat(),
            "parameters": {k: {"type": value_types[type(v)], "value": v} for k, v in deepcopy(_PARAMS).items()},
            "diagnostics": [],
            "validatedResources": [{"id": path} for path, *_ in specs] + [
                {"id": f"{_GROUP}/providers/{_DEPLOY}/held-foundation-identities"},
                {"id": f"{_GROUP}/providers/{_DEPLOY}/namespace-mbcx6a2vutbqy"}],
        }}
        self.clock = lambda: _START + timedelta(minutes=5)

    def put(self, name, data):
        raw = P2.json_bytes(data)
        path = self.dir / name
        path.unlink(missing_ok=True)
        path.write_bytes(raw)
        path.chmod(0o400)
        return P2.digest(raw)

    def stage(self):
        params_pin = self.put("parameters.json", self.params)
        capture_pin = self.put("capture.json", {
            "version": 1, "captured_at": wall_text(_START + timedelta(minutes=2)),
            "template_sha256": self.template_pin, "parameters_sha256": params_pin,
            "validation_sha256": self.put("validate.json", self.validation),
            "what_if_sha256": self.put("what-if.json", self.what_if),
        })
        return self.dir, self.template_pin, params_pin, capture_pin

    def verify(self):
        return foundation.verify(*self.stage(), clock=self.clock)

    def test_exact_create_only_inventory_with_closed_namespace(self):
        result = self.verify()
        self.assertEqual((result["status"], result["run_id"], result["resource_count"]),
                         ("held-foundation-preview-verified", _PARAMS["runId"], 17))
        self.what_if["changes"][-2]["after"]["sku"]["tier"] = "Premium"
        self.what_if["changes"][-1]["after"]["properties"].update(ipRules=[], virtualNetworkRules=[])
        self.assertEqual(self.verify()["resource_count"], 17)

    def test_real_partial_expansion_warning_and_omission_refuse_even_with_complete_what_if(self):
        properties = self.validation["properties"]
        properties["diagnostics"].append({"code": "NestedDeploymentSkippedFromInternalExpansion", "level": "Warning"})
        with self.assertRaisesRegex(Rejected, "foundation-validation-incomplete"):
            self.verify()
        properties["diagnostics"].clear()
        properties["validatedResources"].pop(2)
        with self.assertRaisesRegex(Rejected, "foundation-validation-inventory"):
            self.verify()

    def test_validation_must_use_same_provider_template_and_typed_inputs(self):
        properties = self.validation["properties"]
        old = deepcopy(properties)
        for changes, reason in (
            ({"templateHash": "1"}, "incomplete"), ({"validationLevel": "Template"}, "incomplete"),
            ({"parameters": old["parameters"] | {"allowInstallHttps": {"type": "Bool", "value": 0}}}, "parameters"),
            ({"timestamp": _STOP.isoformat()}, "timestamp"),
        ):
            with self.subTest(changes=changes):
                self.validation["properties"] = old | changes
                with self.assertRaisesRegex(Rejected, f"foundation-validation-{reason}"):
                    self.verify()

    def test_equal_counts_do_not_hide_foreign_or_duplicate_identity_or_unsafe_change(self):
        changes = self.what_if["changes"]
        original = changes[1]
        for wrong, reason in (
            (changes[0], "inventory"),
            (original | {"resourceId": _GROUP + "/providers/Microsoft.Compute/virtualMachines/extra"}, "inventory"),
            (original | {"changeType": "Modify"}, "change"),
            (original | {"unsupportedReason": "unexpanded"}, "change"),
            (original | {"after": original["after"] | {"identity": {"type": "SystemAssigned"}}}, "payload"),
        ):
            with self.subTest(reason=reason):
                changes[1] = wrong
                with self.assertRaisesRegex(Rejected, f"foundation-preview-{reason}"):
                    self.verify()

    def test_bypass_public_access_and_nonempty_network_rule_are_rejected(self):
        rules = self.what_if["changes"][-1]["after"]["properties"]
        original = rules.copy()
        for update in ({"trustedServiceAccessEnabled": True}, {"publicNetworkAccess": "Enabled"},
                       {"ipRules": [{"ipMask": "192.0.2.1"}]}):
            with self.subTest(update=update):
                rules.update(update)
                with self.assertRaisesRegex(Rejected, "foundation-preview-payload"):
                    self.verify()
                rules.clear()
                rules.update(original)

    def test_repinning_wrong_stage_or_expired_scope_does_not_make_it_current(self):
        self.params["parameters"]["deploymentStage"]["value"] = "full"
        with self.assertRaisesRegex(Rejected, "foundation-parameter-scope"):
            self.verify()
        self.params["parameters"]["deploymentStage"]["value"] = "foundation"
        ticks = iter([_START + timedelta(minutes=5), _STOP])
        self.clock = lambda: next(ticks)
        with self.assertRaisesRegex(Rejected, "foundation-window"):
            self.verify()

    def test_capture_requires_independent_pin_and_all_original_bytes(self):
        args = self.stage()
        path = self.dir / "what-if.json"
        self.put(path.name, {"status": "Succeeded", "changes": []})
        with self.assertRaisesRegex(Rejected, "foundation-evidence-digest"):
            foundation.verify(*args, clock=self.clock)
        with self.assertRaisesRegex(Rejected, "foundation-evidence-digest"):
            foundation.verify(*args[:-1], "f" * 64, clock=self.clock)


class HeldFoundationPreparationTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(TemporaryDirectory())) / "candidate"
        self.bicep = Path("/fixture/bin/bicep")
        self.template = {
            "$schema": "https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#",
            "contentVersion": "1.0.0.0",
            "metadata": {"_generator": {"name": "bicep", "version": "0.49.2.45890",
                                         "templateHash": "1961285019825589951"}},
        }
        self.params = {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
                       "contentVersion": "1.0.0.0",
                       "parameters": {k: {"value": v} for k, v in deepcopy(_PARAMS).items()}}
        self.clock = lambda: _START - timedelta(minutes=5)

    def compile(self, *, status=0, stderr=b""):
        raw_template = json.dumps(self.template, indent=1) + "\n"
        raw_params = json.dumps(self.params, indent=1) + "\n"
        stdout = P2.json_bytes({"templateJson": raw_template, "parametersJson": raw_params, "templateSpecId": None})
        return Mock(return_value=CompletedProcess([], status, stdout, stderr)), raw_template, raw_params

    def prepare(self, compiler):
        return prepare.prepare(self.dir, self.bicep, _PARAMS["runId"], _PARAMS["expiresAt"],
                               clock=self.clock, compile_params=compiler)

    def test_exact_bytes_and_digests_are_sealed_before_the_window_without_ambient_parameters(self):
        compiler, template, params = self.compile()
        with patch.dict(os.environ, {"AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS": "true", "IDENTITY_HEADER": "fixture"}):
            receipt = self.prepare(compiler)
        args, kwargs = compiler.call_args
        self.assertEqual(args[0][:4], [self.bicep, "build-params", "--no-restore", "--stdout"])
        self.assertNotIn("AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS", kwargs["env"])
        self.assertNotIn("IDENTITY_HEADER", kwargs["env"])
        self.assertEqual((kwargs["env"]["AZURE_P3_EDI_HA_STAGE"], kwargs["env"]["AZURE_P3_EDI_HA_TOPOLOGY"]),
                         ("foundation", "held"))
        with prepare.evidence_directory(self.dir) as fd:
            for name, raw in (("template", template), ("parameters", params)):
                self.assertEqual(prepare.P2.digest(raw.encode("ascii")), receipt[f"{name}_sha256"])
                self.assertEqual(foundation.load_sealed(f"{name}.json", dir_fd=fd), raw.encode("ascii"))
        self.assertEqual((receipt["status"], receipt["resource_group_id"], receipt["expected_create_count"]),
                         ("held-foundation-inputs-for-review", _GROUP, 17))
        with self.assertRaisesRegex(Rejected, "^foundation-review-paths$"):
            self.prepare(compiler)
        compiler.assert_called_once()

    def test_compiler_diagnostics_or_mismatched_inputs_do_not_write_a_packet(self):
        compiler, _, _ = self.compile(stderr=b"warning")
        with self.assertRaisesRegex(Rejected, "^foundation-review-compile$"):
            self.prepare(compiler)
        self.params["parameters"]["allowInstallHttps"]["value"] = True
        with self.assertRaisesRegex(Rejected, "^foundation-parameter-scope$"):
            self.prepare(self.compile()[0])
        self.params["parameters"]["allowInstallHttps"]["value"] = False
        self.params["parameters"]["runId"]["value"] = "p3-ediha-20261203t0801z"
        with self.assertRaisesRegex(Rejected, "^foundation-review-lifecycle$"):
            self.prepare(self.compile()[0])
        self.assertFalse(self.dir.exists())

    def test_compilation_cannot_issue_review_inputs_at_expiry(self):
        ticks = iter([_START, _STOP])
        self.clock = lambda: next(ticks)
        with self.assertRaisesRegex(Rejected, "^foundation-review-window$"):
            self.prepare(self.compile()[0])
        self.assertFalse(self.dir.exists())


if __name__ == "__main__":
    unittest.main()
