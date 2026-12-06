from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from verify_azure_readback import (
    BOOTSTRAP, DISK, GROUP_ID, NETWORK, NIC, NSG, SUBNET, VM, ReadyDrift, check_effective_nsg, compare_ready_state,
    install_receipt,
)


CHALLENGE = "52f2ee3c153d13e9bd50bd2118540b12"
PE = "10.65.0.68"


def effective(name, priority, *, direction="Outbound", protocol="All", src="0.0.0.0/0",
              dest="0.0.0.0/0", port="0-65535", access="Deny", kind="securityRules"):
    return {"name": f"{kind}/{name}", "priority": priority, "direction": direction,
            "protocol": protocol, "sourceAddressPrefix": src, "destinationAddressPrefix": dest,
            "sourcePortRange": "0-65535", "destinationPortRange": port, "access": access}


def closed_profile():
    rules = [
        effective("DenyAllInbound", 100, direction="Inbound"),
        effective("AllowExactHorizonDbEndpoint", 110, protocol="Tcp", src="10.65.0.4/32",
                  dest=PE + "/32", port="5432-5432", access="Allow"),
        {**effective("DenyPlatformDns", 200, dest="AzurePlatformDNS"),
         "expandedDestinationAddressPrefix": ["168.63.129.16/32"]},
        effective("DenyOtherOutbound", 4096),
        effective("AllowInternetOutBound", 65001, dest="Internet", access="Allow", kind="defaultSecurityRules"),
    ]
    return {"networkSecurityGroup": {"id": NSG}, "association": {"subnet": {"id": SUBNET}},
            "effectiveSecurityRules": rules}


def admin_ipv6_profile():
    destinations = ["2001:db8::1/128", "2001:db8::2/128"]
    rule = effective("DefaultIPv6OutboundDeny", 0, src="::/0", dest=destinations[0])
    rule.update(sourceAddressPrefixes=["::/0"], destinationAddressPrefixes=destinations)
    return {"networkSecurityGroup": {}, "effectiveSecurityRules": [rule],
            "association": {"networkManager": {"id": NETWORK + "/adminNetworkSecurityGroups/_fixture"}}}


def ready_profiles(run_id, vm_id):
    models = {
        "group": {"id": GROUP_ID, "tags": {"sqlDiagnosticStage": "ready"}},
        "vm": {"id": VM, "identity": {"type": "UserAssigned", "userAssignedIdentities": {BOOTSTRAP: {}}},
               "properties": {"vmId": vm_id, "hardwareProfile": {"vmSize": "Standard_D2as_v5"},
                              "networkProfile": {"networkInterfaces": [{"id": NIC}]},
                              "storageProfile": {"osDisk": {"managedDisk": {"id": DISK}}}}},
        "nic": {"id": NIC, "properties": {"virtualMachine": {"id": VM}, "ipConfigurations": [
            {"name": "primary", "properties": {"privateIPAddress": "10.65.0.4"}},
        ]}},
        "disk": {"id": DISK, "managedBy": VM, "properties": {"diskSizeGB": 32, "uniqueId": "fixture-disk"}},
    }
    for model in models.values():
        model["location"] = "japaneast"
        model.setdefault("tags", {})["runId"] = run_id
        model.setdefault("properties", {})["provisioningState"] = "Succeeded"
    return models


class AzureReadbackTests(unittest.TestCase):
    def test_only_exact_fresh_install_receipt_with_clean_terminal_status_is_accepted(self):
        result = f"p3-sqldiag-install-ok challenge={CHALLENGE}"
        out = {"code": "ComponentStatus/StdOut/succeeded", "level": "Info", "message": result + "\n"}
        err = {"code": "ComponentStatus/StdErr/succeeded", "level": "Info", "message": ""}
        combined = {"code": "ProvisioningState/succeeded", "level": "Info",
                    "message": f"Enable succeeded:\n[stdout]\n{result}\n\n[stderr]\n"}
        azure_combined = {**combined, "message": combined["message"].replace("succeeded:\n", "succeeded: \n")}
        self.assertEqual(install_receipt({"value": [out, err]}, CHALLENGE), result)
        self.assertEqual(install_receipt({"value": [combined]}, CHALLENGE), result)
        self.assertEqual(install_receipt({"value": [azure_combined]}, CHALLENGE), result)
        for statuses in ([out], [out, err, out], [out, {**err, "message": "error"}],
                         [{**out, "level": "Warning"}, err],
                         [{**out, "message": result + "\n" + result}, err],
                         [{**out, "message": result.replace(CHALLENGE, "0" * 32)}, err],
                         [{**combined, "message": combined["message"] + "error"}],
                         [{**azure_combined, "message": azure_combined["message"].replace(
                             result, "p3-sqldiag-install-rejected stage=package-dependencies")}]):
            with self.subTest(statuses=statuses), self.assertRaises(ValueError):
                install_receipt({"value": statuses}, CHALLENGE)

    def test_closed_rules_reject_other_associations_and_outbound_expansion(self):
        profile = closed_profile()
        check_effective_nsg({"value": [profile]}, PE)
        check_effective_nsg([{**profile, "association": {**profile["association"],
                                                       "networkInterface": {"id": NIC},
                                                       "networkManager": None}}], PE)
        equivalent = deepcopy(profile)
        equivalent["effectiveSecurityRules"][1].update(destinationAddressPrefixes=[PE], destinationPortRanges=["5432"])
        check_effective_nsg([equivalent], PE)
        for change in (
            lambda x: x["association"].update(networkInterface={"id": NIC + "2"}),
            lambda x: x["association"].update(networkManager={"id": NSG}),
            lambda x: x["association"].update(unexpected={"id": NSG}),
            lambda x: x["effectiveSecurityRules"].append(effective("ReopenedHttps", 150, access="Allow")),
            lambda x: x["effectiveSecurityRules"][1].update(destinationPortRange="5432-5433"),
            lambda x: x["effectiveSecurityRules"][1].update(destinationAddressPrefixes=[PE, "10.65.0.69"]),
            lambda x: x["effectiveSecurityRules"][1].update(destinationPortRanges=["5432", "443"]),
            lambda x: x["effectiveSecurityRules"][1].update(expandedDestinationAddressPrefix=["10.65.0.0/24"]),
            lambda x: x["effectiveSecurityRules"][2].update(destinationAddressPrefix="Internet"),
            lambda x: x["effectiveSecurityRules"][4].update(priority=109),
            lambda x: x["effectiveSecurityRules"].pop(3),
        ):
            altered = deepcopy(profile)
            change(altered)
            with self.subTest(profile=altered), self.assertRaises(ValueError):
                check_effective_nsg([altered], PE)
        for response, ip in (([], PE), ([profile, profile], PE), ([profile], "10.65.0.64"),
                             ({"value": [profile], "nextLink": "omitted page"}, PE)):
            with self.assertRaises(ValueError):
                check_effective_nsg(response, ip)

    def test_live_dual_stack_wildcard_only_normalizes_both_complete_families(self):
        profile = closed_profile()
        inbound, _, dns, outbound, _ = profile["effectiveSecurityRules"]
        for rule in (inbound, dns, outbound):
            rule["sourceAddressPrefixes"] = ["0.0.0.0/0", "::/0"]
        for rule in (inbound, outbound):
            rule["destinationAddressPrefixes"] = ["0.0.0.0/0", "::/0"]
        check_effective_nsg([profile], PE)
        for unexpected in (
            {"sourceAddressPrefixes": ["0.0.0.0/0", "2001:db8::/32"]},
            {"sourceAddressPrefix": "::/0", "sourceAddressPrefixes": ["::/0"]},
            {"sourceAddressPrefixes": ["0.0.0.0/0", "::/0", "10.65.0.4/32"]},
        ):
            altered = deepcopy(profile)
            altered["effectiveSecurityRules"][0].update(unexpected)
            with self.subTest(unexpected=unexpected), self.assertRaises(ValueError):
                check_effective_nsg([altered], PE)

    def test_only_exact_scoped_ipv6_deny_is_accepted_as_an_additional_group(self):
        nsg = closed_profile()
        admin = admin_ipv6_profile()
        check_effective_nsg({"value": [admin, nsg]}, PE)
        with self.assertRaises(ValueError):
            check_effective_nsg([nsg, admin, admin], PE)
        for change in (
            lambda x: x.update(unexpectedRules=[]),
            lambda x: x["association"].update(subnet={"id": SUBNET}),
            lambda x: x["association"]["networkManager"].update(id=NSG),
            lambda x: x["association"]["networkManager"].update(id=x["association"]["networkManager"]["id"] + "/child"),
            lambda x: x["networkSecurityGroup"].update(id=NSG),
            lambda x: x["effectiveSecurityRules"].append(effective("Override", 1, access="AlwaysAllow")),
            lambda x: x["effectiveSecurityRules"][0].update(access="AlwaysAllow"),
            lambda x: x["effectiveSecurityRules"][0].update(sourceAddressPrefix="*", sourceAddressPrefixes=["*"]),
            lambda x: x["effectiveSecurityRules"][0]["destinationAddressPrefixes"].append(PE + "/32"),
            lambda x: x["effectiveSecurityRules"][0]["destinationAddressPrefixes"].append("::ffff:10.65.0.68/128"),
            lambda x: x["effectiveSecurityRules"][0].update(expandedDestinationAddressPrefix=[PE + "/32"]),
        ):
            altered = deepcopy(admin)
            change(altered)
            with self.subTest(admin=altered), self.assertRaises(ValueError):
                check_effective_nsg([nsg, altered], PE)


class ReadyReapplyReadbackTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.before, self.after = root / "original", root / "reapplied"
        self.before.mkdir()
        self.after.mkdir()
        self.run_id = "p3-sqldiag-20260101t0000z"
        self.vm_id = "2dd82495-6074-4d35-8ff3-41850ceb9e5e"
        self.profiles = ready_profiles(self.run_id, self.vm_id)
        for label, model in self.profiles.items():
            self.save(self.before, label, model)
            self.save(self.after, label, model)

    def save(self, directory, label, model):
        (directory / f"{label}.json").write_text(json.dumps(model), encoding="ascii")

    def verify(self):
        return compare_ready_state(self.before, self.after, self.run_id, self.vm_id)

    def test_equal_models_with_new_concurrency_metadata_return_the_same_digest(self):
        expected = self.verify()
        nic = deepcopy(self.profiles["nic"])
        nic.update(etag="changed", systemData={"lastModifiedAt": "changed"})
        nic["properties"]["ipConfigurations"][0]["etag"] = "also changed"
        self.save(self.after, "nic", nic)
        self.assertRegex(expected, r"^[0-9a-f]{64}$")
        self.assertEqual(self.verify(), expected)

    def test_detects_configuration_drift_in_in_scope_models(self):
        for label, change in (
            ("group", lambda model: model["tags"].update(etag="a real user tag")),
            ("vm", lambda model: model["properties"]["hardwareProfile"].update(vmSize="Standard_D4as_v5")),
            ("nic", lambda model: model["properties"]["ipConfigurations"][0]["properties"].update(
                privateIPAddress="10.65.0.5")),
            ("disk", lambda model: model["properties"].update(uniqueId="recreated-disk")),
        ):
            with self.subTest(label=label):
                drift = deepcopy(self.profiles[label])
                change(drift)
                self.save(self.after, label, drift)
                with self.assertRaisesRegex(ReadyDrift, f"configuration changed: {label}$"):
                    self.verify()
                self.save(self.after, label, self.profiles[label])

    def test_matching_captures_of_the_wrong_vm_or_stage_do_not_qualify(self):
        with self.assertRaisesRegex(ValueError, "VM, identity or resource links"):
            compare_ready_state(self.before, self.after, self.run_id, "9789b08a-45f1-41c5-8135-fb2ae484f64e")
        group = deepcopy(self.profiles["group"])
        group["tags"]["sqlDiagnosticStage"] = "closed"
        self.save(self.before, "group", group)
        self.save(self.after, "group", group)
        with self.assertRaisesRegex(ValueError, "ready stage"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
