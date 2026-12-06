import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid


HOOK = Path(__file__).parent / "infra/check-scope.sh"
LAB = "edi-horizondb-p3-edi-ha"
SUB = "67c417f3-5a13-446c-afb9-40cd87f2fdb7"
GROUP = f"/subscriptions/{SUB}/resourceGroups/rg-{LAB}"
NAMESPACE = f"{GROUP}/providers/Microsoft.ServiceBus/namespaces/sb-{LAB}-{SUB[:8]}"
DIAGNOSTICS = "/providers/Microsoft.Insights/diagnosticSettings"
ZONE = "privatelink.servicebus.windows.net"
NETWORK = f"{GROUP}/providers/Microsoft.Network"
VNET = f"{NETWORK}/virtualNetworks/vnet-{LAB}"
CLUSTER = "azhdp3edihadgekhhryqiet2"
STORAGE = "stp3edihadgekhhryqiet2"
PINS = {"db": "10.66.0.68", "blob": "10.66.0.69", "bus": "10.66.0.70"}


def vm_fixture(role, key):
    name = f"vm-{LAB}-{role}"
    return {"id": f"{GROUP}/providers/Microsoft.Compute/virtualMachines/{name}", "name": name,
            "location": "japaneast", "powerState": "VM deallocated", "provisioningState": "Succeeded",
            "diagnosticsProfile": {"bootDiagnostics": {"enabled": True}},
            "osProfile": {"linuxConfiguration": {"ssh": {"publicKeys": [
                {"path": "/home/labrunner/.ssh/authorized_keys", "keyData": key}]}}}}


def endpoint_fixture(role, target, group, zone):
    name = f"pe-{LAB}-{role}"
    endpoint = f"{NETWORK}/privateEndpoints/{name}"
    nic = f"{NETWORK}/networkInterfaces/nic-{name}"
    subnet = {"id": f"{VNET}/subnets/snet-private-endpoint"}
    zones = f"{endpoint}/privateDnsZoneGroups/default"
    return {
        endpoint: {"id": endpoint, "location": "japaneast", "properties": {
            "provisioningState": "Succeeded", "subnet": subnet, "networkInterfaces": [{"id": nic}],
            "privateLinkServiceConnections": [{"name": name, "properties": {
                "privateLinkServiceId": target, "groupIds": [group],
                "privateLinkServiceConnectionState": {"status": "Approved"}}}]}},
        nic: {"id": nic, "location": "japaneast", "properties": {
            "provisioningState": "Succeeded", "privateEndpoint": {"id": endpoint},
            "ipConfigurations": [{"properties": {"provisioningState": "Succeeded", "subnet": subnet,
                                                "privateIPAddress": PINS[role], "privateIPAddressVersion": "IPv4"}}]}},
        zones: {"id": zones, "properties": {"provisioningState": "Succeeded", "privateDnsZoneConfigs": [
            {"properties": {"privateDnsZoneId": f"{NETWORK}/privateDnsZones/{zone}"}}]}},
    }


def fixture(*, held=False):
    roles = ["bootstrap"] + [f"{role}-{tenant}" for tenant in ("a", "b")
                             for role in ("db", "blob-writer", "blob-reader", "bus-sender", "bus-receiver")]
    if held:
        roles.extend(("sql-observer-a", "blob-observer-a", "bus-observer-a"))
    identities = [
        {"name": f"id-{LAB}-{role}", "location": "japaneast",
         "id": f"{GROUP}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-{LAB}-{role}",
         "principalId": str(uuid.UUID(int=index)), "clientId": str(uuid.UUID(int=index + 100))}
        for index, role in enumerate(roles, 1)
    ]
    now = datetime.now(timezone.utc)
    run = now.strftime("p3-ediha-%Y%m%dt%H%Mz")
    expires = (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    wire = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + bytes(range(32))
    env = {"AZURE_ENV_NAME": LAB, "AZURE_SUBSCRIPTION_ID": SUB, "AZURE_LOCATION": "japaneast",
           "EDI_DEPLOYMENT_PROFILE": "production-like",
           "AZURE_P3_EDI_HA_STAGE": "full", "AZURE_P3_EDI_HA_RUN_ID": run, "AZURE_P3_EDI_HA_EXPIRES_AT": expires,
           "AZURE_P3_EDI_HA_BOOTSTRAP_OBJECT_ID": identities[0]["principalId"],
           "AZURE_P3_EDI_HA_SSH_PUBLIC_KEY": "ssh-ed25519 " + base64.b64encode(wire).decode("ascii"),
           "AZURE_P3_EDI_HA_BUS_DNS_ZONES": json.dumps([ZONE])}
    results = {
        "group exists": True,
        "group show": {"id": GROUP, "location": "japaneast", "tags": {
            "azd-env-name": LAB, "workload": "edi-horizondb", "purpose": "p3-edi-ha-lab", "runId": run, "expiresAt": expires}},
        "identity list": identities,
        "bus": {"id": NAMESPACE, "location": "japaneast", "sku": {"name": "Premium", "capacity": 1},
                "properties": {"publicNetworkAccess": "Disabled", "disableLocalAuth": True,
                               "premiumMessagingPartitions": 1, "minimumTlsVersion": "1.2"}},
        "/networkRuleSets/default": {"properties": {
            "publicNetworkAccess": "Disabled", "trustedServiceAccessEnabled": False, "ipRules": [], "virtualNetworkRules": []}},
        "/privateLinkResources": {"value": [{"properties": {"groupId": "namespace", "requiredZoneNames": [ZONE]}}]},
    }
    if held:
        env.update(AZURE_P3_EDI_HA_TOPOLOGY="held", AZURE_P3_EDI_HA_STAGE="closed",
                   AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS="false", AZURE_P3_EDI_HA_PE_IPS=json.dumps(PINS))
        env["AZURE_P3_EDI_HA_PRINCIPAL_IDS"] = json.dumps({
            identity["name"]: identity["principalId"] for identity in identities
            if identity["name"].startswith((f"id-{LAB}-blob-", f"id-{LAB}-bus-"))})
        results[DIAGNOSTICS] = {"value": []}
        results["group show"]["tags"].update(topology="held", ediHaStage="install")
        results["vm list"] = [vm_fixture(role, env["AZURE_P3_EDI_HA_SSH_PUBLIC_KEY"]) for role in (
            "bootstrap", "a", "b", "observer", "sql-observer", "blob-observer", "bus-observer")]
        name = f"nsg-{LAB}-runner"
        results["network nsg"] = [{"name": name, "id": f"{NETWORK}/networkSecurityGroups/{name}",
                                   "provisioningState": "Succeeded", "securityRules": []}]
        results[VNET] = {"id": VNET, "location": "japaneast", "properties": {
            "provisioningState": "Succeeded", "addressSpace": {"addressPrefixes": ["10.66.0.0/24"]},
            "subnets": [
                {"name": subnet, "id": f"{VNET}/subnets/{subnet}", "properties": {
                    "provisioningState": "Succeeded", "defaultOutboundAccess": False,
                    "privateEndpointNetworkPolicies": "Disabled", "addressPrefix": prefix, **links}}
                for subnet, prefix, links in (
                    ("snet-runner", "10.66.0.0/26", {"networkSecurityGroup": {"id": f"{NETWORK}/networkSecurityGroups/{name}"},
                                                    "natGateway": {"id": f"{NETWORK}/natGateways/nat-{LAB}"}}),
                    ("snet-private-endpoint", "10.66.0.64/26", {}))]}}
        results.update(endpoint_fixture("db", f"{GROUP}/providers/Microsoft.HorizonDb/clusters/{CLUSTER}",
                                        CLUSTER, "privatelink.horizondb.azure.com"))
        results.update(endpoint_fixture("blob", f"{GROUP}/providers/Microsoft.Storage/storageAccounts/{STORAGE}",
                                        "blob", "privatelink.blob.core.windows.net"))
        results.update(endpoint_fixture("bus", NAMESPACE, "namespace", ZONE))
    return env, results


class ScopeTests(unittest.TestCase):
    def run_hook(self, env, results):
        with tempfile.TemporaryDirectory(dir=".") as work:
            path = Path(work).resolve() / "az"
            path.write_text(f"""#!{sys.executable}
import json, os, sys
base = {NAMESPACE!r}
args = sys.argv[1:]
key = ' '.join(args[:2])
try:
    assert args[-5:] == ['--subscription', {SUB!r}, '--only-show-errors', '--output', 'json']
    if args[0] == 'rest':
        url = args[args.index('--url')+1]
        assert args[:-5] == ['rest', '--method', 'get', '--url', url]
        assert url.startswith('https://management.azure.com/')
        path, api = url.removeprefix('https://management.azure.com').split('?api-version=')
        if path.startswith(base):
            key = path.removeprefix(base) or 'bus'
            assert api == ('2021-05-01-preview' if key == {DIAGNOSTICS!r} else '2024-01-01')
        else:
            assert api == '2025-05-01'
            key = path
    else:
        assert args[:-5] in [
            ['group', 'exists', '--name', 'rg-{LAB}'], ['group', 'show', '--name', 'rg-{LAB}'],
            ['identity', 'list', '--resource-group', 'rg-{LAB}'],
            ['vm', 'list', '--resource-group', 'rg-{LAB}', '--show-details'],
            ['network', 'nsg', 'list', '--resource-group', 'rg-{LAB}']]
finally:
    with open(os.environ['MOCK_LOG'], 'a') as f:
        f.write(key + '\\n')
print(json.dumps(json.loads(os.environ['MOCK_RESULTS'])[key]))
""")
            path.chmod(0o700)
            log = path.with_name("log")
            result = subprocess.run(["bash", HOOK], capture_output=True, text=True, timeout=10,
                                    env={"PATH": str(path.parent) + os.pathsep + os.environ["PATH"],
                                         "MOCK_RESULTS": json.dumps(results), "MOCK_LOG": str(log), **env})
            calls = log.read_text().splitlines() if log.exists() else []
            return result, calls

    def test_managed_stages_require_exact_production_like_opt_in_before_azure(self):
        for held, stage in ((False, "foundation"), (False, "full"), (True, "foundation"),
                            (True, "dependencies"), (True, "full")):
            env, _ = fixture(held=held)
            del env["EDI_DEPLOYMENT_PROFILE"]
            env["AZURE_P3_EDI_HA_STAGE"] = stage
            if stage == "foundation":
                for field in ("BOOTSTRAP_OBJECT_ID", "SSH_PUBLIC_KEY", "BUS_DNS_ZONES", "PE_IPS", "PRINCIPAL_IDS"):
                    env.pop("AZURE_P3_EDI_HA_" + field, None)
            elif stage == "dependencies":
                del env["AZURE_P3_EDI_HA_SSH_PUBLIC_KEY"], env["AZURE_P3_EDI_HA_PE_IPS"]
            elif held:
                env["AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS"] = "true"
            for profile in (None, "development-test", "", "Production-like", "production-like ", "unknown"):
                with self.subTest(held=held, stage=stage, profile=profile):
                    selected = {} if profile is None else {"EDI_DEPLOYMENT_PROFILE": profile}
                    result, calls = self.run_hook(env | selected, {})
                    self.assertNotEqual(result.returncode, 0)
                    if profile in (None, "development-test"):
                        self.assertIn("require EDI_DEPLOYMENT_PROFILE=production-like", result.stderr)
                    else:
                        self.assertIn("invalid EDI_DEPLOYMENT_PROFILE", result.stderr)
                    self.assertEqual(calls, [])

    def test_held_closed_does_not_depend_on_deployment_profile(self):
        env, results = fixture(held=True)
        del env["EDI_DEPLOYMENT_PROFILE"]
        for profile in (None, "development-test", "", "unknown"):
            with self.subTest(profile=profile):
                selected = {} if profile is None else {"EDI_DEPLOYMENT_PROFILE": profile}
                result, calls = self.run_hook(env | selected, results)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls[-1], f"{NETWORK}/privateEndpoints/pe-{LAB}-bus/privateDnsZoneGroups/default")

    def test_foundation_never_uses_full_inputs_or_reads_other_resources(self):
        env, results = fixture()
        env["AZURE_P3_EDI_HA_STAGE"] = "foundation"
        result, calls = self.run_hook(env, {})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])
        for field in ("BOOTSTRAP_OBJECT_ID", "SSH_PUBLIC_KEY", "BUS_DNS_ZONES"):
            del env["AZURE_P3_EDI_HA_" + field]
        result, calls = self.run_hook(env, {"group exists": False})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["group exists"])

    def test_held_foundation_checks_the_same_whole_run_window_before_arm(self):
        source, _ = fixture()
        env = {key: value for key, value in source.items() if key not in {
            "AZURE_P3_EDI_HA_BOOTSTRAP_OBJECT_ID", "AZURE_P3_EDI_HA_SSH_PUBLIC_KEY", "AZURE_P3_EDI_HA_BUS_DNS_ZONES",
        }}
        env.update(AZURE_P3_EDI_HA_STAGE="foundation", AZURE_P3_EDI_HA_TOPOLOGY="held")
        now = datetime.now(timezone.utc)
        for start, expiry in (
            (now + timedelta(minutes=5), now + timedelta(hours=1)),
            (now - timedelta(hours=8), now + timedelta(minutes=5)),
            (now - timedelta(hours=1), now - timedelta(minutes=5)),
        ):
            with self.subTest(start=start, expiry=expiry):
                result, calls = self.run_hook(env | {
                    "AZURE_P3_EDI_HA_RUN_ID": start.strftime("p3-ediha-%Y%m%dt%H%Mz"),
                    "AZURE_P3_EDI_HA_EXPIRES_AT": expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
                }, {})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("held foundation must be within its run window", result.stderr)
                self.assertEqual(calls, [])
        result, calls = self.run_hook(env, {"group exists": False})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["group exists"])

    def test_full_requires_exact_closed_foundation_and_arm_dns(self):
        env, results = fixture()
        for install in ("false", "true"):
            with self.subTest(install=install):
                result, calls = self.run_hook({**env, "AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS": install}, results)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, ["group exists", "group show", "identity list", "bus",
                                         "/networkRuleSets/default", "/privateLinkResources"])
        env["AZURE_P3_EDI_HA_BUS_DNS_ZONES"] = '["privatelink.servicebus.azure.net"]'
        result, _ = self.run_hook(env, results)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("do not match ARM requiredZoneNames", result.stderr)

    def test_public_namespace_or_other_scope_stops(self):
        env, results = fixture()
        results["bus"]["properties"]["publicNetworkAccess"] = "Enabled"
        result, calls = self.run_hook(env, results)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls[-1], "bus")
        env["AZURE_RESOURCE_GROUP"] = "rg-other"
        result, calls = self.run_hook(env, {})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_held_profile_refuses_switch_or_reuse_of_legacy_identity(self):
        env, results = fixture(held=True)
        env_without_pin = {key: value for key, value in env.items() if key != "AZURE_P3_EDI_HA_TOPOLOGY"}
        del env_without_pin["AZURE_P3_EDI_HA_PE_IPS"]
        del env_without_pin["AZURE_P3_EDI_HA_PRINCIPAL_IDS"]
        result, calls = self.run_hook(env_without_pin, results)
        self.assertIn("invalid deployment stage", result.stderr)
        self.assertEqual(calls, [])
        env_without_pin["AZURE_P3_EDI_HA_STAGE"] = "full"
        result, calls = self.run_hook(env_without_pin, results)
        self.assertIn("run and topology", result.stderr)
        self.assertEqual(calls, ["group exists", "group show"])
        results["identity list"].pop()
        result, calls = self.run_hook(env, results)
        self.assertIn("identity inventory", result.stderr)
        self.assertEqual(calls[-1], "identity list")

    def test_held_rejects_swapped_role_principals_even_with_valid_ids(self):
        env, results = fixture(held=True)
        key = "AZURE_P3_EDI_HA_PRINCIPAL_IDS"
        pins = json.loads(env[key])
        a, b = [f"id-{LAB}-blob-writer-{role}" for role in ("a", "b")]
        pins[a], pins[b] = pins[b], pins[a]
        env[key] = json.dumps(pins)
        result, calls = self.run_hook(env, results)
        self.assertIn("principal pins differ", result.stderr)
        self.assertEqual(calls[-1], "identity list")

    def test_held_close_and_reapply_require_exact_deallocated_succeeded_vms(self):
        env, results = fixture(held=True)
        vms = results["vm list"]
        vms[0]["identity"] = {"type": "None", "userAssignedIdentities": {}, "principalId": "", "tenantId": None}
        tags = results["group show"]["tags"]
        for previous in ("install", "closed"):
            with self.subTest(previous=previous):
                tags["ediHaStage"] = previous
                result, calls = self.run_hook(env, results)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls[-1], f"{NETWORK}/privateEndpoints/pe-{LAB}-bus/privateDnsZoneGroups/default")

        for invalid in (
            vms[:-1],
            [*vms[:-1], vms[0]],
            [*vms[:-1], {**vms[-1], "id": vms[-1]["id"].replace(f"rg-{LAB}", "rg-other")}],
            [*vms[:-1], {**vms[-1], "powerState": "VM running"}],
            [*vms[:-1], {**vms[-1], "provisioningState": "Failed"}],
        ):
            results["vm list"] = invalid
            result, calls = self.run_hook(env, results)
            self.assertIn("exactly seven succeeded lab VMs", result.stderr)
            self.assertEqual(calls[-1], "vm list")

    def test_held_close_requires_existing_key_and_endpoint_pins(self):
        env, results = fixture(held=True)
        key_var = "AZURE_P3_EDI_HA_SSH_PUBLIC_KEY"
        pins_var = "AZURE_P3_EDI_HA_PE_IPS"
        result, calls = self.run_hook({**env, key_var: ""}, results)
        self.assertIn("closed requires a throwaway ed25519 public key", result.stderr)
        self.assertEqual(calls, [])
        result, calls = self.run_hook({**env, pins_var: "{}"}, results)
        self.assertIn("closed requires three distinct IPv4 pins", result.stderr)
        self.assertEqual(calls, [])
        key = env[key_var]
        different_key = key[:-1] + ("A" if key[-1] != "A" else "B")
        result, calls = self.run_hook({**env, key_var: different_key}, results)
        self.assertIn("held closed requires the existing VM SSH public key", result.stderr)
        self.assertEqual(calls[-1], "vm list")
        results["vm list"][0]["osProfile"]["linuxConfiguration"]["ssh"]["publicKeys"][0]["path"] = "/wrong"
        result, calls = self.run_hook(env, results)
        self.assertIn("held closed requires the existing VM SSH public key", result.stderr)
        self.assertEqual(calls[-1], "vm list")

    def test_held_vm_transitions_reject_all_identity_attachment_fields(self):
        env, results = fixture(held=True)
        tags = results["group show"]["tags"]
        vm = results["vm list"][0]
        identity = results["identity list"][0]
        for stage, install, previous in (("full", "true", "install"), ("closed", "false", "install"),
                                         ("closed", "false", "closed")):
            tags["ediHaStage"] = previous
            env.update(AZURE_P3_EDI_HA_STAGE=stage, AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS=install)
            for assignment in (
                {},
                {"type": "SystemAssigned"},
                {"type": "None", "userAssignedIdentities": {identity["id"]: {}}},
                {"type": "None", "principalId": identity["principalId"]},
                {"type": "None", "tenantId": "00000000-0000-0000-0000-000000000001"},
            ):
                with self.subTest(stage=stage, previous=previous, identity=assignment):
                    vm["identity"] = assignment
                    result, calls = self.run_hook(env, results)
                    self.assertIn("cannot run with a VM identity attached", result.stderr)
                    self.assertEqual(calls[-1], "vm list")

    def test_held_dependencies_never_admit_runners_or_install_egress(self):
        env, results = fixture(held=True)
        env["AZURE_P3_EDI_HA_STAGE"] = "dependencies"
        del env["AZURE_P3_EDI_HA_PE_IPS"]
        del env["AZURE_P3_EDI_HA_SSH_PUBLIC_KEY"]
        del results["group show"]["tags"]["ediHaStage"]
        result, calls = self.run_hook(env, results)
        self.assertIn("all existing lab VMs deallocated", result.stderr)
        self.assertEqual(calls[-1], "vm list")
        results["vm list"] = []
        result, calls = self.run_hook(env, results)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-1], "vm list")
        results["group show"]["tags"]["ediHaStage"] = "dependencies"
        result, calls = self.run_hook(env, results)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-1], "vm list")
        env["AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS"] = "true"
        result, calls = self.run_hook(env, {})
        self.assertIn("cannot admit runners or install egress", result.stderr)
        self.assertEqual(calls, [])

    def test_held_stages_accept_empty_or_exact_policy_diagnostics_and_reject_others(self):
        env, results = fixture(held=True)
        policy_diag = {
            "id": f"{NAMESPACE}/providers/Microsoft.Insights/diagnosticSettings/setByPolicy-MCAPSGovernance",
            "name": "setByPolicy-MCAPSGovernance",
            "type": "Microsoft.Insights/diagnosticSettings",
            "location": "japaneast",
            "properties": {
                "workspaceId": (
                    f"/subscriptions/{SUB}/resourceGroups/McapsGovernance/providers/"
                    "Microsoft.OperationalInsights/workspaces/mcaps446cafb940cd87f2fdb7-la"
                ),
                "storageAccountId": None,
                "serviceBusRuleId": None,
                "eventHubAuthorizationRuleId": None,
                "eventHubName": None,
                "logAnalyticsDestinationType": "AzureDiagnostics",
                "logs": [
                    {"category": None, "categoryGroup": "allLogs", "enabled": True},
                    {"category": None, "categoryGroup": "audit", "enabled": False},
                ],
                "metrics": [
                    {"category": "AllMetrics", "enabled": False},
                ],
            },
        }
        settings = {"value": [{"name": "setByPolicy-MCAPSGovernance"}]}
        results[DIAGNOSTICS] = settings
        closed, calls = self.run_hook(env, results)
        self.assertEqual(closed.returncode, 0, closed.stderr)
        self.assertNotIn(DIAGNOSTICS, calls)

        for stage, patch in (
            ("full", {"AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS": "true"}),
            ("dependencies", {"AZURE_P3_EDI_HA_PE_IPS": '{"db":"","blob":"","bus":""}',
                              "AZURE_P3_EDI_HA_SSH_PUBLIC_KEY": ""}),
        ):
            stage_results = json.loads(json.dumps(results))
            stage_results["vm list"] = []
            if stage == "dependencies":
                del stage_results["group show"]["tags"]["ediHaStage"]
            else:
                stage_results["group show"]["tags"]["ediHaStage"] = "dependencies"
            stage_results[DIAGNOSTICS] = {"value": [policy_diag]}
            ok_res, ok_calls = self.run_hook({**env, **patch, "AZURE_P3_EDI_HA_STAGE": stage}, stage_results)
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertIn(DIAGNOSTICS, ok_calls)

            for response in (settings, {"value": [], "nextLink": "https://example.invalid"}, None):
                with self.subTest(stage=stage, response=response):
                    models = {**stage_results, DIAGNOSTICS: response}
                    if response is None:
                        del models[DIAGNOSTICS]
                    result, calls = self.run_hook({**env, **patch, "AZURE_P3_EDI_HA_STAGE": stage}, models)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("held Service Bus diagnostics must be verified empty or match the organization policy setting", result.stderr)
                    self.assertEqual(calls[-1], DIAGNOSTICS)

    def test_held_closed_binds_pins_to_exact_approved_endpoint_nics(self):
        env, results = fixture(held=True)
        nic = f"{NETWORK}/networkInterfaces/nic-pe-{LAB}-blob"
        env["AZURE_P3_EDI_HA_PE_IPS"] = json.dumps({**PINS, "blob": "10.66.0.71"})
        result, calls = self.run_hook(env, results)
        self.assertIn("Blob private endpoint or IPv4 pin differs", result.stderr)
        self.assertEqual(calls[-1], nic)
        env["AZURE_P3_EDI_HA_PE_IPS"] = json.dumps({**PINS, "blob": PINS["db"]})
        result, calls = self.run_hook(env, results)
        self.assertIn("requires three distinct IPv4 pins", result.stderr)
        self.assertEqual(calls, [])
        env["AZURE_P3_EDI_HA_PE_IPS"] = json.dumps(PINS)
        results[nic]["properties"]["privateEndpoint"]["id"] = f"{NETWORK}/privateEndpoints/pe-{LAB}-bus"
        result, _ = self.run_hook(env, results)
        self.assertIn("Blob private endpoint or IPv4 pin differs", result.stderr)

    def test_held_closed_refuses_a_detached_runner_subnet_nsg(self):
        env, results = fixture(held=True)
        ep_nsg_name = f"vnet-{LAB}-snet-private-endpoint-nsg-japaneast"
        ep_nsg_id = f"{NETWORK}/networkSecurityGroups/{ep_nsg_name}"
        results[VNET]["properties"]["subnets"][1]["properties"]["networkSecurityGroup"] = {"id": ep_nsg_id}
        ok_res, _ = self.run_hook(env, results)
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr)

        full_results = json.loads(json.dumps(results))
        full_results["group show"]["tags"]["ediHaStage"] = "dependencies"
        full_results["vm list"] = []
        full_results["network nsg"].append({
            "name": ep_nsg_name, "id": ep_nsg_id, "location": "japaneast",
            "provisioningState": "Succeeded", "securityRules": [],
        })
        full_ok, full_calls = self.run_hook(
            {**env, "AZURE_P3_EDI_HA_STAGE": "full", "AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS": "true"},
            full_results,
        )
        self.assertEqual(full_ok.returncode, 0, full_ok.stderr)
        self.assertEqual(full_calls[-1], "network nsg")

        del results[VNET]["properties"]["subnets"][0]["properties"]["networkSecurityGroup"]
        result, calls = self.run_hook(env, results)
        self.assertIn("held runner or endpoint subnet differs", result.stderr)
        self.assertEqual(calls[-1], VNET)

    def test_held_closed_requires_managed_boot_diagnostics_before_apply(self):
        env, results = fixture(held=True)
        vm = results["vm list"][3]
        for profile in (None, {"enabled": False}, {"enabled": True, "storageUri": "https://example.test/"}):
            with self.subTest(profile=profile):
                vm["diagnosticsProfile"]["bootDiagnostics"] = profile
                result, calls = self.run_hook(env, results)
                self.assertIn("requires existing managed boot diagnostics", result.stderr)
                self.assertEqual(calls[-1], "vm list")

    def test_held_install_cannot_skip_dependencies_or_reopen_after_closure(self):
        env, results = fixture(held=True)
        env.update(AZURE_P3_EDI_HA_STAGE="full", AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS="true")
        installed_vms = results["vm list"]
        results["vm list"] = []
        del results["group show"]["tags"]["ediHaStage"]
        result, calls = self.run_hook(env, results)
        self.assertIn("unapproved stage transition", result.stderr)
        self.assertEqual(calls[-1], "group show")
        results["group show"]["tags"]["ediHaStage"] = "dependencies"
        result, calls = self.run_hook(env, results)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-1], "network nsg")
        results["group show"]["tags"]["ediHaStage"] = "install"
        nsg = results["network nsg"][0]
        result, _ = self.run_hook(env, results)
        self.assertIn("cannot reopen", result.stderr)
        nsg["securityRules"] = [{"name": "AllowInstallInternetHttps", "access": "Allow", "direction": "Outbound",
                                 "protocol": "Tcp", "priority": 160, "sourceAddressPrefix": "*",
                                 "sourcePortRange": "*", "destinationAddressPrefix": "Internet",
                                 "destinationPortRange": "443"}]
        results["vm list"] = installed_vms
        result, _ = self.run_hook(env, results)
        self.assertEqual(result.returncode, 0, result.stderr)
        results["group show"]["tags"]["ediHaStage"] = "closed"
        result, calls = self.run_hook(env, results)
        self.assertIn("unapproved stage transition", result.stderr)
        self.assertEqual(calls[-1], "group show")

    def test_invalid_held_stage_flag_combinations_stop_before_azure(self):
        env, results = fixture(held=True)
        for stage, install, message in (
            ("full", "false", "held full requires install egress"),
            ("closed", "true", "held closed requires install egress disabled"),
            ("ready", "false", "invalid deployment stage"),
            ("attachment", "false", "invalid deployment stage"),
        ):
            with self.subTest(stage=stage, install=install):
                env.update(AZURE_P3_EDI_HA_STAGE=stage, AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS=install)
                result, calls = self.run_hook(env, results)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual(calls, [])

    def test_held_closed_cannot_skip_install(self):
        env, results = fixture(held=True)
        tags = results["group show"]["tags"]
        tags.pop("ediHaStage")
        for previous in (None, "dependencies"):
            with self.subTest(previous=previous):
                if previous:
                    tags["ediHaStage"] = previous
                result, calls = self.run_hook(env, results)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unapproved stage transition", result.stderr)
                self.assertEqual(calls, ["group exists", "group show"])
