#!/usr/bin/env python3
"""Verify the resolved diagnostic stages and live boot preconditions offline."""

import json
import os
from pathlib import Path
import subprocess
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from tempfile import TemporaryDirectory


INFRA = Path(__file__).resolve().parent
PARAMS = INFRA / "main.bicepparam"
BICEP = os.environ.get("BICEP", str(Path.home() / ".azure/bin/bicep"))
ENV = "edi-horizondb-p3-sql-diagnostic"
SUB = "67c417f3-5a13-446c-afb9-40cd87f2fdb7"
TENANT = "16b3c013-d300-468d-ac64-7eda0820b6d3"
RG = f"/subscriptions/{SUB}/resourceGroups/rg-{ENV}"
PREFIX = "AZURE_P3_SQL_DIAGNOSTIC_"
RUN = "p3-sqldiag-20260101t0000z"
EXPIRY = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
IDENTITY = "Microsoft.ManagedIdentity/userAssignedIdentities"
BOOTSTRAP = "id-edi-horizondb-p3-edi-ha-bootstrap"
OBJECT = "11111111-2222-4333-8444-555555555555"
CLIENT = "22222222-3333-4444-8555-666666666666"
VM = "Microsoft.Compute/virtualMachines"
VM_ID = "2dd82495-6074-4d35-8ff3-41850ceb9e5e"
OTHER_VM_ID = "9789b08a-45f1-41c5-8135-fb2ae484f64e"
DB = "Microsoft.HorizonDb/clusters"
NET = "Microsoft.Network/"
NSG = NET + "networkSecurityGroups"
PIN = "10.65.0.68"


def env(stage):
    result = {**{k: v for k, v in os.environ.items() if not k.startswith(("AZURE_", "BASH_FUNC_", "BASH_ENV"))},
            "AZURE_ENV_NAME": ENV, "AZURE_LOCATION": "japaneast", "AZURE_SUBSCRIPTION_ID": SUB,
            PREFIX + "STAGE": stage, PREFIX + "RUN_ID": RUN, PREFIX + "EXPIRES_AT": EXPIRY}
    if stage != "identity":
        result.update({PREFIX + "BOOTSTRAP_OBJECT_ID": OBJECT, PREFIX + "BOOTSTRAP_CLIENT_ID": CLIENT})
    if stage in ("install", "ready"):
        result[PREFIX + "SSH_PUBLIC_KEY"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + 43 * "A"
    if stage in ("install", "closed", "ready"):
        result[PREFIX + "PE_IPV4"] = PIN
    return result


def snapshot(stage):
    result = PARAMS.with_suffix(".snapshot.json")
    if result.exists():
        raise FileExistsError(result)
    try:
        subprocess.run([BICEP, "snapshot", PARAMS, "--subscription-id", SUB, "--location", "japaneast"],
                       env=env(stage), check=True)
        data = json.loads(result.read_text(encoding="utf-8"))
    finally:
        result.unlink(missing_ok=True)
    assert not data["diagnostics"], data["diagnostics"]
    resources = data["predictedResources"]
    assert len({r["id"] for r in resources}) == len(resources), resources
    assert all(r["id"] == RG or r["id"].startswith(RG + "/providers/") for r in resources)
    return resources, data["outputs"][PREFIX + "CLUSTER_NAME"]


def get(resources, kind):
    [resource] = [r for r in resources if r.get("type") == kind]
    return resource


def verify_templates():
    private_network = [NET + t for t in ("natGateways", "publicIPAddresses", "virtualNetworks",
                       "privateEndpoints", "privateEndpoints/privateDnsZoneGroups", "privateDnsZones",
                       "privateDnsZones/virtualNetworkLinks")]
    stage_types = {"identity": [IDENTITY],
                   "private": [DB, DB + "/pools", DB + "/authentications", DB + "/authentications",
                               DB + "/microsoftEntraAdministrators", NSG, *private_network],
                   "install": [NSG, VM, NET + "networkInterfaces"], "closed": [NSG],
                   "ready": [VM, NET + "networkInterfaces"]}
    profiles = {stage: snapshot(stage) for stage in stage_types}
    for stage, (resources, _) in profiles.items():
        kind = Counter(r["type"] for r in resources)
        assert kind == Counter(["Microsoft.Resources/resourceGroups", *stage_types[stage]]), (stage, kind)
        group = get(resources, "Microsoft.Resources/resourceGroups")
        assert group["tags"]["sqlDiagnosticStage"] == stage
        if stage in ("private", "install", "closed"):
            rules = {r["name"]: r["properties"] for r in get(resources, NSG)["properties"]["securityRules"]}
            assert set(rules) == {"DenyAllInbound", "DenyOtherOutbound",
                                  "AllowInstallAzureHttps" if stage == "install" else "DenyPlatformDns"} | (
                                      {"AllowExactHorizonDbEndpoint"} if stage != "private" else set())
            assert rules["DenyAllInbound"]["access"] == rules["DenyOtherOutbound"]["access"] == "Deny"
            for name, rule in rules.items():
                if rule["access"] == "Allow":
                    dest, port = (PIN, "5432") if name == "AllowExactHorizonDbEndpoint" else ("AzureCloud", "443")
                    assert rule == {"sourceAddressPrefix": "10.65.0.4", "sourcePortRange": "*",
                                    "destinationAddressPrefix": dest, "destinationPortRange": port, "protocol": "Tcp",
                                    "direction": "Outbound", "priority": 110 if port == "5432" else 150, "access": "Allow"}
        if stage in ("install", "ready"):
            vm = get(resources, VM)
            assert vm["identity"] == ({"type": "None"} if stage == "install" else {
                "type": "UserAssigned", "userAssignedIdentities": {f"{RG}/providers/{IDENTITY}/{BOOTSTRAP}": {}}})
            config = vm["properties"]
            assert config["diagnosticsProfile"]["bootDiagnostics"] == {"enabled": True}
            assert config["securityProfile"] == {"securityType": "TrustedLaunch", "uefiSettings": {
                "secureBootEnabled": True, "vTpmEnabled": True}}
            assert config["osProfile"]["linuxConfiguration"]["disablePasswordAuthentication"] is True
            assert "adminPassword" not in config["osProfile"]
            assert config["storageProfile"]["osDisk"]["managedDisk"] == {"storageAccountType": "StandardSSD_LRS"}
            nic = get(resources, NET + "networkInterfaces")["properties"]
            [ip] = nic["ipConfigurations"]
            assert ip["properties"].get("publicIPAddress") is None
            assert ip["properties"]["privateIPAddress"] == "10.65.0.4"
    private, cluster = profiles["private"]
    nat_ip = get(private, NET + "publicIPAddresses")
    nat = get(private, NET + "natGateways")
    assert nat_ip["sku"] == {"name": "Standard", "tier": "Regional"}
    assert nat_ip["zones"] == ["1", "2", "3"]
    assert nat_ip["properties"]["publicIPAllocationMethod"] == "Static"
    assert nat_ip["properties"]["publicIPAddressVersion"] == "IPv4"
    assert nat["properties"]["publicIpAddresses"] == [{"id": nat_ip["id"]}]
    subnets = {s["name"]: s["properties"] for s in get(private, NET + "virtualNetworks")["properties"]["subnets"]}
    assert subnets["snet-runner"]["natGateway"] == {"id": nat["id"]}
    assert "natGateway" not in subnets["snet-private-endpoint"]
    assert get(private, DB)["properties"]["network"]["publicAccess"] == "Disabled"
    assert get(private, DB + "/microsoftEntraAdministrators")["id"].endswith("/" + OBJECT)
    assert {r["id"].rsplit("/", 1)[1]: r["properties"]["state"]
            for r in private if r["type"] == DB + "/authentications"} == {
                "microsoftEntra": "Enabled", "passwordMethod": "Disabled"}
    return profiles, cluster


def verify_guard(profiles, cluster):
    rendered = {r["id"]: r for stage in ("identity", "private", "install", "closed")
                for r in profiles[stage][0]}
    for resource in rendered.values():
        resource.setdefault("properties", {})["provisioningState"] = "Succeeded"
    identity = get(list(rendered.values()), IDENTITY)
    identity.update(tenantId=TENANT, principalId=OBJECT, clientId=CLIENT)
    get(list(rendered.values()), DB + "/microsoftEntraAdministrators")["properties"]["principalName"] = BOOTSTRAP
    cluster_resource = get(list(rendered.values()), DB)
    cluster_id = cluster_resource["id"]
    pool = get(list(rendered.values()), DB + "/pools")
    pool["properties"]["state"] = "Ready"
    cluster_resource["properties"].update(state="Ready", readWritePool={"designatedPoolResourceId": pool["id"]})
    writer = f"{cluster}.rw.fixture.japaneast.horizondb.azure.com"
    endpoint_id = f"{cluster_id}/endpoints/{cluster}"
    rendered[endpoint_id] = {"id": endpoint_id, "properties": {"role": "ReadWrite", "scope": "Cluster",
                             "associatedResourceId": cluster_id, "fullyQualifiedDomainName": writer}}
    zone = get(list(rendered.values()), NET + "privateDnsZones")
    record_id = zone["id"] + "/A/rw.fixture.japaneast"
    rendered[record_id] = {"id": record_id, "properties": {"ttl": 30, "aRecords": [{"ipv4Address": PIN}]}}
    get(list(rendered.values()), NET + "privateDnsZones/virtualNetworkLinks")["properties"][
        "virtualNetworkLinkState"] = "Completed"
    vm = get(list(rendered.values()), VM)
    vm.update(provisioningState="Succeeded", networkProfile=vm["properties"]["networkProfile"], vmId=VM_ID)
    nic = get(list(rendered.values()), NET + "networkInterfaces")
    nic["properties"].update(virtualMachine={"id": vm["id"]})
    nic["properties"]["ipConfigurations"][0]["properties"]["provisioningState"] = "Succeeded"
    vnet = get(list(rendered.values()), NET + "virtualNetworks")
    for subnet in vnet["properties"]["subnets"]:
        subnet.update(id=f'{vnet["id"]}/subnets/{subnet["name"]}')
        subnet["properties"]["provisioningState"] = "Succeeded"
    pe = get(list(rendered.values()), NET + "privateEndpoints")
    pe_nic = f"{RG}/providers/{NET}networkInterfaces/nic-{ENV}-pe"
    pe["properties"]["networkInterfaces"] = [{"id": pe_nic}]
    pe["properties"]["privateLinkServiceConnections"][0]["properties"]["privateLinkServiceConnectionState"] = {
        "status": "Approved"}
    rendered[pe_nic] = {"id": pe_nic, "location": "japaneast", "properties": {
        "provisioningState": "Succeeded", "privateEndpoint": {"id": pe["id"]},
        "ipConfigurations": [{"properties": {"provisioningState": "Succeeded",
            "subnet": pe["properties"]["subnet"], "privateIPAddress": PIN, "privateIPAddressVersion": "IPv4"}}]}}
    nsg = get(list(rendered.values()), NSG)
    with TemporaryDirectory() as work:
        directory = Path(work).resolve()
        challenge = "52f2ee3c153d13e9bd50bd2118540b12"
        verified = directory / "closed-boot" / "verified"
        verified.mkdir(mode=0o700, parents=True)
        receipt = verified / "closed-ok"
        receipt_line = f"p3-sqldiag-closed-ok challenge={challenge} vm-id={VM_ID}\n"
        receipt.write_text(receipt_line, encoding="ascii")
        baseline = verified / "before.log"
        baseline.write_text("runner login:\n", encoding="ascii")
        boot = verified / "boot.log"
        boot.write_text(f"\np3-sqldiag-early:{challenge}\n", encoding="ascii")

        def save_view(label, power, *, generation=VM_ID, provisioning="Succeeded"):
            (verified / f"{label}.json").write_text(json.dumps({
                "id": vm["id"], "vmId": generation, "provisioningState": provisioning,
                "instanceView": {"statuses": [{"code": f"ProvisioningState/{provisioning.lower()}"},
                                               {"code": f"PowerState/{power}"}]},
            }), encoding="ascii")

        for label, power in (("before", "deallocated"), ("running", "running"),
                             ("running-confirmed", "running"), ("deallocated", "deallocated")):
            save_view(label, power)
        nsg_capture = verified / "effective.json"
        nsg_capture.write_text(json.dumps({"value": [{
            "networkSecurityGroup": {"id": nsg["id"]},
            "association": {"subnet": {"id": f'{vnet["id"]}/subnets/snet-runner'}},
            "effectiveSecurityRules": [{"name": "securityRules/" + r["name"], **r["properties"]}
                                       for r in nsg["properties"]["securityRules"]],
        }]}), encoding="ascii")
        install_result = directory / "install.json"
        install_result.write_text(json.dumps({"value": [
            {"code": "ComponentStatus/StdOut/succeeded", "level": "Info",
             "message": f"p3-sqldiag-install-ok challenge={challenge}\n"},
            {"code": "ComponentStatus/StdErr/succeeded", "level": "Info", "message": ""},
        ]}), encoding="ascii")
        readback = {PREFIX + "RESULT_CHALLENGE": challenge, PREFIX + "EFFECTIVE_NSG": str(nsg_capture),
                    PREFIX + "CLOSED_BOOT_LOG": str(boot), PREFIX + "INSTALL_RESULT": str(install_result)}
        stub = directory / "az"
        stub.write_text("""#!/usr/bin/env python3
import json, os, sys
from urllib.parse import urlsplit
a = sys.argv[1:]
assert a[a.index("--subscription") + 1] == os.environ["AZURE_SUBSCRIPTION_ID"]
fixture = json.load(open(os.environ["PROFILE_FIXTURE"], encoding="utf-8"))
if a[:2] == ["group", "exists"]:
    result = True
elif a[:2] == ["group", "show"]:
    result = fixture["group"]
elif a[:2] == ["identity", "list"]:
    result = [fixture["identity"]]
elif a[:2] == ["vm", "list"]:
    result = [fixture["vm"]]
elif a[:2] == ["vm", "get-instance-view"]:
    result = {"id": fixture["vm"]["id"], "vmId": fixture["instance_vm_id"],
              "instanceView": {"statuses": [{"code": fixture["power"]}]}}
elif a[:1] == ["rest"]:
    assert a[a.index("--method") + 1] == "get"
    result = fixture["resources"][urlsplit(a[a.index("--url") + 1]).path]
else:
    raise AssertionError(a[:2])
print(json.dumps(result))
""", encoding="ascii")
        stub.chmod(0o700)
        fixture_path = directory / "profile.json"
        fixture = {"group": rendered[RG], "identity": identity, "vm": vm,
                   "power": "PowerState/deallocated", "instance_vm_id": VM_ID.upper(), "resources": rendered}

        def verify(stage, expected, *, arguments=(), **overrides):
            fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
            run = subprocess.run(["bash", INFRA / "check-scope.sh", *arguments],
                                 env={**env(stage), PREFIX + "CLUSTER_NAME": cluster, PREFIX + "WRITER_FQDN": writer,
                                      "PROFILE_FIXTURE": str(fixture_path), "PATH": f'{work}:{os.environ["PATH"]}',
                                      **readback, **overrides}, capture_output=True, text=True)
            assert run.returncode == bool(expected) and expected in run.stderr, run.stderr
            assert run.stdout == (VM_ID + "\n" if not expected and arguments else ""), run.stdout

        verify("ready", "")
        verify("closed", "", arguments=("--verify-closed",))
        verify("ready", "verification requires the closed stage", arguments=("--verify-closed",))
        verify("closed", "verification requires the ready stage", arguments=("--verify-ready",))
        verify("ready", "the ready stage must already be applied", arguments=("--verify-ready",))
        fixture["group"]["tags"]["sqlDiagnosticStage"] = "install"
        verify("closed", "closed stage must already be applied", arguments=("--verify-closed",))
        fixture["group"]["tags"]["sqlDiagnosticStage"] = "closed"
        verify("ready", "install receipt is required", **{PREFIX + "INSTALL_RESULT": ""})
        verify("ready", "closed-network evidence is required", **{PREFIX + "CLOSED_BOOT_LOG": ""})
        receipt.unlink()
        verify("ready", "closed-network evidence is required")
        receipt.write_text(receipt_line, encoding="ascii")
        baseline.unlink()
        verify("ready", "closed-network evidence is required")
        baseline.write_bytes(boot.read_bytes())
        verify("ready", "closed-network evidence is required")
        baseline.write_text("runner login:\n", encoding="ascii")
        (verified / "running-confirmed.json").unlink()
        verify("ready", "closed-network evidence is required")
        save_view("running-confirmed", "running")
        save_view("running", "running", provisioning="Updating")
        verify("ready", "")
        save_view("running-confirmed", "running", provisioning="Updating")
        verify("ready", "")
        save_view("running", "running", provisioning="Failed")
        verify("ready", "closed-network evidence is required")
        save_view("running", "running")
        save_view("running-confirmed", "running")
        save_view("deallocated", "deallocated", provisioning="Updating")
        verify("ready", "closed-network evidence is required")
        save_view("deallocated", "deallocated", generation=OTHER_VM_ID)
        verify("ready", "closed-network evidence is required")
        save_view("deallocated", "deallocated")
        fixture["instance_vm_id"] = OTHER_VM_ID
        verify("ready", "must be deallocated")
        vm["vmId"] = OTHER_VM_ID
        verify("ready", "closed-network evidence is required")
        vm["vmId"] = VM_ID
        fixture["instance_vm_id"] = VM_ID.upper()
        pending = verified.rename(verified.with_name("pending"))
        verify("ready", "closed-network evidence is required",
               **{PREFIX + "CLOSED_BOOT_LOG": str(pending / boot.name),
                  PREFIX + "EFFECTIVE_NSG": str(pending / nsg_capture.name)})
        pending.rename(verified)
        install_text = install_result.read_text(encoding="ascii")
        install_result.write_text(install_text.replace(challenge, "0" * 32), encoding="ascii")
        verify("ready", "install receipt is required")
        install_result.write_text(install_text, encoding="ascii")
        boot.write_text(f"\np3-sqldiag-early:{'0' * 32}\n", encoding="ascii")
        verify("ready", "closed-network evidence is required")
        boot.write_text(f"\np3-sqldiag-early:{challenge}\n", encoding="ascii")
        verify("ready", "does not confirm the pinned address", **{PREFIX + "PE_IPV4": "10.65.0.69"})
        verify("ready", "canonical writer differs", **{PREFIX + "WRITER_FQDN": writer.replace("fixture", "other")})
        record = rendered[record_id]["properties"]["aRecords"]
        record.append({"ipv4Address": "10.65.0.69"})
        verify("ready", "private DNS A record does not confirm the pinned address")
        record.pop()
        verify("install", "cannot skip or reopen isolation")
        fixture["power"] = "PowerState/running"
        verify("ready", "must be deallocated")
        fixture["power"] = "PowerState/deallocated"
        transfer = next(r for r in get(profiles["install"][0], NSG)["properties"]["securityRules"]
                        if r["name"] == "AllowInstallAzureHttps")
        nsg["properties"]["securityRules"].append(transfer)
        verify("ready", "previous-stage NSG policy differs")
        nsg["properties"]["securityRules"].remove(transfer)
        rules = nsg["properties"]["securityRules"]
        nsg["properties"]["securityRules"] = get(profiles["install"][0], NSG)["properties"]["securityRules"]
        fixture["group"]["tags"]["sqlDiagnosticStage"] = "install"
        verify("closed", "", **{name: "" for name in readback})
        nsg["properties"]["securityRules"] = rules
        fixture["group"]["tags"]["sqlDiagnosticStage"] = "ready"
        vm["identity"] = deepcopy(get(profiles["ready"][0], VM)["identity"])
        verify("ready", "")
        verify("ready", "", arguments=("--verify-ready",))
        for info in vm["identity"]["userAssignedIdentities"].values():
            info.update(principalId=OBJECT, clientId=CLIENT)
        verify("ready", "")
        verify("ready", "", arguments=("--verify-ready",))
        vm["identity"]["type"] = "SystemAssigned, UserAssigned"
        verify("ready", "unexpected diagnostic VM or identity assignment", arguments=("--verify-ready",))


if __name__ == "__main__":
    verify_guard(*verify_templates())
