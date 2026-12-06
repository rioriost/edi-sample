#!/usr/bin/env python3
"""Lint, compile, and snapshot both P3 templates locally, without Azure."""

import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path


HERE = Path(__file__).resolve().parent
BICEP = Path(os.environ.get("BICEP", Path.home() / ".azure/bin/bicep"))
SUB = "/subscriptions/11111111-2222-4333-8444-555555555555"
AUTH = "Microsoft.Authorization/"
NET = "Microsoft.Network/"
CONTAINERS = "Microsoft.Storage/storageAccounts/blobServices/containers"
IDENTITY = "Microsoft.ManagedIdentity/userAssignedIdentities"
COMMON = Counter({
    "Microsoft.Resources/resourceGroups": 1,
    "Microsoft.Storage/storageAccounts": 1,
    "Microsoft.Storage/storageAccounts/blobServices": 1,
    CONTAINERS: 2,
    IDENTITY: 2,
    "Microsoft.Compute/virtualMachines": 1,
    **{NET + suffix: 1 for suffix in (
        "networkInterfaces", "networkSecurityGroups", "virtualNetworks", "natGateways",
        "publicIPAddresses", "privateEndpoints", "privateEndpoints/privateDnsZoneGroups",
        "privateDnsZones", "privateDnsZones/virtualNetworkLinks",
    )},
})


def build(lab):
    entry = HERE.parents[1] / lab / "infra/main.bicep"
    subprocess.run([BICEP, "lint", "--no-restore", entry], check=True)
    return json.loads(subprocess.check_output([BICEP, "build", "--no-restore", "--stdout", entry]))


def snapshot(lab, install=False):
    params = HERE / f"{lab}.bicepparam"
    result = params.with_suffix(".snapshot.json")
    if result.exists():
        raise FileExistsError(result)
    try:
        subprocess.run(
            [BICEP, "snapshot", params, "--subscription-id", SUB.split("/")[-1], "--location", "japaneast"],
            env={**os.environ, "P3_OFFLINE_TEST_ALLOW_INSTALL_HTTPS": str(install).lower()},
            check=True,
        )
        return json.loads(result.read_text(encoding="utf-8"))
    finally:
        result.unlink(missing_ok=True)


def resources(snap, kind):
    return [resource for resource in snap["predictedResources"] if resource["type"] == kind]


def rules(snap):
    return resources(snap, NET + "networkSecurityGroups")[0]["properties"]["securityRules"]


def rule(name, direction, priority, access, protocol, destination, port):
    return {"name": name, "properties": {
        "direction": direction, "priority": priority, "access": access, "protocol": protocol,
        "sourceAddressPrefix": "*", "sourcePortRange": "*",
        "destinationAddressPrefix": destination, "destinationPortRange": port,
    }}


def check_shape(snap, exporter):
    variant = "export" if exporter else "worm"
    env = f"edi-horizondb-p3-audit-{variant}"
    group = f"{SUB}/resourceGroups/rg-{env}"
    base = "10.63.0" if exporter else "10.62.0"
    expected = COMMON | Counter({AUTH + "roleAssignments": 2 if exporter else 3})
    expected[AUTH + "roleDefinitions" if exporter else CONTAINERS + "/immutabilityPolicies"] = 1
    counts = Counter(resource["type"] for resource in snap["predictedResources"])
    assert not snap["diagnostics"] and counts == expected, counts
    for r in snap["predictedResources"]:
        # Snapshot cannot resolve environment().suffixes.storage.
        if r["type"] in (NET + "privateDnsZones", NET + "privateDnsZones/virtualNetworkLinks"):
            assert r["id"].startswith(f"[resourceId('{SUB.split('/')[-1]}', 'rg-{env}', '{r['type']}', ")
        else:
            assert r["id"] == group or r["id"].startswith(group + "/providers/"), r["id"]

    vnet, = resources(snap, NET + "virtualNetworks")
    subnets = {s["name"]: s["properties"] for s in vnet["properties"]["subnets"]}
    assert vnet["properties"]["addressSpace"]["addressPrefixes"] == [f"{base}.0/24"]
    assert {name: (p["addressPrefix"], p["defaultOutboundAccess"]) for name, p in subnets.items()} == {
        "snet-runner": (f"{base}.0/26", False), "snet-private-endpoint": (f"{base}.64/26", False),
    }
    nsg, = resources(snap, NET + "networkSecurityGroups")
    assert subnets["snet-runner"]["networkSecurityGroup"]["id"] == nsg["id"]
    assert rules(snap) == [
        rule("DenyAllInbound", "Inbound", 100, "Deny", "*", "*", "*"),
        rule("AllowBlobPrivateEndpoint", "Outbound", 110, "Allow", "Tcp", f"{base}.68/32", "443"),
        rule("AllowRunCommandAzureHttps", "Outbound", 150, "Allow", "Tcp", "AzureCloud", "443"),
        rule("DenyOtherOutbound", "Outbound", 4096, "Deny", "*", "*", "*"),
    ]
    endpoint, = resources(snap, NET + "privateEndpoints")
    ip, = endpoint["properties"]["ipConfigurations"]
    assert ip["properties"]["privateIPAddress"] == f"{base}.68"
    nic, = resources(snap, NET + "networkInterfaces")
    nic_ip, = nic["properties"]["ipConfigurations"]
    assert "publicIPAddress" not in nic_ip["properties"]
    assert nic_ip["properties"]["subnet"]["id"] == vnet["id"] + "/subnets/snet-runner"
    print(f"{env}: {sum(counts.values())} resources {dict(sorted(counts.items()))}")
    print(f"  {base}.0/24; subnets {base}.0/26 and {base}.64/26; private Blob {base}.68")


def check_exporter_grants(snap):
    writer_role, = resources(snap, AUTH + "roleDefinitions")
    group, = resources(snap, "Microsoft.Resources/resourceGroups")
    storage, = resources(snap, "Microsoft.Storage/storageAccounts")
    assert re.fullmatch(r"stp3exp[a-z0-9]{13}", storage["name"])
    p = storage["properties"]
    assert p["publicNetworkAccess"] == "Disabled"
    assert p["allowBlobPublicAccess"] is False and p["allowSharedKeyAccess"] is False
    assert writer_role["properties"]["type"] == "CustomRole"
    assert writer_role["properties"]["assignableScopes"] == [group["id"]]
    assert writer_role["properties"]["permissions"] == [{
        "actions": [], "notActions": [],
        "dataActions": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action"],
        "notDataActions": [],
    }]
    assert snap["outputs"]["AZURE_LAB_WRITER_ROLE_DEFINITION_ID"] == writer_role["id"]
    containers = {r["name"].rsplit("/", 1)[-1]: r for r in resources(snap, CONTAINERS)}
    assert set(containers) == {"audit-worm", "audit-control"}
    assert all(r["properties"]["publicAccess"] == "None" for r in containers.values())
    scope = containers["audit-worm"]["id"] + f"/providers/{AUTH}roleAssignments/"
    principals = {r["name"].rsplit("-", 1)[-1]: r for r in resources(snap, IDENTITY)}
    assert set(principals) == {"writer", "reader"}
    vm, = resources(snap, "Microsoft.Compute/virtualMachines")
    assert set(vm["identity"]["userAssignedIdentities"]) == {r["id"] for r in principals.values()}
    grants = {}
    for grant in resources(snap, AUTH + "roleAssignments"):
        assert grant["id"].startswith(scope)
        p = grant["properties"]
        assert p["principalType"] == "ServicePrincipal"
        grants[p["roleDefinitionId"]] = p["principalId"]
    reader_role = f"{SUB}/providers/{AUTH}roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
    assert grants == {
        role: f"[reference('{principal['id']}', '{principal['apiVersion']}').principalId]"
        for role, principal in ((writer_role["id"], principals["writer"]), (reader_role, principals["reader"]))
    }


def main():
    worm = build("audit-worm")
    exporter = build("audit-blob-integration")
    assert "allowInstallHttps" not in worm["parameters"]
    assert exporter["parameters"]["environmentName"]["allowedValues"] == ["edi-horizondb-p3-audit-export"]
    assert exporter["parameters"]["location"]["allowedValues"] == ["japaneast"]
    toggle = exporter["parameters"]["allowInstallHttps"]
    assert toggle["type"] == "bool" and toggle["defaultValue"] is False
    azd_params = json.loads((HERE.parent / "infra/main.parameters.json").read_text(encoding="utf-8"))
    assert azd_params["parameters"]["allowInstallHttps"]["value"] is False
    check_shape(snapshot("worm"), exporter=False)
    closed = snapshot("exporter")
    check_shape(closed, exporter=True)
    check_exporter_grants(closed)
    opened = snapshot("exporter", install=True)
    rules(opened).remove(rule("AllowInstallInternetHttps", "Outbound", 160, "Allow", "Tcp", "Internet", "443"))
    assert opened == closed, "the install option must add only the exact HTTPS rule"
    print("Both entry points default closed; install opt-in changes only Internet TCP/443.")


if __name__ == "__main__":
    main()
