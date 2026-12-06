#!/usr/bin/env python3
"""Verify the azd stage hook and pinned source shape without contacting Azure."""

import json
import os
import re
import subprocess
from pathlib import Path


HERE = Path(__file__).resolve().parent
INFRA = HERE.parent / "infra"
BICEP = os.environ.get("BICEP", str(Path.home() / ".azure/bin/bicep"))
ENV = "edi-horizondb-p3-ha-pitr"
SUB = "11111111-2222-4333-8444-555555555555"
GROUP = f"/subscriptions/{SUB}/resourceGroups/rg-{ENV}"
PRINCIPAL = "12345678-1234-4321-8765-123456789abc"
NIL = "00000000-0000-0000-0000-000000000000"
OUT = "AZURE_P3_HA_PITR_"
HORIZON = "Microsoft.HorizonDb/clusters"
NETWORK = "Microsoft.Network/"
IDENTITY = "Microsoft.ManagedIdentity/userAssignedIdentities"
BOOTSTRAP = f"id-{ENV}-bootstrap"
INSTALL_FLAG = OUT + "ALLOW_INSTALL_HTTPS"
SSH_INPUT = OUT + "SSH_PUBLIC_KEY"
SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA offline-fixture"
MANIFEST = INFRA / "main.bicepparam"


def manifest_env(stage, install=None):
    env = {**os.environ, "AZURE_ENV_NAME": ENV, "AZURE_LOCATION": "japaneast",
           "AZURE_LAB_OWNER": "offline-test", "AZURE_LAB_EXPIRES_AT": "2026-12-01T04:00:00Z",
           OUT + "STAGE": stage, OUT + "BOOTSTRAP_PRINCIPAL_ID": PRINCIPAL if stage == "sql" else NIL}
    env.pop(INSTALL_FLAG, None)
    env.pop(SSH_INPUT, None)
    if stage == "sql":
        env[SSH_INPUT] = SSH_KEY
    if install is not None:
        env[INSTALL_FLAG] = "true" if install else "false"
    return env


def snapshot(stage, install=None):
    result = MANIFEST.with_suffix(".snapshot.json")
    if result.exists():
        raise FileExistsError(result)
    try:
        subprocess.run(
            [BICEP, "snapshot", MANIFEST, "--subscription-id", SUB, "--location", "japaneast"],
            env=manifest_env(stage, install),
            check=True,
        )
        snap = json.loads(result.read_text(encoding="utf-8"))
    finally:
        result.unlink(missing_ok=True)
    assert not snap["diagnostics"], snap["diagnostics"]
    resources = {r["id"]: r for r in snap["predictedResources"]}
    assert len(resources) == len(snap["predictedResources"]), "duplicate resource IDs"
    for r in resources.values():
        assert r["id"] == GROUP or r["id"].startswith(GROUP + "/providers/"), r["id"]
        if "location" in r:
            expected = "global" if r["type"].startswith(NETWORK + "privateDnsZones") else "japaneast"
            assert r["location"] == expected, r["id"]
    return resources, snap["outputs"]


def verify_templates():
    entry = INFRA / "main.bicep"
    subprocess.run([BICEP, "lint", "--no-restore", entry], check=True)
    template = json.loads(subprocess.check_output([BICEP, "build", "--no-restore", "--stdout", entry]))
    params = template["parameters"]
    assert params["environmentName"]["allowedValues"] == [ENV]
    assert params["location"]["allowedValues"] == ["japaneast"]
    assert params["deploymentStage"]["allowedValues"] == ["identities", "sql"]
    assert set(params) == {
        "environmentName", "location", "deploymentStage", "bootstrapPrincipalId", "labOwner", "expiresAt",
        "sshPublicKey", "allowInstallHttps",
    }
    assert params["allowInstallHttps"]["type"] == "bool" and params["allowInstallHttps"]["defaultValue"] is False
    for install in (False, True):
        manifest = json.loads(subprocess.check_output(
            [BICEP, "build-params", "--no-restore", "--stdout", MANIFEST], env=manifest_env("sql", install),
        ))
        resolved = json.loads(manifest["parametersJson"])["parameters"]
        assert set(resolved) == set(params)
        assert resolved["allowInstallHttps"]["value"] is install
        assert resolved["sshPublicKey"]["value"] == SSH_KEY

    [source] = [r for r in template["resources"] if r["type"] == "Microsoft.Resources/deployments"
                and "ha-source-" in r["name"]]
    children = source["properties"]["template"]["resources"]
    for dependent, upstream in (
        ("'microsoftEntra'", "'defaultpool'"),
        ("microsoftEntraAdministrators", "'microsoftEntra'"),
        ("'passwordMethod'", "microsoftEntraAdministrators"),
        ("Microsoft.Network/privateEndpoints", "'passwordMethod'"),
    ):
        [resource] = [r for r in children if dependent in (r["type"] + " " + r["name"])
                      and r["type"] != NETWORK + "privateEndpoints/privateDnsZoneGroups"]
        assert any(upstream in dependency for dependency in resource["dependsOn"]), (dependent, upstream)


def rule(name, direction, priority, access, protocol, destination, port):
    return {"name": name, "properties": {
        "direction": direction, "priority": priority, "access": access, "protocol": protocol,
        "sourceAddressPrefix": "*", "sourcePortRange": "*",
        "destinationAddressPrefix": destination, "destinationPortRange": port,
    }}


def verify_shapes():
    bootstrap_id = f"{GROUP}/providers/{IDENTITY}/{BOOTSTRAP}"
    common = {
        "AZURE_RESOURCE_GROUP": f"rg-{ENV}",
        OUT + "BOOTSTRAP_NAME": BOOTSTRAP,
        OUT + "BOOTSTRAP_ID": bootstrap_id,
    }
    foundation, first = snapshot("identities")
    assert set(foundation) == {GROUP, bootstrap_id}
    initial_principal = (
        f"[reference('{bootstrap_id}', '{foundation[bootstrap_id]['apiVersion']}').principalId]"
    )

    sql, second = snapshot("sql")
    cluster = second["AZURE_HORIZONDB_CLUSTER_NAME"]
    assert re.fullmatch(r"azhdp3ha[a-z0-9]{13}", cluster), cluster
    cluster_id = f"{GROUP}/providers/{HORIZON}/{cluster}"
    pool, entra, admin, password = (f"{cluster_id}/{child}" for child in (
        "pools/defaultpool", "authentications/microsoftEntra",
        f"microsoftEntraAdministrators/{PRINCIPAL}", "authentications/passwordMethod",
    ))
    net = f"{GROUP}/providers/{NETWORK}"
    vnet = f"{net}virtualNetworks/vnet-{ENV}"
    pe = f"{net}privateEndpoints/pe-{ENV}"
    dns = f"{net}privateDnsZones/privatelink.horizondb.azure.com"
    link = f"{dns}/virtualNetworkLinks/link-{ENV}"
    zone_group = f"{pe}/privateDnsZoneGroups/default"
    nsg = f"{net}networkSecurityGroups/nsg-{ENV}-runner"
    nat = f"{net}natGateways/nat-{ENV}"
    public_ip = f"{net}publicIPAddresses/pip-{ENV}-egress"
    runner_nic = f"{net}networkInterfaces/nic-{ENV}-runner"
    runner_name = f"vm-{ENV}"
    runner = f"{GROUP}/providers/Microsoft.Compute/virtualMachines/{runner_name}"
    assert set(sql) == {
        GROUP, cluster_id, pool, entra, admin, password, vnet, pe, dns, link, zone_group,
        nsg, nat, public_ip, runner_nic, runner,
    }
    assert sql[GROUP] == foundation[GROUP]
    assert all(r["apiVersion"] == "2026-10-01-preview" for r in sql.values() if r["type"].startswith(HORIZON))
    assert sql[cluster_id]["properties"] == {
        "creationMode": "Create", "postgreSqlVersion": "17", "aiModelManagement": "Disabled",
        "network": {"publicAccess": "Disabled"}, "backup": {"geoRedundancy": "Disabled", "retentionDays": 7},
    }
    assert sql[pool]["properties"] == {
        "computeModel": {"type": "Provisioned", "computeProcessor": "Intel", "computeGeneration": 1, "vCores": 2},
        "nodeCount": 2, "highAvailability": {"mode": "ZoneRedundant"},
        "parameterGroup": {
            "parameterGroupResourceId": (
                f"/subscriptions/{SUB}/providers/Microsoft.HorizonDb/locations/japaneast/parameterGroups/default_pg17"
            ), "applyMethod": "Immediate",
        },
    }
    assert sql[entra]["properties"] == {"state": "Enabled"}
    assert sql[password]["properties"] == {"state": "Disabled"}
    assert sql[admin]["properties"] == {"principalName": BOOTSTRAP, "principalType": "ServicePrincipal"}
    assert sql[vnet]["properties"] == {
        "addressSpace": {"addressPrefixes": ["10.65.0.0/24"]},
        "subnets": [
            {"name": "snet-runner", "properties": {
                "addressPrefix": "10.65.0.0/26", "defaultOutboundAccess": False,
                "privateEndpointNetworkPolicies": "Disabled", "networkSecurityGroup": {"id": nsg},
                "natGateway": {"id": nat},
            }},
            {"name": "snet-private-endpoint", "properties": {
                "addressPrefix": "10.65.0.64/26", "defaultOutboundAccess": False,
                "privateEndpointNetworkPolicies": "Disabled",
            }},
        ],
    }
    assert sql[nsg]["properties"]["securityRules"] == [
        rule("DenyAllInbound", "Inbound", 100, "Deny", "*", "*", "*"),
        rule("AllowHorizonDbPrivateEndpoint", "Outbound", 110, "Allow", "Tcp", "10.65.0.64/26", "5432"),
        rule("AllowRunCommandAzureHttps", "Outbound", 150, "Allow", "Tcp", "AzureCloud", "443"),
        rule("DenyOtherOutbound", "Outbound", 4096, "Deny", "*", "*", "*"),
    ]
    assert sql[public_ip]["sku"] == {"name": "Standard", "tier": "Regional"}
    p = sql[public_ip]["properties"]
    assert (p["publicIPAllocationMethod"], p["publicIPAddressVersion"]) == ("Static", "IPv4")
    assert sql[nat]["sku"] == {"name": "Standard"}
    p = sql[nat]["properties"]
    assert p["publicIpAddresses"] == [{"id": public_ip}]
    assert not (p["publicIpPrefixes"] or p["publicIpAddressesV6"] or p["publicIpPrefixesV6"])
    [primary] = sql[runner_nic]["properties"]["ipConfigurations"]
    p = primary["properties"]
    assert p["subnet"]["id"] == vnet + "/subnets/snet-runner"
    assert not (p.get("publicIPAddress") or p.get("loadBalancerInboundNatRules"))
    assert sql[runner]["identity"] == {"type": "UserAssigned", "userAssignedIdentities": {bootstrap_id: {}}}
    p = sql[runner]["properties"]
    assert p["networkProfile"]["networkInterfaces"] == [{"id": runner_nic, "properties": {
        "primary": True, "deleteOption": "Delete",
    }}]
    profile = p["osProfile"]
    assert not (profile.get("adminPassword") or profile.get("secrets") or profile.get("customData"))
    linux = profile["linuxConfiguration"]
    assert linux["disablePasswordAuthentication"] is True and linux["provisionVMAgent"] is True
    assert linux["ssh"]["publicKeys"] == [{"path": "/home/labrunner/.ssh/authorized_keys", "keyData": SSH_KEY}]
    nic = f"nic-{ENV}-pe"
    assert sql[pe]["properties"] == {
        "customNetworkInterfaceName": nic,
        "subnet": {"id": vnet + "/subnets/snet-private-endpoint"},
        "privateLinkServiceConnections": [{
            "name": f"plsc-{ENV}", "properties": {"privateLinkServiceId": cluster_id, "groupIds": [cluster]},
        }],
    }
    assert sql[link]["properties"] == {
        "virtualNetwork": {"id": vnet}, "registrationEnabled": False, "resolutionPolicy": "Default",
    }
    assert sql[zone_group]["properties"] == {
        "privateDnsZoneConfigs": [{"name": "horizondb", "properties": {"privateDnsZoneId": dns}}],
    }

    source_outputs = {
        "AZURE_HORIZONDB_CLUSTER_NAME": cluster,
        OUT + "CLUSTER_ID": cluster_id,
        OUT + "POOL_ID": pool,
        OUT + "VNET_ID": vnet,
        OUT + "PRIVATE_ENDPOINT_ID": pe,
        OUT + "PRIVATE_ENDPOINT_NIC_NAME": nic,
        OUT + "PRIVATE_DNS_ZONE_ID": dns,
        OUT + "RUNNER_NAME": runner_name,
    }
    assert first == {**common, OUT + "BOOTSTRAP_PRINCIPAL_ID": initial_principal,
                     **dict.fromkeys(source_outputs, "")}
    assert second == {**common, OUT + "BOOTSTRAP_PRINCIPAL_ID": PRINCIPAL, **source_outputs}
    opened, open_outputs = snapshot("sql", install=True)
    opened[nsg]["properties"]["securityRules"].remove(
        rule("AllowInstallInternetHttps", "Outbound", 160, "Allow", "Tcp", "Internet", "443")
    )
    assert (opened, open_outputs) == (sql, second), "the only install opt-in delta must be Internet TCP/443"
    print(f"identities: {len(foundation)} resources; sql: {len(sql)} resources (including the same RG).")
    print("Default SQL egress is closed; installation opt-in adds only Internet TCP/443.")


def verify_hook():
    stub = """
az() {
    printf 'mock ARM read\\n' >&2
    [[ $* == "identity show --subscription $AZURE_SUBSCRIPTION_ID --resource-group rg-$AZURE_ENV_NAME --name id-$AZURE_ENV_NAME-bootstrap --query principalId --output tsv --only-show-errors" ]] || return 88
    [[ -n $MOCK_PRINCIPAL ]] || return 1
    printf '%s\\n' "$MOCK_PRINCIPAL"
}
source "$1"
"""
    config = {
        "AZURE_ENV_NAME": ENV,
        "AZURE_LOCATION": "japaneast",
        "AZURE_SUBSCRIPTION_ID": "67c417f3-5a13-446c-afb9-40cd87f2fdb7",
        OUT + "STAGE": "sql",
        OUT + "BOOTSTRAP_PRINCIPAL_ID": PRINCIPAL,
        SSH_INPUT: SSH_KEY,
        "MOCK_PRINCIPAL": PRINCIPAL,
    }
    for overrides, success, read in (
        ({OUT + "STAGE": "identities", OUT + "BOOTSTRAP_PRINCIPAL_ID": NIL, SSH_INPUT: ""}, True, False),
        ({}, True, True),
        ({INSTALL_FLAG: "true"}, True, True),
        ({INSTALL_FLAG: "enabled"}, False, False),
        ({SSH_INPUT: ""}, False, False),
        ({SSH_INPUT: SSH_KEY + "\nnot-a-public-key"}, False, False),
        ({"MOCK_PRINCIPAL": NIL}, False, True),
        ({"MOCK_PRINCIPAL": ""}, False, True),
        ({OUT + "BOOTSTRAP_PRINCIPAL_ID": NIL}, False, False),
        ({OUT + "STAGE": "restore"}, False, False),
        ({"AZURE_SUBSCRIPTION_ID": SUB}, False, False),
        ({"AZURE_ENV_NAME": "edi-horizondb-p2-sql"}, False, False),
        ({"AZURE_LOCATION": "japanwest"}, False, False),
    ):
        result = subprocess.run(
            ["/bin/bash", "-c", stub, "offline-hook", INFRA / "check-bootstrap-id.sh"],
            env={"PATH": os.devnull, **config, **overrides},
            capture_output=True,
            text=True,
            check=False,
        )
        assert (result.returncode == 0) == success, (overrides, result.stderr)
        assert ("mock ARM read" in result.stderr) == read, (overrides, result.stderr)
    print("Hook accepts only the approved target and a matching stage-two ARM object ID.")


if __name__ == "__main__":
    verify_templates()
    verify_shapes()
    verify_hook()
