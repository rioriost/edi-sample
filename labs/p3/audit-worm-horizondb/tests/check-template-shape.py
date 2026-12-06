#!/usr/bin/env python3
"""Verify exact joint-lab stages, scoping, and allowlists without Azure."""

import json
import os
import re
import subprocess
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / "infra"
PARAMS = INFRA / "main.bicepparam"
BICEP = os.environ.get("BICEP", str(Path.home() / ".azure/bin/bicep"))
ENV = "edi-horizondb-p3-audit-worm-db"
SUB = "11111111-2222-4333-8444-555555555555"
GROUP = f"rg-{ENV}"
RG = f"/subscriptions/{SUB}/resourceGroups/{GROUP}"
NET = RG + "/providers/Microsoft.Network/"
DB = "Microsoft.HorizonDb/clusters"
STORAGE = "Microsoft.Storage/storageAccounts"
IDENTITY = "Microsoft.ManagedIdentity/userAssignedIdentities"
DEFINITION = "Microsoft.Authorization/roleDefinitions"
ASSIGNMENT = "Microsoft.Authorization/roleAssignments"
ROLES = ("bootstrap", "manager", "installer", "tenant-a", "tenant-b", "exporter",
         "reconciler", "checkpoint", "blob-reader", "blob-probe")
IDS = {role: f"{RG}/providers/{IDENTITY}/id-{ENV}-{role}" for role in ROLES}
BOOTSTRAP = "12345678-1234-4321-8765-123456789abc"
SSH = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
OUT = "AZURE_P3_AUDIT_WORM_DB_"
EXPIRY = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
TAGS = {"azd-env-name": ENV, "workload": "edi-horizondb", "purpose": "p3-audit-worm-db-lab",
        "runId": "p3-offline-fixture", "expiresAt": EXPIRY}


def fixture(stage, install=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AZURE_", "BASH_FUNC_", "BASH_ENV"))}
    env.update({"AZURE_ENV_NAME": ENV, "AZURE_LOCATION": "japaneast", "AZURE_RESOURCE_GROUP": GROUP,
                "AZURE_SUBSCRIPTION_ID": SUB, OUT + "EXPECTED_SUBSCRIPTION_ID": SUB,
                "AZURE_LAB_RUN_ID": TAGS["runId"], "AZURE_LAB_EXPIRES_AT": EXPIRY, OUT + "STAGE": stage})
    if stage == "full":
        env.update({OUT + "BOOTSTRAP_OBJECT_ID": BOOTSTRAP, OUT + "SSH_PUBLIC_KEY": SSH})
    if install is not None:
        env[OUT + "ALLOW_INSTALL_HTTPS"] = install
    return env


def snapshot(env):
    result = PARAMS.with_suffix(".snapshot.json")
    if result.exists():
        raise FileExistsError(result)
    try:
        subprocess.run([BICEP, "snapshot", PARAMS, "--subscription-id", SUB, "--location", "japaneast"],
                       env=env, check=True)
        data = json.loads(result.read_text(encoding="utf-8"))
    finally:
        result.unlink(missing_ok=True)
    assert not data["diagnostics"], data["diagnostics"]
    resources = {r["id"]: r for r in data["predictedResources"]}
    assert len(resources) == len(data["predictedResources"]), "duplicate resource IDs"
    return resources, data["outputs"]


def verify_inputs():
    entry = INFRA / "main.bicep"
    subprocess.run([BICEP, "lint", "--no-restore", entry], check=True)
    subprocess.run(["bash", "-n", INFRA / "check-scope.sh"], check=True)
    template = json.loads(subprocess.check_output([BICEP, "build", "--no-restore", "--stdout", entry]))
    params = template["parameters"]
    assert params["allowInstallHttps"]["defaultValue"] is False
    [db] = [r for r in template["resources"] if "database-" in r.get("name", "")]
    assert db["properties"]["parameters"]["entraAdminPrincipalName"]["value"] == (
        "[format('id-{0}-bootstrap', parameters('environmentName'))]"
    )
    command = [BICEP, "build-params", "--no-restore", "--stdout", PARAMS]
    for stage, install in (("identities", None), ("full", None), ("full", "true")):
        resolved = json.loads(subprocess.check_output(command, env=fixture(stage, install)))
        values = {k: v["value"] for k, v in json.loads(resolved["parametersJson"])["parameters"].items()}
        assert values == {"environmentName": ENV, "location": "japaneast", "deploymentStage": stage,
                          "runId": TAGS["runId"], "expiresAt": EXPIRY,
                          "bootstrapPrincipalId": BOOTSTRAP if stage == "full" else "",
                          "sshPublicKey": SSH if stage == "full" else "", "allowInstallHttps": install == "true"}
    for k, v in (("AZURE_ENV_NAME", "edi-horizondb-p3-audit-worm"),
                 ("AZURE_LOCATION", "japanwest"), (OUT + "STAGE", "sql")):
        failed = subprocess.run(command, env={**fixture("identities"), k: v}, capture_output=True, text=True)
        assert failed.returncode and "BCP033" in failed.stderr, failed.stderr


def rule(name, direction, priority, access, protocol, destination, port):
    return {"name": name, "properties": {
        "direction": direction, "priority": priority, "access": access, "protocol": protocol,
        "sourceAddressPrefix": "*", "sourcePortRange": "*",
        "destinationAddressPrefix": destination, "destinationPortRange": port,
    }}


def verify_network(resources, outputs, cluster, storage):
    vnet = f"{NET}virtualNetworks/vnet-{ENV}"
    nsg = f"{NET}networkSecurityGroups/nsg-{ENV}-runner"
    nat = f"{NET}natGateways/nat-{ENV}"
    pip = f"{NET}publicIPAddresses/pip-{ENV}-egress"
    nic = f"{NET}networkInterfaces/nic-{ENV}-runner"
    vp = resources[vnet]["properties"]
    assert vp["addressSpace"]["addressPrefixes"] == ["10.67.0.0/24"]
    subnets = {s["name"]: s["properties"] for s in vp["subnets"]}
    assert subnets == {
        "snet-runner": {"addressPrefix": "10.67.0.0/26", "defaultOutboundAccess": False,
                        "privateEndpointNetworkPolicies": "Disabled", "networkSecurityGroup": {"id": nsg},
                        "natGateway": {"id": nat}},
        "snet-private-endpoint": {"addressPrefix": "10.67.0.64/26", "defaultOutboundAccess": False,
                                  "privateEndpointNetworkPolicies": "Disabled"},
    }
    assert resources[nat]["properties"]["publicIpAddresses"] == [{"id": pip}]
    assert resources[nsg]["properties"]["securityRules"] == [
        rule("DenyAllInbound", "Inbound", 100, "Deny", "*", "*", "*"),
        rule("AllowHorizonDbPrivateEndpoint", "Outbound", 110, "Allow", "Tcp", "10.67.0.64/26", "5432"),
        rule("AllowBlobPrivateEndpoint", "Outbound", 120, "Allow", "Tcp", "10.67.0.68/32", "443"),
        rule("AllowRunCommandAzureHttps", "Outbound", 150, "Allow", "Tcp", "AzureCloud", "443"),
        rule("DenyOtherOutbound", "Outbound", 4096, "Deny", "*", "*", "*"),
    ]
    runner_config, = resources[nic]["properties"]["ipConfigurations"]
    assert runner_config["properties"].get("publicIPAddress") is None
    assert runner_config["properties"]["subnet"] == {"id": vnet + "/subnets/snet-runner"}
    for service, target, group, zone in (
        ("DB", cluster, cluster.rsplit("/", 1)[-1], "privatelink.horizondb.azure.com"),
        ("BLOB", storage, "blob", "privatelink.blob.core.windows.net"),
    ):
        endpoint = f"{NET}privateEndpoints/pe-{ENV}-{service.lower()}"
        assert outputs[OUT + service + "_PRIVATE_ENDPOINT_ID"] == endpoint
        props = resources[endpoint]["properties"]
        connection, = props["privateLinkServiceConnections"]
        assert connection["properties"] == {"privateLinkServiceId": target, "groupIds": [group]}
        assert props["subnet"] == {"id": vnet + "/subnets/snet-private-endpoint"}
        [zone_group] = resources[endpoint + "/privateDnsZoneGroups/default"]["properties"]["privateDnsZoneConfigs"]
        zone_id = zone_group["properties"]["privateDnsZoneId"]
        assert zone_id == f"{NET}privateDnsZones/{zone}"
        assert zone_id in resources
        link = resources[f"{zone_id}/virtualNetworkLinks/link-{ENV}"]["properties"]
        assert link["virtualNetwork"] == {"id": vnet} and link["registrationEnabled"] is False
        if service == "DB":
            db_nic = f"nic-{ENV}-db-pe"
            assert props["customNetworkInterfaceName"] == db_nic
            assert "ipConfigurations" not in props
            assert all(f"{NET}networkInterfaces/{db_nic}" not in value for value in outputs.values())
        else:
            [ip] = props["ipConfigurations"]
            assert ip["properties"] == {"groupId": "blob", "memberName": "blob", "privateIPAddress": "10.67.0.68"}
            assert outputs[OUT + "BLOB_PRIVATE_IP"] == "10.67.0.68"
    return nsg


def verify_blob(resources, outputs, storage, identity_stage):
    properties = resources[storage]["properties"]
    assert resources[storage]["kind"] == "StorageV2"
    assert resources[storage]["sku"] == {"name": "Standard_LRS"}
    assert properties["networkAcls"] == {"bypass": "None", "defaultAction": "Deny"}
    for key, value in {"publicNetworkAccess": "Disabled", "allowBlobPublicAccess": False,
                       "allowSharedKeyAccess": False, "defaultToOAuthAuthentication": True,
                       "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2"}.items():
        assert properties[key] == value, key
    blob = storage + "/blobServices/default"
    assert resources[blob]["properties"] == {"isVersioningEnabled": False, "deleteRetentionPolicy": {"enabled": False},
                                             "containerDeleteRetentionPolicy": {"enabled": False}}
    containers = {}
    for label in ("worm", "control", "unrelated"):
        name = f"audit-{label}"
        containers[label] = rid = f"{blob}/containers/{name}"
        assert resources[rid]["properties"] == {"publicAccess": "None"}
        assert outputs[OUT + label.upper() + "_CONTAINER"] == name
        assert outputs[OUT + label.upper() + "_CONTAINER_ID"] == rid
    definitions = json.loads(outputs[OUT + "ROLE_DEFINITION_IDS"])
    role_perms = {"exporter": ["write"], "blob-reader": ["read"], "blob-probe": ["read", "write", "delete"]}
    assert set(definitions) == set(role_perms) and len(set(definitions.values())) == 3
    names = set()
    for role, actions in role_perms.items():
        rid = definitions[role]
        assert rid.startswith(f"{RG}/providers/{DEFINITION}/")
        props = resources[rid]["properties"]
        assert props["type"] == "CustomRole" and props["assignableScopes"] == [RG]
        assert props["roleName"].startswith(f"{ENV}-")
        names.add(props["roleName"])
        assert props["permissions"] == [{"actions": [], "notActions": [], "notDataActions": [],
                                        "dataActions": [f"{STORAGE}/blobServices/containers/blobs/{a}" for a in actions]}]
    assert len(names) == 3
    assignments = json.loads(outputs[OUT + "ROLE_ASSIGNMENT_IDS"])
    grants = {"exporter-worm": ("exporter", "worm"), "reader-worm": ("blob-reader", "worm"),
              "probe-worm": ("blob-probe", "worm"), "probe-control": ("blob-probe", "control")}
    assert set(assignments) == set(grants) and len(set(assignments.values())) == 4
    for label, (role, container) in grants.items():
        rid = assignments[label]
        assert rid.startswith(f"{containers[container]}/providers/{ASSIGNMENT}/")
        assert resources[rid]["properties"] == {
            "principalType": "ServicePrincipal", "roleDefinitionId": definitions[role],
            "principalId": f"[reference('{IDS[role]}', '{identity_stage[IDS[role]]['apiVersion']}').principalId]",
        }


def verify_stages():
    first, first_outputs = snapshot(fixture("identities"))
    second, out = snapshot(fixture("full"))
    assert set(first) == {RG, *IDS.values()} and first[RG] == second[RG]
    assert all(r["tags"] == TAGS and r["location"] == "japaneast" for r in first.values())
    assert first_outputs["AZURE_RESOURCE_GROUP"] == out["AZURE_RESOURCE_GROUP"] == GROUP
    assert json.loads(first_outputs[OUT + "IDENTITY_IDS"]) == json.loads(out[OUT + "IDENTITY_IDS"]) == IDS
    assert not any(v for k, v in first_outputs.items() if k not in ("AZURE_RESOURCE_GROUP", OUT + "IDENTITY_IDS"))
    expected = {"Microsoft.Resources/resourceGroups": 1, DB: 1, DB + "/pools": 1,
                DB + "/authentications": 2, DB + "/microsoftEntraAdministrators": 1,
                STORAGE: 1, STORAGE + "/blobServices": 1, STORAGE + "/blobServices/containers": 3,
                DEFINITION: 3, ASSIGNMENT: 4, "Microsoft.Compute/virtualMachines": 1}
    expected.update({"Microsoft.Network/" + k: v for k, v in {
        "networkSecurityGroups": 1, "natGateways": 1, "publicIPAddresses": 1, "virtualNetworks": 1,
        "privateEndpoints": 2, "privateEndpoints/privateDnsZoneGroups": 2,
        "privateDnsZones": 2, "privateDnsZones/virtualNetworkLinks": 2, "networkInterfaces": 1,
    }.items()})
    assert Counter(r["type"] for r in second.values()) == expected
    for rid, r in second.items():
        assert rid == RG or rid.startswith(RG + "/providers/"), rid
        if "location" in r:
            assert r["location"] == ("global" if r["type"].startswith("Microsoft.Network/privateDnsZones") else "japaneast")

    stem = out[OUT + "CLUSTER_NAME"]
    assert re.fullmatch(r"azhdp3wormdb[a-z0-9]{13}", stem)
    cluster = f"{RG}/providers/{DB}/{stem}"
    assert out[OUT + "CLUSTER_ID"] == cluster
    assert second[cluster]["properties"]["network"] == {"publicAccess": "Disabled"}
    assert second[cluster]["properties"]["postgreSqlVersion"] == "17"
    assert second[cluster + "/pools/defaultpool"]["properties"]["nodeCount"] == 1
    assert second[cluster + "/authentications/microsoftEntra"]["properties"] == {"state": "Enabled"}
    assert second[cluster + "/authentications/passwordMethod"]["properties"] == {"state": "Disabled"}
    assert second[cluster + "/microsoftEntraAdministrators/" + BOOTSTRAP]["properties"] == {
        "principalType": "ServicePrincipal", "principalName": "[parameters('entraAdminPrincipalName')]"}
    assert out[OUT + "WRITER_FQDN"] == (
        f"[reference('{cluster}/endpoints/{stem}', '2026-10-01-preview').fullyQualifiedDomainName]"
    )
    storage_name = out[OUT + "STORAGE_NAME"]
    assert re.fullmatch(r"stp3wormdb[a-z0-9]{13}", storage_name)
    storage = f"{RG}/providers/{STORAGE}/{storage_name}"
    assert out[OUT + "STORAGE_ID"] == storage
    verify_blob(second, out, storage, first)

    assert out[OUT + "RUNNER_NAME"] == f"vm-{ENV}"
    vm_id = f"{RG}/providers/Microsoft.Compute/virtualMachines/vm-{ENV}"
    assert out[OUT + "RUNNER_ID"] == vm_id
    vm = second[vm_id]
    assert vm["identity"] == {"type": "UserAssigned", "userAssignedIdentities": dict.fromkeys(IDS.values(), {})}
    assert vm["properties"]["osProfile"]["linuxConfiguration"]["disablePasswordAuthentication"] is True
    assert vm["properties"]["hardwareProfile"]["vmSize"] == "Standard_D2as_v5"
    nsg = verify_network(second, out, cluster, storage)
    opened, open_outputs = snapshot(fixture("full", "true"))
    opened[nsg]["properties"]["securityRules"].remove(
        rule("AllowInstallInternetHttps", "Outbound", 160, "Allow", "Tcp", "Internet", "443"))
    assert opened == second and open_outputs == out, "package opt-in must add only the exact HTTPS rule"


def verify_hook():
    rg = {"id": RG, "location": "japaneast", "tags": TAGS}
    identities = [{"id": IDS[role], "name": f"id-{ENV}-{role}", "tags": TAGS, "location": "japaneast",
                   "principalId": BOOTSTRAP if role == "bootstrap" else f"00000000-1000-4000-8000-{i:012d}",
                   "clientId": f"00000000-2000-4000-8000-{i:012d}"} for i, role in enumerate(ROLES)]
    mock = r'''
az() {
    case "$*" in
        "group exists --name $AZURE_RESOURCE_GROUP --subscription $AZURE_SUBSCRIPTION_ID --only-show-errors --output json")
            printf '%s\n' "$MOCK_EXISTS" ;;
        "group show --name $AZURE_RESOURCE_GROUP --subscription $AZURE_SUBSCRIPTION_ID --only-show-errors --output json")
            printf '%s\n' "$MOCK_GROUP" ;;
        "identity list --resource-group $AZURE_RESOURCE_GROUP --subscription $AZURE_SUBSCRIPTION_ID --only-show-errors --output json")
            printf '%s\n' "$MOCK_IDENTITIES" ;;
        *) return 99 ;;
    esac
}
export -f az
exec bash "$1"
'''

    def run(stage, result=None, **changes):
        env = {**fixture(stage), "MOCK_EXISTS": "true", "MOCK_GROUP": json.dumps(rg),
               "MOCK_IDENTITIES": json.dumps(identities), **changes}
        proc = subprocess.run(["bash", "-c", mock, "scope-check", INFRA / "check-scope.sh"],
                              env=env, capture_output=True, text=True)
        if result is None:
            assert not proc.returncode, proc.stderr
        else:
            assert proc.returncode and result in proc.stderr, proc.stderr

    run("identities", MOCK_EXISTS="false")
    run("full")
    run("full", **{OUT + "ALLOW_INSTALL_HTTPS": "true"})
    run("full", "existing identities stage", MOCK_EXISTS="false")
    run("identities", "not this lab run", MOCK_GROUP=json.dumps({**rg, "tags": {}}))
    run("identities", "must not include full-stage parameters", **{OUT + "ALLOW_INSTALL_HTTPS": "true"})
    run("full", "unexpected environment", **{OUT + "EXPECTED_SUBSCRIPTION_ID": BOOTSTRAP})
    run("full", "inventory or bootstrap principal differs", **{OUT + "BOOTSTRAP_OBJECT_ID": SUB})
    run("full", "inventory or bootstrap principal differs", MOCK_IDENTITIES=json.dumps(identities[:-1]))
    run("full", "inventory or bootstrap principal differs", MOCK_IDENTITIES=json.dumps([
        {**identities[0], "clientId": identities[1]["clientId"]}, *identities[1:],
    ]))


if __name__ == "__main__":
    verify_inputs()
    verify_stages()
    verify_hook()
    print("Joint audit lab: Bicep lint/build, exact stage snapshots, and scope negatives passed (offline).")
