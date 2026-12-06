#!/usr/bin/env python3
"""Fail-closed checks for the dedicated lab's compiled ARM and what-if report."""

import argparse
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys


SUBSCRIPTION = "67c417f3-5a13-446c-afb9-40cd87f2fdb7"
ENVIRONMENT = "edi-horizondb-p2-e2e"
GROUP = f"rg-{ENVIRONMENT}"
GROUP_ID = f"/subscriptions/{SUBSCRIPTION}/resourcegroups/{GROUP}"
REGION = "japaneast"
PURPOSE = "p2-e2e-data-plane-lab"
ROLES = ("db", "blob-writer", "blob-reader", "bus-sender", "bus-receiver")
BUILTIN_ROLES = {
    "blob-writer": "ba92f5b4-2d11-453d-a403-e96b0029c9fe",
    "blob-reader": "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
    "bus-sender": "69a216fc-b8fb-44d8-bc22-1f3c2cd27a39",
    "bus-receiver": "4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0",
}
IDENTITIES = {"bootstrap", *(f"{role}-{t}" for t in ("a", "b") for role in ROLES)}
VM_NAMES = {f"vm-{ENVIRONMENT}-{key}" for key in ("bootstrap", "a", "b")}
DNS_ZONES = {
    "privatelink.horizondb.azure.com",
    "privatelink.blob.core.windows.net",
    "privatelink.servicebus.windows.net",
    "privatelink.servicebus.azure.net",
}
GUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
FOUNDATION = Counter({
    "group": 1, "identity": 11, "namespace": 1, "bus-network-rules": 1,
})
FULL = Counter({
    "cluster": 1, "pool": 1, "db-entra": 1, "db-password": 1,
    "db-admin": 1, "storage": 1, "container": 2, "queue": 2,
    "blob-role": 4, "queue-role": 4, "vnet": 1, "subnet": 2, "nat": 1, "egress-ip": 1, "nsg": 1,
    "endpoint": 3, "zone-group": 3, "vm-nic": 3, "vm": 3,
})
EXISTING_FOUNDATION = {"group", "identity", "namespace", "bus-network-rules"}
GENERATED = {"pe-nic", "disk", "blob-service"}


class GateError(ValueError):
    pass


def require(ok, summary):
    if not ok:
        raise GateError(summary)


def digest(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def objects(tree):
    if isinstance(tree, dict):
        yield tree
        for value in tree.values():
            yield from objects(value)
    if isinstance(tree, list):
        for value in tree:
            yield from objects(value)


def resource_nodes(template, kind):
    return [node for node in objects(template) if node.get("type") == kind and "apiVersion" in node]


def only(items, label):
    require(len(items) == 1, f"Expected exactly one {label}.")
    return items[0]


def verify_template(template):
    parameters = template["parameters"]
    require(template["$schema"].endswith("/subscriptionDeploymentTemplate.json#"), "Non-subscription template.")
    for key, values in (
        ("environmentName", [ENVIRONMENT]), ("location", [REGION]), ("deploymentStage", ["foundation", "full"]),
    ):
        require(parameters[key]["allowedValues"] == values, "Unrestricted lab input.")
    roots = template["resources"]
    require(set(roots) == {"labGroup", "identities", "serviceBus", "database", "network",
                           "dataServices", "privateEndpoints", "runners"},
            "Unexpected top-level deployment graph.")
    group = roots["labGroup"]
    require(group["name"] == "[variables('resourceGroupName')]"
            and group["type"] == "Microsoft.Resources/resourceGroups"
            and template["variables"]["resourceGroupName"] == "[format('rg-{0}', parameters('environmentName'))]"
            and template["variables"]["deployFull"] == "[equals(parameters('deploymentStage'), 'full')]"
            and group["condition"] == "[not(variables('deployFull'))]", "Unexpected root group or deployment phase.")
    for label, entry in roots.items():
        if label == "labGroup":
            continue
        phase = "[not(variables('deployFull'))]" if label in ("identities", "serviceBus") else "[variables('deployFull')]"
        require(entry["type"] == "Microsoft.Resources/deployments" and entry["resourceGroup"] == group["name"]
                and "subscriptionId" not in entry and entry["properties"]["mode"] == "Incremental"
                and entry["condition"] == phase
                and "templateLink" not in entry["properties"] and isinstance(entry["properties"]["template"], dict),
                "A top-level deployment is not scoped to the lab group.")
    for scope in resource_nodes(template, "Microsoft.Resources/deployments"):
        require(scope["properties"]["mode"] == "Incremental" and "templateLink" not in scope["properties"],
                "A nested deployment uses an unexpected mode or linked template.")
        if scope.get("resourceGroup", group["name"]) == group["name"] and "subscriptionId" not in scope:
            continue
        # The pinned VM and VNet modules include disabled Backup and remote peering subdeployments.
        require((scope.get("resourceGroup") == "[parameters('backupVaultResourceGroup')]"
                 and scope.get("condition") == "[not(empty(parameters('backupVaultName')))]")
                or (scope.get("condition") ==
                    "[coalesce(tryGet(coalesce(parameters('peerings'), createArray())[copyIndex()], 'remotePeeringEnabled'), false())]"
                    and scope.get("name", "").startswith("[format('{0}-virtualNetworkPeering-remote-{1}'")),
                "An unexpected nested deployment can leave the lab scope.")
    profiles = template["variables"]["vmProfiles"]
    require(profiles == [
        {"name": "[variables('vmNames').bootstrap]", "identityRoles": ["bootstrap"]},
        *({"name": f"[variables('vmNames').{tenant}]", "identityRoles": [f"{role}-{tenant}" for role in ROLES]}
          for tenant in ("a", "b")),
    ] and template["variables"]["identityRoles"]
            == "[flatten(map(variables('vmProfiles'), lambda('profile', lambdaVariables('profile').identityRoles)))]",
            "VM identity manifest is not the isolated eleven-identity profile.")
    require(not any(
        isinstance(v, str) and re.search(r"\blist(?:Keys|AccountSas|ServiceSas)\s*\(", v, re.I)
        for node in objects(template) for v in node.values()
    ), "Credential-returning ARM function is present.")

    def props(kind):
        return only(resource_nodes(template, kind), kind)["properties"]

    cluster = props("Microsoft.HorizonDb/clusters")
    require(cluster["network"]["publicAccess"] == "Disabled" and cluster["postgreSqlVersion"] == "17"
            and cluster["aiModelManagement"] == cluster["backup"]["geoRedundancy"] == "Disabled",
            "HorizonDB service profile is not private and bounded.")
    pool = props("Microsoft.HorizonDb/clusters/pools")
    require(pool["computeModel"] == {"type": "Provisioned", "computeProcessor": "Intel", "computeGeneration": 1,
                                     "vCores": 2} and pool["nodeCount"] == 1
            and pool["highAvailability"]["mode"] == "Disabled", "Unexpected HorizonDB pool.")
    auth = resource_nodes(template, "Microsoft.HorizonDb/clusters/authentications")
    require(len(auth) == 2 and sorted(a["properties"]["state"] for a in auth) == ["Disabled", "Enabled"]
            and all(a["name"].endswith(", 'microsoftEntra')]") if a["properties"]["state"] == "Enabled"
                    else a["name"].endswith(", 'passwordMethod')]") for a in auth),
            "HorizonDB authentication is not Entra-only.")
    storage = props("Microsoft.Storage/storageAccounts")
    require(storage["publicNetworkAccess"] == "Disabled" and storage["allowSharedKeyAccess"] is False
            and storage["allowBlobPublicAccess"] is False and storage["supportsHttpsTrafficOnly"] is True
            and storage["minimumTlsVersion"] == "TLS1_2"
            and storage["networkAcls"] == {"bypass": "None", "defaultAction": "Deny"},
            "Blob network or authentication is not restricted.")
    bus = props("Microsoft.ServiceBus/namespaces")
    require(bus["publicNetworkAccess"] == "Disabled" and bus["disableLocalAuth"] is True
            and bus["minimumTlsVersion"] == "1.2", "Service Bus network or authentication is not restricted.")
    bus_acl = props("Microsoft.ServiceBus/namespaces/networkRuleSets")
    require(bus_acl == {"publicNetworkAccess": "Disabled", "defaultAction": "Deny",
                        "trustedServiceAccessEnabled": False, "ipRules": [], "virtualNetworkRules": []},
            "Service Bus network rule allows a bypass.")

    def module(label):
        return roots[label]["properties"]["template"]

    identity = roots["identities"]
    require(identity["copy"]["count"] == "[length(variables('identityRoles'))]"
            and set(identity["properties"]["parameters"]) == {"name", "location", "tags", "enableTelemetry"},
            "Foundation identity deployment grants other capabilities.")
    data = module("dataServices")
    require(data["parameters"]["principalIds"] == {"type": "object", "defaultValue": {}}
            and "principalIds" not in roots["dataServices"]["properties"]["parameters"],
            "P2 requires role principals resolved from the dedicated identity resources.")
    require(data["variables"]["tenants"] == ["a", "b"] and data["variables"]["roles"] == [
        {"name": name, "guid": guid} for name, guid in BUILTIN_ROLES.items()
    ], "Wrong raw or outbox tenant or data role.")
    expected_roles = {
        "blobAccess": ("Microsoft.Storage/storageAccounts/blobServices/containers", "raw-", "blobGrants"),
        "busAccess": ("Microsoft.ServiceBus/namespaces/queues", "outbox-", "busGrants"),
    }
    grants = resource_nodes(data, "Microsoft.Authorization/roleAssignments")
    require(len(grants) == 2, "Extra or missing role assignments.")
    for grant in grants:
        scope, name, collection = expected_roles[grant["copy"]["name"]]
        require(grant["scope"].startswith(f"[resourceId('{scope}',")
                and f"format('{name}{{0}}', variables('tenants')[variables('{collection}')[copyIndex()].tenantIndex])"
                in grant["scope"] and grant["copy"]["count"] == f"[length(variables('{collection}'))]"
                and grant["properties"] == {
                    "principalType": "ServicePrincipal",
                    "principalId": "[if(empty(parameters('principalIds')), "
                    "reference(resourceId('Microsoft.ManagedIdentity/userAssignedIdentities', "
                    f"variables('grants')[variables('{collection}')[copyIndex()].identityIndex].identityName), "
                    f"'2024-11-30').principalId, parameters('principalIds')[variables('{collection}')[copyIndex()].identityName])]",
                    "roleDefinitionId": f"[variables('{collection}')[copyIndex()].roleDefinitionId]",
                }, "RBAC grants access outside the relevant entity.")
    queue = props("Microsoft.ServiceBus/namespaces/queues")
    require(queue["requiresDuplicateDetection"] is True and queue["requiresSession"] is False
            and queue["lockDuration"] == "PT1M" and queue["maxDeliveryCount"] == 5
            and queue["deadLetteringOnMessageExpiration"] is True, "Unexpected queue acceptance settings.")
    require(props("Microsoft.Storage/storageAccounts/blobServices/containers")["publicAccess"] == "None",
            "A raw container allows anonymous access.")

    runner = module("runners")
    vm_modules = [node for node in resource_nodes(runner, "Microsoft.Resources/deployments")
                  if node.get("copy", {}).get("name") == "vms"]
    vm_module = only(vm_modules, "VM deployment loop")["properties"]
    vm_params = vm_module["parameters"]
    vm = {key: item["value"] for key, item in vm_params.items()}
    require("adminPassword" not in vm and vm["disablePasswordAuthentication"] is True
            and "backupVaultName" not in vm and not vm_module["template"]["parameters"]["backupVaultName"].get("defaultValue")
            and vm["vmSize"] == "Standard_D2as_v5" and vm["osDisk"]["diskSizeGB"] == 32
            and vm["securityType"] == "TrustedLaunch" and vm["secureBootEnabled"] is True and vm["vTpmEnabled"] is True
            and vm["managedIdentities"] == {
                "systemAssigned": False,
                "userAssignedResourceIds": (
                    "[map(parameters('vmProfiles')[copyIndex()].identityRoles, lambda('role', resourceId("
                    "'Microsoft.ManagedIdentity/userAssignedIdentities', "
                    "format('id-{0}-{1}', parameters('name'), lambdaVariables('role')))))]"
                ),
            }, "VM configuration does not bind to just its own identities.")
    nic = only(vm["nicConfigurations"], "VM NIC configuration")
    require(set(only(nic["ipConfigurations"], "VM IP configuration"))
            == {"name", "privateIPAllocationMethod", "privateIPAddressVersion", "subnetResourceId"}
            and nic.get("networkSecurityGroupResourceId"), "VM NIC has public address or lacks the lab NSG.")
    egress = runner["variables"]["allowedEgress"]
    require([(r["destination"], r["port"]) for r in egress] == [
        ("[format('{0}/32', parameters('databaseIpv4'))]", "5432"),
        ("[parameters('privateEndpointSubnetPrefix')]", "443"), ("AzureCloud", "443"), ("Internet", "443"),
    ], "Unexpected NSG egress destinations.")
    vnet_module = only([
        node for node in resource_nodes(module("network"), "Microsoft.Resources/deployments")
        if node["name"] == "[format('vnet-{0}', parameters('name'))]"
    ], "VNet deployment")["properties"]
    subnets = vnet_module["parameters"]["subnets"]["value"]
    require("peerings" not in vnet_module["parameters"]
            and not vnet_module["template"]["parameters"]["peerings"].get("defaultValue")
            and [r["name"] for r in subnets] == ["snet-runner", "snet-private-endpoint"]
            and all(r["defaultOutboundAccess"] is False
                    and r["privateEndpointNetworkPolicies"] == "Disabled" for r in subnets)
            and "natGatewayResourceId" in subnets[0] and "natGatewayResourceId" not in subnets[1],
            "VNet has external peering or unexpected subnet policy.")
    endpoint_module = module("privateEndpoints")
    require(endpoint_module["parameters"]["readDatabaseIp"] == {"type": "bool", "defaultValue": True}
            and "readDatabaseIp" not in roots["privateEndpoints"]["properties"]["parameters"],
            "P2 requires the deployed HorizonDB endpoint IPv4 readback.")
    endpoints = endpoint_module["variables"]["privateLinkTargets"]
    require([(r["key"], r["groupId"]) for r in endpoints] == [
        ("db", "[parameters('clusterName')]"), ("blob", "blob"), ("bus", "namespace"),
    ], "Unexpected Private Link target groups.")


def classify(resource_id):
    if resource_id == GROUP_ID:
        return "group"
    require(resource_id.startswith(f"{GROUP_ID}/providers/"), "Resource is outside the exact lab group.")
    path = resource_id[len(GROUP_ID) + len("/providers/"):]
    folder = f"id-{ENVIRONMENT}-"
    if path.startswith("microsoft.managedidentity/userassignedidentities/"):
        name = path.split("/")[-1]
        require(name.startswith(folder) and name.removeprefix(folder) in IDENTITIES
                and path.count("/") == 2, "Unexpected managed identity.")
        return "identity"
    if path.startswith("microsoft.compute/virtualmachines/"):
        require(path.split("/")[-1] in VM_NAMES and path.count("/") == 2, "Unexpected VM name or child.")
        return "vm"
    if path.startswith("microsoft.network/privatednszones/"):
        zone, *leaf = path.split("/")[2:]
        require(zone in DNS_ZONES, "Unexpected Private DNS zone.")
        if not leaf:
            return "zone"
        require(leaf == ["virtualnetworklinks", f"link-{ENVIRONMENT}"],
                "Unexpected Private DNS child resource.")
        return "dns-link"

    # Match the entire ARM path, so RBAC can only target the two containers or queues.
    named = r"[a-z0-9][a-z0-9._-]{0,80}"
    cluster = r"microsoft\.horizondb/clusters/azhdp2e2e[a-z0-9]{13}"
    account = r"microsoft\.storage/storageaccounts/stp2e2e[a-z0-9]{13}"
    namespace = rf"microsoft\.servicebus/namespaces/sb-{ENVIRONMENT}-{SUBSCRIPTION[:8]}"
    endpoint = rf"microsoft\.network/privateendpoints/pe-{ENVIRONMENT}-(?:db|blob|bus)"
    queue = namespace + r"/queues/outbox-[ab]"
    blob = account + r"/blobservices/default"
    container = blob + r"/containers/raw-[ab]"
    role = rf"/providers/microsoft\.authorization/roleassignments/{GUID}"
    patterns = {
        "cluster": cluster, "pool": cluster + r"/pools/defaultpool",
        "db-entra": cluster + r"/authentications/microsoftentra",
        "db-password": cluster + r"/authentications/passwordmethod",
        "db-admin": cluster + rf"/microsoftentraadministrators/{GUID}",
        "storage": account, "blob-service": blob, "container": container, "queue": queue,
        "blob-role": container + role, "queue-role": queue + role,
        "namespace": namespace, "bus-network-rules": namespace + r"/networkrulesets/default",
        "vnet": rf"microsoft\.network/virtualnetworks/vnet-{ENVIRONMENT}",
        "subnet": rf"microsoft\.network/virtualnetworks/vnet-{ENVIRONMENT}/subnets/snet-(?:runner|private-endpoint)",
        "nsg": rf"microsoft\.network/networksecuritygroups/nsg-{ENVIRONMENT}-runner",
        "nat": rf"microsoft\.network/natgateways/nat-{ENVIRONMENT}",
        "egress-ip": rf"microsoft\.network/publicipaddresses/pip-{ENVIRONMENT}-egress",
        "endpoint": endpoint, "zone-group": endpoint + "/privatednszonegroups/default",
        "vm-nic": rf"microsoft\.network/networkinterfaces/nic-vm-{ENVIRONMENT}-(?:bootstrap|a|b)",
        "pe-nic": rf"microsoft\.network/networkinterfaces/nic-pe-{ENVIRONMENT}-(?:db|blob|bus)",
        "disk": rf"microsoft\.compute/disks/{named}",
    }
    kind = next((name for name, pattern in patterns.items() if re.fullmatch(pattern, path)), None)
    require(kind is not None, "Unexpected lab resource type or scope.")
    return kind


def verify_preview(result, stage, zones):
    details = result.get("properties", result)
    require(result["status"] == "Succeeded" and not result.get("error")
            and all(not report.get(key) for report in (result, details)
                    for key in ("diagnostics", "potentialChanges")),
            "ARM preview has an error, diagnostics or unevaluated changes.")
    seen = set()
    found = Counter()
    operations = Counter()
    harmless_ignores = set()
    modifies = []
    for entry in details["changes"]:
        resource_id = entry["resourceId"].lower()
        kind = classify(resource_id)
        operation = entry["changeType"]
        require(resource_id not in seen and not entry.get("unsupportedReason"),
                "Duplicate or unsupported ARM result.")
        seen.add(resource_id)
        operations[operation] += 1
        if operation == "Ignore" and stage != "foundation" and (
            kind in EXISTING_FOUNDATION or (stage == "reapply" and kind in GENERATED)
        ):
            harmless_ignores.add(resource_id)
            continue
        if kind == "group" and operation == "NoChange" and stage != "foundation":
            continue
        if stage == "reapply" and operation == "Modify":
            require(kind in FULL or kind in ("zone", "dns-link"), "Unexpected reapply resource.")
            modifies.append(entry)
        else:
            expected = "NoChange" if stage == "reapply" else "Create"
            require(operation == expected, "ARM proposed an unapproved operation.")
        if operation == "Create":
            require(entry.get("before") is None and isinstance(entry.get("after"), dict),
                    "ARM did not provide a complete create payload.")
            if kind == "group":
                after = entry["after"]
                tags = after["tags"]
                require(after["location"] == REGION and tags["azd-env-name"] == ENVIRONMENT
                        and tags["workload"] == "edi-horizondb" and tags["purpose"] == PURPOSE,
                        "Unexpected group location or tags.")
        found[kind] += 1
    expected = FOUNDATION if stage == "foundation" else FULL | Counter({"zone": zones, "dns-link": zones})
    require(found == expected, "Missing or unexpected ARM resource in the proposed operation.")
    return {
        "stage": stage, "counts": dict(sorted(operations.items())), "ignoredCount": len(harmless_ignores),
        "sha256": digest(sorted(details["changes"], key=lambda item: item["resourceId"].lower())),
        "modifyCount": len(modifies),
    }


def run_negative_template_cases(template):
    def properties(tree, resource_type):
        return only(resource_nodes(tree, resource_type), resource_type)["properties"]

    def vm_parameters(tree):
        modules = resource_nodes(tree["resources"]["runners"]["properties"]["template"], "Microsoft.Resources/deployments")
        return only([node for node in modules if node.get("copy", {}).get("name") == "vms"], "VM loop")[
            "properties"]["parameters"]

    cases = {
        "public-db": lambda t: properties(t, "Microsoft.HorizonDb/clusters")["network"].update(publicAccess="Enabled"),
        "blob-shared-key": lambda t: properties(t, "Microsoft.Storage/storageAccounts").update(allowSharedKeyAccess=True),
        "bus-local-auth": lambda t: properties(t, "Microsoft.ServiceBus/namespaces").update(disableLocalAuth=False),
        "bus-bypass": lambda t: properties(t, "Microsoft.ServiceBus/namespaces/networkRuleSets").update(
            trustedServiceAccessEnabled=True),
        "wrong-group": lambda t: t["resources"]["runners"].update(resourceGroup="another-rg"),
        "group-role": lambda t: resource_nodes(
            t["resources"]["dataServices"]["properties"]["template"], "Microsoft.Authorization/roleAssignments"
        )[0].update(scope="[resourceGroup().id]"),
        "mixed-identity": lambda t: t["variables"]["vmProfiles"][1]["identityRoles"].append("db-b"),
        "public-vm": lambda t: vm_parameters(t)["nicConfigurations"]["value"][0]["ipConfigurations"][0].update(
            publicIPAddressResourceId="unapproved-ip"),
    }
    for label, mutate in cases.items():
        changed = copy.deepcopy(template)
        mutate(changed)
        try:
            verify_template(changed)
        except GateError:
            continue
        raise GateError(f"A forbidden template change was not rejected: {label}.")


def run_preview_cases():
    namespace = f"{GROUP_ID}/providers/microsoft.servicebus/namespaces/sb-{ENVIRONMENT}-{SUBSCRIPTION[:8]}"
    ids = [
        GROUP_ID, namespace, namespace + "/networkrulesets/default",
        *(f"{GROUP_ID}/providers/microsoft.managedidentity/userassignedidentities/id-{ENVIRONMENT}-{key}"
          for key in sorted(IDENTITIES)),
    ]
    report = {"status": "Succeeded", "properties": {"changes": [
        {"resourceId": path, "before": None, "changeType": "Create", "after": {}}
        for path in ids
    ]}}
    report["properties"]["changes"][0]["after"] = {
        "location": REGION,
        "tags": {"azd-env-name": ENVIRONMENT, "workload": "edi-horizondb", "purpose": PURPOSE},
    }
    verify_preview(report, "foundation", 3)
    alternatives = (
        lambda r: r["properties"]["changes"].pop(),
        lambda r: r["properties"]["changes"][-1].update(resourceId=ids[-2]),
        lambda r: r["properties"]["changes"][-1].update(resourceId=ids[-1].replace(GROUP, GROUP + "-other")),
        lambda r: r["properties"]["changes"][-1].update(changeType="Delete"),
        lambda r: r["properties"].update(diagnostics=[{"message": "unevaluated nested deployment"}]),
    )
    for mutate in alternatives:
        altered = copy.deepcopy(report)
        mutate(altered)
        try:
            verify_preview(altered, "foundation", 3)
        except GateError:
            continue
        raise GateError("A forbidden preview was not rejected.")
    provider_children = {
        f"networkinterfaces/nic-vm-{ENVIRONMENT}-a": "vm-nic",
        f"virtualnetworks/vnet-{ENVIRONMENT}/subnets/snet-runner": "subnet",
    }
    for path, kind in provider_children.items():
        resource_id = f"{GROUP_ID}/providers/microsoft.network/{path}"
        require(classify(resource_id) == kind, "An approved nested resource was rejected.")
        try:
            classify(resource_id + "-extra")
        except GateError:
            continue
        raise GateError("An unexpected sibling resource was not rejected.")


def read_json(path):
    with Path(path).open(encoding="utf-8") as stream:
        return json.load(stream)


def materialize(template, mapping, values):
    profile = template["parameters"]
    parts = mapping["parameters"]
    require(values.get("AZURE_SUBSCRIPTION_ID", "").lower() == SUBSCRIPTION and set(profile) == set(parts),
            "The ARM parameter export is not for the approved subscription or template.")
    resolved = {}
    for key, entry in parts.items():
        match = re.fullmatch(r"\$\{(AZURE_[A-Z0-9_]+)(?:=(\[\]))?\}", entry["value"])
        require(match and (match[1] in values or match[2] is not None), "Missing or unexpected azd parameter binding.")
        raw = values.get(match[1], match[2])
        kind = profile[key]["type"].lower()
        if kind == "array":
            value = json.loads(raw)
            require(isinstance(value, list), "An azd array input is not a JSON array.")
        else:
            require(kind in {"string", "securestring"} and not any(ord(ch) < 32 or ord(ch) == 127 for ch in raw),
                    "Unexpected azd parameter type or control character.")
            value = raw
        allowed = profile[key].get("allowedValues")
        if allowed is not None:
            require(all(candidate in allowed for candidate in (value if kind == "array" else [value])),
                    "An azd parameter is outside its allowed values.")
        resolved[key] = {"value": value}
    require(mapping["$schema"].endswith("/deploymentParameters.json#"), "Unexpected ARM parameter schema.")
    return {**mapping, "parameters": resolved}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    template = subs.add_parser("template", help="validate compiled Bicep offline")
    template.add_argument("file")
    template.add_argument("--negative", action="store_true")
    preview = subs.add_parser("preview", help="validate a subscription ARM what-if output file")
    preview.add_argument("stage", choices=("foundation", "full", "reapply"))
    preview.add_argument("file")
    preview.add_argument("--dns-zones", type=int, choices=(3, 4), default=3)
    parameters = subs.add_parser("parameters", help="materialize the same typed ARM inputs from exported azd values")
    parameters.add_argument("template", help="compiled Bicep JSON")
    parameters.add_argument("mapping", help="checked-in azd main.parameters.json")
    subs.add_parser("self-test", help="exercise preview acceptance and fail-closed cases offline")
    args = parser.parse_args()
    try:
        if args.action == "self-test":
            run_preview_cases()
            print("p2-e2e-preview-cases=ok")
        elif args.action == "template":
            template = read_json(args.file)
            verify_template(template)
            if args.negative:
                run_negative_template_cases(template)
            print("p2-e2e-template=ok")
        elif args.action == "parameters":
            resolved = materialize(read_json(args.template), read_json(args.mapping), os.environ)
            print(json.dumps(resolved, sort_keys=True))
        else:
            result = verify_preview(read_json(args.file), args.stage, args.dns_zones)
            print(json.dumps(result, sort_keys=True))
            if result["modifyCount"]:
                raise GateError("Reapply has Modify entries; inspect every difference against same-input readback.")
    except GateError as error:
        print(f"P2 E2E ARM gate: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("P2 E2E ARM gate: invalid file, input or ARM response.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
