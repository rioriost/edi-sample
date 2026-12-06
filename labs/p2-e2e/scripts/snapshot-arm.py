#!/usr/bin/env python3
"""Read the approved lab's ARM state, attest VM isolation, and emit a reapply fingerprint."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys


_spec = importlib.util.spec_from_file_location("arm_gate", Path(__file__).with_name("arm-gate.py"))
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)
require = gate.require

API = {
    **dict.fromkeys(("cluster", "pool", "db-entra", "db-password", "db-admin"), "2026-10-01-preview"),
    **dict.fromkeys(("namespace", "bus-network-rules", "queue"), "2024-01-01"),
    **dict.fromkeys(("storage", "blob-service", "container"), "2025-01-01"),
    **dict.fromkeys(("vnet", "subnet", "nat", "egress-ip", "nsg", "endpoint", "zone-group", "vm-nic", "pe-nic"), "2025-05-01"),
    **dict.fromkeys(("zone", "dns-link"), "2024-06-01"),
    **dict.fromkeys(("blob-role", "queue-role"), "2022-04-01"),
    "identity": "2024-11-30", "vm": "2025-11-01", "disk": "2025-01-02",
}
IDENTITY_PREFIX = f"{gate.GROUP_ID}/providers/microsoft.managedidentity/userassignedidentities/id-{gate.ENVIRONMENT}-"
VNET_ID = f"{gate.GROUP_ID}/providers/microsoft.network/virtualnetworks/vnet-{gate.ENVIRONMENT}"
SUBNET_NSGS = {
    f"{VNET_ID}/subnets/snet-{name}": (
        f"{gate.GROUP_ID}/providers/microsoft.network/networksecuritygroups/"
        f"vnet-{gate.ENVIRONMENT}-snet-{name}-nsg-{gate.REGION}"
    )
    for name in ("runner", "private-endpoint")
}
TOPIC_PREFIX = f"{gate.GROUP_ID}/providers/microsoft.eventgrid/systemtopics/"
EVENT_GRID_API = "2022-06-15"
DEFENDER_SETTING = "/providers/microsoft.security/defenderforstoragesettings/current"
ANTIMALWARE_SUBSCRIPTION = "StorageAntimalwareSubscription"
ANTIMALWARE_EVENTS = ["Microsoft.Storage.BlobCreated", "Microsoft.Storage.BlobRenamed"]


def az(*args):
    p = subprocess.run(
        ["az", *args, "--subscription", gate.SUBSCRIPTION, "--only-show-errors", "-o", "json"],
        capture_output=True, check=False, timeout=60, text=True,
    )
    require(p.returncode == 0, "Scoped Azure read failed; inspect the lab account and RBAC.")
    return json.loads(p.stdout)


def arm_get(path, version):
    return az("rest", "--method", "get", "--url", f"https://management.azure.com{path}?api-version={version}")


def get_resource(resource_id):
    resource = arm_get(resource_id, API[gate.classify(resource_id)])
    require(resource["id"].lower() == resource_id, "ARM returned a different resource ID.")
    require(resource.get("properties", {}).get("provisioningState", "Succeeded") == "Succeeded",
            "An ARM resource is not ready.")
    return resource


def last(resource_id):
    return resource_id.rsplit("/", 1)[1]


def state_projection(node):
    if isinstance(node, dict):
        return {
            key: state_projection(value) for key, value in node.items()
            if key.lower() not in ("etag", "systemdata", "createdat", "updatedat", "timecreated", "provisioningstate")
        }
    if isinstance(node, list):
        return [state_projection(value) for value in node]
    return node


def field_fingerprints(fields):
    return {
        key: {name: gate.digest(value) for name, value in field.items()}
        if key in ("properties", "tags") and isinstance(field, dict) else gate.digest(field)
        for key, field in fields.items()
    }


def write_fingerprints(path, projection, inventory, report):
    evidence = {
        "snapshot": report,
        "inventory": sorted(inventory),
        "group": field_fingerprints(projection["group"]),
        "resources": {
            kind: {rid: field_fingerprints(fields) for rid, fields in rows.items()}
            for kind, rows in projection["resources"].items()
        },
        "privateDnsRecords": {
            zone: {row["id"].lower(): field_fingerprints(row) for row in rows}
            for zone, rows in projection["privateDnsRecords"].items()
        },
        "observedGovernance": {
            key: gate.digest(value) for key, value in projection.get("observedGovernance", {}).items()
        },
    }
    data = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8") as stream:
        stream.write(data)


def snapshot_inventory(inventory, expected, allow_governance):
    nsgs, topics = set(), set()
    if allow_governance:
        storage_id = gate.only([path for path in expected if gate.classify(path) == "storage"],
                               "approved storage account")
        nsgs = inventory & set(SUBNET_NSGS.values())
        topic_pattern = rf"{re.escape(TOPIC_PREFIX + last(storage_id))}-{gate.GUID}"
        topics = {path for path in inventory if re.fullmatch(topic_pattern, path)}
        require(not nsgs or nsgs == set(SUBNET_NSGS.values()), "Governance subnet NSGs are not the observed pair.")
        require(len(topics) <= 1, "Multiple storage system topics were found.")
    ordinary = inventory - nsgs - topics
    # Service Bus and its default network rule are referenced rather than redeployed in full.
    ns = gate.only([path for path in ordinary if gate.classify(path) == "namespace"], "live Service Bus namespace")
    expected = expected | {ns, ns + "/networkrulesets/default"}
    for path in ordinary - expected:
        require(gate.classify(path) in gate.GENERATED, "An unexpected resource is in the lab group.")
    return ordinary | expected, nsgs, next(iter(topics), None)


def check_governance_nsgs(by_kind, nsgs, owner, expiry):
    require(not nsgs or set(nsgs) == set(SUBNET_NSGS.values()), "Governance subnet NSGs are not the observed pair.")
    utc = datetime.strptime(expiry, "%Y-%m-%dT%H:%M:%SZ")
    # Azure Policy copied expiresAt using this unzoned US representation of the original UTC tag.
    alternate = (f"{utc.month}/{utc.day}/{utc.year:04d} {utc.hour % 12 or 12}:{utc.minute:02d}:"
                 f"{utc.second:02d} {'PM' if utc.hour >= 12 else 'AM'}")
    projection = {}
    for subnet_id, nsg_id in SUBNET_NSGS.items():
        if nsgs:
            row = nsgs[nsg_id]
            props, tags = row["properties"], row["tags"]
            require(row["id"].lower() == nsg_id and row["type"].lower() == "microsoft.network/networksecuritygroups"
                    and row["location"] == gate.REGION and props["provisioningState"] == "Succeeded"
                    and props["securityRules"] == [] and props.get("networkInterfaces") in (None, [])
                    and [ref["id"].lower() for ref in props["subnets"]] == [subnet_id]
                    and tags["owner"] == owner and tags["purpose"] == gate.PURPOSE
                    and tags["expiresAt"] in (expiry, alternate),
                    "A governance NSG differs from the observed subnet-only, custom-rule-free profile.")
            projection[nsg_id] = {
                "location": gate.REGION, "subnet": subnet_id, "securityRules": [], "networkInterfaces": [],
                "tags": {"owner": owner, "purpose": gate.PURPOSE, "expiresAt": expiry},
            }
        subnet = by_kind["subnet"][subnet_id]
        vnet_subnet = gate.only([row for row in by_kind["vnet"][VNET_ID]["properties"]["subnets"]
                                 if row["id"].lower() == subnet_id], "matching VNet subnet")
        for row in (subnet, vnet_subnet):
            ref = row["properties"].get("networkSecurityGroup")
            actual = ref["id"].lower() if ref is not None else None
            require(actual == (nsg_id if nsgs else None),
                    "An unexpected or missing subnet NSG association was found.")
    runner_nsg_id = gate.only(list(by_kind["nsg"]), "lab runner NSG")
    require(all(row["properties"]["networkSecurityGroup"]["id"].lower() == runner_nsg_id
                for row in by_kind["vm-nic"].values())
            and all(row["properties"].get("networkSecurityGroup") is None for row in by_kind["pe-nic"].values()),
            "The original runner NIC NSG must be unchanged and PE NICs must not have an NSG.")
    return projection


def check_antimalware(topic_id, storage_id, topic, defender, subscriptions):
    require(gate.classify(storage_id) == "storage"
            and re.fullmatch(rf"{re.escape(TOPIC_PREFIX + last(storage_id))}-{gate.GUID}", topic_id),
            "Invalid storage system topic scope or name.")
    topic_props = topic["properties"]
    require(topic["id"].lower() == topic_id and topic["type"].lower() == "microsoft.eventgrid/systemtopics"
            and topic["location"] == gate.REGION and topic_props["source"].lower() == storage_id
            and topic_props["topicType"].lower() == "microsoft.storage.storageaccounts"
            and topic_props["provisioningState"] == "Succeeded" and topic.get("identity") in (None, {"type": "None"}),
            "The storage system topic does not match the approved storage account.")
    defender_id = storage_id + DEFENDER_SETTING
    settings = defender["properties"]
    malware = settings["malwareScanning"]
    upload = malware["onUpload"]
    cap = upload.get("capGBPerMonth")
    require(defender["id"].lower() == defender_id
            and defender["type"].lower() == "microsoft.security/defenderforstoragesettings"
            and settings["isEnabled"] is True and settings["overrideSubscriptionLevelSettings"] is False
            and upload["isEnabled"] is True and upload.get("filters") in (None, {})
            and (cap is None or (type(cap) is int and (cap == -1 or cap > 0)))
            and malware.get("operationStatus") is None and malware.get("scanResultsEventGridTopicResourceId") in (None, ""),
            "Defender on-upload scanning is disabled or not in the inherited lab profile.")
    require(subscriptions.get("nextLink") in (None, ""), "Unexpected storage Event Grid subscription pagination.")
    sub = gate.only(subscriptions["value"], "storage system topic subscription")
    sub_id = topic_id + "/eventsubscriptions/" + ANTIMALWARE_SUBSCRIPTION.lower()
    props = sub["properties"]
    event_filter = props["filter"]
    destination = props["destination"]
    destination_props = destination.get("properties")
    require(sub["id"].lower() == sub_id and sub["name"] == ANTIMALWARE_SUBSCRIPTION
            and sub["type"].lower() == "microsoft.eventgrid/systemtopics/eventsubscriptions"
            and props["topic"].lower() == topic_id and props["provisioningState"] == "Succeeded"
            and sorted(event_filter["includedEventTypes"]) == ANTIMALWARE_EVENTS
            and set(event_filter) <= {"includedEventTypes", "subjectBeginsWith", "subjectEndsWith",
                                      "isSubjectCaseSensitive", "advancedFilters", "enableAdvancedFilteringOnArrays"}
            and all(event_filter.get(key) in (None, "") for key in ("subjectBeginsWith", "subjectEndsWith"))
            and event_filter.get("advancedFilters") in (None, [])
            and all(event_filter.get(key) is None or event_filter[key] is False
                    for key in ("isSubjectCaseSensitive", "enableAdvancedFilteringOnArrays"))
            and destination["endpointType"] == "WebHook"
            and (destination_props is None or (
                isinstance(destination_props, dict) and set(destination_props) <= {
                    "endpointBaseUrl", "endpointUrl", "maxEventsPerBatch", "preferredBatchSizeInKilobytes",
                    "deliveryAttributeMappings", "azureActiveDirectoryApplicationIdOrUri", "azureActiveDirectoryTenantId",
                }
                and destination_props.get("deliveryAttributeMappings") in (None, [])
            ))
            and all(props.get(key) is None for key in
                    ("deliveryWithResourceIdentity", "deadLetterDestination", "deadLetterWithResourceIdentity")),
            "The storage antimalware event subscription does not match the observed WebHook profile.")
    # This attests the WebHook type, not its URL or ownership. Never project destination properties.
    return {
        "topic": {"id": topic_id, "source": storage_id, "topicType": "Microsoft.Storage.StorageAccounts",
                  "location": gate.REGION},
        "defender": {"id": defender_id, "enabled": True, "onUploadEnabled": True,
                     "overrideSubscriptionLevelSettings": False, "capGBPerMonth": cap},
        "subscription": {"id": sub_id, "name": ANTIMALWARE_SUBSCRIPTION,
                         "eventTypes": ANTIMALWARE_EVENTS, "endpointType": "WebHook"},
    }


def check_nsg(nsg, db_ip, endpoint_subnet):
    seen = set()
    outbound = set()
    for row in nsg["properties"]["securityRules"]:
        prop = row["properties"]
        rule = (prop["direction"], prop["priority"])
        require(rule not in seen and prop["sourceAddressPrefix"] == "*" and prop["sourcePortRange"] == "*"
                and not any(prop.get(name) for name in (
                    "sourceAddressPrefixes", "sourcePortRanges", "destinationAddressPrefixes",
                    "sourceApplicationSecurityGroups", "destinationApplicationSecurityGroups",
                )), "Unapproved or ambiguous runner security rule.")
        seen.add(rule)
        port = prop.get("destinationPortRange")
        ranges = prop.get("destinationPortRanges") or []
        require(not (port and ranges), "Ambiguous runner security rule port.")
        if not port:
            port = gate.only(ranges, "runner security rule port")
        destination = prop["destinationAddressPrefix"]
        if prop["access"] == "Deny":
            require(prop["protocol"] == destination == port == "*"
                    and rule in (("Inbound", 100), ("Outbound", 4096)), "Incomplete runner deny rule.")
            continue
        require(prop["access"] == "Allow" and prop["direction"] == "Outbound" and prop["protocol"] == "Tcp"
                and 100 < prop["priority"] < 4096, "Unexpected runner allows an inbound or non-TCP path.")
        outbound.add((destination, port))
    require(len(seen) == 6 and {("Inbound", 100), ("Outbound", 4096)} <= seen and outbound == {
        (db_ip + "/32", "5432"), (endpoint_subnet["properties"]["addressPrefix"], "443"),
        ("Internet", "443"), ("AzureCloud", "443"),
    }, "Runner egress does not match the approved private SQL and HTTPS profile.")


def endpoints(by_kind, endpoint_subnet):
    targets = {"db": "cluster", "blob": "storage", "bus": "namespace"}
    expected = {key: next(iter(by_kind[kind])) for key, kind in targets.items()}
    addresses = {}
    seen_nics = set()
    for endpoint_id, endpoint in by_kind["endpoint"].items():
        props = endpoint["properties"]
        connection = gate.only(props["privateLinkServiceConnections"], "automatic private connection")["properties"]
        target = connection["privateLinkServiceId"].lower()
        key = gate.only([k for k, v in expected.items() if v == target], "approved Private Link target")
        require(key not in addresses and not props.get("manualPrivateLinkServiceConnections")
                and props["subnet"]["id"].lower() == endpoint_subnet["id"].lower()
                and connection["privateLinkServiceConnectionState"]["status"] == "Approved"
                and connection["groupIds"] == [{"db": last(target), "blob": "blob", "bus": "namespace"}[key]],
                "Unexpected private endpoint connection.")
        nic_id = gate.only(props["networkInterfaces"], "private endpoint NIC")["id"].lower()
        require(nic_id not in seen_nics and nic_id in by_kind["pe-nic"], "Wrong or shared endpoint NIC.")
        seen_nics.add(nic_id)
        nic = by_kind["pe-nic"][nic_id]["properties"]
        ipprops = gate.only(nic["ipConfigurations"], "private endpoint IPv4 configuration")["properties"]
        require(nic["privateEndpoint"]["id"].lower() == endpoint_id
                and ipprops["subnet"]["id"].lower() == endpoint_subnet["id"].lower()
                and not ipprops.get("publicIPAddress"),
                "A private endpoint NIC differs from its expected association.")
        ip = ipaddress.IPv4Address(ipprops["privateIPAddress"])
        require(ip in ipaddress.IPv4Network(endpoint_subnet["properties"]["addressPrefix"])
                and any(ip in ipaddress.IPv4Network(cidr)
                        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
                "A private endpoint returned an address outside its approved subnet.")
        group = by_kind["zone-group"][endpoint_id + "/privatednszonegroups/default"]["properties"]
        zone_ids = {row["properties"]["privateDnsZoneId"].lower() for row in group["privateDnsZoneConfigs"]}
        zone_names = {"db": {"privatelink.horizondb.azure.com"}, "blob": {"privatelink.blob.core.windows.net"},
                      "bus": {name for name in gate.DNS_ZONES if ".servicebus." in name}}[key]
        require(zone_ids == {path for path in by_kind["zone"] if last(path) in zone_names} and zone_ids,
                "Private DNS zone group refers to the wrong service.")
        addresses[key] = str(ip)
    require(set(addresses) == set(targets) and seen_nics == set(by_kind["pe-nic"])
            and len(set(addresses.values())) == 3, "Private endpoint inventory does not match three services.")
    return addresses


def attestation(by_kind, governance_nsgs=False):
    identities = {
        key: by_kind["identity"][IDENTITY_PREFIX + key]["properties"] for key in gate.IDENTITIES
    }
    identity_values = [value[field] for value in identities.values() for field in ("clientId", "principalId")]
    require(all(re.fullmatch(gate.GUID, val) and val != "00000000-0000-0000-0000-000000000000"
                for val in identity_values + [val["tenantId"] for val in identities.values()])
            and len(identity_values) == len(set(identity_values))
            and len({val["tenantId"] for val in identities.values()}) == 1, "Invalid UAMI principals.")
    vnet_id, vnet = gate.only(list(by_kind["vnet"].items()), "lab virtual network")
    vnet_props = vnet["properties"]
    subnets = {last(path): row for path, row in by_kind["subnet"].items()}
    require(vnet_props["addressSpace"]["addressPrefixes"] == ["10.240.35.0/27"]
            and {row["id"].lower() for row in vnet_props["subnets"]} == set(by_kind["subnet"])
            and {key: sub["properties"]["addressPrefix"] for key, sub in subnets.items()} == {
                "snet-runner": "10.240.35.0/28", "snet-private-endpoint": "10.240.35.16/28",
            } and all(sub["properties"]["defaultOutboundAccess"] is False
                      and sub["properties"]["privateEndpointNetworkPolicies"] == "Disabled"
                      and not sub["properties"].get("routeTable") for sub in subnets.values())
            and not vnet_props.get("virtualNetworkPeerings"), "Unexpected subnet or VNet isolation profile.")
    runner, private = subnets["snet-runner"], subnets["snet-private-endpoint"]
    nsg_id, nsg = gate.only(list(by_kind["nsg"].items()), "lab runner NSG")
    expected_nsg_targets = {nsg_id}
    if governance_nsgs:
        expected_nsg_targets.add(SUBNET_NSGS[runner["id"].lower()])
    nat_id, nat = gate.only(list(by_kind["nat"].items()), "lab NAT gateway")
    pip_id, pip = gate.only(list(by_kind["egress-ip"].items()), "NAT public IP")
    require(runner["properties"]["natGateway"]["id"].lower() == nat_id
            and not private["properties"].get("natGateway")
            and [ip["id"].lower() for ip in nat["properties"]["publicIpAddresses"]] == [pip_id]
            and not pip["properties"].get("ipConfiguration") and pip["sku"]["name"] == "Standard"
            and nat["sku"]["name"] == "Standard", "Public IP is not limited to NAT egress.")
    for link in by_kind["dns-link"].values():
        props = link["properties"]
        require(props["registrationEnabled"] is False and props["virtualNetworkLinkState"] == "Completed"
                and props["virtualNetwork"]["id"].lower() == vnet_id, "Unexpected Private DNS VNet link.")
    nics, disks = set(), set()
    for tenant in ("bootstrap", "a", "b"):
        vm_id = f"{gate.GROUP_ID}/providers/microsoft.compute/virtualmachines/vm-{gate.ENVIRONMENT}-{tenant}"
        vm = by_kind["vm"][vm_id]
        names = {"bootstrap"} if tenant == "bootstrap" else {f"{role}-{tenant}" for role in gate.ROLES}
        attached = vm["identity"]
        conf = vm["properties"]
        nic_id = gate.only(conf["networkProfile"]["networkInterfaces"], "VM NIC")["id"].lower()
        disk_id = conf["storageProfile"]["osDisk"]["managedDisk"]["id"].lower()
        disk = by_kind["disk"][disk_id]
        nic = by_kind["vm-nic"][nic_id]["properties"]
        ip_config = gate.only(nic["ipConfigurations"], "VM IPv4 configuration")["properties"]
        launch = conf["securityProfile"]
        nsg_targets = {row["networkSecurityGroup"]["id"].lower() for row in (nic, runner["properties"])
                       if row.get("networkSecurityGroup")}
        require(attached["type"] == "UserAssigned"
                and {key.lower() for key in attached["userAssignedIdentities"]}
                == {IDENTITY_PREFIX + key for key in names} and not ip_config.get("publicIPAddress")
                and ip_config["subnet"]["id"].lower() == runner["id"].lower()
                and nsg_targets == expected_nsg_targets
                and conf["hardwareProfile"]["vmSize"] == "Standard_D2as_v5"
                and {key: conf["storageProfile"]["imageReference"][key]
                     for key in ("publisher", "offer", "sku", "version")} == {
                         "publisher": "Canonical", "offer": "ubuntu-24_04-lts",
                         "sku": "server", "version": "24.04.202611170",
                     }
                and conf["osProfile"]["linuxConfiguration"]["disablePasswordAuthentication"] is True
                and disk["sku"]["name"] == "StandardSSD_LRS" and disk["properties"]["diskSizeGB"] == 32
                and disk["managedBy"].lower() == vm_id and not conf["storageProfile"]["dataDisks"]
                and launch["securityType"] == "TrustedLaunch"
                and launch["uefiSettings"]["secureBootEnabled"] is True
                and launch["uefiSettings"]["vTpmEnabled"] is True,
                "VM identity, sizing, network or boot isolation does not match the approved profile.")
        nics.add(nic_id)
        disks.add(disk_id)
    require(len(nics) == len(disks) == 3 and nics == set(by_kind["vm-nic"]) and disks == set(by_kind["disk"]),
            "VM NIC or disk inventory does not match three runners.")
    cluster = gate.only(list(by_kind["cluster"].values()), "HorizonDB cluster")
    db = cluster["properties"]
    pool_id, pool = gate.only(list(by_kind["pool"].items()), "HorizonDB writer pool")
    admin, admin_row = gate.only(list(by_kind["db-admin"].items()), "HorizonDB administrator")
    require(db["network"]["publicAccess"] == "Disabled" and db["postgreSqlVersion"] == "17"
            and db["backup"]["geoRedundancy"] == "Disabled"
            and db["readWritePool"]["designatedPoolResourceId"].lower() == pool_id
            and pool["properties"]["nodeCount"] == 1
            and pool["properties"]["highAvailability"]["mode"] == "Disabled"
            and {key: pool["properties"]["computeModel"][key] for key in
                 ("type", "computeProcessor", "computeGeneration", "vCores")} ==
                {"type": "Provisioned", "computeProcessor": "Intel", "computeGeneration": 1, "vCores": 2}
            and all(next(iter(by_kind[kind].values()))["properties"]["state"] == state
                    for kind, state in (("db-entra", "Enabled"), ("db-password", "Disabled")))
            and last(admin) == admin_row["properties"]["objectId"].lower() == identities["bootstrap"]["principalId"],
            "HorizonDB writer profile, public access or authentication mismatch.")
    blob = gate.only(list(by_kind["storage"].values()), "storage account")
    require(blob["properties"]["publicNetworkAccess"] == "Disabled"
            and blob["properties"]["allowSharedKeyAccess"] is False
            and blob["properties"]["allowBlobPublicAccess"] is False
            and blob["properties"]["minimumTlsVersion"] == "TLS1_2"
            and blob["properties"]["supportsHttpsTrafficOnly"] is True
            and blob["properties"]["networkAcls"]["defaultAction"] == "Deny"
            and blob["properties"]["networkAcls"]["bypass"] == "None"
            and blob["sku"]["name"] == "Standard_LRS", "Blob network or authentication mismatch.")
    namespace = gate.only(list(by_kind["namespace"].values()), "Service Bus namespace")
    namespace_rules = gate.only(list(by_kind["bus-network-rules"].values()), "Service Bus network rules")["properties"]
    require(namespace["properties"]["publicNetworkAccess"] == namespace_rules["publicNetworkAccess"] == "Disabled"
            and namespace["properties"]["disableLocalAuth"] is True
            and namespace_rules["trustedServiceAccessEnabled"] is False
            and namespace["sku"]["name"] == "Premium" and namespace["sku"]["capacity"] == 1
            and namespace["properties"]["minimumTlsVersion"] == "1.2"
            and not namespace_rules.get("ipRules") and not namespace_rules.get("virtualNetworkRules"),
            "Service Bus network or authentication mismatch.")
    address = endpoints(by_kind, private)
    check_nsg(nsg, address["db"], private)
    bus_endpoint = namespace["properties"]["serviceBusEndpoint"]
    require(bus_endpoint.startswith("https://"), "Canonical Service Bus endpoint is not HTTPS.")
    bus = bus_endpoint.removeprefix("https://").removesuffix("/").removesuffix(":443")
    require(re.fullmatch(
        rf"{re.escape(last(namespace['id'].lower()))}\.(?:servicebus\.windows\.net|z[0-9]{{1,62}}\.servicebus\.azure\.net)",
        bus,
    ), "Invalid canonical Service Bus endpoint.")
    return identities, address, db.get("writerEndpoint"), bus


def dns_writer(records, name, ip, *expected_hosts):
    row = gate.only(records, "HorizonDB private writer A record")
    label = row["name"].lower()
    require(re.fullmatch(r"rw\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.japaneast", label)
            and [rr["ipv4Address"] for rr in row["aRecords"]] == [ip] and row["ttl"] > 0,
            "HorizonDB writer DNS does not match the approved private endpoint.")
    writer = f"{name}.{label}.horizondb.azure.com"
    require(all(host is None or host == writer for host in expected_hosts),
            "Canonical HorizonDB writer does not match the approved private DNS record.")
    return writer


def check_roles(by_kind, identities):
    approved = {
        (id_path, identities[f"{role}-{last(id_path)[-1]}"]["principalId"], definition)
        for kind, prefix in (("container", "blob"), ("queue", "bus"))
        for id_path in by_kind[kind]
        for role, definition in gate.BUILTIN_ROLES.items()
        if role.startswith(prefix + "-")
    }
    expected_ids = set(by_kind["blob-role"]) | set(by_kind["queue-role"])
    all_principals = {identity["principalId"] for identity in identities.values()}
    page = az("rest", "--method", "get", "--url",
              f"https://management.azure.com{gate.GROUP_ID}/providers/Microsoft.Authorization/"
              "roleAssignments?api-version=2022-04-01")
    require(not page.get("nextLink"), "Unexpected RBAC pagination; review the complete lab assignment scope.")
    actual, actual_ids = set(), set()
    for row in page["value"]:
        props = row["properties"]
        scope, path, principal = props["scope"].lower(), row["id"].lower(), props["principalId"].lower()
        if scope == gate.GROUP_ID or scope.startswith(gate.GROUP_ID + "/"):
            require(path in expected_ids and path not in actual_ids
                    and scope == path.split("/providers/microsoft.authorization/")[0]
                    and props["principalType"] == "ServicePrincipal" and not props.get("condition"),
                    "Unapproved or duplicate role assignment in the lab group.")
            actual_ids.add(path)
            actual.add((scope, principal, last(props["roleDefinitionId"].lower())))
        else:
            require((scope == f"/subscriptions/{gate.SUBSCRIPTION}"
                     or re.fullmatch(r"/providers/microsoft\.management/managementgroups/[^/]+", scope))
                    and principal not in all_principals, "Unexpected scope or inherited lab identity role.")
    require(len(approved) == 8 and actual == approved and actual_ids == expected_ids,
            "Role assignments do not match exact entities and UAMIs.")


def snapshot(args):
    before = gate.read_json(args.approved_full_preview)
    gate.verify_preview(before, "full", args.dns_zones)
    changes = before.get("properties", before)["changes"]
    expected = {row["resourceId"].lower() for row in changes} - {gate.GROUP_ID}
    expected |= {IDENTITY_PREFIX + key for key in gate.IDENTITIES}
    group = az("group", "show", "--name", gate.GROUP)
    tags = group["tags"]
    require(group["id"].lower() == gate.GROUP_ID and group["location"] == gate.REGION
            and group["properties"]["provisioningState"] == "Succeeded"
            and tags["azd-env-name"] == gate.ENVIRONMENT and tags["workload"] == "edi-horizondb"
            and tags["purpose"] == gate.PURPOSE and tags["owner"] == args.owner
            and tags["expiresAt"] == args.expiry, "The group does not match the approved lab tags.")
    inventory = {row["id"].lower() for row in az("resource", "list", "--resource-group", gate.GROUP)}
    allow_governance = args.allow_observed_governance
    paths, governance_nsgs, topic_id = snapshot_inventory(inventory, expected, allow_governance)
    with ThreadPoolExecutor(max_workers=5) as pool:
        paths = sorted(paths)
        by_kind = {name: {} for name in API}
        for path, resource in zip(paths, pool.map(get_resource, paths)):
            by_kind[gate.classify(path)][path] = resource
    auxiliary = {}
    if allow_governance:
        nsgs = {path: arm_get(path, API["nsg"]) for path in sorted(governance_nsgs)}
        attested = check_governance_nsgs(by_kind, nsgs, args.owner, args.expiry)
        if attested:
            auxiliary["subnetNsgs"] = attested
    identities, pe, arm_writer, bus = attestation(by_kind, governance_nsgs=bool(governance_nsgs))
    check_roles(by_kind, identities)
    if topic_id:
        storage_id = gate.only(list(by_kind["storage"]), "attested storage account")
        auxiliary["storageAntimalware"] = check_antimalware(
            topic_id, storage_id, arm_get(topic_id, EVENT_GRID_API),
            arm_get(storage_id + DEFENDER_SETTING, "2025-06-01"),
            arm_get(topic_id + "/eventsubscriptions", EVENT_GRID_API),
        )
    dns_records = {
        last(path): az("network", "private-dns", "record-set", "a", "list", "--resource-group",
                       gate.GROUP, "--zone-name", last(path))
        for path in by_kind["zone"]
    }
    writer = dns_writer(dns_records["privatelink.horizondb.azure.com"], last(next(iter(by_kind["cluster"]))),
                        pe["db"], arm_writer, args.writer)
    projection = state_projection({"group": group, "resources": by_kind, "privateDnsRecords": dns_records})
    if auxiliary:
        projection["observedGovernance"] = auxiliary
    for records in projection["privateDnsRecords"].values():
        records.sort(key=lambda item: item["id"].lower())
    report = {"configurationSha256": gate.digest(projection), "inventoryCount": len(inventory),
              "privateEndpoints": len(pe), "roleAssignments": 8}
    fingerprints = getattr(args, "fingerprints_out", None)
    if fingerprints is not None:
        try:
            write_fingerprints(fingerprints, projection, inventory, report)
        except OSError as error:
            raise gate.GateError("Could not write fingerprint evidence; use a new file in a private directory.") from error
    if args.config_dir:
        require(not Path(args.config_dir).exists(), "Use a new private guest configuration directory.")
        directory = Path(args.config_dir)
        directory.mkdir(mode=0o700)
        for tenant, other in (("a", "b"), ("b", "a")):
            config = {
                "tenant": tenant, "db_host": writer, "db_ip": pe["db"],
                "db_client_id": identities[f"db-{tenant}"]["clientId"],
                "storage_account": last(next(iter(by_kind["storage"]))), "blob_ip": pe["blob"],
                "raw_writer_client_id": identities[f"blob-writer-{tenant}"]["clientId"],
                "raw_reader_client_id": identities[f"blob-reader-{tenant}"]["clientId"],
                "bus_host": bus, "bus_ip": pe["bus"],
                "sender_client_id": identities[f"bus-sender-{tenant}"]["clientId"],
                "receiver_client_id": identities[f"bus-receiver-{tenant}"]["clientId"],
                "other_db_client_id": identities[f"db-{other}"]["clientId"],
            }
            with (directory / f"tenant-{tenant}.json").open("x", encoding="utf-8") as file:
                json.dump(config, file, sort_keys=True)
        with (directory / "bootstrap.json").open("x", encoding="utf-8") as file:
            json.dump({
                "writer": writer, "privateIp": pe["db"], "clientId": identities["bootstrap"]["clientId"],
                "tenantAObjectId": identities["db-a"]["principalId"], "tenantBObjectId": identities["db-b"]["principalId"],
            }, file, sort_keys=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("approved_full_preview", help="raw successful ARM preview for the original full stage")
    parser.add_argument("--owner", required=True, help="exact lab owner tag")
    parser.add_argument("--expiry", required=True, help="exact lab UTC expiry tag")
    parser.add_argument("--dns-zones", type=int, choices=(3, 4), default=3)
    parser.add_argument("--writer", help="optional canonical writer FQDN from HorizonDB Overview to cross-check DNS")
    parser.add_argument("--config-dir", help="optional new directory for VM input JSON (public identifiers only)")
    parser.add_argument("--fingerprints-out", type=Path,
                        help="optional new private file for per-resource and per-field comparison hashes")
    parser.add_argument("--allow-observed-governance", action="store_true",
                        help="attest only the observed lab subnet NSG pair and/or storage antimalware system topic")
    args = parser.parse_args()
    try:
        require(datetime.strptime(args.expiry, "%Y-%m-%dT%H:%M:%SZ").strftime("%Y-%m-%dT%H:%M:%SZ") == args.expiry,
                "Use the exact original UTC expiry tag.")
        os.umask(0o077)
        os.environ.update(AZURE_CORE_COLLECT_TELEMETRY="no", AZURE_CORE_ENABLE_LOG_FILE="no",
                          AZURE_EXTENSION_USE_DYNAMIC_INSTALL="no")
        print(json.dumps(snapshot(args), sort_keys=True))
    except gate.GateError as error:
        print(f"P2 E2E ARM snapshot: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.TimeoutExpired):
        print("P2 E2E ARM snapshot: invalid scope, Azure response or local file.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
