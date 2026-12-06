#!/usr/bin/env python3
"""Collect ARM-only evidence for an empty Stamp's Storage and Service Bus controls."""

import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
import re
import subprocess
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


ARM = "https://management.azure.com"
GUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
STORAGE_API = "2025-01-01"
BUS_API = "2024-01-01"
NETWORK_API = "2025-05-01"
DNS_API = "2024-06-01"
SERVICE_BUS_ZONES = ("privatelink.servicebus.windows.net", "privatelink.servicebus.azure.net")


class PrivateDnsMismatchError(ValueError):
    def __init__(self, message, diagnostics):
        super().__init__(message)
        self.diagnostics = diagnostics


def require(condition, message):
    if not condition:
        raise ValueError(message)


def select(model, *keys):
    return {key: model.get(key) for key in keys}


def azure_cli(*args):
    result = subprocess.run(
        ["az", *args, "--output", "json", "--only-show-errors"], capture_output=True, check=True,
        timeout=30, env=os.environ | {
            "AZURE_CORE_COLLECT_TELEMETRY": "no", "AZURE_CORE_ENABLE_LOG_FILE": "no",
            "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no",
        },
    )
    return json.loads(result.stdout)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def arm_reader(subscription, tenant):
    context = azure_cli("account", "show", "--query", "{subscription:id,tenant:tenantId,cloud:environmentName}")
    expected = {"subscription": subscription, "tenant": tenant}
    require(context == expected | {"cloud": "AzureCloud"}, "pinned Azure CLI context does not match")
    auth = azure_cli("account", "get-access-token", "--subscription", subscription, "--resource-type", "arm",
                     "--query", "{subscription:subscription,tenant:tenant,token:accessToken}")
    require(isinstance(auth, dict) and select(auth, *expected) == expected
            and isinstance(auth.get("token"), str) and re.fullmatch(r"[A-Za-z0-9._~-]+", auth["token"]),
            "ARM token or subscription/tenant did not match")
    opener = build_opener(NoRedirect)

    def read(path, version, *, at_scope=False, allow_not_found=False):
        query = {"api-version": version}
        if at_scope:
            query["$filter"] = "atScope()"
        request = Request(f"{ARM}{path}?{urlencode(query)}", method="GET",
                          headers={"Authorization": f"Bearer {auth['token']}"})
        try:
            with opener.open(request, timeout=20) as response:
                body = json.load(response)
        except HTTPError as error:
            if error.code == 404 and allow_not_found:
                return None
            raise ValueError(f"{path}: ARM HTTP {error.code}") from None
        except (URLError, TimeoutError):
            raise ValueError(f"{path}: ARM connection failed or timed out") from None
        except ValueError:
            raise ValueError(f"{path}: invalid ARM JSON") from None
        require(isinstance(body, dict) and "error" not in body, f"{path}: invalid ARM response")
        return body

    return read


def properties(model, expected_id):
    require(isinstance(model, dict) and isinstance(model.get("id"), str)
            and model["id"].lower() == expected_id.lower() and isinstance(model.get("properties"), dict),
            f"{expected_id}: mismatched ARM resource or missing properties")
    return model["properties"]


def collection(read, path, version, *, at_scope=False):
    model = read(path, version, at_scope=at_scope)
    rows = model.get("value")
    require(model.get("nextLink") in (None, "") and isinstance(rows, list),
            f"{path}: incomplete ARM collection")
    ids = set()
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("id"), str)
                and row["id"].lower() not in ids and isinstance(row.get("properties"), dict),
                f"{path}: invalid or duplicate collection entry")
        key = row["id"].lower()
        if not at_scope:
            prefix = path.lower() + "/"
            require(key.startswith(prefix) and key[len(prefix):] and "/" not in key[len(prefix):],
                    f"{path}: ARM entry from a different scope")
        ids.add(key)
    return sorted(rows, key=lambda row: row["id"].lower())


def tagged_resource(read, resource_id, version, args):
    resource = read(resource_id, version)
    props = properties(resource, resource_id)
    require(resource.get("location") == args.location and isinstance(resource.get("tags"), dict)
            and select(resource["tags"], "stamp", "tenancy") ==
            {"stamp": args.stamp, "tenancy": "database_per_tenant"}
            and props.get("provisioningState") == "Succeeded",
            f"{resource_id}: wrong Stamp, region, or provisioning state")
    return resource


def role_evidence(read, scopes):
    by_id = {}
    for scope in scopes:
        for row in collection(read, f"{scope}/providers/Microsoft.Authorization/roleAssignments",
                              "2022-04-01", at_scope=True):
            role = select(row["properties"], "scope", "principalId", "principalType", "roleDefinitionId",
                          "condition", "conditionVersion")
            assigned_at = role["scope"]
            require(isinstance(assigned_at, str) and assigned_at.startswith("/") and isinstance(role["principalId"], str)
                    and isinstance(role["roleDefinitionId"], str),
                    f"{scope}: role assignment missing an ID, principal, definition, or correct scope")
            source_scope = assigned_at.rstrip("/").lower()
            require(scope.lower() == source_scope or scope.lower().startswith(source_scope + "/")
                    or re.fullmatch(r"/providers/microsoft\.management/managementgroups/[-a-z0-9_.()]+", source_scope),
                    f"{scope}: unexpected role assignment scope")
            key = row["id"].lower()
            require(key.startswith(f"{source_scope}/providers/microsoft.authorization/roleassignments/"),
                    f"{scope}: role assignment ID did not match its scope")
            entry = {"id": key, **role}
            require(key not in by_id or by_id[key] == entry, f"{scope}: role assignment changed during readback")
            by_id[key] = entry
    return [by_id[key] for key in sorted(by_id)]


def diagnostic_evidence(read, scope):
    path = f"{scope}/providers/Microsoft.Insights/diagnosticSettings"
    return [
        {"id": row["id"], **select(row["properties"], "workspaceId", "storageAccountId",
                                  "eventHubAuthorizationRuleId", "eventHubName", "marketplacePartnerId",
                                  "serviceBusRuleId", "logAnalyticsDestinationType", "logs", "metrics")}
        for row in collection(read, path, "2021-05-01-preview")
    ]


def service_bus_required_zones(read, bus):
    path = f"{bus}/privateLinkResources"
    model = read(path, BUS_API)
    rows = model.get("value") if isinstance(model, dict) else None
    require(isinstance(model, dict) and model.get("nextLink") in (None, "")
            and isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict),
            f"{path}: invalid Service Bus privateLinkResources response")
    row = rows[0]
    row_id = row.get("id")
    props = row.get("properties")
    expected_id = f"{path}/namespace".lower()
    require(isinstance(row_id, str) and ("/" + row_id.lstrip("/")).lower() == expected_id
            and isinstance(props, dict) and props.get("groupId") == "namespace"
            and props.get("requiredMembers") == ["namespace"],
            f"{path}: unexpected Service Bus privateLinkResources target")
    zones = props.get("requiredZoneNames")
    require(isinstance(zones, list) and 1 <= len(zones) <= len(SERVICE_BUS_ZONES)
            and len(set(zones)) == len(zones)
            and all(isinstance(zone, str) and zone in SERVICE_BUS_ZONES for zone in zones)
            and "privatelink.servicebus.windows.net" in zones,
            f"{path}: invalid Service Bus requiredZoneNames")
    return list(zones)


def private_dns_readback(read, args, *, stamp_slot):
    require(isinstance(stamp_slot, int) and not isinstance(stamp_slot, bool) and 1 <= stamp_slot <= 255,
            "expected a Stamp VNet slot in 1..255")
    group = f"/subscriptions/{args.subscription}/resourceGroups/rg-edi-horizondb-database-per-tenant-{args.stamp}"
    cluster_name = f"azhddbt{args.suffix}"
    cluster = f"{group}/providers/Microsoft.HorizonDb/clusters/{cluster_name}"
    storage = f"{group}/providers/Microsoft.Storage/storageAccounts/edidbt{args.suffix}"
    bus = f"{group}/providers/Microsoft.ServiceBus/namespaces/edi-dbt-{args.suffix}"
    vnet = f"{group}/providers/Microsoft.Network/virtualNetworks/vnet-{args.suffix}"
    endpoint_subnet = f"{vnet}/subnets/snet-endpoints"
    subnet_network = ipaddress.ip_network(f"10.241.{stamp_slot}.0/28")

    required_bus_zones = service_bus_required_zones(read, bus)
    endpoints_spec = (
        ("sql", cluster, cluster_name, ("privatelink.horizondb.azure.com",)),
        ("blob", storage, "blob", ("privatelink.blob.core.windows.net",)),
        ("bus", bus, "namespace", SERVICE_BUS_ZONES),
    )
    seen_nics = set()
    seen_ips = set()
    zone_reports = []

    for label, target, group_id, expected_zones in endpoints_spec:
        pe_id = f"{group}/providers/Microsoft.Network/privateEndpoints/pe-{args.suffix}-{label}"
        pe = properties(read(pe_id, NETWORK_API), pe_id)
        links = pe.get("privateLinkServiceConnections")
        subnet_id = (pe.get("subnet") or {}).get("id") if isinstance(pe.get("subnet"), dict) else None
        conn = (links[0].get("properties")
                if isinstance(links, list) and len(links) == 1 and isinstance(links[0], dict) else None) or {}
        conn_state = (conn.get("privateLinkServiceConnectionState") or {}).get("status")
        group_ids = conn.get("groupIds")
        require(pe.get("provisioningState", "Succeeded") == "Succeeded"
                and isinstance(links, list) and len(links) == 1
                and isinstance(subnet_id, str) and subnet_id.lower() == endpoint_subnet.lower()
                and isinstance(conn.get("privateLinkServiceId"), str)
                and conn["privateLinkServiceId"].lower() == target.lower()
                and group_ids in (None, [group_id])
                and conn_state == "Approved"
                and not pe.get("manualPrivateLinkServiceConnections"),
                "PE connection mismatch")

        nics = pe.get("networkInterfaces")
        nic_id = nics[0].get("id") if isinstance(nics, list) and len(nics) == 1 and isinstance(nics[0], dict) else None
        require(isinstance(nic_id, str)
                and nic_id.lower().startswith(group.lower() + "/providers/microsoft.network/networkinterfaces/")
                and nic_id.lower() not in seen_nics,
                "PE NIC mismatch")
        seen_nics.add(nic_id.lower())
        nic = properties(read(nic_id, NETWORK_API), nic_id)
        ips = {
            cfg["properties"]["privateIPAddress"]
            for cfg in nic.get("ipConfigurations") or []
            if isinstance(cfg, dict) and isinstance(cfg.get("properties"), dict)
            and isinstance(cfg["properties"].get("privateIPAddress"), str)
        }
        try:
            in_subnet = bool(ips) and all(ipaddress.ip_address(ip) in subnet_network for ip in ips)
        except ValueError:
            in_subnet = False
        require(in_subnet and ips.isdisjoint(seen_ips), "PE IP is outside the endpoint subnet")
        seen_ips.update(ips)

        zg_id = f"{pe_id}/privateDnsZoneGroups/default"
        zg = properties(read(zg_id, NETWORK_API), zg_id)
        configs = zg.get("privateDnsZoneConfigs")
        require(zg.get("provisioningState", "Succeeded") == "Succeeded"
                and isinstance(configs, list) and len(configs) == len(expected_zones),
                "PE zone group mismatch")
        zone_prefix = f"{group}/providers/Microsoft.Network/privateDnsZones/".lower()
        configured_zones = set()
        for cfg in configs:
            zid = ((cfg.get("properties") or {}).get("privateDnsZoneId")
                   if isinstance(cfg, dict) and isinstance(cfg.get("properties"), dict) else None)
            require(isinstance(zid, str) and zid.lower().startswith(zone_prefix), "PE zone group mismatch")
            configured_zones.add(zid[len(zone_prefix):])
        require(configured_zones == set(expected_zones), "PE zone group mismatch")

        for zone in expected_zones:
            zid = f"{group}/providers/Microsoft.Network/privateDnsZones/{zone}"
            link_id = f"{zid}/virtualNetworkLinks/link-{args.suffix}"
            link = properties(read(link_id, DNS_API), link_id)
            records = read(f"{zid}/A", DNS_API)
            require(isinstance(records, dict) and isinstance(records.get("value"), list),
                    f"{zid}/A: invalid Private DNS A record collection")

            failed = []
            vnet_id = (link.get("virtualNetwork") or {}).get("id") if isinstance(link.get("virtualNetwork"), dict) else None
            vnet_matched = isinstance(vnet_id, str) and vnet_id.lower() == vnet.lower()
            if not vnet_matched:
                failed.append("vnet_link_target_mismatch")

            link_prov = link.get("provisioningState", "Succeeded")
            link_state = link.get("virtualNetworkLinkState", "Completed")
            if link_prov != "Succeeded" or link_state != "Completed":
                failed.append("vnet_link_not_completed")

            registration_enabled = link.get("registrationEnabled")
            if registration_enabled is not False:
                failed.append("auto_registration_enabled")

            next_link = bool(records.get("nextLink"))
            if next_link:
                failed.append("a_records_paginated")

            addrs = set()
            malformed = False
            for row in records["value"]:
                a_records = ((row.get("properties") or {}).get("aRecords")
                             if isinstance(row, dict) and isinstance(row.get("properties"), dict) else None)
                if not isinstance(a_records, list) or not a_records:
                    malformed = True
                    continue
                for entry in a_records:
                    addr = entry.get("ipv4Address") if isinstance(entry, dict) else None
                    if not isinstance(addr, str):
                        malformed = True
                        continue
                    try:
                        if not isinstance(ipaddress.ip_address(addr), ipaddress.IPv4Address):
                            malformed = True
                            continue
                    except ValueError:
                        malformed = True
                        continue
                    addrs.add(addr)
            if malformed:
                failed.append("invalid_a_record_entry")

            a_records_expected = (zone in required_bus_zones) if label == "bus" else True
            if a_records_expected:
                if not records["value"] or not addrs:
                    failed.append("missing_expected_a_records")
                elif not (addrs <= ips):
                    failed.append("a_record_ip_mismatch")
                a_records_match_endpoint = (
                    bool(records["value"]) and bool(addrs) and not malformed and addrs <= ips
                )
            else:
                if records["value"] or addrs:
                    failed.append("unexpected_a_records_for_unrequired_zone")
                    if addrs and not (addrs <= ips):
                        failed.append("a_record_ip_mismatch")
                a_records_match_endpoint = not records["value"] and not addrs and not malformed

            zone_reports.append({
                "zone": zone,
                "endpoint": f"pe-{args.suffix}-{label}",
                "endpointIps": sorted(ips),
                "vnetMatched": vnet_matched,
                "linkProvisioningState": link_prov,
                "linkState": link_state,
                "registrationEnabled": registration_enabled,
                "aRecordsNextLink": next_link,
                "aRecordsExpected": a_records_expected,
                "aRecordSetCount": len(records["value"]),
                "aRecordIps": sorted(addrs),
                "aRecordIpsMatchEndpoint": a_records_match_endpoint,
                "failedConditions": failed,
            })

    diagnostics = {
        "serviceBusRequiredZones": required_bus_zones,
        "zones": zone_reports,
    }
    failures = [
        f"{entry['zone']} [{', '.join(entry['failedConditions'])}]"
        for entry in zone_reports if entry["failedConditions"]
    ]
    if failures:
        raise PrivateDnsMismatchError(
            f"Private DNS link or records mismatched: {'; '.join(failures)}",
            diagnostics,
        )
    return diagnostics


def snapshot(read, args, now):
    group = f"/subscriptions/{args.subscription}/resourceGroups/rg-edi-horizondb-database-per-tenant-{args.stamp}"
    storage = f"{group}/providers/Microsoft.Storage/storageAccounts/edidbt{args.suffix}"
    blob = f"{storage}/blobServices/default"
    bus = f"{group}/providers/Microsoft.ServiceBus/namespaces/edi-dbt-{args.suffix}"
    tagged_resource(read, group, "2024-03-01", args)
    account = tagged_resource(read, storage, STORAGE_API, args)
    props = account["properties"]
    require(account.get("kind") == "StorageV2" and isinstance(account.get("sku"), dict)
            and account["sku"].get("name") == args.blob_sku and isinstance(props.get("networkAcls"), dict),
            "Storage SKU, kind or ACL readback did not match")
    created = props.get("creationTime")
    require(isinstance(created, str), "Storage creationTime is missing")
    creation_time = datetime.fromisoformat(created[:-1] + "+00:00" if created.endswith("Z") else created)
    require(creation_time.tzinfo is not None and creation_time <= now, "invalid Storage creationTime")
    require(not args.final or now - creation_time >= timedelta(hours=24),
            "final observation starts at least 24 hours after Storage creation")

    setting = f"{storage}/providers/Microsoft.Security/defenderForStorageSettings/current"
    model = read(setting, "2026-09-01", allow_not_found=not args.final)
    defender = {"status": "not_found_at_snapshot"} if model is None else {
        "status": "observed", **select(properties(model, setting), "isEnabled", "managedBy",
                                      "overrideSubscriptionLevelSettings", "malwareScanning",
                                      "sensitiveDataDiscovery"),
    }
    namespace = tagged_resource(read, bus, BUS_API, args)
    rules = f"{bus}/networkRuleSets/default"
    topics = collection(read, f"{group}/providers/Microsoft.EventGrid/systemTopics", "2025-02-15")
    result = {
        "observedAt": now.isoformat(),
        "storage": {
            "id": storage, "creationTime": created, "sku": args.blob_sku,
            **select(props, "publicNetworkAccess", "allowSharedKeyAccess", "allowBlobPublicAccess"),
            "networkAcls": props["networkAcls"],
            "defender": defender,
            "systemTopicsInStampRg": [
                {"id": row["id"], **select(row["properties"], "source", "topicType", "provisioningState")}
                for row in topics
            ],
            "roleAssignments": role_evidence(read, [storage, blob] + [
                f"{blob}/containers/{prefix}-{slot}" for prefix in ("raw", "archive") for slot in ("a", "b")
            ]),
            "diagnostics": diagnostic_evidence(read, storage),
            "blobServiceDiagnostics": diagnostic_evidence(read, blob),
        },
        "serviceBus": {
            "id": bus, **select(namespace["properties"], "publicNetworkAccess", "disableLocalAuth"),
            "networkRules": select(properties(read(rules, BUS_API), rules), "publicNetworkAccess", "defaultAction",
                                   "trustedServiceAccessEnabled", "ipRules", "virtualNetworkRules"),
            "diagnostics": diagnostic_evidence(read, bus),
        },
    }
    stamp_slot = getattr(args, "stamp_slot", None)
    if stamp_slot is not None:
        result["privateDns"] = private_dns_readback(read, args, stamp_slot=stamp_slot)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("subscription", "tenant-id", "stamp", "suffix", "location"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--blob-sku", required=True, choices=["Standard_LRS", "Standard_ZRS",
                                                             "Standard_GZRS", "Standard_RAGZRS"])
    parser.add_argument("--stamp-slot", type=int, default=None,
                        help="optional Stamp VNet slot (1..255) to verify and record the 3 Private Endpoints and 4 Private DNS zones")
    parser.add_argument("--final", action="store_true", help="require the 24-hour window and readable Defender settings")
    args = parser.parse_args()
    try:
        require(re.fullmatch(GUID, args.subscription) and re.fullmatch(GUID, args.tenant_id)
                and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,28}[a-z0-9]", args.stamp)
                and re.fullmatch(r"[a-z0-9]{13}", args.suffix) and re.fullmatch(r"[a-z0-9]+", args.location),
                "expected the pinned subscription, tenant, Stamp, resource suffix and region")
        read = arm_reader(args.subscription, args.tenant_id)
        print(json.dumps(snapshot(read, args, datetime.now(timezone.utc)), indent=2, sort_keys=True))
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        parser.exit(1, "Stamp readback failed: Azure CLI context/token retrieval failed\n")
    except ValueError as error:
        parser.exit(1, f"Stamp readback failed: {error}\n")


if __name__ == "__main__":
    main()
