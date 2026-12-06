#!/usr/bin/env python3
"""Verify the approved brokerless notice storage profile without Azure writes."""

from datetime import datetime, timezone
import hashlib
from ipaddress import IPv4Network
import json
import os
import re
import sys

from check_blob_access import parse_access_pins, verify_blob_access
from check_namespace import (
    DIAGNOSTICS, DNS_API, NETWORK_API, UTC_SECONDS, UUID, CheckFailed, arm_get, arm_id, az_read, child, fields,
    identity_uuid, require, single_object, unique_fields, verify_private_dns_record, verify_private_endpoint_nic,
)


ENVIRONMENT = "edi-horizondb-p3-notice-feed"
RESOURCE_GROUP = f"rg-{ENVIRONMENT}"
ACCOUNT_ID = re.compile(
    rf"(/subscriptions/({UUID})/resourceGroups/{RESOURCE_GROUP})"
    r"/providers/Microsoft\.Storage/storageAccounts/(stp3notice[a-z0-9]{13})"
)
DIAGNOSTIC_NAME = re.compile(r"[a-zA-Z0-9_.-]{1,260}")
ACTIVITY_WORKSPACE_ID = re.compile(
    rf"/subscriptions/({UUID})/resourceGroups/[-a-z0-9._()]{{0,89}}[-a-z0-9_()]"
    r"/providers/Microsoft\.OperationalInsights/workspaces/[a-z0-9][a-z0-9-]{2,61}[a-z0-9]",
    re.IGNORECASE | re.ASCII,
)
LOG_TABLE_NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*")
SHA256 = re.compile(r"[0-9a-f]{64}")
CONTAINER = "p3-audit-notices"
ZONE = "privatelink.blob.core.windows.net"
ENDPOINT_RANGE = IPv4Network("10.76.16.0/27")
STORAGE_API = "2025-01-01"
DIAGNOSTICS_API = "2021-05-01-preview"
DEFENDER_API = "2026-09-01"
DEFENDER_TYPE = "Microsoft.Security/defenderForStorageSettings"
GROUP_API = "2024-03-01"
LOG_ANALYTICS_API = "2025-07-01"


def parse_expiry(expiry_text):
    require(UTC_SECONDS.fullmatch(expiry_text), "invalid_notice_expiry")
    try:
        return datetime.strptime(expiry_text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise CheckFailed("invalid_notice_expiry") from None


def parse_notice_scope(account_id, expiry_text):
    match = ACCOUNT_ID.fullmatch(account_id)
    require(match is not None, "invalid_notice_storage_id")
    group, subscription, name = match.groups()
    require(identity_uuid(subscription), "invalid_notice_storage_id")
    return group, subscription, name, parse_expiry(expiry_text)


def notice_tags(owner, expiry_text):
    require(1 <= len(owner) <= 64 and owner.isprintable() and owner.strip() == owner, "invalid_notice_owner")
    return {"azd-env-name": ENVIRONMENT, "purpose": "p3-audit-notices", "owner": owner, "expiresAt": expiry_text}


def inventory(model, reason):
    rows = model.get("value")
    require(type(rows) is list and model.get("nextLink") is None, reason)
    return rows


def canonical_digest(value, reason):
    try:
        canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (ValueError, RecursionError):
        raise CheckFailed(reason) from None
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def diagnostic_digest(scope, model, reason):
    rows = inventory(model, reason)
    by_id = {}
    for row in rows:
        require(type(row) is dict, reason)
        name, resource_id = row.get("name"), row.get("id")
        require(type(name) is str and DIAGNOSTIC_NAME.fullmatch(name)
                and arm_id(resource_id, f"{scope}{DIAGNOSTICS}/{name}")
                and type(row.get("properties")) is dict
                and resource_id.lower() not in by_id, reason)
        by_id[resource_id.lower()] = row
    return canonical_digest([by_id[key] for key in sorted(by_id)], reason)


def verify_diagnostics(get, scope, pin, resource):
    diagnostics = get(scope + DIAGNOSTICS, DIAGNOSTICS_API, f"notice_{resource}_diagnostics_read_failed")
    mismatch = f"notice_{resource}_diagnostics_mismatch"
    require(diagnostic_digest(scope, diagnostics, mismatch) == pin, mismatch)


def activity_workspace_subscription(workspace_id):
    match = ACTIVITY_WORKSPACE_ID.fullmatch(workspace_id) if type(workspace_id) is str else None
    require(match is not None and identity_uuid(match[1].lower()), "invalid_notice_activity_workspace_id")
    return match[1].lower()


def inspect_activity_route(subscription, path):
    require(identity_uuid(subscription), "invalid_notice_activity_source_subscription")
    reason = "notice_activity_diagnostics_incomplete"
    limit = 64 * 1024
    try:
        with open(path, "rb") as stream:
            raw = stream.read(limit + 1)
        require(len(raw) <= limit, reason)
        model = json.loads(raw, object_pairs_hook=unique_fields)
    except CheckFailed:
        raise
    except (OSError, ValueError, RecursionError):
        raise CheckFailed(reason) from None
    require(type(model) is dict and "error" not in model, reason)
    digest = diagnostic_digest(f"/subscriptions/{subscription}", model, reason)

    reason = "notice_activity_route_mismatch"
    require(len(model["value"]) == 1, reason)
    row = model["value"][0]
    props = row["properties"]
    require(all(key in ("workspaceId", "logs") or value is None for key, value in props.items()), reason)
    workspace_id = props.get("workspaceId")
    activity_workspace_subscription(workspace_id)
    logs = props.get("logs")
    require(type(logs) is list, reason)
    seen = set()
    categories = []
    for log in logs:
        require(type(log) is dict, reason)
        category, enabled = log.get("category"), log.get("enabled")
        require(type(category) is str and category.isascii() and category.isalnum()
                and category.lower() not in seen and type(enabled) is bool
                and log.get("categoryGroup") is None, reason)
        seen.add(category.lower())
        if enabled:
            categories.append(category)
    require(categories, reason)
    return {"status": "source_route_observed", "sourceSubscriptionId": subscription,
            "diagnosticSettingId": row["id"], "workspaceId": workspace_id, "enabledCategories": sorted(categories),
            "sourceSha256": hashlib.sha256(raw).hexdigest(), "candidateDiagnosticsSha256": digest}


def check_activity_workspace(workspace_id):
    subscription = activity_workspace_subscription(workspace_id)
    workspace = arm_get(subscription, workspace_id, LOG_ANALYTICS_API, "notice_activity_workspace_read_failed")
    require(arm_id(workspace.get("id"), workspace_id) and fields(workspace, location="japaneast")
            and fields(child(workspace, "properties"), provisioningState="Succeeded"),
            "notice_activity_workspace_mismatch")
    table_id = f"{workspace_id}/tables/AzureActivity"
    table = arm_get(subscription, table_id, LOG_ANALYTICS_API, "notice_activity_table_read_failed")
    require(arm_id(table.get("id"), table_id)
            and fields(child(table, "properties"), retentionInDays=30, totalRetentionInDays=30),
            "notice_activity_retention_mismatch")

    exports = arm_get(subscription, f"{workspace_id}/dataExports", LOG_ANALYTICS_API,
                      "notice_activity_exports_read_failed")
    reason = "notice_activity_exports_incomplete"
    for row in inventory(exports, reason):
        props = child(row, "properties")
        enabled, tables = props.get("enable"), props.get("tableNames")
        require(type(enabled) is bool and type(tables) is list and tables
                and all(type(name) is str and LOG_TABLE_NAME.fullmatch(name) for name in tables), reason)
        require(not enabled or all(name.lower() != "azureactivity" for name in tables), "notice_activity_onward_export")
    return {"status": "workspace_arm_verified", "workspaceId": workspace_id, "location": "japaneast",
            "analyticsRetentionDays": 30, "totalRetentionDays": 30, "activeAzureActivityWorkspaceExports": 0}


def verify_defender(get, account_id, approved_digest, approved_scan_diagnostics):
    scope = f"{account_id}/providers/{DEFENDER_TYPE}/current"
    settings = get(scope, DEFENDER_API, "notice_defender_read_failed")
    props = child(settings, "properties")
    malware = child(props, "malwareScanning")
    discovery = child(props, "sensitiveDataDiscovery")
    on_upload = child(malware, "onUpload")
    reason = "notice_defender_settings_mismatch"
    require(arm_id(settings.get("id"), scope) and arm_id(settings.get("type"), DEFENDER_TYPE)
            and fields(settings, name="current") and type(props.get("isEnabled")) is bool
            and type(props.get("overrideSubscriptionLevelSettings")) is bool, reason)
    if props["isEnabled"]:
        require(type(on_upload.get("isEnabled")) is bool and type(discovery.get("isEnabled")) is bool, reason)
    require(malware.get("operationStatus") is None and discovery.get("operationStatus") is None,
            "notice_defender_enablement_incomplete")
    require(malware.get("automatedResponse", "None") == "None", "notice_defender_automatic_removal")
    require(malware.get("scanResultsEventGridTopicResourceId") is None, "notice_defender_public_result_route")
    configuration = {key: settings[key] for key in ("id", "type", "name", "properties")}
    require(canonical_digest(configuration, reason) == approved_digest, reason)
    verify_diagnostics(get, scope, approved_scan_diagnostics, "scan_results")


def verify_private_route(get, group, account, tags):
    net = group + "/providers/Microsoft.Network"
    vnet = f"{net}/virtualNetworks/vnet-{ENVIRONMENT}"
    subnet = vnet + "/subnets/snet-endpoints"
    endpoint_id = f"{net}/privateEndpoints/pe-{ENVIRONMENT}"
    zone = f"{net}/privateDnsZones/{ZONE}"
    link = f"{zone}/virtualNetworkLinks/link-{ENVIRONMENT}"
    zone_group = endpoint_id + "/privateDnsZoneGroups/default"

    connections = child(account, "properties").get("privateEndpointConnections")
    connection = child(single_object(connections), "properties")
    require(arm_id(child(connection, "privateEndpoint").get("id"), endpoint_id)
            and fields(connection, provisioningState="Succeeded")
            and fields(child(connection, "privateLinkServiceConnectionState"), status="Approved"),
            "notice_storage_private_connection_mismatch")

    endpoint = get(endpoint_id, NETWORK_API, "notice_storage_endpoint_read_failed")
    endpoint_props = child(endpoint, "properties")
    target = child(single_object(endpoint_props.get("privateLinkServiceConnections")), "properties")
    require(arm_id(endpoint.get("id"), endpoint_id) and fields(endpoint, location="japaneast", tags=tags)
            and fields(endpoint_props, provisioningState="Succeeded", ipVersionType="IPv4")
            and endpoint_props.get("manualPrivateLinkServiceConnections") in (None, [])
            and arm_id(child(endpoint_props, "subnet").get("id"), subnet)
            and arm_id(target.get("privateLinkServiceId"), account["id"])
            and fields(target, groupIds=["blob"])
            and fields(child(target, "privateLinkServiceConnectionState"), status="Approved"),
            "notice_storage_endpoint_mismatch")

    network = get(vnet, NETWORK_API, "notice_storage_vnet_read_failed")
    network_props = child(network, "properties")
    endpoint_subnet = single_object(network_props.get("subnets"))
    subnet_props = child(endpoint_subnet, "properties")
    dhcp = network_props.get("dhcpOptions")
    prefix = str(ENDPOINT_RANGE)
    require(arm_id(network.get("id"), vnet) and fields(network, location="japaneast", tags=tags)
            and fields(network_props, provisioningState="Succeeded", privateEndpointVNetPolicies="Disabled")
            and fields(child(network_props, "addressSpace"), addressPrefixes=[prefix])
            and network_props.get("virtualNetworkPeerings") in (None, [])
            and (dhcp is None or (type(dhcp) is dict and dhcp.get("dnsServers") in (None, [])))
            and arm_id(endpoint_subnet.get("id"), subnet)
            and fields(subnet_props, provisioningState="Succeeded", addressPrefix=prefix, defaultOutboundAccess=False,
                       privateEndpointNetworkPolicies="Disabled")
            and all(subnet_props.get(k) is None for k in ("natGateway", "networkSecurityGroup", "routeTable"))
            and all(subnet_props.get(k) in (None, []) for k in ("addressPrefixes", "delegations", "serviceEndpoints",
                                                               "serviceEndpointPolicies")),
            "notice_storage_vnet_mismatch")
    address = verify_private_endpoint_nic(get, net, endpoint_id, endpoint_props, subnet, ENDPOINT_RANGE)

    group_body = get(zone_group, NETWORK_API, "notice_storage_zone_group_read_failed")
    group_props = child(group_body, "properties")
    config = single_object(group_props.get("privateDnsZoneConfigs"))
    require(arm_id(group_body.get("id"), zone_group) and fields(group_props, provisioningState="Succeeded")
            and fields(config, name="blob") and arm_id(child(config, "properties").get("privateDnsZoneId"), zone),
            "notice_storage_zone_group_mismatch")
    zone_body = get(zone, DNS_API, "notice_storage_zone_read_failed")
    require(arm_id(zone_body.get("id"), zone) and fields(zone_body, location="global", tags=tags)
            and fields(child(zone_body, "properties"), provisioningState="Succeeded",
                       numberOfVirtualNetworkLinks=1, numberOfVirtualNetworkLinksWithRegistration=0),
            "notice_storage_zone_mismatch")
    link_body = get(link, DNS_API, "notice_storage_zone_link_read_failed")
    link_props = child(link_body, "properties")
    require(arm_id(link_body.get("id"), link) and fields(link_body, location="global", tags=tags)
            and fields(link_props, provisioningState="Succeeded", virtualNetworkLinkState="Completed",
                       registrationEnabled=False, resolutionPolicy="Default")
            and arm_id(child(link_props, "virtualNetwork").get("id"), vnet), "notice_storage_zone_link_mismatch")
    verify_private_dns_record(get, f"{zone}/A/{account['name']}", address)
    return address


def check(account_id, owner, expiry_text, account_digest, blob_digest, defender_digest, scan_digest, clock, *,
          access_pins=None, require_unassigned=False):
    group, subscription, name, expiry = parse_notice_scope(account_id, expiry_text)
    tags = notice_tags(owner, expiry_text)
    require(all(SHA256.fullmatch(pin) for pin in (account_digest, blob_digest, scan_digest)),
            "invalid_notice_diagnostic_pin")
    require(SHA256.fullmatch(defender_digest), "invalid_notice_defender_pin")
    approved_access = None if access_pins is None else parse_access_pins(access_pins)
    require(not require_unassigned or approved_access is not None, "invalid_notice_blob_access_pins")

    def get(resource_id, version, reason, *, at_scope=False):
        require(clock() < expiry, "notice_scope_expired")
        return arm_get(subscription, resource_id, version, reason, at_scope=at_scope)

    account = get(account_id, STORAGE_API, "notice_storage_read_failed")
    props = child(account, "properties")
    host = f"{name}.blob.core.windows.net"
    require(arm_id(account.get("id"), account_id)
            and fields(account, name=name, location="japaneast", kind="StorageV2", tags=tags)
            and fields(account.get("sku"), name="Standard_ZRS")
            and fields(props, provisioningState="Succeeded", primaryLocation="japaneast", accessTier="Hot",
                       publicNetworkAccess="Disabled", allowBlobPublicAccess=False, allowSharedKeyAccess=False,
                       defaultToOAuthAuthentication=True, supportsHttpsTrafficOnly=True, minimumTlsVersion="TLS1_2",
                       allowCrossTenantReplication=False)
            and fields(child(props, "encryption"), keySource="Microsoft.Storage", requireInfrastructureEncryption=True)
            and props.get("secondaryLocation") is None
            and child(props, "primaryEndpoints").get("blob") == f"https://{host}/", "notice_storage_mismatch")
    rules = child(props, "networkAcls")
    require(fields(rules, bypass="None", defaultAction="Deny")
            and all(rules.get(key) in (None, []) for key in ("ipRules", "virtualNetworkRules", "resourceAccessRules")),
            "notice_storage_network_mismatch")

    private_ip = verify_private_route(get, group, account, tags)

    blob = account_id + "/blobServices/default"
    container_id = f"{blob}/containers/{CONTAINER}"
    container = get(container_id, STORAGE_API, "notice_container_read_failed")
    require(arm_id(container.get("id"), container_id) and fields(container, name=CONTAINER)
            and fields(container.get("properties"), publicAccess="None"), "notice_container_mismatch")
    replication = get(account_id + "/objectReplicationPolicies", STORAGE_API, "notice_replication_read_failed")
    require(inventory(replication, "notice_replication_mismatch") == [], "notice_replication_mismatch")
    if approved_access is not None:
        verify_blob_access(get, group, container_id, ENVIRONMENT, tags, approved_access,
                           require_unassigned=require_unassigned)

    verify_diagnostics(get, account_id, account_digest, "account")
    verify_diagnostics(get, blob, blob_digest, "blob")
    verify_defender(get, account_id, defender_digest, scan_digest)
    require(clock() < expiry, "notice_scope_expired")
    result = {"status": "verified", "blobHost": host, "container": CONTAINER, "privateIp": private_ip}
    if approved_access is not None:
        result["roleBindings"] = "unassigned" if require_unassigned else "verified"
    return result


def governance_pins(env):
    return tuple(env.get("AZURE_P3_NOTICE_FEED_" + name + "_SHA256", "") for name in (
        "ACCOUNT_DIAGNOSTICS", "BLOB_DIAGNOSTICS", "DEFENDER", "SCAN_DIAGNOSTICS",
    ))


def require_unused_foundation_group(subscription):
    reason = "notice_foundation_group_read_failed"
    argv = ["az", "group", "exists", "--subscription", subscription, "--name", RESOURCE_GROUP,
            "--only-show-errors", "--output", "json"]
    status = az_read(argv, reason).strip()
    require(status in (b"true", b"false"), reason)
    require(status == b"false", "notice_foundation_group_already_exists")


def preprovision_foundation(env, clock):
    phase = env.get("AZURE_P3_NOTICE_FOUNDATION_PHASE")
    require(phase in ("create", "reapply"), "invalid_notice_foundation_phase")
    subscription = env.get("AZURE_SUBSCRIPTION_ID", "")
    require(identity_uuid(subscription) and env.get("AZURE_P3_NOTICE_FOUNDATION_SUBSCRIPTION_ID") == subscription
            and env.get("AZURE_ENV_NAME") == ENVIRONMENT and env.get("AZURE_LOCATION") == "japaneast"
            and env.get("AZURE_RESOURCE_GROUP", "") in ("", RESOURCE_GROUP), "notice_foundation_scope_mismatch")
    expiry_text = env.get("AZURE_P3_NOTICE_FEED_EXPIRES_AT", "")
    expiry = parse_expiry(expiry_text)
    owner = env.get("AZURE_P3_NOTICE_FEED_OWNER", "")
    tags = notice_tags(owner, expiry_text)
    account_id = env.get("AZURE_P3_NOTICE_FEED_ACCOUNT_ID", "")
    provisioned_account = env.get("AUDIT_NOTICE_FEED_ACCOUNT_ID", "")
    pins = governance_pins(env)
    activity_pin = env.get("AZURE_P3_NOTICE_FOUNDATION_ACTIVITY_DIAGNOSTICS_SHA256", "")
    require(clock() < expiry, "notice_scope_expired")
    require(SHA256.fullmatch(activity_pin), "invalid_notice_activity_diagnostics_pin")
    if phase == "create":
        require(not account_id and not provisioned_account and not any(pins),
                "notice_foundation_create_has_reapply_inputs")
    else:
        group_id, account_subscription, _, _ = parse_notice_scope(account_id, expiry_text)
        require(account_subscription == subscription and arm_id(provisioned_account, account_id),
                "notice_foundation_scope_mismatch")
        require(all(SHA256.fullmatch(pin) for pin in pins), "invalid_notice_foundation_governance_pins")

    def get(resource_id, version, reason):
        require(clock() < expiry, "notice_scope_expired")
        return arm_get(subscription, resource_id, version, reason)

    verify_diagnostics(get, f"/subscriptions/{subscription}", activity_pin, "activity")
    require(clock() < expiry, "notice_scope_expired")
    if phase == "create":
        require_unused_foundation_group(subscription)
    else:
        group = get(group_id, GROUP_API, "notice_foundation_group_read_failed")
        require(arm_id(group.get("id"), group_id)
                and fields(group, name=RESOURCE_GROUP, location="japaneast", tags=tags)
                and fields(child(group, "properties"), provisioningState="Succeeded"),
                "notice_foundation_group_mismatch")
        check(account_id, owner, expiry_text, *pins, clock)
    require(clock() < expiry, "notice_scope_expired")


def preprovision(env, clock):
    stage = env.get("AZURE_P3_NOTICE_ACCESS_STAGE")
    require(stage in ("identities", "grants"), "invalid_notice_access_stage")
    account_id = env.get("AZURE_P3_NOTICE_FEED_ACCOUNT_ID", "")
    expiry_text = env.get("AZURE_P3_NOTICE_FEED_EXPIRES_AT", "")
    _, subscription, account, expiry = parse_notice_scope(account_id, expiry_text)
    require(env.get("AZURE_ENV_NAME") == ENVIRONMENT and env.get("AZURE_LOCATION") == "japaneast"
            and env.get("AZURE_SUBSCRIPTION_ID") == subscription
            and env.get("AZURE_P3_NOTICE_FEED_ACCOUNT_NAME") == account, "notice_access_scope_mismatch")
    access_expiry = parse_expiry(env.get("AZURE_P3_NOTICE_ACCESS_EXPIRES_AT", ""))
    require(access_expiry <= expiry, "notice_access_expiry_outside_foundation")
    pins = env.get("AZURE_P3_NOTICE_ACCESS_PINS", "")
    expected = env.get("AZURE_P3_NOTICE_ACCESS_EXPECT", "")
    if stage == "identities":
        require(not pins and not expected, "notice_identity_stage_has_grant_inputs")
    else:
        require(expected in ("unassigned", "verified"), "invalid_notice_access_expected_state")

    def gate_clock():
        now = clock()
        require(now < access_expiry, "notice_access_scope_expired")
        return now

    gate_clock()
    check(account_id, env.get("AZURE_P3_NOTICE_FEED_OWNER", ""), expiry_text, *governance_pins(env), gate_clock,
          access_pins=pins if stage == "grants" else None, require_unassigned=expected == "unassigned")


def main(argv):
    try:
        clock = lambda: datetime.now(timezone.utc)
        if argv == ["--preprovision-foundation"]:
            preprovision_foundation(os.environ, clock)
            return 0
        if argv == ["--preprovision"]:
            preprovision(os.environ, clock)
            return 0
        if len(argv) == 3 and argv[0] == "--inspect-activity-route":
            result = inspect_activity_route(argv[1], argv[2])
        elif len(argv) == 2 and argv[0] == "--check-activity-workspace":
            result = check_activity_workspace(argv[1])
        else:
            access_pins = None
            if len(argv) == 9 and argv[7] == "--access-pins":
                access_pins, argv = argv[8], argv[:7]
            require(len(argv) == 7, "invalid_arguments")
            result = check(*argv, clock, access_pins=access_pins)
    except CheckFailed as exc:
        print(f"P3 notice storage: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
