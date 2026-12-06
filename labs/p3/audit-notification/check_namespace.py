#!/usr/bin/env python3
"""Check the namespace and deployed private notice route through ARM GETs."""

from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
import json
import os
import re
import subprocess
import sys


ENVIRONMENT = "edi-horizondb-p3-audit-notices"
GROUP = f"rg-{ENVIRONMENT}"
UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
NAMESPACE_ID = re.compile(
    rf"(/subscriptions/({UUID})/resourceGroups/{GROUP})"
    r"/providers/Microsoft\.ServiceBus/namespaces/(sb-p3notice-[a-z0-9]{13})"
)
ZONE = "privatelink.servicebus.windows.net"
QUEUE = "p3-audit-notices"
UTC_SECONDS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
API = "2024-01-01"
NETWORK_API = "2025-05-01"
DNS_API = "2024-06-01"
ENDPOINT_RANGE = IPv4Network("10.76.0.0/27")
AUTH = "/providers/Microsoft.Authorization"
DIAGNOSTICS = "/providers/Microsoft.Insights/diagnosticSettings"
ROLE_IDS = {
    "sender": "69a216fc-b8fb-44d8-bc22-1f3c2cd27a39",
    "receiver": "4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0",
}


class CheckFailed(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise CheckFailed(reason)


def unique_fields(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "ambiguous_arm_json")
        value[key] = item
    return value


def az_read(argv, reason):
    try:
        result = subprocess.run(argv, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20,
                                env={**os.environ, "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no",
                                     "AZURE_CORE_COLLECT_TELEMETRY": "no", "AZURE_CORE_ENABLE_LOG_FILE": "no"})
    except (OSError, subprocess.SubprocessError):
        raise CheckFailed(reason) from None
    return result.stdout


def arm_get(subscription, resource, version, reason, *, at_scope=False):
    query = f"api-version={version}" + ("&%24filter=atScope%28%29" if at_scope else "")
    argv = ["az", "rest", "--method", "get", "--subscription", subscription, "--only-show-errors",
            "--output", "json", "--url", f"https://management.azure.com{resource}?{query}"]
    stdout = az_read(argv, reason)
    require(len(stdout) <= 64 * 1024, reason)
    try:
        body = json.loads(stdout, object_pairs_hook=unique_fields)
    except CheckFailed:
        raise
    except (ValueError, RecursionError):
        raise CheckFailed(reason) from None
    require(type(body) is dict and "error" not in body, reason)
    return body


def arm_id(value, *expected):
    if type(value) is not str:
        return False
    return any(value.lower() == wanted.lower() for wanted in expected)


def fields(actual, **expected):
    return type(actual) is dict and all(type(actual.get(k)) is type(v) and actual[k] == v for k, v in expected.items())


def child(parent, key):
    value = parent.get(key) if type(parent) is dict else None
    return value if type(value) is dict else {}


def single_object(sequence):
    return sequence[0] if type(sequence) is list and len(sequence) == 1 and type(sequence[0]) is dict else {}


def identity_uuid(value):
    return type(value) is str and re.fullmatch(UUID, value) and value != "00000000-0000-0000-0000-000000000000"


def verify_queue(get, subscription, group_id, namespace_id, tags, stage, approved_principals):
    queue_id = f"{namespace_id}/queues/{QUEUE}"
    queue = get(queue_id, API, "notice_queue_read_failed")
    config = child(queue, "properties")
    require(arm_id(queue.get("id"), queue_id) and fields(queue, name=QUEUE)
            and fields(config, status="Active", lockDuration="PT1M", defaultMessageTimeToLive="P1D",
                       maxDeliveryCount=5, deadLetteringOnMessageExpiration=True,
                       requiresDuplicateDetection=False, requiresSession=False,
                       duplicateDetectionHistoryTimeWindow="PT10M", enablePartitioning=False,
                       maxMessageSizeInKilobytes=1024, maxSizeInMegabytes=1024,
                       autoDeleteOnIdle="P10675199DT2H48M5.4775807S")
            and all(config.get(key) in (None, "") for key in ("forwardTo", "forwardDeadLetteredMessagesTo")),
            "notice_queue_mismatch")
    principals = {}
    clients = set()
    tenants = set()
    for role in ROLE_IDS:
        name = f"id-{ENVIRONMENT}-{role}"
        resource_id = f"{group_id}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}"
        identity = get(resource_id, "2024-11-30", "notice_identity_read_failed")
        props = child(identity, "properties")
        principal, client, tenant = (props.get(k) for k in ("principalId", "clientId", "tenantId"))
        require(arm_id(identity.get("id"), resource_id) and fields(identity, name=name, location="japaneast", tags=tags)
                and fields(props, isolationScope="None")
                and all(identity_uuid(value) for value in (principal, client, tenant)), "notice_identity_mismatch")
        principals[role] = principal
        clients.add(client)
        tenants.add(tenant)
    require(len(set(principals.values())) == len(clients) == 2
            and clients.isdisjoint(principals.values()) and len(tenants) == 1,
            "notice_identity_mismatch")
    if approved_principals is not None:
        require(principals == approved_principals, "notice_principal_pin_mismatch")

    definitions = {principal: ROLE_IDS[role] for role, principal in principals.items()}
    grants = get(queue_id + AUTH + "/roleAssignments", "2022-04-01", "notice_role_assignments_read_failed", at_scope=True)
    rows = grants.get("value")
    reason = "notice_role_assignments_mismatch"
    require(grants.get("nextLink") is None and type(rows) is list, reason)
    expected_prefix = queue_id + AUTH + "/roleAssignments/"
    matched = set()
    assignment_ids = set()
    for row in rows:
        props = child(row, "properties")
        scope, principal = props.get("scope"), props.get("principalId")
        require(type(scope) is str and scope.startswith("/")
                and identity_uuid(principal), reason)
        exact = arm_id(scope, queue_id)
        if not exact:
            require(principal not in definitions, reason)
            continue
        require(stage != "private-route" and principal in definitions and principal not in matched, reason)
        definition_path = f"{AUTH}/roleDefinitions/{definitions[principal]}"
        row_id = row.get("id")
        require(type(row_id) is str and row_id.lower().startswith(expected_prefix.lower())
                and identity_uuid(row_id[len(expected_prefix):].lower()) and row_id.lower() not in assignment_ids
                and fields(props, principalType="ServicePrincipal")
                and arm_id(props.get("roleDefinitionId"), definition_path, f"/subscriptions/{subscription}{definition_path}")
                and props.get("condition") is None and props.get("conditionVersion") is None,
                reason)
        matched.add(principal)
        assignment_ids.add(row_id.lower())
    require(matched == definitions.keys() or (stage != "private" and not matched), reason)
    return principals


def verify_private_endpoint_nic(get, net, endpoint_id, endpoint, subnet, address_range):
    reason = "notice_private_nic_mismatch"
    nic_id = single_object(endpoint.get("networkInterfaces")).get("id")
    require(type(nic_id) is str and re.fullmatch(re.escape(net) + r"/networkInterfaces/[a-z0-9][a-z0-9_.-]{0,79}",
                                                nic_id, flags=re.ASCII | re.IGNORECASE), reason)
    body = get(nic_id, NETWORK_API, reason)
    nic = child(body, "properties")
    ip_config = child(single_object(nic.get("ipConfigurations")), "properties")
    require(arm_id(body.get("id"), nic_id) and fields(body, location="japaneast")
            and fields(nic, provisioningState="Succeeded") and arm_id(child(nic, "privateEndpoint").get("id"), endpoint_id)
            and fields(ip_config, provisioningState="Succeeded", privateIPAddressVersion="IPv4")
            and arm_id(child(ip_config, "subnet").get("id"), subnet)
            and ip_config.get("publicIPAddress") is None, reason)
    address = ip_config.get("privateIPAddress")
    require(type(address) is str, reason)
    try:
        ip = IPv4Address(address)
    except ValueError:
        raise CheckFailed(reason) from None
    require(address_range.network_address + 4 <= ip < address_range.broadcast_address, reason)
    return address


def verify_private_dns_record(get, record, address):
    reason = "notice_dns_record_mismatch"
    body = get(record, DNS_API, reason)
    dns = child(body, "properties")
    ttl = dns.get("ttl")
    require(arm_id(body.get("id"), record) and type(ttl) is int and ttl > 0
            and fields(dns, aRecords=[{"ipv4Address": address}]), reason)


def private_route(get, group_id, namespace_id, namespace, endpoint_id):
    net = group_id + "/providers/Microsoft.Network"
    vnet = f"{net}/virtualNetworks/vnet-{ENVIRONMENT}"
    subnet = vnet + "/subnets/snet-endpoints"
    zone = f"{net}/privateDnsZones/{ZONE}"
    link = f"{zone}/virtualNetworkLinks/link-{ENVIRONMENT}"
    group = endpoint_id + "/privateDnsZoneGroups/default"
    record = f"{zone}/A/{namespace}"

    def properties(resource_id, version, reason, *, location=None):
        body = get(resource_id, version, reason)
        require(arm_id(body.get("id"), resource_id)
                and (location is None or body.get("location") == location), reason)
        return child(body, "properties")

    network = properties(vnet, NETWORK_API, "notice_vnet_mismatch", location="japaneast")
    endpoint_subnet = single_object(network.get("subnets"))
    subnet_props = child(endpoint_subnet, "properties")
    require(fields(network, provisioningState="Succeeded", privateEndpointVNetPolicies="Disabled")
            and network.get("virtualNetworkPeerings") in (None, [])
            and fields(child(network, "addressSpace"), addressPrefixes=["10.76.0.0/24"])
            and arm_id(endpoint_subnet.get("id"), subnet)
            and fields(subnet_props, provisioningState="Succeeded", addressPrefix=str(ENDPOINT_RANGE),
                       defaultOutboundAccess=False, privateEndpointNetworkPolicies="Disabled")
            and all(subnet_props.get(k) is None for k in ("natGateway", "networkSecurityGroup", "routeTable")),
            "notice_vnet_mismatch")
    endpoint = properties(endpoint_id, NETWORK_API, "notice_private_endpoint_mismatch", location="japaneast")
    connection = child(single_object(endpoint.get("privateLinkServiceConnections")), "properties")
    require(fields(endpoint, provisioningState="Succeeded", ipVersionType="IPv4")
            and endpoint.get("manualPrivateLinkServiceConnections") in (None, [])
            and arm_id(child(endpoint, "subnet").get("id"), subnet)
            and arm_id(connection.get("privateLinkServiceId"), namespace_id)
            and fields(connection, groupIds=["namespace"])
            and fields(child(connection, "privateLinkServiceConnectionState"), status="Approved"),
            "notice_private_endpoint_mismatch")
    address = verify_private_endpoint_nic(get, net, endpoint_id, endpoint, subnet, ENDPOINT_RANGE)
    zone_group = properties(group, NETWORK_API, "notice_zone_group_mismatch")
    config = single_object(zone_group.get("privateDnsZoneConfigs"))
    require(fields(zone_group, provisioningState="Succeeded") and fields(config, name="servicebus")
            and arm_id(child(config, "properties").get("privateDnsZoneId"), zone),
            "notice_zone_group_mismatch")
    vnet_link = properties(link, DNS_API, "notice_zone_link_mismatch")
    require(fields(vnet_link, provisioningState="Succeeded", virtualNetworkLinkState="Completed",
                   registrationEnabled=False, resolutionPolicy="Default")
            and arm_id(child(vnet_link, "virtualNetwork").get("id"), vnet), "notice_zone_link_mismatch")
    verify_private_dns_record(get, record, address)
    return address


def check(namespace_id, owner, expiry_text, clock, *, stage="namespace", private_link_only=False,
          approved_principals=None):
    require(stage in ("namespace", "private-route", "private-rbac", "private")
            and (approved_principals is not None) == (stage == "private-rbac"), "invalid_arguments")
    match = NAMESPACE_ID.fullmatch(namespace_id)
    require(match is not None, "invalid_notice_namespace_id")
    group_id, subscription, namespace = match.groups()
    require(subscription != "00000000-0000-0000-0000-000000000000", "invalid_notice_namespace_id")
    require(1 <= len(owner) <= 64 and owner.isprintable() and owner.strip() == owner, "invalid_notice_owner")
    require(UTC_SECONDS.fullmatch(expiry_text), "invalid_notice_expiry")
    try:
        expiry = datetime.strptime(expiry_text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise CheckFailed("invalid_notice_expiry") from None

    def get(resource_id, version, reason, *, at_scope=False):
        require(clock() < expiry, "notice_scope_expired")
        return arm_get(subscription, resource_id, version, reason, at_scope=at_scope)

    tags = {"azd-env-name": ENVIRONMENT, "purpose": "p3-audit-notices", "owner": owner, "expiresAt": expiry_text}
    if private_link_only:
        tags["noticeNetworkMode"] = "PrivateLinkOnly"
    group = get(group_id, "2024-03-01", "notice_group_read_failed")
    require(arm_id(group.get("id"), group_id) and group.get("location") == "japaneast"
            and group.get("tags") == tags and fields(group.get("properties"), provisioningState="Succeeded"),
            "notice_group_mismatch")
    broker = get(namespace_id, API, "notice_namespace_read_failed")
    props = broker.get("properties")
    require(arm_id(broker.get("id"), namespace_id) and fields(broker, name=namespace, location="japaneast", tags=tags)
            and fields(broker.get("sku"), name="Premium", tier="Premium", capacity=1)
            and fields(props, provisioningState="Succeeded", publicNetworkAccess="Disabled",
                       disableLocalAuth=True, premiumMessagingPartitions=1, minimumTlsVersion="1.2"),
            "notice_namespace_mismatch")
    endpoint_id = f"{group_id}/providers/Microsoft.Network/privateEndpoints/pe-{ENVIRONMENT}"
    connections = props.get("privateEndpointConnections")
    if stage != "namespace":
        bound = child(single_object(connections), "properties")
        require(arm_id(child(bound, "privateEndpoint").get("id"), endpoint_id)
                and fields(bound, provisioningState="Succeeded")
                and fields(child(bound, "privateLinkServiceConnectionState"), status="Approved"),
                "notice_namespace_private_endpoint_mismatch")
    else:
        require(connections in (None, []), "notice_namespace_mismatch")
    host = namespace + ".servicebus.windows.net"
    require(props.get("serviceBusEndpoint") in [f"https://{host}{port}{tail}" for port in ("", ":443")
                                                for tail in ("", "/")], "notice_endpoint_mismatch")
    rules_id = namespace_id + "/networkRuleSets/default"
    rules = get(rules_id, API, "notice_network_rules_read_failed")
    require(arm_id(rules.get("id"), rules_id, namespace_id + "/networkRuleSet/default")
            and fields(rules.get("properties"), publicNetworkAccess="Disabled",
                       defaultAction="Allow" if private_link_only else "Deny",
                       trustedServiceAccessEnabled=False, ipRules=[], virtualNetworkRules=[]),
            "notice_network_rules_mismatch")
    link_id = namespace_id + "/privateLinkResources"
    links = get(link_id, API, "notice_private_link_read_failed")
    items = links.get("value")
    require(links.get("nextLink") is None and type(items) is list and len(items) == 1
            and fields(items[0], name="namespace"), "notice_private_link_mismatch")
    target = items[0]
    member = link_id + "/namespace"
    require(arm_id(target.get("id"), member, member[1:]) and fields(
        target.get("properties"), groupId="namespace", requiredMembers=["namespace"], requiredZoneNames=[ZONE],
    ), "notice_private_link_mismatch")
    result = {"status": "verified", "namespaceHost": host, "privateDnsZone": ZONE}
    if private_link_only:
        result["networkMode"] = "PrivateLinkOnly"
    if stage != "namespace":
        address = private_route(get, group_id, namespace_id, namespace, endpoint_id)
        principals = verify_queue(get, subscription, group_id, namespace_id, tags, stage, approved_principals)
        if stage == "private-route":
            result["grantPrincipals"] = principals
        if stage == "private":
            result.update(privateEndpointIpv4=address, queueName=QUEUE)
    diagnostics = get(namespace_id + DIAGNOSTICS, "2021-05-01-preview", "notice_diagnostics_read_failed")
    require(diagnostics.get("nextLink") is None and diagnostics.get("value") == [],
            "notice_diagnostics_mismatch")
    require(clock() < expiry, "notice_scope_expired")
    return result


def preprovision(env, clock):
    stage = env.get("AZURE_P3_NOTICE_STAGE")
    require(stage in ("namespace", "private-route", "private-rbac"), "invalid_notice_stage")
    if stage != "private-rbac":
        return
    namespace_id = env.get("AZURE_P3_NOTICE_PINNED_NAMESPACE_ID", "")
    match = NAMESPACE_ID.fullmatch(namespace_id)
    mode = env.get("AZURE_P3_NOTICE_NETWORK_DEFAULT_ACTION")
    require(match is not None and match[2] == env.get("AZURE_SUBSCRIPTION_ID")
            and env.get("AZURE_ENV_NAME") == ENVIRONMENT and env.get("AZURE_LOCATION") == "japaneast"
            and mode in ("Deny", "Allow"), "notice_grant_scope_mismatch")
    approved = {role: env.get(f"AZURE_P3_NOTICE_{role.upper()}_PRINCIPAL_ID") for role in ROLE_IDS}
    require(all(identity_uuid(value) for value in approved.values()) and len(set(approved.values())) == 2,
            "invalid_notice_principal_pins")
    check(namespace_id, env.get("AZURE_P3_NOTICE_OWNER", ""), env.get("AZURE_P3_NOTICE_EXPIRES_AT", ""), clock,
          stage=stage, private_link_only=mode == "Allow", approved_principals=approved)


def main(argv):
    try:
        clock = lambda: datetime.now(timezone.utc)
        if argv == ["--preprovision"]:
            preprovision(os.environ, clock)
            return 0
        options = set(argv[3:])
        stages = options & {"--private", "--private-route"}
        require(len(argv) >= 3 and len(options) == len(argv) - 3 and len(stages) <= 1
                and options - stages <= {"--private-link-only"}, "invalid_arguments")
        stage = next(iter(stages))[2:] if stages else "namespace"
        result = check(*argv[:3], clock, stage=stage, private_link_only="--private-link-only" in options)
    except CheckFailed as exc:
        print(f"P3 notice namespace: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
