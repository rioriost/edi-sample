#!/usr/bin/env python3
import base64
import binascii
from datetime import datetime, timedelta, timezone
import json
import os
import re
import subprocess
import sys


ENVIRONMENT = "edi-horizondb-p2-e2e"
SUBSCRIPTION = "67c417f3-5a13-446c-afb9-40cd87f2fdb7"
LOCATION = "japaneast"
GROUP = f"rg-{ENVIRONMENT}"
GROUP_ID = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}"
NAMESPACE = f"sb-{ENVIRONMENT}-{SUBSCRIPTION[:8]}"
BUS_ID = f"{GROUP_ID}/providers/Microsoft.ServiceBus/namespaces/{NAMESPACE}"
BOOTSTRAP = f"id-{ENVIRONMENT}-bootstrap"
IDENTITIES = {BOOTSTRAP} | {
    f"id-{ENVIRONMENT}-{role}-{tenant}"
    for role in ("db", "blob-writer", "blob-reader", "bus-sender", "bus-receiver")
    for tenant in ("a", "b")
}
BUS_ZONES = {"privatelink.servicebus.windows.net", "privatelink.servicebus.azure.net"}
UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


class GuardError(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise GuardError(reason)


def az_json(*args):
    try:
        result = subprocess.run(
            ["az", *args, "--only-show-errors", "--output", "json"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise GuardError(f"Azure CLI could not confirm {' '.join(args[:2])}.") from error


def same_id(value, expected):
    return isinstance(value, str) and value.lower() == expected.lower()


def nonzero_uuid(value):
    return (isinstance(value, str) and UUID.fullmatch(value)
            and value != "00000000-0000-0000-0000-000000000000")


def valid_public_key(value):
    match = re.fullmatch(r"(ssh-rsa|ssh-ed25519) ([A-Za-z0-9+/]+={0,2})(?: [ -~]*)?", value)
    if not match:
        return False
    try:
        wire = base64.b64decode(match[2], validate=True)
    except binascii.Error:
        return False
    algorithm = match[1].encode("ascii")
    header = len(algorithm).to_bytes(4, "big") + algorithm
    if not wire.startswith(header):
        return False
    payload = wire[len(header):]
    return len(payload) == 36 and payload[:4] == b"\x00\x00\x00 " if match[1] == "ssh-ed25519" else len(payload) >= 268


def zone_set(values):
    require(isinstance(values, list) and len(values) <= len(BUS_ZONES)
            and all(isinstance(value, str) and value in BUS_ZONES for value in values)
            and len(values) == len(set(values)), "invalid Service Bus DNS zone list.")
    return set(values)


def verify_identities(bootstrap):
    entries = az_json("identity", "list", "--subscription", SUBSCRIPTION, "--resource-group", GROUP)
    require(isinstance(entries, list) and len(entries) == len(IDENTITIES), "unexpected foundation identities.")
    require(all(isinstance(entry, dict) and isinstance(entry.get("name"), str)
                and same_id(entry.get("id"), f"{GROUP_ID}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{entry['name']}")
                and entry.get("location") == LOCATION and nonzero_uuid(entry.get("principalId"))
                and nonzero_uuid(entry.get("clientId")) for entry in entries), "incomplete foundation identity evidence.")
    require({entry["name"] for entry in entries} == IDENTITIES
            and len({entry["principalId"] for entry in entries}) == len(IDENTITIES)
            and len({entry["clientId"] for entry in entries}) == len(IDENTITIES),
            "unexpected foundation identity names or IDs.")
    entry = next(entry for entry in entries if entry["name"] == BOOTSTRAP)
    require(entry["principalId"] == bootstrap, "bootstrap object ID does not match ARM.")


def bus_get(child=""):
    return az_json("rest", "--method", "get", "--subscription", SUBSCRIPTION, "--url",
                   f"https://management.azure.com{BUS_ID}{child}?api-version=2024-01-01")


def properties(resource, resource_id):
    require(isinstance(resource, dict) and same_id(resource.get("id"), resource_id)
            and isinstance(resource.get("properties"), dict), "unexpected Service Bus resource evidence.")
    return resource["properties"]


def verify_bus(zones):
    namespace = bus_get()
    props = properties(namespace, BUS_ID)
    require(namespace.get("location") == LOCATION
            and namespace.get("sku") == {"name": "Premium", "tier": "Premium", "capacity": 1}
            and props.get("premiumMessagingPartitions") == 1
            and props.get("publicNetworkAccess") == "Disabled"
            and props.get("disableLocalAuth") is True
            and props.get("minimumTlsVersion") == "1.2", "foundation Service Bus namespace has drifted.")

    rules_path = "/networkRuleSets/default"
    rules = properties(bus_get(rules_path), BUS_ID + rules_path)
    # Service Bus can normalize the action to Allow while public network access is Disabled.
    require(rules.get("publicNetworkAccess") == "Disabled"
            and rules.get("defaultAction") in ("Deny", "Allow")
            and rules.get("trustedServiceAccessEnabled") is False
            and rules.get("ipRules") == [] and rules.get("virtualNetworkRules") == [],
            "foundation Service Bus network rules have drifted.")

    response = bus_get("/privateLinkResources")
    entries = response.get("value") if isinstance(response, dict) else None
    require(isinstance(entries, list) and len(entries) == 1 and not response.get("nextLink")
            and isinstance(entries[0], dict) and isinstance(entries[0].get("properties"), dict)
            and entries[0]["properties"].get("groupId") == "namespace",
            "unexpected Service Bus Private Link response.")
    require(zone_set(entries[0]["properties"].get("requiredZoneNames")) == zones,
            "Service Bus DNS zones do not match ARM requiredZoneNames.")


def check(env, clock=lambda: datetime.now(timezone.utc)):
    require(env.get("EDI_DEPLOYMENT_PROFILE") == "production-like",
            "managed stages require EDI_DEPLOYMENT_PROFILE=production-like.")
    stage = env.get("AZURE_P2_E2E_STAGE")
    require(stage in ("foundation", "full"), "invalid deployment stage.")
    require(env.get("AZURE_ENV_NAME") == ENVIRONMENT and env.get("AZURE_LOCATION") == LOCATION
            and env.get("AZURE_SUBSCRIPTION_ID") == SUBSCRIPTION
            and env.get("AZURE_RESOURCE_GROUP") in (None, "", GROUP),
            "unexpected azd environment, location, subscription, or resource group.")
    owner = env.get("AZURE_P2_E2E_OWNER", "")
    require(0 < len(owner) <= 256 and owner.isprintable() and owner.strip() == owner, "invalid owner tag.")
    deadline = env.get("AZURE_P2_E2E_EXPIRES_AT", "")
    try:
        require(re.fullmatch(r"[0-9]{4}(?:-[0-9]{2}){2}T[0-9]{2}(?::[0-9]{2}){2}Z", deadline),
                "deadline must be UTC in YYYY-MM-DDTHH:MM:SSZ format.")
        expiration = datetime.strptime(deadline, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise GuardError("invalid deadline.") from error
    now = clock()
    require(now < expiration <= now + timedelta(hours=4), "deadline must be within the next four hours.")

    bootstrap = env.get("AZURE_P2_E2E_BOOTSTRAP_PRINCIPAL_ID", "")
    key = env.get("AZURE_P2_E2E_SSH_PUBLIC_KEY", "")
    require(not (stage == "full" or bootstrap) or nonzero_uuid(bootstrap), "invalid or absent bootstrap object ID.")
    require(not (stage == "full" or key) or valid_public_key(key), "an OpenSSH RSA or Ed25519 public key is required.")
    try:
        zones = zone_set(json.loads(env.get("AZURE_P2_E2E_BUS_ZONES") or "[]"))
    except ValueError as error:
        raise GuardError("Service Bus DNS zones must be a JSON array.") from error
    require(stage == "foundation" or zones, "full requires the Service Bus DNS zones from ARM.")

    require(az_json("account", "show", "--query", "id") == SUBSCRIPTION,
            "the current Azure CLI subscription is not the approved subscription.")
    group_args = ("--subscription", SUBSCRIPTION, "--resource-group", GROUP)
    exists = az_json("group", "exists", *group_args)
    if exists is False:
        require(stage == "foundation" and not bootstrap and not zones, "foundation evidence requires the existing lab group.")
    else:
        require(exists is True, "ARM did not confirm whether the lab group exists.")
        group = az_json("group", "show", *group_args)
        tags = {
            "azd-env-name": ENVIRONMENT,
            "workload": "edi-horizondb",
            "purpose": "p2-e2e-data-plane-lab",
            "owner": owner,
            "expiresAt": deadline,
        }
        require(isinstance(group, dict) and same_id(group.get("id"), GROUP_ID)
                and group.get("name") == GROUP and group.get("location") == LOCATION and group.get("tags") == tags,
                "lab resource group ID, location or tags do not match.")
        if bootstrap:
            verify_identities(bootstrap)
        if zones:
            verify_bus(zones)
    require(clock() < expiration, "deadline expired while checking ARM.")


if __name__ == "__main__":
    try:
        check(os.environ)
    except GuardError as error:
        print(f"P2 E2E preprovision: {error}", file=sys.stderr)
        sys.exit(1)
