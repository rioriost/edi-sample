#!/usr/bin/env python3
"""Verify a saved FullResourcePayloads what-if for the dedicated Blob notice trial."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from uuid import UUID, uuid5

from check_blob_access import BLOB_CREATE, BLOB_READ, IDENTITIES, NO_LIST, parse_access_pins
from check_blob_scope import CONTAINER, ENDPOINT_RANGE, ENVIRONMENT, SHA256, ZONE, parse_notice_scope
from check_namespace import AUTH, CheckFailed, arm_id, child, require, unique_fields


REGION = "japaneast"
STAGES = ("foundation", "identities", "grants")
PHASES = {"create": "Create", "reapply": "NoChange"}
STORAGE_ACCOUNT = "Microsoft.Storage/storageAccounts"
STORAGE_ACL_LISTS = ("ipRules", "virtualNetworkRules", "resourceAccessRules")
ARM_GUID_NAMESPACE = UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830")
MAX_BYTES = 1024 * 1024


def matches_payload(actual, expected):
    if type(actual) is not type(expected):
        return False
    if type(expected) is dict:
        # ARM can omit optional fields such as the publisher's null condition.
        return all(matches_payload(actual.get(key), value) for key, value in expected.items())
    if type(expected) is list:
        return len(actual) == len(expected) and all(matches_payload(a, b) for a, b in zip(actual, expected))
    if type(expected) is str and expected.startswith("/subscriptions/"):
        return arm_id(actual, expected)
    return actual == expected


def foundation(group, account, tags):
    net = group + "/providers/Microsoft.Network"
    vnet = f"{net}/virtualNetworks/vnet-{ENVIRONMENT}"
    endpoint = f"{net}/privateEndpoints/pe-{ENVIRONMENT}"
    zone = f"{net}/privateDnsZones/{ZONE}"
    prefix = str(ENDPOINT_RANGE)
    regional = {"location": REGION, "tags": tags}
    global_dns = {"location": "global", "tags": tags}
    return {
        group: {"type": "Microsoft.Resources/resourceGroups", **regional},
        account: {"type": STORAGE_ACCOUNT, **regional, "kind": "StorageV2",
                  "sku": {"name": "Standard_ZRS"}, "properties": {
                      "accessTier": "Hot", "publicNetworkAccess": "Disabled", "allowBlobPublicAccess": False,
                      "allowSharedKeyAccess": False, "defaultToOAuthAuthentication": True,
                      "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2",
                      "allowCrossTenantReplication": False,
                      "encryption": {"keySource": "Microsoft.Storage", "requireInfrastructureEncryption": True},
                      "networkAcls": {"bypass": "None", "defaultAction": "Deny",
                                      **{key: [] for key in STORAGE_ACL_LISTS}},
                  }},
        f"{account}/blobServices/default/containers/{CONTAINER}": {
            "type": "Microsoft.Storage/storageAccounts/blobServices/containers", "properties": {"publicAccess": "None"},
        },
        vnet: {"type": "Microsoft.Network/virtualNetworks", **regional, "properties": {
            "addressSpace": {"addressPrefixes": [prefix]}, "privateEndpointVNetPolicies": "Disabled",
            "subnets": [{"name": "snet-endpoints", "properties": {
                "addressPrefix": prefix, "defaultOutboundAccess": False, "privateEndpointNetworkPolicies": "Disabled",
            }}],
        }},
        endpoint: {"type": "Microsoft.Network/privateEndpoints", **regional, "properties": {
            "ipVersionType": "IPv4", "subnet": {"id": vnet + "/subnets/snet-endpoints"},
            "privateLinkServiceConnections": [{"name": "blob", "properties": {
                "privateLinkServiceId": account, "groupIds": ["blob"],
            }}],
        }},
        endpoint + "/privateDnsZoneGroups/default": {
            "type": "Microsoft.Network/privateEndpoints/privateDnsZoneGroups",
            "properties": {"privateDnsZoneConfigs": [{"name": "blob", "properties": {"privateDnsZoneId": zone}}]},
        },
        zone: {"type": "Microsoft.Network/privateDnsZones", **global_dns},
        zone + f"/virtualNetworkLinks/link-{ENVIRONMENT}": {
            "type": "Microsoft.Network/privateDnsZones/virtualNetworkLinks", **global_dns,
            "properties": {"virtualNetwork": {"id": vnet}, "registrationEnabled": False, "resolutionPolicy": "Default"},
        },
    }


def grants(group, container, pins):
    definitions = {}
    expected = {}
    for role, action in (("create", BLOB_CREATE), ("read", BLOB_READ)):
        role_pin = pins[f"{role}RoleId"]
        path = f"{group}{AUTH}/roleDefinitions/{role_pin}"
        definitions[role] = path
        expected[path] = {"type": "Microsoft.Authorization/roleDefinitions", "properties": {
            "roleName": f"p3-audit-notices-{role}-{role_pin}", "type": "CustomRole", "assignableScopes": [group],
            "permissions": [{"actions": [], "notActions": [], "dataActions": [action], "notDataActions": []}],
        }}
    for purpose in IDENTITIES:
        publisher = purpose == "publisher"
        definition = definitions["create" if publisher else "read"]
        principal = pins[purpose]["principalId"]
        # Match ARM guid(container.id, principalId, roleDefinition.id).
        name = uuid5(ARM_GUID_NAMESPACE, "-".join((container, principal, definition)))
        properties = {"principalId": principal, "principalType": "ServicePrincipal", "roleDefinitionId": definition}
        if not publisher:
            properties.update(condition=NO_LIST, conditionVersion="2.0")
        else:
            properties.update(condition=None, conditionVersion=None)
        expected[f"{container}{AUTH}/roleAssignments/{name}"] = {
            "type": "Microsoft.Authorization/roleAssignments", "properties": properties,
        }
    return expected


def contract(account, group, name, tags, stage, phase, access_pins, observed_nic_id):
    base = foundation(group, account, tags)
    identity_type = "Microsoft.ManagedIdentity/userAssignedIdentities"
    identities = {
        f"{group}/providers/{identity_type}/id-{ENVIRONMENT}-{purpose}": {
            "type": identity_type, "location": REGION, "tags": tags,
        } for purpose in IDENTITIES
    }
    unchanged = {}
    if stage != "foundation":
        unchanged.update({path: spec["type"] for path, spec in base.items()})
    if stage == "grants":
        unchanged.update({path: identity_type for path in identities})
    if stage != "foundation" or phase == "reapply":
        unchanged[f"{group}/providers/Microsoft.Network/privateDnsZones/{ZONE}/A/{name}"] = (
            "Microsoft.Network/privateDnsZones/A"
        )
    if observed_nic_id is not None:
        nic_type = "Microsoft.Network/networkInterfaces"
        pattern = re.escape(f"{group}/providers/{nic_type}/") + r"[a-z0-9][a-z0-9_.-]{0,79}"
        require(type(observed_nic_id) is str and (stage != "foundation" or phase == "reapply")
                and re.fullmatch(pattern, observed_nic_id, re.I),
                "invalid_notice_preview_nic")
        unchanged[observed_nic_id] = nic_type

    if stage == "foundation":
        expected = base
    elif stage == "identities":
        expected = identities
    else:
        container = f"{account}/blobServices/default/containers/{CONTAINER}"
        expected = grants(group, container, parse_access_pins(access_pins))
    return expected, unchanged


def clean(report):
    return (report.get("error") is None and report.get("nextLink") is None
            and all(report.get(key) in (None, []) for key in ("diagnostics", "potentialChanges")))


def check_change(row, path, operation, spec):
    require(row.get("changeType") == operation, "notice_preview_unexpected_change")
    require(clean(row) and row.get("unsupportedReason") is None and row.get("delta") in (None, []),
            "notice_preview_incomplete_change")
    before, after = row.get("before"), row.get("after")
    require(type(after) is dict and arm_id(after.get("id"), path), "notice_preview_missing_payload")
    if operation == "Create":
        require(before is None, "notice_preview_existing_resource")
        if spec["type"] == STORAGE_ACCOUNT:
            # ARM's Storage create preview omits these empty lists from the checked template.
            properties = child(after, "properties")
            rules = properties.get("networkAcls")
            if type(rules) is dict:
                after = after | {"properties": properties | {
                    "networkAcls": {key: [] for key in STORAGE_ACL_LISTS} | rules,
                }}
    else:
        require(type(before) is dict and json.dumps(before, sort_keys=True) == json.dumps(after, sort_keys=True),
                "notice_preview_changed_payload")
    require(matches_payload(after, spec) and ("tags" not in spec or after["tags"] == spec["tags"]),
            "notice_preview_payload_mismatch")


def verify(document, account_id, owner, expiry_text, stage, phase, clock, *, access_pins=None, observed_nic_id=None):
    require(stage in STAGES and phase in PHASES, "invalid_notice_preview_stage")
    require(stage == "grants" or access_pins is None, "invalid_notice_blob_access_pins")
    require(1 <= len(owner) <= 64 and owner.isprintable() and owner.strip() == owner, "invalid_notice_owner")
    group, _, name, expiry = parse_notice_scope(account_id, expiry_text)
    require(clock() < expiry, "notice_scope_expired")
    tags = {"azd-env-name": ENVIRONMENT, "purpose": "p3-audit-notices", "owner": owner, "expiresAt": expiry_text}
    expected, unchanged = contract(account_id, group, name, tags, stage, phase, access_pins, observed_nic_id)
    operation = PHASES[phase]
    allowed = {path.lower(): (path, operation, spec) for path, spec in expected.items()}
    allowed.update({path.lower(): (path, "Ignore", {"type": kind}) for path, kind in unchanged.items()})
    deployment = f"{group}/providers/Microsoft.Resources/deployments/{stage}-{ENVIRONMENT}"
    allowed[deployment.lower()] = (deployment, operation, {
        "type": "Microsoft.Resources/deployments", "properties": {"mode": "Incremental"},
    })

    require(type(document) is dict and document.get("status") == "Succeeded" and clean(document),
            "notice_preview_unsuccessful")
    details = document.get("properties", document)
    require(type(details) is dict and (details is document or "changes" not in document and "status" not in details)
            and clean(details),
            "notice_preview_unsuccessful")
    changes = details.get("changes")
    require(type(changes) is list and len(expected) <= len(changes) <= len(allowed), "notice_preview_inventory_mismatch")
    seen = set()
    for row in changes:
        resource = row.get("resourceId") if type(row) is dict else None
        key = resource.lower() if type(resource) is str else None
        require(key in allowed and key not in seen, "notice_preview_inventory_mismatch")
        check_change(row, *allowed[key])
        seen.add(key)
    require(all(path.lower() in seen for path in expected), "notice_preview_inventory_mismatch")
    require(clock() < expiry, "notice_scope_expired")
    return {"status": "verified", "stage": stage, "phase": phase, "changeType": operation, "resourceCount": len(expected)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=STAGES)
    parser.add_argument("phase", choices=PHASES)
    parser.add_argument("account_id")
    parser.add_argument("owner")
    parser.add_argument("expiry")
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--access-pins")
    parser.add_argument("--observed-nic-id")
    parser.add_argument("--expect-sha256")
    args = parser.parse_args(argv)

    def reject_constant(_):
        raise CheckFailed("invalid_notice_preview_json")

    try:
        with args.receipt.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES, "notice_preview_too_large")
        digest = hashlib.sha256(raw).hexdigest()
        if args.expect_sha256 is not None:
            require(SHA256.fullmatch(args.expect_sha256) and digest == args.expect_sha256,
                    "notice_preview_digest_mismatch")
        document = json.loads(raw, object_pairs_hook=unique_fields, parse_constant=reject_constant)
        result = verify(document, args.account_id, args.owner, args.expiry, args.stage, args.phase,
                        lambda: datetime.now(timezone.utc), access_pins=args.access_pins,
                        observed_nic_id=args.observed_nic_id)
    except CheckFailed as exc:
        print(f"P3 notice preview: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("P3 notice preview: cannot read the saved JSON receipt", file=sys.stderr)
        return 2
    print(json.dumps(result | {"sha256": digest}, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
