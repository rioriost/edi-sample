#!/usr/bin/env python3
"""Verify independently pinned ARM foundation readbacks and derive held dependency inputs offline."""

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re

from held_closed_readback import ENVIRONMENT, SUBSCRIPTION, _GROUP, _RUN, _id, _uuid
from verify_held_foundation import _EXPIRY, _IDENTITY, _LOCATION, _NAMESPACE, _ROLES, _SHA, _inventory
from watch import P2, Rejected, check, decode, emit, evidence_directory, load_sealed, object_fields, same, time_utc, utc_now


_GROUP_NAME = f"rg-{ENVIRONMENT}"
_SUB_SCOPE = f"/subscriptions/{SUBSCRIPTION}"
_BUS_NAME = f"sb-{ENVIRONMENT}-{SUBSCRIPTION[:8]}"
_BUS_ID = f"{_GROUP}/providers/{_NAMESPACE}/{_BUS_NAME}"
_BUS_RULES = f"{_NAMESPACE}/networkRuleSets"
_BUS_LINK = f"{_NAMESPACE}/privateLinkResources"
_ZONES = {"privatelink.servicebus.windows.net", "privatelink.servicebus.azure.net"}
_GRANT_ROLES = {
    *(f"{role}-{tenant}" for tenant in ("a", "b") for role in ("blob-writer", "blob-reader", "bus-sender", "bus-receiver")),
    "blob-observer-a", "bus-observer-a",
}
_EMPTY_BUS_LISTS = ("bus-privateEndpointConnections.json", "bus-queues.json", "bus-topics.json")
_DIAGNOSTICS = "bus-diagnostic-settings.json"
_POLICY_DIAG_NAME = "setByPolicy-MCAPSGovernance"
_POLICY_DIAG_TYPE = "Microsoft.Insights/diagnosticSettings"
_POLICY_DIAG_ID = f"{_BUS_ID}/providers/{_POLICY_DIAG_TYPE}/{_POLICY_DIAG_NAME}"
_POLICY_WORKSPACE_ID = (
    f"{_SUB_SCOPE}/resourceGroups/McapsGovernance/providers/"
    "Microsoft.OperationalInsights/workspaces/mcaps446cafb940cd87f2fdb7-la"
)
_READS = ("group.json", "resources.json", "identities.json", "bus-namespace.json", "bus-rules.json", "bus-link.json",
          *_EMPTY_BUS_LISTS, _DIAGNOSTICS, "roles-descendants.json", "roles-effective.json")
_CAPTURE_VERSION = 2
_MG = re.compile(r"/providers/microsoft\.management/managementgroups/[a-z0-9._-]+", re.ASCII)
_ROLE = "Microsoft.Authorization/roleAssignments"
_ROLE_FIELDS = {"scope", "principalId", "principalType", "roleDefinitionId", "condition", "conditionVersion",
                "delegatedManagedIdentityResourceId", "description", "createdBy", "createdOn", "updatedBy", "updatedOn"}


def _scope(doc):
    object_fields(doc, "version", "subscription_id", "resource_group_id", "location", "topology", "stage",
                  "deployment_run", "expires_at", "tenant_id", "network_default_action")
    check(type(doc["version"]) is int and doc["version"] == 1 and doc["subscription_id"] == SUBSCRIPTION
          and _id(doc["resource_group_id"], _GROUP) and doc["location"] == _LOCATION
          and doc["topology"] == "held" and doc["stage"] == "foundation" and _uuid(doc["tenant_id"])
          and doc["network_default_action"] in ("Deny", "Allow"), "readback-scope")
    run, expiry = doc["deployment_run"], doc["expires_at"]
    check(isinstance(run, str) and _RUN.fullmatch(run) and isinstance(expiry, str) and _EXPIRY.fullmatch(expiry),
          "readback-lifecycle")
    start = datetime.strptime(run, "p3-ediha-%Y%m%dt%H%Mz").replace(tzinfo=timezone.utc)
    stop = datetime.fromisoformat(expiry[:-1] + "+00:00")
    check(start < stop <= start + timedelta(hours=8), "readback-window")
    return start, stop


def _model(doc, path, kind):
    return (isinstance(doc, dict) and _id(doc.get("id"), path)
            and _id(doc.get("type"), kind) and doc.get("name") == path.rsplit("/", 1)[-1])


def _group(doc, spec):
    check(_model(doc, _GROUP, spec["type"]) and doc.keys() <= {
        "id", "name", "type", "location", "tags", "properties", "managedBy"
    } and doc.get("location") == spec["location"] and doc.get("tags") == spec["tags"]
          and doc.get("managedBy") is None and doc.get("properties") == {"provisioningState": "Succeeded"},
          "readback-group")


def _resource_list(rows, expected):
    expected = {path.lower(): (path, spec) for path, spec in expected.items()
                if path not in (_GROUP, f"{_BUS_ID}/networkRuleSets/default")}
    check(type(rows) is list and len(rows) == len(expected), "readback-inventory")
    for row in rows:
        entry = expected.pop(row["id"].lower(), None)
        check(entry is not None, "readback-inventory")
        path, spec = entry
        check(_model(row, path, spec["type"]) and row["location"] == spec["location"]
              and row["tags"] == spec["tags"] and row["resourceGroup"] == _GROUP_NAME
              and row["provisioningState"] == "Succeeded"
              and all(row.get(field) is None for field in ("managedBy", "identity", "plan", "kind", "extendedLocation", "properties"))
              and row.keys() <= {"id", "name", "type", "location", "tags", "resourceGroup", "provisioningState",
                                 "createdTime", "changedTime", "sku", "managedBy", "identity", "plan", "kind",
                                 "extendedLocation", "properties"}, "readback-inventory")
        sku = row.get("sku")
        if spec["type"] == _NAMESPACE:
            check(isinstance(sku, dict) and all(sku.get(key) is None for key in ("family", "model", "size"))
                  and same({key: value for key, value in sku.items() if key not in ("family", "model", "size")},
                           {"name": "Premium", "tier": "Premium", "capacity": 1}), "readback-inventory-sku")
        else:
            check(sku is None, "readback-inventory-sku")


def _identities(rows, tenant, expected):
    check(type(rows) is list and len(rows) == len(_ROLES), "readback-identity-inventory")
    pending = {f"id-{ENVIRONMENT}-{role}": role for role in _ROLES}
    ids, seen = {}, set()
    for row in rows:
        name = row["name"]
        role = pending.pop(name, None)
        path = f"{_GROUP}/providers/{_IDENTITY}/{name}"
        check(role is not None and _model(row, path, _IDENTITY), "readback-identity-inventory")
        spec = expected[path]
        check(row.keys() <= {"id", "name", "type", "location", "resourceGroup", "tags", "tenantId",
                             "clientId", "principalId", "assignmentRestrictions", "isolationScope"}
              and row["location"] == spec["location"] and row["tags"] == spec["tags"]
              and row["resourceGroup"] == _GROUP_NAME and row["tenantId"] == tenant
              and row.get("isolationScope", "None") == "None"
              and row.get("assignmentRestrictions", {"providers": []}) == {"providers": []}, "readback-identity-scope")
        client, principal = row["clientId"], row["principalId"]
        check(_uuid(client) and _uuid(principal) and client != principal and not {client, principal} & seen,
              "readback-identity-uuid")
        seen.update((client, principal))
        ids[role] = {"client_id": client, "principal_id": principal}
    return ids, seen


def _namespace(doc, spec):
    check(_model(doc, _BUS_ID, _NAMESPACE) and doc.keys() <= {"id", "name", "type", "location", "tags", "sku", "properties"}
          and doc.get("location") == spec["location"] and doc.get("tags") == spec["tags"]
          and same(doc.get("sku"), spec["sku"] | {"tier": "Premium"}), "readback-bus-namespace")
    props = doc["properties"]
    controls = spec["properties"] | {"provisioningState": "Succeeded", "status": "Active", "zoneRedundant": True}
    check(same({key: props.get(key) for key in controls}, controls)
          and props.keys() <= controls.keys() | {"createdAt", "updatedAt", "metricId", "errors",
                                               "geoDataReplication", "serviceBusEndpoint"}
          and props.get("errors", []) == [], "readback-bus-controls")
    endpoint = props.get("serviceBusEndpoint")
    check(isinstance(endpoint, str) and re.fullmatch(
        rf"https://{re.escape(_BUS_NAME)}\.servicebus\.(?:windows|azure)\.net(?::443)?/", endpoint), "readback-bus-endpoint")
    if "geoDataReplication" in props:
        check(same(props["geoDataReplication"], {
            "locations": [{"locationName": _LOCATION, "replicaState": "Ready", "roleType": "Primary"}],
            "maxReplicationLagDurationInSeconds": 0,
        }), "readback-bus-replication")


def _rules(doc, action, spec):
    check(_model(doc, f"{_BUS_ID}/networkRuleSets/default", _BUS_RULES)
          and doc.keys() <= {"id", "name", "type", "location", "properties"} and doc.get("location") == _LOCATION,
          "readback-bus-rules-scope")
    # ARM has returned Allow with the public plane disabled; accept it only when expressly pinned.
    check(same(doc["properties"], spec["properties"] | {"defaultAction": action, "ipRules": [], "virtualNetworkRules": []}),
          "readback-bus-rules")


def _page(doc):
    check(type(doc) is dict and doc.keys() <= {"value", "nextLink"} and doc.get("nextLink") is None
          and type(doc.get("value")) is list, "readback-incomplete-list")
    return doc["value"]


def _zones(doc):
    rows = _page(doc)
    check(len(rows) == 1, "readback-bus-link")
    row = rows[0]
    object_fields(row, "id", "name", "type", "properties")
    path = f"{_BUS_ID}/privateLinkResources/namespace"
    # The 2024-01-01 list has returned the exact resource ID without its leading slash.
    check((_model(row, path, _BUS_LINK) or _model(row, path[1:], _BUS_LINK)), "readback-bus-link")
    props = row["properties"]
    object_fields(props, "groupId", "requiredMembers", "requiredZoneNames")
    check(props["groupId"] == "namespace" and props["requiredMembers"] == ["namespace"], "readback-bus-link")
    zones = props["requiredZoneNames"]
    check(type(zones) is list and 1 <= len(zones) <= len(_ZONES) and all(isinstance(z, str) and z in _ZONES for z in zones)
          and len(set(zones)) == len(zones), "readback-bus-zones")
    return zones


def _diagnostics(doc):
    rows = _page(doc)
    if not rows:
        return
    check(len(rows) == 1, "readback-bus-diagnostics")
    row = rows[0]
    check(_model(row, _POLICY_DIAG_ID, _POLICY_DIAG_TYPE)
          and row.keys() <= {"id", "name", "type", "location", "kind", "identity", "tags", "systemData", "properties"}
          and row.get("location") in (None, _LOCATION)
          and all(row.get(key) is None for key in ("kind", "identity", "tags")), "readback-bus-diagnostics")
    props = row.get("properties")
    check(isinstance(props, dict)
          and props.keys() <= {"workspaceId", "storageAccountId", "serviceBusRuleId", "eventHubAuthorizationRuleId",
                               "eventHubName", "marketplacePartnerId", "logAnalyticsDestinationType", "logs", "metrics"}
          and _id(props.get("workspaceId"), _POLICY_WORKSPACE_ID)
          and all(props.get(key) is None for key in ("storageAccountId", "serviceBusRuleId",
                                                     "eventHubAuthorizationRuleId", "eventHubName",
                                                     "marketplacePartnerId"))
          and props.get("logAnalyticsDestinationType") in (None, "AzureDiagnostics"), "readback-bus-diagnostics")
    logs, metrics = props.get("logs"), props.get("metrics")
    check(type(logs) is list and type(metrics) is list
          and [entry.get("categoryGroup") or entry.get("category")
               for entry in logs if isinstance(entry, dict) and entry.get("enabled") is True] == ["allLogs"]
          and all(isinstance(entry, dict) and type(entry.get("enabled")) is bool
                  for entry in [*logs, *metrics])
          and all(entry.get("enabled") is False for entry in metrics), "readback-bus-diagnostics")


def _inherited(rows, identity_ids, *, arm):
    check(type(rows) is list, "readback-rbac-list")
    assignments = {}
    for row in rows:
        if arm:
            object_fields(row, "id", "name", "type", "properties")
            props = row["properties"]
            check(props.keys() <= _ROLE_FIELDS, "readback-rbac-assignment")
        else:
            props = row
            check(props.keys() <= _ROLE_FIELDS | {"id", "name", "type", "principalName", "roleDefinitionName"},
                  "readback-rbac-assignment")
        scope, subject, name = props["scope"].lower(), props["principalId"].lower(), row["name"].lower()
        check(scope == _SUB_SCOPE or _MG.fullmatch(scope), "readback-non-inherited-rbac")
        check(_uuid(subject) and subject not in identity_ids, "readback-identity-rbac")
        delegated = props.get("delegatedManagedIdentityResourceId")
        check(delegated is None or (isinstance(delegated, str) and not delegated.lower().startswith(_GROUP.lower() + "/")),
              "readback-identity-rbac")
        path = f"{scope}/providers/{_ROLE}/{name}"
        definition = props["roleDefinitionId"].lower()
        prefix, _, role = definition.rpartition("/")
        check(_uuid(name) and _id(row["id"], path) and _id(row["type"], _ROLE) and path not in assignments
              and _uuid(role) and prefix == f"{_SUB_SCOPE}/providers/microsoft.authorization/roledefinitions"
              and props["principalType"] in ("User", "Group", "ServicePrincipal", "ForeignGroup", "Device"),
              "readback-rbac-assignment")
        assignments[path] = (subject, definition, props["principalType"],
                             *(props.get(key) for key in ("condition", "conditionVersion", "delegatedManagedIdentityResourceId")))
    return assignments


def verify(directory, scope_pin, capture_pin, *, clock=utc_now):
    try:
        with evidence_directory(directory) as fd:
            def read(name, pin, limit=128 * 1024):
                check(isinstance(pin, str) and _SHA.fullmatch(pin), "readback-pin")
                raw = load_sealed(name, dir_fd=fd, limit=limit)
                check(P2.digest(raw) == pin, "readback-digest")
                return decode(raw)

            scope = read("scope.json", scope_pin, 4096)
            start, stop = _scope(scope)
            capture = read("capture.json", capture_pin, 4096)
            object_fields(capture, "version", "scope_sha256", "captured_at", "reads")
            check(type(capture["version"]) is int and capture["version"] == _CAPTURE_VERSION
                  and capture["scope_sha256"] == scope_pin, "readback-capture-scope")
            captured = time_utc(capture["captured_at"])
            check(start <= captured <= clock() < stop, "readback-window")
            object_fields(capture["reads"], *_READS)
            reads = {name: read(name, capture["reads"][name]) for name in _READS}
            expected = _inventory({"runId": scope["deployment_run"], "expiresAt": scope["expires_at"]})
            _group(reads["group.json"], expected[_GROUP])
            _resource_list(reads["resources.json"], expected)
            identities, identity_ids = _identities(reads["identities.json"], scope["tenant_id"], expected)
            _namespace(reads["bus-namespace.json"], expected[_BUS_ID])
            _rules(reads["bus-rules.json"], scope["network_default_action"], expected[f"{_BUS_ID}/networkRuleSets/default"])
            zones = _zones(reads["bus-link.json"])
            for name in _EMPTY_BUS_LISTS:
                check(_page(reads[name]) == [], "readback-bus-children")
            _diagnostics(reads[_DIAGNOSTICS])
            descendants = _inherited(_page(reads["roles-descendants.json"]), identity_ids, arm=True)
            effective = _inherited(reads["roles-effective.json"], identity_ids, arm=False)
            check(descendants == effective, "readback-rbac-drift")
            check(captured <= clock() < stop, "readback-window")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, P2.Failure):
        raise Rejected("readback-invalid-capture") from None

    return {
        "version": _CAPTURE_VERSION, "status": "held-foundation-readbacks-verified", "scope_sha256": scope_pin,
        "capture_sha256": capture_pin, "deployment_run": scope["deployment_run"], "expires_at": scope["expires_at"],
        "identities": identities,
        "dependency_pins": {
            "bootstrapPrincipalId": identities["bootstrap"]["principal_id"],
            "heldPrincipalIds": {f"id-{ENVIRONMENT}-{role}": identities[role]["principal_id"] for role in sorted(_GRANT_ROLES)},
            "serviceBusPrivateDnsZones": zones,
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("scope_sha256")
    parser.add_argument("capture_sha256")
    args = parser.parse_args(argv)
    try:
        emit(verify(args.directory, args.scope_sha256, args.capture_sha256))
        return 0
    except Rejected as exc:
        emit({"version": _CAPTURE_VERSION, "status": "rejected", "step": str(exc)})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
