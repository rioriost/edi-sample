"""Verify approved, direct Blob role bindings without granting access."""

import json

from check_namespace import AUTH, CheckFailed, arm_id, child, fields, identity_uuid, require, single_object, unique_fields


IDENTITIES = ("publisher", "readback", "monitor")
ROLES = ("createRoleId", "readRoleId")
IDENTITY_API = "2024-11-30"
AUTH_API = "2022-04-01"
BLOB_DATA = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs"
BLOB_CREATE = f"{BLOB_DATA}/add/action"
BLOB_READ = f"{BLOB_DATA}/read"
NO_LIST = f"!(ActionMatches{{'{BLOB_READ}'}} AND SubOperationMatches{{'Blob.List'}})"


def parse_access_pins(raw):
    reason = "invalid_notice_blob_access_pins"
    require(type(raw) is str and len(raw) <= 2048, reason)
    try:
        pins = json.loads(raw, object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise CheckFailed(reason) from None
    require(type(pins) is dict and pins.keys() == set(IDENTITIES + ROLES), reason)
    ids = [pins[key] for key in ROLES]
    for role in IDENTITIES:
        identity = pins[role]
        require(type(identity) is dict and identity.keys() == {"clientId", "principalId"}, reason)
        ids.extend((identity["clientId"], identity["principalId"]))
    require(all(identity_uuid(value) for value in ids) and len(ids) == len(set(ids)), reason)
    return pins


def verify_blob_access(get, group, scope, environment, tags, pins, *, require_unassigned=False):
    tenants = set()
    for purpose in IDENTITIES:
        name = f"id-{environment}-{purpose}"
        path = f"{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}"
        resource = get(path, IDENTITY_API, "notice_blob_identity_read_failed")
        props = child(resource, "properties")
        tenant = props.get("tenantId")
        require(arm_id(resource.get("id"), path) and fields(resource, name=name, location="japaneast", tags=tags)
                and fields(props, **pins[purpose])
                and identity_uuid(tenant), "notice_blob_identity_mismatch")
        tenants.add(tenant)
    require(len(tenants) == 1, "notice_blob_identity_mismatch")

    subscription = group.split("/resourceGroups/", 1)[0]
    definitions = {}
    for role, data_action in zip(ROLES, (BLOB_CREATE, BLOB_READ)):
        role_id = pins[role]
        path = f"{AUTH}/roleDefinitions/{role_id}"
        accepted_ids = (group + path, subscription + path)
        definitions[role] = accepted_ids
        if require_unassigned:
            continue
        resource = get(accepted_ids[0], AUTH_API, "notice_blob_role_definition_read_failed")
        props = child(resource, "properties")
        assignable = props.get("assignableScopes")
        permission = single_object(props.get("permissions"))
        require(arm_id(resource.get("id"), *accepted_ids) and fields(resource, name=role_id)
                and fields(props, type="CustomRole")
                and type(assignable) is list and len(assignable) == 1 and arm_id(assignable[0], group)
                and fields(permission, actions=[], notActions=[], dataActions=[data_action], notDataActions=[]),
                "notice_blob_role_definition_mismatch")

    expected = {
        pins[purpose]["principalId"]: (
            (definitions["createRoleId"], None) if purpose == "publisher" else (definitions["readRoleId"], NO_LIST)
        )
        for purpose in IDENTITIES
    }
    prefix = scope + AUTH + "/roleAssignments"
    grants = get(prefix, AUTH_API, "notice_blob_role_assignments_read_failed", at_scope=True)
    rows = grants.get("value")
    reason = "notice_blob_role_assignments_mismatch"
    require(grants.get("nextLink") is None and type(rows) is list, reason)
    matched, assignment_ids = set(), set()
    for row in rows:
        props = child(row, "properties")
        principal, grant_scope = props.get("principalId"), props.get("scope")
        require(identity_uuid(principal) and type(grant_scope) is str and grant_scope.startswith("/"), reason)
        if not arm_id(grant_scope, scope):
            require(principal not in expected, reason)
            continue
        require(not require_unassigned and principal in expected and principal not in matched, reason)
        definitions_for_grant, condition = expected[principal]
        assignment_id = row.get("name")
        require(identity_uuid(assignment_id)
                and arm_id(row.get("id"), f"{prefix}/{assignment_id}") and assignment_id not in assignment_ids
                and fields(props, principalType="ServicePrincipal")
                and arm_id(props.get("roleDefinitionId"), *definitions_for_grant), reason)
        if condition is None:
            require(props.get("condition") is None and props.get("conditionVersion") is None, reason)
        else:
            require(fields(props, condition=condition, conditionVersion="2.0"), reason)
        matched.add(principal)
        assignment_ids.add(assignment_id)
    require(require_unassigned or matched == expected.keys(), reason)
