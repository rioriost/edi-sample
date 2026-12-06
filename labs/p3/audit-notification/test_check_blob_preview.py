from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID, uuid5

from check_blob_preview import main, verify
from check_namespace import CheckFailed
from test_check_blob_scope import (
    ACCOUNT, ADDRESS, ASSIGNMENTS, BLOB_ADD, BLOB_READ, CONTAINER, CREATE, DEFINITION,
    ENDPOINT, ENV, EXPIRY, GROUP, IDENTITIES, LINK, NAME, NIC, NO_LIST, NOW, OWNER, READER,
    RECORD, SUBNET, VNET, ZONE, ZONE_GROUP, fixture_id,
)


TAGS = {"azd-env-name": ENV, "purpose": "p3-audit-notices", "owner": OWNER, "expiresAt": EXPIRY}
PREFIX = "10.76.16.0/27"
ARM_GUID_NAMESPACE = UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830")


def snapshot(resource_id, resource_type, **fields):
    return {"id": resource_id, "type": resource_type, **fields}


def foundation_snapshots():
    regional = {"location": "japaneast", "tags": TAGS}
    global_ = {"location": "global", "tags": TAGS}
    return [
        snapshot(GROUP, "Microsoft.Resources/resourceGroups", name=f"rg-{ENV}", **regional),
        snapshot(ACCOUNT, "Microsoft.Storage/storageAccounts", name=NAME, kind="StorageV2",
                 sku={"name": "Standard_ZRS"}, **regional, properties={
                     "accessTier": "Hot", "publicNetworkAccess": "Disabled", "allowBlobPublicAccess": False,
                     "allowSharedKeyAccess": False, "defaultToOAuthAuthentication": True,
                     "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2",
                     "allowCrossTenantReplication": False,
                     "encryption": {"keySource": "Microsoft.Storage", "requireInfrastructureEncryption": True},
                     "networkAcls": {"bypass": "None", "defaultAction": "Deny", "ipRules": [],
                                     "virtualNetworkRules": [], "resourceAccessRules": []},
                 }),
        snapshot(CONTAINER, "Microsoft.Storage/storageAccounts/blobServices/containers",
                 name="p3-audit-notices", properties={"publicAccess": "None"}),
        snapshot(VNET, "Microsoft.Network/virtualNetworks", name=f"vnet-{ENV}", **regional, properties={
            "addressSpace": {"addressPrefixes": [PREFIX]},
            "privateEndpointVNetPolicies": "Disabled",
            "subnets": [{"name": "snet-endpoints", "properties": {
                "addressPrefix": PREFIX, "defaultOutboundAccess": False,
                "privateEndpointNetworkPolicies": "Disabled",
            }}],
        }),
        snapshot(ENDPOINT, "Microsoft.Network/privateEndpoints", name=f"pe-{ENV}", **regional, properties={
            "ipVersionType": "IPv4", "subnet": {"id": SUBNET},
            "privateLinkServiceConnections": [{"name": "blob", "properties": {
                "privateLinkServiceId": ACCOUNT, "groupIds": ["blob"],
            }}],
        }),
        snapshot(ZONE_GROUP, "Microsoft.Network/privateEndpoints/privateDnsZoneGroups", name="default",
                 properties={"privateDnsZoneConfigs": [{"name": "blob", "properties": {"privateDnsZoneId": ZONE}}]}),
        snapshot(ZONE, "Microsoft.Network/privateDnsZones", name="privatelink.blob.core.windows.net", **global_),
        snapshot(LINK, "Microsoft.Network/privateDnsZones/virtualNetworkLinks", name=f"link-{ENV}", **global_,
                 properties={"virtualNetwork": {"id": VNET}, "registrationEnabled": False,
                             "resolutionPolicy": "Default"}),
    ]


def identity_snapshots():
    return [snapshot(path, "Microsoft.ManagedIdentity/userAssignedIdentities", location="japaneast", tags=TAGS)
            for path in IDENTITIES]


def dns_record():
    return snapshot(RECORD, "Microsoft.Network/privateDnsZones/A",
                    properties={"ttl": 10, "aRecords": [{"ipv4Address": ADDRESS}]})


def nic_snapshot():
    return snapshot(NIC, "Microsoft.Network/networkInterfaces", properties={"privateEndpoint": {"id": ENDPOINT}})


def grant_fixtures():
    pins = {"createRoleId": CREATE, "readRoleId": READER}
    definitions = {}
    rows = []
    for label, role_id, action, description in (
        ("create", CREATE, BLOB_ADD, "Create new objects in the P3 audit notice trial."),
        ("read", READER, BLOB_READ, "Read known objects in the P3 audit notice trial. Grants must exclude Blob.List."),
    ):
        role_path = f"{GROUP}{DEFINITION}/{role_id}"
        definitions[label] = role_path
        rows.append(snapshot(role_path, "Microsoft.Authorization/roleDefinitions", name=role_id, properties={
            "type": "CustomRole", "roleName": f"p3-audit-notices-{label}-{role_id}", "description": description,
            "assignableScopes": [GROUP],
            "permissions": [{"actions": [], "notActions": [], "dataActions": [action], "notDataActions": []}],
        }))
    for purpose, client_id, principal_id in IDENTITIES.values():
        pins[purpose] = {"clientId": client_id, "principalId": principal_id}
        reader = purpose != "publisher"
        definition = definitions["read" if reader else "create"]
        grant_id = uuid5(ARM_GUID_NAMESPACE, f"{CONTAINER}-{principal_id}-{definition}")
        props = {"principalType": "ServicePrincipal", "principalId": principal_id, "roleDefinitionId": definition}
        if reader:
            props.update(condition=NO_LIST, conditionVersion="2.0")
        rows.append(snapshot(f"{ASSIGNMENTS}/{grant_id}", "Microsoft.Authorization/roleAssignments",
                             name=str(grant_id), properties=props))
    return rows, json.dumps(pins)


def report(snapshots, phase="create", *, nested=False):
    changes = [{
        "resourceId": row["id"], "changeType": "Create" if phase == "create" else "NoChange",
        "before": None if phase == "create" else deepcopy(row), "after": deepcopy(row),
    } for row in snapshots]
    details = {"changes": changes}
    return {"status": "Succeeded", **({"properties": details} if nested else details)}


def ignored(state):
    return {"resourceId": state["id"], "changeType": "Ignore", "before": deepcopy(state), "after": deepcopy(state)}


def changes(document):
    return document.get("properties", document)["changes"]


def after(document, resource_id):
    return next(row["after"] for row in changes(document) if row["resourceId"] == resource_id)


class NoticeBlobPreviewTest(unittest.TestCase):
    def check(self, document, stage="foundation", phase="create", *, clock=lambda: NOW, **kwargs):
        return verify(document, ACCOUNT, OWNER, EXPIRY, stage, phase, clock, **kwargs)

    def assert_verified(self, document, stage, phase, count, **kwargs):
        result = self.check(document, stage, phase, **kwargs)
        expected = {"status": "verified", "stage": stage, "phase": phase, "resourceCount": count,
                    "changeType": "Create" if phase == "create" else "NoChange"}
        self.assertEqual({key: result[key] for key in expected}, expected)

    def test_foundation_create_and_rest_no_change(self):
        self.assert_verified(report(foundation_snapshots()), "foundation", "create", 8)
        document = report(foundation_snapshots(), "reapply", nested=True)
        changes(document)[0]["delta"] = []
        changes(document)[1]["delta"] = None
        self.assert_verified(document, "foundation", "reapply", 8)

    def test_storage_create_accepts_omitted_empty_acl_lists_only(self):
        snapshots = foundation_snapshots()
        snapshots[1]["properties"]["networkAcls"] = {"bypass": "None", "defaultAction": "Deny"}
        self.assert_verified(report(snapshots), "foundation", "create", 8)
        with self.assertRaisesRegex(CheckFailed, "^notice_preview_payload_mismatch$"):
            self.check(report(snapshots, "reapply"), phase="reapply")
        for field, value in (
            ("ipRules", [{"value": "192.0.2.0/24", "action": "Allow"}]),
            ("virtualNetworkRules", None),
            ("resourceAccessRules", [{"resourceId": VNET}]),
            ("bypass", "AzureServices"),
            ("defaultAction", "Allow"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(CheckFailed, "^notice_preview_payload_mismatch$"):
                document = report(snapshots)
                after(document, ACCOUNT)["properties"]["networkAcls"][field] = value
                self.check(document)

    def test_access_stages_count_only_required_rows(self):
        foundation = foundation_snapshots()
        identities = identity_snapshots()
        grants, pins = grant_fixtures()
        for phase in ("create", "reapply"):
            with self.subTest(stage="identities", phase=phase):
                document = report(identities, phase)
                self.assert_verified(document, "identities", phase, 3)
                changes(document).extend(map(ignored, foundation))
                self.assert_verified(document, "identities", phase, 3)
            with self.subTest(stage="grants", phase=phase):
                document = report(grants, phase, nested=True)
                changes(document).extend(map(ignored, foundation + identities))
                self.assert_verified(document, "grants", phase, 5, access_pins=pins)

    def test_incomplete_or_extra_resource_ids_cannot_pass(self):
        valid = report(foundation_snapshots())
        rows = changes(valid)
        duplicate = {**rows[1], "resourceId": rows[1]["resourceId"].upper()}
        wrong_container = {**rows[2], "resourceId": CONTAINER + "-other",
                           "after": {**rows[2]["after"], "id": CONTAINER + "-other", "name": "p3-audit-notices-other"}}
        for label, document in (
            ("missing changes", {"status": "Succeeded"}),
            ("empty changes", {**valid, "changes": []}),
            ("missing resource", {**valid, "changes": rows[:-1]}),
            ("case-insensitive duplicate", {**valid, "changes": rows + [duplicate]}),
            ("different container", {**valid, "changes": rows[:2] + [wrong_container] + rows[3:]}),
            ("unreviewed resource", {**valid, "changes": rows + [wrong_container]}),
        ):
            with self.subTest(label=label), self.assertRaises(CheckFailed):
                self.check(document)

    def test_create_rejects_wrong_operations_and_invalid_payloads(self):
        valid = report(foundation_snapshots())
        rows = changes(valid)
        account = rows[1]
        for patch in (
            *({"changeType": kind} for kind in ("Modify", "Delete", "Deploy", "Unsupported", "Ignore")),
            {"changeType": "NoChange", "before": account["after"]},
            {"before": account["after"]},
            {"after": None},
            {"after": {**account["after"], "id": ACCOUNT + "other"}},
            {"after": {**account["after"], "type": "Microsoft.Storage/storageAccounts/blobServices"}},
            {"unsupportedReason": "resource could not be evaluated"},
        ):
            with self.subTest(patch=patch), self.assertRaises(CheckFailed):
                self.check({**valid, "changes": rows[:1] + [{**account, **patch}] + rows[2:]})

    def test_no_change_must_have_equal_snapshots_and_no_delta(self):
        valid = report(foundation_snapshots(), "reapply")
        rows = changes(valid)
        account = rows[1]
        for patch in (
            {"changeType": "Create", "before": None},
            {"before": None},
            {"before": None, "after": None},
            {"before": {**account["before"], "tags": {**TAGS, "owner": "other-owner"}}},
            {"delta": [{"path": "properties.allowSharedKeyAccess", "propertyChangeType": "Modify"}]},
        ):
            with self.subTest(patch=patch), self.assertRaises(CheckFailed):
                self.check({**valid, "changes": rows[:1] + [{**account, **patch}] + rows[2:]}, phase="reapply")

    def test_foundation_rejects_unsafe_templates_labeled_create(self):
        for path, keys, value in (
            (ACCOUNT, ("properties", "allowSharedKeyAccess"), True),
            (ACCOUNT, ("properties", "networkAcls", "bypass"), "AzureServices"),
            (CONTAINER, ("properties", "publicAccess"), "Blob"),
            (VNET, ("properties", "subnets", 0, "properties", "defaultOutboundAccess"), True),
            (ENDPOINT, ("properties", "privateLinkServiceConnections", 0, "properties", "groupIds"), ["file"]),
            (ZONE_GROUP, ("properties", "privateDnsZoneConfigs", 0, "properties", "privateDnsZoneId"), ZONE + "-other"),
            (LINK, ("properties", "registrationEnabled"), True),
        ):
            with self.subTest(path=path, keys=keys):
                document = report(foundation_snapshots())
                prop = after(document, path)
                for key in keys[:-1]:
                    prop = prop[key]
                prop[keys[-1]] = value
                with self.assertRaises(CheckFailed):
                    self.check(document)

    def test_ignore_is_only_for_exact_prerequisites_in_the_appropriate_stage(self):
        foundation = foundation_snapshots()
        identities = identity_snapshots()
        for stage, required, extra, pin in (
            ("foundation", foundation, nic_snapshot(), NIC),
            ("foundation", foundation, dns_record(), None),
            ("identities", identities, {**foundation[1], "id": ACCOUNT + "other"}, None),
            ("identities", identities, {**foundation[0], "id": GROUP + "-other"}, None),
            ("identities", identities, {**identities[0], "id": identities[0]["id"].upper()}, None),
        ):
            with self.subTest(stage=stage, path=extra["id"]), self.assertRaises(CheckFailed):
                document = report(required)
                changes(document).append(ignored(extra))
                self.check(document, stage, observed_nic_id=pin)

    def test_foundation_reapply_ignores_only_the_pinned_nic_and_known_record(self):
        document = report(foundation_snapshots(), "reapply")
        changes(document).extend([ignored(nic_snapshot()), ignored(dns_record())])
        self.assert_verified(document, "foundation", "reapply", 8, observed_nic_id=NIC)
        for pin in (None, NIC + "-other"):
            with self.subTest(pin=pin), self.assertRaises(CheckFailed):
                self.check(document, phase="reapply", observed_nic_id=pin)
        foreign_nic = NIC.replace(ENV, ENV + "-other")
        for extra, pin in (
            ({**nic_snapshot(), "id": foreign_nic}, foreign_nic),
            ({**dns_record(), "id": RECORD + "-other"}, NIC),
        ):
            with self.subTest(path=extra["id"]), self.assertRaises(CheckFailed):
                foreign = report(foundation_snapshots(), "reapply")
                changes(foreign).append(ignored(extra))
                self.check(foreign, phase="reapply", observed_nic_id=pin)

    def test_ignored_dns_record_cannot_hide_ambiguous_evidence_or_drift(self):
        record = dns_record()
        valid = report(foundation_snapshots(), "reapply")
        unchanged = ignored(record)
        self.assert_verified({**valid, "changes": changes(valid) + [unchanged]}, "foundation", "reapply", 8)
        wrong_id = {**record, "id": RECORD + "-other"}
        for patch in (
            {"before": None, "after": None},
            {"before": None},
            {"after": None},
            {"after": {**record, "properties": {**record["properties"], "ttl": 30}}},
            {"before": wrong_id, "after": wrong_id},
            {"delta": [{"path": "properties.ttl", "propertyChangeType": "Modify"}]},
        ):
            with self.subTest(patch=patch), self.assertRaises(CheckFailed):
                self.check({**valid, "changes": changes(valid) + [{**unchanged, **patch}]}, phase="reapply")

    def test_grants_cannot_expand_scope_permissions_or_reader_listing(self):
        grants, pins = grant_fixtures()
        for index, key, value in (
            (0, "assignableScopes", [GROUP.split("/resourceGroups/")[0]]),
            (1, "permissions", [{"actions": [], "notActions": [], "dataActions": [BLOB_READ, BLOB_ADD],
                                 "notDataActions": []}]),
            (2, "principalId", fixture_id(99)),
            (3, "condition", None),
            (4, "conditionVersion", "1.0"),
        ):
            with self.subTest(index=index, key=key), self.assertRaises(CheckFailed):
                document = report(grants)
                changes(document)[index]["after"]["properties"][key] = value
                self.check(document, "grants", access_pins=pins)

    def test_unsuccessful_or_incomplete_previews_fail_at_either_envelope_level(self):
        for key, value in (
            ("error", {"code": "InvalidTemplate"}),
            ("diagnostics", [{"code": "IncompleteAnalysis"}]),
            ("potentialChanges", [{"resourceId": ACCOUNT}]),
        ):
            for nested in (False, True):
                with self.subTest(key=key, nested=nested), self.assertRaises(CheckFailed):
                    document = report(foundation_snapshots(), nested=True)
                    (document["properties"] if nested else document)[key] = value
                    self.check(document)
        with self.assertRaises(CheckFailed):
            self.check({**report(foundation_snapshots()), "status": "Failed"})

    def test_expiry_is_exclusive(self):
        cutoff = datetime(2026, 12, 1, 22, tzinfo=timezone.utc)
        document = report(foundation_snapshots())
        with self.assertRaisesRegex(CheckFailed, "^notice_scope_expired$"):
            self.check(document, clock=lambda: cutoff)
        times = iter((NOW, cutoff))
        with self.assertRaisesRegex(CheckFailed, "^notice_scope_expired$"):
            self.check(document, clock=lambda: next(times))

    def test_cli_pins_raw_receipt_and_rejects_duplicate_fields(self):
        body = json.dumps(report(identity_snapshots())).encode("utf-8")
        digest = hashlib.sha256(body).hexdigest()
        with tempfile.TemporaryDirectory() as folder, patch("check_blob_preview.datetime", wraps=datetime) as local:
            local.now.return_value = NOW
            path = Path(folder) / "preview.json"
            args = ["identities", "create", ACCOUNT, OWNER, EXPIRY, str(path)]
            for content, pins, reason in (
                (body, ["--expect-sha256", digest], None),
                (body + b"\n", ["--expect-sha256", digest], "notice_preview_digest_mismatch"),
                (b'{"status":"Failed",' + body[1:], [], "ambiguous_arm_json"),
            ):
                with self.subTest(reason=reason):
                    path.write_bytes(content)
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        status = main(args + pins)
                    if reason is None:
                        self.assertEqual(status, 0)
                        self.assertEqual(json.loads(stdout.getvalue())["sha256"], digest)
                        self.assertEqual(stderr.getvalue(), "")
                    else:
                        self.assertEqual((status, stdout.getvalue()), (2, ""))
                        self.assertEqual(stderr.getvalue(), f"P3 notice preview: {reason}\n")


if __name__ == "__main__":
    unittest.main()
