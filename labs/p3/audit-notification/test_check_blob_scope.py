from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_blob_scope as gate
import check_namespace


SUB = "10000000-0000-4000-8000-000000000001"
ENV = "edi-horizondb-p3-notice-feed"
NAME = "stp3notice0123456789abc"
OWNER = "synthetic-owner"
NOW = datetime(2026, 12, 1, 21, tzinfo=timezone.utc)
EXPIRY = "2026-12-01T22:00:00Z"
GROUP = f"/subscriptions/{SUB}/resourceGroups/rg-{ENV}"
ACCOUNT = f"{GROUP}/providers/Microsoft.Storage/storageAccounts/{NAME}"
NET = f"{GROUP}/providers/Microsoft.Network"
ENDPOINT = f"{NET}/privateEndpoints/pe-{ENV}"
VNET = f"{NET}/virtualNetworks/vnet-{ENV}"
SUBNET = f"{VNET}/subnets/snet-endpoints"
NIC = f"{NET}/networkInterfaces/notice-feed-nic"
ZONE_GROUP = f"{ENDPOINT}/privateDnsZoneGroups/default"
ZONE = f"{NET}/privateDnsZones/privatelink.blob.core.windows.net"
LINK = f"{ZONE}/virtualNetworkLinks/link-{ENV}"
RECORD = f"{ZONE}/A/{NAME}"
ADDRESS = "10.76.16.4"
BLOB = ACCOUNT + "/blobServices/default"
CONTAINER = BLOB + "/containers/p3-audit-notices"
REPLICATION = ACCOUNT + "/objectReplicationPolicies"
EXTENSION = "/providers/Microsoft.Insights/diagnosticSettings"
SUB_SCOPE = f"/subscriptions/{SUB}"
ACTIVITY_LOGS = SUB_SCOPE + EXTENSION
ACCOUNT_LOGS, BLOB_LOGS = ACCOUNT + EXTENSION, BLOB + EXTENSION
DEFENDER_TYPE = "Microsoft.Security/defenderForStorageSettings"
DEFENDER = f"{ACCOUNT}/providers/{DEFENDER_TYPE}/current"
SCAN_LOGS = DEFENDER + EXTENSION
DEFENDER_SETTINGS = {
    "id": DEFENDER, "name": "current", "type": DEFENDER_TYPE,
    "properties": {
        "isEnabled": True, "overrideSubscriptionLevelSettings": False,
        "malwareScanning": {"onUpload": {"isEnabled": True, "capGBPerMonth": 5000}},
        "sensitiveDataDiscovery": {"isEnabled": True},
    },
}
DEFENDER_PIN = hashlib.sha256(
    json.dumps(DEFENDER_SETTINGS, sort_keys=True, separators=(",", ":")).encode("ascii")
).hexdigest()
WORKSPACE = f"{GROUP}/providers/Microsoft.OperationalInsights/workspaces/synthetic-reviewed"
EMPTY_PIN = hashlib.sha256(b"[]").hexdigest()
PRE_ACCESS = [ACCOUNT, ENDPOINT, VNET, NIC, ZONE_GROUP, ZONE, LINK, RECORD, CONTAINER, REPLICATION]
POST_ACCESS = [ACCOUNT_LOGS, BLOB_LOGS, DEFENDER, SCAN_LOGS]
READS = PRE_ACCESS + POST_ACCESS
AUTH = "/providers/Microsoft.Authorization"
DEFINITION = AUTH + "/roleDefinitions"
ASSIGNMENTS = CONTAINER + AUTH + "/roleAssignments"
BLOB_READ = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
BLOB_ADD = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action"
NO_LIST = f"!(ActionMatches{{'{BLOB_READ}'}} AND SubOperationMatches{{'Blob.List'}})"


def fixture_id(n):
    return f"10000000-0000-4000-8000-{n:012d}"


CREATE, READER = fixture_id(10), fixture_id(11)
IDENTITIES = {
    f"{GROUP}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-{ENV}-{role}": (
        role, fixture_id(n), fixture_id(n + 10)
    )
    for role, n in (("publisher", 20), ("readback", 21), ("monitor", 22))
}
ROLE_DEFS = {GROUP + DEFINITION + "/" + role: (role, data_action)
             for role, data_action in ((CREATE, BLOB_ADD), (READER, BLOB_READ))}
API_VERSIONS = {
    GROUP: "2024-03-01",
    **dict.fromkeys((ENDPOINT, VNET, NIC, ZONE_GROUP), "2025-05-01"),
    **dict.fromkeys((ZONE, LINK, RECORD), "2024-06-01"),
    **dict.fromkeys((ACTIVITY_LOGS, ACCOUNT_LOGS, BLOB_LOGS, SCAN_LOGS), "2021-05-01-preview"),
    DEFENDER: "2026-09-01",
    **dict.fromkeys(IDENTITIES, "2024-11-30"),
    **dict.fromkeys((*ROLE_DEFS, ASSIGNMENTS), "2022-04-01"),
}


def setting(scope, name):
    return {"id": f"{scope}{EXTENSION}/{name}", "name": name, "properties": {
        "workspaceId": WORKSPACE, "logs": [{"categoryGroup": "allLogs", "enabled": True}],
    }}


def approval_pin(*ordered_rows):
    return hashlib.sha256(json.dumps(ordered_rows, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


class ActivityRouteTest(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "activity.json"
        self.workspace = WORKSPACE.replace(SUB, fixture_id(60))
        self.route = setting(SUB_SCOPE, "synthetic-activity")
        self.route["properties"] = {
            "workspaceId": self.workspace,
            "logs": [{"category": "Security", "enabled": True},
                     {"category": "Policy", "enabled": False},
                     {"category": "Administrative", "categoryGroup": None, "enabled": True}],
        }
        self.model = {"value": [self.route]}

    def save(self):
        raw = json.dumps(self.model, indent=2).encode("ascii") + b"\n"
        self.path.write_bytes(raw)
        return raw

    def test_extracts_the_exact_workspace_and_candidate_pin_from_one_saved_inventory(self):
        raw = self.save()
        with patch.object(gate, "arm_get") as arm_get, redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gate.main(["--inspect-activity-route", SUB, str(self.path)]), 0)
        arm_get.assert_not_called()
        self.assertEqual(json.loads(out.getvalue()), {
            "status": "source_route_observed", "sourceSubscriptionId": SUB,
            "diagnosticSettingId": self.route["id"], "workspaceId": self.workspace,
            "enabledCategories": ["Administrative", "Security"],
            "sourceSha256": hashlib.sha256(raw).hexdigest(),
            "candidateDiagnosticsSha256": approval_pin(self.route),
        })

    def test_rejects_unproven_source_inventory(self):
        self.save()
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_activity_diagnostics_incomplete$"):
            gate.inspect_activity_route(fixture_id(61), self.path)
        with patch.dict(self.model, nextLink="opaque"):
            self.save()
            with self.assertRaisesRegex(gate.CheckFailed, "^notice_activity_diagnostics_incomplete$"):
                gate.inspect_activity_route(SUB, self.path)
        self.path.write_bytes(b'{"value":[],"value":[]}')
        with self.assertRaisesRegex(gate.CheckFailed, "^ambiguous_arm_json$"):
            gate.inspect_activity_route(SUB, self.path)

    def test_rejects_additional_rules_destinations_and_unresolved_categories(self):
        for model, key, value in (
            (self.model, "value", [self.route, setting(SUB_SCOPE, "additional-route")]),
            (self.route["properties"], "storageAccountId", ACCOUNT),
            (self.route["properties"], "logs", [{"categoryGroup": "allLogs", "enabled": True}]),
            (self.route["properties"]["logs"][0], "enabled", "true"),
        ):
            with self.subTest(key=key), patch.dict(model, {key: value}):
                self.save()
                with self.assertRaisesRegex(gate.CheckFailed, "^notice_activity_route_mismatch$"):
                    gate.inspect_activity_route(SUB, self.path)


class ActivityWorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.subscription = fixture_id(60)
        self.workspace = WORKSPACE.replace(SUB, self.subscription)
        self.table = self.workspace + "/tables/AzureActivity"
        self.exports = self.workspace + "/dataExports"
        self.result = {
            self.workspace: {"id": self.workspace, "location": "japaneast",
                             "properties": {"provisioningState": "Succeeded", "retentionInDays": 90}},
            self.table: {"id": self.table, "properties": {"retentionInDays": 30, "totalRetentionInDays": 30}},
            self.exports: {"value": [
                {"properties": {"enable": False, "tableNames": ["AzureActivity"]}},
                {"properties": {"enable": True, "tableNames": ["Heartbeat"]}},
            ]},
        }
        self.get = self.enterContext(patch.object(gate, "arm_get", side_effect=self.respond))
        self.paths = []

    def respond(self, sub, path, version, reason):
        self.assertEqual((sub, version), (self.subscription, "2025-07-01"))
        self.paths.append(path)
        if self.result[path] is None:
            raise gate.CheckFailed(reason)
        return self.result[path]

    def test_owner_checks_the_exact_workspace_not_its_default_retention(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gate.main(["--check-activity-workspace", self.workspace]), 0)
        self.assertEqual(json.loads(out.getvalue()), {
            "status": "workspace_arm_verified", "workspaceId": self.workspace, "location": "japaneast",
            "analyticsRetentionDays": 30, "totalRetentionDays": 30, "activeAzureActivityWorkspaceExports": 0,
        })
        self.assertEqual(self.paths, [self.workspace, self.table, self.exports])

    def test_rejects_out_of_region_wrong_retention_and_active_reexport(self):
        for path, model, key, value, reason in (
            (self.workspace, self.result[self.workspace], "location", "westus2", "workspace_mismatch"),
            (self.workspace, self.result[self.workspace], "id", WORKSPACE, "workspace_mismatch"),
            (self.table, self.result[self.table]["properties"], "retentionInDays", 90, "retention_mismatch"),
            (self.table, self.result[self.table]["properties"], "totalRetentionInDays", 90, "retention_mismatch"),
            (self.table, self.result[self.table]["properties"], "totalRetentionInDays", None, "retention_mismatch"),
            (self.exports, self.result[self.exports]["value"][1]["properties"], "tableNames",
             ["Heartbeat", "azureactivity"], "onward_export"),
            (self.exports, self.result[self.exports], "nextLink", "opaque", "exports_incomplete"),
            (self.exports, self.result[self.exports]["value"][0]["properties"], "enable", None, "exports_incomplete"),
        ):
            with self.subTest(key=key, value=value), patch.dict(model, {key: value}):
                self.paths.clear()
                with self.assertRaisesRegex(gate.CheckFailed, f"^notice_activity_{reason}$"):
                    gate.check_activity_workspace(self.workspace)
                self.assertEqual(self.paths[-1], path)

    def test_rejects_wrong_scope_before_arm_and_does_not_treat_denial_as_absence(self):
        for resource in (self.workspace + "/tables/AzureActivity", self.workspace + "?api-version=bad",
                         self.workspace.replace(f"/rg-{ENV}/", "/../")):
            with self.subTest(resource=resource):
                with self.assertRaisesRegex(gate.CheckFailed, "^invalid_notice_activity_workspace_id$"):
                    gate.check_activity_workspace(resource)
        self.get.assert_not_called()
        self.result[self.exports] = None
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_activity_exports_read_failed$"):
            gate.check_activity_workspace(self.workspace)


class NoticeBlobReadbackTest(unittest.TestCase):
    def setUp(self):
        approval = {"status": "Approved"}
        tags = {"azd-env-name": ENV, "purpose": "p3-audit-notices", "owner": OWNER, "expiresAt": EXPIRY}
        self.payload = {
            ACTIVITY_LOGS: {"value": []},
            GROUP: {"id": GROUP, "name": f"rg-{ENV}", "location": "japaneast", "tags": dict(tags),
                    "properties": {"provisioningState": "Succeeded"}},
            ACCOUNT: {"id": ACCOUNT, "name": NAME, "location": "japaneast", "kind": "StorageV2",
                      "sku": {"name": "Standard_ZRS"}, "tags": dict(tags), "properties": {
                          "provisioningState": "Succeeded", "primaryLocation": "japaneast", "accessTier": "Hot",
                          "publicNetworkAccess": "Disabled", "allowBlobPublicAccess": False,
                          "allowSharedKeyAccess": False, "defaultToOAuthAuthentication": True,
                          "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2",
                          "allowCrossTenantReplication": False,
                          "encryption": {"keySource": "Microsoft.Storage", "requireInfrastructureEncryption": True},
                          "primaryEndpoints": {"blob": f"https://{NAME}.blob.core.windows.net/"},
                          "networkAcls": {"bypass": "None", "defaultAction": "Deny"},
                          "privateEndpointConnections": [{"properties": {
                              "provisioningState": "Succeeded", "privateEndpoint": {"id": ENDPOINT},
                              "privateLinkServiceConnectionState": dict(approval),
                          }}],
                      }},
            ENDPOINT: {"id": ENDPOINT, "location": "japaneast", "tags": dict(tags), "properties": {
                "provisioningState": "Succeeded", "ipVersionType": "IPv4", "subnet": {"id": SUBNET},
                "networkInterfaces": [{"id": NIC}], "privateLinkServiceConnections": [{"properties": {
                    "privateLinkServiceId": ACCOUNT, "groupIds": ["blob"],
                    "privateLinkServiceConnectionState": dict(approval),
                }}],
            }},
            VNET: {"id": VNET, "location": "japaneast", "tags": dict(tags), "properties": {
                "provisioningState": "Succeeded", "privateEndpointVNetPolicies": "Disabled",
                "addressSpace": {"addressPrefixes": ["10.76.16.0/27"]}, "virtualNetworkPeerings": [],
                "subnets": [{"id": SUBNET, "properties": {
                    "provisioningState": "Succeeded", "addressPrefix": "10.76.16.0/27",
                    "defaultOutboundAccess": False, "privateEndpointNetworkPolicies": "Disabled",
                }}],
            }},
            NIC: {"id": NIC, "location": "japaneast", "properties": {
                "provisioningState": "Succeeded", "privateEndpoint": {"id": ENDPOINT},
                "ipConfigurations": [{"properties": {
                    "provisioningState": "Succeeded", "privateIPAddressVersion": "IPv4",
                    "subnet": {"id": SUBNET}, "privateIPAddress": ADDRESS,
                }}],
            }},
            ZONE_GROUP: {"id": ZONE_GROUP, "properties": {
                "provisioningState": "Succeeded",
                "privateDnsZoneConfigs": [{"name": "blob", "properties": {"privateDnsZoneId": ZONE}}],
            }},
            ZONE: {"id": ZONE, "location": "global", "tags": dict(tags), "properties": {
                "provisioningState": "Succeeded", "numberOfVirtualNetworkLinks": 1,
                "numberOfVirtualNetworkLinksWithRegistration": 0,
            }},
            LINK: {"id": LINK, "location": "global", "tags": dict(tags), "properties": {
                "provisioningState": "Succeeded", "virtualNetworkLinkState": "Completed",
                "registrationEnabled": False, "resolutionPolicy": "Default", "virtualNetwork": {"id": VNET},
            }},
            RECORD: {"id": RECORD, "properties": {"ttl": 10, "aRecords": [{"ipv4Address": ADDRESS}]}},
            CONTAINER: {"id": CONTAINER, "name": "p3-audit-notices", "properties": {"publicAccess": "None"}},
            REPLICATION: {"value": []}, ACCOUNT_LOGS: {"value": []}, BLOB_LOGS: {"value": []},
            DEFENDER: json.loads(json.dumps(DEFENDER_SETTINGS)), SCAN_LOGS: {"value": []},
        }
        self.calls = []
        self.group_exists = b"false\n"
        self.runner = self.enterContext(patch.object(check_namespace.subprocess, "run", side_effect=self.respond))

    def respond(self, argv, **kwargs):
        if argv[:3] == ["az", "group", "exists"]:
            self.assertEqual(argv[3:], ["--subscription", SUB, "--name", f"rg-{ENV}",
                                        "--only-show-errors", "--output", "json"])
            self.calls.append("exists")
            if self.group_exists is None:
                raise subprocess.CalledProcessError(1, argv, stderr=b"untrusted-detail")
            return subprocess.CompletedProcess(argv, 0, stdout=self.group_exists)
        self.assertEqual(argv[:-1], ["az", "rest", "--method", "get", "--subscription", SUB,
                                     "--only-show-errors", "--output", "json", "--url"])
        self.assertTrue(argv[-1].startswith("https://management.azure.com/"))
        path, query = argv[-1].removeprefix("https://management.azure.com").split("?", 1)
        role_filter = "&%24filter=atScope%28%29" if path == ASSIGNMENTS else ""
        self.assertEqual(query, f"api-version={API_VERSIONS.get(path, '2025-01-01')}{role_filter}")
        self.assertEqual(kwargs["timeout"], 20)
        self.calls.append(path)
        model = self.payload[path]
        if model is None:
            raise subprocess.CalledProcessError(1, argv, stderr=b"untrusted-detail")
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(model).encode())

    def check(self, account=ACCOUNT, account_pin=EMPTY_PIN, blob_pin=EMPTY_PIN, *,
              defender_pin=DEFENDER_PIN, scan_pin=EMPTY_PIN, clock=lambda: NOW, access_pins=None):
        return gate.check(account, OWNER, EXPIRY, account_pin, blob_pin, defender_pin, scan_pin, clock,
                          access_pins=access_pins)

    def access_fixture(self):
        pins = {"createRoleId": CREATE, "readRoleId": READER}
        rows = []
        for index, (path, (purpose, client, principal)) in enumerate(IDENTITIES.items(), 40):
            ids = {"clientId": client, "principalId": principal}
            pins[purpose] = ids
            self.payload[path] = {
                "id": path, "name": path.rsplit("/", 1)[1], "location": "japaneast",
                "tags": dict(self.payload[ACCOUNT]["tags"]), "properties": ids | {"tenantId": fixture_id(99)},
            }
            creator = purpose == "publisher"
            definition = (GROUP if creator else f"/subscriptions/{SUB}") + DEFINITION
            rows.append({"id": ASSIGNMENTS + "/" + fixture_id(index), "name": fixture_id(index), "properties": {
                "scope": CONTAINER, "principalId": principal, "principalType": "ServicePrincipal",
                "roleDefinitionId": definition + "/" + (CREATE if creator else READER),
                "condition": None if creator else NO_LIST, "conditionVersion": None if creator else "2.0",
            }})
        for path, (role, action) in ROLE_DEFS.items():
            self.payload[path] = {
                "id": path if role == CREATE else f"/subscriptions/{SUB}{DEFINITION}/{role}", "name": role,
                "properties": {
                    "type": "CustomRole", "assignableScopes": [GROUP],
                    "permissions": [{"actions": [], "notActions": [], "dataActions": [action], "notDataActions": []}],
                },
            }
        self.payload[ASSIGNMENTS] = {"value": rows}
        return pins

    def test_exact_arm_gets_verify_empty_or_reviewed_diagnostic_inventories(self):
        expected = {"status": "verified", "blobHost": f"{NAME}.blob.core.windows.net",
                    "container": "p3-audit-notices", "privateIp": ADDRESS}
        self.assertEqual(self.check(), expected)
        self.assertEqual(self.calls, READS)
        self.calls.clear()
        first, second = setting(BLOB, "first"), setting(BLOB, "second")
        self.payload[BLOB_LOGS]["value"] = [second, first]
        self.assertEqual(self.check(blob_pin=approval_pin(first, second)), expected)
        self.assertEqual(self.calls, READS)

    def test_rejects_wrong_scope_and_time_before_access_and_at_final_readback(self):
        with self.assertRaisesRegex(gate.CheckFailed, "^invalid_notice_storage_id$"):
            self.check(account=ACCOUNT.replace(ENV, "edi-horizondb-p3-audit-worm"))
        with self.assertRaisesRegex(gate.CheckFailed, "^invalid_notice_diagnostic_pin$"):
            self.check(account_pin="")
        expired = NOW + timedelta(hours=1)
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_scope_expired$"):
            self.check(clock=lambda: expired)
        self.runner.assert_not_called()
        for count in (READS.index(NIC), len(READS)):
            with self.subTest(count=count):
                self.calls.clear()
                times = iter([NOW] * count + [expired])
                with self.assertRaisesRegex(gate.CheckFailed, "^notice_scope_expired$"):
                    self.check(clock=lambda: next(times))
                self.assertEqual(self.calls, READS[:count])

    def test_public_access_replication_or_wrong_private_link_target_never_pass(self):
        props = self.payload[ACCOUNT]["properties"]
        connection = self.payload[ENDPOINT]["properties"]["privateLinkServiceConnections"][0]["properties"]
        for model, key, value, reason in (
            (props, "publicNetworkAccess", "Enabled", "notice_storage_mismatch"),
            (props, "allowSharedKeyAccess", True, "notice_storage_mismatch"),
            (props["encryption"], "requireInfrastructureEncryption", False, "notice_storage_mismatch"),
            (self.payload[ACCOUNT]["sku"], "name", "Standard_GZRS", "notice_storage_mismatch"),
            (props["networkAcls"], "bypass", "AzureServices", "notice_storage_network_mismatch"),
            (connection, "groupIds", ["file"], "notice_storage_endpoint_mismatch"),
            (self.payload[CONTAINER]["properties"], "publicAccess", "Blob", "notice_container_mismatch"),
            (self.payload[REPLICATION], "value", [{"name": "unreviewed"}], "notice_replication_mismatch"),
        ):
            with self.subTest(key=key):
                original, model[key] = model[key], value
                with self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                    self.check()
                model[key] = original
                self.assertNotIn(ACCOUNT_LOGS, self.calls)
                self.calls.clear()

    def test_refuses_foreign_endpoint_references_without_following_them(self):
        endpoint = self.payload[ENDPOINT]["properties"]
        outside = NET.replace(ENV, "foreign-scope")
        for key, value, reason, checked in (
            ("subnet", {"id": SUBNET.replace(NET, outside)}, "notice_storage_endpoint_mismatch", ENDPOINT),
            ("networkInterfaces", [{"id": NIC.replace(NET, outside)}], "notice_private_nic_mismatch", VNET),
        ):
            with self.subTest(key=key), patch.dict(endpoint, {key: value}):
                self.calls.clear()
                with self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                    self.check()
                self.assertEqual(self.calls, READS[:READS.index(checked) + 1])

    def test_rejects_drift_between_vnet_nic_and_dns_bindings(self):
        network = self.payload[VNET]["properties"]
        subnet = network["subnets"][0]["properties"]
        ip = self.payload[NIC]["properties"]["ipConfigurations"][0]["properties"]
        config = self.payload[ZONE_GROUP]["properties"]["privateDnsZoneConfigs"][0]["properties"]
        for model, key, value, reason in (
            (network, "virtualNetworkPeerings", [{"id": "unexpected"}], "notice_storage_vnet_mismatch"),
            (network, "dhcpOptions", {"dnsServers": ["192.0.2.1"]}, "notice_storage_vnet_mismatch"),
            (subnet, "defaultOutboundAccess", True, "notice_storage_vnet_mismatch"),
            (ip, "privateIPAddress", "10.76.16.3", "notice_private_nic_mismatch"),
            (ip, "privateIPAddress", "10.76.16.31", "notice_private_nic_mismatch"),
            (ip, "privateIPAddress", "10.76.16.30", "notice_dns_record_mismatch"),
            (config, "privateDnsZoneId", ZONE + "-other", "notice_storage_zone_group_mismatch"),
            (self.payload[ZONE]["properties"], "numberOfVirtualNetworkLinks", 2, "notice_storage_zone_mismatch"),
            (self.payload[LINK]["properties"], "resolutionPolicy", "NxDomainRedirect", "notice_storage_zone_link_mismatch"),
            (self.payload[LINK]["properties"], "virtualNetwork", {"id": VNET + "-other"}, "notice_storage_zone_link_mismatch"),
            (self.payload[RECORD]["properties"], "aRecords", [{"ipv4Address": ADDRESS}] * 2, "notice_dns_record_mismatch"),
        ):
            with self.subTest(key=key, value=value), patch.dict(model, {key: value}):
                self.calls.clear()
                with self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                    self.check()
                self.assertNotIn(CONTAINER, self.calls)

    def test_unavailable_private_dns_readback_stops_before_storage_receipt(self):
        self.payload[LINK] = None
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_storage_zone_link_read_failed$"):
            self.check()
        self.assertEqual(self.calls, READS[:READS.index(LINK) + 1])

    def test_denies_changed_destinations_extra_settings_and_incomplete_inventories(self):
        row = setting(BLOB, "reviewed")
        approved = approval_pin(row)
        changed = row | {"properties": row["properties"] | {"workspaceId": WORKSPACE + "-other"}}
        for model in (
            {"value": [changed]},
            {"value": [row, setting(BLOB, "unexpected")]},
            {"value": [row, row]},
            {"value": [row], "nextLink": "https://management.azure.com/opaque"},
            {"value": None},
            {"value": [setting(ACCOUNT, "reviewed")]},
        ):
            with self.subTest(model=model):
                self.payload[BLOB_LOGS] = model
                with self.assertRaisesRegex(gate.CheckFailed, "^notice_blob_diagnostics_mismatch$"):
                    self.check(blob_pin=approved)
        self.payload[ACCOUNT_LOGS] = {"value": [setting(ACCOUNT, "new-policy")]}
        self.calls.clear()
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_account_diagnostics_mismatch$"):
            self.check(blob_pin=approved)
        self.assertNotIn(BLOB_LOGS, self.calls)

    def test_failed_inventory_read_outputs_no_green_result_or_provider_error(self):
        self.payload[BLOB_LOGS] = None
        out, err = io.StringIO(), io.StringIO()
        with patch.object(gate, "datetime", wraps=datetime) as local, redirect_stdout(out), redirect_stderr(err):
            local.now.return_value = NOW
            self.assertEqual(gate.main([ACCOUNT, OWNER, EXPIRY, EMPTY_PIN, EMPTY_PIN, DEFENDER_PIN, EMPTY_PIN]), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "P3 notice storage: notice_blob_diagnostics_read_failed\n")

    def test_defender_scope_and_inheritance_drift_stop_even_with_empty_diagnostics(self):
        settings = self.payload[DEFENDER]
        props = settings["properties"]
        settings["systemData"] = {"lastModifiedAt": "2026-12-01T21:00:00Z"}
        self.assertEqual(self.check()["status"], "verified")
        for model, patch_fields in (
            (settings, {"id": DEFENDER.replace(NAME, "stp3notice123456789abcd")}),
            (props, {"overrideSubscriptionLevelSettings": True}),
        ):
            with self.subTest(patch_fields=patch_fields), patch.dict(model, patch_fields):
                with self.assertRaisesRegex(gate.CheckFailed, "^notice_defender_settings_mismatch$"):
                    self.check()

    def test_rejects_partial_defender_enablement_delete_and_public_scan_result_route_even_if_pinned(self):
        settings = self.payload[DEFENDER]
        malware = settings["properties"]["malwareScanning"]
        for config, reason in (
            ({"operationStatus": {"code": "PartialSuccess"}}, "notice_defender_enablement_incomplete"),
            ({"automatedResponse": "BlobSoftDelete"}, "notice_defender_automatic_removal"),
            ({"scanResultsEventGridTopicResourceId": f"{GROUP}/providers/Microsoft.EventGrid/topics/results"},
             "notice_defender_public_result_route"),
        ):
            with self.subTest(config=config), patch.dict(malware, config):
                raw = json.dumps(settings, sort_keys=True, separators=(",", ":")).encode("ascii")
                with self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                    self.check(defender_pin=hashlib.sha256(raw).hexdigest())

    def test_scan_log_destination_is_independently_pinned_under_defender_not_account_or_blob(self):
        row = setting(DEFENDER, "service")
        row["properties"]["logs"] = [{"category": "ScanResults", "enabled": True}]
        approved = approval_pin(row)
        self.payload[SCAN_LOGS] = {"value": [row]}
        self.assertEqual(self.check(scan_pin=approved)["status"], "verified")
        self.assertEqual(self.calls, READS)
        for inventory in (
            {"value": [row | {"properties": row["properties"] | {"workspaceId": WORKSPACE + "-other"}}]},
            {"value": [row | {"id": ACCOUNT_LOGS + "/service"}]},
            {"value": [row], "nextLink": "opaque"},
        ):
            with self.subTest(inventory=inventory):
                self.payload[SCAN_LOGS] = inventory
                with self.assertRaisesRegex(gate.CheckFailed, "^notice_scan_results_diagnostics_mismatch$"):
                    self.check(scan_pin=approved)

    def test_unavailable_defender_readback_has_no_success_and_missing_pins_never_read_arm(self):
        for env_var, reason in (
            ("AZURE_P3_NOTICE_FEED_DEFENDER_SHA256", "invalid_notice_defender_pin"),
            ("AZURE_P3_NOTICE_FEED_SCAN_DIAGNOSTICS_SHA256", "invalid_notice_diagnostic_pin"),
        ):
            with self.subTest(env_var=env_var), self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                gate.preprovision(self.stage_env("identities", **{env_var: ""}), lambda: NOW)
        self.runner.assert_not_called()
        for scope, reason in ((DEFENDER, "notice_defender_read_failed"),
                              (SCAN_LOGS, "notice_scan_results_diagnostics_read_failed")):
            with self.subTest(scope=scope), patch.dict(self.payload, {scope: None}):
                out, err = io.StringIO(), io.StringIO()
                with patch.object(gate, "datetime", wraps=datetime) as local, redirect_stdout(out), redirect_stderr(err):
                    local.now.return_value = NOW
                    self.assertEqual(
                        gate.main([ACCOUNT, OWNER, EXPIRY, EMPTY_PIN, EMPTY_PIN, DEFENDER_PIN, EMPTY_PIN]), 2)
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(err.getvalue(), f"P3 notice storage: {reason}\n")

    def test_exact_access_pins_and_roles_still_require_unchanged_diagnostics(self):
        pins = json.dumps(self.access_fixture())
        out = io.StringIO()
        with patch.object(gate, "datetime", wraps=datetime) as local, redirect_stdout(out):
            local.now.return_value = NOW
            self.assertEqual(gate.main([ACCOUNT, OWNER, EXPIRY, EMPTY_PIN, EMPTY_PIN, DEFENDER_PIN, EMPTY_PIN,
                                        "--access-pins", pins]), 0)
        self.assertEqual(json.loads(out.getvalue())["roleBindings"], "verified")
        self.assertEqual(self.calls, PRE_ACCESS + [*IDENTITIES, *ROLE_DEFS, ASSIGNMENTS] + POST_ACCESS)
        self.payload[BLOB_LOGS]["value"] = [setting(BLOB, "late-policy")]
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_blob_diagnostics_mismatch$"):
            self.check(access_pins=pins)

    def test_incomplete_or_reused_pins_never_trigger_arm(self):
        pins = self.access_fixture()
        same = pins | {"monitor": pins["readback"]}
        for raw in ("", '{"publisher": {}, "publisher": {}}', json.dumps(same),
                    json.dumps(pins | {"createRoleId": READER})):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(gate.CheckFailed, "^invalid_notice_blob_access_pins$"):
                    self.check(access_pins=raw)
        self.runner.assert_not_called()

    def test_rejects_weakened_roles_or_access_grants_before_diagnostic_receipt(self):
        pins = json.dumps(self.access_fixture())
        identity = self.payload[next(iter(IDENTITIES))]["properties"]
        create_role = self.payload[next(iter(ROLE_DEFS))]["properties"]
        writer, reader, monitor = self.payload[ASSIGNMENTS]["value"]
        grants = self.payload[ASSIGNMENTS]
        inherited = writer | {"properties": writer["properties"] | {"scope": ACCOUNT}}
        unexpected = monitor | {"properties": monitor["properties"] | {"principalId": fixture_id(53)}}
        for model, key, value, reason_part in (
            (identity, "clientId", fixture_id(54), "identity"),
            (create_role, "assignableScopes", [f"/subscriptions/{SUB}"], "role_definition"),
            (create_role["permissions"][0], "dataActions", [BLOB_ADD, BLOB_ADD.replace("add/action", "write")],
             "role_definition"),
            (writer["properties"], "roleDefinitionId", GROUP + DEFINITION + "/" + READER, "role_assignments"),
            (reader["properties"], "condition", None, "role_assignments"),
            (monitor["properties"], "conditionVersion", "1.0", "role_assignments"),
            (grants, "nextLink", "opaque", "role_assignments"),
            (grants, "value", [writer, reader], "role_assignments"),
            (grants, "value", [writer, reader, monitor, inherited], "role_assignments"),
            (grants, "value", [writer, reader, monitor, unexpected], "role_assignments"),
        ):
            with self.subTest(key=key, value=value), patch.dict(model, {key: value}):
                self.calls.clear()
                with self.assertRaisesRegex(gate.CheckFailed, f"^notice_blob_{reason_part}_mismatch$"):
                    self.check(access_pins=pins)
                self.assertNotIn(ACCOUNT_LOGS, self.calls)

    def stage_env(self, stage, **options):
        return {
            "AZURE_ENV_NAME": ENV, "AZURE_LOCATION": "japaneast", "AZURE_SUBSCRIPTION_ID": SUB,
            "AZURE_P3_NOTICE_ACCESS_STAGE": stage, "AZURE_P3_NOTICE_ACCESS_EXPIRES_AT": "2026-12-01T21:15:00Z",
            "AZURE_P3_NOTICE_FEED_ACCOUNT_ID": ACCOUNT, "AZURE_P3_NOTICE_FEED_ACCOUNT_NAME": NAME,
            "AZURE_P3_NOTICE_FEED_OWNER": OWNER, "AZURE_P3_NOTICE_FEED_EXPIRES_AT": EXPIRY,
            "AZURE_P3_NOTICE_FEED_ACCOUNT_DIAGNOSTICS_SHA256": EMPTY_PIN,
            "AZURE_P3_NOTICE_FEED_BLOB_DIAGNOSTICS_SHA256": EMPTY_PIN,
            "AZURE_P3_NOTICE_FEED_DEFENDER_SHA256": DEFENDER_PIN,
            "AZURE_P3_NOTICE_FEED_SCAN_DIAGNOSTICS_SHA256": EMPTY_PIN,
        } | options

    def foundation_env(self, phase, **options):
        env = self.stage_env("identities") if phase == "reapply" else {
            "AZURE_ENV_NAME": ENV, "AZURE_LOCATION": "japaneast", "AZURE_SUBSCRIPTION_ID": SUB,
            "AZURE_P3_NOTICE_FEED_OWNER": OWNER, "AZURE_P3_NOTICE_FEED_EXPIRES_AT": EXPIRY,
        }
        return env | {
            "AZURE_P3_NOTICE_FOUNDATION_PHASE": phase, "AZURE_P3_NOTICE_FOUNDATION_SUBSCRIPTION_ID": SUB,
            "AZURE_P3_NOTICE_FOUNDATION_ACTIVITY_DIAGNOSTICS_SHA256": EMPTY_PIN,
        } | ({"AUDIT_NOTICE_FEED_ACCOUNT_ID": ACCOUNT} if phase == "reapply" else {}) | options

    def test_foundation_create_requires_explicit_absence_and_unexpired_scope(self):
        env = self.foundation_env("create")
        gate.preprovision_foundation(env, lambda: NOW)
        self.assertEqual(self.calls, [ACTIVITY_LOGS, "exists"])
        for reply, reason in ((b"true\n", "notice_foundation_group_already_exists"),
                              (b"{}", "notice_foundation_group_read_failed"),
                              (None, "notice_foundation_group_read_failed")):
            with self.subTest(reply=reply):
                self.group_exists = reply
                with self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                    gate.preprovision_foundation(env, lambda: NOW)
        self.group_exists = b"false\n"
        expired = iter([NOW, NOW + timedelta(hours=1)])
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_scope_expired$"):
            gate.preprovision_foundation(env, lambda: next(expired))

    def test_foundation_refuses_unsafe_inputs_before_contacting_azure(self):
        for phase, overrides, reason in (
            ("", {}, "invalid_notice_foundation_phase"),
            ("create", {"AZURE_SUBSCRIPTION_ID": fixture_id(51)}, "notice_foundation_scope_mismatch"),
            ("create", {"AZURE_LOCATION": "japanwest"}, "notice_foundation_scope_mismatch"),
            ("create", {"AZURE_RESOURCE_GROUP": "other-rg"}, "notice_foundation_scope_mismatch"),
            ("create", {"AZURE_P3_NOTICE_FEED_EXPIRES_AT": "2026-12-01T21:00:00Z"}, "notice_scope_expired"),
            ("create", {"AZURE_P3_NOTICE_FOUNDATION_ACTIVITY_DIAGNOSTICS_SHA256": ""},
             "invalid_notice_activity_diagnostics_pin"),
            ("create", {"AZURE_P3_NOTICE_FEED_ACCOUNT_ID": ACCOUNT}, "notice_foundation_create_has_reapply_inputs"),
            ("create", {"AUDIT_NOTICE_FEED_ACCOUNT_ID": ACCOUNT}, "notice_foundation_create_has_reapply_inputs"),
            ("create", {"AZURE_P3_NOTICE_FEED_DEFENDER_SHA256": DEFENDER_PIN},
             "notice_foundation_create_has_reapply_inputs"),
            ("reapply", {"AZURE_P3_NOTICE_FEED_ACCOUNT_ID": ACCOUNT.replace(SUB, fixture_id(51))},
             "notice_foundation_scope_mismatch"),
            ("reapply", {"AZURE_P3_NOTICE_FEED_ACCOUNT_ID": ACCOUNT[:-1] + "z"}, "notice_foundation_scope_mismatch"),
            ("reapply", {"AUDIT_NOTICE_FEED_ACCOUNT_ID": ""}, "notice_foundation_scope_mismatch"),
            ("reapply", {"AZURE_P3_NOTICE_FEED_SCAN_DIAGNOSTICS_SHA256": ""}, "invalid_notice_foundation_governance_pins"),
        ):
            with self.subTest(phase=phase, overrides=overrides), self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                gate.preprovision_foundation(self.foundation_env(phase, **overrides), lambda: NOW)
        self.runner.assert_not_called()

    def test_foundation_reapply_verifies_owned_group_and_rejects_late_diagnostic_drift(self):
        env = self.foundation_env("reapply")
        gate.preprovision_foundation(env, lambda: NOW)
        self.assertEqual(self.calls, [ACTIVITY_LOGS, GROUP] + READS)
        self.calls.clear()
        with patch.dict(self.payload[GROUP]["tags"], owner="different-owner"):
            with self.assertRaisesRegex(gate.CheckFailed, "^notice_foundation_group_mismatch$"):
                gate.preprovision_foundation(env, lambda: NOW)
        self.assertEqual(self.calls, [ACTIVITY_LOGS, GROUP])
        self.payload[SCAN_LOGS]["value"] = [setting(DEFENDER, "service")]
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_scan_results_diagnostics_mismatch$"):
            gate.preprovision_foundation(env, lambda: NOW)

    def test_foundation_stops_before_group_reads_on_activity_export_drift(self):
        baseline = setting(SUB_SCOPE, "central")
        baseline["properties"]["logs"] = [{"category": "Administrative", "categoryGroup": None, "enabled": True}]
        baseline["properties"]["workspaceId"] = WORKSPACE.replace(SUB, fixture_id(60))
        pin = approval_pin(baseline)
        for phase in ("create", "reapply"):
            env = self.foundation_env(phase, AZURE_P3_NOTICE_FOUNDATION_ACTIVITY_DIAGNOSTICS_SHA256=pin)
            self.payload[ACTIVITY_LOGS] = {"value": [baseline]}
            gate.preprovision_foundation(env, lambda: NOW)
            for response, reason in (
                ({"value": [baseline | {"properties": baseline["properties"] | {"workspaceId": WORKSPACE}}]},
                 "notice_activity_diagnostics_mismatch"),
                ({"value": [baseline | {"properties": baseline["properties"] | {"logs": []}}]},
                 "notice_activity_diagnostics_mismatch"),
                ({"value": [baseline], "nextLink": "opaque"}, "notice_activity_diagnostics_mismatch"),
                (None, "notice_activity_diagnostics_read_failed"),
            ):
                with self.subTest(phase=phase, response=response):
                    self.calls.clear()
                    self.payload[ACTIVITY_LOGS] = response
                    with self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                        gate.preprovision_foundation(env, lambda: NOW)
                    self.assertEqual(self.calls, [ACTIVITY_LOGS])

    def test_identity_stage_checks_foundation_only(self):
        gate.preprovision(self.stage_env("identities"), lambda: NOW)
        self.assertEqual(self.calls, READS)
        self.calls.clear()
        env = self.stage_env("identities", AZURE_P3_NOTICE_ACCESS_PINS="{}")
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_identity_stage_has_grant_inputs$"):
            gate.preprovision(env, lambda: NOW)
        self.assertEqual(self.calls, [])

    def test_first_grant_requires_no_direct_or_relevant_inherited_grant(self):
        pins = self.access_fixture()
        writer = self.payload[ASSIGNMENTS]["value"][0]
        self.payload[ASSIGNMENTS]["value"] = []
        env = self.stage_env("grants", AZURE_P3_NOTICE_ACCESS_PINS=json.dumps(pins),
                             AZURE_P3_NOTICE_ACCESS_EXPECT="unassigned")
        gate.preprovision(env, lambda: NOW)
        self.assertEqual(self.calls, PRE_ACCESS + [*IDENTITIES, ASSIGNMENTS] + POST_ACCESS)
        for rows in ([writer], [writer | {"properties": writer["properties"] | {"scope": ACCOUNT}}]):
            self.payload[ASSIGNMENTS]["value"] = rows
            with self.assertRaisesRegex(gate.CheckFailed, "^notice_blob_role_assignments_mismatch$"):
                gate.preprovision(env, lambda: NOW)

    def test_grant_reapply_requires_all_roles_and_unchanged_diagnostics(self):
        pins = self.access_fixture()
        env = self.stage_env("grants", AZURE_P3_NOTICE_ACCESS_PINS=json.dumps(pins),
                             AZURE_P3_NOTICE_ACCESS_EXPECT="verified")
        gate.preprovision(env, lambda: NOW)
        self.assertEqual(self.calls, PRE_ACCESS + [*IDENTITIES, *ROLE_DEFS, ASSIGNMENTS] + POST_ACCESS)
        with patch.dict(self.payload[ASSIGNMENTS], {"value": self.payload[ASSIGNMENTS]["value"][:2]}):
            with self.assertRaisesRegex(gate.CheckFailed, "^notice_blob_role_assignments_mismatch$"):
                gate.preprovision(env, lambda: NOW)
        self.payload[BLOB_LOGS]["value"] = [setting(BLOB, "late-policy")]
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_blob_diagnostics_mismatch$"):
            gate.preprovision(env, lambda: NOW)

    def test_hook_refuses_cross_scope_and_out_of_window(self):
        for overrides, reason in (
            ({"AZURE_P3_NOTICE_FEED_ACCOUNT_NAME": "stp3notice123456789abcd"}, "notice_access_scope_mismatch"),
            ({"AZURE_SUBSCRIPTION_ID": fixture_id(111)}, "notice_access_scope_mismatch"),
            ({"AZURE_P3_NOTICE_ACCESS_EXPIRES_AT": "2026-12-01T22:00:01Z"}, "notice_access_expiry_outside_foundation"),
            ({"AZURE_P3_NOTICE_ACCESS_EXPIRES_AT": "2026-12-01T21:00:00Z"}, "notice_access_scope_expired"),
        ):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                gate.preprovision(self.stage_env("identities", **overrides), lambda: NOW)
        self.runner.assert_not_called()
        env = self.stage_env("identities")
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_access_scope_expired$"):
            gate.preprovision(env, lambda: NOW + timedelta(minutes=15 if self.calls else 0))
        self.assertEqual(self.calls, [ACCOUNT])
