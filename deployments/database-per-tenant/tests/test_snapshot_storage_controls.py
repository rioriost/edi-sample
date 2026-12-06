import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError


script = Path(__file__).resolve().parents[1] / "scripts" / "snapshot-storage-controls.py"
spec = importlib.util.spec_from_file_location("snapshot_storage_controls", script)
controls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controls)

SUB = "00000000-0000-4000-8000-000000000001"
TENANT = "00000000-0000-4000-8000-000000000002"
STAMP = "test-stamp"
SUFFIX = "abcdefghijklm"
GROUP = f"/subscriptions/{SUB}/resourceGroups/rg-edi-horizondb-database-per-tenant-{STAMP}"
STORAGE = f"{GROUP}/providers/Microsoft.Storage/storageAccounts/edidbt{SUFFIX}"
DEFENDER = f"{STORAGE}/providers/Microsoft.Security/defenderForStorageSettings/current"
BUS = f"{GROUP}/providers/Microsoft.ServiceBus/namespaces/edi-dbt-{SUFFIX}"
CLUSTER = f"{GROUP}/providers/Microsoft.HorizonDb/clusters/azhddbt{SUFFIX}"
VNET = f"{GROUP}/providers/Microsoft.Network/virtualNetworks/vnet-{SUFFIX}"
ENDPOINTS = f"{VNET}/subnets/snet-endpoints"
CREATED = datetime(2026, 12, 5, tzinfo=timezone.utc)


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(subscription=SUB, tenant_id=TENANT, stamp=STAMP, suffix=SUFFIX,
                                    location="japaneast", blob_sku="Standard_ZRS", final=False)
        self.defender = None
        self.required_bus_zones = ["privatelink.servicebus.windows.net"]
        self.zone_links = {}
        self.zone_records = {
            "privatelink.horizondb.azure.com": {
                "value": [{"properties": {"aRecords": [{"ipv4Address": "10.241.240.4"}]}}],
            },
            "privatelink.blob.core.windows.net": {
                "value": [{"properties": {"aRecords": [{"ipv4Address": "10.241.240.5"}]}}],
            },
            "privatelink.servicebus.windows.net": {
                "value": [{"properties": {"aRecords": [{"ipv4Address": "10.241.240.6"}]}}],
            },
            "privatelink.servicebus.azure.net": {"value": []},
        }
        self.read = Mock(side_effect=self.arm)

    def arm(self, path, version, *, at_scope=False, allow_not_found=False):
        tags = {"stamp": STAMP, "tenancy": "database_per_tenant"}
        resource = {"id": path, "location": "japaneast", "tags": tags,
                    "properties": {"provisioningState": "Succeeded"}}
        if path == STORAGE:
            resource.update(kind="StorageV2", sku={"name": "Standard_ZRS"})
            resource["properties"].update(creationTime="2026-12-05T00:00:00.0000000Z",
                                          publicNetworkAccess="Disabled",
                                          networkAcls={"defaultAction": "Deny", "resourceAccessRules": []})
        elif path == DEFENDER:
            if self.defender is None:
                if allow_not_found:
                    return None
                raise ValueError(f"{path}: ARM HTTP 404")
            resource["properties"] = self.defender
        elif path.endswith("/roleAssignments"):
            assert at_scope
            inherited = f"/subscriptions/{SUB}"
            return {"value": [{
                "id": f"{inherited}/providers/Microsoft.Authorization/roleAssignments/defender",
                "properties": {"scope": inherited, "principalId": "scanner", "roleDefinitionId": "role",
                               "condition": "scanner condition"},
            }]}
        elif path == f"{BUS}/providers/Microsoft.Insights/diagnosticSettings":
            return {"value": [{"id": f"{path}/governance", "properties": {
                "workspaceId": "/subscriptions/other/providers/Microsoft.OperationalInsights/workspaces/logs",
                "logs": [{"categoryGroup": "allLogs", "enabled": True}],
            }}]}
        elif path == f"{BUS}/privateLinkResources":
            return {"value": [{
                "id": f"{path.lstrip('/')}/namespace",
                "name": "namespace",
                "type": "Microsoft.ServiceBus/namespaces/privateLinkResources",
                "properties": {
                    "groupId": "namespace",
                    "requiredMembers": ["namespace"],
                    "requiredZoneNames": list(self.required_bus_zones),
                },
            }]}
        elif path.startswith(f"{GROUP}/providers/Microsoft.Network/privateEndpoints/pe-{SUFFIX}-"):
            suffix_part = path.split(f"/pe-{SUFFIX}-", 1)[1]
            label, _, rest = suffix_part.partition("/")
            target, group_id, zones = {
                "sql": (CLUSTER, f"azhddbt{SUFFIX}", ("privatelink.horizondb.azure.com",)),
                "blob": (STORAGE, "blob", ("privatelink.blob.core.windows.net",)),
                "bus": (BUS, "namespace",
                        ("privatelink.servicebus.windows.net", "privatelink.servicebus.azure.net")),
            }[label]
            if not rest:
                resource["properties"].update(
                    subnet={"id": ENDPOINTS},
                    privateLinkServiceConnections=[{
                        "properties": {
                            "privateLinkServiceId": target,
                            "groupIds": [group_id],
                            "privateLinkServiceConnectionState": {"status": "Approved"},
                        },
                    }],
                    manualPrivateLinkServiceConnections=[],
                    networkInterfaces=[{"id": f"{GROUP}/providers/Microsoft.Network/networkInterfaces/nic-{label}"}],
                )
            elif rest == "privateDnsZoneGroups/default":
                resource["properties"]["privateDnsZoneConfigs"] = [
                    {
                        "name": zone.replace(".", "-"),
                        "properties": {
                            "privateDnsZoneId": f"{GROUP}/providers/Microsoft.Network/privateDnsZones/{zone}",
                        },
                    }
                    for zone in zones
                ]
            else:
                self.fail(f"unexpected private endpoint path: {path}")
        elif path.startswith(f"{GROUP}/providers/Microsoft.Network/networkInterfaces/nic-"):
            label = path.rsplit("/nic-", 1)[1]
            ip = {"sql": "10.241.240.4", "blob": "10.241.240.5", "bus": "10.241.240.6"}[label]
            resource["properties"]["ipConfigurations"] = [{"properties": {"privateIPAddress": ip}}]
        elif path.startswith(f"{GROUP}/providers/Microsoft.Network/privateDnsZones/"):
            tail = path.split("/privateDnsZones/", 1)[1]
            zone, _, subresource = tail.partition("/")
            if subresource == f"virtualNetworkLinks/link-{SUFFIX}":
                link_props = {
                    "provisioningState": "Succeeded",
                    "virtualNetworkLinkState": "Completed",
                    "registrationEnabled": False,
                    "virtualNetwork": {"id": VNET},
                } | self.zone_links.get(zone, {})
                resource["properties"] = link_props
            elif subresource == "A":
                return self.zone_records[zone]
            else:
                self.fail(f"unexpected private dns path: {path}")
        elif path.endswith("/systemTopics"):
            return {"value": [{"id": f"{path}/upload-trigger", "properties": {
                "source": STORAGE, "topicType": "Microsoft.Storage.StorageAccounts",
            }}]}
        elif path.endswith("/diagnosticSettings"):
            return {"value": []}
        elif path not in (GROUP, BUS, f"{BUS}/networkRuleSets/default"):
            self.fail(f"unexpected read: {path}")
        return resource

    def test_initial_pending_and_final_distinct_from_diagnostic_destination(self):
        initial = controls.snapshot(self.read, self.args, CREATED + timedelta(minutes=15))
        self.assertEqual(initial["storage"]["defender"]["status"], "not_found_at_snapshot")
        self.defender = {"isEnabled": True, "malwareScanning": {"scanResultsEventGridTopicResourceId": "result-topic"}}
        self.args.final = True
        result = controls.snapshot(self.read, self.args, CREATED + timedelta(hours=24))
        self.assertEqual(result["storage"]["defender"]["malwareScanning"]["scanResultsEventGridTopicResourceId"],
                         "result-topic")
        self.assertEqual(result["storage"]["systemTopicsInStampRg"][0]["source"], STORAGE)
        self.assertEqual(len(result["storage"]["roleAssignments"]), 1)
        self.assertEqual(result["storage"]["roleAssignments"][0]["condition"], "scanner condition")
        self.assertEqual(result["serviceBus"]["diagnostics"][0]["logs"], [{"categoryGroup": "allLogs", "enabled": True}])
        self.assertTrue(all(call.args[0].startswith(GROUP) for call in self.read.call_args_list))

    def test_final_refuses_to_observe_early_or_accept_missing_defender(self):
        self.args.final = True
        with self.assertRaisesRegex(ValueError, "at least 24 hours"):
            controls.snapshot(self.read, self.args, CREATED + timedelta(hours=23, minutes=59))
        self.assertNotIn(DEFENDER, [call.args[0] for call in self.read.call_args_list])
        with self.assertRaisesRegex(ValueError, "HTTP 404"):
            controls.snapshot(self.read, self.args, CREATED + timedelta(hours=24))

    def test_incomplete_or_out_of_scope_collections_refused(self):
        path = f"{BUS}/providers/Microsoft.Insights/diagnosticSettings"
        for body, reason in [
            ({"value": [], "nextLink": "https://example.invalid"}, "incomplete"),
            ({"value": [{"id": f"{STORAGE}/providers/Microsoft.Insights/diagnosticSettings/other",
                         "properties": {}}]}, "different scope"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                controls.collection(Mock(return_value=body), path, "2021-05-01-preview")

    def test_wrong_azure_context_stops_before_token(self):
        with patch.object(controls, "azure_cli", return_value={"subscription": SUB, "tenant": "wrong",
                                                               "cloud": "AzureCloud"}) as az:
            with self.assertRaisesRegex(ValueError, "context does not match"):
                controls.arm_reader(SUB, TENANT)
        az.assert_called_once()

    def test_arm_only_get_with_no_redirect_and_does_not_ignore_forbidden(self):
        auth = {"subscription": SUB, "tenant": TENANT}
        opener = Mock()
        opener.open.side_effect = [
            HTTPError(DEFENDER, status, "", {}, None) for status in (404, 403, 302)
        ]
        with patch.object(controls, "azure_cli", side_effect=[auth | {"cloud": "AzureCloud"},
                                                              auth | {"token": "fake-stamp-token"}]), \
                patch.object(controls, "build_opener", return_value=opener) as factory:
            get = controls.arm_reader(SUB, TENANT)
            self.assertIsNone(get(DEFENDER, "2026-09-01", allow_not_found=True))
            for status in (403, 302):
                with self.assertRaisesRegex(ValueError, f"HTTP {status}") as error:
                    get(DEFENDER, "2026-09-01", allow_not_found=True)
                self.assertNotIn("fake-stamp-token", str(error.exception))
        self.assertIs(factory.call_args.args[0], controls.NoRedirect)
        self.assertTrue(all(call.args[0].method == "GET" and call.args[0].host == "management.azure.com"
                            for call in opener.open.call_args_list))

    def test_private_dns_readback_reconciles_four_zones_with_service_bus_required_zones(self):
        self.args.stamp_slot = 240
        snap = controls.snapshot(self.read, self.args, CREATED + timedelta(minutes=15))
        dns = snap["privateDns"]
        self.assertEqual(dns["serviceBusRequiredZones"], ["privatelink.servicebus.windows.net"])
        by_zone = {row["zone"]: row for row in dns["zones"]}
        self.assertEqual(set(by_zone), {
            "privatelink.horizondb.azure.com",
            "privatelink.blob.core.windows.net",
            "privatelink.servicebus.windows.net",
            "privatelink.servicebus.azure.net",
        })
        self.assertTrue(by_zone["privatelink.servicebus.windows.net"]["aRecordsExpected"])
        self.assertEqual(by_zone["privatelink.servicebus.windows.net"]["aRecordIps"], ["10.241.240.6"])
        self.assertFalse(by_zone["privatelink.servicebus.azure.net"]["aRecordsExpected"])
        self.assertEqual(by_zone["privatelink.servicebus.azure.net"]["aRecordSetCount"], 0)
        self.assertEqual(by_zone["privatelink.servicebus.azure.net"]["aRecordIps"], [])
        self.assertTrue(all(row["aRecordIpsMatchEndpoint"] and not row["failedConditions"]
                            for row in dns["zones"]))

        self.required_bus_zones = ["privatelink.servicebus.windows.net", "privatelink.servicebus.azure.net"]
        with self.assertRaises(controls.PrivateDnsMismatchError) as missing_dual:
            controls.private_dns_readback(self.read, self.args, stamp_slot=240)
        self.assertIn("privatelink.servicebus.azure.net [missing_expected_a_records]", str(missing_dual.exception))
        azure_net = next(r for r in missing_dual.exception.diagnostics["zones"]
                         if r["zone"] == "privatelink.servicebus.azure.net")
        self.assertTrue(azure_net["aRecordsExpected"])
        self.assertEqual(azure_net["failedConditions"], ["missing_expected_a_records"])

        self.zone_records["privatelink.servicebus.azure.net"] = {
            "value": [{"properties": {"aRecords": [{"ipv4Address": "10.241.240.6"}]}}],
        }
        dual_ok = controls.private_dns_readback(self.read, self.args, stamp_slot=240)
        self.assertEqual(dual_ok["serviceBusRequiredZones"],
                         ["privatelink.servicebus.windows.net", "privatelink.servicebus.azure.net"])
        self.assertTrue(all(row["aRecordsExpected"] and row["aRecordIpsMatchEndpoint"]
                            for row in dual_ok["zones"]))

    def test_private_dns_readback_reports_per_zone_link_and_record_conditions(self):
        self.zone_links["privatelink.horizondb.azure.com"] = {
            "virtualNetwork": {"id": f"{GROUP}/providers/Microsoft.Network/virtualNetworks/other"},
            "registrationEnabled": True,
            "virtualNetworkLinkState": "InProgress",
        }
        self.zone_records["privatelink.blob.core.windows.net"] = {
            "value": [{"properties": {"aRecords": [{"ipv4Address": "10.241.240.9"}]}}],
            "nextLink": "https://management.azure.com/next",
        }
        self.zone_records["privatelink.servicebus.windows.net"] = {
            "value": [{"properties": {"aRecords": [{"ipv4Address": "not-an-ip"}]}}],
        }
        self.zone_records["privatelink.servicebus.azure.net"] = {
            "value": [{"properties": {"aRecords": [{"ipv4Address": "10.241.240.6"}]}}],
        }
        with self.assertRaises(controls.PrivateDnsMismatchError) as err:
            controls.private_dns_readback(self.read, self.args, stamp_slot=240)
        by_zone = {row["zone"]: row for row in err.exception.diagnostics["zones"]}
        self.assertEqual(by_zone["privatelink.horizondb.azure.com"]["failedConditions"], [
            "vnet_link_target_mismatch",
            "vnet_link_not_completed",
            "auto_registration_enabled",
        ])
        self.assertEqual(by_zone["privatelink.blob.core.windows.net"]["failedConditions"], [
            "a_records_paginated",
            "a_record_ip_mismatch",
        ])
        self.assertEqual(by_zone["privatelink.servicebus.windows.net"]["failedConditions"], [
            "invalid_a_record_entry",
            "missing_expected_a_records",
        ])
        self.assertEqual(by_zone["privatelink.servicebus.azure.net"]["failedConditions"], [
            "unexpected_a_records_for_unrequired_zone",
        ])

    def test_snapshot_preserves_live_service_bus_and_defender_datascanner_shapes(self):
        scanner_id = f"/subscriptions/{SUB}/providers/Microsoft.Security/datascanners/storageDataScanner"
        self.defender = {
            "isEnabled": True,
            "overrideSubscriptionLevelSettings": False,
            "malwareScanning": {
                "onUpload": {"capGBPerMonth": 10000, "isEnabled": True},
                "scannerResourceId": scanner_id,
            },
            "sensitiveDataDiscovery": {
                "isEnabled": True,
                "scannerResourceId": scanner_id,
            },
        }
        self.args.final = True
        self.args.stamp_slot = 240

        def live_read(path, version, **kwargs):
            if path == f"{STORAGE}":
                base = self.read(path, version, **kwargs)
                base["properties"] = dict(base["properties"])
                base["properties"]["networkAcls"] = {
                    "bypass": "None",
                    "defaultAction": "Deny",
                    "ipRules": [],
                    "virtualNetworkRules": [],
                    "resourceAccessRules": [{"resourceId": scanner_id, "tenantId": TENANT}],
                }
                return base
            if path == f"{BUS}/networkRuleSets/default":
                return {
                    "id": path,
                    "properties": {
                        "publicNetworkAccess": "Disabled",
                        "defaultAction": "Allow",
                        "trustedServiceAccessEnabled": False,
                        "ipRules": [],
                        "virtualNetworkRules": [],
                    },
                }
            if path == f"{BUS}/providers/Microsoft.Insights/diagnosticSettings":
                return {
                    "value": [{
                        "id": f"{path}/setByPolicy-MCAPSGovernance",
                        "properties": {
                            "workspaceId": f"/subscriptions/{SUB}/resourceGroups/McapsGovernance/providers/Microsoft.OperationalInsights/workspaces/mcaps-la",
                            "logs": [
                                {"category": None, "categoryGroup": "allLogs", "enabled": True},
                                {"category": None, "categoryGroup": "audit", "enabled": False},
                            ],
                            "metrics": [
                                {"category": "AllMetrics", "enabled": False},
                            ],
                        },
                    }],
                }
            return self.read(path, version, **kwargs)

        result = controls.snapshot(live_read, self.args, CREATED + timedelta(hours=24, minutes=5))
        self.assertEqual(result["serviceBus"]["networkRules"]["defaultAction"], "Allow")
        self.assertEqual(result["serviceBus"]["networkRules"]["publicNetworkAccess"], "Disabled")
        self.assertEqual(
            [row["categoryGroup"] for row in result["serviceBus"]["diagnostics"][0]["logs"] if row["enabled"]],
            ["allLogs"],
        )
        self.assertEqual(
            result["storage"]["networkAcls"]["resourceAccessRules"],
            [{"resourceId": scanner_id, "tenantId": TENANT}],
        )
        self.assertEqual(
            result["storage"]["defender"]["malwareScanning"]["scannerResourceId"],
            scanner_id,
        )
        self.assertEqual(
            result["privateDns"]["serviceBusRequiredZones"],
            ["privatelink.servicebus.windows.net"],
        )


if __name__ == "__main__":
    unittest.main()
