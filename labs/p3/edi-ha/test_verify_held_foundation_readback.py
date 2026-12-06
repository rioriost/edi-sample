from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID

import verify_held_foundation_readback as readback
from watch import P2, Rejected, wall_text


_START = datetime(2026, 12, 3, 8, tzinfo=timezone.utc)
_STOP = _START + timedelta(hours=2)
_ENV = "edi-horizondb-p3-edi-ha"
_SUB = f"/subscriptions/{readback.SUBSCRIPTION}"
_GROUP = f"{_SUB}/resourceGroups/rg-{_ENV}"
_ID_TYPE = "Microsoft.ManagedIdentity/userAssignedIdentities"
_NS_TYPE = "Microsoft.ServiceBus/namespaces"
_BUS = f"{_GROUP}/providers/{_NS_TYPE}/sb-{_ENV}-{readback.SUBSCRIPTION[:8]}"
_ZONE = "privatelink.servicebus.windows.net"
_TENANT = str(UUID(int=1000))
_GRANTS = ("blob-writer-a", "blob-writer-b", "blob-reader-a", "blob-reader-b", "bus-sender-a", "bus-sender-b",
           "bus-receiver-a", "bus-receiver-b", "blob-observer-a", "bus-observer-a")
_OTHERS = ("bootstrap", "db-a", "db-b", "sql-observer-a")
_ROLE = "Microsoft.Authorization/roleAssignments"


def model(kind, path, **fields):
    return {"id": path, "type": kind, "name": path.rsplit("/", 1)[-1], **fields}


def inherited(scope, subject=str(UUID(int=1001))):
    path = f"{scope}/providers/{_ROLE}/{UUID(int=1002)}"
    return model(_ROLE, path, properties={
        "scope": scope, "principalId": subject, "principalType": "ServicePrincipal",
        "roleDefinitionId": f"{_SUB}/providers/Microsoft.Authorization/roleDefinitions/{UUID(int=1003)}",
    })


class HeldFoundationReadbackTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(TemporaryDirectory(dir=Path(__file__).parent)))
        self.scope = {"version": 1, "subscription_id": readback.SUBSCRIPTION, "resource_group_id": _GROUP,
                      "location": "japaneast", "topology": "held", "stage": "foundation",
                      "deployment_run": "p3-ediha-20261203t0800z", "expires_at": "2026-12-03T10:00:00Z",
                      "tenant_id": _TENANT, "network_default_action": "Deny"}
        tags = {"azd-env-name": _ENV, "purpose": "p3-edi-ha-lab", "workload": "edi-horizondb", "topology": "held",
                "runId": self.scope["deployment_run"], "expiresAt": self.scope["expires_at"]}
        regional = {"location": "japaneast", "tags": tags}
        sku = {"name": "Premium", "tier": "Premium", "capacity": 1}
        ids = [model(_ID_TYPE, f"{_GROUP}/providers/{_ID_TYPE}/id-{_ENV}-{role}", **regional,
                     resourceGroup=f"rg-{_ENV}", tenantId=_TENANT,
                     clientId=str(UUID(int=10 + i)), principalId=str(UUID(int=50 + i)))
               for i, role in enumerate(_GRANTS + _OTHERS)]
        ordinary = [{k: row[k] for k in ("id", "type", "name", "location", "tags", "resourceGroup")} |
                    {"provisioningState": "Succeeded"} for row in ids]
        ordinary.append(model(_NS_TYPE, _BUS, **regional, sku=sku.copy(),
                              resourceGroup=f"rg-{_ENV}", provisioningState="Succeeded"))
        inherited_row = inherited(_SUB)
        self.docs = {
            "group.json": model("Microsoft.Resources/resourceGroups", _GROUP, **regional,
                                properties={"provisioningState": "Succeeded"}),
            "resources.json": ordinary,
            "identities.json": ids,
            "bus-namespace.json": model(_NS_TYPE, _BUS, **regional, sku=sku, properties={
                "publicNetworkAccess": "Disabled", "disableLocalAuth": True, "minimumTlsVersion": "1.2",
                "premiumMessagingPartitions": 1, "zoneRedundant": True, "provisioningState": "Succeeded",
                "status": "Active", "serviceBusEndpoint": f"https://{_BUS.rsplit('/', 1)[-1]}.servicebus.windows.net:443/",
            }),
            "bus-rules.json": model(f"{_NS_TYPE}/networkRuleSets", f"{_BUS}/networkRuleSets/default", location="japaneast",
                                    properties={"publicNetworkAccess": "Disabled", "defaultAction": "Deny",
                                                "trustedServiceAccessEnabled": False, "ipRules": [], "virtualNetworkRules": []}),
            "bus-link.json": {"value": [model(f"{_NS_TYPE}/privateLinkResources", f"{_BUS[1:]}/privateLinkResources/namespace",
                                             properties={"groupId": "namespace", "requiredMembers": ["namespace"],
                                                         "requiredZoneNames": [_ZONE]})]},
            "bus-privateEndpointConnections.json": {"value": []},
            "bus-queues.json": {"value": []},
            "bus-topics.json": {"value": []},
            "bus-diagnostic-settings.json": {"value": []},
            "roles-descendants.json": {"value": [inherited_row]},
            "roles-effective.json": [{k: v for k, v in inherited_row.items() if k != "properties"} |
                                     inherited_row["properties"]],
        }
        self.captured = _START + timedelta(minutes=2)
        self.clock = lambda: _START + timedelta(minutes=5)

    def put(self, name, model):
        raw = P2.json_bytes(model)
        path = self.dir / name
        path.unlink(missing_ok=True)
        path.write_bytes(raw)
        path.chmod(0o400)
        return P2.digest(raw)

    def stage(self, version=2):
        scope_pin = self.put("scope.json", self.scope)
        capture_pin = self.put("capture.json", {"version": version, "scope_sha256": scope_pin, "captured_at": wall_text(self.captured),
                                                "reads": {name: self.put(name, data) for name, data in self.docs.items()}})
        return self.dir, scope_pin, capture_pin

    def verify(self):
        return readback.verify(*self.stage(), clock=self.clock)

    def test_synthetic_raw_roles_are_keyed_by_full_resource_id_not_list_order(self):
        by_role = dict(zip(_GRANTS + _OTHERS, self.docs["identities.json"]))
        self.docs["resources.json"].reverse()
        self.docs["identities.json"].reverse()
        receipt = self.verify()
        self.assertEqual(receipt["version"], 2)
        self.assertEqual(receipt["status"], "held-foundation-readbacks-verified")
        self.assertEqual(receipt["identities"], {
            role: {"client_id": row["clientId"], "principal_id": row["principalId"]} for role, row in by_role.items()
        })
        self.assertEqual(receipt["dependency_pins"], {
            "bootstrapPrincipalId": by_role["bootstrap"]["principalId"],
            "heldPrincipalIds": {f"id-{_ENV}-{role}": by_role[role]["principalId"] for role in _GRANTS},
            "serviceBusPrivateDnsZones": [_ZONE],
        })

    def test_original_digest_stops_cross_role_substitution_and_no_cli_pins_escape(self):
        args = self.stage()
        first, second = self.docs["identities.json"][:2]
        first["principalId"], second["principalId"] = second["principalId"], first["principalId"]
        forged_pin = self.put("identities.json", self.docs["identities.json"])
        with self.assertRaisesRegex(Rejected, "readback-digest"):
            readback.verify(*args, clock=self.clock)
        forged_capture = {"version": 2, "scope_sha256": args[1], "captured_at": wall_text(self.captured),
                          "reads": dict.fromkeys(self.docs, forged_pin)}
        self.put("capture.json", forged_capture)
        with patch.object(readback, "emit") as emit:
            self.assertEqual(readback.main([str(args[0]), *args[1:]]), 1)
            emit.assert_called_once_with({"version": 2, "status": "rejected", "step": "readback-digest"})

    def test_even_repinned_evidence_cannot_cross_role_resource_ids_or_reuse_uuid(self):
        first, second = self.docs["identities.json"][:2]
        before = first.copy()
        for update, reason in (({"id": second["id"]}, "identity-inventory"),
                               ({"principalId": second["clientId"]}, "identity-uuid"),
                               ({"clientId": before["principalId"]}, "identity-uuid"),
                               ({"tenantId": str(UUID(int=1004))}, "identity-scope")):
            with self.subTest(update=update):
                first.update(before | update)
                with self.assertRaisesRegex(Rejected, f"readback-{reason}"):
                    self.verify()

    def test_capture_must_bind_the_independent_scope_and_every_raw_read(self):
        directory, _, capture_pin = self.stage()
        scope_pin = self.put("scope.json", self.scope | {"network_default_action": "Allow"})
        with self.assertRaisesRegex(Rejected, "readback-capture-scope"):
            readback.verify(directory, scope_pin, capture_pin, clock=self.clock)
        del self.docs["roles-descendants.json"]
        with self.assertRaisesRegex(Rejected, "fields"):
            self.verify()

    def test_exact_inventory_blocks_added_or_substituted_vm_and_private_children(self):
        rows = self.docs["resources.json"]
        vm = model("Microsoft.Compute/virtualMachines", f"{_GROUP}/providers/Microsoft.Compute/virtualMachines/extra")
        original = rows[-1]
        for changed in (rows + [vm], rows[:-1] + [vm], rows[:-1] + [rows[0]]):
            with self.subTest(change=len(changed)):
                self.docs["resources.json"] = changed
                with self.assertRaisesRegex(Rejected, "readback-inventory"):
                    self.verify()
        self.docs["resources.json"] = rows[:-1] + [original]
        for name in ("bus-privateEndpointConnections.json", "bus-queues.json", "bus-topics.json"):
            with self.subTest(name=name):
                self.docs[name] = {"value": [{"name": "extra"}]}
                with self.assertRaisesRegex(Rejected, "readback-bus-children"):
                    self.verify()
                self.docs[name] = {"value": []}

    def test_namespace_diagnostics_accept_empty_or_exact_policy_and_reject_others(self):
        name = "bus-diagnostic-settings.json"
        policy_setting = {
            "id": f"{_BUS}/providers/Microsoft.Insights/diagnosticSettings/setByPolicy-MCAPSGovernance",
            "name": "setByPolicy-MCAPSGovernance",
            "type": "Microsoft.Insights/diagnosticSettings",
            "location": "japaneast",
            "kind": None,
            "identity": None,
            "tags": None,
            "properties": {
                "workspaceId": (
                    f"{_SUB}/resourceGroups/McapsGovernance/providers/"
                    "Microsoft.OperationalInsights/workspaces/mcaps446cafb940cd87f2fdb7-la"
                ),
                "storageAccountId": None,
                "serviceBusRuleId": None,
                "eventHubAuthorizationRuleId": None,
                "eventHubName": None,
                "logAnalyticsDestinationType": "AzureDiagnostics",
                "logs": [
                    {"category": None, "categoryGroup": "allLogs", "enabled": True,
                     "retentionPolicy": {"days": 0, "enabled": False}},
                    {"category": None, "categoryGroup": "audit", "enabled": False,
                     "retentionPolicy": {"days": 0, "enabled": False}},
                ],
                "metrics": [
                    {"category": "AllMetrics", "enabled": False,
                     "retentionPolicy": {"days": 0, "enabled": False}},
                ],
            },
        }
        self.docs[name] = {"value": [policy_setting]}
        self.assertEqual(self.verify()["status"], "held-foundation-readbacks-verified")

        wrong_ws = deepcopy(policy_setting)
        wrong_ws["properties"]["workspaceId"] = f"{_SUB}/resourceGroups/other/providers/Microsoft.OperationalInsights/workspaces/other"
        extra_storage = deepcopy(policy_setting)
        extra_storage["properties"]["storageAccountId"] = f"{_SUB}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st"
        enabled_metric = deepcopy(policy_setting)
        enabled_metric["properties"]["metrics"][0]["enabled"] = True

        for doc, reason in (
            ({"value": [{"name": "setByPolicy-MCAPSGovernance"}]}, "readback-bus-diagnostics"),
            ({"value": [wrong_ws]}, "readback-bus-diagnostics"),
            ({"value": [extra_storage]}, "readback-bus-diagnostics"),
            ({"value": [enabled_metric]}, "readback-bus-diagnostics"),
            ({"value": [], "nextLink": "https://example.invalid"}, "readback-incomplete-list"),
            ({"value": None}, "readback-incomplete-list"),
        ):
            with self.subTest(doc=doc):
                self.docs[name] = doc
                with self.assertRaisesRegex(Rejected, reason):
                    self.verify()
        del self.docs[name]
        with self.assertRaisesRegex(Rejected, "fields"):
            self.verify()
        with self.assertRaisesRegex(Rejected, "readback-capture-scope"):
            readback.verify(*self.stage(version=1), clock=self.clock)

    def test_exact_private_settings_and_explicit_provider_normalization(self):
        namespace, rules = (self.docs[name]["properties"] for name in ("bus-namespace.json", "bus-rules.json"))
        for obj, change, reason in (
            (namespace, {"disableLocalAuth": False}, "bus-controls"),
            (namespace, {"publicNetworkAccess": "Enabled"}, "bus-controls"),
            (namespace, {"premiumMessagingPartitions": True}, "bus-controls"),
            (rules, {"publicNetworkAccess": "Enabled"}, "bus-rules"),
            (rules, {"trustedServiceAccessEnabled": True}, "bus-rules"),
            (rules, {"ipRules": [{"ipMask": "192.0.2.0/24"}]}, "bus-rules"),
            (rules, {"defaultAction": "Allow"}, "bus-rules"),
        ):
            with self.subTest(change=change):
                original = obj.copy()
                obj.update(change)
                with self.assertRaisesRegex(Rejected, f"readback-{reason}"):
                    self.verify()
                obj.update(original)
        rules["defaultAction"] = self.scope["network_default_action"] = "Allow"
        self.assertEqual(self.verify()["dependency_pins"]["serviceBusPrivateDnsZones"], [_ZONE])
        rules["virtualNetworkRules"] = [{"id": "extra"}]
        with self.assertRaisesRegex(Rejected, "readback-bus-rules"):
            self.verify()

    def test_dns_zones_come_from_only_the_exact_and_complete_private_link_response(self):
        link = self.docs["bus-link.json"]
        row = link["value"][0]
        props = row["properties"]
        for invalid in ([], [_ZONE, _ZONE], ["privatelink.example.net"]):
            with self.subTest(invalid=invalid):
                props["requiredZoneNames"] = invalid
                with self.assertRaisesRegex(Rejected, "readback-bus-zones"):
                    self.verify()
        props["requiredZoneNames"] = ["privatelink.servicebus.azure.net", _ZONE]
        self.assertEqual(self.verify()["dependency_pins"]["serviceBusPrivateDnsZones"], props["requiredZoneNames"])
        link["nextLink"] = "https://example.invalid"
        with self.assertRaisesRegex(Rejected, "readback-incomplete-list"):
            self.verify()
        del link["nextLink"]
        row["id"] = row["id"].replace(f"sb-{_ENV}", "unrelated")
        with self.assertRaisesRegex(Rejected, "readback-bus-link"):
            self.verify()

    def test_direct_or_lab_identity_rbac_and_inherited_view_drift_reject(self):
        descendants = self.docs["roles-descendants.json"]
        legitimate = deepcopy(descendants["value"])
        for scope, subject, reason in (
            (_GROUP, str(UUID(int=1001)), "non-inherited-rbac"),
            (_BUS, str(UUID(int=1001)), "non-inherited-rbac"),
            (_SUB, self.docs["identities.json"][0]["principalId"], "identity-rbac"),
            (_SUB, self.docs["identities.json"][1]["clientId"], "identity-rbac"),
        ):
            with self.subTest(scope=scope, reason=reason):
                descendants["value"] = [inherited(scope, subject)]
                with self.assertRaisesRegex(Rejected, f"readback-{reason}"):
                    self.verify()
        delegated = inherited(_SUB)
        delegated["properties"]["delegatedManagedIdentityResourceId"] = self.docs["identities.json"][0]["id"]
        descendants["value"] = [delegated]
        with self.assertRaisesRegex(Rejected, "readback-identity-rbac"):
            self.verify()
        descendants["value"] = legitimate
        self.docs["roles-effective.json"][0]["principalType"] = "User"
        with self.assertRaisesRegex(Rejected, "readback-rbac-drift"):
            self.verify()

    def test_scope_and_lifecycle_drift_or_expiry_reject(self):
        self.docs["group.json"]["tags"] = self.docs["group.json"]["tags"] | {"ediHaStage": "dependencies"}
        with self.assertRaisesRegex(Rejected, "readback-group"):
            self.verify()
        del self.docs["group.json"]["tags"]["ediHaStage"]
        self.scope["deployment_run"] = "p3-ediha-20261203t0759z"
        with self.assertRaisesRegex(Rejected, "readback-group"):
            self.verify()
        self.scope["deployment_run"] = "p3-ediha-20261203t0800z"
        ticks = iter([_START + timedelta(minutes=5), _STOP])
        self.clock = lambda: next(ticks)
        with self.assertRaisesRegex(Rejected, "readback-window"):
            self.verify()
        self.clock = lambda: _START
        with self.assertRaisesRegex(Rejected, "readback-window"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
