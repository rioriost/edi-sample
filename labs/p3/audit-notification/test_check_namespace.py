from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import io
import json
import subprocess
import unittest
from unittest.mock import patch

import check_namespace as gate


SUB = "10000000-0000-4000-8000-000000000001"
ENV = "edi-horizondb-p3-audit-notices"
GROUP = f"/subscriptions/{SUB}/resourceGroups/rg-{ENV}"
NAME = "sb-p3notice-0123456789abc"
NAMESPACE = f"{GROUP}/providers/Microsoft.ServiceBus/namespaces/{NAME}"
HOST = NAME + ".servicebus.windows.net"
EXPIRY = "2026-12-01T10:00:00Z"
NOW = datetime(2026, 12, 1, 9, tzinfo=timezone.utc)
OWNER = "synthetic-owner"
ZONE = "privatelink.servicebus.windows.net"
RULES = NAMESPACE + "/networkRuleSets/default"
LINK = NAMESPACE + "/privateLinkResources"
DIAGNOSTICS = NAMESPACE + "/providers/Microsoft.Insights/diagnosticSettings"
NETWORK = GROUP + "/providers/Microsoft.Network"
VNET = f"{NETWORK}/virtualNetworks/vnet-{ENV}"
SUBNET = VNET + "/subnets/snet-endpoints"
ENDPOINT = f"{NETWORK}/privateEndpoints/pe-{ENV}"
NIC = f"{NETWORK}/networkInterfaces/pe-fixture.nic.01234567"
GROUP_ZONES = ENDPOINT + "/privateDnsZoneGroups/default"
ZONE_ID = f"{NETWORK}/privateDnsZones/{ZONE}"
ZONE_LINK = f"{ZONE_ID}/virtualNetworkLinks/link-{ENV}"
RECORD = f"{ZONE_ID}/A/{NAME}"
ADDRESS = "10.76.0.4"
QUEUE = NAMESPACE + "/queues/p3-audit-notices"
ASSIGNMENTS = QUEUE + "/providers/Microsoft.Authorization/roleAssignments"
SENDER = f"{GROUP}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-{ENV}-sender"
RECEIVER = f"{GROUP}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-{ENV}-receiver"
SENDER_OBJECT = "20000000-0000-4000-8000-000000000001"
RECEIVER_OBJECT = "20000000-0000-4000-8000-000000000002"
SENDER_ROLE = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/69a216fc-b8fb-44d8-bc22-1f3c2cd27a39"
RECEIVER_ROLE = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0"


class NamespaceReadbackTest(unittest.TestCase):
    def setUp(self):
        tags = {"azd-env-name": ENV, "purpose": "p3-audit-notices", "owner": OWNER, "expiresAt": EXPIRY}
        self.payload = {
            GROUP: {"id": GROUP, "location": "japaneast", "tags": dict(tags),
                    "properties": {"provisioningState": "Succeeded"}},
            NAMESPACE: {"id": NAMESPACE, "name": NAME, "location": "japaneast", "tags": dict(tags),
                        "sku": {"name": "Premium", "tier": "Premium", "capacity": 1},
                        "properties": {"provisioningState": "Succeeded", "publicNetworkAccess": "Disabled",
                                       "disableLocalAuth": True, "premiumMessagingPartitions": 1,
                                       "minimumTlsVersion": "1.2", "serviceBusEndpoint": f"https://{HOST}:443/"}},
            RULES: {"id": NAMESPACE + "/networkruleset/default",
                    "properties": {"publicNetworkAccess": "Disabled", "defaultAction": "Deny",
                                   "trustedServiceAccessEnabled": False, "ipRules": [], "virtualNetworkRules": []}},
            LINK: {"value": [{"id": LINK[1:] + "/namespace", "name": "namespace",
                              "properties": {"groupId": "namespace", "requiredMembers": ["namespace"],
                                             "requiredZoneNames": [ZONE]}}]},
            DIAGNOSTICS: {"value": []},
        }
        self.calls = []
        self.runner = self.enterContext(patch.object(gate.subprocess, "run", side_effect=self.respond))

    def respond(self, argv, **kwargs):
        self.assertEqual(argv[:-1], ["az", "rest", "--method", "get", "--subscription", SUB,
                                     "--only-show-errors", "--output", "json", "--url"])
        url = argv[-1]
        self.assertTrue(url.startswith("https://management.azure.com/"))
        path, query = url.removeprefix("https://management.azure.com").split("?", 1)
        version = {GROUP: "2024-03-01", VNET: "2025-05-01", ENDPOINT: "2025-05-01", NIC: "2025-05-01",
                   GROUP_ZONES: "2025-05-01", ZONE_LINK: "2024-06-01", RECORD: "2024-06-01",
                   SENDER: "2024-11-30", RECEIVER: "2024-11-30", ASSIGNMENTS: "2022-04-01",
                   DIAGNOSTICS: "2021-05-01-preview"}
        role_filter = "&%24filter=atScope%28%29" if path == ASSIGNMENTS else ""
        self.assertEqual(query, f"api-version={version.get(path, '2024-01-01')}{role_filter}")
        self.assertEqual(kwargs["timeout"], 20)
        self.calls.append(path)
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(self.payload[path]).encode())

    def check(self, namespace=NAMESPACE, expiry=EXPIRY, clock=lambda: NOW, *, private=False, **options):
        if private:
            options["stage"] = "private"
        return gate.check(namespace, OWNER, expiry, clock, **options)

    def test_only_exact_gets_yield_the_canonical_host_and_zone(self):
        self.assertEqual(self.check(), {"status": "verified", "namespaceHost": HOST, "privateDnsZone": ZONE})
        self.assertEqual(self.calls, [GROUP, NAMESPACE, RULES, LINK, DIAGNOSTICS])

    def test_bad_scope_expiry_and_ownership_stop_without_using_the_namespace(self):
        with self.assertRaisesRegex(gate.CheckFailed, "^invalid_notice_namespace_id$"):
            self.check(NAMESPACE.replace("audit-notices", "other"))
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_scope_expired$"):
            self.check(expiry="2026-12-01T09:00:00Z")
        self.runner.assert_not_called()
        self.payload[GROUP]["tags"]["owner"] = "different-owner"
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_group_mismatch$"):
            self.check()
        self.assertEqual(self.calls, [GROUP])

    def test_alternate_or_incomplete_endpoint_metadata_is_not_a_pass(self):
        props = self.payload[NAMESPACE]["properties"]
        props["serviceBusEndpoint"] = f"https://{NAME}.z1.servicebus.azure.net/"
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_endpoint_mismatch$"):
            self.check()
        self.assertEqual(self.calls, [GROUP, NAMESPACE])
        props["serviceBusEndpoint"] = f"https://{HOST}/"
        self.payload[LINK]["nextLink"] = "https://management.azure.com/extra"
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_private_link_mismatch$"):
            self.check()
        self.payload[LINK].pop("nextLink")
        self.payload[LINK]["value"][0]["properties"]["requiredZoneNames"] += ["privatelink.servicebus.azure.net"]
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_private_link_mismatch$"):
            self.check()

    def test_drift_or_expiry_during_readback_is_not_a_pass(self):
        self.payload[RULES]["properties"]["defaultAction"] = "Allow"
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_network_rules_mismatch$"):
            self.check()
        self.assertNotIn(LINK, self.calls)
        self.payload[RULES]["properties"]["defaultAction"] = "Deny"
        self.calls.clear()
        times = iter((NOW, NOW, datetime(2026, 12, 1, 10, tzinfo=timezone.utc)))
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_scope_expired$"):
            self.check(clock=lambda: next(times))
        self.assertEqual(self.calls, [GROUP, NAMESPACE])

    def test_cli_failure_has_no_success_output_or_provider_error_text(self):
        self.runner.side_effect = subprocess.CalledProcessError(1, ["az"], stderr=b"untrusted-detail")
        out, err = io.StringIO(), io.StringIO()
        with patch.object(gate, "datetime", wraps=datetime) as local, redirect_stdout(out), redirect_stderr(err):
            local.now.return_value = NOW
            self.assertEqual(gate.main([NAMESPACE, OWNER, EXPIRY]), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "P3 notice namespace: notice_group_read_failed\n")

    def enable_private_link_only(self):
        for resource in (GROUP, NAMESPACE):
            self.payload[resource]["tags"]["noticeNetworkMode"] = "PrivateLinkOnly"
        self.payload[RULES]["properties"]["defaultAction"] = "Allow"

    def test_private_link_only_requires_flag_and_exact_mode_tags_on_both_resources(self):
        self.enable_private_link_only()
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_group_mismatch$"):
            self.check()
        self.calls.clear()
        self.payload[NAMESPACE]["tags"].pop("noticeNetworkMode")
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_namespace_mismatch$"):
            self.check(private_link_only=True)
        self.assertEqual(self.calls, [GROUP, NAMESPACE])
        self.enable_private_link_only()
        self.add_private_route()
        out = io.StringIO()
        with patch.object(gate, "datetime", wraps=datetime) as local, redirect_stdout(out):
            local.now.return_value = NOW
            self.assertEqual(gate.main([NAMESPACE, OWNER, EXPIRY, "--private-link-only", "--private"]), 0)
        self.assertEqual(json.loads(out.getvalue()), {
            "status": "verified", "namespaceHost": HOST, "privateDnsZone": ZONE, "networkMode": "PrivateLinkOnly",
            "privateEndpointIpv4": ADDRESS, "queueName": "p3-audit-notices",
        })

    def test_private_link_only_rejects_public_access_exceptions_and_wrong_default(self):
        self.enable_private_link_only()
        for resource, field, value, reason in (
            (NAMESPACE, "publicNetworkAccess", "Enabled", "notice_namespace_mismatch"),
            (NAMESPACE, "disableLocalAuth", False, "notice_namespace_mismatch"),
            (RULES, "publicNetworkAccess", "Enabled", "notice_network_rules_mismatch"),
            (RULES, "trustedServiceAccessEnabled", True, "notice_network_rules_mismatch"),
            (RULES, "ipRules", [{"ipMask": "192.0.2.0/24", "action": "Allow"}], "notice_network_rules_mismatch"),
            (RULES, "virtualNetworkRules", [{"subnet": {"id": SUBNET}}], "notice_network_rules_mismatch"),
            (RULES, "defaultAction", "Deny", "notice_network_rules_mismatch"),
        ):
            with self.subTest(resource=resource, field=field):
                self.calls.clear()
                props = self.payload[resource]["properties"]
                previous = props[field]
                props[field] = value
                with self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                    self.check(private_link_only=True)
                self.assertNotIn(LINK, self.calls)
                props[field] = previous

    def add_private_route(self):
        approved = {"status": "Approved"}
        self.payload[NAMESPACE]["properties"]["privateEndpointConnections"] = [
            {"properties": {"privateEndpoint": {"id": ENDPOINT}, "provisioningState": "Succeeded",
                            "privateLinkServiceConnectionState": dict(approved)}},
        ]

        def network(resource, location=None, **props):
            return {"id": resource, "location": location, "properties": {"provisioningState": "Succeeded", **props}}

        self.payload.update({
            VNET: network(VNET, "japaneast", privateEndpointVNetPolicies="Disabled",
                          addressSpace={"addressPrefixes": ["10.76.0.0/24"]},
                          subnets=[network(SUBNET, addressPrefix="10.76.0.0/27", defaultOutboundAccess=False,
                                           privateEndpointNetworkPolicies="Disabled")]),
            ENDPOINT: network(ENDPOINT, "japaneast", ipVersionType="IPv4", subnet={"id": SUBNET},
                              networkInterfaces=[{"id": NIC}],
                              privateLinkServiceConnections=[{"properties": {
                                  "privateLinkServiceId": NAMESPACE, "groupIds": ["namespace"],
                                  "privateLinkServiceConnectionState": dict(approved)}}]),
            NIC: network(NIC, "japaneast", privateEndpoint={"id": ENDPOINT}, ipConfigurations=[
                {"properties": {"provisioningState": "Succeeded", "privateIPAddressVersion": "IPv4",
                                "privateIPAddress": ADDRESS, "subnet": {"id": SUBNET}}}]),
            GROUP_ZONES: network(GROUP_ZONES, privateDnsZoneConfigs=[
                {"name": "servicebus", "properties": {"privateDnsZoneId": ZONE_ID}}]),
            ZONE_LINK: network(ZONE_LINK, "global", virtualNetworkLinkState="Completed", registrationEnabled=False,
                               resolutionPolicy="Default", virtualNetwork={"id": VNET}),
            RECORD: {"id": RECORD, "properties": {"ttl": 30, "aRecords": [{"ipv4Address": ADDRESS}]}},
        })
        self.add_queue_and_roles()

    def add_queue_and_roles(self):
        tags = self.payload[GROUP]["tags"]
        tenant = "30000000-0000-4000-8000-000000000001"

        def identity(resource, principal, number):
            return {"id": resource, "name": resource.rsplit("/", 1)[1], "location": "japaneast", "tags": dict(tags),
                    "properties": {"principalId": principal, "tenantId": tenant, "isolationScope": "None",
                                   "clientId": f"40000000-0000-4000-8000-{number:012}"}}

        def grant(principal, definition, number):
            return {"id": f"{ASSIGNMENTS}/50000000-0000-4000-8000-{number:012}",
                    "properties": {"scope": QUEUE, "principalId": principal, "principalType": "ServicePrincipal",
                                   "roleDefinitionId": definition}}

        self.payload.update({
            QUEUE: {"id": QUEUE, "name": "p3-audit-notices", "properties": {
                "status": "Active", "lockDuration": "PT1M", "defaultMessageTimeToLive": "P1D", "maxDeliveryCount": 5,
                "deadLetteringOnMessageExpiration": True, "requiresDuplicateDetection": False, "requiresSession": False,
                "duplicateDetectionHistoryTimeWindow": "PT10M", "enablePartitioning": False,
                "maxMessageSizeInKilobytes": 1024, "maxSizeInMegabytes": 1024,
                "autoDeleteOnIdle": "P10675199DT2H48M5.4775807S"}},
            SENDER: identity(SENDER, SENDER_OBJECT, 1),
            RECEIVER: identity(RECEIVER, RECEIVER_OBJECT, 2),
            ASSIGNMENTS: {"value": [grant(SENDER_OBJECT, SENDER_ROLE, 1), grant(RECEIVER_OBJECT, RECEIVER_ROLE, 2),
                                    {"properties": {"scope": GROUP, "principalId": tenant}}]},
        })

    def test_private_stage_links_the_approved_endpoint_nic_and_dns_to_the_same_address(self):
        self.add_private_route()
        self.assertEqual(self.check(private=True), {
            "status": "verified", "namespaceHost": HOST, "privateDnsZone": ZONE, "privateEndpointIpv4": ADDRESS,
            "queueName": "p3-audit-notices",
        })
        self.assertEqual(self.calls, [GROUP, NAMESPACE, RULES, LINK, VNET, ENDPOINT, NIC, GROUP_ZONES, ZONE_LINK, RECORD,
                                      QUEUE, SENDER, RECEIVER, ASSIGNMENTS, DIAGNOSTICS])
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_namespace_mismatch$"):
            self.check()

    def test_private_stage_rejects_pending_or_misdirected_connections(self):
        self.add_private_route()
        service_connection = self.payload[NAMESPACE]["properties"]["privateEndpointConnections"][0]["properties"]
        service_connection["privateLinkServiceConnectionState"]["status"] = "Pending"
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_namespace_private_endpoint_mismatch$"):
            self.check(private=True)
        self.assertEqual(self.calls, [GROUP, NAMESPACE])
        self.add_private_route()
        peer = self.payload[ENDPOINT]["properties"]["privateLinkServiceConnections"][0]["properties"]
        peer["privateLinkServiceId"] = NAMESPACE + "-other"
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_private_endpoint_mismatch$"):
            self.check(private=True)
        self.assertNotIn(NIC, self.calls)

    def test_private_stage_does_not_follow_a_nic_id_outside_the_approved_group(self):
        self.add_private_route()
        self.payload[ENDPOINT]["properties"]["networkInterfaces"][0]["id"] = NIC.replace(f"rg-{ENV}", "rg-unrelated")
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_private_nic_mismatch$"):
            self.check(private=True)
        self.assertEqual(self.calls, [GROUP, NAMESPACE, RULES, LINK, VNET, ENDPOINT])

    def test_expiry_after_final_private_get_discards_the_candidate_address(self):
        self.add_private_route()
        expired = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_scope_expired$"):
            self.check(private=True, clock=lambda: expired if DIAGNOSTICS in self.calls else NOW)
        self.assertEqual(self.calls[-1], DIAGNOSTICS)

    def test_private_stage_rejects_wrong_zone_link_duplicate_records_and_subnet_reservation(self):
        self.add_private_route()
        self.payload[ZONE_LINK]["properties"]["virtualNetwork"]["id"] = VNET + "-other"
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_zone_link_mismatch$"):
            self.check(private=True)
        self.add_private_route()
        self.payload[RECORD]["properties"]["aRecords"].append({"ipv4Address": "10.76.0.5"})
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_dns_record_mismatch$"):
            self.check(private=True)
        self.add_private_route()
        self.payload[NIC]["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] = "10.76.0.3"
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_private_nic_mismatch$"):
            self.check(private=True)

    def test_queue_rejects_dead_letter_forwarding_and_missing_expiry_retention(self):
        self.add_private_route()
        for key, value in (("forwardDeadLetteredMessagesTo", "outside"), ("deadLetteringOnMessageExpiration", False)):
            with self.subTest(key=key):
                self.add_queue_and_roles()
                self.payload[QUEUE]["properties"][key] = value
                with self.assertRaisesRegex(gate.CheckFailed, "^notice_queue_mismatch$"):
                    self.check(private=True)
        self.assertNotIn(SENDER, self.calls)

    def test_route_readback_rejects_drift_in_pinned_provider_values(self):
        for path, key, value, reason in (
            (VNET, "privateEndpointVNetPolicies", "Basic", "notice_vnet_mismatch"),
            (ENDPOINT, "ipVersionType", "DualStack", "notice_private_endpoint_mismatch"),
            (GROUP_ZONES, "privateDnsZoneConfigs", [{"name": "other", "properties": {"privateDnsZoneId": ZONE_ID}}],
             "notice_zone_group_mismatch"),
            (QUEUE, "enablePartitioning", True, "notice_queue_mismatch"),
            (QUEUE, "maxMessageSizeInKilobytes", 2048, "notice_queue_mismatch"),
            (RECEIVER, "isolationScope", "Regional", "notice_identity_mismatch"),
        ):
            with self.subTest(path=path, key=key):
                self.add_private_route()
                self.payload[path]["properties"][key] = value
                with self.assertRaisesRegex(gate.CheckFailed, f"^{reason}$"):
                    self.check(private=True)

    def test_queue_roles_reject_shared_identity_wrong_role_inheritance_and_pagination(self):
        self.add_private_route()
        self.payload[RECEIVER]["properties"]["principalId"] = SENDER_OBJECT
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_identity_mismatch$"):
            self.check(private=True)
        self.assertNotIn(ASSIGNMENTS, self.calls)

        for drift in ("swapped", "inherited", "next_page", "extra_queue_grant"):
            with self.subTest(drift=drift):
                self.add_queue_and_roles()
                grants = self.payload[ASSIGNMENTS]
                if drift == "swapped":
                    grants["value"][0]["properties"]["roleDefinitionId"] = RECEIVER_ROLE
                elif drift == "inherited":
                    grants["value"][2]["properties"]["principalId"] = SENDER_OBJECT
                elif drift == "next_page":
                    grants["nextLink"] = "https://management.azure.com/next"
                else:
                    grants["value"].append(grants["value"][0])
                with self.assertRaisesRegex(gate.CheckFailed, "^notice_role_assignments_mismatch$"):
                    self.check(private=True)

    def test_ungranted_route_yields_only_pins_not_runtime_connection(self):
        self.add_private_route()
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_role_assignments_mismatch$"):
            self.check(stage="private-route")
        self.payload[ASSIGNMENTS]["value"] = self.payload[ASSIGNMENTS]["value"][2:]
        out = io.StringIO()
        with patch.object(gate, "datetime", wraps=datetime) as local, redirect_stdout(out):
            local.now.return_value = NOW
            self.assertEqual(gate.main([NAMESPACE, OWNER, EXPIRY, "--private-route"]), 0)
        self.assertEqual(json.loads(out.getvalue()), {
            "status": "verified", "namespaceHost": HOST, "privateDnsZone": ZONE,
            "grantPrincipals": {"sender": SENDER_OBJECT, "receiver": RECEIVER_OBJECT},
        })
        self.payload[ASSIGNMENTS]["value"][0]["properties"]["principalId"] = SENDER_OBJECT
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_role_assignments_mismatch$"):
            self.check(stage="private-route")

    def grant_env(self):
        return {"AZURE_P3_NOTICE_STAGE": "private-rbac", "AZURE_P3_NOTICE_PINNED_NAMESPACE_ID": NAMESPACE,
                "AZURE_ENV_NAME": ENV, "AZURE_LOCATION": "japaneast", "AZURE_SUBSCRIPTION_ID": SUB,
                "AZURE_P3_NOTICE_NETWORK_DEFAULT_ACTION": "Deny", "AZURE_P3_NOTICE_OWNER": OWNER,
                "AZURE_P3_NOTICE_EXPIRES_AT": EXPIRY, "AZURE_P3_NOTICE_SENDER_PRINCIPAL_ID": SENDER_OBJECT,
                "AZURE_P3_NOTICE_RECEIVER_PRINCIPAL_ID": RECEIVER_OBJECT}

    def test_grant_hook_requires_distinct_and_current_principal_pins_within_exact_scope(self):
        self.add_private_route()
        env = self.grant_env()
        with self.assertRaisesRegex(gate.CheckFailed, "^invalid_notice_stage$"):
            gate.preprovision({}, lambda: NOW)
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_grant_scope_mismatch$"):
            gate.preprovision({**env, "AZURE_SUBSCRIPTION_ID": SENDER_OBJECT}, lambda: NOW)
        with self.assertRaisesRegex(gate.CheckFailed, "^invalid_notice_principal_pins$"):
            gate.preprovision({**env, "AZURE_P3_NOTICE_RECEIVER_PRINCIPAL_ID": SENDER_OBJECT}, lambda: NOW)
        self.runner.assert_not_called()
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_principal_pin_mismatch$"):
            gate.preprovision({**env, "AZURE_P3_NOTICE_SENDER_PRINCIPAL_ID": RECEIVER_OBJECT,
                               "AZURE_P3_NOTICE_RECEIVER_PRINCIPAL_ID": SENDER_OBJECT}, lambda: NOW)
        self.assertEqual(self.calls[-2:], [SENDER, RECEIVER])
        self.assertNotIn(ASSIGNMENTS, self.calls)

    def test_grant_hook_allows_first_apply_and_exact_reapply_but_not_partial_grants(self):
        self.add_private_route()
        env = self.grant_env()
        roles = self.payload[ASSIGNMENTS]
        complete = list(roles["value"])
        roles["value"] = complete[2:]
        with patch.dict(gate.os.environ, env, clear=True), patch.object(gate, "datetime", wraps=datetime) as local:
            local.now.return_value = NOW
            self.assertEqual(gate.main(["--preprovision"]), 0)
        roles["value"] = complete[:1]
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_role_assignments_mismatch$"):
            gate.preprovision(env, lambda: NOW)
        roles["value"] = complete
        gate.preprovision(env, lambda: NOW)

    def test_namespace_rejects_nonempty_or_incomplete_diagnostic_inventory(self):
        for inventory in ({}, {"value": [], "nextLink": "https://management.azure.com/extra"},
                          {"value": [{"name": "setByPolicy-MCAPSGovernance"}]}):
            with self.subTest(inventory=inventory):
                self.payload[DIAGNOSTICS] = inventory
                with self.assertRaisesRegex(gate.CheckFailed, "^notice_diagnostics_mismatch$"):
                    self.check()
                self.assertEqual(self.calls[-1], DIAGNOSTICS)

    def test_late_policy_diagnostic_blocks_grant_hook_and_private_result(self):
        self.add_private_route()
        self.payload[DIAGNOSTICS]["value"] = [{"name": "setByPolicy-MCAPSGovernance",
                                               "properties": {"workspaceId": "/subscriptions/other/workspace"}}]
        with self.assertRaisesRegex(gate.CheckFailed, "^notice_diagnostics_mismatch$"):
            gate.preprovision(self.grant_env(), lambda: NOW)
        out, err = io.StringIO(), io.StringIO()
        with patch.object(gate, "datetime", wraps=datetime) as local, redirect_stdout(out), redirect_stderr(err):
            local.now.return_value = NOW
            self.assertEqual(gate.main([NAMESPACE, OWNER, EXPIRY, "--private"]), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "P3 notice namespace: notice_diagnostics_mismatch\n")
