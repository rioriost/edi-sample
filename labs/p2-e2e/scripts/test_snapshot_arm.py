import copy
import importlib.util
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID


_spec = importlib.util.spec_from_file_location("snapshot_arm", Path(__file__).with_name("snapshot-arm.py"))
snapshot = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(snapshot)
gate = snapshot.gate
OWNER, EXPIRY = "edi-p2-e2e-lab", "2026-11-27T17:13:32Z"
STORAGE = f"{gate.GROUP_ID}/providers/microsoft.storage/storageaccounts/stp2e2e0123456789abc"
NAMESPACE = f"{gate.GROUP_ID}/providers/microsoft.servicebus/namespaces/sb-{gate.ENVIRONMENT}-{gate.SUBSCRIPTION[:8]}"
TOPIC = f"{gate.GROUP_ID}/providers/microsoft.eventgrid/systemtopics/{STORAGE.rsplit('/', 1)[1]}-{UUID(int=1)}"


def network():
    vnet = f"{gate.GROUP_ID}/providers/microsoft.network/virtualnetworks/vnet-{gate.ENVIRONMENT}"
    nsg = f"{gate.GROUP_ID}/providers/microsoft.network/networksecuritygroups/nsg-{gate.ENVIRONMENT}-runner"
    subnets, policy = {}, {}
    for label in ("runner", "private-endpoint"):
        subnet = f"{vnet}/subnets/snet-{label}"
        policy_nsg = f"{gate.GROUP_ID}/providers/microsoft.network/networksecuritygroups/vnet-{gate.ENVIRONMENT}-snet-{label}-nsg-japaneast"
        subnets[subnet] = {"id": subnet, "properties": {"networkSecurityGroup": {"id": policy_nsg}}}
        policy[policy_nsg] = {
            "id": policy_nsg, "type": "Microsoft.Network/networkSecurityGroups", "location": "japaneast",
            "properties": {"subnets": [{"id": subnet}], "provisioningState": "Succeeded",
                           "securityRules": [], "networkInterfaces": []},
            "tags": {"expiresAt": "11/27/2026 5:13:32 PM", "purpose": gate.PURPOSE, "owner": OWNER},
        }
    return {
        "vnet": {vnet: {"properties": {"subnets": copy.deepcopy(list(subnets.values()))}}},
        "subnet": subnets, "nsg": {nsg: {}},
        "vm-nic": {"runner-nic": {"properties": {"networkSecurityGroup": {"id": nsg}}}},
        "pe-nic": {"private-nic": {"properties": {}}},
    }, policy


def antimalware():
    topic = {
        "id": TOPIC, "type": "Microsoft.EventGrid/systemTopics", "location": "japaneast",
        "properties": {"source": STORAGE, "topicType": "Microsoft.Storage.StorageAccounts",
                       "provisioningState": "Succeeded"},
    }
    defender = {
        "id": STORAGE + "/providers/Microsoft.Security/defenderForStorageSettings/current",
        "type": "Microsoft.Security/defenderForStorageSettings",
        "properties": {"overrideSubscriptionLevelSettings": False, "isEnabled": True,
                       "malwareScanning": {"onUpload": {"isEnabled": True, "capGBPerMonth": 5000}}},
    }
    subscriptions = {"value": [{
        "id": TOPIC + "/eventSubscriptions/StorageAntimalwareSubscription",
        "type": "Microsoft.EventGrid/systemTopics/eventSubscriptions",
        "name": "StorageAntimalwareSubscription",
        "properties": {
            "topic": TOPIC, "provisioningState": "Succeeded",
            "filter": {"includedEventTypes": ["Microsoft.Storage.BlobRenamed", "Microsoft.Storage.BlobCreated"]},
            "destination": {"endpointType": "WebHook", "properties": {
                "endpointUrl": "https://not-called.invalid/sensitive-path?credential=fixture-secret",
            }},
        },
    }]}
    return topic, defender, subscriptions


class SnapshotTest(unittest.TestCase):
    def test_fingerprint_evidence_locates_drift_without_values(self):
        subnet = next(iter(snapshot.SUBNET_NSGS))
        record = f"{gate.GROUP_ID}/providers/microsoft.network/privatednszones/example.invalid/A/private"
        initial = {
            "group": {"tags": {"expiresAt": EXPIRY}},
            "resources": {"subnet": {subnet: {
                "properties": {"addressPrefix": "10.240.35.0/28"},
                "tags": {"expiresAt": "11/27/2026 17:13:32"},
            }}},
            "privateDnsRecords": {"example.invalid": [{
                "id": record, "ttl": 10, "aRecords": [{"ipv4Address": "10.240.35.4"}],
            }]},
            "observedGovernance": {"topic": {"endpointUrl": "https://not-called.invalid/?token=fixture-secret"}},
        }
        updated = copy.deepcopy(initial)
        updated["resources"]["subnet"][subnet]["tags"]["expiresAt"] = EXPIRY
        updated["privateDnsRecords"]["example.invalid"][0]["ttl"] = 20
        before, after = [{"configurationSha256": gate.digest(value)} for value in (initial, updated)]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            current = Path(tmp) / "current.json"
            snapshot.write_fingerprints(path, initial, {subnet}, before)
            snapshot.write_fingerprints(current, updated, {subnet}, after)
            old_text = path.read_text()
            old, new = json.loads(old_text), json.loads(current.read_text())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            for value in (EXPIRY, "10.240.35", "not-called.invalid", "fixture-secret"):
                self.assertNotIn(value, old_text)
            self.assertEqual(old["snapshot"], before)
            self.assertEqual(old["inventory"], [subnet])
            self.assertEqual(old["group"], new["group"])
            self.assertEqual(old["observedGovernance"], new["observedGovernance"])
            old_fields, new_fields = (item["resources"]["subnet"][subnet] for item in (old, new))
            self.assertEqual(old_fields["properties"], new_fields["properties"])
            self.assertNotEqual(old_fields["tags"]["expiresAt"], new_fields["tags"]["expiresAt"])
            old_dns, new_dns = (item["privateDnsRecords"]["example.invalid"][record.lower()] for item in (old, new))
            self.assertEqual(old_dns["aRecords"], new_dns["aRecords"])
            self.assertNotEqual(old_dns["ttl"], new_dns["ttl"])

    def test_fingerprint_evidence_does_not_replace_an_existing_file_or_link(self):
        projection = {"group": {}, "resources": {}, "privateDnsRecords": {}}
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            link = Path(tmp) / "link.json"
            snapshot.write_fingerprints(path, projection, set(), {})
            link.symlink_to(path)
            original = path.read_bytes()
            for dest in (path, link):
                with self.subTest(dest=dest.name), self.assertRaises(FileExistsError):
                    snapshot.write_fingerprints(dest, projection, {"changed"}, {})
            self.assertEqual(path.read_bytes(), original)
            self.assertTrue(link.is_symlink())

    def test_inventory_remains_closed_except_for_opted_in_exact_governance(self):
        _, policy = network()
        expected = {STORAGE}
        base = {STORAGE, NAMESPACE}
        ordinary = base | {NAMESPACE + "/networkrulesets/default"}
        for flag in (False, True):
            self.assertEqual(snapshot.snapshot_inventory(base, expected, flag), (ordinary, set(), None))
        for nsgs, topic in ((set(policy), None), (set(), TOPIC), (set(policy), TOPIC)):
            actual = base | nsgs | ({topic} if topic else set())
            self.assertEqual(snapshot.snapshot_inventory(actual, expected, True), (ordinary, nsgs, topic))
            with self.assertRaises(gate.GateError):
                snapshot.snapshot_inventory(actual, expected, False)
        for extra in (
            {next(iter(policy))}, {path + "-other" for path in policy}, {TOPIC[:-2] + "no"},
            {TOPIC.replace("stp2e2e0123456789abc", "stp2e2e0123456789abd")},
            {TOPIC.replace(gate.GROUP, gate.GROUP + "-other")},
            {TOPIC, TOPIC[:-1] + "2"}, {TOPIC, TOPIC + "/eventsubscriptions/unknown"},
        ):
            with self.subTest(extra=extra), self.assertRaises(gate.GateError):
                snapshot.snapshot_inventory(base | extra, expected, True)

    def test_exact_nsgs_normalize_the_observed_utc_tag(self):
        by_kind, nsgs = network()
        baseline = snapshot.check_governance_nsgs(by_kind, nsgs, OWNER, EXPIRY)
        for row in nsgs.values():
            row["tags"]["expiresAt"] = EXPIRY
        self.assertEqual(snapshot.check_governance_nsgs(by_kind, nsgs, OWNER, EXPIRY), baseline)
        self.assertEqual({row["tags"]["expiresAt"] for row in baseline.values()}, {EXPIRY})
        for row in (*by_kind["subnet"].values(), *next(iter(by_kind["vnet"].values()))["properties"]["subnets"]):
            del row["properties"]["networkSecurityGroup"]
        self.assertEqual(snapshot.check_governance_nsgs(by_kind, {}, OWNER, EXPIRY), {})
        with self.assertRaises(gate.GateError):
            snapshot.check_governance_nsgs(by_kind, nsgs, OWNER, EXPIRY)

    def test_nsg_checks_reject_rules_mismatched_tags_and_conflicting_references(self):
        for tag, value in (
            ("expiresAt", "11/27/2026 5:13:32 PM JST"), ("expiresAt", "2026-11-28T02:13:32+09:00"),
            ("expiresAt", "11/27/2026 5:13:33 PM"), ("owner", OWNER + "-other"), ("purpose", "other"),
        ):
            by_kind, nsgs = network()
            next(iter(nsgs.values()))["tags"][tag] = value
            with self.subTest(tag=tag, value=value), self.assertRaises(gate.GateError):
                snapshot.check_governance_nsgs(by_kind, nsgs, OWNER, EXPIRY)
        for target, key, value in (
            ("policy", "securityRules", [{"name": "unexpected"}]),
            ("policy", "networkInterfaces", [{"id": "runner-nic"}]),
            ("policy", "subnets", [{"id": f"{gate.GROUP_ID}-other/providers/microsoft.network/subnets/runner"}]),
            ("subnet", "networkSecurityGroup", {"id": "foreign-nsg"}),
            ("vnet-subnet", "networkSecurityGroup", {"id": "foreign-nsg"}),
            ("vm-nic", "networkSecurityGroup", {"id": "foreign-nsg"}),
            ("pe-nic", "networkSecurityGroup", {"id": "foreign-nsg"}),
        ):
            by_kind, nsgs = network()
            node = (next(iter(nsgs.values())) if target == "policy" else
                    next(iter(by_kind["vnet"].values()))["properties"]["subnets"][0] if target == "vnet-subnet" else
                    next(iter(by_kind[target].values())))
            node["properties"][key] = value
            with self.subTest(target=target, key=key), self.assertRaises(gate.GateError):
                snapshot.check_governance_nsgs(by_kind, nsgs, OWNER, EXPIRY)

    def test_antimalware_projection_omits_webhook_url_and_credentials(self):
        topic, defender, subs = antimalware()
        projection = snapshot.check_antimalware(TOPIC, STORAGE, topic, defender, subs)
        self.assertEqual(projection["subscription"]["eventTypes"],
                         ["Microsoft.Storage.BlobCreated", "Microsoft.Storage.BlobRenamed"])
        text = json.dumps(projection)
        self.assertNotIn("not-called.invalid", text)
        self.assertNotIn("fixture-secret", text)
        self.assertEqual(projection["subscription"]["endpointType"], "WebHook")

    def test_antimalware_requires_exact_source_defender_events_and_single_destination(self):
        for update in (
            lambda t, d, s: t["properties"].update(source=STORAGE + "-other"),
            lambda t, d, s: d["properties"].update(isEnabled=False),
            lambda t, d, s: d["properties"].update(overrideSubscriptionLevelSettings=True),
            lambda t, d, s: d["properties"]["malwareScanning"]["onUpload"].update(isEnabled=False),
            lambda t, d, s: d["properties"]["malwareScanning"].update(scanResultsEventGridTopicResourceId=TOPIC),
            lambda t, d, s: s.update(nextLink="https://not-called.invalid"),
            lambda t, d, s: s["value"].append(s["value"][0]),
            lambda t, d, s: s["value"].clear(),
            lambda t, d, s: s["value"][0].update(name="another"),
            lambda t, d, s: s["value"][0]["properties"]["filter"]["includedEventTypes"].append("Microsoft.Storage.BlobCreated"),
            lambda t, d, s: s["value"][0]["properties"]["destination"].update(endpointType="EventHub"),
            lambda t, d, s: s["value"][0]["properties"].update(deadLetterDestination={"endpointType": "StorageBlob"}),
        ):
            topic, defender, subs = antimalware()
            update(topic, defender, subs)
            with self.assertRaises(gate.GateError):
                snapshot.check_antimalware(TOPIC, STORAGE, topic, defender, subs)

    def test_writer_name_must_match_private_dns_and_endpoint_address(self):
        ip = "10.240.35.20"
        cluster = "azhdp2e2e0123456789abc"
        writer = f"{cluster}.rw.cluster-id.japaneast.horizondb.azure.com"
        records = [{"name": "rw.cluster-id.japaneast", "ttl": 10, "aRecords": [{"ipv4Address": ip}]}]
        self.assertEqual(snapshot.dns_writer(records, cluster, ip, writer, None), writer)
        with self.assertRaises(gate.GateError):
            snapshot.dns_writer(records, cluster, ip, writer.replace(".rw.", ".ro."))
        with self.assertRaises(gate.GateError):
            snapshot.dns_writer(records, cluster, "10.240.35.21", writer)

    def test_exact_data_roles_reject_extra_group_and_inherited_grants(self):
        identities = {name: {"principalId": str(UUID(int=index))}
                      for index, name in enumerate(sorted(gate.IDENTITIES), 1)}
        by_kind = {kind: {} for kind in ("container", "queue", "blob-role", "queue-role")}
        rows = []
        targets = {
            "container": ("microsoft.storage/storageaccounts/stp2e2e0123456789abc/blobservices/default/containers/raw-", "blob"),
            "queue": (f"microsoft.servicebus/namespaces/sb-{gate.ENVIRONMENT}-{gate.SUBSCRIPTION[:8]}/queues/outbox-", "bus"),
        }
        for kind, (prefix, service) in targets.items():
            for tenant in ("a", "b"):
                scope = f"{gate.GROUP_ID}/providers/{prefix}{tenant}"
                by_kind[kind][scope] = {}
                for role, definition in gate.BUILTIN_ROLES.items():
                    if not role.startswith(service + "-"):
                        continue
                    path = f"{scope}/providers/microsoft.authorization/roleassignments/{UUID(int=len(rows) + 1)}"
                    rows.append({"id": path, "properties": {
                        "scope": scope, "principalType": "ServicePrincipal",
                        "principalId": identities[f"{role}-{tenant}"]["principalId"],
                        "roleDefinitionId": f"/subscriptions/{gate.SUBSCRIPTION}/providers/Microsoft.Authorization/"
                        f"roleDefinitions/{definition}",
                    }})
                    by_kind[f"{service if service == 'blob' else 'queue'}-role"][path] = rows[-1]
        ancestor = f"/subscriptions/{gate.SUBSCRIPTION}"
        inherited = {"id": ancestor + "/providers/microsoft.authorization/roleassignments/" + str(UUID(int=20)),
                     "properties": {"scope": ancestor, "principalId": str(UUID(int=100))}}
        with patch.object(snapshot, "az", return_value={"value": [*rows, inherited]}):
            snapshot.check_roles(by_kind, identities)

        mixed = copy.deepcopy(rows)
        mixed[0]["properties"]["principalId"] = identities["blob-writer-b"]["principalId"]
        for values in (
            mixed, rows[:-1], [*rows, rows[0]],
            [*rows, {**inherited, "properties": {**inherited["properties"],
                                                "principalId": identities["bootstrap"]["principalId"]}}],
            [*rows, {**inherited, "properties": {**inherited["properties"], "scope": gate.GROUP_ID}}],
        ):
            with patch.object(snapshot, "az", return_value={"value": values}), self.assertRaises(gate.GateError):
                snapshot.check_roles(by_kind, identities)

    def test_nsg_rejects_public_database_and_ambiguous_ports(self):
        db_ip, endpoints = "10.240.35.20", "10.240.35.16/28"
        nsg = {"properties": {"securityRules": [
            {"properties": {
                "direction": direction, "priority": priority, "access": access,
                "sourceAddressPrefix": "*", "sourcePortRange": "*", "destinationAddressPrefix": destination,
                "destinationPortRange": port, "protocol": "*" if access == "Deny" else "Tcp",
            }}
            for direction, priority, access, destination, port in (
                ("Inbound", 100, "Deny", "*", "*"),
                ("Outbound", 110, "Allow", f"{db_ip}/32", "5432"),
                ("Outbound", 120, "Allow", endpoints, "443"),
                ("Outbound", 130, "Allow", "AzureCloud", "443"),
                ("Outbound", 140, "Allow", "Internet", "443"),
                ("Outbound", 4096, "Deny", "*", "*"),
            )
        ]}}
        rule = nsg["properties"]["securityRules"][1]["properties"]
        rule["destinationPortRanges"] = [rule.pop("destinationPortRange")]
        snapshot.check_nsg(nsg, db_ip, {"properties": {"addressPrefix": endpoints}})
        for change in ({"destinationAddressPrefix": "Internet"}, {"destinationPortRange": "5432"}):
            with self.subTest(change=change), patch.dict(rule, change), self.assertRaises(gate.GateError):
                snapshot.check_nsg(nsg, db_ip, {"properties": {"addressPrefix": endpoints}})


if __name__ == "__main__":
    unittest.main()
