from datetime import timedelta
import unittest

from arm_observer import SUBSCRIPTION, snapshot
from p2_evidence import P2, config_fingerprint
from test_inventory import DATA_OBSERVERS, SQL_OBSERVER
from test_watch import Fixture, START
from watch import Rejected


RUN = "p3-ediha-20300101t0000z"


class ArmTests(unittest.TestCase):
    def setUp(self):
        fixture = Fixture()
        self.cfg = fixture.cfg
        self.cfg["bus_host"] = f"sb-edi-horizondb-p3-edi-ha-{SUBSCRIPTION[:8]}.z12.servicebus.azure.net"
        self.cfg["db_ip"] = "10.66.0.68"
        self.plan = fixture.plan
        tail = self.plan["cluster_id"].split("/", 3)[3]
        self.cluster = f"/subscriptions/{SUBSCRIPTION}/{tail}"
        self.plan.update(cluster_id=self.cluster, config_sha256=config_fingerprint(self.cfg))
        group = self.cluster.split("/providers/")[0]
        cluster_name = self.cluster.rsplit("/", 1)[-1]
        pool = f"{self.cluster}/pools/defaultpool"
        network = f"{group}/providers/Microsoft.Network"
        pe = f"{network}/privateEndpoints/pe-edi-horizondb-p3-edi-ha-db"
        nic = f"{network}/networkInterfaces/nic-pe-edi-horizondb-p3-edi-ha-db"
        self.dns = f"{network}/privateDnsZones/privatelink.horizondb.azure.com/A/rw.sample.japaneast"
        ready = {"state": "Ready", "provisioningState": "Succeeded"}
        self.responses = {
            group: {"id": group, "name": group.rsplit("/", 1)[-1], "location": "japaneast",
                    "tags": {"azd-env-name": "edi-horizondb-p3-edi-ha", "workload": "edi-horizondb",
                             "purpose": "p3-edi-ha-lab", "runId": RUN, "expiresAt": "2030-01-01T01:00:00Z"}},
            self.cluster: {"id": self.cluster, "properties": {
                **ready, "network": {"publicAccess": "Disabled"}, "postgreSqlVersion": "17",
                "readWritePool": {"designatedPoolResourceId": pool}}},
            pool: {"id": pool, "properties": {**ready, "highAvailability": {"mode": "ZoneRedundant"}, "nodeCount": 2}},
            f"{pool}/nodes": {"value": [
                {"id": f"{pool}/nodes/nd-{zone}", "name": f"nd-{zone}",
                 "properties": {"availabilityZone": zone, "role": role}}
                for zone, role in (("2", "ReadWrite"), ("1", "ReadOnly"))
            ]},
            f"{self.cluster}/endpoints/{cluster_name}": {
                "id": f"{self.cluster}/endpoints/{cluster_name}", "properties": {
                    "role": "ReadWrite", "scope": "Cluster", "associatedResourceId": self.cluster,
                    "fullyQualifiedDomainName": self.cfg["db_host"]}},
            pe: {"id": pe, "properties": {
                "networkInterfaces": [{"id": nic}],
                "subnet": {"id": f"{network}/virtualNetworks/vnet-edi-horizondb-p3-edi-ha/subnets/snet-private-endpoint"},
                "privateLinkServiceConnections": [{"properties": {
                    "privateLinkServiceId": self.cluster, "groupIds": [cluster_name],
                    "privateLinkServiceConnectionState": {"status": "Approved"}}}]}},
            nic: {"id": nic, "properties": {"ipConfigurations": [{"properties": {
                "privateIPAddress": "10.66.0.68", "privateLinkConnectionProperties": {
                    "groupId": cluster_name, "requiredMemberName": cluster_name,
                    "fqdns": ["rw.sample.japaneast.horizondb.azure.com"]}}}]}},
            self.dns: {"id": self.dns, "properties": {"aRecords": [{"ipv4Address": "10.66.0.68"}]}},
        }

    def observe(self, run=RUN):
        return snapshot(P2.json_bytes(self.plan), self.cfg, run,
                        get=lambda path, _: self.responses[path],
                        clock=lambda: START + timedelta(seconds=1))

    def test_exact_writer_and_pool_qualified_distinct_zone_roles(self):
        result = self.observe()
        self.assertEqual(result["status"], "arm-observed")
        self.assertEqual([(node["zone"], node["role"]) for node in result["nodes"]],
                         [("1", "reader"), ("2", "writer")])
        self.assertTrue(all("/pools/defaultpool/nodes/" in node["id"] for node in result["nodes"]))
        self.assertEqual(result["writer"]["ip"], "10.66.0.68")
        self.assertNotIn("lro_status", result)

    def test_wrong_run_or_dns_never_produces_a_role_receipt(self):
        with self.assertRaisesRegex(Rejected, "arm-lab-window"):
            self.observe("p3-ediha-20300101t0001z")
        self.responses[self.dns]["properties"]["aRecords"][0]["ipv4Address"] = "10.66.0.69"
        with self.assertRaisesRegex(Rejected, "arm-pe-ip"):
            self.observe()

    def test_scoped_held_plan_requires_the_closed_lab(self):
        tags = self.responses[self.cluster.split("/providers/")[0]]["tags"]
        tags["topology"] = "held"
        with self.assertRaisesRegex(Rejected, "arm-lab-window"):
            self.observe()
        self.plan.update(version=2, sql_observer=SQL_OBSERVER, data_observers=DATA_OBSERVERS)
        tags["ediHaStage"] = "install"
        with self.assertRaisesRegex(Rejected, "arm-lab-window"):
            self.observe()
        tags["ediHaStage"] = "closed"
        self.assertEqual(self.observe()["status"], "arm-observed")
        del tags["topology"]
        with self.assertRaisesRegex(Rejected, "arm-lab-window"):
            self.observe()
