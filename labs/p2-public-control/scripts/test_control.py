import errno
from pathlib import Path
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import MagicMock, patch

import gate
import probe


WRITER = "azhdp2e2e123456789abcd.rw.cluster-id.japaneast.horizondb.azure.com"
ZONE, DNS = "japaneast.horizondb.azure.com", "ns1.example.com"
SOURCE, TARGET, WRITER_IP, DNS_IP = "52.1.2.3", "52.1.2.4", "52.1.2.5", "52.1.2.6"


def deadline():
    return (datetime.now(timezone.utc) + timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")


def config(**extra):
    return {"role": "source", "local_ip": probe.PRIVATE["source"], "writer": WRITER, "writer_ip": WRITER_IP,
            "source": SOURCE, "target": TARGET, "authority_zone": "", "authority_name": "", "authority_ip": "",
            "expires": deadline(), **extra}


def params(stage):
    p = {key: "" for key in gate.PARAMS}
    p.update(environmentName=gate.ENV, location=gate.REGION, stage=stage, owner="lab-owner", expiresAt=deadline())
    if stage == "full":
        p.update(writer=WRITER, writerIpv4=WRITER_IP, sourceIpv4=SOURCE, targetIpv4=TARGET)
    return p


class ParameterTests(unittest.TestCase):
    def test_exported_azd_inputs_round_trip_through_arm_guard(self):
        expected = params("addresses")
        env = {gate.PARAMS[key]: value for key, value in expected.items()}
        env["AZURE_SUBSCRIPTION_ID"] = gate.SUB
        raw = subprocess.check_output([sys.executable, "-I", "-B", gate.__file__, "params"], env=env)
        with TemporaryDirectory() as temp:
            path = Path(temp) / "parameters.json"
            path.write_bytes(raw)
            self.assertEqual(gate.parameters(path), expected)


class ProbeTests(unittest.TestCase):
    def test_bracket_and_inconclusive_timeout(self):
        steps = []

        def good(_):
            steps.append("control")
            return True

        def miss(_):
            steps.append("writer")
            return {"dns": "addresses", "addresses": [WRITER_IP], "tcp": "timeout"}

        with patch.object(probe, "positive", good), patch.object(probe, "negative", miss):
            result = probe.trial(config())
        self.assertEqual(steps, ["control", "writer", "control"])
        self.assertEqual(result["status"], "inconclusive")
        with patch.object(probe, "positive", return_value=False), patch.object(probe, "negative") as negative:
            self.assertEqual(probe.trial(config())["status"], "inconclusive")
            negative.assert_not_called()

    def test_successful_brackets_required_and_unexpected_connect_never_passes(self):
        observation = {"dns": "addresses", "addresses": [WRITER_IP], "tcp": "refused"}
        with patch.object(probe, "negative", return_value=observation):
            with patch.object(probe, "positive", side_effect=[True, False]):
                self.assertEqual(probe.trial(config())["status"], "inconclusive")
            with patch.object(probe, "positive", side_effect=[True, True]):
                self.assertEqual(probe.trial(config())["status"], "observed-tcp-refusal")
        observation["tcp"] = "connected"
        with patch.object(probe, "positive", side_effect=[True, False]), \
                patch.object(probe, "negative", return_value=observation):
            self.assertEqual(probe.trial(config())["status"], "unexpected-tcp-connect")

    def test_only_exact_unique_public_writer_can_connect(self):
        for addresses in ([TARGET], [WRITER_IP, TARGET], ["10.240.35.20"], []):
            with self.subTest(addresses=addresses), \
                    patch.object(probe, "writer_dns", return_value={"dns": "addresses", "addresses": addresses}), \
                    patch.object(probe, "open_tcp") as tcp:
                self.assertEqual(probe.negative(config())["tcp"], "not-attempted")
                tcp.assert_not_called()
        with patch.object(probe, "writer_dns", return_value={"dns": "addresses", "addresses": [WRITER_IP]}), \
                patch.object(probe, "open_tcp", side_effect=ConnectionRefusedError(errno.ECONNREFUSED, "")) as tcp:
            cfg = config()
            self.assertEqual(probe.negative(cfg)["tcp"], "refused")
            tcp.assert_called_once_with(cfg, WRITER_IP)

    def test_recursive_absence_error_and_authoritative_absence_are_distinct(self):
        soa = [(ZONE, probe.SOA, DNS)]
        plain = config(writer_ip="")
        direct = config(writer_ip="", authority_zone=ZONE, authority_name=DNS, authority_ip=DNS_IP)
        with patch.object(probe, "query", return_value=(3, False, [], soa)), \
                patch.object(probe, "positive", return_value=True):
            result = probe.trial(plain)
            self.assertEqual((result["dns"], result["status"]), ("nxdomain", "inconclusive"))
        with patch.object(probe, "query", side_effect=TimeoutError), patch.object(probe, "positive", return_value=True):
            self.assertEqual(probe.trial(plain)["dns"], "error")
        for code, label in ((0, "nodata-a"), (3, "nxdomain")):
            precursor = [(code, False, [], soa), (0, False, [(ZONE, probe.NS, DNS)], []),
                         (0, False, [(DNS, probe.A, DNS_IP)], [])]
            with self.subTest(code=code), patch.object(probe, "positive", return_value=True), \
                    patch.object(probe, "query", side_effect=[*precursor, (code, True, [], soa)]) as query:
                result = probe.trial(direct)
                self.assertEqual(result["status"], "authoritative-ipv4-absence")
                self.assertEqual(result["dns"], "authoritative-" + label)
                query.assert_called_with(direct, DNS_IP, WRITER, probe.A, recursive=False)
            with patch.object(probe, "query", side_effect=[*precursor, (code, False, [], soa)]):
                self.assertEqual(probe.negative(direct)["dns"], "error")

    def test_wire_parser_handles_compression_and_rejects_truncation_or_error(self):
        xid = 42
        question = probe.wire_name(WRITER) + struct.pack("!HH", probe.A, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", probe.A, 1, 60, 4) + socket.inet_aton(WRITER_IP)
        packet = struct.pack("!6H", xid, 0x8180, 1, 1, 0, 0) + question + answer
        self.assertEqual(probe.parse_response(packet, xid, WRITER, probe.A, True)[2], [(WRITER, probe.A, WRITER_IP)])
        for flags in (0x8380, 0x8182, 0x8185):
            with self.subTest(flags=flags), self.assertRaises(probe.Invalid):
                probe.parse_response(struct.pack("!6H", xid, flags, 1, 1, 0, 0) + question + answer,
                                     xid, WRITER, probe.A, True)

    def test_positive_accepts_only_exact_nonce_and_translated_public_peer(self):
        nonce = b"x" * 32
        for claimed_peer, result in ((SOURCE, True), (probe.PRIVATE["source"], False)):
            mock_socket = MagicMock()
            mock_socket.__enter__.return_value = mock_socket
            mock_socket.recv.return_value = probe.MAGIC + socket.inet_aton(claimed_peer) + nonce
            with patch.object(probe.secrets, "token_bytes", return_value=nonce), \
                    patch.object(probe, "open_tcp", return_value=mock_socket) as tcp:
                cfg = config()
                self.assertIs(probe.positive(cfg), result)
                tcp.assert_called_once_with(cfg, TARGET)
                mock_socket.sendall.assert_called_once_with(probe.MAGIC + nonce)


class GuardTests(unittest.TestCase):
    def test_exact_input_scope_and_host(self):
        full = params("full")
        gate.validate_inputs(full)
        for change in ({"writer": "www.example.com"}, {"sourceIpv4": "10.1.2.3"},
                       {"targetIpv4": SOURCE}, {"writerIpv4": "224.1.2.3"}, {"writerIpv4": TARGET},
                       {"environmentName": "unapproved"}, {"expiresAt": "2000-01-01T00:00:00Z"},
                       {"authorityIpv4": DNS_IP}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                gate.validate_inputs({**full, **change})

    def test_address_preview_rejects_out_of_scope_unresolved_or_missing(self):
        p = params("addresses")
        rows = [("group", gate.GROUP_ID)] + [("pip", gate.id_for("pip", role)) for role in gate.ROLES]
        changes = [{"resourceId": rid, "changeType": "Create", "after": {
            "id": rid, "tags": gate.tags_for(p), "location": gate.REGION,
            **({"sku": {"name": "Standard", "tier": "Regional"}, "properties":
                {"publicIPAllocationMethod": "Static", "publicIPAddressVersion": "IPv4"}} if kind == "pip" else {})
        }} for kind, rid in rows]
        success = {"status": "Succeeded", "changes": changes}
        gate.verify_preview(p, success)
        for invalid in (
            {**success, "changes": changes[1:]},
            {**success, "potentialChanges": ["unevaluated"]},
            {**success, "changes": [*changes, {**changes[0], "resourceId": gate.DB_GROUP_ID}]},
            {**success, "changes": [*changes[1:], {**changes[0], "changeType": "Unsupported"}]},
        ):
            with self.assertRaises(gate.Rejected):
                gate.verify_preview(p, invalid)

    def test_nsg_rejects_broader_ingress_and_unresolved_source(self):
        p = params("full")
        rule_set = [{"name": name, "properties": properties} for name, properties in gate.rules(p, "target").items()]
        row = {"tags": gate.tags_for(p), "location": gate.REGION, "properties": {"securityRules": rule_set}}
        gate.verify_view(p, "nsg", "target", row)
        for value in ("Internet", "52.1.2.0/24", "[reference('unresolved')]", "*"):
            rule_set[-1]["properties"]["sourceAddressPrefix"] = value
            with self.assertRaises(gate.Rejected):
                gate.verify_view(p, "nsg", "target", row)

    def test_vm_disk_type_may_be_omitted_only_in_preview(self):
        p = params("full")
        disk = {"name": gate.id_for("disk", "source").rsplit("/", 1)[1], "diskSizeGB": 32,
                "deleteOption": "Delete", "createOption": "FromImage", "osType": "Linux"}
        vm = {"location": gate.REGION, "tags": gate.tags_for(p), "properties": {
            "osProfile": {"linuxConfiguration": {"disablePasswordAuthentication": True, "provisionVMAgent": True}},
            "networkProfile": {"networkInterfaces": [{"id": gate.id_for("nic", "source")}]},
            "hardwareProfile": {"vmSize": "Standard_D2as_v5"},
            "securityProfile": {"securityType": "TrustedLaunch",
                                "uefiSettings": {"secureBootEnabled": True, "vTpmEnabled": True}},
            "storageProfile": {"osDisk": disk, "imageReference": {
                "publisher": "Canonical", "offer": "ubuntu-24_04-lts",
                "sku": "server", "version": "24.04.202611170",
            }},
        }}
        gate.verify_view(p, "vm", "source", vm, preview=True)
        with self.assertRaises(gate.Rejected):
            gate.verify_view(p, "vm", "source", vm)
        disk["managedDisk"] = {"storageAccountType": "Premium_LRS"}
        with self.assertRaises(gate.Rejected):
            gate.verify_view(p, "vm", "source", vm, preview=True)
        disk["managedDisk"]["storageAccountType"] = "StandardSSD_LRS"
        gate.verify_view(p, "vm", "source", vm)

    def test_primary_flag_may_be_omitted_only_in_preview(self):
        p = params("full")
        role = "source"
        conf = {"subnet": {"id": gate.id_for("vnet", role) + "/subnets/control"},
                "privateIPAddress": probe.PRIVATE[role], "privateIPAllocationMethod": "Static",
                "privateIPAddressVersion": "IPv4", "publicIPAddress": {"id": gate.id_for("pip", role)}}
        row = {"location": gate.REGION, "tags": gate.tags_for(p), "properties": {
            "enableIPForwarding": False, "ipConfigurations": [{"name": "primary", "properties": conf}],
        }}
        gate.verify_view(p, "nic", role, row, preview=True)
        with self.assertRaises(gate.Rejected):
            gate.verify_view(p, "nic", role, row)
        conf["primary"] = False
        with self.assertRaises(gate.Rejected):
            gate.verify_view(p, "nic", role, row, preview=True)
        conf["primary"] = True
        gate.verify_view(p, "nic", role, row)


if __name__ == "__main__":
    unittest.main()
