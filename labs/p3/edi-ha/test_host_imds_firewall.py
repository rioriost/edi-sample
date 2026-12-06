import copy
import json
import subprocess
import unittest
from unittest.mock import patch

import host_imds_firewall as guard


_META = {"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak", "json_schema_version": 1}}
_TABLE = {"family": "inet", "name": "edi_held_imds", "handle": 1}
_CHAIN = {"family": "inet", "table": "edi_held_imds", "name": "output", "handle": 2,
          "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}
_RULE = {"family": "inet", "table": "edi_held_imds", "chain": "output"}
_IP = {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                 "right": "169.254.169.254"}}
_UID = {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 0}}
_RULES = [
    {"table": _TABLE},
    {"chain": _CHAIN},
    {"rule": {**_RULE, "handle": 3, "expr": [_IP, _UID, {"return": None}]}},
    {"rule": {**_RULE, "handle": 4, "expr": [_IP, {"drop": None}]}},
]


def _readback(*entries):
    return json.dumps({"nftables": [_META, *entries]})


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(guard.sys, "platform", "linux"))
        self.uid = self.enterContext(patch.object(guard.os, "getresuid", create=True, return_value=(0, 0, 0)))
        self.run_nft = self.enterContext(patch.object(guard.subprocess, "run"))
        self.rules = copy.deepcopy(_RULES)
        self.tables = [{"table": {"family": "inet", "name": "unrelated", "handle": 9}}]
        self.run_nft.side_effect = self.nft

    def nft(self, argv, **kwargs):
        self.assertEqual(argv[0], "/usr/sbin/nft")
        self.assertEqual(kwargs["cwd"], "/")
        self.assertTrue(kwargs["check"])
        self.assertGreater(kwargs["timeout"], 0)
        if argv[1:] == ["--file", "-"]:
            self.assertNotIn("flush", kwargs["input"])
            self.assertNotIn("delete", kwargs["input"])
            self.assertTrue(kwargs["input"].startswith("create table inet edi_held_imds\n"))
            self.tables.append(self.rules[0])
            return subprocess.CompletedProcess(argv, 0, "")
        if argv[1:] == ["--json", "--numeric", "list", "tables", "inet"]:
            return subprocess.CompletedProcess(argv, 0, _readback(*self.tables))
        self.assertEqual(argv[1:], ["--json", "--numeric", "list", "table", "inet", "edi_held_imds"])
        if self.rules[0] not in self.tables:
            raise subprocess.CalledProcessError(1, argv, stderr="No such file or directory")
        return subprocess.CompletedProcess(argv, 0, _readback(*self.rules))

    def test_create_once_then_read_back_without_touching_unrelated_rules(self):
        guard.check_firewall(install=True)
        self.assertEqual(len(self.tables), 2)
        guard.check_firewall(install=True)
        guard.check_firewall()
        self.assertEqual(sum(call.args[0][1] == "--file" for call in self.run_nft.call_args_list), 1)

    def test_missing_table_does_not_trigger_install_in_verify_mode(self):
        with self.assertRaisesRegex(guard.FirewallError, "nft command failed"):
            guard.check_firewall()
        self.run_nft.assert_called_once()

    def test_existing_drift_cannot_be_replaced(self):
        self.tables.append(self.rules[0])
        for drift in (
            self.rules[:2] + [self.rules[3], self.rules[2]],
            self.rules[:3],
            self.rules + [{"rule": {**_RULE, "expr": [{"accept": None}]}}],
            self.rules[:1] + [{"chain": {**_CHAIN, "prio": -150}}] + self.rules[2:],
            [{"table": {**_TABLE, "flags": ["dormant"]}}, *self.rules[1:]],
        ):
            with self.subTest(drift=drift):
                self.run_nft.reset_mock()
                self.run_nft.side_effect = [
                    subprocess.CompletedProcess([], 0, _readback(*self.tables)),
                    subprocess.CompletedProcess([], 0, _readback(*drift)),
                ]
                with self.assertRaisesRegex(guard.FirewallError, "does not match"):
                    guard.check_firewall(install=True)
                self.assertEqual([call.args[0][1] for call in self.run_nft.call_args_list], ["--json", "--json"])

    def test_invalid_inventory_or_failed_atomic_create_has_no_fallback(self):
        for output in ("", '{"nftables":[]}', _readback({"table": {"name": "unknown"}}),
                       _readback(*self.tables, *self.tables)):
            with self.subTest(output=output):
                self.run_nft.reset_mock()
                self.run_nft.side_effect = [subprocess.CompletedProcess([], 0, output)]
                with self.assertRaisesRegex(guard.FirewallError, "invalid nft"):
                    guard.check_firewall(install=True)
                self.run_nft.assert_called_once()
        self.run_nft.reset_mock()
        self.run_nft.side_effect = [subprocess.CompletedProcess([], 0, _readback()),
                                    subprocess.TimeoutExpired("/usr/sbin/nft", 5)]
        with self.assertRaisesRegex(guard.FirewallError, "nft command failed"):
            guard.check_firewall(install=True)
        self.assertEqual(self.run_nft.call_count, 2)

    def test_non_root_cannot_read_or_change_rules(self):
        self.uid.return_value = (1000, 0, 0)
        with self.assertRaisesRegex(guard.FirewallError, "requires Linux"):
            guard.check_firewall(install=True)
        self.run_nft.assert_not_called()


if __name__ == "__main__":
    unittest.main()
