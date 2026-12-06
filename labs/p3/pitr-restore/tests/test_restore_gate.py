import importlib.util
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "check_restore", Path(__file__).resolve().parents[1] / "infra" / "check-restore.py"
)
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


class RestoreGateTests(unittest.TestCase):
    def setUp(self):
        source = "azhdp3ha123456789abcd"
        expiry = "2026-11-28T11:40:00Z"
        principal = "11111111-2222-3333-4444-555555555555"
        ident = (f"{gate.SCOPE}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/"
                 f"id-{gate.LAB}-bootstrap")
        self.now = datetime(2026, 11, 28, 8, 0, tzinfo=timezone.utc)
        self.env = {
            "AZURE_ENV_NAME": "edi-horizondb-p3-pitr-restore",
            "AZURE_SUBSCRIPTION_ID": gate.SUBSCRIPTION,
            "AZURE_LOCATION": "japaneast",
            "AZURE_P3_PITR_SOURCE_CLUSTER_NAME": source,
            "AZURE_LAB_EXPIRES_AT": expiry,
            "AZURE_P3_PITR_POINT_UTC": "2026-11-28T07:55:00Z",
            "AZURE_P3_HA_PITR_BOOTSTRAP_PRINCIPAL_ID": principal,
        }
        self.state = {
            gate.SCOPE: {
                "id": gate.SCOPE, "location": "japaneast",
                "tags": {"azd-env-name": gate.LAB, "purpose": "p3-ha-pitr-source-lab",
                         "expiresAt": expiry},
            },
            ident: {"id": ident, "properties": {"principalId": principal}},
            gate.CLUSTERS: {"value": [{
                "id": f"{gate.CLUSTERS}/{source}", "location": "japaneast",
                "properties": {
                    "provisioningState": "Succeeded",
                    "network": {"publicAccess": "Disabled"},
                    "postgreSqlVersion": "17",
                    "backup": {"earliestRestorePointUtc": "2026-11-28T07:54:59.9999999+00:00"},
                },
            }]},
        }

    def verify(self):
        gate.verify(self.env, self.now, lambda path, _version: self.state[path])

    def test_exact_restore_window_boundary(self):
        self.verify()
        self.env["AZURE_P3_PITR_POINT_UTC"] = "2026-11-28T07:55:01Z"
        with self.assertRaisesRegex(gate.GateError, "at least five minutes"):
            self.verify()

    def test_outside_provider_window(self):
        self.env["AZURE_P3_PITR_POINT_UTC"] = "2026-11-28T07:54:59Z"
        with self.assertRaisesRegex(gate.GateError, "pre-dates"):
            self.verify()

    def test_fractional_provider_boundary_cannot_round_down(self):
        backup = self.state[gate.CLUSTERS]["value"][0]["properties"]["backup"]
        backup["earliestRestorePointUtc"] = "2026-11-28T07:55:00.0000000Z"
        self.verify()
        backup["earliestRestorePointUtc"] = "2026-11-28T07:55:00.0000001Z"
        with self.assertRaisesRegex(gate.GateError, "pre-dates"):
            self.verify()

    def test_existing_target_blocks_another_restore(self):
        result = self.state[gate.CLUSTERS]
        result["value"].append(deepcopy(result["value"][0]))
        with self.assertRaisesRegex(gate.GateError, "no existing restore target"):
            self.verify()

    def test_identity_and_source_must_both_match(self):
        with self.subTest("different identity"):
            self.env["AZURE_P3_HA_PITR_BOOTSTRAP_PRINCIPAL_ID"] = (
                "55555555-5555-4444-3333-222222222222"
            )
            with self.assertRaisesRegex(gate.GateError, "identity mismatch"):
                self.verify()
        self.setUp()
        with self.subTest("public source"):
            props = self.state[gate.CLUSTERS]["value"][0]["properties"]
            props["network"]["publicAccess"] = "Enabled"
            with self.assertRaisesRegex(gate.GateError, "expected private cluster"):
                self.verify()

    def test_wrong_subscription_is_rejected_without_arm_calls(self):
        self.env["AZURE_SUBSCRIPTION_ID"] = "55555555-5555-4444-3333-222222222222"
        with self.assertRaisesRegex(gate.GateError, "unexpected environment"):
            gate.verify(self.env, self.now, lambda *_: self.fail("unexpected ARM read"))
