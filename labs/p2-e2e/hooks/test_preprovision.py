import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import subprocess
import unittest
from unittest.mock import patch
from uuid import UUID

import preprovision as hook


NOW = datetime(2026, 11, 27, 13, tzinfo=timezone.utc)
LEGACY = "privatelink.servicebus.windows.net"
PARTITIONED = "privatelink.servicebus.azure.net"
ED25519 = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + bytes(range(32))).decode()


class PreprovisionTest(unittest.TestCase):
    def setUp(self):
        self.env = {
            "EDI_DEPLOYMENT_PROFILE": "production-like",
            "AZURE_ENV_NAME": hook.ENVIRONMENT,
            "AZURE_LOCATION": hook.LOCATION,
            "AZURE_SUBSCRIPTION_ID": hook.SUBSCRIPTION,
            "AZURE_P2_E2E_STAGE": "foundation",
            "AZURE_P2_E2E_OWNER": "synthetic lab owner",
            "AZURE_P2_E2E_EXPIRES_AT": "2026-11-27T17:00:00Z",
        }
        self.group_args = ("--subscription", hook.SUBSCRIPTION, "--resource-group", hook.GROUP)
        self.account_show = ("account", "show", "--query", "id")
        self.group_exists = ("group", "exists", *self.group_args)
        self.group_show = ("group", "show", *self.group_args)
        self.identity_list = ("identity", "list", *self.group_args)
        self.bus_show = self.bus_command("")
        self.bus_rules = self.bus_command("/networkRuleSets/default")
        self.bus_link = self.bus_command("/privateLinkResources")
        self.responses = {self.account_show: hook.SUBSCRIPTION, self.group_exists: False}
        self.calls = []
        run = patch.object(hook.subprocess, "run", side_effect=self.run_az)
        run.start()
        self.addCleanup(run.stop)

    def bus_command(self, child):
        return ("rest", "--method", "get", "--subscription", hook.SUBSCRIPTION, "--url",
                f"https://management.azure.com{hook.BUS_ID}{child}?api-version=2024-01-01")

    def run_az(self, argv, **kwargs):
        self.assertEqual(argv[0], "az")
        self.assertEqual(argv[-3:], ["--only-show-errors", "--output", "json"])
        self.assertTrue(kwargs["check"])
        args = tuple(argv[1:-3])
        self.calls.append(args)
        response = self.responses[args]
        if isinstance(response, Exception):
            raise response
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(response))

    def use_existing_group(self):
        self.responses[self.group_exists] = True
        self.responses[self.group_show] = {
            "id": hook.GROUP_ID,
            "name": hook.GROUP,
            "location": hook.LOCATION,
            "tags": {
                "azd-env-name": hook.ENVIRONMENT,
                "workload": "edi-horizondb",
                "purpose": "p2-e2e-data-plane-lab",
                "owner": self.env["AZURE_P2_E2E_OWNER"],
                "expiresAt": self.env["AZURE_P2_E2E_EXPIRES_AT"],
            },
        }

    def use_full(self, zones=(LEGACY,)):
        self.use_existing_group()
        identities = [
            {
                "name": name,
                "id": f"{hook.GROUP_ID}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}",
                "location": hook.LOCATION,
                "principalId": str(UUID(int=index + 1)),
                "clientId": str(UUID(int=index + 101)),
            }
            for index, name in enumerate(sorted(hook.IDENTITIES))
        ]
        bootstrap = next(identity["principalId"] for identity in identities if identity["name"] == hook.BOOTSTRAP)
        self.env.update(
            AZURE_P2_E2E_STAGE="full",
            AZURE_P2_E2E_BOOTSTRAP_PRINCIPAL_ID=bootstrap,
            AZURE_P2_E2E_SSH_PUBLIC_KEY=ED25519,
            AZURE_P2_E2E_BUS_ZONES=json.dumps(zones),
        )
        self.responses[self.identity_list] = identities
        self.responses[self.bus_show] = {
            "id": hook.BUS_ID,
            "location": hook.LOCATION,
            "sku": {"name": "Premium", "tier": "Premium", "capacity": 1},
            "properties": {
                "premiumMessagingPartitions": 1,
                "publicNetworkAccess": "Disabled",
                "disableLocalAuth": True,
                "minimumTlsVersion": "1.2",
            },
        }
        self.responses[self.bus_rules] = {
            "id": hook.BUS_ID + "/networkRuleSets/default",
            "properties": {
                "publicNetworkAccess": "Disabled",
                "defaultAction": "Allow",
                "trustedServiceAccessEnabled": False,
                "ipRules": [],
                "virtualNetworkRules": [],
            },
        }
        self.responses[self.bus_link] = {
            "value": [{"properties": {"groupId": "namespace", "requiredZoneNames": list(reversed(zones))}}],
        }

    def check(self):
        hook.check(self.env, lambda: NOW)

    def test_foundation_preview_accepts_absent_group(self):
        self.check()
        self.assertEqual(self.calls, [self.account_show, self.group_exists])

    def test_managed_stages_require_opt_in_before_cli(self):
        del self.env["EDI_DEPLOYMENT_PROFILE"]
        for stage in ("foundation", "full"):
            for profile in ({}, {"EDI_DEPLOYMENT_PROFILE": "development-test"}, {"EDI_DEPLOYMENT_PROFILE": ""}):
                with self.subTest(stage=stage, profile=profile), self.assertRaisesRegex(hook.GuardError, "EDI_DEPLOYMENT_PROFILE"):
                    hook.check(self.env | profile | {"AZURE_P2_E2E_STAGE": stage}, lambda: NOW)
        self.assertEqual(self.calls, [])

    def test_local_scope_and_deadline_rejected_before_cli(self):
        for variable, value in (
            ("AZURE_ENV_NAME", "edi-horizondb-p2-sql"),
            ("AZURE_LOCATION", "japanwest"),
            ("AZURE_SUBSCRIPTION_ID", "00000000-0000-0000-0000-000000000001"),
            ("AZURE_RESOURCE_GROUP", "rg-edi-horizondb-p2-messaging"),
            ("AZURE_P2_E2E_OWNER", " "),
            ("AZURE_P2_E2E_EXPIRES_AT", "2026-11-27T17:00:01Z"),
            ("AZURE_P2_E2E_EXPIRES_AT", "2026-11-27T13:00:00Z"),
        ):
            with self.subTest(variable=variable, value=value), patch.dict(self.env, {variable: value}):
                with self.assertRaises(hook.GuardError):
                    self.check()
        self.assertEqual(self.calls, [])

    def test_mismatched_current_subscription_or_uncertain_group_fails(self):
        self.responses[self.account_show] = str(UUID(int=999))
        with self.assertRaisesRegex(hook.GuardError, "current Azure CLI subscription"):
            self.check()
        self.assertEqual(self.calls, [self.account_show])
        self.responses[self.account_show] = hook.SUBSCRIPTION
        for value in (None, "false", subprocess.CalledProcessError(1, ["az", "group", "exists"])):
            with self.subTest(value=value):
                self.responses[self.group_exists] = value
                with self.assertRaises(hook.GuardError):
                    self.check()

    def test_existing_group_binds_location_scope_and_tags(self):
        self.use_existing_group()
        self.check()
        for key in ("id", "location", "tags"):
            with self.subTest(key=key):
                with patch.dict(self.responses[self.group_show], {key: "drift"}):
                    with self.assertRaisesRegex(hook.GuardError, "lab resource group"):
                        self.check()
        with patch.dict(self.env, {"AZURE_P2_E2E_EXPIRES_AT": "2026-11-27T16:00:00Z"}):
            with self.assertRaisesRegex(hook.GuardError, "lab resource group"):
                self.check()

    def test_full_requires_group_and_all_bound_inputs(self):
        self.use_full()
        self.responses[self.group_exists] = False
        with self.assertRaisesRegex(hook.GuardError, "existing lab group"):
            self.check()
        self.responses[self.group_exists] = True
        for variable, value in (
            ("AZURE_P2_E2E_SSH_PUBLIC_KEY", ""),
            ("AZURE_P2_E2E_SSH_PUBLIC_KEY", "ssh-rsa " + ED25519.split()[1]),
            ("AZURE_P2_E2E_BOOTSTRAP_PRINCIPAL_ID", str(UUID(int=0))),
            ("AZURE_P2_E2E_BUS_ZONES", "[]"),
            ("AZURE_P2_E2E_BUS_ZONES", json.dumps([LEGACY, LEGACY])),
            ("AZURE_P2_E2E_BUS_ZONES", json.dumps(["unapproved.example"])),
        ):
            with self.subTest(variable=variable, value=value), patch.dict(self.env, {variable: value}):
                with self.assertRaises(hook.GuardError):
                    self.check()

    def test_full_binds_eleven_identities_and_zone_set_order_independently(self):
        self.use_full((LEGACY, PARTITIONED))
        self.check()
        self.assertEqual(self.calls, [self.account_show, self.group_exists, self.group_show,
                                      self.identity_list, self.bus_show, self.bus_rules, self.bus_link])
        with patch.dict(self.env, {"AZURE_P2_E2E_BOOTSTRAP_PRINCIPAL_ID": str(UUID(int=999))}):
            with self.assertRaisesRegex(hook.GuardError, "bootstrap object ID does not match ARM"):
                self.check()
        with patch.dict(self.env, {"AZURE_P2_E2E_BUS_ZONES": json.dumps([LEGACY])}):
            with self.assertRaisesRegex(hook.GuardError, "DNS zones do not match ARM"):
                self.check()
        self.responses[self.identity_list].pop()
        with self.assertRaisesRegex(hook.GuardError, "unexpected foundation identities"):
            self.check()

    def test_full_refuses_a_drifted_foundation_bus(self):
        self.use_full()
        for command, key, value in (
            (self.bus_show, "disableLocalAuth", False),
            (self.bus_rules, "publicNetworkAccess", "Enabled"),
            (self.bus_rules, "trustedServiceAccessEnabled", True),
        ):
            with self.subTest(key=key):
                drift = deepcopy(self.responses[command])
                drift["properties"][key] = value
                with patch.dict(self.responses, {command: drift}):
                    with self.assertRaisesRegex(hook.GuardError, "has drifted|have drifted"):
                        self.check()

    def test_foundation_checks_supplied_evidence_when_available(self):
        self.use_full()
        self.env["AZURE_P2_E2E_STAGE"] = "foundation"
        self.check()
        self.assertIn(self.bus_link, self.calls)
        self.responses[self.group_exists] = False
        with self.assertRaisesRegex(hook.GuardError, "existing lab group"):
            self.check()

    def test_deadline_is_checked_again_after_arm(self):
        self.use_full()
        times = iter((NOW, NOW + timedelta(hours=4)))
        with self.assertRaisesRegex(hook.GuardError, "expired while checking ARM"):
            hook.check(self.env, lambda: next(times))
