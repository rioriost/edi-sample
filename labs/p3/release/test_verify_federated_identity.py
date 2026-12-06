import hashlib
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import verify_federated_identity as federation
from verify_attestations import private_workspace


IDENTITY_ID = ("/subscriptions/103aa4f6-3a19-4cd7-90bb-dd567fe1a21a/resourceGroups/P3-Fixture"
               "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/P3-Release")
CREDENTIAL_ID = IDENTITY_ID + "/federatedIdentityCredentials/P3-Production"
NAME_BASED = "repo:p3-fixture/Release:environment:P3/Production%3AV1"
IMMUTABLE = "repo:p3-fixture@99/Release@101:environment:P3/Production%3AV1"


def json_bytes(data):
    return json.dumps(data).encode("utf-8")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class FederatedIdentityTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(private_workspace())
        repo_url = "https://api.github.com/repos/p3-fixture/Release"
        self.repo = {
            "id": 101, "full_name": "p3-fixture/Release", "url": repo_url,
            "owner": {"id": 99, "login": "p3-fixture"},
        }
        self.env = {
            "id": 202, "name": "P3/Production:V1", "url": repo_url + "/environments/P3%2FProduction%3AV1",
            "protection_rules": [{
                "type": "required_reviewers", "prevent_self_review": True,
                "reviewers": [{"type": "Team", "reviewer": {"id": 303}}],
            }],
            "deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False},
        }
        self.identity_guids = {
            "clientId": "53b4f61c-991d-4c69-a57a-b8d51f274a8c",
            "principalId": "7ce8c625-0be0-4914-9192-a086d73cc26d",
            "tenantId": "92228394-180e-4e51-938c-a56a16794ec0",
        }
        self.identity = {
            "id": IDENTITY_ID.lower(), "name": "p3-release", "location": "eastus",
            "type": "Microsoft.ManagedIdentity/userAssignedIdentities",
            "properties": self.identity_guids | {"isolationScope": "None"},
        }
        self.claims = {
            "issuer": "https://token.actions.githubusercontent.com", "audiences": ["api://AzureADTokenExchange"],
            "subject": NAME_BASED,
        }
        self.credential = {
            "id": CREDENTIAL_ID.lower(), "name": "P3-Production", "properties": self.claims,
            "type": "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials",
        }

    def inputs(self, *, repo=None, env=None, identity=None, inventory=None, pins=None):
        raw_repo = json_bytes(self.repo if repo is None else repo)
        raw_env = json_bytes(self.env if env is None else env)
        raw_protection = json_bytes({
            "repository": "p3-fixture/Release", "repositoryId": 101,
            "environment": "P3/Production:V1", "environmentId": 202,
            "reviewers": [{"type": "Team", "id": 303}], "branchPolicyMode": "protected-branches",
            "adminBypassReadback": {"canAdminsBypass": False, "environmentSha256": sha256(raw_env)},
        })
        raw_identity = json_bytes(self.identity if identity is None else identity)
        raw_inventory = json_bytes({"value": [self.credential]} if inventory is None else inventory)
        raw_federation = json_bytes({
            "approvedProtectionSha256": sha256(raw_protection), "repositoryOwnerId": 99,
            "subjectFormat": "name-based-default", "identityArmId": IDENTITY_ID, "credentialArmId": CREDENTIAL_ID,
            "identityReadbackSha256": sha256(raw_identity), "credentialInventorySha256": sha256(raw_inventory),
            **self.identity_guids, **(pins or {}),
        })
        argv = []
        for name, raw in zip(("repository", "environment", "protection", "identity", "inventory", "federation"),
                             (raw_repo, raw_env, raw_protection, raw_identity, raw_inventory, raw_federation)):
            path = self.directory / f"{name}.json"
            path.write_bytes(raw)
            argv.append(str(path))
        return [*argv, "--approved-federation-sha256", sha256(raw_federation)]

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = federation.main(argv)
        return code, out.getvalue(), err.getvalue()

    def assert_blocked(self, argv, reason):
        code, out, err = self.run_main(argv)
        self.assertEqual((code, out), (1, ""))
        self.assertIn(reason, err)

    def test_cli_compares_github_protection_and_azure_rest_bodies_without_changing_them(self):
        argv = self.inputs()
        paths = [Path(path) for path in argv[:6]]
        before = [path.read_bytes() for path in paths]
        run = subprocess.run([sys.executable, "-EsB", federation.__file__, *argv], capture_output=True,
                             text=True, timeout=5)
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        result = json.loads(run.stdout)
        self.assertEqual(result["result"], "federated-identity-readback-matches")
        self.assertEqual((result["subject"], result["credentialArmId"]), (NAME_BASED, CREDENTIAL_ID))
        self.assertEqual(result["protection"]["approvedProtectionSha256"], sha256(before[2]))
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_immutable_default_uses_owner_and_repository_ids_without_legacy_fallback(self):
        pins = {"subjectFormat": "immutable-default"}
        inventory = {"value": [self.credential | {"properties": self.claims | {"subject": IMMUTABLE}}]}
        code, out, err = self.run_main(self.inputs(pins=pins, inventory=inventory))
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["subject"], IMMUTABLE)
        self.assert_blocked(self.inputs(pins=pins), "subject differs")

    def test_claim_values_are_exact_and_flexible_matching_is_rejected(self):
        for change, reason in (
            ({"subject": NAME_BASED.lower()}, "subject differs"),
            ({"subject": NAME_BASED.replace("%3A", ":")}, "subject differs"),
            ({"subject": "repo:p3-fixture/Release:ref:refs/heads/main"}, "subject differs"),
            ({"issuer": self.claims["issuer"] + "/"}, "issuer must exactly match"),
            ({"audiences": ["api://azureadtokenexchange"]}, "audiences must be exactly"),
            ({"audiences": ["api://AzureADTokenExchange", "extra"]}, "audiences must be exactly"),
            ({"claimsMatchingExpression": {"languageVersion": 1, "value": "claims['sub'] matches '*'"}},
             "flexible federated credentials"),
        ):
            with self.subTest(change=change):
                self.assert_blocked(self.inputs(inventory={
                    "value": [self.credential | {"properties": self.claims | change}],
                }), reason)

    def test_matching_credential_cannot_bypass_the_pinned_github_protection_check(self):
        self.assert_blocked(self.inputs(pins={"approvedProtectionSha256": "1" * 64}),
                            "approved protection hash differs")
        self.assert_blocked(self.inputs(env=self.env | {"protection_rules": []}), "exactly one required_reviewers")
        self.assert_blocked(self.inputs(repo=self.repo | {"owner": {"login": "p3-fixture", "id": 98}}),
                            "repository owner readback differs")

    def test_changed_approval_or_readback_bytes_fail_even_if_json_is_unchanged(self):
        for position, label in ((3, "UAMI readback"), (4, "credential inventory"), (5, "approved federation")):
            with self.subTest(label=label):
                argv = self.inputs()
                path = Path(argv[position])
                path.write_bytes(path.read_bytes() + b"\n")
                self.assert_blocked(argv, f"{label} SHA-256 differs from approval")

    def test_azure_resource_and_identity_object_ids_are_bound_to_approval(self):
        other_identity = IDENTITY_ID.rsplit("/", 1)[0] + "/P3-Other"
        wrong_scope = CREDENTIAL_ID.replace(IDENTITY_ID, other_identity)
        self.assert_blocked(self.inputs(pins={"credentialArmId": wrong_scope}), "credential child of identityArmId")
        self.assert_blocked(self.inputs(identity=self.identity | {"id": other_identity}), "UAMI readback ARM id")
        replaced_identity = self.identity | {
            "properties": self.identity_guids | {"clientId": "cc78dda3-b53a-4bd0-8c81-2099c0490be0"},
        }
        self.assert_blocked(self.inputs(identity=replaced_identity), "UAMI readback clientId differs")
        self.assert_blocked(self.inputs(inventory={"value": [self.credential | {"id": wrong_scope}]}),
                            "federated credential readback ARM id")
        self.assert_blocked(self.inputs(inventory={"value": [self.credential | {"type": self.identity["type"]}]}),
                            "federated credential readback ARM id")

    def test_partial_or_multi_credential_inventory_is_not_a_complete_dedicated_identity(self):
        alternate = self.credential | {
            "id": IDENTITY_ID + "/federatedIdentityCredentials/Other",
            "name": "Other", "properties": self.claims | {"subject": "repo:p3-fixture/Other:environment:Production"},
        }
        for inventory, reason in (
            ([self.credential], "ARM List response object"),
            ({"value": [self.credential], "nextLink": "https://management.azure.com/continuation"}, "has nextLink"),
            ({"value": [self.credential], "nextLink": None}, "has nextLink"),
            ({"value": []}, "exactly one credential"),
            ({"value": [self.credential, self.credential]}, "exactly one credential"),
            ({"value": [self.credential, alternate]}, "exactly one credential"),
        ):
            with self.subTest(reason=reason, inventory=inventory):
                self.assert_blocked(self.inputs(inventory=inventory), reason)

    def test_ambiguous_inventory_bytes_are_rejected_after_hash_verification(self):
        raw = b'{"value":[],' + json_bytes({"value": [self.credential]})[1:]
        argv = self.inputs(pins={"credentialInventorySha256": sha256(raw)})
        Path(argv[4]).write_bytes(raw)
        self.assert_blocked(argv, "credential inventory: duplicate JSON field")


if __name__ == "__main__":
    unittest.main()
