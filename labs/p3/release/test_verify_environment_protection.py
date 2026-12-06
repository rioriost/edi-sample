import copy
import hashlib
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import verify_environment_protection as protection
from verify_attestations import private_workspace


class EnvironmentProtectionTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(private_workspace())
        repo_url = "https://api.github.com/repos/p3-fixture/Release"
        self.repository = {"full_name": "p3-fixture/Release", "id": 101, "url": repo_url}
        self.rule = {
            "id": 303, "node_id": "fixture-rule", "type": "required_reviewers", "prevent_self_review": True,
            "reviewers": [
                {"type": "User", "reviewer": {"id": 404, "login": "fixture-user"}},
                {"type": "Team", "reviewer": {"id": 404, "slug": "fixture-team"}},
            ],
        }
        self.environment = {
            "id": 202, "node_id": "fixture-environment", "name": "P3/Production",
            "url": repo_url + "/environments/P3%2FProduction",
            "protection_rules": [{"id": 304, "type": "wait_timer", "wait_timer": 5}, self.rule],
            "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
        }
        self.pins = {
            "repository": "p3-fixture/Release", "repositoryId": 101, "environment": "P3/Production",
            "environmentId": 202, "reviewers": [{"type": "Team", "id": 404}, {"type": "User", "id": 404}],
            "branchPolicyMode": "selected-refs", "adminBypassReadback": {"canAdminsBypass": False},
        }

    def inputs(self, repository=None, environment=None, pins=None):
        repo_path, env_path, pins_path = (self.directory / name
                                         for name in ("repository.json", "environment.json", "approved.json"))
        raw_environment = json.dumps(self.environment if environment is None else environment).encode("utf-8")
        approved = copy.deepcopy(self.pins if pins is None else pins)
        if "adminBypassReadback" in approved:
            approved["adminBypassReadback"]["environmentSha256"] = hashlib.sha256(raw_environment).hexdigest()
        raw_pins = json.dumps(approved).encode("utf-8")
        repo_path.write_text(json.dumps(self.repository if repository is None else repository), encoding="utf-8")
        env_path.write_bytes(raw_environment)
        pins_path.write_bytes(raw_pins)
        return [str(repo_path), str(env_path), str(pins_path),
                "--approved-protection-sha256", hashlib.sha256(raw_pins).hexdigest()]

    def assert_blocked(self, argv, reason):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = protection.main(argv)
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertIn(reason, err.getvalue())

    def test_documented_rest_projection_and_independent_bypass_readback_match(self):
        script = Path(protection.__file__)
        argv = self.inputs()
        run = subprocess.run([sys.executable, "-EsB", str(script), *argv], capture_output=True, text=True, timeout=5)
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        result = json.loads(run.stdout)
        self.assertEqual(result["result"], "environment-protection-readback-matches")
        self.assertEqual((result["repositoryId"], result["environment"]), (101, "P3/Production"))
        self.assertEqual(result["approvedProtectionSha256"], argv[-1])

    def test_blocks_mismatched_repository_and_environment_even_in_hash_pinned_settings(self):
        for field, value in (("id", 102), ("full_name", "p3-fixture/release")):
            with self.subTest(repository_field=field):
                self.assert_blocked(self.inputs(repository=self.repository | {field: value}), "repository readback differs")
        for field, value in (("id", 202.0), ("name", "p3/production"),
                             ("url", self.environment["url"].replace("/Release/", "/Other/"))):
            with self.subTest(environment_field=field):
                self.assert_blocked(self.inputs(environment=self.environment | {field: value}), "environment readback differs")

    def test_requires_one_rule_with_literal_self_review_prevention_and_exact_typed_reviewer_set(self):
        user, team = self.rule["reviewers"]
        missing_prevention = {key: value for key, value in self.rule.items() if key != "prevent_self_review"}
        for rules, reason in (
            ([], "exactly one required_reviewers"),
            ([self.rule, self.rule], "exactly one required_reviewers"),
            ([missing_prevention], "prevent_self_review"),
            ([self.rule | {"prevent_self_review": 1}], "prevent_self_review"),
            ([self.rule | {"reviewers": [user, user, team]}], "invalid readback reviewers"),
            ([self.rule | {"reviewers": [user, team | {"reviewer": {"id": 505}}]}], "required reviewers differ"),
            ([self.rule | {"reviewers": [user, team, {"type": "User", "reviewer": {"id": 505}}]}],
             "required reviewers differ"),
        ):
            with self.subTest(rules=rules):
                self.assert_blocked(self.inputs(environment=self.environment | {"protection_rules": rules}), reason)

    def test_requires_independent_disabled_bypass_readback_and_rejects_conflicting_rest_field(self):
        without_admin = {key: value for key, value in self.pins.items() if key != "adminBypassReadback"}
        self.assert_blocked(self.inputs(environment=self.environment | {"can_admins_bypass": False}, pins=without_admin),
                            "invalid approved protection fields")
        for value in (True, None, 0):
            with self.subTest(can_admins_bypass=value):
                pins = self.pins | {"adminBypassReadback": {"canAdminsBypass": value}}
                self.assert_blocked(self.inputs(pins=pins), "must be independently read back as disabled")
        self.assert_blocked(self.inputs(environment=self.environment | {"can_admins_bypass": True}),
                            "conflicting administrator bypass")

    def test_bypass_review_cannot_be_reused_with_different_environment_bytes_or_modified_pins(self):
        for index, reason in ((1, "environment bytes differ"), (2, "approved protection hash differs")):
            with self.subTest(file=index):
                argv = self.inputs()
                path = Path(argv[index])
                path.write_bytes(path.read_bytes() + b"\n")
                self.assert_blocked(argv, reason)

    def test_pinned_branch_mode_requires_documented_boolean_pair(self):
        for policy in (None, {"protected_branches": True, "custom_branch_policies": False},
                       {"protected_branches": False}, {"protected_branches": False, "custom_branch_policies": 1}):
            with self.subTest(policy=policy):
                self.assert_blocked(self.inputs(environment=self.environment | {"deployment_branch_policy": policy}),
                                    "branch policy mode differs")

    def test_rejects_ambiguous_json_even_when_last_identity_would_match(self):
        argv = self.inputs()
        path = Path(argv[0])
        path.write_bytes(b'{"id":999,' + path.read_bytes()[1:])
        self.assert_blocked(argv, "duplicate JSON field")


if __name__ == "__main__":
    unittest.main()
