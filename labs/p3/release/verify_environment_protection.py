#!/usr/bin/env python3
"""Compare offline GitHub environment settings with independently approved P3 pins."""

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote

from verify_attestations import IntakeError, hash_hex, read_local
from verify_release import GateError, MAX_BYTES, SHA256, check_fields, matches, require, unique_fields


REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")


def positive_id(value):
    return type(value) is int and 0 < value < 2**63


def reject_constant(_value):
    raise GateError("invalid JSON numeric constant")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields, parse_constant=reject_constant)


def reviewer_set(rows, *, readback):
    reason = "invalid readback reviewers" if readback else "invalid approved reviewers"
    require(type(rows) is list and 1 <= len(rows) <= 6, reason)
    identities = set()
    for row in rows:
        require(type(row) is dict and row.get("type") in ("User", "Team"), reason)
        if readback:
            identity = row.get("reviewer")
            require(type(identity) is dict, reason)
        else:
            check_fields(row, "type id", reason)
            identity = row
        reviewer_id = identity.get("id")
        require(positive_id(reviewer_id), reason)
        key = (row["type"], reviewer_id)
        require(key not in identities, reason)
        identities.add(key)
    return identities


def verify(args, *, repository_owner_id=None):
    raw_pins = read_local(args.approved_protection, MAX_BYTES, "approved protection")
    require(matches(SHA256, args.approved_protection_sha256)
            and hash_hex(raw_pins) == args.approved_protection_sha256, "approved protection hash differs")
    pins = decode(raw_pins)
    check_fields(pins, "repository repositoryId environment environmentId reviewers branchPolicyMode adminBypassReadback",
                 "invalid approved protection fields")
    repository, environment = pins["repository"], pins["environment"]
    require(matches(REPOSITORY, repository) and repository.split("/")[1] not in (".", "..")
            and positive_id(pins["repositoryId"]), "invalid approved repository")
    require(type(environment) is str and 0 < len(environment) <= 255 and environment.isprintable()
            and environment == environment.strip() and environment not in (".", "..")
            and positive_id(pins["environmentId"]), "invalid approved environment")
    expected_reviewers = reviewer_set(pins["reviewers"], readback=False)
    branch_mode = pins["branchPolicyMode"]
    require(branch_mode in (None, "protected-branches", "selected-refs"), "invalid approved branch policy mode")
    admin = pins["adminBypassReadback"]
    check_fields(admin, "canAdminsBypass environmentSha256", "invalid administrator bypass readback")
    environment_sha = admin["environmentSha256"]
    require(admin["canAdminsBypass"] is False and matches(SHA256, environment_sha),
            "administrator bypass must be independently read back as disabled")

    repo_url = f"https://api.github.com/repos/{repository}"
    repo = decode(read_local(args.repository_readback, MAX_BYTES, "repository readback"))
    require(type(repo) is dict and repo.get("full_name") == repository and repo.get("url") == repo_url
            and positive_id(repo.get("id")) and repo["id"] == pins["repositoryId"],
            "repository readback differs from approved identity")
    if repository_owner_id is not None:
        owner = repo.get("owner")
        require(type(owner) is dict and owner.get("login") == repository.split("/")[0]
                and positive_id(owner.get("id")) and owner["id"] == repository_owner_id,
                "repository owner readback differs from approved identity")

    raw_environment = read_local(args.environment_readback, MAX_BYTES, "environment readback")
    require(hash_hex(raw_environment) == environment_sha,
            "environment bytes differ from the administrator bypass review")
    env = decode(raw_environment)
    env_url = f"{repo_url}/environments/{quote(environment, safe='')}"
    require(type(env) is dict and env.get("name") == environment and env.get("url") == env_url
            and positive_id(env.get("id")) and env["id"] == pins["environmentId"],
            "environment readback differs from approved identity")
    # The documented GET response does not establish this setting on its own.
    require("can_admins_bypass" not in env or env["can_admins_bypass"] is False,
            "environment reports conflicting administrator bypass")

    rules = env.get("protection_rules")
    require(type(rules) is list and all(type(rule) is dict and type(rule.get("type")) is str
                                       and rule["type"] for rule in rules), "invalid protection rules")
    required = [rule for rule in rules if rule["type"] == "required_reviewers"]
    require(len(required) == 1, "expected exactly one required_reviewers rule")
    require(required[0].get("prevent_self_review") is True, "prevent_self_review must be enabled")
    require(reviewer_set(required[0].get("reviewers"), readback=True) == expected_reviewers,
            "required reviewers differ from approved identities")

    if branch_mode is not None:
        policy = env.get("deployment_branch_policy")
        protected = branch_mode == "protected-branches"
        require(type(policy) is dict and policy.get("protected_branches") is protected
                and policy.get("custom_branch_policies") is (not protected),
                "deployment branch policy mode differs from approved mode")
    return {
        "result": "environment-protection-readback-matches", "repository": repository,
        "repositoryId": pins["repositoryId"], "environment": environment, "environmentId": pins["environmentId"],
        "branchPolicyMode": branch_mode, "environmentSha256": environment_sha,
        "approvedProtectionSha256": args.approved_protection_sha256,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("repository_readback", "environment_readback", "approved_protection"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--approved-protection-sha256", required=True)
    try:
        result = verify(parser.parse_args(argv))
    except (GateError, IntakeError) as exc:
        print(f"P3 environment readback blocked: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("P3 environment readback blocked: local input could not be processed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
