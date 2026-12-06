#!/usr/bin/env python3
"""Verify an offline P3 app release request without modifying its target."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


ENVIRONMENTS = ("dev", "staging", "production")
MAX_BYTES = 64 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REVISION = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
IMAGE = re.compile(r"[a-z0-9]{5,50}\.azurecr\.io/(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+(?:[._-][a-z0-9]+)*")


class GateError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise GateError(reason)


def check_fields(value, names, reason):
    require(type(value) is dict and value.keys() == set(names.split()), reason)


def matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def fingerprint(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def verify(plan, evidence):
    check_fields(plan, "sourceCommit imageRepository candidateDigest knownGoodDigest expandSha256 targets",
                 "invalid release plan fields")
    candidate, known_good = plan["candidateDigest"], plan["knownGoodDigest"]
    require(matches(COMMIT, plan["sourceCommit"]) and matches(IMAGE, plan["imageRepository"])
            and len(plan["imageRepository"]) <= 255 and matches(DIGEST, candidate)
            and matches(DIGEST, known_good) and candidate != known_good
            and matches(SHA256, plan["expandSha256"]), "invalid immutable release identifiers")
    targets = plan["targets"]
    check_fields(targets, " ".join(ENVIRONMENTS), "invalid release target set")
    require(all(matches(SHA256, target) for target in targets.values()) and len(set(targets.values())) == len(targets),
            "release targets must be distinct and immutable")

    check_fields(evidence, "request approval", "invalid release evidence fields")
    request, approval = evidence["request"], evidence["approval"]
    check_fields(request, "planSha256 action environment targetSha256 desiredDigest observedDigest observedRevision "
                 "observedExpandSha256 candidateCompatible knownGoodCompatible backfill workerFence previousStages",
                 "invalid release request fields")
    check_fields(approval, "decision requestSha256", "invalid approval fields")
    require(request["planSha256"] == fingerprint(plan), "request does not match the release plan")
    require(approval["decision"] == "approved" and approval["requestSha256"] == fingerprint(request),
            "approval does not match the exact request")

    action, environment = request["action"], request["environment"]
    require(action in ("promote", "rollback") and environment in ENVIRONMENTS, "invalid action or target")
    require(request["targetSha256"] == targets[environment], "request is not for the planned environment target")
    expected_current, desired = (known_good, candidate) if action == "promote" else (candidate, known_good)
    require((request["observedDigest"], request["desiredDigest"]) == (expected_current, desired)
            and matches(REVISION, request["observedRevision"]), "unexpected current or requested revision")
    require(request["observedExpandSha256"] == plan["expandSha256"]
            and request["knownGoodCompatible"] is True, "expanded schema is not verified for rollback")
    require(request["backfill"] in ("verified", "failed", "incomplete")
            and type(request["candidateCompatible"]) is bool, "invalid compatibility evidence")
    require(request["workerFence"] == "verified", "outbound workers are not fenced")
    if action == "promote":
        require(request["backfill"] == "verified" and request["candidateCompatible"],
                "candidate or backfill is not verified")

    preceding = ENVIRONMENTS[:ENVIRONMENTS.index(environment)]
    receipts = request["previousStages"]
    require(type(receipts) is list and len(receipts) == len(preceding), "missing or extra prior stage receipts")
    for stage, receipt in zip(preceding, receipts):
        check_fields(receipt, "environment targetSha256 planSha256 observedDigest result", "invalid prior stage fields")
        require(receipt == {"environment": stage, "planSha256": request["planSha256"],
                            "targetSha256": targets[stage], "observedDigest": candidate, "result": "verified"},
                "prior stage did not verify this release digest in order")
    return {
        "action": action,
        "environment": environment,
        "targetSha256": targets[environment],
        "requestedImage": f"{plan['imageRepository']}@{desired}",
        "expectedRevision": request["observedRevision"],
        "expectedCurrentDigest": expected_current,
    }


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def read(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "input exceeds the lab size limit")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args(argv)
    try:
        result = verify(read(args.plan), read(args.evidence))
    except GateError as exc:
        print(f"P3 release blocked: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("P3 release blocked: input could not be read as JSON", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
