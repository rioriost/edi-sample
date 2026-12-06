#!/usr/bin/env python3
"""Verify an offline P3 release preview and the selected image's attestations."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

import verify_attestations as intake
import verify_release as release


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=release.unique_fields)


def verify(args):
    raw = intake.read_local(args.approved_pins, release.MAX_BYTES, "approved pins")
    release.require(release.matches(release.SHA256, args.approved_pins_sha256)
                    and intake.hash_hex(raw) == args.approved_pins_sha256, "approved pins hash differs")
    pins = decode(raw)
    release.check_fields(pins, "planSha256 requestSha256 repository repositoryId workflow releaseRef releaseCommit "
                         "trustedRootSha256", "invalid approved pins fields")
    release.require(all(type(value) is str for value in pins.values()), "invalid approved pin values")

    plan = decode(intake.read_local(args.plan, release.MAX_BYTES, "release plan"))
    evidence = decode(intake.read_local(args.evidence, release.MAX_BYTES, "release evidence"))
    proposal = release.verify(plan, evidence)
    request = evidence["request"]
    release.require((pins["planSha256"], pins["requestSha256"])
                    == (request["planSha256"], evidence["approval"]["requestSha256"]),
                    "plan or request is not independently pinned")
    if proposal["action"] == "promote":
        release.require(pins["releaseCommit"] == plan["sourceCommit"], "candidate signing commit differs from plan")

    attestations = intake.verify(argparse.Namespace(
        manifest=args.manifest, image_repository=plan["imageRepository"], digest=request["desiredDigest"],
        release_commit=pins["releaseCommit"], repository=pins["repository"], repository_id=pins["repositoryId"],
        workflow=pins["workflow"], release_ref=pins["releaseRef"], root_sha256=pins["trustedRootSha256"],
        trusted_root=args.trusted_root, provenance_bundle=args.provenance_bundle, sbom_bundle=args.sbom_bundle,
    ))
    return {
        "result": "attested-release-preview", "planSha256": pins["planSha256"],
        "requestSha256": pins["requestSha256"], "approvedPinsSha256": args.approved_pins_sha256,
        "release": proposal, "attestations": attestations,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for argument in ("plan", "evidence", "approved_pins", "manifest"):
        parser.add_argument(argument, type=Path)
    parser.add_argument("--approved-pins-sha256", required=True)
    for argument in ("trusted-root", "provenance-bundle", "sbom-bundle"):
        parser.add_argument("--" + argument, required=True, type=Path)
    try:
        result = verify(parser.parse_args(argv))
    except (release.GateError, intake.IntakeError) as exc:
        print(f"P3 attested preview blocked: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print("P3 attested preview blocked: local input or verifier could not be processed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
