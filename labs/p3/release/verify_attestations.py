#!/usr/bin/env python3
"""Verify GitHub attestations for a pinned, local P3 image manifest; never authorize release."""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path


GH_VERSION = b"2.106.0"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
PROVENANCE = "https://slsa.dev/provenance/v1"
SBOM = "https://spdx.dev/Document/v2.3"
STATEMENT = "https://in-toto.io/Statement/v1"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
MIB = 1024 * 1024
MAX_BUNDLE = 16 * MIB
VERIFY_FLAGS = {
    "--bundle", "--custom-trusted-root", "--repo", "--hostname", "--digest-alg",
    "--cert-oidc-issuer", "--cert-identity", "--source-ref", "--source-digest",
    "--signer-digest", "--predicate-type", "--format",
}


class IntakeError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise IntakeError(message)


def read_local(path, maximum, label):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), f"{label} must be a regular file")
        data = stream.read(maximum + 1)
    require(0 < len(data) <= maximum, f"{label} is empty or exceeds the size limit")
    return data


def hash_hex(data):
    return hashlib.sha256(data).hexdigest()


def validate_pins(args):
    for label, value, pattern in (
        ("repository", args.repository, r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}"),
        ("repository ID", args.repository_id, r"[1-9][0-9]{0,19}"),
        ("workflow", args.workflow, r"\.github/workflows/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ya?ml"),
        ("release ref", args.release_ref, r"refs/(?:heads|tags)/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+"),
        ("release commit", args.release_commit, r"[0-9a-f]{40}"),
        ("image repository", args.image_repository, r"[a-z0-9.-]+(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+"),
        ("image digest", args.digest, r"sha256:[0-9a-f]{64}"),
        ("trusted root SHA-256", args.root_sha256, r"[0-9a-f]{64}"),
    ):
        require(0 < len(value) <= 255 and re.fullmatch(pattern, value), f"invalid {label} pin")


def is_oci_manifest(data):
    value = json.loads(data.decode("utf-8"))
    if type(value) is not dict or type(value.get("schemaVersion")) is not int or value["schemaVersion"] != 2:
        return False
    if value.get("mediaType") == OCI_MANIFEST:
        return type(value.get("config")) is dict and type(value.get("layers")) is list
    return (value.get("mediaType") == OCI_INDEX
            and type(value.get("manifests")) is list and bool(value["manifests"]))


@contextmanager
def private_workspace():
    workspace = Path(os.path.relpath(Path(__file__).resolve().parent)) / (".attestation-intake-" + secrets.token_hex(12))
    workspace.mkdir(mode=0o700)
    try:
        yield workspace.resolve()
    finally:
        shutil.rmtree(workspace)


def run_gh(executable, command, workspace):
    # Do not inherit host, credentials, config, proxies, or update/telemetry settings.
    env = {
        "HOME": str(workspace), "GH_CONFIG_DIR": str(workspace), "GH_HOST": "github.com",
        "GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
        "GH_TELEMETRY": "false", "GH_PROMPT_DISABLED": "1", "GH_PAGER": "cat", "NO_COLOR": "1",
    }
    return subprocess.run([executable, *command], cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False)


def check_gh(executable, workspace):
    version = run_gh(executable, ["--version"], workspace)
    require(version.returncode == 0 and re.match(
        rb"gh version " + re.escape(GH_VERSION) + rb"(?: \([0-9-]+\))?(?:\r?\n|$)", version.stdout),
        f"reviewed GitHub CLI version {GH_VERSION.decode()} is required")
    help_result = run_gh(executable, ["attestation", "verify", "--help"], workspace)
    flags = set(re.findall(rb"^ +(?:-[A-Za-z], )?(--[a-z-]+)(?=[ =\[]|$)", help_result.stdout, re.MULTILINE))
    require(help_result.returncode == 0 and {flag.encode() for flag in VERIFY_FLAGS} <= flags,
            "GitHub CLI attestation verify help does not expose the required flags")


def nonempty_text(value):
    return type(value) is str and bool(value.strip())


def matches_predicate_metadata(predicate, value):
    if type(value) is not dict:
        return False
    if predicate == SBOM:
        return (value.get("spdxVersion") == "SPDX-2.3" and value.get("SPDXID") == "SPDXRef-DOCUMENT"
                and value.get("dataLicense") == "CC0-1.0" and nonempty_text(value.get("name"))
                and nonempty_text(value.get("documentNamespace")))
    if predicate == PROVENANCE:
        build = value.get("buildDefinition")
        run = value.get("runDetails")
        builder = run.get("builder") if type(run) is dict else None
        return (type(build) is dict and nonempty_text(build.get("buildType"))
                and type(builder) is dict and nonempty_text(builder.get("id")))
    return False


def matches_result(row, cert_pins, image_repository, hex_digest, predicate):
    try:
        result = row["verificationResult"]
        cert = result["signature"]["certificate"]
        statement = result["statement"]
        subjects = statement["subject"]
        timestamps = result["verifiedTimestamps"]
        return (all(cert[field] == value for field, value in cert_pins.items())
                and type(timestamps) is list and bool(timestamps)
                and statement["_type"] == STATEMENT and statement["predicateType"] == predicate
                and matches_predicate_metadata(predicate, statement["predicate"])
                and type(subjects) is list and len(subjects) == 1
                and subjects[0]["name"] == image_repository and subjects[0]["digest"]["sha256"] == hex_digest)
    except (KeyError, TypeError):
        return False


def verify(args):
    validate_pins(args)
    manifest = read_local(args.manifest, 4 * MIB, "manifest")
    hex_digest = hash_hex(manifest)
    require(args.digest == "sha256:" + hex_digest, "manifest bytes do not match the approved digest")
    require(is_oci_manifest(manifest), "expected a raw OCI image manifest or image index")
    root = read_local(args.trusted_root, MIB, "trusted root")
    require(hash_hex(root) == args.root_sha256, "trusted root bytes do not match the approved hash")
    require(root.endswith(b"\n"), "trusted root must be newline-terminated JSONL")
    bundles = (("provenance", PROVENANCE, args.provenance_bundle), ("SBOM", SBOM, args.sbom_bundle))
    require(all(path.suffix in (".json", ".jsonl") for _, _, path in bundles),
            "attestation bundles must have .json or .jsonl extensions")
    executable = shutil.which("gh")
    require(executable, "reviewed GitHub CLI not found on the trusted PATH")
    executable = str(Path(executable).resolve())

    repo_uri = f"https://github.com/{args.repository}"
    identity = f"{repo_uri}/{args.workflow}@{args.release_ref}"
    cert_pins = {
        "issuer": OIDC_ISSUER, "subjectAlternativeName": identity, "sourceRepositoryURI": repo_uri,
        "sourceRepositoryIdentifier": args.repository_id, "sourceRepositoryDigest": args.release_commit,
        "sourceRepositoryRef": args.release_ref, "buildSignerURI": identity, "buildSignerDigest": args.release_commit,
        "buildConfigURI": identity, "buildConfigDigest": args.release_commit,
    }
    with private_workspace() as workspace:
        # Verify the exact bytes that passed the local pins, even if an import path changes.
        local_manifest = workspace / "manifest.json"
        local_manifest.write_bytes(manifest)
        local_root = workspace / "trusted_root.jsonl"
        local_root.write_bytes(root)
        local_bundles = []
        for label, predicate, path in bundles:
            local_bundle = workspace / (label.lower() + path.suffix)
            local_bundle.write_bytes(read_local(path, MAX_BUNDLE, label + " bundle"))
            local_bundles.append((label, predicate, local_bundle))

        check_gh(executable, workspace)
        for label, predicate, bundle in local_bundles:
            result = run_gh(executable, [
                "attestation", "verify", str(local_manifest), "--bundle", str(bundle),
                "--custom-trusted-root", str(local_root), "--hostname", "github.com",
                "--repo", args.repository, "--digest-alg", "sha256", "--cert-identity", identity,
                "--cert-oidc-issuer", OIDC_ISSUER, "--source-ref", args.release_ref,
                "--source-digest", args.release_commit, "--signer-digest", args.release_commit,
                "--predicate-type", predicate, "--format", "json",
            ], workspace)
            require(result.returncode == 0, f"{label} attestation verification failed")
            try:
                rows = json.loads(result.stdout)
            except (ValueError, RecursionError):
                raise IntakeError(f"{label} verifier did not return valid JSON") from None
            require(type(rows) is list and any(matches_result(
                row, cert_pins, args.image_repository, hex_digest, predicate) for row in rows),
                f"no verified {label} statement matches the approved certificate and image subject")

    return {
        "result": "attestations-verified", "repository": args.repository, "repositoryId": args.repository_id,
        "workflowIdentity": identity, "releaseCommit": args.release_commit, "trustedRootSha256": args.root_sha256,
        "image": f"{args.image_repository}@{args.digest}", "predicateTypes": [PROVENANCE, SBOM],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("manifest", type=Path)
    for option in ("repository", "repository-id", "workflow", "release-ref", "release-commit",
                   "image-repository", "digest", "root-sha256"):
        parser.add_argument("--" + option, required=True)
    for option in ("trusted-root", "provenance-bundle", "sbom-bundle"):
        parser.add_argument("--" + option, required=True, type=Path)
    try:
        output = verify(parser.parse_args(argv))
    except IntakeError as exc:
        print(f"P3 attestation intake blocked: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print("P3 attestation intake blocked: local input or verifier could not be processed", file=sys.stderr)
        return 1
    print(json.dumps(output, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
