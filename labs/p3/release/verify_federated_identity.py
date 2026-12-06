#!/usr/bin/env python3
"""Check saved GitHub protection and Azure federation settings; never request tokens."""

import argparse
import json
import re
import sys
from pathlib import Path

import verify_environment_protection as protection
from verify_attestations import IntakeError, OIDC_ISSUER, hash_hex, read_local
from verify_release import GateError, MAX_BYTES, SHA256, check_fields, matches, require


AUDIENCE = "api://AzureADTokenExchange"
IDENTITY_TYPE = "Microsoft.ManagedIdentity/userAssignedIdentities"
CREDENTIAL_TYPE = f"{IDENTITY_TYPE}/federatedIdentityCredentials"
IDENTITY_GUIDS = ("clientId", "principalId", "tenantId")
GUID_TEXT = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
ARM_FLAGS = re.ASCII | re.IGNORECASE
GUID = re.compile(GUID_TEXT, ARM_FLAGS)
IDENTITY_ID = re.compile(
    rf"/subscriptions/{GUID_TEXT}/resourceGroups/[a-z0-9_.()-]{{0,89}}[a-z0-9_()-]"
    rf"/providers/{re.escape(IDENTITY_TYPE)}/[a-z0-9][a-z0-9_-]{{2,127}}", ARM_FLAGS,
)
CREDENTIAL_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{2,119}", ARM_FLAGS)


def read_pinned(path, digest, label):
    require(matches(SHA256, digest), f"{label} requires an approved lowercase SHA-256")
    try:
        raw = read_local(path, MAX_BYTES, label)
    except OSError as exc:
        raise GateError(f"{label} could not be read as a local regular file") from exc
    require(hash_hex(raw) == digest, f"{label} SHA-256 differs from approval")
    try:
        return protection.decode(raw)
    except GateError as exc:
        raise GateError(f"{label}: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise GateError(f"{label} is not valid UTF-8 JSON") from exc


def same_azure_identifier(observed, expected):
    return type(observed) is str and observed.isascii() and observed.lower() == expected.lower()


def resource_properties(readback, resource_id, resource_type, label):
    require(type(readback) is dict and "error" not in readback and all(
        same_azure_identifier(readback.get(field), expected)
        for field, expected in (("id", resource_id), ("type", resource_type),
                                ("name", resource_id.rsplit("/", 1)[1]))
    ), f"{label} ARM id, name, or type differs from approval")
    properties = readback.get("properties")
    require(type(properties) is dict, f"{label} is missing the ARM properties object")
    return properties


def expected_subject(pins, github):
    repository = github["repository"]
    if pins["subjectFormat"] == "immutable-default":
        owner, repo = repository.split("/")
        repository = f"{owner}@{pins['repositoryOwnerId']}/{repo}@{github['repositoryId']}"
    # GitHub escapes colons in claim metadata, not the whole value as in the REST URL.
    environment = github["environment"].replace(":", "%3A")
    subject = f"repo:{repository}:environment:{environment}"
    require(len(subject) <= 600 and "*" not in subject and "?" not in subject,
            "approved environment does not yield a supported exact Entra subject")
    return subject


def verify(args):
    pins = read_pinned(args.approved_federation, args.approved_federation_sha256, "approved federation")
    check_fields(pins, "approvedProtectionSha256 repositoryOwnerId subjectFormat identityArmId credentialArmId "
                 "clientId principalId tenantId identityReadbackSha256 credentialInventorySha256",
                 "invalid approved federation fields")
    require(protection.positive_id(pins["repositoryOwnerId"])
            and pins["subjectFormat"] in ("name-based-default", "immutable-default"),
            "approve the GitHub owner ID and one supported default subject format")
    identity_id, credential_id = pins["identityArmId"], pins["credentialArmId"]
    require(matches(IDENTITY_ID, identity_id), "approved identityArmId is not a UAMI ARM resource ID")
    require(type(credential_id) is str, "approved credentialArmId must be an ARM resource ID")
    parent, _, name = credential_id.rpartition("/")
    require(matches(CREDENTIAL_NAME, name)
            and same_azure_identifier(parent, f"{identity_id}/federatedIdentityCredentials"),
            "approved credentialArmId must be a federated credential child of identityArmId")
    require(all(matches(GUID, pins[field]) for field in IDENTITY_GUIDS),
            "approve the UAMI clientId, principalId, and tenantId as GUIDs")

    github = protection.verify(argparse.Namespace(
        repository_readback=args.repository_readback, environment_readback=args.environment_readback,
        approved_protection=args.approved_protection, approved_protection_sha256=pins["approvedProtectionSha256"],
    ), repository_owner_id=pins["repositoryOwnerId"])
    subject = expected_subject(pins, github)

    identity = read_pinned(args.identity_readback, pins["identityReadbackSha256"], "UAMI readback")
    attributes = resource_properties(identity, identity_id, IDENTITY_TYPE, "UAMI readback")
    for field in IDENTITY_GUIDS:
        require(same_azure_identifier(attributes.get(field), pins[field]), f"UAMI readback {field} differs from approval")

    inventory = read_pinned(args.credential_inventory, pins["credentialInventorySha256"], "credential inventory")
    require(type(inventory) is dict, "credential inventory must be an ARM List response object")
    require("nextLink" not in inventory, "credential inventory has nextLink; supply one complete unpaged List response")
    check_fields(inventory, "value", "credential inventory must contain the ARM List value array only")
    credentials = inventory["value"]
    require(type(credentials) is list and len(credentials) == 1,
            "credential inventory must contain exactly one credential; use a dedicated UAMI")
    credential = credentials[0]
    claims = resource_properties(credential, credential_id, CREDENTIAL_TYPE, "federated credential readback")
    require(credential.keys() <= {"id", "name", "type", "properties", "systemData"},
            "unexpected ARM federated credential fields")
    require("claimsMatchingExpression" not in claims, "flexible federated credentials are not supported")
    check_fields(claims, "issuer subject audiences", "expected ARM credential properties issuer, subject, audiences")
    require(claims["subject"] == subject, "federated credential subject differs from the approved environment subject")
    require(claims["issuer"] == OIDC_ISSUER, "federated credential issuer must exactly match the GitHub Actions issuer")
    require(claims["audiences"] == [AUDIENCE],
            f'federated credential audiences must be exactly ["{AUDIENCE}"]')

    return {
        "result": "federated-identity-readback-matches", "protection": github,
        "approvedFederationSha256": args.approved_federation_sha256,
        "identityArmId": identity_id, "credentialArmId": credential_id,
        "repositoryOwnerId": pins["repositoryOwnerId"], "subjectFormat": pins["subjectFormat"],
        "subject": subject, "issuer": OIDC_ISSUER, "audiences": [AUDIENCE],
        **{field: pins[field] for field in IDENTITY_GUIDS},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("repository_readback", "environment_readback", "approved_protection",
                 "identity_readback", "credential_inventory", "approved_federation"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--approved-federation-sha256", required=True,
                        help="independently approved SHA-256 of the federation file's raw bytes")
    try:
        result = verify(parser.parse_args(argv))
    except (GateError, IntakeError) as exc:
        print(f"P3 federation preflight blocked: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("P3 federation preflight blocked: local input could not be processed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
