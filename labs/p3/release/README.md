# P3 app release rehearsal

## Offline migration compatibility

With PostgreSQL 17 `initdb`, `pg_ctl`, and `postgres` in `PG_BIN` (or on
`PATH`), a compatible `psql` on `PATH`, and dependencies already cached by
Cargo, run:

```sh
PG_BIN=/path/to/postgresql17/bin PATH="/path/to/libpq/bin:$PATH" \
  bash labs/p3/release/test-migration-compat.sh
```

The runner provisions and removes a private Unix-socket cluster under this
directory, bootstraps the existing P2 schema and grants, and compiles one
offline Rust integration test. The same compiled worker code receives,
claims, and applies synthetic orders before and after the
[`expand-orders.sql`](expand-orders.sql) fixture. The test checks the
existing order's backfill and idempotent replay, the new order's default,
the native audit/outbox/effect ledger, and unchanged ACLs and tenant RLS.
One rerun must preserve a nondefault value, existing effects, and replay
behavior. No deployed worker or database is used.

This proves only local compatibility with the synthetic migration. Real
OIDC/protected environment approval, a built and attested immutable image,
and fenced deployment/cutback with live checks are outstanding.

## Release evidence verifier

Run `python3 -I -B labs/p3/release/verify_release.py plan.json evidence.json`.
Example synthetic records are built in
[`test_verify_release.py`](test_verify_release.py). Tests run with
`python3 -B -m unittest discover -s labs/p3/release`.

- The independent release plan pins a full commit, one ACR image repository,
  candidate and known-good OCI digests, the checksum of the additive
  migration, and a distinct target fingerprint for each environment. Use
  SHA-256 of the UTF-8 lowercase Azure resource ID without a trailing slash
  for `targetSha256`. The lab uses the same known-good digest in all environments.
- The request binds that plan, the operation, the target environment, and
  the target's observed revision and digest. Promotion requires a candidate
  compatible with the observed schema, verified backfill, and ordered
  successful observations of the **same** digest in all preceding stages
  (`dev`, `staging`, `production`). The known-good image must remain compatible.
- Rollback selects only the pinned known-good image from a target running
  that candidate. It can stop a failed release even when the candidate or
  backfill fails, provided the old image still works on the expanded schema.
  It does not roll back SQL. Both operations require verified outbound worker
  fencing and an approval bound to the exact request.

`planSha256` and `requestSha256` are lowercase SHA-256 values of the
respective objects serialized as ASCII JSON with sorted keys, compact
`,`/`:` separators, and no trailing newline. Exit `0` returns the proposed
image and preconditions for changing the target; failure returns nonzero and
no deployment instruction.

This is a credential-free evidence check, **not an authorization or
deployment mechanism**. Hashes bind the approval to the facts, but do not
authenticate who produced them. A trusted controller must verify protected
environment approval, attestation/signature/SBOM, migration status and
compatibility, stage probe results, and the old worker fence independently.
It must serialize mutations, bind the observations to the approved target,
recheck the current revision and compare a freshness/concurrency token when
applying, stop on drift, and leave the fence in force until safe
resumption is verified. The verifier does not build an image, sign in,
modify traffic, or apply a migration.

## Offline GitHub environment protection readback

[`verify_environment_protection.py`](verify_environment_protection.py) compares
local JSON bodies shaped like GitHub.com's
[Get a repository](https://docs.github.com/en/rest/repos/repos#get-a-repository)
and [Get an environment](https://docs.github.com/en/rest/deployments/environments#get-an-environment)
responses for **one** independently approved target. Use bounded local regular
files (no symlinks, up to 64 KiB each).

Obtain `approved-protection.json` and its **raw byte SHA-256** independently
of the delivered files. Its exact fields are `repository` (`owner/name`),
`repositoryId`, `environment`, `environmentId`, `reviewers` (a list of
`{"type":"User","id":123}` or `Team` identities), `branchPolicyMode`, and
`adminBypassReadback`. IDs are positive JSON integers; names and the API URLs
must match exactly, with the environment name URL-encoded in its API URL.
Exactly one `required_reviewers` rule must have `prevent_self_review: true`
and the exact approved reviewer set. GitHub requires only **one** of those
reviewers to approve a job. Set `branchPolicyMode` to `selected-refs` or
`protected-branches` to compare the documented mode flags, or `null` to skip
that check. Mode flags do not prove a specific ref is eligible or that any
branch protection rules exist.

The REST environment response does not document an administrator-bypass
field. The approved record must separately contain `adminBypassReadback`
with `canAdminsBypass: false` from an independent review of the
[GitHub environment setting](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#allow-administrators-to-bypass-configured-protection-rules)
for that same target, and `environmentSha256` of the exact reviewed
environment JSON bytes. This is a local record, not a GitHub REST field.
Missing or conflicting confirmation blocks the check; do not infer it from
an omitted field or compute the approved protection hash from delivered data.

```sh
python3 -EsB labs/p3/release/verify_environment_protection.py \
  repository.json environment.json approved-protection.json \
  --approved-protection-sha256 "$APPROVED_PROTECTION_SHA256"
```

Exit `0` reports `environment-protection-readback-matches`; failure emits no
success record. This checks settings consistency, not live settings,
freshness, capture authenticity, actual job approval, OIDC token issuance,
or deployment authorization. The hashes bind bytes, not their source. It
does not contact GitHub or change the combined preview. The
[unit tests](test_verify_environment_protection.py) use synthetic fixtures
only.

## Offline GitHub-to-Entra federation preflight

Use [`verify_federated_identity.py`](verify_federated_identity.py) before the
live gate to check **one approved GitHub.com environment and one dedicated
Azure user-assigned managed identity (UAMI)**. It uses only bounded local
JSON files (up to 64 KiB each, regular files, no symlinks); it makes no
network or CLI calls and requests no tokens.

1. Use the repository, environment, and independently reviewed protection
   files above. The repository body's `owner.login` and `owner.id` must
   also match the approved owner. Do not supply a protection verdict in
   place of the underlying files; the preflight reruns the protection
   verifier, including the independent administrator-bypass check.
2. Obtain authorized, unmodified `200` response bodies for the UAMI GET and
   its credential List, for the same approved ARM path. These are capture
   requirements, not calls made by the preflight. Use the
   [Azure Managed Identity REST specification for `2025-05-31-preview`](https://github.com/Azure/azure-rest-api-specs/blob/main/specification/msi/resource-manager/Microsoft.ManagedIdentity/ManagedIdentity/preview/2025-05-31-preview/ManagedIdentity.json);
   this List schema exposes flexible as well as exact credentials.

   | Local file | Required capture (Azure public cloud) |
   | --- | --- |
   | `identity.json` | `GET https://management.azure.com{identityArmId}?api-version=2025-05-31-preview`: ARM `id`, `name`, `type`, and `properties.clientId`, `properties.principalId`, `properties.tenantId`. |
   | `federated-credentials.json` | `GET https://management.azure.com{identityArmId}/federatedIdentityCredentials?api-version=2025-05-31-preview`: first, unfiltered List body, no `$top` or `$skiptoken`. The body must contain `value` and no `nextLink`. |

   The one `value` row must have the pinned child ARM ID and the documented
   nested `properties.issuer`, `properties.subject` and `properties.audiences`.
   ARM IDs, resource names/types, and GUIDs are compared case-insensitively
   (this lab accepts ASCII ARM IDs). [Federated claims](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-create-trust-user-assigned-managed-identity)
   are **case-sensitive**:
   `https://token.actions.githubusercontent.com`, the exact approved
   environment subject, and `["api://AzureADTokenExchange"]`. Extra rows,
   including duplicates or trust for another issuer, repository, or ref,
   block the check. Flexible expressions, paginated bodies, single
   credential GETs, and flattened CLI lists cannot pass. Do not filter or
   merge records to make the check pass.
3. Independently approve the expected ARM and GitHub identities and default
   subject format. Verify the captures' provenance and the unfiltered
   Azure request path/parameters out of band: a response body alone cannot
   establish completeness or freshness. Bind the raw capture hashes and the
   existing protection approval hash into `approved-federation.json`:

   ```json
   {
     "approvedProtectionSha256": "<approved raw byte hash of approved-protection.json>",
     "repositoryOwnerId": 123456,
     "subjectFormat": "immutable-default",
     "identityArmId": "<UAMI ARM ID>",
     "credentialArmId": "<child federated credential ARM ID>",
     "clientId": "<UAMI client GUID>",
     "principalId": "<UAMI principal GUID>",
     "tenantId": "<UAMI tenant GUID>",
     "identityReadbackSha256": "<raw byte hash of identity.json>",
     "credentialInventorySha256": "<raw byte hash of federated-credentials.json>"
   }
   ```

   Use lowercase SHA-256 hex strings. Obtain the raw byte SHA-256 of this
   entire approved file (`APPROVED_FEDERATION_SHA256`) over an independent
   trusted channel, not from the delivered evidence. The expected IDs must
   come from approval, not be copied from unverified readbacks.

   Review the effective repository/organization
   [OIDC subject settings](https://docs.github.com/en/rest/actions/oidc#get-the-customization-template-for-an-oidc-subject-claim-for-a-repository)
   before pinning the format. `immutable-default` derives
   `repo:OWNER@OWNER-ID/REPO@REPO-ID:environment:ENV`, while
   `name-based-default` derives `repo:OWNER/REPO:environment:ENV` for older
   repositories still on the legacy default. GitHub's
   [immutable subject rollout](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims)
   affects repositories created, transferred, or renamed after July 15,
   2026, and repositories that opted in.
   The verifier never falls back between formats and does not support custom
   subject templates. It preserves exact name casing and replaces `:` in
   the environment name with `%3A` per the
   [GitHub claim rules](https://docs.github.com/en/actions/reference/security/oidc#example-subject-claims),
   not full URL encoding.

```sh
python3 -EsB labs/p3/release/verify_federated_identity.py \
  repository.json environment.json approved-protection.json \
  identity.json federated-credentials.json approved-federation.json \
  --approved-federation-sha256 "$APPROVED_FEDERATION_SHA256"
```

Exit `0` reports `federated-identity-readback-matches`; a mismatch prints a
reason to stderr and emits no success record. This is only a comparison
of approved configuration and saved readbacks. It does not prove current
settings or effective GitHub token claims, job/ref eligibility or approval,
successful OIDC exchange, Azure RBAC grants or scope, or a deployment.
The live gate must recheck the target, actual protected job and OIDC
exchange, least-privilege role assignments, and release/deployment evidence
separately. Do not send tokens, authorization headers, or secrets to the
preflight. Its [unit tests](test_verify_federated_identity.py) are synthetic.

## Offline GitHub image attestation intake

[`verify_attestations.py`](verify_attestations.py) is a separate cryptographic
intake for approved operators. It does not upgrade the synthetic evidence
verifier or authorize a release. Run it on a disconnected machine or with
OS-enforced network denial (the script does not set a firewall). Use Python
3.11+ on POSIX and a trusted `gh` **2.106.0** on `PATH`. The intake checks the
installed version and `gh attestation verify --help`, and refuses unreviewed
versions or missing flags.

Bring the **exact raw bytes** of the candidate's OCI v1 image manifest or image
index (not a tag, archive, reformatted JSON, or a child manifest when the plan
pins an index). Also bring a newline-terminated GitHub `trusted_root.jsonl`
and local Sigstore `.json` or `.jsonl` bundles for SLSA v1 provenance and SPDX
2.3 SBOM. The same JSONL export can be passed twice if it contains both
predicates. The intake requires local regular files (not symlinks); limits are
4 MiB for the manifest/index, 1 MiB for the root, and 16 MiB per bundle file.
It stages private copies under this writable directory and removes them on
exit.

Obtain all pins independently of the files being verified. Use the approved
plan's `imageRepository`, `candidateDigest`, and `sourceCommit`, plus the
approved GitHub repository's exact name and stable numeric ID, a direct
signing workflow path and release ref, and a SHA-256 for the trust root from
your trusted authority. Do not derive the expected digest or root hash from
the delivered files. With those approved values in the variables below:

```sh
python3 -I -B labs/p3/release/verify_attestations.py ./candidate.manifest.json \
  --image-repository "$IMAGE_REPOSITORY" --digest "$CANDIDATE_DIGEST" \
  --repository "$GITHUB_REPOSITORY" --repository-id "$GITHUB_REPOSITORY_ID" \
  --workflow "$RELEASE_WORKFLOW_PATH" --release-ref "$RELEASE_REF" \
  --release-commit "$RELEASE_COMMIT" \
  --trusted-root ./trusted_root.jsonl --root-sha256 "$APPROVED_ROOT_SHA256" \
  --provenance-bundle ./provenance.json --sbom-bundle ./sbom.json
```

`RELEASE_WORKFLOW_PATH` is a path like `.github/workflows/release.yml`, and
`RELEASE_REF` is a full `refs/tags/...` or `refs/heads/...` ref. Each predicate
must pass its own `gh` verification using the same hashed manifest bytes,
local `--bundle`, pinned `--custom-trusted-root`, and SHA-256. There is no
GitHub API, registry or default-root fallback. The policy matches the GitHub
OIDC issuer, exact workflow certificate identity, and signing workflow and
source commit; it also requires the signed `buildSignerURI` and
`buildConfigURI` to match that exact workflow and ref, the stable repository
ID to match, and a single signed subject with the expected image name and
digest. This scope is direct workflows from `github.com` in the
release repo and commit, not reusable workflows or other SBOM formats.

The signed body must also contain basic predicate metadata: `buildType`
and `builder.id` for SLSA, and the SPDX 2.3 version, document ID, data
license, name and namespace for SPDX. A predicate label alone is not
sufficient. This is not full SPDX or SLSA schema validation.

Exit `0` reports `attestations-verified`; any failure emits no success record.
This only verifies the signed claims. It does not assess SBOM completeness or
truth of build metadata, prove the OCI graph and layers are available,
establish current GitHub repository/ref or root revocation state, check an
immutable GitHub Release's assets, or verify protected-environment approval.
Root freshness and protection/approval must be checked separately. No P3
production bundle or authorized repository is assumed by this lab; the unit
tests mock verifier responses and do not establish signature validity.

The standalone intake was also exercised with real signatures: the public
[`fission/fission` v1.27.0 release](https://github.com/fission/fission/releases/tag/v1.27.0)
signs the `ghcr.io/fission/fetcher` OCI index with both predicates. The
tested digest was
`sha256:4bcdbbb6cd46285c1f56db501efe46e3fd325118f328ad73b3f87f6a45548450`;
the signer was `.github/workflows/release.yaml@refs/tags/v1.27.0` at commit
`1e1401cdecd7281129482e681580b4bdc0741770` in repository ID `66050533`.
With the manifest, both bundles, and the official trust root fetched
before network denial, the standalone check passed. Passing the provenance
bundle as the SBOM failed without a success record. This public sample is
not an approved EDI signer or image; the combined release preview still
requires an ACR image repository.

References: [GitHub's offline verification guide][offline],
[`gh attestation verify` manual][gh-verify], and the reviewed
[local bundle][gh-bundle] and [custom trust root][gh-root] paths in 2.106.0.

[offline]: https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline
[gh-verify]: https://cli.github.com/manual/gh_attestation_verify
[gh-bundle]: https://github.com/cli/cli/blob/v2.106.0/pkg/cmd/attestation/verify/attestation.go
[gh-root]: https://github.com/cli/cli/blob/v2.106.0/pkg/cmd/attestation/verification/sigstore.go

## Combined attested release preview

Use the [combined preview](verify_attested_release.py) to check the plan,
request and selected OCI digest in one invocation. It does not accept a
previously printed attestation result. Keep the same network denial and
trusted `gh` requirements as the standalone intake.

Obtain `approved-pins.json` and its **raw byte SHA-256** independently of
the delivered evidence. Its exact string fields are `planSha256`,
`requestSha256`, `repository`, `repositoryId`, `workflow`, `releaseRef`,
`releaseCommit` and `trustedRootSha256`. Use the canonical plan/request
hashes described above and the trusted signer pins for the **desired**
image. Promotion requires the plan's `sourceCommit`. Rollback uses the
known-good image's signer commit/ref from its independently approved
release record; it does not depend on a valid candidate attestation.

```sh
python3 -EsB labs/p3/release/verify_attested_release.py \
  plan.json evidence.json approved-pins.json manifest.json \
  --approved-pins-sha256 "$APPROVED_PINS_SHA256" \
  --trusted-root trusted_root.jsonl \
  --provenance-bundle provenance.json --sbom-bundle sbom.json
```

Only a matching pinned request and two successful verifications for its
selected image produce `attested-release-preview`. This is not a
deployment instruction: it does not authenticate the approval, check
the live revision or worker fence, or qualify GitHub environment
protection, OIDC, or a live cutover. The pinned file is not a signature.
