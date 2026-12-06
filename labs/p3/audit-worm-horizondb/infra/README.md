# P3 HorizonDB → locked audit Blob lab

Local IaC for the approved synthetic lab in deployment plan §10. Use only Japan
East, environment `edi-horizondb-p3-audit-worm-db`, and resource group
`rg-edi-horizondb-p3-audit-worm-db`. Do not reuse the previous WORM, audit-DDL,
or exporter labs. This template does not deploy guest code or change any
immutability policy.

## Stages and parameters

Run azd from the lab root. Provider-validate and review the complete ARM
what-if before each separately authorized provision; stop on unresolved or
unexpected changes. Do not run these stages as part of local validation.

| Environment parameter | Required value |
|---|---|
| `AZURE_ENV_NAME`, `AZURE_RESOURCE_GROUP`, `AZURE_LOCATION` | Exact lab names above, `japaneast`; the group is derived by Bicep if unset |
| `AZURE_SUBSCRIPTION_ID`, `AZURE_P3_AUDIT_WORM_DB_EXPECTED_SUBSCRIPTION_ID` | Selected and independently confirmed approved non-production subscription, set locally and never checked in |
| `AZURE_LAB_RUN_ID`, `AZURE_LAB_EXPIRES_AT` | Unique `p3-` run tag (lowercase letters/digits/hyphens, ≤48 chars); future UTC `YYYY-MM-DDTHH:MM:SSZ` up to four hours away. Keep both fixed across stages. The tag is not an automatic stop or deletion |
| `AZURE_P3_AUDIT_WORM_DB_STAGE` | `identities`, then `full` |
| `AZURE_P3_AUDIT_WORM_DB_BOOTSTRAP_OBJECT_ID` | Only in `full`: actual ARM `principalId` of the bootstrap UAMI (not its client or resource ID) |
| `AZURE_P3_AUDIT_WORM_DB_SSH_PUBLIC_KEY` | Only in `full`: disposable commentless `ssh-ed25519` public key required for the Linux image; no inbound SSH |
| `AZURE_P3_AUDIT_WORM_DB_ALLOW_INSTALL_HTTPS` | `false` (default). `true` only for temporary package preparation in `full` |

`identities` creates only the RG and ten UAMIs named `id-<environment>-<role>`:
`bootstrap`, `manager`, `installer`, `tenant-a`, `tenant-b`, `exporter`,
`reconciler`, `checkpoint`, `blob-reader`, `blob-probe`. Read their actual
principal and client IDs after this stage. The POSIX azd hook checks the
selected scope, lifecycle tags, exact identity inventory, and distinct IDs;
it compares the supplied bootstrap ID to ARM before `full`. This ID is an
explicit input so the HorizonDB administrator child name is known in what-if.
The `full` incremental template references existing identities; it does not
recreate them. Use the same input on repeat. No workload is granted ARM
management permissions by this template.

`full` uses the existing Entra-only HorizonDB module (one two-vCore PG17 node,
password authentication disabled), the audit-DDL identity module and the
existing private VM module. VNet `10.67.0.0/24` has
`snet-runner` (`10.67.0.0/26`) and `snet-private-endpoint` (`10.67.0.64/26`).
Blob uses `10.67.0.68`; HorizonDB uses a provider-assigned address.
Use the provider-reported writer hostname for TLS validation, not the private
IP or DNS alias. Independently confirm both endpoint connections are approved,
NIC IPs and DNS agree, and the guest resolves those same IPs.
The SQL guest requires `verify-full` and TLS 1.3 to that pinned endpoint and
checks the negotiated client session. PostgreSQL's `pg_stat_ssl` describes the
backend leg, which HorizonDB can report differently; do not treat it as
evidence for or against client TLS, or claim to have measured Azure's internal
TLS from the client.

The only VM is `vm-edi-horizondb-p3-audit-worm-db`, a throwaway Run Command
runner with no NIC public IP and all inbound denied. Its outbound-only NAT
allows private PostgreSQL and Blob and the required AzureCloud TCP/443
Run Command path. This is not an air gap or identity isolation between
processes on the VM: trusted guest/Run Command code can select any attached
UAMI and tests must select and attest the intended client ID explicitly.
If package HTTPS is needed, use it only before loading data. Stop installation
and its connections, reapply `full` with `false`, then independently read
back the effective NSG, routes, NIC, and endpoint and DNS settings and
exercise fresh connections before providing fixtures. Deallocate the runner
at the end of the bounded run if retention requires the lab to remain.

## Blob permissions and retention

The dedicated account disables public network/anonymous access, shared key
and network bypass, requires HTTPS/TLS 1.2+, and uses private Blob DNS. Each
custom definition is deterministically named/identified, assignable only
within this RG, and grants no management actions:

| UAMI | Exact Blob DataActions | Assigned containers |
|---|---|---|
| `exporter` | `blobs/write` | `audit-worm` |
| `blob-reader` | `blobs/read` | `audit-worm` |
| `blob-probe` | `blobs/read`, `blobs/write`, `blobs/delete` | `audit-worm`, `audit-control` |

`audit-unrelated` is a negative scope control and has no assignments. Other
identities have no Blob grants. RBAC `blobs/write` can also overwrite in
the absence of retention; the client must issue a conditional create with
`If-None-Match: *`. Do not treat RBAC rejection as retention enforcement.

No repeatable deployment writes `immutabilityPolicies` or invokes `lock`.
Use only `audit-control` to prepare synthetic writes. A separate authorized
operator step must verify the exact WORM container is empty, create a one-day
unlocked **container-level** policy (both protected-append flags off), then
read it back and lock it once with its matching ETag. Read back the locked
policy before the first audit batch. Test that the same probe principal can
overwrite/delete in the control while the locked container returns
`409 BlobImmutableDueToPolicy`, with the locked bytes, ETag and counts
unchanged. Retention and deletion gates are in §10; do not delete, shorten,
or bypass an unexpired policy. When authorized and safe, remove assignments
and all three custom definitions explicitly and verify absence after cleanup;
do not assume RG deletion alone releases the definitions.

## Outputs and local validation

`AZURE_RESOURCE_GROUP` and `AZURE_P3_AUDIT_WORM_DB_IDENTITY_IDS` (JSON map
from role to ARM resource ID) are available after either stage. The
`AZURE_P3_AUDIT_WORM_DB_` prefix in `full` adds `CLUSTER_{NAME,ID}`,
`WRITER_FQDN`, `RUNNER_{NAME,ID}`, `STORAGE_{NAME,ID}`, `BLOB_URL`,
`{WORM,CONTROL,UNRELATED}_CONTAINER` and `_CONTAINER_ID`,
`{DB,BLOB}_PRIVATE_ENDPOINT_ID`, `BLOB_PRIVATE_IP`,
`ROLE_DEFINITION_IDS` (JSON map by assignee role), and `ROLE_ASSIGNMENT_IDS`
(JSON map keyed by `exporter-worm`, `reader-worm`, `probe-worm`,
`probe-control`). Outputs are not an independent attestation. Resolve the
dynamic DB address after deployment from the NIC actually attached to the DB
Private Endpoint, then match it to the private DNS A record. Referencing the
provider-created NIC in an ARM output can fail before the NIC is available.

From the lab root with Python 3, Bash, jq and Bicep 0.49+ (with the pinned
AVM modules already in its cache):

```sh
python3 -B tests/check-template-shape.py
```

The check lints and builds the Bicep, renders synthetic parameter fixtures,
asserts exact resource shapes and allowed changes, and tests the scope
hook against a mock. It never uses an Azure account or runs azd provision.
