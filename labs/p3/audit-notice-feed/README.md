# P3 brokerless audit notice feed foundation

This is an optional deployment for environments that select Blob notifications. The current EDI sample uses the [HorizonDB queue](../audit/sql-queue/README.md).

This standalone azd/Bicep candidate provisions only a dedicated Japan East
resource group, ZRS StorageV2 account, non-public `p3-audit-notices`
container, and a Blob Private Endpoint with its own VNet and DNS link.
Resource names are stable for the same subscription, environment, and
location. It is not the EDI or WORM lab and does not create compute,
identities, role assignments, replication, or immutability policies.

| Input | Approved value |
|---|---|
| `AZURE_ENV_NAME` | `edi-horizondb-p3-notice-feed` |
| `AZURE_LOCATION` | `japaneast` |
| `AZURE_SUBSCRIPTION_ID`, `AZURE_P3_NOTICE_FOUNDATION_SUBSCRIPTION_ID` | Selected azd subscription and independently approved subscription ID; must match |
| `AZURE_P3_NOTICE_FOUNDATION_PHASE` | `create` or `reapply` |
| `AZURE_P3_NOTICE_FOUNDATION_ACTIVITY_DIAGNOSTICS_SHA256` | Independently approved complete subscription Activity Log diagnostic inventory digest, required in both phases |
| `AZURE_P3_NOTICE_FEED_OWNER` | Dedicated trial owner tag |
| `AZURE_P3_NOTICE_FEED_EXPIRES_AT` | Trial expiry in UTC seconds (`YYYY-MM-DDTHH:MM:SSZ`); the tag does not trigger deletion |

Use the [credential-free template check](tests/check-template-shape.py) with
the compiled ARM JSON. The repository's infrastructure CI runs it with the
pinned Bicep version. This has not been deployed.

The [deployment plan](../../../.azure/deployment-plan.md#10-p3-ローカル準備と実機の残条件)
records a management-plane-only, empty-container trial with a 30-hour limit
and no separate cost ceiling. Keep the time and resource limits and record
costs. Before apply, confirm the start time, owner and governance approval of
the existing diagnostics and Defender routes, retention and managed resources.
Use the isolated azd environment and the same compiled template and resolved
inputs as the approved Provider validation and complete what-if. Do not
replay an earlier Service Bus or WORM approval. This README is not
authorization to apply or delete.

An empty container does not prevent Azure Activity Log export. Before
approval, review the subscription diagnostic settings, their enabled
categories, and the actual destination with its owner. The existing route
must stay in the source Microsoft Entra tenant. Verify the tenant of the
source and destination subscriptions before inspecting the workspace. Review
applicable management-group exports and inherited policy with the tenant
operator. The destination workspace must be in Japan East, with `AzureActivity` analytics and total
retention both set to 30 days and no onward transfer. The built-in
[Activity Log's 90-day retention](https://learn.microsoft.com/azure/azure-monitor/fundamentals/activity-log#retention-period)
is separate. Do not infer the table's retention from the workspace default.

### Activity Log evidence exchange

From the repository root, the source operator saves the complete subscription
[ARM list](https://learn.microsoft.com/rest/api/monitor/subscription-diagnostic-settings/list)
and inspects that same snapshot. Set `SOURCE_SUBSCRIPTION_ID` to the approved
source subscription and `SOURCE_DIAGNOSTICS_JSON` to a new file in an
access-restricted evidence directory.

```sh
umask 077
az rest --method get --subscription "$SOURCE_SUBSCRIPTION_ID" \
  --url "https://management.azure.com/subscriptions/$SOURCE_SUBSCRIPTION_ID/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview" \
  --only-show-errors --output json > "$SOURCE_DIAGNOSTICS_JSON" &&
python3 -EsB labs/p3/audit-notification/check_blob_scope.py \
  --inspect-activity-route "$SOURCE_SUBSCRIPTION_ID" "$SOURCE_DIAGNOSTICS_JSON"
```

The inspector is offline and expects one subscription diagnostic setting
with explicit enabled log categories and only a Log Analytics destination.
It returns the exact setting ID, `workspaceId`, enabled categories, raw file
SHA-256 and `candidateDiagnosticsSha256` using the
[diagnostic inventory digest format](../audit/README.md#read-only-azure-storage-prerequisite).
Stop on an incomplete or different route; do not use a flattened CLI list or
strip settings from the snapshot. Record the UTC capture time and share the
receipt through the approved internal evidence channel. The candidate digest
identifies an observed configuration, not an approval.

The destination owner uses the receipt's exact `workspaceId`, not a
workspace name or substitute destination:

```sh
python3 -EsB labs/p3/audit-notification/check_blob_scope.py \
  --check-activity-workspace "$DESTINATION_WORKSPACE_ID"
```

Save the output and its UTC capture time with the source receipt. The check
rejects unreadable or incomplete ARM metadata and enabled `AzureActivity`
workspace data exports. It checks configured retention, not hard deletion
at day 30. The owner and SOC must separately attest that query consumers,
SIEM and other tenant connectors do not transfer the records onward and
that the management metadata may be processed by the verified route.
Record who confirmed each item and when. If the owner cannot establish
compliance, leave the existing route untouched and do not deploy in this
subscription; an additional Japan East export would not stop the original.
Only after independent approval of the complete source snapshot may its
candidate digest be used in the foundation hook.

### Foundation preprovision checks

The foundation `preprovision` hook uses only Azure management-plane reads.
Both phases check the separate subscription Activity Log digest before
any resource group or Storage read:

- **`create`:** Leave `AZURE_P3_NOTICE_FEED_ACCOUNT_ID`, the azd output
  `AUDIT_NOTICE_FEED_ACCOUNT_ID`, and the four account-level governance
  digests below unset.
  The hook requires an explicit `false` from the exact resource group
  existence check. It refuses to adopt an existing group, even if empty.
- **`reapply`:** In the original azd environment, leave its recorded
  `AUDIT_NOTICE_FEED_ACCOUNT_ID` output unchanged and set the independently
  approved `AZURE_P3_NOTICE_FEED_ACCOUNT_ID` to match it. Use the unchanged
  foundation tags and all four independently approved governance digests
  below. The hook requires the expected group, complete private route and
  matching governance readbacks; it cannot repair a partial deployment.

Both phases stop on expiry, an unreadable scope or a mismatch. The hook
does not validate the destination's region or retention, the azd output's
provenance, or the compiled inputs, and cannot prevent changes after the
read. Independently match the account against the approved what-if; the
hook is not a substitute for that review or approval.
`azd hooks run preprovision` runs the hook without provisioning.

### Storage and Defender governance evidence

The template leaves inherited policy, diagnostics and Defender settings
in place; do not use exclusion tags or per-account overrides to pass.
Inherited policy and Defender can add settings or resources after the
deployment, even when what-if does not show them. The trial window and
cleanup inventory must cover those service-managed dependencies.

Before the trial starts, have the security operator record the expected
inherited configuration and its approval time:

| Scope | Required evidence |
|---|---|
| Storage account and Blob service diagnostics | Enabled categories, exact destinations, location, retention and any onward routes, or evidence that no route is expected |
| Defender `ScanResults` and alerts | Separate destinations, processing locations, retention, continuous export and tenant or SIEM connections; an empty subscription automation list alone is not evidence that these routes are absent |
| Managed resources and grants | Expected scanner and operator identities, role definitions and assignment scopes, managed Event Grid, ACLs, ownership and lifecycle of any resources outside the dedicated RG |

For resources that do not yet exist, review expected behavior before apply
and check the actual configuration after onboarding. Do not treat unknown or
unreadable values as absent.
`publicNetworkAccess=Disabled` alone does not exclude resource-instance
exceptions. Any such exception fails this profile; do not remove it or
disable Defender to pass the check.

A separate project RG in Japan East is an option for a future approved
`ScanResults` Log Analytics workspace, not a way to move Defender's
Microsoft-managed scanner, subscription-level operator or alert processing.
The managed scan trigger is an Event Grid system topic in the storage
account's RG. Inventory it and the exact scanner grants as managed
dependencies. A results workspace is not part of this foundation's what-if
or cleanup; qualify its retention, permissions, exports and lifecycle
separately before deploying it. Do not use a public custom topic to
deliver scan results.

After policy evaluation and Defender onboarding, and before any data access, use the
[read-only storage prerequisite](../audit/README.md#read-only-azure-storage-prerequisite)
with the approved account ID and diagnostic and Defender digests. It binds the configured
DNS record to the private endpoint NIC; it does not resolve or connect to
that address. Use the [private-client probe](../audit/README.md#private-client-dns-and-tls-probe)
to verify resolution and TLS separately. Require a complete same-input preview before any reapply;
do not waive unexplained private DNS metadata differences or broaden scope.
Separate approval and live positive/negative authorization checks are required
for any subsequent identity grants, runtime, or delivery. Nothing in this
foundation proves domestic log processing or receipt by a person.

## Foundation cleanup boundary

The only eligible deletion target is the exact project-created
`rg-edi-horizondb-p3-notice-feed` in the approved subscription. Before the
separately confirmed deletion, freeze trial changes and reconcile the RG ID,
ownership tags, complete inventory (including child and extension resources),
locks, and cross-RG dependencies with the approved baseline and managed
additions. An unexpected asset or dependency stops cleanup; do not widen the
scope or remove a lock to force it. Never run `azd down` from the access
profile. After deletion, verify the group and trial assets are absent in
ARM and Azure Resource Graph; a timeout or denied read does not prove absence.

Shared logs and settings, previously deployed groups, and service-managed
resources or permissions outside the trial RG are not deletion targets.
Confirm the owner's lifecycle for any expected out-of-group additions before
apply. If an unexplained out-of-group asset appears, stop and hand it off
without changing it. RG absence does not delete retained audit records.

## Separate identity and grant stages

The [access azd project](access/azure.yaml) uses the **existing** approved
foundation. It never deploys the foundation, attaches an identity to compute,
or modifies storage, networking, or diagnostics. Always preview first, then
obtain stage-specific authorization for an exact deployment and cleanup.

In the separate azd environment under `access/`, set:

| Input | Approved value |
|---|---|
| `AZURE_ENV_NAME`, `AZURE_LOCATION`, `AZURE_SUBSCRIPTION_ID` | Same as the foundation |
| `AZURE_P3_NOTICE_FEED_OWNER`, `AZURE_P3_NOTICE_FEED_EXPIRES_AT` | Exact foundation tags |
| `AZURE_P3_NOTICE_FEED_ACCOUNT_ID`, `AZURE_P3_NOTICE_FEED_ACCOUNT_NAME` | Approved foundation `AUDIT_NOTICE_FEED_ACCOUNT_ID` and its final path segment |
| `AZURE_P3_NOTICE_FEED_ACCOUNT_DIAGNOSTICS_SHA256`, `AZURE_P3_NOTICE_FEED_BLOB_DIAGNOSTICS_SHA256` | Independently approved complete diagnostic inventory digests |
| `AZURE_P3_NOTICE_FEED_DEFENDER_SHA256` | Independently approved account-level Defender settings digest |
| `AZURE_P3_NOTICE_FEED_SCAN_DIAGNOSTICS_SHA256` | Independently approved Defender `ScanResults` diagnostic inventory digest, separate from account and Blob diagnostics |
| `AZURE_P3_NOTICE_ACCESS_EXPIRES_AT` | Stage approval expiry in UTC seconds, no later than foundation expiry |
| `AZURE_P3_NOTICE_ACCESS_STAGE` | `identities` or `grants` |
| `AZURE_P3_NOTICE_ACCESS_PINS`, `AZURE_P3_NOTICE_ACCESS_EXPECT` | Both unset for `identities`. For `grants`, independently approved [access pins](../audit/README.md#read-only-azure-role-prerequisite) and `unassigned` for first apply or `verified` for same-input reapply |

1. **`identities`:** Provider validation and complete what-if must show only
   the three new Japan East managed identities for publisher, readback, and
   monitor, plus the deployment record. After apply, independently read their
   client and principal IDs from the three exact resources. Do not attach them
   or grant data access yet.
2. **`grants`:** Pin both those IDs and two fresh custom role UUIDs before
   preview. The azd hook reads the exact foundation, identities, assignment
   inventory, diagnostics, and Defender settings; it rejects existing direct grants and inherited
   grants to these IDs on the first apply. The hook does not prove a role UUID
   is unused tenant-wide or that no group grants exist. Before apply, verify
   both UUIDs are unused with the authorized role custodian. Require Provider
   validation and a complete what-if showing only creation of the two exact
   role definitions and three container-scoped grants, plus the deployment
   record. No role or assignment adoption, extension to another scope, or
   repair of a partial apply is authorized by this profile.
3. **Readback and reapply:** Verify `roleBindings: verified` independently
   after grants. Reapply only the same stage and parameters with a complete
   what-if showing no unexplained changes. Before data access, repeat the
   diagnostics, Defender, and private-client checks, then use the separately authorized
   [synthetic canary](../audit/README.md#synthetic-authorization-canary) to
   verify effective permissions. Managed-identity attachment, human delivery
   and ACK remain outside this profile.

The hook stops on expiry, drift or an unreadable inventory; it is not the
approval or a substitute for what-if. Neither stage has been deployed. Do
not use `azd down` from the access project: it shares the foundation RG.
With separate cleanup authorization, remove only the inventoried grants,
then roles and identities, and verify absence before foundation teardown.

## Checking a saved Provider preview

After authorization to run the preview, use the same compiled template,
resolved inputs, and subscription as the isolated azd stage. Store the
unfiltered result with restricted permissions:

```sh
umask 077
az deployment sub what-if --subscription "$APPROVED_SUBSCRIPTION_ID" \
  --name "$PREVIEW_NAME" --location japaneast --template-file "$COMPILED_ARM" \
  --parameters "@$RESOLVED_PARAMETERS" --validation-level Provider \
  --result-format FullResourcePayloads --no-pretty-print --no-prompt true \
  --only-show-errors --output json > "$WHAT_IF_JSON"

python3 -EsB labs/p3/audit-notification/check_blob_preview.py \
  "$STAGE" "$PHASE" "$APPROVED_ACCOUNT_ID" "$APPROVED_OWNER" \
  "$FOUNDATION_EXPIRY" "$WHAT_IF_JSON"
```

Use `foundation`, `identities`, or `grants` for `STAGE`, and `create` or
`reapply` for `PHASE`. For `grants` also pass
`--access-pins "$APPROVED_ACCESS_PINS_JSON"`. If the result includes a
service-created NIC on an existing foundation, pass its exact
`--observed-nic-id` from the independently verified Private Endpoint's
`networkInterfaces`, not from the preview itself.

The checker requires all 8, 3, or 5 declared resources respectively, the
exact RBAC grant IDs and critical payload fields. It accepts `Create` only
on first apply and `NoChange` only on reapply. An undeclared prerequisite
may be ignored only when it is on the narrow scope allowlist and both
snapshots are identical, with no delta. Missing rows, unsupported changes
and differences, including provider-owned DNS differences, block the stage.
For a Storage account `Create` only, ARM may omit the three empty network
rule lists already required by the compiled template check. A returned
`null` or populated list still fails, as do missing or changed deny/bypass
controls. This does not relax reapply or post-provision readback.
Retain the complete receipt and the verified SHA-256 with the Bicep and
parameter digests. After independent review, check the fresh receipt against
the approved digest with `--expect-sha256 "$APPROVED_PREVIEW_SHA256"`.

The checker does not run Azure or certify the command that produced the
file. It does not replace Provider validation, the stage-expiry hook,
human approval, post-policy diagnostics checks or independent readback.
