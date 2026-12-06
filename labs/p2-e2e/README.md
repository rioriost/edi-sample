# P2 Azure EDI integration lab

This lab is for two synthetic `order-v1` tenants in the dedicated Japan East
`rg-edi-horizondb-p2-e2e` resource group. It is not production or a public
integration endpoint. See the [deployment plan](../../.azure/deployment-plan.md)
for the approved scope, cost assumptions, time limit and acceptance criteria.
The component lab approvals do not apply here. Run Azure creation, VM Run
Command, reapply and cleanup only under the respective lab approvals.

## Preparation and review

The sample defaults to `development-test`. For this integrated Azure lab,
export `EDI_DEPLOYMENT_PROFILE=production-like` in the operator shell before
running the preprovision hook or azd. This does not replace scope checks or
approval. Set the same value explicitly for the tenant process on each VM.

Use the approved subscription, a private `AZD_CONFIG_DIR`, a new azd environment
named `edi-horizondb-p2-e2e`, and a private scratch directory (`umask 077`).
Use azd's Azure CLI authentication in that config directory; do not change the
shared defaults. Use the same `AZURE_SUBSCRIPTION_ID`, `AZURE_ENV_NAME`,
`AZURE_LOCATION` and `AZURE_P2_E2E_*` values for the shell and the azd environment.
Do not source values read from ARM. The parameters file lists the required names.
Keep the owner and UTC expiry unchanged across both stages and reapply. Generate
ephemeral SSH **public** key input for the VM configuration; do not use or permit
SSH to the guests.

From `labs/p2-e2e`, lint/build with Bicep 0.49.2 as used by CI. For each
stage, use `azd provision --preview --no-state --no-prompt -e edi-horizondb-p2-e2e`, and
independently run ARM `validate` and full-payload `what-if`. For example, with
`stage` set to the current stage and `evidence` set to an existing private
directory:

```bash
python3 -I -B hooks/preprovision.py
az bicep restore --file infra/main.bicep
az bicep lint --file infra/main.bicep
az bicep build --file infra/main.bicep --stdout > "$evidence/template.json"
python3 -I -B scripts/arm-gate.py template "$evidence/template.json" --negative
python3 -I -B scripts/arm-gate.py parameters "$evidence/template.json" infra/main.parameters.json \
  > "$evidence/$stage.parameters.json"
az deployment sub validate --subscription "$AZURE_SUBSCRIPTION_ID" --location japaneast \
  --validation-level Provider --template-file "$evidence/template.json" \
  --parameters "@$evidence/$stage.parameters.json" -o none
az deployment sub what-if --subscription "$AZURE_SUBSCRIPTION_ID" --location japaneast \
  --validation-level Provider --result-format FullResourcePayloads --no-pretty-print \
  --template-file "$evidence/template.json" --parameters "@$evidence/$stage.parameters.json" \
  -o json > "$evidence/$stage.preview.json"
python3 -I -B scripts/arm-gate.py preview "$stage" "$evidence/$stage.preview.json"
```

1. `foundation`: review creation of the group, eleven identities and the
   private-only Service Bus namespace and default network rule. No VM, database
   or data role is expected. Review the exact template, resolved input and
   preview hashes before approving `azd provision --no-prompt --no-state`.
2. `full`: read the actual bootstrap principal ID and Service Bus Private Link
   `requiredZoneNames` and `serviceBusEndpoint` from the exact foundation
   resources. Feed the approved JSON zone array and principal ID to azd. If
   Service Bus requires both supported zones, pass `--dns-zones 4` to the gate
   and snapshot. Review this preview separately before `azd provision`. Do not
   validate with a fabricated `principalId` or guessed DNS zones.
3. Before any guest commands, pass the **original approved** `full.preview.json`
   and owner/expiry to `scripts/snapshot-arm.py`. It derives the canonical
   HorizonDB writer using the [documented DNS format][horizon-private-dns]
   after matching the private A record to the attested PE IP. Use `--writer`
   to cross-check the Overview writer and `--config-dir` with a new private directory to
   get `bootstrap.json`, `tenant-a.json` and `tenant-b.json`. These contain
   resource identifiers only, not tokens or private keys.

   Use `--fingerprints-out "$evidence/baseline.fingerprints.json"` to save the aggregate
   digest, exact inventory, and hashes by resource and field in a new `0600`
   file. Capture a second snapshot in a different file after provisioning and
   policy writes settle; compare both before running guests. Capture again
   immediately before and after the same-input reapply. Use `diff -u` on the
   private evidence files to identify changed resource IDs and field names, then
   read back only the changed fields from ARM. The files contain no raw property
   or tag values, but include internal IDs; keep them out of source control and
   CI logs. Do not replace the baseline or proceed with an unexplained difference.

   The default rejects resources outside the deployment footprint. If separately
   reviewed, `--allow-observed-governance` also attests the exact pair of lab
   subnet NSGs with no custom rules and/or the lab Blob antimalware system topic.
   The check does not attest WebHook ownership or contact the destination.
   Do not exempt unrecognized changes or disable Azure Policy to pass this check.

Keep raw ARM input and output in scratch, not CI logs, source control or shared
artifacts. A missing, unsupported or out-of-scope preview is not approval.
Reapply is a separate `preview reapply` check with the same template and inputs:
no new/deleted resources are permitted. A provider `Modify` is blocked by the
automatic gate. Investigate it against direct readback; a provider default or
unresolved expression is not automatically approved. A queue's read-only
[`accessedAt`][queue-get] can advance during the guest trial. Do not ignore
queue properties wholesale: retain the raw fingerprints and identify the
exact queues and timestamps. If accounting for that metadata change, prove
it is the only difference and that the original field hashes and aggregate
can be reproduced without replacing the baseline.

After **both** initial tenant flows have passed and a separately
reviewed same-input `azd provision --no-state` has run, compare the snapshot
fingerprints and run each guest flow in `reapply` mode. Check tenant isolation
with both tenants' data present, replay the original orders, and test fresh
orders. If the post-apply fingerprint changes, stop before the guest tests
unless a separately reviewed proof explains every difference. The November
2026 repeat bound eight role-assignment `updatedOn` values and two Blob
container `lastModifiedTime` values to the exact resource IDs and the single
deployment window. Replacing only those timestamps in a copy reproduced the
raw pre-apply fingerprint; accounting for the two queue `accessedAt` values
also reproduced the original baseline. The strict gate does not exclude
these fields. Both tenants then replayed six existing orders in total without
duplicate effects and completed two fresh orders through ACK. See
[validation evidence](../../.azure/deployment-plan.md#7-validation-proof).
Do not equate ARM success with an application pass.

## Guest run (separately approved)

Attach only the bootstrap identity to the bootstrap VM and only each tenant's
five identities to that tenant VM. Use private [action Run Command][run-command]
from the approved operator account; no SSH, public transfer storage or
connection strings. Run at most one command at a time per VM. Dispatch a source
bundle to the three guests and validate its SHA-256 before building. Keep
command inputs, the test journal and generated fixture credentials on each
guest; return only bounded status output. On the Mac, from the repository root,
build the source bundle into a **new** directory:

```bash
python3 -I -B labs/p2-e2e/scripts/bundle.py build --output "$evidence/bundle"
```

In the order listed in `plan.json`, check each script's size and SHA-256, then
send it only to the attested VM IDs with
`az vm run-command invoke --subscription "$AZURE_SUBSCRIPTION_ID" --ids "$vm_id" --command-id RunShellScript --scripts "@$script"`.
Require each `P2_BUNDLE_CHUNK_OK` marker with the expected index and total, and
the final `P2_BUNDLE_ASSEMBLY_OK` marker with the exact archive SHA-256 and
workspace from the plan. Nobody should run the generated scripts on the Mac.
The three VMs can be prepared in parallel, but commands must remain serial on
each VM. From the attested workspace (`cd` to the absolute `workspace` path
in the plan), run as the Run Command user:

```bash
# On the bootstrap VM only
bash labs/p2-e2e/scripts/prepare-guest.sh bootstrap
# On tenant A and B only
bash labs/p2-e2e/scripts/prepare-guest.sh tenant
```

Require `P2_GUEST_PREPARE_OK mode=bootstrap` or
`P2_GUEST_PREPARE_OK mode=tenant rust=1.100.0 python=3.12` as applicable.
Guest setup needs official Ubuntu, Rust, crates.io, PyPI and root CA
endpoints over HTTPS. This lab's Internet egress is port-restricted, not
restricted by hostname. The prepare marker requires the pinned Service Bus
and Blob Python SDKs to import successfully. Do not relax guest verification
if any dependency cannot be fetched.

On the bootstrap VM, from the same workspace, pass the five exact values from
`bootstrap.json` in this order; require
`p2-e2e-bootstrap PASS database=edi_p2 migration=0001_p2_edi`:

```bash
EDI_DEPLOYMENT_PROFILE=production-like bash labs/p2-e2e/scripts/bootstrap-guest.sh \
  "$writer" "$privateIp" "$clientId" "$tenantAObjectId" "$tenantBObjectId"
```

After bootstrap succeeds, stage only the corresponding `tenant-a.json` or
`tenant-b.json` as a regular file owned by root, mode `0600`, in a root-owned
`0700` directory outside the source bundle. Keep that file and the private
state file at the same paths across reapply. In each tenant VM's attested
workspace:

```bash
# phase=initial for the first run; phase=reapply only after the ARM reapply gate.
EDI_DEPLOYMENT_PROFILE=production-like EDI_P2_DB_CA="$PWD/.p2-guest/horizondb.pem" \
  "$PWD/venv/bin/python" -I -B labs/p2-e2e/scripts/tenant-flow.py "$config" "$phase"
```

Require the matching `P2-E2E tenant=<a|b> phase=<initial|resume-pending|reapply> check=tenant-flow result=pass`
from each VM. The state file defaults to `tenant-flow-state-<a|b>.json` next to
that VM's configuration. Never rerun `initial` blindly or delete the state
to allow a retry. The guest timeout and overall deadline both apply. Action Run
Command returns bounded output and cannot cancel a running command; an ARM
success status without the expected guest marker is not a pass.

For the specific interruption after the first receipt was committed but before
apply, an operator may explicitly select `resume-pending` after establishing the
failure location and fixing the dependency. It requires the exact first pending
receipt, an exact Blob match, empty later cases, an empty queue and DLQ, and no
checkpoint or previously applied effect. It reports `verified-pending-resume`
before apply and does not POST the first order again at this step.
If any prerequisite is ambiguous, stop rather than resuming or resetting data.

Do not rerun SQL initialization merely because a status reply was lost.
Inspect the approved SQL state, then either follow its documented preflight
or stop. The guest tests use actual local HTTPS on each guest, verified
private Azure service paths, and synthetic faults at the worker/bridge or
partner boundary. They do not prove an external partner's behavior, production
availability, or a VNet-external TCP 5432 rejection.

Obtain separate cleanup approval before provisioning, covering success, failure and
timeout. Prepare cleanup at the cutoff in the deployment plan. Delete only the
approved, re-attested lab group after
the commands are no longer running, then verify absence in ARM and Resource
Graph. An expiry tag does not stop or delete resources. This repository does
not turn on a remote GitHub deployment or set up federated credentials.

## Local checks

The infrastructure CI job runs the compiled template and offline what-if
gates, preprovision tests, source bundle round-trip, ARM snapshot fixture
checks, and script syntax checks. No CI credential, OIDC token or Azure deployment
is used in that job. The fixture checks are not a substitute for provider
validation or Azure guest execution.

[run-command]: https://learn.microsoft.com/azure/virtual-machines/linux/run-command
[queue-get]: https://learn.microsoft.com/rest/api/servicebus/controlplane/queues/get?view=rest-servicebus-controlplane-2024-01-01#sbqueue
[horizon-private-dns]: https://learn.microsoft.com/azure/horizondb/network/concepts-network-private-link#private-link-and-dns
