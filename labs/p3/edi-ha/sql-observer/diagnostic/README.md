# P3 private HorizonDB capability diagnostic

This azd/Bicep lab observes the [fixed read-only capability
query](../managed/README.md#read-only-catalog-capability-diagnostic) on a fresh
Japan East HorizonDB primary. The diagnostic targets the existing `postgres`
database, not `edi_p2`. It does not create SQL objects, change privileges,
register an observer, run an EDI workload, or exercise failover.

## Boundaries and stage exits

Use only `edi-horizondb-p3-sql-diagnostic` in the approved subscription and
`rg-edi-horizondb-p3-sql-diagnostic` in `japaneast`. Do not modify the held,
calibration, WORM or shared environments. No new role assignments. Use one
unique `p3-sqldiag-YYYYMMDDtHHMMz` run tag and a UTC expiry no more than three
hours out. End guest work at least one hour before expiry and allow the
remaining time for independent status and separately approved cleanup. Tags
do not expire resources automatically.

| `AZURE_P3_SQL_DIAGNOSTIC_STAGE` | Exit criteria before continuing |
|---|---|
| `identity` | Only the dedicated RG and exact bootstrap UAMI exist. Independently record its resource, object, client and tenant IDs. The name matches the fixed SQL; the identity is unrelated to any other RG. |
| `private` | PG17, one 2-vCore node, no public access or password auth, and only the pinned Entra administrator. Verify the approved PE, NIC IPv4, zone group, DNS link and the canonical writer A record. No VM. |
| `install` | No VM identity, public NIC, inbound access, or default outbound access. Only the exact PE:5432 and temporary AzureCloud:443 for verified media transfer. Obtain the challenge-bound receipt for the two pinned ELF files extracted from signed Noble packages, the immutable guest inputs and one-shot unit. Deallocate the VM and verify no transfer is still running. |
| `closed` | Apply with the VM deallocated and still without any identity. Verify the subnet, NIC and NSG in ARM; only the pinned private destination TCP 5432 remains allowed for application traffic, and Azure platform DNS is explicitly denied. Briefly power on **before** the runtime window to get the effective rules and the early boot receipt. Deallocate again before `ready`. The NAT/public IPv4 still exist for cleanup, but the NSG no longer permits guest HTTPS. |
| `ready` | The same VM remains deallocated and has exactly the pinned bootstrap UAMI, after independent verification of the closed configuration. Reconcile what-if and readback after identical-input reapply before starting the VM. Do not reopen `install`. |

Use the existing subscription/location context workflow, current pins and a
fresh Provider validation and complete what-if for **each** stage. The
preprovision hook checks scope, transitions, VM deallocation, the canonical
writer and private DNS/IP binding, the previous NSG, and the required
installation/closure readbacks. It does not replace what-if or deployment
authorization. Set the stage, run and expiry variables (prefix
`AZURE_P3_SQL_DIAGNOSTIC_`, suffixes `STAGE`, `RUN_ID`, `EXPIRES_AT`). After
`identity` provide `BOOTSTRAP_OBJECT_ID` and `BOOTSTRAP_CLIENT_ID`. Use the
emitted `CLUSTER_NAME`, independently read `PE_IPV4` and `WRITER_FQDN`, and
the same throwaway ed25519 `SSH_PUBLIC_KEY` when needed. Do not bypass the azd hook.
Azure fabric traffic needed for the VM, including IMDS, is not ordinary
application egress. The NAT gateway and its public IPv4 are declared directly
so ARM Provider validation can resolve their attachment before deployment.
The public IP is for NAT only; neither subnet grants default outbound access.

## Guest launch and evidence

Follow the [guest runbook](guest/README.md) to prepare the fixed SQL, CA,
runner and approved 15-minute scope. Schedule `not_before` far enough in
the future for the identity-free `closed` boot, effective rules and receipt
collection, deallocation, then `ready` validation, apply and reapply. Enable
the systemd unit without starting it or rebooting during `install`. Do not
add any other service that consumes the identity.

[Azure only reports effective NSGs for a NIC attached to a running
VM](https://learn.microsoft.com/azure/virtual-network/virtual-network-network-interface#view-effective-security-rules).
After `closed` is applied and independently read back, use the same stage
variables plus the exact `RESULT_CHALLENGE` and `INSTALL_RESULT` (with the
`AZURE_P3_SQL_DIAGNOSTIC_` prefix). Run the one-shot closure helper from this
directory against the original approved scope file in its private directory:

```sh
python3 -EsB closed_boot.py --scope "$scope_file" --scope-sha256 "$APPROVED_SCOPE_SHA256"
```

The helper rechecks the applied stage, install receipt, identity-free VM and
network against ARM. The guard checks that the VM inventory and instance
view agree on the Azure `vmId` UUID. The helper confirms that exact VM is deallocated and reads its pre-start
serial output. Missing output or any existing diagnostic receipt marker
blocks the start. With more than five minutes before `not_before`, it submits
one `az vm start --no-wait` and obtains the effective NSG and exact early
receipt between two readbacks with explicit `PowerState/running` and
`provisioningState` in `Succeeded` or `Updating` for that VM (because the
closed NSG intentionally blocks `walinuxagent` status-blob uploads to `:443`
during `start/action`). During the bounded start poll, the helper waits
through a missing power state, `deallocated`, or `starting` for the exact VM
and expected identity. It preserves the first missing-power response as
evidence of the wait, not proof of readiness. If startup fails, it also
records the last recognized transitional view and its UTC timestamp in
`pending`. A rejected post-capture VM view also stays in `pending`, as
`running-confirmation.json`. Conflicting or failed provisioning states stop
the test. Updating or missing states cannot satisfy preflight or completed
deallocation.
The exact subnet NSG is required regardless of Azure's serialization of an
all-address selector (`0.0.0.0/0` plus `::/0`). One separate, in-scope Azure
administrative group is accepted only if it contains exactly the observed
`DefaultIPv6OutboundDeny` rule: outbound deny to literal IPv6 hosts only,
no permits or other administrative rules. Any other administrative group
shape or rule that can bypass the NSG stops the test.
Observation is capped at five minutes and ends at least two minutes before
`not_before` to reserve time for deallocation, even on failure. The helper
sends one deallocation request with the original 95-second timeout and
polls the exact VM's state read-only within the original 113-second total
cleanup budget, even if the request times out. An uncertain request is
not retried or qualified, even if the same VM is subsequently observed
deallocated; the terminal view stays in `pending`. Only verified
pre-window deallocation of the same VM publishes
`closed-boot/verified/{before.log,effective.json,boot.log}` and `closed-ok`, which binds
the early challenge to the `vmId`. Keep the VM ID, evidence timestamps and
input pins for independent review; local files are not Azure attestations.
The helper retains the first nonempty serial response without a matching receipt and
any rejected receipt in the private capture. Use `closed-boot/pending` only
for diagnosis, never to advance. Do not repeat the boot or use Run Command
after closure.
If deallocation cannot be confirmed, reconcile live power state before any
further action. [Azure reports a start operation's provisioning state
separately from VM power](https://learn.microsoft.com/azure/virtual-machines/states-billing).
A later Activity Log start success is useful for diagnosis but does not
substitute for the live bracket. Offline lifecycle tests use a mocked CLI;
they do not qualify a new live run.

Before `ready` or identical-input `ready` reapply, supply `RESULT_CHALLENGE`,
`INSTALL_RESULT`, `EFFECTIVE_NSG`, and `CLOSED_BOOT_LOG` to the hook using the
same `AZURE_P3_SQL_DIAGNOSTIC_` prefix. Use absolute paths under the directory
printed by the closure helper: the hook requires the readbacks from the same
private `closed-boot/verified` directory and a `closed-ok` receipt matching
the live VM UUID. The hook also checks the stored pre-start serial output for
receipt markers and revalidates `before.json`, `running.json`,
`running-confirmed.json` and `deallocated.json` for the same identity-free VM
generation with the required stable states. A `closed-ok` marker alone does
not qualify. Recreating the VM at the same ARM path does not qualify.
Do not copy receipts from a different run. A failed transfer must not prevent
deallocation or removing temporary HTTPS; it prevents attaching identity.

Have the independent reviewer capture the raw ARM models after each `ready`
apply, while the VM is deallocated and before any further operation. Use
the exact ready inputs and verified closure, and a fresh output directory
under the private scope directory for each capture:

```sh
python3 -EsB closed_boot.py --snapshot-ready "$CAPTURE_DIRECTORY" \
  --scope "$scope_file" --scope-sha256 "$APPROVED_SCOPE_SHA256"
```

The read-only command verifies the applied `ready` stage and confirms the
same VM and UAMI remain deallocated before and after the ARM reads. It
publishes the raw responses, both instance views and the digest atomically
under `CAPTURE_DIRECTORY/verified`. The two `verified` directories become
`FIRST_READY_READBACK` and `REAPPLIED_READY_READBACK`. The four models are
read via ARM using the paths and versions below, scoped to the approved
subscription and `rg-edi-horizondb-p3-sql-diagnostic`:

| File in each directory | ARM path suffix relative to the RG | API version |
|---|---|---|
| `group.json` | RG itself | `2025-04-01` |
| `vm.json` | `/providers/Microsoft.Compute/virtualMachines/vm-edi-horizondb-p3-sql-diagnostic` | `2025-11-01` |
| `nic.json` | `/providers/Microsoft.Network/networkInterfaces/nic-edi-horizondb-p3-sql-diagnostic-runner` | `2025-05-01` |
| `disk.json` | `/providers/Microsoft.Compute/disks/vm-edi-horizondb-p3-sql-diagnostic-disk-os-01` | `2025-01-02` |

```sh
python3 -EsB verify_azure_readback.py ready-reapply \
  "$FIRST_READY_READBACK" "$REAPPLIED_READY_READBACK" "$AZURE_P3_SQL_DIAGNOSTIC_RUN_ID" "$APPROVED_VM_ID"
```

Pin the lowercase `APPROVED_VM_ID` from the verified closure. Keep the two
captures and the comparison digest with the deployment results. The verifier
compares the four ARM models, including their links and run tags, and ignores
only top-level `etag`/`systemData` and NIC IP configuration `etag` metadata.
Stop on unexplained drift. This does not authenticate the files or replace the
complete what-if and independent inventory, network and power checks.

After the identical-input `ready` reapply and readback, run the same helper
with the exact `ready` inputs and original scope file. Supply both distinct
subscription deployment names from azd, in apply order, and the ARM
`properties.templateHash` pinned during independent Provider validation of
`ready`. Supply both ARM capture directories and the lowercase SHA-256
approved by the independent reviewer. Begin inside the approved UTC window
with more than five minutes remaining after the initial readbacks:

```sh
python3 -EsB closed_boot.py --runtime --scope "$scope_file" --scope-sha256 "$APPROVED_SCOPE_SHA256" \
  --ready-deployments "$READY_APPLIED_DEPLOYMENT" "$READY_REAPPLIED_DEPLOYMENT" \
  --ready-template-hash "$APPROVED_READY_TEMPLATE_HASH" \
  --ready-readbacks "$FIRST_READY_READBACK" "$REAPPLIED_READY_READBACK" \
  --ready-state-sha256 "$APPROVED_READY_STATE_SHA256"
```

The helper reads both deployment records directly from ARM. They must be
successful `Incremental` deployments in the pinned subscription and Japan
East, in order after the verified closure, with the approved template hash
and all eight `ready` inputs matching the current run. The helper also
recomputes the approved digest from both snapshots, then reads the same four
models directly from ARM. A mismatch blocks the runtime start. Both deployment
records, the current models and the digest stay in the private capture. The
independent what-if and review are still required; none of these sequential
reads substitute for a change freeze during the trial.

The helper uses `check-scope.sh --verify-ready` to require the **applied**
`ready` stage and the same scope directory's verified `closed` evidence.
It requires the deallocated VM to have exactly the pinned UAMI and its
current console to contain the exact early receipt and no runtime receipt.
It records one local attempt, starts the VM asynchronously once, then
checks the same VM UUID, identity and running state before and after
collecting the live effective NSG and one
challenge-bound five-bit receipt from [managed VM boot diagnostics](https://learn.microsoft.com/azure/virtual-machines/boot-diagnostics).
It reserves at least two minutes of the UTC window for deallocation and
publishes `runtime-boot/verified/observation.txt` only after successful
deallocation readback within the window. Do not reuse
`runtime-boot/pending` or retry an uncertain operation. Keep raw serial logs
private, out of CI and the shared evidence record. Do not enable Run Command
egress or open ingress to collect results.

Record independent ARM endpoint/identity/rules and deployment proofs, the
`postgres` target, the run and challenge, immutable input hashes, the redacted
line and the VM deallocation readback. After exact deletion
approval and a fresh inventory/lock and deployment-state check, verify the
dedicated RG and assets are absent in both ARM and Azure Resource Graph.
The result is a catalog snapshot, not evidence that observer registration,
role privileges in `edi_p2`, or the P3 EDI acceptance criteria passed.

## Cost and status

Japan East retail estimate: 2 HorizonDB vCores USD 0.412812/h, Linux
`Standard_D2as_v5` USD 0.112/h, [Standard NAT](https://azure.microsoft.com/pricing/details/azure-nat-gateway/)
and one Standard IPv4 about USD 0.05/h, [one private endpoint](https://azure.microsoft.com/pricing/details/private-link/)
about USD 0.01/h, plus prorated E4 LRS disk, private DNS, and small SQL,
backup and transfer volumes. Budget **about USD 3 for up to 3 hours** under
these assumptions; proposed operational ceiling **USD 10**, not an Azure
hard limit. Actual charges, egress, taxes and cleanup delay may differ.

The first Japan East run verified the exact bootstrap UAMI, private Entra-only
PG17 and Private Endpoint/DNS, then deployed the identity-free VM. The
installer rejected the actual Azure image's dependency plan. No identity
was attached and no query ran. The VM was deallocated and the temporary
HTTPS rule removed via azd; ARM verified the closed configuration, not
the effective rules of a running VM. After separate approval, ARM and
Azure Resource Graph confirmed removal of the dedicated RG and all 13
inventoried resources.

The one-shot path was exercised across two offline Ubuntu boots with
simulated IMDS and SQL responses. The replacement client extracts just
`psql` and `libpq.so.5` into an app-specific, root-owned directory. A signed
Ubuntu 24.04 amd64 fixture with no NIC verified private library resolution,
first install and identical-input reapply without Perl or dpkg database
changes, tamper rejection, and the early systemd receipt before any attempt.
Loopback tests accepted TLS 1.3 with password authentication and rejected
the wrong CA, a hostname mismatch, TLS 1.2 and omitted authentication.

The replacement passed the loader and install receipt gates on the fixed
Azure image. The VM was deallocated and azd removed temporary HTTPS. During
the identity-free verification boot, Azure accepted the start but the
synchronous CLI call timed out before effective NSG collection. The early
receipt was recovered after deallocation; it cannot substitute for effective
rules measured while running. `ready`, identity attachment, IMDS and SQL
were not attempted. After separate approval, ARM and Resource Graph confirmed
removal of the dedicated RG and all 13 inventoried assets at `03:11:15Z` on
2026-11-30. Neither this run nor the local fixture qualifies P3 EDI.

The next run again installed the exact client, deallocated the VM, and removed
temporary HTTPS through azd/Bicep. Azure accepted the single asynchronous
closure start, but the first instance view had no power state and the
collector stopped before measuring effective rules. Azure confirmed the
VM was deallocated and still without identity at `12:28:22Z` on 2026-11-30.
The collector now waits for this transient response within its existing
deadline. That change is qualified offline only; the live attempt was not
replayed, and `ready` and SQL were not attempted.
After separate approval, ARM and Resource Graph confirmed removal of the
dedicated RG and all 13 inventoried assets at `12:36:26Z`. A fresh approved
run is required to qualify the live closure and SQL stages.

On 2026-12-01, the next run qualified the install and the bounded start
poll in Azure, then collected the effective rules while the VM was running.
The response included a separate administrative IPv6 deny and dual-stack
wildcard selectors. The former verifier rejected it before collecting the
early receipt. ARM confirmed that the same VM was still identity-free and
deallocated. The updated verifier accepts the observed deny-only response
offline and still rejects administrative permits. This does not publish
closure evidence or authorize replay. `ready` and SQL were not attempted.
After separate approval, ARM and Resource Graph confirmed removal of the
dedicated RG and all 13 inventoried assets at `01:05:56Z`.

On 2026-12-05 (`p3-sqldiag-20261205t0920z`, challenge `e6b6a075639285e208e3bfc22bb8a21f`),
after updating the running-instance-view gate to accept `PowerState/running`
with `provisioningState` in `("Succeeded", "Updating")` while requiring
`Succeeded/deallocated` before and after boot, and accepting an empty
`userAssignedIdentities` map entry `{}` on a deallocated VM before its first
boot with the attached bootstrap identity, the full five-stage sequence
(`identity` → `private` → `install` → `closed` → `ready` + `ready-reapply`)
completed end-to-end in Japan East (`rg-edi-horizondb-p3-sql-diagnostic`).
Both `closed_boot.py` (`runtime-evidence/closed-boot/verified`) and
`closed_boot.py --runtime` (`runtime-evidence/runtime-boot/verified`)
qualified in live Azure against HorizonDB PostgreSQL 17 cluster
`azhdp3sqldiagwsu2annwbj26g` (`10.65.0.68`), producing the exact read-only
catalog capability observation:
`p3-sqldiag:e6b6a075639285e208e3bfc22bb8a21f observer-capability-observed owner-bootstrap=0 owner-catalog=1 owner-superuser=1 public-execute=1 public-usage=1`.
After sealing `deletion-inventory/proof.sha256` (`db0f5a79c39aec488bb494ae4b0a409c1579b4c363756932a28696466279bfed`,
13 exact resources), ARM and Resource Graph confirmed complete removal of
`rg-edi-horizondb-p3-sql-diagnostic` and all 13 assets (`deletion-verified/proof.sha256`:
`32d056bcd3ca9f5388148757e33b2dd38fc6cfcda38d51d68feed430dd00f502`).

