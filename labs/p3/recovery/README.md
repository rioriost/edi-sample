# P3 recovery rehearsal evidence

This offline check is for synthetic PITR or regional DR rehearsals. It checks
continuity and timing; it does not restore HorizonDB, verify a live fence,
approve a real cutover, or perform any Azure or partner operation.

**Azure regional DR (optional, after P6 is complete):** HorizonDB is not GA
in Japan West, so the Azure regional DR exercise has not been run. Consider
it only after P6 is complete and HorizonDB is GA in Japan West. It is not
a general exit criterion for P3 through P6. Japan East zonal HA and
same-region PITR remain P3 exit criteria. The local rehearsal evidence below
is retained, but is not proof of Azure regional DR. Production that relies
on regional DR needs a separate design decision, live validation against
the same targets, and approval.

The checks use Python 3.11 or later and separate receipts. The JSON contracts are illustrated in
[`test_verify_recovery.py`](test_verify_recovery.py):

| Receipt | Required facts |
|---|---|
| Source | `incidentUtc`, old `routingEpoch`, and ordered `checkpoints` from an independent, durable pre-incident record. For measured recovery use `version: 2`, `sourceClosedUtc` and `checkpointCount` as described below. `unknownDeliveries` and `confirmedDeliveries` come from independent sender/partner receipts through the old egress fence, including any effects absent from the restore. |
| Recovery | `previousEpoch`, new `routingEpoch`; `oldFenceUtc` with `ingress`, `writes`, and `egress`; `restoreStartedUtc`, `restoreReadyUtc`, `newEgressFencedUtc`, `newEgressEnabledUtc`, `reconciledUtc`, `approvedUtc`, `routedUtc`; `probeDeliveryId`, `intakeSucceededUtc`, `deliveryAckedUtc` for one fresh synthetic round trip; and `checkpoints`, `heldUnknownDeliveries`, `retainedConfirmedDeliveries`, `emittedDeliveries` from the recovered side. `emittedDeliveries` contains one `{deliveryId, sentUtc}` record per outbound attempt through the probe ACK, including failed or uncertain attempts. |

Use the actual sender's dispatch timestamp from the recovered side, not
the ACK or readback time. An independent capture must cover the fenced
period as well as resumption; do not filter out attempts from before
enablement. Every recorded dispatch must be between `newEgressEnabledUtc`
and `deliveryAckedUtc`, inclusive. The probe's dispatch must also follow
its successful intake. ID-only historical receipts are insufficient to
establish this ordering and are rejected.

Use UTC timestamps ending in `Z`. Checkpoints carry a contiguous `sequence`
starting at 1, `committedUtc`, and lowercase SHA-256 `digests` of the
independently observed `db`, `blob`, `audit` and `partner` effect records. Use
stable lowercase SHA-256 identifiers of synthetic logical deliveries, not
per-attempt IDs. The verifier requires an exact source prefix, not just a
latest timestamp. It rejects missing systems, incorrect cutover ordering,
and any recorded re-emission of an unresolved or confirmed delivery.

For a measured same-region run, record the actual commit timestamps, with
the last at or before `incidentUtc`; do not invent an incident-time commit.
`sourceClosedUtc` is when the independent source record is closed, no
earlier than the incident or the last old-path fence and no later than
reconciliation. `checkpointCount` is the positive count of the complete
source sequence. Both fields are bound by the approved source SHA-256; a
digest cannot establish that the source custodian captured the full scope.
The versionless synthetic form instead requires the last checkpoint at the
incident boundary and is not measured recovery evidence.

Read `retainedConfirmedDeliveries` independently from the recovered
dispatcher's durable suppression record at reconciliation, before routing
or egress resumes. It must match all old confirmed deliveries in the
rehearsal scope, including external confirmations newer than the restored
database checkpoint. Do not copy the source receipt into this field: the
purpose is to catch confirmations missing from the new dispatcher even
when no duplicate was sent during the probe. An ID that has not been
confirmed must not be added as confirmed to suppress legitimate work.

For the synthetic P2 lab, [`project_suppression.py`](project_suppression.py)
can produce both lists from the existing
[read-only SQL inventory](../edi-ha/sql-observer/README.md). From a
complete, independently approved snapshot, take just the `delivery`,
`delivery_attempt`, and `ack` arrays in `tables` without changing the rows:

```sh
jq -e '.tables | {delivery, delivery_attempt, ack}' observer.json > delivery-tables.json
python3 -EsB labs/p3/recovery/project_suppression.py delivery-tables.json
```

Feed only the complete agreed rehearsal scope; never combine unverified
snapshots or substitute empty rows for an unavailable observer. The
projection rejects more than 64 rows per table, any `sending` row, and
missing or contradictory attempts and ACKs. `transport_confirmed` needs
an accepted transport ACK; functional or business ACKs alone do not count.
The logical ID is SHA-256 of the compact ASCII JSON array
`[tenant_id,agreement_id,message_key]` with no trailing newline, independent
of the attempt UUID. Use the same ID encoding for the source receipt and
new attempts. The projection neither queries nor changes the database,
authenticates the snapshot, nor creates a hold or a confirmation.

## Derive checkpoints from independent readbacks

Use the four recovered-system readbacks to derive the common checkpoint
prefix, rather than copying the checkpoint list from the source receipt.
Each readback is a JSON object with exactly `version: 1`, `system` (one
of `db`, `blob`, `audit`, `partner`), `sourceSha256` (the hash of the
exact source receipt), `routingEpoch` (the new epoch), and `checkpoints`
(ordered `{sequence, digest}` rows from that system). Compute each digest
from the independently observed effect, with the same encoding as the
corresponding source record.

The independent reviewer pins an input approval with exactly `version: 1`,
`sourceSha256`, `routingEpoch`, and `readbackSha256` (the exact four
system names and their file hashes). Obtain that approval file's digest
through the trusted approval channel. This approval selects evidence only;
it does not authorize resumption.

```sh
python3 -EsB labs/p3/recovery/derive_checkpoints.py source.json \
  --checkpoint-approval checkpoint-inputs.json \
  --checkpoint-approval-sha256 "$APPROVED_CHECKPOINT_INPUTS_SHA256" \
  --db db.json --blob blob.json --audit audit.json --partner partner.json
```

The report includes the number verified per system and the common
`checkpoints` array. A system may end earlier than the others, but gaps,
divergent digests (including beyond the common prefix), a different epoch,
or no common checkpoint make the tool exit `2` with no report. A
successful report does not mean the RPO target was met. Use its exact
`checkpoints`, `previousEpoch`, and `routingEpoch` in the reconciliation
receipt below and preserve the inputs and report for independent review.
The reported counts also show which systems have a later suffix; handle
any such effects in the separate suppression and reconciliation checks.
The tool only checks file binding and structure; it does not authenticate
the observers or prove that a digest came from a live service.

## Pin same-region objectives

For a same-region rehearsal, require `--objectives FILE` and
`--objectives-sha256 SHA256` together with all four approved readbacks.
The objectives file is a JSON object with exactly `version: 1`,
`scope: "same-region"`, `sourceSha256` (the hash of the exact source
receipt), `routingEpoch` (the new epoch), `rpoLimitSeconds`, and
`rtoLimitSeconds`. The limits are positive integers in `1..2147483647`;
the recovery owner approves the actual values. Obtain the expected SHA-256
out of band; do not hash an unreviewed file and treat the result as approval.
The regional DR candidates are not same-region defaults.

Use the same file and pin throughout. A v2 source requires the pinned
objectives and all four pinned readbacks. For measured recovery, require
`sourceVersion: 2` and the trusted `objectivesSha256` in each verdict,
not a synthetic pass. The final cutover approval must
include this field as well as the source, reconciliation, and readback
approval pins. Choosing objectives does not approve cutover.

## Check while egress is fenced

```sh
python3 -I -B labs/p3/recovery/verify_recovery.py --pre-resume \
  --checkpoint-approval checkpoint-inputs.json \
  --checkpoint-approval-sha256 "$APPROVED_CHECKPOINT_INPUTS_SHA256" \
  --objectives objectives.json --objectives-sha256 "$APPROVED_OBJECTIVES_SHA256" \
  --db db.json --blob blob.json --audit audit.json --partner partner.json \
  source.json reconciliation.json
```

Use the same source receipt as for the final check. The reconciliation
receipt contains the restored `checkpoints`, `heldUnknownDeliveries`, and
`retainedConfirmedDeliveries`, plus `previousEpoch`, `routingEpoch`,
`oldFenceUtc`, `newEgressFencedUtc`, `restoreStartedUtc`, `restoreReadyUtc`,
and `reconciledUtc`. The check recomputes the prefix and compares it
and both epochs against the reconciliation receipt. It also checks
suppression, fence and restore ordering, and the applicable RPO limit.
Do not supply final approval, routing, egress enablement,
probe, or outbound evidence at this stage. A passing result says nothing
about RTO or fence enforcement and is not authorization to resume.
A passing report includes `sourceSha256`, `reconciliationSha256` and
`checkpointInputApprovalSha256`. Preserve the exact input files. An
independent approver reviews the receipts and records a separate
`approval.json` with those three fields, `objectivesSha256` in
same-region mode, and the actual `approvedUtc`.
Obtain the SHA-256 of that approval file through the trusted approval
channel for this drill and routing epoch. Do not derive the trusted pin
from the file supplied by the recovery operator.

## Check cutover approval before changing routes

For a v2 source, use the same inputs and the independently supplied final
approval while both old routes and new egress are still fenced. Read the
current routing epoch independently from its authoritative controller;
do not copy `previousEpoch` from the receipt being checked.

```sh
python3 -I -B labs/p3/recovery/verify_recovery.py --check-approval \
  --current-routing-epoch "$CURRENT_ROUTING_EPOCH" \
  --checkpoint-approval checkpoint-inputs.json \
  --checkpoint-approval-sha256 "$APPROVED_CHECKPOINT_INPUTS_SHA256" \
  --objectives objectives.json --objectives-sha256 "$APPROVED_OBJECTIVES_SHA256" \
  --db db.json --blob blob.json --audit audit.json --partner partner.json \
  --approval approval.json --approval-sha256 "$APPROVED_RECEIPT_SHA256" \
  source.json reconciliation.json
```

The check recomputes passing pre-resume evidence and binds it to the
approval, including the readback and objective pins. It rejects an
approval dated before reconciliation or after the synchronized local
UTC clock, a different current epoch, and legacy synthetic receipts.
Use only a passing `cutover-approval` result with the expected approval
pin and old/new epochs. Keep its `approvedUtc` and evidence pins unchanged
for final verification. No outbound evidence is required yet.

This is an offline check, not a routing operation or a one-use latch.
The controller still has to hold the fences and enforce the expected epoch
at the change itself; a supplied epoch or a valid file cannot prove live
state. The RTO target is assessed after the fresh ACK.

## Verify after resumption

```sh
python3 -I -B labs/p3/recovery/verify_recovery.py \
  --checkpoint-approval checkpoint-inputs.json \
  --checkpoint-approval-sha256 "$APPROVED_CHECKPOINT_INPUTS_SHA256" \
  --objectives objectives.json --objectives-sha256 "$APPROVED_OBJECTIVES_SHA256" \
  --db db.json --blob blob.json --audit audit.json --partner partner.json \
  --reconciliation reconciliation.json --approval approval.json \
  --approval-sha256 "$APPROVED_RECEIPT_SHA256" source.json recovery.json
```

Final verification rechecks the verified prefix and requires the same
checkpoint input approval and objectives, even if different files would
produce the same verdict. The final receipt must repeat the approved
reconciliation values unchanged and use the approved UTC timestamp. It
must still supply the actual post-resume probe ACK and outbound attempt
times. Changing a checkpoint, fence time, or suppression set requires a
new review while egress is fenced, not an edit to the approved evidence
after sending.

Legacy synthetic candidate mode omits both objectives options and the
`objectivesSha256` approval field. It can also omit all six checkpoint
options for a file-only check. That checks the supplied prefix, not four
readbacks, and its final approval has only `sourceSha256`,
`reconciliationSha256`, and `approvedUtc`. It is not four-system evidence.

## Evidence limits

RPO is the incident time minus the last verified contiguous commit; RTO is
the incident time to the fresh delivery ACK after successful intake.
Without pinned objectives the limits are the **candidate** 15 min and
4 h for synthetic exercises, not Azure guarantees or authorization to
accept data loss. Exit `0` means the supplied
evidence met the local checks and the applicable targets (RPO before
resume, both afterward); `1` means the pre-resume RPO or final RTO target
failed; `2` means evidence was invalid, including an approval check or
final verification without a valid passing pre-resume receipt. The pin binds the file bytes; it does
not authenticate an approver or establish receipt provenance or actual
fence enforcement. Never use a calculated RPO or timestamps in a file
as permission to resend.

## Local Rust restore test

Run `bash scripts/test-edi-local.sh --p3-recovery` with the PostgreSQL 17
server tools (set `PG_BIN` if needed), compatible `psql` and
`pg_basebackup`, Python 3.11+, and Rust 1.89+ for the fixture's file locking.
Both clusters use distinct private Unix sockets inside the same disposable,
checkout-local `target` directory. Use a short checkout path. The synthetic
partner uses an ephemeral loopback HTTPS listener.

The test takes a physical base backup before either transport ACK and
captures a UTC recovery target between the two ACKs. At the simulated
incident it stops the source HTTPS gateway after a successful authenticated
intake and verifies refusal at the same endpoint. Separate loopback TCP
relays serve as the source and recovered partner routes. The source relay
passes both earlier dispatches, then refuses new connections before TLS,
while the recovered relay starts closed. Both refusals are observed and
neither appends to the partner journal. The still-live source database
accepts a permitted no-op `UPDATE` from each tenant, then the harness
disables new connections and terminates both sessions. It checks that they
cannot execute the same statement or reconnect. Each refusal is timed
separately before restoring through archived WAL to a separate instance.
The restore pauses read-only at the target. It must replay past
the base backup, retain the first Rust ACK with its original transaction ID
and commit time, match both tenant observer snapshots at the target, and
exclude the later attempt and ACK. The later delivery is queued again in the
restored copy, so the pre-resume check refuses egress before reconciliation.
The test promotes the restored instance for repair without advancing the
replay LSN. This is separate from releasing application egress.

The fixture supplements the missing confirmation atomically from a local
source record, keeping the original attempt UUID and receipt timestamp.
A mismatched payload or colliding attempt UUID leaves the copy unchanged.
Both tenant observers confirm the DB repair. After replay, the old UUID
still correlates a follow-up business ACK without permitting another send.
A restarted Rust session cannot acquire another attempt for a confirmed or
`UNKNOWN` delivery; a legitimately queued delivery can still acquire one.
The repair SQL is test-only and uses the disposable bootstrap role.

The four-readback gate uses actual SQL observer rows for the DB component.
Each of the two test checkpoints hashes the transport-confirmed delivery,
its original attempt UUID, accepted transport ACK, the published outbox
row with its stored payload digest, and the inbox's raw object hash.
The source and restored rows come from separate queries. The late
delivery is absent from the valid prefix after restore and joins it only
after reconciliation; the confirmed-delivery suppression check still
blocks resumption before that repair.

For the Blob component, the drill reads the exact tenant and content key
from the source SQL observer, then hashes actual envelope bytes read
from two separate directories using the existing filesystem `RawStore`.
After DB repair, the late object is still missing from the recovered
tenant: the bytes under another tenant's key do not count, the common
prefix remains at one, and the synthetic timeline fails RPO at 1,200 s.
A same-length corrupted copy under the correct key yields no readback.
Only restoring and reading the exact bytes in the correct namespace can
satisfy the object check. This tests the local object copy, not the
Azure Blob SDK, Azure authorization, or independent storage failure
domains.

The real Rust dispatcher sends both synthetic confirmations to the
local TLS peer before the restore. The peer hashes the bytes it
received and syncs its own journal before replying with the matching
attempt ID. At reconciliation, the test binds an ordered read of that
journal to the original attempt IDs and payload hashes from the source
SQL observer. With DB and raw objects intact, the real one-entry
snapshot from the recovery target still fails the synthetic RPO at 1,200 s. The
current journal is required to advance the common prefix to two.
Calling the restored dispatcher again returns `not-authorized` for both
deliveries and does not append another receipt.

The [test-only audit adapter](rehearse_audit_export.py) uses the existing
capture and export ledger to export real Rust audit events to two
durable local batch objects. It reads the exact retained batch bytes
independently of SQL, verifies the objects, and selects the `received`
and `applied` records for the two scoped orders. The first-batch-only copy fails the
synthetic RPO even when the DB, raw and partner components are intact.
A later batch without the earlier one, or an earlier batch's bytes
under the later object's name, is invalid. Only a separate, complete
audit copy passes the four-way gate.

After the full two-checkpoint pre-resume check passes, the harness creates
a separate test approval pinned to the reconciliation, four readbacks,
and fixture objectives (RPO 30 s, RTO 300 s, not approved Azure targets).
The controller rejects a cutover before the source route is fenced. The
recovered gateway starts behind a closed loopback relay. A wrong expected
epoch leaves both recovered routes fenced, with no intake row or raw
object. Two contenders check the same approval against the
controller's current epoch, then race to compare and advance it. The
relays read the same epoch and admission phase from a private authority
directory outside both PostgreSQL data trees. The controller serializes
the comparison and transition using a separate lock file, then syncs
and atomically replaces the state file before releasing the lock. Only
one contender wins. An independent process reopening the authority after
the switch sees the new epoch, rejects the old approval's transition,
and still denies both egress routes.

The gateway rejects an invalid credential through the relay, then accepts
and stores a fresh authenticated order. Recovered egress still refuses a
connection with the order queued. Only the winning contender has the
permit to open egress. The Rust probe then times the start of its HTTPS
request and checks the echoed UUID before committing the transport ACK.
The SQL readback binds the new attempt to the native ACK commit time.
The partner journal gains exactly one receipt with the same UUID and
payload hash; a later retry is denied.
The old intake, DB, and egress still refuse traffic after this resumption.
The final verifier uses the same pinned inputs, reports the time to the
new ACK commit, and rejects a receipt that places the probe send before
egress enablement. A relay reopened against the same directory still
routes to recovered intake. Removing the state then closes all three
relays, and reopening or reinitializing that directory fails.

The local stores and peer share the Mac Studio or CI runner with the
test; they are not Azure services, a real external partner, or independent
failure domains. The audit copy is not WORM. The gates cover only the
exercised local paths: the old relay is idle at the cut and this does not
test draining in-flight partner traffic, host-wide egress policy, or Azure
route changes. The incident, refusals, restore, intake, send, and ACK use
local clocks. The approval and the private local file authority are
fixture-only. The exercise does not cover power loss, restoration of an
older but valid authority file, replacement of the authority directory,
or a persistent authorization to open egress if the winning process
dies before doing so. A live controller must protect the epoch against
rollback and reject stale changes at the actual distributed route switch.

The drill uses the **age at the simulated incident of the last source
transport-ACK commit in the verified four-system prefix** as its measured
v2 RPO. It samples the incident using the source DB's `clock_timestamp()`.
With `track_commit_timestamp` on in the disposable server, a separate
read-only SQL query reads `pg_xact_commit_timestamp(xmin)` on each scoped
accepted transport ACK before fencing the source. Independent reads
identify the same attempt UUIDs in the restored and reconciled copy.
Physical replay preserves the early commit time. The fixture repair
inserts a new late ACK tuple, so the calculation uses the matched
**source** commit, not the repair time or the application's `received_at`.
It reports both the one-checkpoint prefix after PITR and the two-checkpoint
prefix after fixture repair and complete readbacks. Losing any one of the
late raw, audit, or partner readbacks still leaves the one-checkpoint age
even after the DB repair. The one-checkpoint native calculation is
diagnostic; even if it meets the target, the harness keeps egress fenced.

The drill compares the v2 verifier's pre-resume and final RPO to the
matched source ACK and the final RTO to the new ACK commit. This measures
the two scoped local checkpoints, not the age of the requested PITR cutoff
or the commit times of other systems. A separate versionless timeline
retains the deterministic 1,200 s loss failures. The drill proves the
local physical PITR, route fences, and reconciliation sequence, not
end-to-end EDI PITR, network fencing, or RPO/RTO on Azure.

The `rust-evidence` job in [Infrastructure CI](../../../.github/workflows/infra-ci.yml)
runs the same command on pull requests and pushes to `main`. It builds a
SHA-256-pinned PostgreSQL 17.12 release into the runner's temp directory.
The same build supplies the server and client tools, with no system
PostgreSQL service, Azure credentials, or remote database.
