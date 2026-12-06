# P3 audit export ledger (local PostgreSQL 17)

Run the disposable Unix-socket lab from the workspace root as a non-root
user. Set `PG_BIN` to PostgreSQL 17 server tools (or put them on `PATH`);
`psql` may come from `PG_BIN` or `PATH`. Python 3 checks the restricted
[socket collector](../../README.md#one-shot-local-reconciliation-collector):
backlog alerts, a drained ledger is healthy, and a denied read is undetermined.
The default harness also verifies that separate collector processes stage
one notice per open reason and that a denied read cannot close a backlog notice.

```sh
PG_BIN=/path/to/postgresql17/bin bash labs/p3/audit/export/db/test-export-ledger.sh
PG_BIN=/path/to/postgresql17/bin bash labs/p3/audit/export/db/test-export-ledger.sh --worker
PG_BIN=/path/to/postgresql17/bin bash labs/p3/audit/export/db/test-export-ledger.sh --non-superuser
```

The harness starts a socket-only `edi_p2` instance in a private directory
and stops and removes it on exit. Use a short checkout path for the socket.
To put only the socket outside the checkout, set `PG_LAB_SOCKET_DIR` to
an existing short absolute directory you own with mode `0700`. Port 5432
must be unused in that directory.
The default checks use live native EDI writes, overlapping SQL sessions,
an interrupted claim, and a late commit with an earlier transaction
timestamp. Reconciliation checks cover rollback visibility, pending replay,
inconsistent associations, caller isolation, and reapply. The harness also
uses a pristine database copy to verify Blob binding, lock ordering, and
function-only access. The default run also needs `/usr/bin/ssh-keygen` to
verify both original SQL receipts against separate synthetic ACKs while
PostgreSQL is stopped. A function-only reader cannot see the receipt in
an open transaction or after rollback, and swapping the two committed
receipt files fails verification.
`--worker` additionally requires Python 3.11+: it
denies acknowledgement after publication, retries the worker, and checks
the reconciliation state, file bytes and inode, and confirmed SHA-256.
It also checks that a bound local sink is rejected before claim, and runs
two real source rows through the worker and a controlled Blob client to an
actual ledger acknowledgement.

Set `P3_NOTICE_BLOB_PYTHON` to an absolute Python path with the pinned
[Blob SDK dependencies](../requirements-blob.txt) to run the credential-free
delivery rehearsal in the default harness. The PR/main workflow sets this
automatically. It sends the original backlog and collection-denial IDs
through the SDK's in-process HTTP fixture, loses the first create response,
and verifies exactly two creates, two committed receipts and two locally
signed ACKs with `/usr/bin/ssh-keygen`. No Azure connection or real operator
ACK is involved.

`002_export_ledger.sql` follows the unmodified P2 SQL migration and
`001_capture.sql`. Apply with `psql` as the direct owner of the disposable
database, not to an Azure or production database. The harness creates
the fixture login `edi_p3_export_runner` and grants it the NOLOGIN group
`edi_p3_audit_export_executor` with `INHERIT TRUE, SET FALSE`. The group
has database connect, schema usage, and execution of the ledger functions
only. A separate NOLOGIN export owner reads the capture view
without access to its base table or the native EDI tables.

Use READ COMMITTED and commit each claim before external I/O:

```sql
SELECT edi_p3_audit_export.claim_batch(100);
SELECT edi_p3_audit_export.mark_verified(batch_id, lowercase_sha256);
```

The claim is JSONB `null` or `{"batchId": <positive bigint>, "records": [...]}`.
The seven capture fields are strings; `occurred_at` uses UTC and six decimal
digits. New batches have one to 100 records ordered by the four C-collated
event-key fields. A pending batch is returned unchanged even if the
requested limit differs or more rows commit. Claim and acknowledgement
serialize until transaction end. Assignment uses the durable event primary
key, not a sequence or timestamp watermark. The first valid acknowledgement
and repetitions with the same digest return true; missing or conflicting
acknowledgements return false, and invalid input raises an error.

The ledger records the worker's asserted digest; it cannot check the sink
itself. There is no retention or stale-batch remediation, cloud identity,
WORM, or on-call alerting here. Privileged local administrators can change
the ledger, and a stuck pending batch blocks later export until resolved.

`005_delivery_ack_export.sql` is a separate, one-time
[opt-in ACK-only migration](../README.md#opt-in-delivery-ack-export-local-only).
It requires `capture/002_delivery_ack_capture.sql`, not this v1 ledger
or the v1 Blob binding. Without `ack_blob_binding` the ACK ledger is
permanently filesystem-only. The [offline Blob candidate](../README.md#offline-delivery-ack-blob-candidate)
opts in at install, before any claims; it binds a generated ACK prefix and
exact Blob account/container and identity roster. The Blob overloads of
`claim_batch` and `mark_verified` require this exact `jsonb` binding in
addition to the ledger ID; filesystem calls cannot use a Blob ledger.
`record_blob_write_intent` serializes with claims and acknowledgements and
requires that same binding, `fsync=on`, and `synchronous_commit=on`. A new
intent for a pending batch returns true; a matching existing intent
returns false and a mismatch raises an error. The worker must confirm the
transaction committed before opening the sink. Blob acknowledgements
require the saved intent digest, but SQL cannot attest to the readback.
The writer and checkpoint reader retain function-only access in the
disposable fixture. Do not add `005` to v1 deployment or recovery scripts.

## Non-superuser DDL rehearsal

`--non-superuser` runs `rehearse-non-superuser.sql` in a fresh PostgreSQL 17
fixture with no TCP listener and a private Unix socket. It does not relax
the direct-superuser database-owner guards in `002`, `003`, or `004`.
Both routes use the same internal ledger, Blob binding, and
reconciliation SQL bodies; the `_*.sql` files are not migration entrypoints.

Bootstrap creates the isolated P2 fixture, login roles, and ownership
assignments. The capture installer uses the existing capture rehearsal;
the capture owner grants the export owner access only to the `events` view.
The export manager creates three NOLOGIN roles (owner, executor, reconciler),
then loses `CREATEROLE`. Its PostgreSQL 17 creator edges are `ADMIN TRUE,
INHERIT FALSE, SET FALSE`. For each install or reapply, the manager grants
the separate database-owner installer `SET TRUE, INHERIT FALSE, ADMIN FALSE`
on the export owner and revokes that edge on exit. Only the installer runs the
DDL, assuming the NOLOGIN owner transaction-locally. The manager is trusted:
its ADMIN edges let it delegate access again. The installer remains the
owner of the disposable database, not of the ledger schema or objects.

The rehearsal verifies rollback on failed binding, unbound install,
binding with a synthetic label, scoped function-only runtime ACLs, and native
tenant writes through capture, claim, SHA-256 acknowledgement, and aggregate
health. Reapply must keep the binding ID, pending payload, verified digest
history, and role edges. No Azure service, credentials, or remote SQL is
used. This does not qualify HorizonDB or any managed-service bootstrap,
remote deployment, sink verification, or production access model.

## Optional Blob binding

A local-only ledger does not need `003_blob_target.sql`; an absent
`blob_target()` means it is unbound. To use the dedicated Blob sink, apply
`003` after `002` as the same direct PostgreSQL 17 socket-lab owner,
before any batch has been claimed or acknowledged:

```sh
psql -X --no-password --host "$SOCKET_DIR" --port 5432 \
  --username edi_bootstrap --dbname edi_p2 --set blob_account=myauditlab01 \
  --file labs/p3/audit/export/db/003_blob_target.sql
```

`blob_account` is required and must be 3–24 lowercase ASCII letters or
digits. The executor can run `SELECT edi_p3_audit_export.blob_target()`
to read exactly `{"account":"myauditlab01","ledgerId":"<32 lowercase hex digits>"}`.
The ID is a randomly generated UUID without hyphens. Reapplying `003`
with the same account preserves the ID even after export; a different
account requires a fresh ledger. The executor has no direct access to
the binding table and cannot provision or change the binding.

Binding uses the worker's transaction advisory lock and the ledger's
claim lock to prevent race conditions during setup. Use only the dedicated
`audit-worm` container with a bound ledger; do not use the local sink
after binding. This migration records the destination locally and does
not provision, contact, or write to Azure.

## Local reconciliation health (P3 plan §10)

**Local PostgreSQL projection only.** This package can surface unassigned,
pending, or inconsistent audit records. It is not independent source
reconciliation, external Blob/WORM readback, or proof of alert delivery to
an on-call recipient.

Apply `004_reconciliation.sql` after `002`, with or without the optional
Blob binding, as the same direct PostgreSQL 17 socket-lab owner:

```sh
psql -X --no-password --host "$SOCKET_DIR" --port 5432 \
  --username edi_bootstrap --dbname edi_p2 \
  --file labs/p3/audit/export/db/004_reconciliation.sql
```

Reapply preserves existing ledger state. Grant
`edi_p3_audit_export_reconciler` (NOLOGIN) only to a separate lab login,
such as the harness's `edi_p3_reconcile_runner`, with
`WITH INHERIT TRUE, SET FALSE`. Do not grant it to tenants, capture readers,
or export callers. Its grants are limited to database connect, export
schema usage, and execution of this read-only function; it cannot read the
source or ledger tables, inspect the Blob destination, claim or acknowledge.

```sql
SELECT edi_p3_audit_export.reconciliation_health();
```

The function always returns one JSONB object, including on an empty ledger:

```json
{
  "schemaVersion": 1,
  "sourceEvents": 0,
  "unassignedEvents": 0,
  "pendingEvents": 0,
  "verifiedEvents": 0,
  "inconsistentEvents": 0,
  "orphanedAssignments": 0,
  "inconsistentBatches": 0,
  "oldestUnverifiedEventAtUtc": null
}
```

All counts are nonnegative integers from one statement snapshot. The
four event states partition `sourceEvents`, the visible committed audit
events: `unassignedEvents` have no claim; `pendingEvents` and `verifiedEvents`
belong to consistent batches without and with a recorded worker
acknowledgement, respectively; `inconsistentEvents` have claims into missing
or inconsistent batches. `orphanedAssignments` counts claims without a
source event or a batch. `inconsistentBatches` counts existing batches whose
claims lack source events or whose record keys do not exactly match the
assigned keys, including duplicates, missing keys, or absent assignments.
These two counts diagnose anomalies separately and are not added to the
event partition. The check compares key membership, not record contents or
digests; neither keys, records, identities, nor digests are returned.

`oldestUnverifiedEventAtUtc` is the minimum recorded event time among
unassigned, pending, and inconsistent source events (`YYYY-MM-DDTHH:MM:SS.ffffffZ`),
or `null` if there are none. It is an age hint only: capture records a
transaction timestamp, so a late commit can move it backward. It is
neither a commit watermark nor true commit lag. This lab projection scans
the visible source and ledger on each call; it does not poll, repair, or
send notifications.
