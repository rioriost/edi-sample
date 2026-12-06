# P3 transactional audit capture lab

From the workspace root, with PostgreSQL 17 server tools in `PG_BIN` (or on
`PATH`) and `psql` in `PG_BIN` or on `PATH`:

```sh
PG_BIN=/path/to/postgresql17/bin bash labs/p3/audit/capture/test-capture.sh
```

Run as a non-root OS user. The runner creates a private, disposable PostgreSQL
17 cluster under this directory, accepts only owner-accessible UNIX socket
connections, installs the unmodified P2 SQL migration in `edi_p2`, and removes
the instance afterward. Use a short checkout path so the UNIX socket fits.
The six check groups cover live SQL at the native receipt/apply seam, not a
Rust application end-to-end rerun.

## Non-superuser installation rehearsal

```sh
PG_BIN=/path/to/postgresql17/bin bash labs/p3/audit/capture/test-capture.sh --non-superuser
```

This mode uses the same private, disposable socket cluster and capture
checks. The bootstrap superuser prepares P2 and the fixture logins. A separate
manager creates the capture owner and collector; bootstrap then removes the
manager's `CREATEROLE`.
For each install or reapply the manager gives the direct P2 installer a
`SET TRUE, INHERIT FALSE, ADMIN FALSE` edge, then revokes it. The installer
owns the database, native schema, and two source tables. It assumes the
`NOLOGIN` capture owner for the capture objects, uses temporary schema
`USAGE` and function `EXECUTE` for native trigger DDL, and revokes both within
the DDL transaction. Neither the installer nor the manager is a superuser or
has `CREATEROLE` at apply time.

The fixture checks the exact role edges, installer and runtime privilege
denials, and capture after revocation. PG17's bootstrap-granted `ADMIN`-only
edges remain for the manager: they do not let it inherit or `SET` the owner,
but it remains trusted to delegate. This is **not** a managed install path.
`001_capture.sql` still requires a direct disposable socket superuser and
rejects inbound membership on the capture owner. A managed path needs a
separately approved role lifecycle and verification that the service permits
the required grantor, source ownership/RLS policy, and trigger DDL operations.

Both entrypoints use `psql -f` and the adjacent `_capture_objects.sql` and
`_capture_trigger.sql` includes. Keep these files together; do not run the
includes on their own or use the rehearsal entrypoint outside its fixture.

## Rust worker integration

```sh
PG_BIN=/path/to/postgresql17/bin bash labs/p3/audit/capture/test-rust-worker.sh
```

This separate test needs Cargo with the locked dependencies already cached; it
builds offline. It installs the unmodified P2 migration and both stock capture
migrations in a private PostgreSQL 17 socket cluster as `edi_p2`, then renames
only that disposable database to `edi_local` for the production Rust socket constructor.
The test drives the actual Rust `Session` receipt, claim, and apply operations
with filesystem raw storage. `edi-p2-apply` itself requires HorizonDB and
Blob; the harness calls the shared worker implementation without those cloud
adapters or running the HTTP or broker frontends.

For one `order-v1` message, receipt returns `Receipt::Stored` and claim returns
`Some(Claim)`. An injected deferred trigger on the capture table makes the first
Rust apply fail at commit (`Error::Database`, SQLSTATE `P3001`); only the prior
receipt and lease survive. With the failpoint removed, apply returns `Ok(true)`
and commits one order, effect, and outbox entry. Native audit and the
collector-view rows match for `received` and `applied`, including the original
bytes' SHA-256, tenant login, and native transaction timestamp. Replay in a new
session returns `Receipt::Duplicate`, `Ok(None)` for claim, and `Error::StaleClaim`
for the old claim; exact audit snapshots and effect counts stay unchanged.
This is local prototype evidence, not Azure HorizonDB or locked blob evidence.

## Capture contract

`001_capture.sql` is an additive **local-lab-only** migration for the P2 schema.
The P2 worker already inserts `edi.audit` on first receipt and on apply/reject
in the same transaction as the corresponding business changes. The insert
trigger copies each new native row and looks up the raw SHA-256 from the
same tenant's inbox within that transaction. It fails the business transaction
if capture fails. Old native rows are not backfilled. Reapplying the migration
to an unchanged lab preserves data and does not create multiple triggers.

The fixed projection `edi_p3_audit.events` contains native tenant role,
agreement, message key, event, authenticated PostgreSQL login (`session_user`),
inbox SHA-256, and the native transaction timestamp. The capture accepts only
the two P2 tenant roles, `order-v1`, the worker's ASCII key grammar, and native
`received`/`applied`/`rejected` events. Sort by
`tenant_id, agreement_id, message_key, event` for deterministic snapshot
comparisons; the timestamp is **not** a commit-order or gap-free export cursor.

Grant `edi_p3_audit_collector` only to a separate, otherwise unprivileged
reader login. That group reads both tenants through the view, not the capture
table or native EDI tables. Tenants retain their existing scoped native access
but cannot read or modify the capture. A separate `NOLOGIN` owner owns the
audit objects; its trigger's source lookup is column-limited and RLS-scoped.
Append-only here means protection from the runtime and collector roles, not
from the database owner/superusers. The lab does not remediate privilege drift.

The login is not an end-user identity, and allowed source events are not
independently authenticated as authorized business transitions. The hash is
the existing inbox value, not separate proof of payload origin. Global trace
IDs, old/new state pairs, mapping/certificate versions and approval references
are not captured here. The view is **not** input to the sibling synthetic
manifest verifier. No external provenance, alerts, HorizonDB/Entra
qualification, or immutable/WORM retention is demonstrated by this lab.

## Opt-in delivery ACK capture

`002_delivery_ack_capture.sql` is a separate, one-time addition after
`001_capture.sql` in the same disposable socket lab. Do not apply it to a
managed or retained WORM database. It copies new native `edi.ack` rows in the
transaction that records the ACK. The isolated owner looks up only the
inbox hash and actual delivery UUID under tenant RLS. The separate
`edi_p3_audit.delivery_acks` view exposes those fields with the tenant,
agreement, message key, kind, accepted flag, database login, native receipt
timestamp and a persisted audit ACK UUID. The original seven-column `events`
view and its export/restore contract are unchanged. Existing ACKs are not
backfilled; the timestamp is not a commit-order cursor.

The Rust fixture compares this independent reader's readback to committed
native ACKs from two tenants using the same message key with different bytes.
An injected commit failure rolls back both the native and audit ACK; retry
commits once. Transport, functional and business ACKs, duplicate/conflicting
ACKs, a foreign delivery ID, and reader/tenant ACL denials are exercised.
This is EDI delivery evidence, not the audit-notification operator ACK.
The [opt-in ACK exporter](../export/README.md#opt-in-delivery-ack-export-local-only)
uses this view with a separate ledger, sink, and closed-prefix reader. Its
[offline Blob candidate](../export/README.md#offline-delivery-ack-blob-candidate)
rehearses the same ACK bytes through SDK mocks. The stock event exporter and
WORM/PITR readers still use `events`; the ACK lab does not prove that these
fields or the remaining production audit schema reached locked WORM.
