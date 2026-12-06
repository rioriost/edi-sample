# Managed HorizonDB WORM bootstrap

This is the first-install SQL component for `edi-horizondb-p3-audit-worm-db`. It refuses an
existing `edi_p2` database, pre-existing scoped roles, a conflicting Entra binding, and
partial or completed installs. It does not repair ambiguous state or write to Azure.

## Guest contract

Prepare a root-owned, non-user-writable project-layout bundle, and the following guest paths:

| Path | Requirement |
| --- | --- |
| `/etc/edi-horizondb-p3-audit-worm-db/sql-scope.json` | Root-owned private regular file, e.g. mode `0600`; exact config fields below |
| `/etc/edi-horizondb-p3-ha-pitr/horizondb.pem` | The two roots pinned by the qualified audit DDL guest, in a root-owned regular file |
| `/usr/lib/postgresql/16/bin/psql` | Signed Ubuntu client used by the qualified lab; the server must report PostgreSQL 17 |
| `/var/lib/edi-horizondb-p3-audit-worm-db/sql/` | Initially empty, root-owned mode `0700`; retain all install records |

Use `/usr/bin/python3 -I -B <bundle-root>/labs/p3/audit-worm-horizondb/sql/guest.py install`
as root after the private scope and dependency checks. It reserves a create-only
attempt before DNS, IMDS, or database access, records bounded stage outcomes, and
returns `{"status":"verified","target":{"account":"...","ledgerId":"..."}}` on stdout.
Do not delete the reservation to rerun after an error; reconcile the state offline and
stop the trial. `observe` is the only other command, and returns the fixed, bounded
checkpoint projection; it never invokes a claim. Both commands emit sanitized stage,
reason, SQLSTATE and any cleanup failures on stderr and fail nonzero on errors.

The sealed input supplies `writer`, `private_endpoint_ipv4`, `blob_account`, `tenant_id`,
  and `identities`: exactly the eight `LABELS` as `{label: {"client_id": ..., "object_id": ...}}`.
  The writer is `azhdp3wormdb<suffix>.rw.<provider-label>.japaneast.horizondb.azure.com`;
  the account is `stp3wormdb<same-suffix>`. Do not pass the two Blob-only identities as SQL actors.

The transport checks exact DNS A resolution, sets both the verified hostname and
private address, and checks IMDS object/client/tenant/audience claims before offering
a token over TLS 1.3 (`verify-full`, with libpq required to perform password-token
authentication). `guest.Guest` implements the `managed.py` interface with a separate
bounded `psql` session for each stage and gives cleanup a bounded opportunity after a
primary failure. The server-side checks include PostgreSQL 17, writer state,
negotiated TLS 1.3, actual session user, and the exact `pgaadauth` bindings.

Include every path in `managed.ASSETS` and `guest.CODE` in the bundle. The local verified
receipt binds the canonical configuration and exact SQL/code contents. The tenant
logins are `edi_tenant_a` and `edi_tenant_b`; the remaining SQL logins use the lab UAMI names.

For orchestration, import the trusted `guest.py` and call `open_installed()` after the
external gate. It returns a bounded adapter for `LockedExport.transfer_once()`:
`bind_for_blob()` checks the live target; `claim()` and `acknowledge(batch_id, sha256)`
are separate sessions under the existing exporter identity, and each rechecks the
binding in its write transaction. Mark accepts only the digest of that adapter's
current canonical claim. A failed or uncertain mutation is not retried. `observe()`
opens an independent checkpoint identity session and returns the fixed observation,
including native source rows, for the existing issuer. `reconciliation_health()` checks
the binding through the checkpoint before using the separate reconciler identity.

Bootstrap creates the database and manager authority; manager grants runtime membership
and temporarily leases `SET` to the capture/ledger owners. Installer owns the stock `edi`
objects, but not the capture, export, or checkpoint schemas. Installer has no database
`CREATE` or owner `SET` after installation; cleanup failure invalidates the run.
Bootstrap grants checkpoint database `CONNECT` directly; checkpoint has only its
schema `USAGE` and guarded observer `EXECUTE`, with no base-table grants. Use the existing
`labs/p3/audit/export/checkpoint/observe-reader.sql` for its read-only repeatable-read
projection. Postconditions use distinct login sessions and do not call exporter claim
or mark, insert a native audit event, or consume a batch ID.

## Offline validation

From the project root, using a local PostgreSQL 17 server distribution and `psql`:

```sh
PG_BIN=/path/to/postgresql-17/bin PG_PSQL=/path/to/psql PYTHONDONTWRITEBYTECODE=1 \
python3 -m unittest discover -s labs/p3/audit-worm-horizondb/sql -v
```

The fixture uses isolated socket-only PostgreSQL and a synthetic principal catalog. It
proves that the unmodified managed checks reject a socket and the wrong extension, and
substitutes just those two provider checks for the DDL/ACL rehearsal. Transport and
journal tests mock DNS/IMDS and the wire result. Neither suite claims an actual Entra
or Azure TLS connection.
