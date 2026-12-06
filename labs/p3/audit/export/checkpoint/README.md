# Offline checkpoint issuer

This issuer makes the v1 JSON input for [`reconcile_blob.py`](../reconcile_blob.py).
It connects to neither PostgreSQL nor Blob, has no credential inputs, and
does not upload, acknowledge, or export batch contents. Only checkpoint
metadata goes to stdout; the SHA-256 of those exact bytes goes to stderr.

The [disposable delivery ACK exporter](../README.md#opt-in-delivery-ack-export-local-only)
has a separate SQL observer and ACK checkpoint format. Its
[offline Blob candidate](../README.md#offline-delivery-ack-blob-candidate)
also pins the account, container and three identity selectors in both seal
and checkpoint. Neither ACK seal nor ACK checkpoint is a v1 Blob reader
input.

## Seal the entire prefix independently

The seal is independent of the exporter and Blob inventory. An authorized
operator must freeze source writes for this isolated ledger, let pending
work drain, stop exporter invocations/retries, and maintain closure through
Blob reconciliation. Under the independent SQL observation authority,
confirm the approved account and ledger UUID, account for the complete
native event count, and attest the complete committed batch ID set. Verify
these against the approved lab run and its cutoff; do not take the expected
sets, counts, or byte hashes from a writer receipt or Blob list. Protect the
seal and convey its SHA-256 through a separate authenticated approval or
attestation channel, not alongside an untrusted file.

Example seal (not the checkpoint):

```json
{
  "schemaVersion": 1,
  "target": {"account": "syntheticaudit", "ledgerId": "4267125fac7f4a9495f0d7b40cdc4435"},
  "profile": "stock",
  "batchIds": [1, 4],
  "sourceEvents": 3
}
```

Batch IDs must be increasing but gaps are normal. The entire destination
prefix is covered: there is no cutoff predicate to hide newer rows in
the same prefix. The bounds are 32 batches, 100 native events per batch,
and 3,200 events overall. An empty seal is accepted only if the binding
exists and all three ledger/source row sets are empty.

`stock` is for the fixture's `edi_tenant_a` / `edi_tenant_b`; the distinct
`managed-audit-ddl` profile accepts only the corresponding two
`id-edi-horizondb-p3-audit-ddl-tenant-*` SQL login names. This does not
change the stock exporter's tenant allowlist. Live managed usage requires
a compatible approved writer and an approved **fresh**, already Blob-bound
ledger before its first claim. The frozen unbound DDL trial is not that
ledger and must not be retrofitted.

## Install the isolated SQL reader

After the stock audit capture, ledger and Blob binding are installed, an
authorized role provisioner must supply `edi_checkpoint_reader`: an
independently authenticated, unprivileged login, with no membership in
either direction, object ownership, or preexisting EDI access. Do not
give it exporter, capture, or owner membership, or any direct access to
the binding or ledger tables.

On the **private socket-only PostgreSQL 17 `edi_p2` rehearsal** only, the
direct database owner with `SET ROLE` authority to the existing
`edi_p3_audit_export_owner` installs the interface:

```sh
psql -X -w -qAt -f labs/p3/audit/export/checkpoint/install-reader.sql
```

Keep the adjacent `_observation.sql` with the reviewed install artifact.
The one-time migration rejects an existing interface, a mismatched native
view or trigger, an unexpected owner or binding, or excess privileges. It
adds database `CONNECT` and grants only schema `USAGE` and function
`EXECUTE` on the new interface to the reader, without grant options. It
changes no ACL on `blob_destination` or any other protected relation.
The trusted NOLOGIN ledger owner already owns the binding and ledger and
has stock read access to the native view. It owns the distinct
`edi_p3_audit_checkpoint` schema and its only function,
`observe()`: a zero-argument `STABLE SECURITY DEFINER` SQL function with
a fixed `pg_catalog, pg_temp` search path and a parsed body bound to the
qualified source objects. Revoke any temporary installer `SET` grant
after installation; do not allow the observer or exporter to set the
owner role.

## Observe and issue

`observe-reader.sql` calls the interface as the directly authenticated
checkpoint login in a `REPEATABLE READ READ ONLY` transaction with
statement and lock deadlines. `observe.sql` remains the direct baseline
for trusted disposable comparison; it is **not** a reason to grant base
access to the checkpoint login. Both use the same bounded SQL projection:
the binding, each batch's stored digest, all native `edi_p3_audit.events`
and all `claimed_events` membership. The ledger record arrays are compared
to the native records inside SQL; only a match Boolean is returned.
Treat the native projection on stdin as audit material: use a private
pipe without tees, logs, or retained intermediates.

For an approved local observation session as `edi_checkpoint_reader`
(Bash, private output location, fresh checkpoint filename):

```sh
set -o pipefail
set -o noclobber
umask 077
dir=labs/p3/audit/export/checkpoint
psql -X -w -qAt -f "$dir/observe-reader.sql" |
  python3 -I -B "$dir/issue.py" --seal APPROVED_SEAL.json --seal-sha256 TRUSTED_SEAL_SHA256 \
    > CLOSED_CHECKPOINT.json
```

Only accept the output if both stages succeed and the issuer prints
`P3_AUDIT_CHECKPOINT_PASS sha256=…`. It exits `2` with a fixed reason on
invalid inputs; do not publish output from a failed pipeline. The issuer
requires exact set equality, one membership per native key, no pending
batch, and agreement between the SQL record comparison, the stored
acknowledgement, and independently reconstructed ASCII JSON (key sort,
compact separators, one LF). `size` and `sha256` come from the reconstructed
bytes. Send checkpoint metadata and its digest through the approved
independent channel to the existing Blob reconciler.

## Live work still required

- Provision a separate authenticated SQL identity and approve installation
  authority in a new WORM lab. The supplied installer is deliberately
  socket-only and not a managed deployment wrapper. Revalidate native
  object provenance, least privileges, and reader/tenant/exporter denials
  on the managed service. Keep the existing binding's owner-only ACL,
  require no storage credentials for the SQL observer, and leave the
  frozen managed DDL lab unchanged.
- Deliver the real SQL observation through an authenticated private session
  to the issuer under that trust boundary. A digest proves byte integrity,
  not observer identity or closure; a compromised observer or SQL owner can
  falsify evidence. Do not permit owner DDL or privilege changes during
  seal and readback. The snapshot cannot prove post-observation closure,
  reconciliation, retention, or delivery.
- Schedule freeze/drain/seal, issuance, and the separate Blob reader only
  after deployment approval. Add authenticated handoff, timeouts, missing
  run/alert and reconciliation handling, and end-to-end locked Blob proof.
  Do not auto-repair drift or reopen a sealed prefix.

```sh
python3 -B -m unittest discover -s labs/p3/audit/export/checkpoint
# Also run the disposable stock PG17 socket fixture, with existing tools:
PG_BIN=/path/to/pg17/bin PG_PSQL=/path/to/psql \
  python3 -B -m unittest discover -s labs/p3/audit/export/checkpoint
```
