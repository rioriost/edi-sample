# Joint P3 WORM export adapters

These adapters process only the fresh joint lab's synthetic ledger. Import
`worm_export` from this directory. The caller preflights the private HorizonDB
and Blob assets, acquires the three distinct, scoped identity credentials,
and supplies an authorized `GateReceipt` after verifying the live one-day
`Locked` policy on the exact `audit-worm` container with both append flags
off. The receipt is trusted caller input, not a way to lock or attest ARM.

- `PrivateBlob(account, private_ip)` uses the preflighted private Blob
  address with TLS hostname verification, no redirects and no retries.
  Supply credentials in memory as `Credential(client_id, access_token)`.
- `LockedExport(blob, target, gate_receipt, writer=..., probe=..., reader=..., intent_directory=...)`
  uses a SQL ledger exposing `bind_for_blob()`, `claim()` and
  `acknowledge(batch_id, sha256)`, as in `audit/export/export_batch.py`.
  `transfer_once(ledger)` returns metadata for the batch, or `None` when
  nothing is pending. A fresh batch gets one `If-None-Match: *` PUT. On a
  lost or ambiguous receipt, only the reader's HEAD and ETag-matched whole
  GET can allow acknowledgment. If readback cannot establish the exact
  bytes and ETag, stop. The caller fences one exporter for the lab and
  keeps the same owner-only (`0700`) intent directory on persistent local
  storage. The adapter fsyncs a create-only batch intent before PUT.
  A restart with that intent can only read the Blob, even if the previous
  process stopped before sending. With `recovery_only=True`, a missing
  intent also stops. Never recreate, clear or restore the intent directory
  from an earlier backup to make a pending batch writable again.
- `issue_checkpoint(target, seal_bytes, trusted_seal_sha256, observation_bytes)`
  uses the existing checkpoint issuer. Supply a separately pinned closed
  pledge and the independent SQL checkpoint reader's native observation;
  neither is derived from Blob inventory. Transport and retain the output
  checkpoint and its digest as separate trusted inputs to reconciliation.
- `AuditReader(blob, target, reader).reconcile(checkpoint, trusted_sha256)`
  requires only the independent reader. It checks every name in the
  dedicated container (including unexpected hidden/retained entries),
  matches every whole GET against the list ETag, then lists again.
- `LockedExport.prove(checkpoint, trusted_sha256, batch_id=..., run_id=...)`
  proves the authorized probe can overwrite/delete one synthetic object in
  the dedicated `audit-control`, and that the same identity receives
  `409 BlobImmutableDueToPolicy` for an ETag-matched overwrite and delete
  of the selected `audit-worm` batch. The independent reader rechecks all
  WORM bytes, ETags, and inventory. The probe verifies control emptiness
  because the independent reader is intentionally scoped to WORM only.

The adapters emit no logs. Return values are bounded evidence metadata and
`AuditError` reports fixed codes. Treat any error as a stop, not permission
to repeat a write or continue to later stages. Keep the existing
`audit/export/export_batch.py`, `audit/export/checkpoint/issue.py`, and
`audit-worm/scripts/probe.py` at their corresponding relative paths when
packaging the guest. The caller sets the enclosing run deadline and does
not log bearer credentials.

## Dedicated guest trial

Build the allowlisted source bundle with
`python3 -I -B labs/p3/audit-worm-horizondb/guest_bundle.py PRIVATE_OUTPUT_DIR`.
The guest compiles only the synthetic Rust example in `worm-orders`
preparation mode. Seal the SQL and Blob configuration files and attest
the closed NSG profile independently before starting the trial.

| Guest stage | Gate and evidence |
|---|---|
| `preflight` | Exact Blob/SQL private addressing, managed identity claims and signed dependencies; read-only SQL freshness and empty WORM and control containers. |
| `orders` | A separately created, ETag-locked and activated one-day policy. One Rust order per tenant with duplicate replay, independently read through RLS across each entire tenant; seal exactly four native audit events. |
| `export` | Externally pinned source and pledge; one durable write intent, one conditional batch create, independent ETag/byte verification and checkpoint reconciliation. Proven mutable control versus locked overwrite/delete rejection, with unchanged final WORM inventory. Capture the original retention metadata on a conditional read by the dedicated reader. |

Invoke only the corresponding fixed `guest_run.py` stage as root with
`python3 -I -B`. Do not repeat a stage after an uncertain result. Policy
creation and locking are separate control-plane operations, not a feature
of the guest or of incremental infrastructure deployment.

For a new trial, independently seal the exact qualification bytes while
the trial is still active. The conditional `HEAD` pins the same object,
ETag, type and length as the verified batch. The report retains the original
`Last-Modified`, `x-ms-creation-time`, service `Date`, request ID and optional
service retention end. `deleteNotBefore` is a conservative operational
floor: the later of last modification plus one day and any service end,
plus ten minutes. It is not a deletion decision or proof of authorization.
The new receipt cannot supply historical metadata for an older trial.

Offline tests, with synthetic wire responses and no provider calls:

```sh
python3 -B -m unittest discover -s labs/p3/audit-worm-horizondb/export
```
