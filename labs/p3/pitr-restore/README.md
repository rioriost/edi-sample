# P3 same-region HorizonDB restore target

This infrastructure-only azd project restores the Japan East HA fixture into a **new** cluster in the existing dedicated `rg-edi-horizondb-p3-ha-pitr`. It does not update the source, provision a runner, or enable public access, password authentication on the SQL path, or geo backup. The target uses its own private endpoint with the lab's existing VNet and DNS zone. The lab-only bootstrap identity is reused for verification; this is not an independent production security boundary.

Use the isolated `edi-horizondb-p3-pitr-restore` azd environment. Set `AZURE_P3_PITR_SOURCE_CLUSTER_NAME` from the exact source ARM ID, `AZURE_P3_HA_PITR_BOOTSTRAP_PRINCIPAL_ID` from the lab identity readback and `AZURE_LAB_EXPIRES_AT` to the unchanged source RG tag. Set `AZURE_P3_PITR_POINT_UTC` to the whole-second UTC timestamp independently observed between the synthetic marker commits. Attest the before/after markers on the source first. The [provider](https://learn.microsoft.com/azure/horizondb/backup-restore/how-to-restore-custom-restore-point) requires a timestamp at least five minutes old; the hook also checks the live earliest recovery point.

Run azd preview, independent Provider validation and full ARM what-if. Proceed only for the exact target and its children. The restore point is a **one-time creation** input. The hook refuses an existing target; for a confirmed or uncertain request, inspect the original deployment and target rather than repeating the operation or changing the point on the live name. After provisioning, attest the target's new PE, canonical writer DNS, Entra-only authentication and TLS, then independently read the markers. Record the request-to-verified-query time without treating it as the EDI or regional DR RTO.

The Japan East lab's terminal cluster GET reported `PointInTimeRestore` but
omitted `creationSourceClusterResourceId` and `pointInTimeUtc`. For omitted
fields, verify the original successful ARM deployments, exact template
hashes, resolved inputs, create operations and target IDs before checking
the data. Stop on any conflicting value. The deployment confirms the
requested point; the marker read confirms the recovered data bracket, not
an exact backup timestamp or WAL position.

## Synthetic Rust EDI boundary

The [PITR fixture](../../../exercises/p3-pitr/main.rs) uses the normal Rust
EDI transaction methods for two tenants. Build its
[allowlisted package](../../../exercises/p3-pitr/guest_bundle.py) locally,
then verify and assemble it on the dedicated runner. During dependency
setup, run `prepare-guest.sh pitr-fixture` from the assembled workspace.
It builds the example offline from the locked dependencies and records
its SHA-256. Install the same two pinned CA roots at
`/etc/edi-horizondb-p3-ha-pitr/horizondb.pem`. Remove the temporary Internet
HTTPS rule and verify the effective runner NSG before connecting to SQL.

Only on the fresh source, apply
[`bootstrap.sql`](../../../exercises/p3-pitr/bootstrap.sql) as the dedicated
bootstrap identity against `postgres` using the canonical writer name,
pinned private IP and TLS 1.3 with full certificate verification. Keep the
script's relative paths intact. It refuses an existing fixture and grants
the bootstrap identity `SET ROLE` without adding inherited SQL memberships.
HorizonDB's bootstrap administrator already has ambient access to the
fixture roles; the catalog verifies the grants and the selected tenant
session must remain nonadministrative with RLS active. This does not
demonstrate isolation from a cluster administrator.

If bootstrap stops after the native migration commits, do not replay it.
Inspect the source catalogs first. The separate `schema.sql` finalization
is only for that dedicated, still-unmarked fixture after the original
migration has been confirmed.

Use the same run UUID and a root-owned, mode `0700` work directory for the
two marker commands:

```text
p3-pitr-fixture mark-a        SOURCE SOURCE_PE CLIENT_ID RUN_UUID WORK
p3-pitr-fixture mark-b        SOURCE SOURCE_PE CLIENT_ID RUN_UUID WORK CUTOFF
p3-pitr-fixture source-check  SOURCE SOURCE_PE CLIENT_ID RUN_UUID
p3-pitr-fixture restore-check TARGET TARGET_PE CLIENT_ID RUN_UUID
```

Use the whole-second `restore_point_utc` returned by `mark-a` for both
`mark-b` and the restore request. The fresh source check must find both
groups, and the read-only target check must match the early fingerprints
and attempt IDs exactly and find no late rows. This tests the EDI database
state only: raw files and the mock partner confirmation stay on the
runner, and no writer or delivery route is promoted or fenced. Do not
count the request-to-query interval as the EDI RTO.
