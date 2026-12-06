# P3 private HorizonDB audit DDL lab

This isolated Japan East lab tests managed PostgreSQL 17 audit DDL with synthetic
events. It does not configure production identities, Azure RBAC grants, Blob
Storage, WORM retention, or notifications. Seven UAMIs share one disposable
runner, so this is not evidence of host-level isolation between the roles.

1. Validate and provision the `identities` stage with azd. Read back the exact
   seven UAMIs; confirm no lab Azure RBAC assignments or inherited assignments
   to those identities. Use the bootstrap object ID for the SQL stage.
2. Independently validate the `sql` stage with Provider what-if. Create the
   Entra-only cluster with public access disabled, a private endpoint/DNS link,
   and a private runner. Enable the temporary Internet HTTPS rule only to
   install signed PostgreSQL client packages and pinned CA roots using
   [the shared preparation script](../ha-pitr/ops/prepare-client.sh). Do not
   authenticate to SQL or insert fixture data yet.
3. Validate and reapply `sql` with `AZURE_P3_AUDIT_DDL_ALLOW_INSTALL_HTTPS=false`.
   Independently compare live resources against step 2. Require the temporary
   rule to be gone, all ingress denied, no public IP attached to the runner NIC,
   the writer's private address unchanged, and the same identity bindings.
4. On that runner only, execute `scripts/guest.py /absolute/config.json` as root
   with all five shared SQL bodies intact at their repository-relative paths.
   The config is a root-owned regular file with no group/other access. Its
   fields are `writer`, `private_endpoint_ipv4`, `tenant_id`, and `identities`.
   The latter maps `bootstrap`, `manager`, `installer`, `tenant-a`, `tenant-b`,
   `exporter`, and `reconciler` to distinct `client_id`/`object_id` pairs. The
   default `phase` is `preflight` and only performs read-only SQL. Set `phase`
   to `apply` only on a verified fresh fixture with the same sources and scope.
5. Require a real committed event per tenant, exact digest acknowledgement,
   denied cross-role and cross-tenant actions, and a same-input DDL reapply that
   preserves one verified and one pending batch. Tokens are obtained directly
   from IMDS and passed in a short-lived client process environment, not placed
   in arguments or evidence. An unexpected provider, session or privilege
   result stops the trial; do not broaden permissions or retry an uncertain
   write. Reconcile all operations before deleting the dedicated resource group.

Use `python3 -B -m unittest discover -s labs/p3/audit-ddl/tests` for local checks.
Set `PG_BIN` to PostgreSQL 17 tools for the disposable Unix-socket rehearsal.
That rehearsal verifies PostgreSQL role and ledger behavior, not HorizonDB
authentication, network restrictions, or an end-to-end export.
The notice fixture also checks that the non-superuser queue owner can grant
and revoke receipt readback without granting table access. The extra reader
login is local to the fixture and is not part of the Azure identity set.

The separately approved `edi-horizondb-p3-notice-sql` environment uses the
same infrastructure with two additional UAMIs (`publisher` and `receiver`).
It refuses to reuse a resource group at the `identities` stage and checks
the run and expiry tags at the `sql` stage. Use the
[notice-specific guest procedure](../audit/sql-queue/README.md#azure-上の隔離サンプル)
instead of the seven-identity DDL guest. Never point either procedure at a
retained audit database.
