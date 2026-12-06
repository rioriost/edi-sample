# Managed HorizonDB observer-principal binding gate

This read-only preflight checks an **already registered** observer in the
isolated Japan East P3 EDI HA lab. No principal, role, grant, database, ARM
resource, or credential is created or modified. It is not a deployment step
or the runtime observer's authentication test.

## Managed registration is blocked

The held target is only `edi_observer_a` for the dedicated
`id-edi-horizondb-p3-edi-ha-sql-observer-a` UAMI in the approved lab resource
group, with `edi_p2` as the inventory database. The retired held foundation
never provided a live SQL endpoint or an observer guest; a `full` preview
is not a deployment. There is no managed write input in this directory.

- [P2 registration](../../../../p2-e2e/scripts/bootstrap-register.sql) and
  [P3 audit DDL](../../../audit-ddl/scripts/statements.py) establish the
  guarded object-ID registration call on a PG17 primary in `postgres`. They
  check the seven-argument catalog signature and use the five-argument call
  for `service`, non-admin, non-MFA principals; the trailing tenant and
  validation defaults are not overridden. They show registration, listing
  the new mapping in the same transaction, and commit. They do not establish
  rollback of the exact held provider's mapping or atomicity with later
  DDL executed in `edi_p2`.
- Both precedents require `INHERIT` on new non-admin principals. P2 checks
  memberships where the login is a **member**, not where it is the granted
  role. The audit DDL guard explicitly tolerates a bootstrap creator edge
  granted by a superuser with `ADMIN TRUE, INHERIT FALSE, SET FALSE`.
  `binding.sql` rejects even that edge and requires `NOINHERIT`. In stock
  PG17.12, a direct non-superuser `CREATEROLE` session got this edge when
  creating a role. `ALTER ROLE ... NOINHERIT` left it intact; an implicit
  `REVOKE` gave a warning and left it intact, and explicitly naming the
  superuser grantor was denied (`42501`). The mocked binding check rejected
  the role even with the exact mapping and `NOINHERIT`. This does not show
  which edges the managed extension creates, or that its mapping survives
  altering the role. There is no observed supported way to guarantee the
  exact role profile with the existing bootstrap and no new admin grants.
- A correct principal would not install the permissions. The independent
  [local observer migration](../001_observer.sql) refuses non-socket servers
  and must not be used or adapted by stripping its guard. Stock P2 does not
  establish the observer's ambient privilege baseline. In a disposable
  PG17 `edi_p2`, a non-superuser database owner could not remove `PUBLIC`
  `EXECUTE` on `pg_catalog.lo_create(oid)`; the observer retained access.
  The local [fixture](../fixture-public.sql) uses privileges the managed
  bootstrap is not known to have. Do not infer routine ownership or
  privileges in the held cluster from these local results.

The [HorizonDB Entra guide](https://learn.microsoft.com/azure/horizondb/security/security-microsoft-entra-authentication)
documents non-admin service principals, but not a procedure for binding an
existing non-admin role to an exact Entra object ID. The [Flexible Server
existing-role procedure](https://learn.microsoft.com/azure/postgresql/security/security-manage-entra-users#enable-microsoft-entra-authentication-for-an-existing-postgresql-role-using-sql)
is not evidence that HorizonDB supports the same operation. The [HorizonDB
read-only endpoint](https://learn.microsoft.com/azure/horizondb/connectivity/concepts-connection-endpoints#read-only-endpoint)
can route to the writer when there are no reader nodes and is not a substitute
for role privileges. Seek HorizonDB support confirmation for exact non-admin
binding, avoidance or removal of any provider-retained creator edge, and
supported control of relevant system-routine ACLs.

[HorizonDB access management](https://learn.microsoft.com/azure/horizondb/security/security-access-control)
documents enhanced `azure_pg_admin` control over **nonrestricted** roles,
not authority over objects owned by restricted roles.

### Read-only catalog capability diagnostic

The [isolated Azure diagnostic project](../diagnostic/README.md) stages the
provider runner without a VM identity, closes egress, and then attaches
only the independently verified bootstrap identity. Its initial target is
the default `postgres` database, not `edi_p2`.

Run [capability.sql](capability.sql) separately in `edi_p2` and in each
already existing, approved alternate database under consideration. It
needs only an already provisioned isolated primary, not the EDI workload
or an observer principal. Use a fresh direct session through the trusted
bootstrap, independently pinning the private writer IP, approved FQDN and
CA, `verify-full` and TLS 1.3. The SQL checks the expected database, direct
bootstrap session identity, PG17 primary status, and that no temporary schema
has been allocated in the session; it does not authenticate the route or
bootstrap. It runs in a `REPEATABLE READ READ ONLY` transaction with 5 s
statement and 2 s lock timeouts, then rolls back. It does not call
`lo_create` or attempt any grant, revoke or role change.

In the trusted capture, pass the fixed file bytes on stdin and the approved
database as `capability_database`, separate from the pinned connection
configuration:

```sh
psql -X -w -qAt -v capability_database="$approved_database" -f -
```

Bound connection and process time, forbid ambient connection overrides and
command echo, and do not forward raw stdout, stderr or arguments. Require
exit zero, empty stderr and exactly one newline-terminated diagnostic. For
example:

```text
observer-capability-observed owner-bootstrap=0 owner-catalog=1 owner-superuser=1 public-execute=1 public-usage=1
```

Only the five bits vary. They report whether the exact `lo_create(oid)`
owner is the direct bootstrap, owns the catalog schema, or is a superuser;
then effective `PUBLIC` `EXECUTE` on that function and `PUBLIC` `USAGE` on
`pg_catalog`. A NULL ACL uses its built-in default. No owner name, OID, ACL
row, database name, or credential is emitted by the diagnostic.
`observer-capability-session` means the session or database pin failed;
`observer-capability-profile` means the expected routine profile is absent.
A denied read, timeout or other unrecognized capture is unavailable, not
evidence of missing privileges.

A positive observation is prerequisite evidence only. Both PUBLIC bits
set indicate this ambient catalog path; an unset bit does not exclude
direct or inherited privileges or other routines. The owner bits neither
prove nor grant managed ACL control. This is not observer authorization:
it does not establish Entra binding, runtime access, full privileges, or
the ability to reconcile authoritative effects.

**Live HorizonDB PostgreSQL 17 observation (2026-12-05, `p3-sqldiag-20261205t0920z`):**
In the isolated Japan East diagnostic run against `azhdp3sqldiagwsu2annwbj26g`
(`postgres`, challenge `e6b6a075639285e208e3bfc22bb8a21f`), `closed_boot.py --runtime`
returned:

```text
observer-capability-observed owner-bootstrap=0 owner-catalog=1 owner-superuser=1 public-execute=1 public-usage=1
```

This confirms on live Azure HorizonDB PostgreSQL 17 that `pg_catalog.lo_create(oid)`
is owned by the superuser catalog owner (`owner-catalog=1`, `owner-superuser=1`),
not by the direct bootstrap administrator (`owner-bootstrap=0`), while `PUBLIC`
retains default `EXECUTE` on `lo_create(oid)` (`public-execute=1`) and `USAGE`
on `pg_catalog` (`public-usage=1`). Because `azure_pg_admin` cannot revoke or
reassign ACLs on superuser-owned system catalog routines without provider
support, managed SQL observer registration remains gated on the prerequisites
below.


### Before executing the managed binding gate

1. Deploy and independently verify the exact closed held `full` topology,
   including the private writer endpoint and the separate bootstrap and
   observer VM identity assignments. Verify the approved UAMI resource IDs,
   client/object/tenant IDs, and bootstrap Entra admin mapping from trusted
   ARM and catalog reads. Authenticate to the pinned primary as the existing
   direct bootstrap login with the approved CA, `verify-full` and TLS 1.3.
2. Require an authenticated, signed approval binding the exact target and
   identities, raw v2 plan and P2 config digests, private writer route, and
   reviewed migration bytes. The read-only gate's plan hash is a pin, not
   a signature or authorization to write. Do not use an unsigned file,
   SQL receipt, or `psql` variables as approval.
3. Obtain provider-supported evidence for creating or supplying the exact
   membership-free `NOINHERIT` principal without privilege elevation, and
   for rollback/visibility and safe reconciliation after a lost commit
   receipt. Independently verify the existing owned `edi_p2` P2 schema,
   writer policies, and ambient `PUBLIC` and provider routine privileges
   in `edi_p2` and any other database the observer can reach.
   Refuse drift or uncertainty; no fallback API, added admin grants, blanket
   revokes, or retries of an uncertain write.
4. Separately approve and verify the owner migration: only `CONNECT`,
   `edi` `USAGE`, and the [inventory](../inventory.sql) column `SELECT` grants
   for Tenant A, with forced RLS requiring both the original `SESSION_USER`
   and `edi.tenant_id = 'edi_tenant_a'`. Preserve the writer policies,
   deny raw `outbox.payload`, and account for the exclusive lock and rewrite
   if adding the stored `payload_sha256`. Verify exact same-input reapply,
   the managed binding, and the actual observer bearer login. Exercise
   successful scoped reads and denial of wrong/missing tenant scope, raw
   payload, DML, and role changes in a read-write session.

Local catalog emulation and PostgreSQL checks do not qualify the held
provider or runtime. Historical SQL-only HA cannot qualify EDI.

## Contract

`observer_binding.verify_binding` takes the approved raw v2 plan, its
independently pinned SHA-256, the unchanged P2-shaped config, and the separately
approved Entra tenant UUID and user-assigned managed identity (UAMI) resource
ID. The plan's config fingerprint, lab scope, writer endpoint and private IP,
and distinct observer IDs are checked by the existing P3 validators. Config
tenant `a` selects only `edi_observer_a`; `b` selects only `edi_observer_b`.

The two injected adapters are trusted to make the specified reads, not to
replay unrelated captures. Wrap provider-specific failures in
`BindingReadUnavailable` so that callers receive only a fixed diagnostic.

1. `read_identity(resource_id, api_version)` returns the decoded response of
   an independently authenticated ARM **GET** for the approved UAMI in the
   plan's lab resource group. Its resource ID/type and `properties.clientId`,
   `principalId` (Entra object ID), and `tenantId` must match the independent
   approvals and plan. PostgreSQL does not supply or verify `clientId`. The
   application UAMI need not be assigned to the cluster; that is a different
   use of a managed identity.
2. `capture_sql(request)` uses the request's pinned private IP and writer
   FQDN, with the approved CA, `verify-full`, and TLS 1.3, to connect to
   `postgres` using the independently supervised lab bootstrap login (not a
   writer or the runtime observer).
   Execute only `request.sql` with the supplied `request.variables` as psql
   variables (values are quoted as SQL literals by the script). Use `psql
   -X -w -qAt -f -`, a bounded connection/process timeout, and no ambient
   connection overrides or command echo. Return a `subprocess.CompletedProcess`
   with byte streams; never print them or `CompletedProcess.args`. The
   consumer does not launch either adapter itself or handle credentials.

`binding.sql` requires a direct bootstrap login on PG 17's primary and uses
one `REPEATABLE READ READ ONLY` transaction. Before calling the provider, it
checks the exact P2-observed `pg_catalog.pgaadauth_list_principals(boolean)`
signature and TABLE outputs, single overload, invoker/PLpgSQL profile,
superuser/catalog ownership, extension membership, and caller capabilities.
An unsupported profile fails closed. Calling the function with `false`
enumerates principals including admins. The union of matching exact role and
matching object ID must contain **one** row: the configured role, object and
tenant, `service`, `ismfa = 0`, `isadmin = 0`. In particular, aliases in other
tenants or admin aliases are not filtered out before counting. PostgreSQL
must also have the exact `LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
NOREPLICATION NOBYPASSRLS` role, a nonzero connection limit, and no inbound or
outbound role memberships.

The only accepted capture is exit zero, empty stderr and exactly
`observer-binding-ok` plus a newline. Expected SQL rejections are `session`,
`profile`, `principal`, and `role` (each with prefix `observer-binding-`).
Other failures are limited to `observer-binding-input`, `observer-binding-arm`,
or `observer-binding-sql`; callers should not emit capture details.

## Offline validation and limits

Run the mock ARM and consumer checks without any database:

```sh
python3 -B labs/p3/edi-ha/sql-observer/managed/test_binding.py
```

For just the capability diagnostic, use the same test file with the
`CapabilityPostgresTests` selector and existing `PG_BIN` and optional
`PG_PSQL` set. Its socket-only fixture checks defaults and explicit PUBLIC
ACLs in two databases, redacted ownership, absent routine and wrong session
or database pin. It does not invoke `lo_create` or run role DDL.

Set `PG_BIN` to an existing PostgreSQL 17 tools directory (and `PG_PSQL` to
an existing `psql` if separate) to also execute the **fixed SQL** in a private,
disposable, socket-only PG 17 instance. The binding fixture emulates the
observed extension catalog metadata and rows. No real `pgaadauth` extension,
Azure credentials, registration, or network access is used. It exercises
both roles, missing/drifted function profiles, mapping aliases and mismatches,
and elevated role attributes and memberships.

This is not a managed-provider qualification: the exact profile, complete
`false` enumeration, session accessibility, and UAMI ARM response still need
verification in the separately authorized lab. A passing result is a snapshot,
not proof that the observer can obtain a bearer, use its runtime login, or
observe the required grants/RLS; the existing runtime observer and separate
authorization checks must do that. The gate does not trust a SQL receipt as
an ARM assertion, or vice versa.

References: the P2 `bootstrap-register.sql` and `bootstrap-tenants.sql`
observed-provider guards, and [Azure HorizonDB managed identity guidance](https://learn.microsoft.com/azure/horizondb/security/security-user-assigned-managed-identities).
