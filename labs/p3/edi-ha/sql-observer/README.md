# P3 SQL observer qualification (local only)

From the repository root, as a non-root OS user, with existing PostgreSQL 17
server tools:

```sh
PG_BIN=/path/to/postgresql17/bin \
  python3 -B labs/p3/edi-ha/sql-observer/test_postgres.py -v
```

Set `PG_PSQL=/path/to/psql` if the client is installed separately. The test
starts and removes a new cluster under this directory, with trust auth on a
mode-0700 private Unix socket, TCP disabled, and no inherited libpq connection
configuration. It installs the unchanged P2 migration, seeds both tenants in
all ten tables, and executes the actual [`inventory.sql`](inventory.sql)
under separate observer logins. It checks exact reapply without another outbox
rewrite, tenant/GUC isolation, drift refusal and rollback, and denial of raw
payload reads, DML and role changes in **read-write** transactions. For existing
rows and new writer inserts, it compares the stored digest with Python's
`hashlib.sha256` over the original bytes (the same SHA-256 used by Rust).
The P2 writer policies, default writer inventory query, inserts and publish
updates are exercised separately. No CI integration is needed to run it.

With existing OpenSSL, Cargo and cached Rust dependencies, set
`P3_VERIFY_OBSERVER_TLS=1` on the same command to also exercise the Rust
checkout. After the socket-only checks, it restarts the **same disposable**
server on `127.0.0.1` with a temporary CA, TLS 1.3, and SCRAM credentials for
the two observers. The Rust client reads each tenant's ten tables, verifies
the outbox digest and refuses the other observer's credential. It uses no
Azure token, then restores socket-only mode before the remaining checks.

## Migration boundary

`001_observer.sql` is the migration. It requires a direct login as the owner of
`edi_p2`, its `edi` schema and the ten P2 tables on a PostgreSQL 17 socket-only
server. Adding the stored generated column rewrites `edi.outbox` under an
exclusive lock in PostgreSQL 17. **This is for a disposable synthetic lab,
not a production rollout.** No provider changes are made or implied.
Only in that lab, set `SOCKET_DIR` and `DB_OWNER` to its private socket
directory and owner login, then run:

```sh
psql -X -h "$SOCKET_DIR" -U "$DB_OWNER" -d edi_p2 \
  -f labs/p3/edi-ha/sql-observer/001_observer.sql
```

The migration does not create, register, modify or grant role
memberships to either login. `fixture-roles.sql`, `fixture-public.sql` and
`fixture-data.sql` are **disposable cluster setup only**, not instructions to
prepare production identities or change shared infrastructure.

The fixed logins `edi_observer_a` and `edi_observer_b` must be pre-created with
`LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`,
without memberships in either direction, ownership or observer role settings.
The only grants are database `CONNECT`, `edi` schema `USAGE`, and the exact
inventory columns on the ten tables. A separate `FOR SELECT` policy on each
already `FORCE ROW LEVEL SECURITY` table requires both the original observer
`session_user` and the matching `edi.tenant_id` (`edi_tenant_a` or
`edi_tenant_b`). There is no writer fallback. The outbox observer can read
`published` and `payload_sha256` alongside the three inventory key columns,
but cannot read `payload`, even for its own tenant. PostgreSQL computes
`payload_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(payload)) STORED`.
The observer inventory hex-encodes that column; the default writer inventory
still hashes `payload` inline with unchanged P2 writer grants and policies.

PostgreSQL ACLs are additive: revoking from an individual role cannot override
`PUBLIC`. P2 already removes `PUBLIC` privileges on `edi_p2` and the `edi`
schema/tables. The migration refuses drift in those ACLs and checks for
publicly reachable application objects in the target database. With ordinary
PostgreSQL defaults, `PUBLIC` may also create large objects and emit logical WAL
messages. The disposable fixture revokes the relevant function grants inside
its `edi_p2`; the migration refuses those grants rather than changing them.
It does not change `PUBLIC` settings, other databases, provider-managed
routines, or other users' privileges. Other databases may still grant
`PUBLIC CONNECT` and wider default rights. Built-in catalogs and non-DML
facilities such as advisory locks are not a SQL statement firewall.

The catalog checks accept only a pristine observer state or a matching digest-only
installation. They reject partial installs, a pre-existing digest column without
the observer policies, and drift in the generated definition, grants, or policies.
Previously published local proof used the older raw-payload reader definition
and is historical. That definition is not upgraded or adopted: recreate the
disposable fixture to run the new proof. The checks do not authenticate the
upstream principal behind a role name, detect a complete reset to pristine, or
protect against later privileged changes. Keep administrative changes out of
the installation window. The local test does not qualify a managed rollout,
provider identity or TLS binding, or failover.
