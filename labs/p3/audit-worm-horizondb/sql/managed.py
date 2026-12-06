"""First install and verification for the private synthetic WORM HorizonDB scope."""

import hashlib
import importlib.util
import ipaddress
import json
import re
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[4]
_spec = importlib.util.spec_from_file_location(
    "_qualified_ddl_sql", Path(__file__).resolve().parents[2] / "audit-ddl/scripts/statements.py")
_prior = importlib.util.module_from_spec(_spec)
exec(compile(_spec.loader.get_source(_spec.name), _spec.origin, "exec"), _prior.__dict__)

DB, RUNTIME, CAPTURE, COLLECTOR, LEDGER, EXECUTOR, RECONCILER = (
    _prior.DB, _prior.RUNTIME, _prior.CAPTURE, _prior.COLLECTOR, _prior.LEDGER, _prior.EXECUTOR, _prior.RECONCILER)
GROUPS, OWNERS, MEMBERS = _prior.GROUPS, _prior.OWNERS, _prior.MEMBERS
guard, ident, literal, list_sql, denied = _prior.guard, _prior.ident, _prior.literal, _prior.list_sql, _prior.denied
READ, COMMIT = _prior.READ, _prior.COMMIT
API = _prior.API
BEGIN = "BEGIN ISOLATION LEVEL READ COMMITTED;\n" + guard("pg_try_advisory_xact_lock(3041704)")
LABELS = (*_prior.LABELS, "checkpoint")
PREFIX = "id-edi-horizondb-p3-audit-worm-db-"
LOGIN = {**{label: PREFIX + label for label in LABELS}, "tenant-a": "edi_tenant_a", "tenant-b": "edi_tenant_b"}
ALIASES = tuple(PREFIX + label for label in ("tenant-a", "tenant-b", "blob-reader", "blob-probe"))
FIELDS = ("writer", "private_endpoint_ipv4", "tenant_id", "identities", "blob_account")
WRITER = re.compile(r"azhdp3wormdb([a-z0-9]{13})\.rw\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                    r"\.japaneast\.horizondb\.azure\.com")
SUBNET = ipaddress.IPv4Network("10.67.0.64/26")
# Client TLS is enforced by Guest._query; pg_stat_ssl measures the backend leg.
TRANSPORT = "inet_server_addr() IS NOT NULL"
EXPORT_NS = "edi_p3_audit_export"
CAPTURE_NS = "edi_p3_audit"
CHECKPOINT_NS = "edi_p3_audit_checkpoint"
OBSERVE = "SELECT edi_p3_audit_checkpoint.observe();\n"
SESSION_SETTINGS = ("SET search_path = pg_catalog, pg_temp;\nSET statement_timeout = '5s';\n"
                    "SET lock_timeout = '1500ms';\nSET idle_in_transaction_session_timeout = '5s';\n")
ASSETS = (*_prior.BODIES,
          "labs/p3/audit/export/db/_blob_target.sql",
          "labs/p3/audit/export/checkpoint/_observation.sql",
          "labs/p3/audit/export/checkpoint/observe-reader.sql",
          "labs/p3/audit-worm-horizondb/sql/install-checkpoint-body.sql")


class Failure(Exception):
    def __init__(self, stage, *, reason=None):
        super().__init__(stage)
        self.stage, self.reason, self.sqlstate = stage, reason, None
        self.cleanup = []


def _uuid(value):
    return isinstance(value, str) and str(UUID(value)) == value and UUID(value).int != 0


def _config(config):
    checked = {field: config[field] for field in FIELDS}
    writer, address, tenant, identities, account = checked.values()
    match = WRITER.fullmatch(writer)
    endpoint = ipaddress.IPv4Address(address)
    if (not match or account != "stp3wormdb" + match[1] or str(endpoint) != address
            or not 4 <= int(endpoint) - int(SUBNET.network_address) < 63
            or endpoint == SUBNET.network_address + 4  # This is the dedicated Blob private IP.
            or not _uuid(tenant) or not isinstance(identities, dict) or set(identities) != set(LABELS)):
        raise ValueError()
    used = {tenant}
    for pair in identities.values():
        if not isinstance(pair, dict) or set(pair) != {"client_id", "object_id"}:
            raise ValueError()
        for value in pair.values():
            if not _uuid(value) or value in used:
                raise ValueError()
            used.add(value)
    return checked


def _session(label, database):
    admin = str(label == "bootstrap").lower()
    return guard(f"""current_database() = {literal(database)} AND session_user = current_user
AND current_user = {literal(LOGIN[label])} AND NOT pg_is_in_recovery()
AND current_setting('server_version_num')::integer / 10000 = 17
AND EXISTS (SELECT FROM pg_roles WHERE rolname = current_user AND rolcanlogin AND NOT rolsuper
    AND NOT rolreplication AND NOT rolbypassrls AND rolcreatedb = {admin} AND rolcreaterole = {admin})
AND ({TRANSPORT})""")


def _bindings(config, *, fresh):
    expected = ", ".join(
        f"({literal(LOGIN[label])}::name, {literal(config['identities'][label]['object_id'])}, {int(label == 'bootstrap')})"
        for label in LABELS)
    return f"""
WITH expected(role_name, object_id, admin) AS (VALUES {expected}),
principals AS MATERIALIZED (SELECT * FROM pg_catalog.pgaadauth_list_principals(false))
SELECT count(*) = {len(LABELS)} AND bool_and(CASE WHEN e.admin = 0 AND {str(fresh).lower()} THEN
    r.oid IS NULL AND b.total = 0
ELSE
    r.oid IS NOT NULL AND r.rolcanlogin AND NOT (r.rolsuper OR r.rolreplication OR r.rolbypassrls)
    AND (e.admin = 1 OR (r.rolinherit AND NOT r.rolcreatedb AND NOT r.rolcreaterole))
    AND b.total = 1 AND b.exact = 1
END)
AND NOT EXISTS (SELECT FROM principals WHERE rolname IN ({list_sql(ALIASES + GROUPS)}))
AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ({list_sql(ALIASES)}))
FROM expected e LEFT JOIN pg_roles r ON r.rolname = e.role_name
CROSS JOIN LATERAL (
    SELECT count(*) AS total,
        count(*) FILTER (WHERE p.rolname = e.role_name AND lower(p.objectid) = e.object_id
            AND lower(p.tenantid) = {literal(config['tenant_id'])} AND p.principaltype = 'service'
            AND p.ismfa = 0 AND p.isadmin = e.admin) AS exact
    FROM principals p WHERE p.rolname = e.role_name OR lower(p.objectid) = e.object_id
) b
"""


def _quote(text):
    return "'" + text.replace("'", "''") + "'"


def _values(rows):
    return ", ".join("(" + ", ".join(_quote(x) if isinstance(x, str) else str(x).lower() for x in row) + ")"
                     for row in rows)


def _memberships(*, configured, leased):
    bootstrap, manager, installer = (LOGIN[label] for label in ("bootstrap", "manager", "installer"))
    edges = [(group, manager, bootstrap, True, False, False) for group in GROUPS]
    if configured:
        edges += [(group, LOGIN[label], manager, False, True, False) for group, label in MEMBERS]
    if leased:
        edges += [(group, installer, manager, False, False, True) for group in OWNERS]
    known = list_sql(GROUPS + tuple(LOGIN[label] for label in LABELS[1:]))
    return f"""
WITH membership AS (
    SELECT r.rolname::text AS roleid, m.rolname::text AS member, g.rolname::text AS grantor,
           a.admin_option, a.inherit_option, a.set_option, g.rolsuper AS service_grant
    FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid
    JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.grantor
    WHERE r.rolname IN ({known}) OR m.rolname IN ({known}) OR g.rolname IN ({known})
), expected(roleid, member, grantor, admin_option, inherit_option, set_option) AS (VALUES {_values(edges)}),
provider AS (SELECT * FROM membership WHERE member = {literal(bootstrap)} AND service_grant
    AND admin_option AND NOT inherit_option AND NOT set_option AND roleid IN ({known})),
actual AS (SELECT roleid, member, grantor, admin_option, inherit_option, set_option FROM membership
    WHERE (roleid, member, grantor) NOT IN (SELECT roleid, member, grantor FROM provider))
SELECT (SELECT count(*) = {len(GROUPS)} AND bool_and(NOT (rolcanlogin OR rolsuper OR rolcreatedb
    OR rolcreaterole OR rolreplication OR rolbypassrls)) FROM pg_roles WHERE rolname IN ({list_sql(GROUPS)}))
AND (SELECT count(*) = {len(GROUPS)} AND count(DISTINCT roleid) = {len(GROUPS)}
    FROM provider WHERE roleid IN ({list_sql(GROUPS)}))
AND NOT EXISTS (SELECT FROM pg_default_acl d JOIN pg_roles r ON r.oid = d.defaclrole WHERE r.rolname IN ({known}))
AND NOT EXISTS (SELECT FROM expected FULL JOIN actual USING
    (roleid, member, grantor, admin_option, inherit_option, set_option)
    WHERE expected.roleid IS NULL OR actual.roleid IS NULL)
"""


def _database(stamp, *, leased=False):
    bootstrap, installer = LOGIN["bootstrap"], LOGIN["installer"]
    acl = [(grantee, "CONNECT") for grantee in (
        LOGIN["manager"], installer, LOGIN["checkpoint"], RUNTIME, COLLECTOR, EXECUTOR, RECONCILER)]
    if leased:
        acl.append((installer, "CREATE"))
    return f"""
SELECT d.datallowconn AND NOT d.datistemplate AND r.rolname = {literal(bootstrap)}
AND shobj_description(d.oid, 'pg_database') = {literal(stamp)}
AND NOT EXISTS (
    WITH expected(grantee, privilege) AS (VALUES {_values(acl)}),
    actual AS (
        SELECT COALESCE(grantee.rolname::text, 'PUBLIC') AS grantee, a.privilege_type AS privilege,
               a.grantor = d.datdba AND NOT a.is_grantable AS ordinary
        FROM aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a
        LEFT JOIN pg_roles grantee ON grantee.oid = a.grantee WHERE a.grantee <> d.datdba
    )
    SELECT FROM expected FULL JOIN actual USING (grantee, privilege)
    WHERE expected.grantee IS NULL OR actual.grantee IS NULL OR NOT actual.ordinary)
FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE d.datname = 'edi_p2'
"""


FRESH = f"""NOT EXISTS (SELECT FROM pg_database WHERE datname = 'edi_p2')
AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ({list_sql(GROUPS + tuple(LOGIN.values())[1:] + ALIASES)}))"""


def _prepare(guest, root):
    try:
        config = _config(guest.config)
        bodies = []
        for path in ASSETS:
            with (Path(root) / path).open("rb") as stream:
                raw = stream.read(32769)
            if not raw.endswith(b"\n") or len(raw) > 32768 or b"\0" in raw:
                raise ValueError()
            bodies.append(raw.decode("ascii"))
        p2, capture, trigger, ledger, reconciliation, target, projection, observer, checkpoint = bodies
        expected_meta = (
            (p2, ()), (capture, ()), (trigger, ()), (ledger, ()), (reconciliation, ()),
            (target, (r"SELECT set_config('edi_p3_audit_export.blob_account', :'blob_account', true) AS p3_blob_account \gset",)),
            (projection, (r"$projection$ AS p3_checkpoint_select \gset",)),
            (observer, (r"\set ON_ERROR_STOP on",)), (checkpoint, (r"\unset p3_checkpoint_select",)))
        for body, expected in expected_meta:
            if tuple(line for line in body.splitlines() if "\\" in line) != expected:
                raise ValueError()
        # These grants belong to the manager and bootstrap, not the installer.
        runtime_grant = "GRANT edi_runtime TO edi_tenant_a, edi_tenant_b;\n"
        collector_connect = "GRANT CONNECT ON DATABASE edi_p2 TO edi_p3_audit_collector;\n"
        if (p2.count(runtime_grant) != 1 or capture.count(collector_connect) != 1
                or not capture.endswith(collector_connect)):
            raise ValueError()
        p2 = p2.replace(runtime_grant, "", 1)
        capture = capture.removesuffix(collector_connect)
        seed = hashlib.sha256("\0".join(bodies).encode("ascii")).hexdigest()
        stamp = "p3-audit-worm-db-v1:" + hashlib.sha256(json.dumps(
            config | {"sql": seed}, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
        return config, stamp, (p2, capture, trigger, ledger, reconciliation, target, projection, observer, checkpoint)
    except (OSError, ValueError, TypeError, KeyError):
        raise Failure("sql-assets-or-scope") from None


def _sql(guest, stage, label, script, *, database=DB, read_only=False, rows=0, cleanup=False):
    return guest.sql(stage, label, SESSION_SETTINGS + _session(label, database) + script, database=database,
                     read_only=read_only, rows=rows, cleanup=cleanup)


def _preflight(guest, config):
    _sql(guest, "fresh-scope", "bootstrap", READ + guard("current_setting('transaction_read_only') = 'on'")
         + guard(API) + guard(FRESH) + guard(_bindings(config, fresh=True)) + COMMIT,
         database="postgres", read_only=True)


def preflight(guest, root=ROOT):
    """Read-only check; existing or partially initialized scopes are refused."""
    config, _, _ = _prepare(guest, root)
    _preflight(guest, config)
    return True


def _bootstrap(guest, config, stamp):
    manager, installer, checkpoint = (ident(LOGIN[label]) for label in ("manager", "installer", "checkpoint"))
    principals = "\n".join(
        "SELECT pg_catalog.pgaadauth_create_principal_with_oid("
        f"{literal(LOGIN[label])}::text, {literal(config['identities'][label]['object_id'])}::text,"
        f" 'service'::text, false, false) AS p3_created_{i} \\gset"
        for i, label in enumerate(LABELS[1:]))
    groups = ", ".join(GROUPS)
    roles = "".join(f"CREATE ROLE {group} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;\n"
                    for group in GROUPS)
    _sql(guest, "principal-registration", "bootstrap", BEGIN + guard(API) + guard(FRESH)
         + guard(_bindings(config, fresh=True)) + principals + "\n"
         + guard(_bindings(config, fresh=False)) + "SET LOCAL createrole_self_grant = '';\n" + roles
         + f"GRANT {groups} TO {manager} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;\n"
         + guard(_memberships(configured=False, leased=False)) + COMMIT, database="postgres")
    _sql(guest, "database-create", "bootstrap", guard(API) + guard(_bindings(config, fresh=False))
         + guard(_memberships(configured=False, leased=False))
         + guard("NOT EXISTS (SELECT FROM pg_database WHERE datname = 'edi_p2')")
         + "CREATE DATABASE edi_p2 TEMPLATE template0 ALLOW_CONNECTIONS false;\n" + BEGIN
         + f"COMMENT ON DATABASE edi_p2 IS {literal(stamp)};\nREVOKE ALL ON DATABASE edi_p2 FROM PUBLIC;\n"
           f"GRANT CONNECT ON DATABASE edi_p2 TO {manager}, {installer}, {checkpoint}, "
           f"{RUNTIME}, {COLLECTOR}, {EXECUTOR}, {RECONCILER};\n"
           "ALTER DATABASE edi_p2 ALLOW_CONNECTIONS true;\n"
         + guard(_database(stamp)) + COMMIT, database="postgres")
    _sql(guest, "manager-runtime-grants", "manager", BEGIN + guard(_database(stamp))
         + guard(_memberships(configured=False, leased=False))
         + "".join(f"GRANT {group} TO {ident(LOGIN[label])} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE "
                   f"GRANTED BY {manager};\n" for group, label in MEMBERS)
         + guard(_memberships(configured=True, leased=False)) + COMMIT)


def _lease(guest, actor, kind, before, acquire, leased, release, work):
    primary = None
    try:
        _sql(guest, kind + "-acquire", actor, BEGIN + guard(before) + acquire + guard(leased) + COMMIT)
        return work()
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            _sql(guest, kind + "-release", actor,
                 BEGIN + guard(f"({before}) OR ({leased})") + release + guard(before) + COMMIT, cleanup=True)
        except Exception:
            if primary is None:
                raise
            if isinstance(getattr(primary, "cleanup", None), list):
                primary.cleanup.append(kind + "-release")


def _install_ddl(guest, config, stamp, bodies):
    p2, capture, trigger, ledger, reconciliation, target, projection, _, checkpoint = bodies
    installer, manager = ident(LOGIN["installer"]), ident(LOGIN["manager"])
    role_before, role_leased = (_memberships(configured=True, leased=value) for value in (False, True))
    db_before, db_leased = (_database(stamp, leased=value) for value in (False, True))
    schema_fresh = " AND ".join(f"to_regnamespace({literal(n)}) IS NULL"
                                for n in ("edi", CAPTURE_NS, EXPORT_NS, CHECKPOINT_NS))
    ddl = (BEGIN + guard(db_leased) + guard(role_leased) + guard(schema_fresh) + p2 + capture + f"""
SET LOCAL ROLE {CAPTURE};
GRANT USAGE ON SCHEMA {CAPTURE_NS} TO {installer}, {LEDGER};
GRANT EXECUTE ON FUNCTION {CAPTURE_NS}.capture_event() TO {installer};
GRANT SELECT ON {CAPTURE_NS}.events TO {LEDGER};
RESET ROLE;
""" + trigger + f"""
SET LOCAL ROLE {CAPTURE};
REVOKE EXECUTE ON FUNCTION {CAPTURE_NS}.capture_event() FROM {installer};
REVOKE USAGE ON SCHEMA {CAPTURE_NS} FROM {installer};
RESET ROLE;
CREATE SCHEMA {EXPORT_NS} AUTHORIZATION {LEDGER};
CREATE SCHEMA {CHECKPOINT_NS} AUTHORIZATION {LEDGER};
SET LOCAL ROLE {LEDGER};
""" + ledger + reconciliation + guard(f"""to_regclass('{EXPORT_NS}.blob_destination') IS NULL
AND NOT EXISTS (SELECT FROM {EXPORT_NS}.batches)
AND NOT EXISTS (SELECT FROM {EXPORT_NS}.claimed_events)
AND NOT EXISTS (SELECT FROM {CAPTURE_NS}.events)
AND (SELECT last_value = 1 AND NOT is_called FROM {EXPORT_NS}.batches_batch_id_seq)""")
           + f"\\set blob_account {literal(config['blob_account'])}\n" + target + "\\unset blob_account\n"
           + projection + checkpoint + guard(f"""
(SELECT count(*) = 1 AND bool_and(singleton AND account = {literal(config['blob_account'])}
    AND ledger_id <> '00000000-0000-0000-0000-000000000000'::uuid)
 FROM {EXPORT_NS}.blob_destination)""")
           + f"SELECT {EXPORT_NS}.blob_target();\nRESET ROLE;\n" + guard(_shape()) + COMMIT)
    owners = ", ".join(OWNERS)

    def owner_lease():
        return _lease(guest, "manager", "owner-lease", role_before, (
            f"GRANT {owners} TO {installer} WITH ADMIN FALSE, INHERIT FALSE, SET TRUE GRANTED BY {manager};\n"),
            role_leased, f"REVOKE {owners} FROM {installer} GRANTED BY {manager};\n",
            lambda: _sql(guest, "installer-ddl", "installer", ddl, rows=1))

    return _lease(guest, "bootstrap", "database-lease", db_before,
                  f"GRANT CREATE ON DATABASE edi_p2 TO {installer};\n", db_leased,
                  f"REVOKE CREATE ON DATABASE edi_p2 FROM {installer};\n", owner_lease)


_EDI_TABLES = ("inbox", "dedup_conflict", "orders", "effect_ledger", "outbox", "audit", "consumer_ledger",
               "delivery", "delivery_attempt", "ack")
_RELATIONS = (
    *((f"edi.{table}", "r", LOGIN["installer"]) for table in _EDI_TABLES),
    (f"{CAPTURE_NS}.capture", "r", CAPTURE), (f"{CAPTURE_NS}.events", "v", CAPTURE),
    *((f"{EXPORT_NS}.{table}", "r", LEDGER) for table in ("batches", "claimed_events", "blob_destination")),
    (f"{EXPORT_NS}.batches_batch_id_seq", "S", LEDGER),
)
_FUNCTIONS = (
    (f"{CAPTURE_NS}.capture_event()", CAPTURE, "trigger", "v", ""),
    (f"{EXPORT_NS}.claim_batch(integer)", LEDGER, "jsonb", "v", EXECUTOR),
    (f"{EXPORT_NS}.mark_verified(bigint, text)", LEDGER, "boolean", "v", EXECUTOR),
    (f"{EXPORT_NS}.reconciliation_health()", LEDGER, "jsonb", "s", RECONCILER),
    (f"{EXPORT_NS}.blob_target()", LEDGER, "jsonb", "s", EXECUTOR),
    (f"{CHECKPOINT_NS}.observe()", LEDGER, "jsonb", "s", LOGIN["checkpoint"]),
)


def _shape():
    schemas = (("edi", LOGIN["installer"]), (CAPTURE_NS, CAPTURE), (EXPORT_NS, LEDGER), (CHECKPOINT_NS, LEDGER))
    acl = [(ns, role, "USAGE") for ns, roles in (
        ("edi", (RUNTIME, CAPTURE)), (CAPTURE_NS, (COLLECTOR, LEDGER)),
        (EXPORT_NS, (EXECUTOR, RECONCILER)), (CHECKPOINT_NS, (LOGIN["checkpoint"],))) for role in roles]
    acl += [(f"{CAPTURE_NS}.events", role, "SELECT") for role in (COLLECTOR, LEDGER)]
    acl += [(f"edi.{table}", RUNTIME, "SELECT") for table in _EDI_TABLES]
    acl += [(f"edi.{table}", RUNTIME, "INSERT") for table in _EDI_TABLES if table != "delivery_attempt"]
    acl += [(f"edi.{table}.{column}", role, privilege) for table, columns, role, privilege in (
        ("inbox", ("tenant_id", "agreement_id", "message_key", "raw_hash"), CAPTURE, "SELECT"),
        ("inbox", ("state", "fence", "lease_until"), RUNTIME, "UPDATE"),
        ("outbox", ("published",), RUNTIME, "UPDATE"),
        ("delivery", ("state",), RUNTIME, "UPDATE"),
        ("delivery_attempt", ("tenant_id", "agreement_id", "message_key", "started_at"), RUNTIME, "INSERT"),
    ) for column in columns]
    acl += [(func, role, "EXECUTE") for func, _, _, _, role in _FUNCTIONS if role]
    schemas_in = list_sql(tuple(name for name, _ in schemas))
    return f"""
WITH namespaces AS (
    SELECT oid, nspname::text AS object, nspowner AS owner, nspacl AS acl FROM pg_namespace
    WHERE nspname IN ({schemas_in})
), relations AS (
    SELECT c.oid, n.object || '.' || c.relname AS object, c.relowner AS owner, c.relkind::text AS kind,
           c.relpersistence = 'p' AND c.relrowsecurity = (n.object = 'edi')
               AND c.relforcerowsecurity = (n.object = 'edi') AS valid, c.relacl AS acl
    FROM pg_class c JOIN namespaces n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','v','S','p','m','f')
), functions AS (
    SELECT p.oid, n.object || '.' || p.proname || '(' || oidvectortypes(p.proargtypes) || ')' AS object,
           p.proowner AS owner, p.proacl AS acl, p.prorettype::regtype::text AS result, p.provolatile::text AS volatility,
           p.prosecdef AND p.prokind = 'f' AND NOT p.proretset
               AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
               AND (n.object <> '{CHECKPOINT_NS}' OR p.prosqlbody IS NOT NULL) AS valid
    FROM pg_proc p JOIN namespaces n ON n.oid = p.pronamespace
), acl_sources AS (
    SELECT object, owner, COALESCE(acl, acldefault('n', owner)) AS acl FROM namespaces
    UNION ALL SELECT object, owner, COALESCE(acl, acldefault(CASE WHEN kind = 'S' THEN 's' ELSE 'r' END::"char", owner))
        FROM relations
    UNION ALL SELECT object, owner, COALESCE(acl, acldefault('f', owner)) FROM functions
    UNION ALL SELECT r.object || '.' || a.attname, r.owner, a.attacl FROM relations r
        JOIN pg_attribute a ON a.attrelid = r.oid WHERE a.attnum > 0 AND NOT a.attisdropped
), actual_acl AS (
    SELECT x.object, COALESCE(r.rolname::text, 'PUBLIC') AS grantee, a.privilege_type AS privilege,
           a.grantor = x.owner AND NOT a.is_grantable AS ordinary
    FROM acl_sources x CROSS JOIN LATERAL aclexplode(x.acl) a LEFT JOIN pg_roles r ON r.oid = a.grantee
    WHERE a.grantee <> x.owner
), expected_acl(object, grantee, privilege) AS (VALUES {_values(acl)}),
expected_ns(object, owner) AS (VALUES {_values(schemas)}),
expected_rel(object, kind, owner) AS (VALUES {_values(_RELATIONS)}),
expected_func(object, owner, result, volatility) AS (VALUES
    {_values(tuple(f[:4] for f in _FUNCTIONS))}),
policies AS (
    SELECT r.object, p.polname, p.polcmd, p.polpermissive, p.polroles
    FROM pg_policy p JOIN relations r ON r.oid = p.polrelid
)
SELECT NOT EXISTS (SELECT FROM expected_ns e FULL JOIN namespaces n USING (object)
    WHERE e.owner IS DISTINCT FROM (SELECT rolname::text FROM pg_roles WHERE oid = n.owner))
AND NOT EXISTS (SELECT FROM expected_rel e FULL JOIN relations r USING (object, kind)
    WHERE e.owner IS DISTINCT FROM (SELECT rolname::text FROM pg_roles WHERE oid = r.owner) OR r.valid IS NOT TRUE)
AND NOT EXISTS (SELECT FROM expected_func e FULL JOIN functions f USING (object, result, volatility)
    WHERE e.owner IS DISTINCT FROM (SELECT rolname::text FROM pg_roles WHERE oid = f.owner) OR f.valid IS NOT TRUE)
AND NOT EXISTS (SELECT FROM expected_acl e FULL JOIN actual_acl a USING (object, grantee, privilege)
    WHERE e.grantee IS NULL OR a.grantee IS NULL OR NOT a.ordinary)
AND (SELECT count(*) = 12 AND count(*) FILTER (WHERE polname = 'tenant_scope' AND polcmd = '*'
       AND polpermissive AND polroles = ARRAY[to_regrole('{RUNTIME}')::oid]) = 10
    AND count(*) FILTER (WHERE object = 'edi.inbox' AND polname = 'p3_capture_source' AND polcmd = 'r'
       AND polpermissive AND polroles = ARRAY[to_regrole('{CAPTURE}')::oid]) = 1
    AND count(*) FILTER (WHERE object = 'edi.delivery' AND polname = 'delivery_no_requeue' AND polcmd = 'w'
       AND NOT polpermissive AND polroles = ARRAY[to_regrole('{RUNTIME}')::oid]) = 1 FROM policies)
AND (SELECT count(*) = 1 AND bool_and(r.object = 'edi.audit' AND t.tgname = 'p3_capture'
      AND t.tgtype = 5 AND t.tgenabled = 'O' AND t.tgqual IS NULL AND t.tgnargs = 0
      AND f.object = '{CAPTURE_NS}.capture_event()')
     FROM pg_trigger t JOIN relations r ON r.oid = t.tgrelid LEFT JOIN functions f ON f.oid = t.tgfoid
     WHERE NOT t.tgisinternal)
AND NOT EXISTS (SELECT FROM pg_roles r WHERE r.rolname IN ({list_sql(tuple(LOGIN.values())[1:])})
    AND has_schema_privilege(r.oid, 'public', 'CREATE'))
"""


def _negative(label):
    statements = [*(f"SET LOCAL ROLE {role}" for role in OWNERS),
                  "CREATE SCHEMA p3_unexpected_create", "CREATE TEMP TABLE p3_unexpected_temp (a integer)",
                  f"SELECT 1 FROM {CAPTURE_NS}.capture LIMIT 1", f"SELECT 1 FROM {CAPTURE_NS}.events LIMIT 1",
                  *(f"SELECT 1 FROM {EXPORT_NS}.{relation} LIMIT 1"
                    for relation in ("blob_destination", "batches", "claimed_events", "batches_batch_id_seq"))]
    if label == "installer":
        statements.append(f"GRANT {CAPTURE} TO {ident(LOGIN[label])}")
        statements.append(f"CREATE OR REPLACE TRIGGER p3_capture AFTER INSERT ON edi.audit "
                          f"FOR EACH ROW EXECUTE FUNCTION {CAPTURE_NS}.capture_event()")
    tenant = label in ("tenant-a", "tenant-b")
    test = "BEGIN;\n"
    if tenant:
        own, other = (literal(LOGIN[x]) for x in (label, "tenant-b" if label == "tenant-a" else "tenant-a"))
        test += (f"SET LOCAL edi.tenant_id = {own};\n"
                 + guard("NOT EXISTS (SELECT FROM edi.inbox) AND NOT EXISTS (SELECT FROM edi.audit)")
                 + f"SET LOCAL edi.tenant_id = {other};\n")
        statements += ["ALTER TABLE edi.audit DISABLE TRIGGER p3_capture",
                       "INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash) "
                       f"VALUES ({other}, 'order-v1', 'p3-cross-tenant-denial', repeat('0',64))"]
    elif label != "installer":
        statements.append("SELECT 1 FROM edi.audit LIMIT 1")
    # Check live EXECUTE ACLs without ever invoking either claim or mark.
    group = {member: group for group, member in MEMBERS}.get(label)
    execute_expected = _values((func, bool(role) and role in (LOGIN[label], group))
                               for func, _, _, _, role in _FUNCTIONS)
    return test + guard(f"""
WITH expected(object, allowed) AS (VALUES {execute_expected})
SELECT count(*) = {len(_FUNCTIONS)} AND bool_and(has_function_privilege(p.oid, 'EXECUTE') = e.allowed)
FROM expected e JOIN pg_namespace n ON n.nspname = split_part(e.object, '.', 1)
JOIN pg_proc p ON p.pronamespace = n.oid
    AND p.proname || '(' || oidvectortypes(p.proargtypes) || ')' = split_part(e.object, '.', 2)
""") + denied(statements) + "ROLLBACK;\n"


def _verify(guest, config, stamp, target, observer):
    if (not isinstance(target, dict) or set(target) != {"account", "ledgerId"}
            or target["account"] != config["blob_account"] or not isinstance(target["ledgerId"], str)
            or not re.fullmatch(r"[a-f0-9]{32}", target["ledgerId"]) or not UUID(target["ledgerId"]).int):
        raise Failure("installer-destination", reason="unexpected-target")
    _sql(guest, "post-install-principals", "bootstrap", READ + guard(API)
         + guard(_bindings(config, fresh=False)) + COMMIT, database="postgres", read_only=True)
    _sql(guest, "post-install-catalogs", "bootstrap", READ + guard(_database(stamp))
         + guard(_memberships(configured=True, leased=False)) + guard(_shape()) + COMMIT, read_only=True)
    for label in LABELS[1:]:
        _sql(guest, "denial-" + label, label, _negative(label))
    exported, = _sql(guest, "exporter-destination", "exporter",
                     READ + f"SELECT {EXPORT_NS}.blob_target();\n" + COMMIT, read_only=True, rows=1)
    if exported != target:
        raise Failure("exporter-destination", reason="unexpected-target")
    health, = _sql(guest, "empty-reconciliation", "reconciler",
                   READ + f"SELECT {EXPORT_NS}.reconciliation_health();\n" + COMMIT, read_only=True, rows=1)
    expected = dict.fromkeys(("sourceEvents", "unassignedEvents", "pendingEvents", "verifiedEvents",
                              "inconsistentEvents", "orphanedAssignments", "inconsistentBatches"), 0)
    expected |= {"oldestUnverifiedEventAtUtc": None, "schemaVersion": 1}
    if health != expected or any(type(health[k]) is not type(v) for k, v in expected.items()):
        raise Failure("empty-reconciliation", reason="not-empty")
    snapshot, = _sql(guest, "empty-checkpoint", "checkpoint", observer, read_only=True, rows=1)
    if (snapshot != {"schemaVersion": 1, "targets": [target], "batches": [], "source": [], "memberships": []}
            or type(snapshot["schemaVersion"]) is not int):
        raise Failure("empty-checkpoint", reason="not-empty-or-wrong-target")
    wrong_tx, = _sql(guest, "checkpoint-transaction-fence", "checkpoint", READ + OBSERVE + COMMIT,
                     read_only=True, rows=1)
    if wrong_tx != {"error": "invalid_checkpoint_session"}:
        raise Failure("checkpoint-transaction-fence")


def install(guest, root=ROOT):
    """Apply once and independently verify the untouched native ledger and ACLs."""
    config, stamp, bodies = _prepare(guest, root)
    _preflight(guest, config)
    _bootstrap(guest, config, stamp)
    target, = _install_ddl(guest, config, stamp, bodies)
    _verify(guest, config, stamp, target, bodies[-2])
    return target
