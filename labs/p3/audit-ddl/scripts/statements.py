"""SQL for the private managed audit DDL lab; never invokes the socket lab wrappers."""

import hashlib
import re
from pathlib import Path

LABELS = ("bootstrap", "manager", "installer", "tenant-a", "tenant-b", "exporter", "reconciler")
LOGIN = {label: "id-edi-horizondb-p3-audit-ddl-" + label for label in LABELS}
DB = "edi_p2"
RUNTIME = "edi_runtime"
CAPTURE = "edi_p3_audit_owner"
COLLECTOR = "edi_p3_audit_collector"
LEDGER = "edi_p3_audit_export_owner"
EXECUTOR = "edi_p3_audit_export_executor"
RECONCILER = "edi_p3_audit_export_reconciler"
GROUPS = (RUNTIME, CAPTURE, COLLECTOR, LEDGER, EXECUTOR, RECONCILER)
OWNERS = (CAPTURE, LEDGER)
MEMBERS = ((RUNTIME, "tenant-a"), (RUNTIME, "tenant-b"),
           (EXECUTOR, "exporter"), (RECONCILER, "reconciler"))
BODIES = (
    "db/migrations/_0001_edi_schema.sql",
    "labs/p3/audit/capture/_capture_objects.sql",
    "labs/p3/audit/capture/_capture_trigger.sql",
    "labs/p3/audit/export/db/_export_ledger.sql",
    "labs/p3/audit/export/db/_reconciliation.sql",
)


def ident(value):
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", value):
        raise ValueError()
    return '"' + value + '"'


def literal(value):
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", value):
        raise ValueError()
    return "'" + value + "'"


def list_sql(values):
    return ", ".join(map(literal, values))


def regrole(value):
    return literal(ident(value).strip('"')) + "::name"


def guard(predicate):
    return f"""SELECT COALESCE(({predicate}), false) AS p3_ok \\gset
\\if :p3_ok
\\else
DO $$ BEGIN RAISE check_violation; END $$;
\\endif
"""


def session(label, database):
    return guard(f"""current_database() = {literal(database)} AND session_user = current_user
AND current_user = {literal(LOGIN[label])} AND NOT pg_is_in_recovery()
AND current_setting('server_version_num')::integer / 10000 = 17
AND EXISTS (SELECT FROM pg_roles WHERE rolname = current_user AND rolcanlogin AND NOT rolsuper
    AND NOT rolreplication AND NOT rolbypassrls
    AND rolcreatedb = {'true' if label == 'bootstrap' else 'false'}
    AND rolcreaterole = {'true' if label == 'bootstrap' else 'false'})""")


LOCK = guard("pg_try_advisory_xact_lock(3041703)")
BEGIN = "BEGIN ISOLATION LEVEL READ COMMITTED;\n" + LOCK
READ = "BEGIN READ ONLY;\n"
COMMIT = "COMMIT;\n"

API = """
WITH expected(function_name, signature, result, input_names, default_count, defaults) AS (
  VALUES ('pgaadauth_create_principal_with_oid',
          'pg_catalog.pgaadauth_create_principal_with_oid(text,text,text,boolean,boolean,text,boolean)',
          'text', ARRAY['rolename','objectid','objecttype','isadmin','ismfa','tenantid','skipvalidation'],
          2, 'NULL::text, false'),
         ('pgaadauth_list_principals', 'pg_catalog.pgaadauth_list_principals(boolean)',
          'table(rolname name, principaltype text, objectid text, tenantid text, ismfa integer, isadmin integer)',
          ARRAY['isadminvalue'], 0, NULL)
)
SELECT count(*) = 2 AND count(*) FILTER (WHERE
    p.prokind = 'f' AND NOT p.prosecdef AND p.provariadic = 0 AND p.pronargdefaults = e.default_count
    AND p.proargnames[1:p.pronargs] = e.input_names
    AND pg_get_expr(p.proargdefaults, 0) IS NOT DISTINCT FROM e.defaults
    AND p.proretset = (e.result <> 'text') AND l.lanname = 'plpgsql'
    AND p.proowner = n.nspowner AND owner.rolsuper
    AND lower(replace(pg_get_function_result(p.oid), '"', '')) = e.result
    AND has_function_privilege(p.oid, 'EXECUTE')
    AND EXISTS (
      SELECT FROM pg_depend d JOIN pg_extension x ON x.oid = d.refobjid
      WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
        AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e' AND x.extname = 'pgaadauth')
  ) = 2
  AND NOT has_schema_privilege('pg_catalog', 'CREATE')
  AND (SELECT count(*) = 2 FROM pg_proc p
       WHERE p.pronamespace = 'pg_catalog'::regnamespace
         AND p.proname IN (SELECT function_name FROM expected))
FROM expected e JOIN pg_proc p ON p.oid = to_regprocedure(e.signature)
JOIN pg_language l ON l.oid = p.prolang
JOIN pg_namespace n ON n.oid = p.pronamespace
JOIN pg_roles owner ON owner.oid = p.proowner
"""


def bindings(config, *, fresh):
    expected = ",\n ".join(
        f"({regrole(LOGIN[label])}, {literal(config['identities'][label]['object_id'])}, {int(label == 'bootstrap')})"
        for label in LABELS
    )
    return f"""
WITH expected(role_name, object_id, admin) AS (VALUES {expected}),
principals AS MATERIALIZED (SELECT * FROM pg_catalog.pgaadauth_list_principals(false))
SELECT count(*) = 7 AND bool_and(CASE WHEN e.admin = 0 AND {str(fresh).lower()} THEN
    r.oid IS NULL AND b.total = 0
ELSE
    r.oid IS NOT NULL AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolreplication AND NOT r.rolbypassrls
    AND (e.admin = 1 OR (r.rolinherit AND NOT r.rolcreatedb AND NOT r.rolcreaterole))
    AND b.total = 1 AND b.exact = 1
END)
FROM expected e LEFT JOIN pg_roles r ON r.rolname = e.role_name
CROSS JOIN LATERAL (
    SELECT count(*) AS total,
        count(*) FILTER (WHERE p.rolname = e.role_name AND lower(p.objectid) = e.object_id
            AND lower(p.tenantid) = {literal(config['tenant_id'])} AND p.principaltype = 'service'
            AND p.ismfa = 0 AND p.isadmin = e.admin) AS exact
    FROM principals p WHERE p.rolname = e.role_name OR lower(p.objectid) = e.object_id
) b
"""


LEGACY_ROLES = ("edi_tenant_a", "edi_tenant_b")
FRESH = f"""NOT EXISTS (SELECT FROM pg_database WHERE datname = 'edi_p2')
AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ({list_sql(GROUPS + LEGACY_ROLES)}))"""


def database_attestation(stamp, *, leased=False):
    # Installer can CONNECT after cleanup so its negative controls use a real session.
    acl = [
        (LOGIN["manager"], LOGIN["bootstrap"], "CONNECT", False),
        (LOGIN["installer"], LOGIN["bootstrap"], "CONNECT", leased),
        (RUNTIME, LOGIN["bootstrap"], "CONNECT", False),
        (COLLECTOR, LOGIN["bootstrap"], "CONNECT", False),
        (EXECUTOR, LOGIN["bootstrap"], "CONNECT", False),
        (RECONCILER, LOGIN["bootstrap"], "CONNECT", False),
    ]
    if leased:
        acl += [(LOGIN["installer"], LOGIN["bootstrap"], "CREATE", False)]
    expected = ",\n ".join(f"({literal(a)}, {literal(b)}, {literal(c)}, {str(d).lower()})" for a, b, c, d in acl)
    if leased:
        extra = (f"AND NOT (a.grantee = (SELECT oid FROM pg_roles WHERE rolname = '{COLLECTOR}') "
                 f"AND a.grantor = (SELECT oid FROM pg_roles WHERE rolname = {literal(LOGIN['installer'])}) "
                 "AND a.privilege_type = 'CONNECT' AND NOT a.is_grantable)")
    else:
        extra = ""
    return f"""
SELECT d.datallowconn AND NOT d.datistemplate AND r.rolname = {literal(LOGIN['bootstrap'])}
    AND shobj_description(d.oid, 'pg_database') = {literal(stamp)}
    AND NOT EXISTS (
        WITH expected(grantee, grantor, privilege_type, is_grantable) AS (VALUES {expected}),
        actual AS (
            SELECT COALESCE(grantee.rolname::text, 'PUBLIC') AS grantee,
                   grantor.rolname::text AS grantor, a.privilege_type, a.is_grantable
            FROM aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a
            LEFT JOIN pg_roles grantee ON grantee.oid = a.grantee
            JOIN pg_roles grantor ON grantor.oid = a.grantor
            WHERE a.grantee <> d.datdba {extra}
        )
        SELECT FROM expected FULL JOIN actual USING (grantee, grantor, privilege_type, is_grantable)
        WHERE expected.grantee IS NULL OR actual.grantee IS NULL)
FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
WHERE d.datname = 'edi_p2'
"""


def memberships(*, configured, leased):
    bootstrap, manager, installer = (LOGIN[label] for label in ("bootstrap", "manager", "installer"))
    edges = [(group, manager, bootstrap, True, False, False) for group in GROUPS]
    if configured:
        edges += [(group, LOGIN[label], manager, False, True, False) for group, label in MEMBERS]
    if leased:
        edges += [(group, installer, manager, False, False, True) for group in OWNERS]
    expected = ",".join("(" + ",".join([*(literal(x) for x in edge[:3]),
                                         *(str(x).lower() for x in edge[3:])]) + ")" for edge in edges)
    known = list_sql(GROUPS + tuple(LOGIN[label] for label in LABELS[1:]))
    return f"""
SELECT (SELECT count(*) = {len(GROUPS)} AND bool_and(NOT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
                    OR rolreplication OR rolbypassrls)) FROM pg_roles WHERE rolname IN ({list_sql(GROUPS)}))
AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ({list_sql(LEGACY_ROLES)}))
AND NOT EXISTS (
    SELECT FROM pg_roles r JOIN pg_default_acl d ON d.defaclrole = r.oid
    WHERE r.rolname IN ({list_sql(OWNERS + (installer,))}))
AND (SELECT count(DISTINCT r.oid) = {len(GROUPS)}
    FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
    JOIN pg_roles member ON member.oid = m.member JOIN pg_roles grantor ON grantor.oid = m.grantor
    WHERE r.rolname IN ({list_sql(GROUPS)}) AND member.rolname = {literal(bootstrap)}
      AND grantor.rolsuper AND m.admin_option AND NOT m.inherit_option AND NOT m.set_option)
AND NOT EXISTS (
    WITH expected(roleid, member, grantor, admin_option, inherit_option, set_option) AS (VALUES {expected}), actual AS (
        SELECT r.rolname::text AS roleid, m.rolname::text AS member, g.rolname::text AS grantor,
               a.admin_option, a.inherit_option, a.set_option
        FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid
        JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.grantor
        WHERE (r.rolname IN ({known}) OR m.rolname IN ({known}) OR g.rolname IN ({known}))
              AND NOT (r.rolname IN ({known}) AND m.rolname = {literal(bootstrap)} AND g.rolsuper
                       AND a.admin_option AND NOT a.inherit_option AND NOT a.set_option)
    )
    SELECT FROM expected FULL JOIN actual USING (roleid, member, grantor, admin_option, inherit_option, set_option)
    WHERE expected.roleid IS NULL OR actual.roleid IS NULL)
"""


def registration(config):
    create = "\n".join(
        "SELECT pg_catalog.pgaadauth_create_principal_with_oid("
        f"{literal(LOGIN[label])}::text, {literal(config['identities'][label]['object_id'])}::text, "
        f"'service'::text, false, false) AS p3_created_{i} \\gset"
        for i, label in enumerate(LABELS[1:])
    )
    roles = "\n".join(f"CREATE ROLE {group} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;"
                      for group in GROUPS)
    return (BEGIN + guard(API) + guard(FRESH) + guard(bindings(config, fresh=True)) + create + "\n"
            + guard(bindings(config, fresh=False)) + "SET LOCAL createrole_self_grant = '';\n" + roles + "\n"
            + f"GRANT {', '.join(GROUPS)} TO {ident(LOGIN['manager'])} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;\n"
            + guard(memberships(configured=False, leased=False)) + COMMIT)


def create_database(config, stamp):
    # CREATE DATABASE is standalone. An interrupted provision is deliberately not adopted.
    return (guard(API) + guard(bindings(config, fresh=False)) + guard(memberships(configured=False, leased=False))
            + guard("NOT EXISTS (SELECT FROM pg_database WHERE datname = 'edi_p2')")
            + "CREATE DATABASE edi_p2 TEMPLATE template0 ALLOW_CONNECTIONS false;\n" + BEGIN
            + f"COMMENT ON DATABASE edi_p2 IS {literal(stamp)};\nREVOKE ALL ON DATABASE edi_p2 FROM PUBLIC;\n"
            + f"GRANT CONNECT ON DATABASE edi_p2 TO {ident(LOGIN['manager'])}, {ident(LOGIN['installer'])}, "
              f"{RUNTIME}, {COLLECTOR}, {EXECUTOR}, {RECONCILER};\n"
              "ALTER DATABASE edi_p2 ALLOW_CONNECTIONS true;\n"
            + guard(database_attestation(stamp)) + COMMIT)


def configure_members(stamp):
    return (BEGIN + guard(database_attestation(stamp)) + guard(memberships(configured=False, leased=False))
            + "".join(f"GRANT {group} TO {ident(LOGIN[label])} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE "
                      f"GRANTED BY {ident(LOGIN['manager'])};\n" for group, label in MEMBERS)
            + guard(memberships(configured=True, leased=False)) + COMMIT)


def database_lease(stamp, acquire):
    installer = ident(LOGIN["installer"])
    if acquire:
        command = (f"GRANT CREATE ON DATABASE edi_p2 TO {installer};\n"
                   f"GRANT CONNECT ON DATABASE edi_p2 TO {installer} WITH GRANT OPTION;\n")
    else:
        command = (f"REVOKE GRANT OPTION FOR CONNECT ON DATABASE edi_p2 FROM {installer} CASCADE;\n"
                   f"REVOKE CREATE ON DATABASE edi_p2 FROM {installer};\n")
        # Release also covers the case where the acquire committed but its receipt was lost.
        return (BEGIN + guard(f"({database_attestation(stamp, leased=True)}) OR ({database_attestation(stamp)})")
                + command + guard(database_attestation(stamp)) + COMMIT)
    return BEGIN + guard(database_attestation(stamp, leased=not acquire)) + command + guard(
        database_attestation(stamp, leased=acquire)) + COMMIT


def role_lease(stamp, acquire):
    owners = ", ".join(OWNERS)
    installer, manager = ident(LOGIN["installer"]), ident(LOGIN["manager"])
    command = (f"GRANT {owners} TO {installer} WITH ADMIN FALSE, INHERIT FALSE, SET TRUE GRANTED BY {manager};\n"
               if acquire else f"REVOKE {owners} FROM {installer} GRANTED BY {manager};\n")
    membership = memberships(configured=True, leased=not acquire)
    if not acquire:
        membership = f"({membership}) OR ({memberships(configured=True, leased=False)})"
    return (BEGIN + guard(database_attestation(stamp, leased=True))
            + guard(membership)
            + command + guard(memberships(configured=True, leased=acquire)) + COMMIT)


def load_bodies(root):
    bodies = []
    for path in BODIES:
        with (Path(root) / path).open("rb") as stream:
            data = stream.read(32769)
        if not data or len(data) > 32768 or b"\\" in data or b"\0" in data:
            raise ValueError()
        bodies.append(data.decode("ascii"))
    p2_grant = "GRANT edi_runtime TO edi_tenant_a, edi_tenant_b;\n"
    capture_check = "tenant_id IN ('edi_tenant_a', 'edi_tenant_b')"
    if (bodies[0].count(p2_grant) != 1 or bodies[1].count(capture_check) != 1
            or any(bodies[0].count(role) != 1 or bodies[1].count(role) != 1 for role in LEGACY_ROLES)):
        raise ValueError()
    # Keep the canonical RLS/capture logic: only map its hard-coded lab session names.
    # Move the internal P2 GRANT to the fresh manager session instead of giving the installer ADMIN.
    digest = hashlib.sha256("\0".join(bodies).encode("ascii")).hexdigest()
    bodies[0] = bodies[0].replace(p2_grant, "", 1)
    bodies[1] = bodies[1].replace(capture_check, f"tenant_id IN ({list_sql((LOGIN['tenant-a'], LOGIN['tenant-b']))})", 1)
    return digest, bodies


def shape(*, leased):
    installer = literal(LOGIN["installer"])
    owner_session = "" if leased else (
        f"AND NOT pg_has_role({installer}, '{CAPTURE}', 'SET') AND NOT pg_has_role({installer}, '{LEDGER}', 'SET')"
    )
    return f"""
SELECT (SELECT count(*) = 3 AND bool_and(r.rolname = e.owner)
        FROM (VALUES ('edi', {installer}), ('edi_p3_audit', '{CAPTURE}'),
                     ('edi_p3_audit_export', '{LEDGER}')) e(schema_name, owner)
        JOIN pg_namespace n ON n.nspname = e.schema_name JOIN pg_roles r ON r.oid = n.nspowner)
   AND NOT EXISTS (
        WITH expected(schema_name, grantee) AS (VALUES ('edi', '{RUNTIME}'), ('edi', '{CAPTURE}'),
              ('edi_p3_audit', '{COLLECTOR}'), ('edi_p3_audit', '{LEDGER}'),
              ('edi_p3_audit_export', '{EXECUTOR}'), ('edi_p3_audit_export', '{RECONCILER}')),
        actual AS (
            SELECT n.nspname::text AS schema_name, COALESCE(r.rolname::text, 'PUBLIC') AS grantee,
                   a.privilege_type, a.is_grantable, a.grantor = n.nspowner AS owner_grant
            FROM pg_namespace n CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a
            LEFT JOIN pg_roles r ON r.oid = a.grantee
            WHERE n.nspname IN ('edi', 'edi_p3_audit', 'edi_p3_audit_export') AND a.grantee <> n.nspowner
        )
        SELECT FROM expected FULL JOIN actual USING (schema_name, grantee)
        WHERE expected.grantee IS NULL OR actual.grantee IS NULL OR actual.privilege_type <> 'USAGE'
            OR actual.is_grantable OR NOT actual.owner_grant)
   AND (SELECT count(*) = 10 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND r.rolname = {installer})
        FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner
        WHERE c.relnamespace = to_regnamespace('edi') AND c.relkind = 'r')
   AND (SELECT count(*) = 1 FROM pg_trigger t
          JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_proc f ON f.oid = t.tgfoid JOIN pg_namespace fn ON fn.oid = f.pronamespace
          WHERE n.nspname = 'edi' AND c.relname = 'audit'
          AND t.tgname = 'p3_capture' AND NOT t.tgisinternal AND t.tgtype = 5 AND t.tgenabled = 'O'
          AND fn.nspname = 'edi_p3_audit' AND f.proname = 'capture_event' AND f.pronargs = 0)
   AND (SELECT count(*) = 5 AND bool_and(c.relkind = e.kind::"char" AND r.rolname = e.owner AND
            NOT EXISTS (SELECT FROM aclexplode(COALESCE(c.relacl, acldefault(e.acl_kind::"char", c.relowner))) a
                WHERE a.grantee <> c.relowner AND NOT (e.relation = 'events' AND a.privilege_type = 'SELECT'
                    AND NOT a.is_grantable AND a.grantee IN (to_regrole('{COLLECTOR}'), to_regrole('{LEDGER}')))))
        FROM (VALUES ('edi_p3_audit', 'capture', 'r', 'r', '{CAPTURE}'),
            ('edi_p3_audit', 'events', 'v', 'r', '{CAPTURE}'),
            ('edi_p3_audit_export', 'batches', 'r', 'r', '{LEDGER}'),
            ('edi_p3_audit_export', 'claimed_events', 'r', 'r', '{LEDGER}'),
            ('edi_p3_audit_export', 'batches_batch_id_seq', 'S', 's', '{LEDGER}')) e(ns, relation, kind, acl_kind, owner)
        JOIN pg_namespace n ON n.nspname = e.ns
        JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = e.relation
        JOIN pg_roles r ON r.oid = c.relowner)
   AND (SELECT count(*) = 4 AND bool_and(r.rolname = e.owner AND p.prosecdef AND p.prokind = 'f'
            AND NOT p.proretset AND p.prorettype = to_regtype(e.result)
            AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
            AND (SELECT count(*) = CASE WHEN e.caller IS NULL THEN 0 ELSE 1 END
                    AND COALESCE(bool_and(a.grantee = to_regrole(e.caller) AND NOT a.is_grantable
                        AND a.privilege_type = 'EXECUTE' AND a.grantor = p.proowner), true)
                 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
                 WHERE a.grantee <> p.proowner))
        FROM (VALUES ('edi_p3_audit', 'capture_event', '', '{CAPTURE}', 'trigger', NULL),
            ('edi_p3_audit_export', 'claim_batch', 'integer', '{LEDGER}', 'jsonb', '{EXECUTOR}'),
            ('edi_p3_audit_export', 'mark_verified', 'bigint, text', '{LEDGER}', 'boolean', '{EXECUTOR}'),
            ('edi_p3_audit_export', 'reconciliation_health', '', '{LEDGER}', 'jsonb', '{RECONCILER}'))
            e(ns, function_name, args, owner, result, caller)
        JOIN pg_namespace n ON n.nspname = e.ns
        JOIN pg_proc p ON p.pronamespace = n.oid AND p.proname = e.function_name
             AND oidvectortypes(p.proargtypes) = e.args
        JOIN pg_roles r ON r.oid = p.proowner)
   AND EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'edi_p3_audit' AND c.relname = 'events' AND has_schema_privilege('{LEDGER}', n.oid, 'USAGE')
          AND has_table_privilege('{LEDGER}', c.oid, 'SELECT')
          AND NOT has_table_privilege('{LEDGER}', c.oid, 'SELECT WITH GRANT OPTION,INSERT,UPDATE,DELETE'))
   AND NOT EXISTS (SELECT FROM pg_roles r WHERE r.rolname IN ({list_sql(tuple(LOGIN.values())[1:])})
        AND has_schema_privilege(r.oid, 'public', 'CREATE'))
   {owner_session}
"""


def install(stamp, bodies, *, fresh):
    p2, capture, trigger, ledger, reconciliation = bodies
    installer = ident(LOGIN["installer"])
    checks = (guard("""to_regnamespace('edi') IS NULL AND to_regnamespace('edi_p3_audit') IS NULL
                       AND to_regnamespace('edi_p3_audit_export') IS NULL""") if fresh else guard(shape(leased=True)))
    return (BEGIN + guard(database_attestation(stamp, leased=True))
            + guard(memberships(configured=True, leased=True)) + checks + (p2 if fresh else "")
            + capture + f"""
SET LOCAL ROLE {CAPTURE};
GRANT USAGE ON SCHEMA edi_p3_audit TO {installer}, {LEDGER};
GRANT EXECUTE ON FUNCTION edi_p3_audit.capture_event() TO {installer};
GRANT SELECT ON edi_p3_audit.events TO {LEDGER};
RESET ROLE;
""" + trigger + f"""
SET LOCAL ROLE {CAPTURE};
REVOKE EXECUTE ON FUNCTION edi_p3_audit.capture_event() FROM {installer};
REVOKE USAGE ON SCHEMA edi_p3_audit FROM {installer};
RESET ROLE;
CREATE SCHEMA IF NOT EXISTS edi_p3_audit_export AUTHORIZATION {LEDGER};
SET LOCAL ROLE {LEDGER};
""" + ledger + reconciliation + "RESET ROLE;\n" + guard(shape(leased=True)) + COMMIT)


HEALTH = "SELECT edi_p3_audit_export.reconciliation_health();\n"
CLAIM = "SELECT edi_p3_audit_export.claim_batch(1);\n"


def mark(batch_id, digest):
    if type(batch_id) is not int or not (0 < batch_id < 2**63) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError()
    return f"SELECT to_json(edi_p3_audit_export.mark_verified({batch_id}, {literal(digest)}));\n"


def tenant_row(label, digest, *, insert):
    tenant = literal(LOGIN[label])
    key = literal("p3-audit-ddl-" + label)
    digest = literal(digest)
    dml = ""
    if insert:
        dml = f"""
INSERT INTO edi.inbox(tenant_id, agreement_id, message_key, raw_hash)
VALUES ({tenant}, 'order-v1', {key}, {digest}) ON CONFLICT DO NOTHING;
INSERT INTO edi.audit(tenant_id, agreement_id, message_key, event)
VALUES ({tenant}, 'order-v1', {key}, 'received') ON CONFLICT DO NOTHING;
"""
    return (("BEGIN;\n" if insert else READ) + f"SET LOCAL edi.tenant_id = {tenant};\n" + dml + f"""
SELECT json_build_object('tenant_id', a.tenant_id, 'agreement_id', a.agreement_id, 'message_key', a.message_key,
    'event', a.event, 'actor_role', session_user, 'message_sha256', i.raw_hash,
    'occurred_at', to_char(a.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
FROM edi.audit a JOIN edi.inbox i USING (tenant_id, agreement_id, message_key)
WHERE a.tenant_id = {tenant} AND a.agreement_id = 'order-v1' AND a.message_key = {key}
  AND a.event = 'received' AND i.raw_hash = {digest};
""" + COMMIT)


def denied(statements):
    blocks = []
    for command in statements:
        if "$test$" in command or "$sql$" in command:
            raise ValueError()
        blocks.append(f"""
BEGIN
    EXECUTE $sql${command}$sql$;
EXCEPTION WHEN insufficient_privilege THEN
    blocked := true;
END;
IF NOT blocked THEN RAISE check_violation; END IF;
blocked := false;
""")
    return "DO $test$ DECLARE blocked boolean := false; BEGIN\n" + "".join(blocks) + "END $test$;\n"


def negatives(label):
    queries = [f"SET LOCAL ROLE {role}" for role in OWNERS]
    queries += ["SELECT 1 FROM edi_p3_audit.capture LIMIT 1", "SELECT 1 FROM edi_p3_audit.events LIMIT 1",
                "SELECT 1 FROM edi_p3_audit_export.batches LIMIT 1",
                "SELECT 1 FROM edi_p3_audit_export.claimed_events LIMIT 1",
                "CREATE SCHEMA p3_unexpected_create", "CREATE TEMP TABLE p3_unexpected_temp (a integer)"]
    if label != "exporter":
        queries += [CLAIM.strip(), mark(1, "0" * 64).strip()]
    if label != "reconciler":
        queries.append(HEALTH.strip())
    if label == "installer":
        queries += [f"GRANT {CAPTURE} TO {ident(LOGIN[label])}",
                    "CREATE OR REPLACE TRIGGER p3_capture AFTER INSERT ON edi.audit "
                    "FOR EACH ROW EXECUTE FUNCTION edi_p3_audit.capture_event()"]
    if label in ("tenant-a", "tenant-b"):
        own = literal(LOGIN[label])
        other = literal(LOGIN["tenant-b" if label == "tenant-a" else "tenant-a"])
        return ("BEGIN;\n" + f"SET LOCAL edi.tenant_id = {own};\n"
                + guard(f"NOT EXISTS (SELECT FROM edi.inbox WHERE tenant_id <> {own}) "
                        f"AND NOT EXISTS (SELECT FROM edi.audit WHERE tenant_id <> {own})")
                + f"SET LOCAL edi.tenant_id = {other};\n"
                + guard("NOT EXISTS (SELECT FROM edi.inbox) AND NOT EXISTS (SELECT FROM edi.audit)")
                + denied(queries + ["ALTER TABLE edi.audit DISABLE TRIGGER p3_capture",
                                    "INSERT INTO edi.inbox(tenant_id,agreement_id,message_key,raw_hash) "
                                     f"VALUES ({other}, 'order-v1', 'p3-spoof', repeat('0',64))"]) + "ROLLBACK;\n")
    if label in ("exporter", "reconciler"):
        queries += ["SELECT 1 FROM edi.audit LIMIT 1",
                    "DELETE FROM edi_p3_audit_export.claimed_events",
                    "SELECT nextval('edi_p3_audit_export.batches_batch_id_seq')"]
    return "BEGIN;\n" + denied(queries) + "ROLLBACK;\n"
