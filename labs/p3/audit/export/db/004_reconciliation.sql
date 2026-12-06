-- P3 local lab only; apply after 002, with or without the optional Blob binding.
\set ON_ERROR_STOP on

BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $preflight$
BEGIN
    IF current_database() <> 'edi_p2'
       OR current_setting('server_version_num')::integer / 10000 <> 17
       OR inet_server_addr() IS NOT NULL
       OR current_setting('listen_addresses') <> ''
       OR current_user <> session_user
       OR NOT EXISTS (
           SELECT FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
           WHERE d.datname = current_database() AND r.rolname = current_user AND r.rolsuper
       ) THEN
        RAISE EXCEPTION 'P3 reconciliation requires a direct owner login to the disposable PostgreSQL 17 edi_p2 socket lab';
    END IF;
END;
$preflight$;

SELECT pg_advisory_xact_lock(3041702);

DO $ledger$
DECLARE
    role_name text;
    export_role pg_roles%ROWTYPE;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['edi_p3_audit_export_owner', 'edi_p3_audit_export_executor'] LOOP
        SELECT * INTO export_role FROM pg_roles WHERE rolname = role_name;
        IF NOT FOUND OR export_role.rolcanlogin OR export_role.rolsuper OR export_role.rolcreatedb
           OR export_role.rolcreaterole OR export_role.rolreplication OR export_role.rolbypassrls
           OR EXISTS (
               SELECT FROM pg_auth_members
               WHERE member = export_role.oid
                  OR (role_name = 'edi_p3_audit_export_owner' AND roleid = export_role.oid)
           ) THEN
            RAISE EXCEPTION 'P3 reconciliation requires the P3 export ledger with its expected roles';
        END IF;
    END LOOP;
    IF NOT EXISTS (
        SELECT FROM pg_namespace
        WHERE nspname = 'edi_p3_audit_export' AND nspowner = 'edi_p3_audit_export_owner'::regrole
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 export schema ownership';
    END IF;
    IF (SELECT count(*) FROM pg_class
        WHERE oid IN (to_regclass('edi_p3_audit_export.batches'), to_regclass('edi_p3_audit_export.claimed_events'))
          AND relkind = 'r' AND relowner = 'edi_p3_audit_export_owner'::regrole) <> 2 THEN
        RAISE EXCEPTION 'P3 reconciliation requires the P3 export ledger tables';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_class c JOIN pg_roles r ON c.relowner = r.oid
        WHERE c.oid = to_regclass('edi_p3_audit.events') AND c.relkind = 'v'
          AND r.rolname = 'edi_p3_audit_owner'
    ) THEN
        RAISE EXCEPTION 'P3 reconciliation requires the P3 audit capture view';
    END IF;
END;
$ledger$;

DO $reconciler$
DECLARE
    reconciler pg_roles%ROWTYPE;
    health regprocedure := to_regprocedure('edi_p3_audit_export.reconciliation_health()');
BEGIN
    SELECT * INTO reconciler FROM pg_roles WHERE rolname = 'edi_p3_audit_export_reconciler';
    IF health IS NULL AND NOT FOUND THEN
        CREATE ROLE edi_p3_audit_export_reconciler
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    ELSIF health IS NULL OR NOT FOUND
       OR reconciler.rolcanlogin OR reconciler.rolsuper OR reconciler.rolcreatedb
       OR reconciler.rolcreaterole OR reconciler.rolreplication OR reconciler.rolbypassrls
       OR EXISTS (SELECT FROM pg_auth_members WHERE member = reconciler.oid) THEN
        RAISE EXCEPTION 'Unexpected P3 reconciliation role or membership';
    END IF;
    IF health IS NOT NULL AND NOT EXISTS (
        SELECT FROM pg_proc
        WHERE oid = health AND proowner = 'edi_p3_audit_export_owner'::regrole
          AND prokind = 'f' AND prorettype = 'jsonb'::regtype AND NOT proretset
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 reconciliation function ownership or type';
    END IF;
    IF EXISTS (
        SELECT FROM pg_roles r
        WHERE NOT r.rolsuper
          AND pg_has_role(r.oid, 'edi_p3_audit_export_reconciler', 'MEMBER')
          AND (r.rolname IN ('edi_tenant_a', 'edi_tenant_b')
               OR pg_has_role(r.oid, 'edi_runtime', 'MEMBER')
               OR pg_has_role(r.oid, 'edi_p3_audit_collector', 'MEMBER')
               OR pg_has_role(r.oid, 'edi_p3_audit_export_executor', 'MEMBER'))
    ) THEN
        RAISE EXCEPTION 'P3 reconciliation requires a separate caller from tenants, capture readers, and exporters';
    END IF;
END;
$reconciler$;

GRANT CONNECT ON DATABASE edi_p2 TO edi_p3_audit_export_reconciler;
SET LOCAL ROLE edi_p3_audit_export_owner;

\ir _reconciliation.sql

COMMIT;
