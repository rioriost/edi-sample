-- P3 local lab only; apply after the P2 schema and P3 capture migration.
\set ON_ERROR_STOP on

BEGIN;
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
        RAISE EXCEPTION 'P3 export requires a direct owner login to the disposable PostgreSQL 17 edi_p2 socket lab';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_class c JOIN pg_roles r ON c.relowner = r.oid
        WHERE c.oid = to_regclass('edi_p3_audit.events') AND c.relkind = 'v'
          AND r.rolname = 'edi_p3_audit_owner'
    ) THEN
        RAISE EXCEPTION 'P3 export requires the P3 audit capture view';
    END IF;
END;
$preflight$;

SELECT pg_advisory_xact_lock(3041702);

DO $roles$
DECLARE
    role_name text;
    export_role pg_roles%ROWTYPE;
    first_install boolean := to_regnamespace('edi_p3_audit_export') IS NULL;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['edi_p3_audit_export_owner', 'edi_p3_audit_export_executor'] LOOP
        SELECT * INTO export_role FROM pg_roles WHERE rolname = role_name;
        IF first_install AND NOT FOUND THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                           role_name);
        ELSIF first_install OR NOT FOUND
           OR export_role.rolcanlogin OR export_role.rolsuper OR export_role.rolcreatedb
           OR export_role.rolcreaterole OR export_role.rolreplication OR export_role.rolbypassrls
           OR EXISTS (
               SELECT FROM pg_auth_members
               WHERE member = export_role.oid
                  OR (role_name = 'edi_p3_audit_export_owner' AND roleid = export_role.oid)
           ) THEN
            RAISE EXCEPTION 'Unexpected P3 export role or membership: %', role_name;
        END IF;
    END LOOP;
    IF NOT first_install AND NOT EXISTS (
        SELECT FROM pg_namespace
        WHERE nspname = 'edi_p3_audit_export' AND nspowner = 'edi_p3_audit_export_owner'::regrole
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 export schema ownership';
    END IF;
END;
$roles$;

GRANT USAGE ON SCHEMA edi_p3_audit TO edi_p3_audit_export_owner;
GRANT SELECT ON edi_p3_audit.events TO edi_p3_audit_export_owner;
GRANT CONNECT ON DATABASE edi_p2 TO edi_p3_audit_export_executor;

CREATE SCHEMA IF NOT EXISTS edi_p3_audit_export AUTHORIZATION edi_p3_audit_export_owner;
SET LOCAL ROLE edi_p3_audit_export_owner;

\ir _export_ledger.sql

COMMIT;
