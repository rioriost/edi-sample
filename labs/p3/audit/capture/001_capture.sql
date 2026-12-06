-- P3 lab only; apply after db/migrations/0001_p2_edi.sql.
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
        RAISE EXCEPTION 'P3 capture requires a direct owner login to the disposable PostgreSQL 17 edi_p2 socket lab';
    END IF;
    IF (SELECT count(*) FROM pg_class
        WHERE oid IN (to_regclass('edi.audit'), to_regclass('edi.inbox'))
          AND relkind = 'r' AND relrowsecurity AND relforcerowsecurity) <> 2
       OR to_regrole('edi_runtime') IS NULL THEN
        RAISE EXCEPTION 'P3 capture requires the P2 audit and inbox tables with forced RLS';
    END IF;
END;
$preflight$;

SELECT pg_advisory_xact_lock(3041701);

DO $roles$
DECLARE
    role_name text;
    audit_role pg_roles%ROWTYPE;
    first_install boolean := to_regnamespace('edi_p3_audit') IS NULL;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['edi_p3_audit_owner', 'edi_p3_audit_collector'] LOOP
        SELECT * INTO audit_role FROM pg_roles WHERE rolname = role_name;
        IF first_install AND NOT FOUND THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                           role_name);
        ELSIF first_install OR NOT FOUND
           OR audit_role.rolcanlogin OR audit_role.rolsuper OR audit_role.rolcreatedb
           OR audit_role.rolcreaterole OR audit_role.rolreplication OR audit_role.rolbypassrls
           OR EXISTS (
               SELECT FROM pg_auth_members
               WHERE member = audit_role.oid
                  OR (role_name = 'edi_p3_audit_owner' AND roleid = audit_role.oid)
           ) THEN
            RAISE EXCEPTION 'Unexpected P3 role or membership: %', role_name;
        END IF;
    END LOOP;
    IF NOT first_install AND NOT EXISTS (
        SELECT FROM pg_namespace
        WHERE nspname = 'edi_p3_audit' AND nspowner = 'edi_p3_audit_owner'::regrole
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 audit schema ownership';
    END IF;
END;
$roles$;

\ir _capture_objects.sql
\ir _capture_trigger.sql

COMMIT;
