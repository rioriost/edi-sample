-- P3 local lab only; apply after 002 with psql --set blob_account=ACCOUNT.
\set ON_ERROR_STOP on
\if :{?blob_account}
\else
\set blob_account ''
\endif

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
        RAISE EXCEPTION 'P3 Blob target requires a direct owner login to the disposable PostgreSQL 17 edi_p2 socket lab';
    END IF;
END;
$preflight$;

-- The worker holds this same lock across checking the target and claiming.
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
            RAISE EXCEPTION 'P3 Blob target requires the P3 export ledger with its expected roles';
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
        RAISE EXCEPTION 'P3 Blob target requires the P3 export ledger tables';
    END IF;
END;
$ledger$;

SET LOCAL ROLE edi_p3_audit_export_owner;

\ir _blob_target.sql

COMMIT;
