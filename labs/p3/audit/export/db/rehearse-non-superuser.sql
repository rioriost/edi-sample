-- Disposable fixture only; run via test-export-ledger.sh --non-superuser.
\set ON_ERROR_STOP on

BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $fixture$
DECLARE
    installer oid := to_regrole('edi_p3_export_installer');
    manager oid := to_regrole('edi_p3_export_manager');
    bootstrap oid := to_regrole('edi_bootstrap');
    export_owner oid := to_regrole('edi_p3_audit_export_owner');
    executor oid := to_regrole('edi_p3_audit_export_executor');
    reconciler oid := to_regrole('edi_p3_audit_export_reconciler');
    export_runner oid := to_regrole('edi_p3_export_runner');
    reconcile_runner oid := to_regrole('edi_p3_reconcile_runner');
    fixture_roles oid[] := ARRAY[installer, manager, export_owner, executor, reconciler, export_runner, reconcile_runner];
    audit_schema oid := to_regnamespace('edi_p3_audit');
    export_schema oid;
BEGIN
    IF current_database() <> 'edi_p2'
       OR current_setting('server_version_num')::integer / 10000 <> 17
       OR inet_server_addr() IS NOT NULL
       OR current_setting('listen_addresses') <> ''
       OR current_setting('unix_socket_permissions') <> '0700'
       OR current_user <> session_user OR current_user <> 'edi_p3_export_installer'
       OR NOT EXISTS (SELECT FROM pg_database WHERE datname = current_database() AND datdba = installer)
    THEN
        RAISE EXCEPTION 'P3 export rehearsal requires the private PostgreSQL 17 socket fixture and its direct installer login';
    END IF;
    PERFORM pg_advisory_xact_lock(3041702);

    IF (SELECT count(*) FROM pg_roles WHERE oid = ANY (fixture_roles)
          AND rolcanlogin = (oid IN (installer, manager, export_runner, reconcile_runner))
          AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) <> 7
       OR NOT EXISTS (SELECT FROM pg_roles WHERE oid = bootstrap AND rolsuper)
       OR EXISTS (SELECT FROM pg_default_acl WHERE defaclrole = export_owner)
    THEN
        RAISE EXCEPTION 'Unexpected P3 export rehearsal roles or default privileges';
    END IF;

    IF EXISTS (
        WITH expected(roleid, member, grantor, admin_option, inherit_option, set_option) AS (
            VALUES (export_owner, manager, bootstrap, true, false, false),
                   (executor, manager, bootstrap, true, false, false),
                   (reconciler, manager, bootstrap, true, false, false),
                   (executor, export_runner, manager, false, true, false),
                   (reconciler, reconcile_runner, manager, false, true, false),
                   (export_owner, installer, manager, false, false, true)
        ), actual AS (
            SELECT roleid, member, grantor, admin_option, inherit_option, set_option
            FROM pg_auth_members
            WHERE roleid = ANY (fixture_roles) OR member = ANY (fixture_roles) OR grantor = ANY (fixture_roles)
        )
        SELECT FROM expected FULL JOIN actual
            USING (roleid, member, grantor, admin_option, inherit_option, set_option)
        WHERE expected.roleid IS NULL OR actual.roleid IS NULL
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 export rehearsal membership';
    END IF;

    IF NOT EXISTS (
        SELECT FROM pg_namespace n JOIN pg_class c ON c.relnamespace = n.oid
        WHERE n.oid = audit_schema AND n.nspowner = to_regrole('edi_p3_audit_owner')
          AND c.relname = 'events' AND c.relkind = 'v' AND c.relowner = n.nspowner
          AND has_schema_privilege(export_owner, n.oid, 'USAGE')
          AND has_table_privilege(export_owner, c.oid, 'SELECT')
    ) THEN
        RAISE EXCEPTION 'P3 export rehearsal requires the capture owner to grant read access to the events view';
    END IF;

    export_schema := to_regnamespace('edi_p3_audit_export');
    IF export_schema IS NOT NULL AND (
        NOT EXISTS (SELECT FROM pg_namespace WHERE oid = export_schema AND nspowner = export_owner)
        OR (SELECT count(*) FROM pg_class WHERE relnamespace = export_schema AND relowner = export_owner
              AND (relname, relkind) IN (('batches', 'r'), ('claimed_events', 'r'), ('batches_batch_id_seq', 'S'))) <> 3
        OR (SELECT count(*) FROM pg_proc WHERE pronamespace = export_schema AND proowner = export_owner
              AND prokind = 'f' AND NOT proretset
              AND (proname, oidvectortypes(proargtypes), prorettype) IN
                    (('claim_batch', 'integer', 'jsonb'::regtype),
                     ('mark_verified', 'bigint, text', 'boolean'::regtype),
                     ('reconciliation_health', '', 'jsonb'::regtype))) <> 3
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 export rehearsal object ownership or type';
    END IF;
END;
$fixture$;

GRANT CONNECT ON DATABASE edi_p2 TO edi_p3_audit_export_executor, edi_p3_audit_export_reconciler;
CREATE SCHEMA IF NOT EXISTS edi_p3_audit_export AUTHORIZATION edi_p3_audit_export_owner;
SET LOCAL ROLE edi_p3_audit_export_owner;

\ir _export_ledger.sql
\if :{?blob_account}
\ir _blob_target.sql
\endif
\ir _reconciliation.sql

COMMIT;
