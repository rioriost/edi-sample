-- Disposable fixture only; run via test-capture.sh --non-superuser.
\set ON_ERROR_STOP on

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $fixture$
DECLARE
    installer oid := to_regrole('edi_p3_capture_installer');
    manager oid := to_regrole('edi_p3_capture_manager');
    bootstrap oid := to_regrole('edi_bootstrap');
    capture_owner oid := to_regrole('edi_p3_audit_owner');
    collector oid := to_regrole('edi_p3_audit_collector');
    reader_role oid := to_regrole('edi_p3_capture_reader');
    fixture_roles oid[] := ARRAY[installer, manager, capture_owner, collector, reader_role];
    audit_schema oid;
BEGIN
    IF current_database() <> 'edi_p2'
       OR current_setting('server_version_num')::integer / 10000 <> 17
       OR inet_server_addr() IS NOT NULL
       OR current_setting('listen_addresses') <> ''
       OR current_setting('unix_socket_permissions') <> '0700'
       OR current_user <> session_user OR current_user <> 'edi_p3_capture_installer'
       OR NOT EXISTS (SELECT FROM pg_database WHERE datname = current_database() AND datdba = installer)
    THEN
        RAISE EXCEPTION 'P3 capture rehearsal requires the private PostgreSQL 17 socket fixture and its direct installer login';
    END IF;
    PERFORM pg_advisory_xact_lock(3041701);

    IF (SELECT count(*) FROM pg_roles WHERE oid = ANY (fixture_roles)
          AND rolcanlogin = (oid IN (installer, manager, reader_role))
          AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) <> 5
       OR NOT EXISTS (SELECT FROM pg_roles WHERE oid = bootstrap AND rolsuper)
       OR EXISTS (SELECT FROM pg_default_acl WHERE defaclrole = capture_owner)
    THEN
        RAISE EXCEPTION 'Unexpected P3 capture rehearsal roles or default privileges';
    END IF;

    -- The manager keeps only PG17's creator ADMIN edges; the installer must not inherit or administer.
    IF EXISTS (
        WITH expected(roleid, member, grantor, admin_option, inherit_option, set_option) AS (
            VALUES (capture_owner, manager, bootstrap, true, false, false),
                   (collector, manager, bootstrap, true, false, false),
                   (collector, reader_role, manager, false, true, false),
                   (capture_owner, installer, manager, false, false, true)
        ), actual AS (
            SELECT roleid, member, grantor, admin_option, inherit_option, set_option
            FROM pg_auth_members
            WHERE roleid = ANY (fixture_roles) OR member = ANY (fixture_roles) OR grantor = ANY (fixture_roles)
        )
        SELECT FROM expected FULL JOIN actual
            USING (roleid, member, grantor, admin_option, inherit_option, set_option)
        WHERE expected.roleid IS NULL OR actual.roleid IS NULL
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 capture rehearsal membership';
    END IF;

    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'edi' AND nspowner = installer)
       OR (SELECT count(*) FROM pg_class
           WHERE oid IN (to_regclass('edi.audit'), to_regclass('edi.inbox'))
             AND relkind = 'r' AND relowner = installer AND relrowsecurity AND relforcerowsecurity) <> 2
       OR to_regrole('edi_runtime') IS NULL
    THEN
        RAISE EXCEPTION 'P3 capture rehearsal requires the installer-owned P2 source objects with forced RLS';
    END IF;

    audit_schema := to_regnamespace('edi_p3_audit');
    IF audit_schema IS NOT NULL AND (
        NOT EXISTS (SELECT FROM pg_namespace WHERE oid = audit_schema AND nspowner = capture_owner)
        OR (SELECT count(*) FROM pg_class WHERE relnamespace = audit_schema AND relowner = capture_owner
              AND (relname, relkind) IN (('capture', 'r'), ('events', 'v'))) <> 2
        OR NOT EXISTS (SELECT FROM pg_proc WHERE pronamespace = audit_schema AND proowner = capture_owner
                       AND proname = 'capture_event' AND pronargs = 0 AND prorettype = 'trigger'::regtype)
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 capture rehearsal object ownership';
    END IF;
END;
$fixture$;

\ir _capture_objects.sql

-- SET alone doesn't confer EXECUTE for trigger DDL run as the native table owner.
SET LOCAL ROLE edi_p3_audit_owner;
GRANT USAGE ON SCHEMA edi_p3_audit TO edi_p3_capture_installer;
GRANT EXECUTE ON FUNCTION edi_p3_audit.capture_event() TO edi_p3_capture_installer;
RESET ROLE;

\ir _capture_trigger.sql

SET LOCAL ROLE edi_p3_audit_owner;
REVOKE EXECUTE ON FUNCTION edi_p3_audit.capture_event() FROM edi_p3_capture_installer;
REVOKE USAGE ON SCHEMA edi_p3_audit FROM edi_p3_capture_installer;
RESET ROLE;

COMMIT;
