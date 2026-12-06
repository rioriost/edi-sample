-- First install only, in the separate private PostgreSQL 17 socket rehearsal.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '1500ms';

DO $preflight$
DECLARE
    reader oid := to_regrole('edi_checkpoint_reader');
    ledger_owner oid := to_regrole('edi_p3_audit_export_owner');
    capture_owner oid := to_regrole('edi_p3_audit_owner');
    source_view oid := (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = 'edi_p3_audit' AND c.relname = 'events');
    binding oid := (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'edi_p3_audit_export' AND c.relname = 'blob_destination');
BEGIN
    IF current_database() <> 'edi_p2' OR current_setting('server_version_num')::integer / 10000 <> 17
       OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses') <> ''
       OR current_setting('unix_socket_permissions') <> '0700'
       OR current_user <> session_user OR NOT EXISTS (
           SELECT FROM pg_database WHERE datname = current_database() AND datdba = current_user::regrole)
       OR NOT coalesce(pg_has_role(ledger_owner, 'SET'), false)
       OR to_regnamespace('edi_p3_audit_checkpoint') IS NOT NULL
       OR NOT pg_try_advisory_xact_lock(3041702) THEN
        RAISE EXCEPTION 'checkpoint install requires a fresh reader interface on the approved socket lab' USING ERRCODE = '55000';
    END IF;

    IF (SELECT count(*) FROM pg_roles WHERE oid IN (reader, ledger_owner, capture_owner)
        AND rolcanlogin = (oid = reader)
        AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) <> 3
       OR EXISTS (SELECT FROM pg_auth_members WHERE reader IN (roleid, member, grantor)
                                                    OR member IN (ledger_owner, capture_owner))
       OR EXISTS (SELECT FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass
                                           AND refobjid = reader AND deptype = 'o')
       OR has_database_privilege(reader, current_database(), 'CREATE,TEMPORARY,CONNECT WITH GRANT OPTION')
       OR EXISTS (SELECT FROM pg_namespace n WHERE has_schema_privilege(reader, n.oid, 'CREATE'))
       OR EXISTS (
           SELECT FROM pg_namespace n WHERE n.nspname IN ('edi', 'edi_p3_audit', 'edi_p3_audit_export')
           AND has_schema_privilege(reader, n.oid, 'USAGE')) THEN
        RAISE EXCEPTION 'checkpoint reader or owner role is not isolated' USING ERRCODE = '55000';
    END IF;

    IF EXISTS (
        SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname IN ('edi', 'edi_p3_audit', 'edi_p3_audit_export')
          AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege(reader, c.oid, 'SELECT,USAGE,UPDATE')
              WHEN c.relkind IN ('r', 'v', 'm', 'p', 'f') THEN
                  has_table_privilege(reader, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                  OR has_any_column_privilege(reader, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
              ELSE false END
    ) OR EXISTS (
        SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname IN ('edi', 'edi_p3_audit', 'edi_p3_audit_export')
          AND has_function_privilege(reader, p.oid, 'EXECUTE')
    ) THEN
        RAISE EXCEPTION 'checkpoint reader has underlying EDI privileges' USING ERRCODE = '55000';
    END IF;

    IF (SELECT count(*) FROM pg_namespace
        WHERE (nspname, nspowner) IN (('edi_p3_audit', capture_owner), ('edi_p3_audit_export', ledger_owner))) <> 2
       OR (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE c.relpersistence = 'p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
           AND NOT EXISTS (SELECT FROM pg_inherits i WHERE i.inhparent = c.oid OR i.inhrelid = c.oid)
           AND (n.nspname, c.relname, c.relkind, c.relowner) IN (
             ('edi_p3_audit', 'capture', 'r'::"char", capture_owner), ('edi_p3_audit', 'events', 'v'::"char", capture_owner),
             ('edi_p3_audit_export', 'batches', 'r'::"char", ledger_owner),
             ('edi_p3_audit_export', 'claimed_events', 'r'::"char", ledger_owner),
             ('edi_p3_audit_export', 'blob_destination', 'r'::"char", ledger_owner))) <> 5
       OR NOT EXISTS (SELECT FROM pg_class WHERE oid = source_view AND reloptions IS NULL)
       OR regexp_replace(btrim(pg_get_viewdef(source_view, false)), '[[:space:]]+', ' ', 'g') IS DISTINCT FROM
            'SELECT tenant_id, agreement_id, message_key, event, actor_role, message_sha256, occurred_at FROM edi_p3_audit.capture;'
       OR NOT EXISTS (
           SELECT FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
           JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_namespace pn ON pn.oid = p.pronamespace
           WHERE n.nspname = 'edi' AND c.relname = 'audit' AND c.relkind = 'r'
             AND c.relrowsecurity AND c.relforcerowsecurity AND t.tgname = 'p3_capture' AND NOT t.tgisinternal
             AND t.tgenabled = 'O' AND t.tgtype = 5 AND t.tgqual IS NULL AND t.tgnargs = 0
             AND pn.nspname = 'edi_p3_audit' AND p.proname = 'capture_event' AND p.pronargs = 0 AND p.proowner = capture_owner
             AND p.prorettype = 'trigger'::regtype AND p.prosecdef
             AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp'])
       OR NOT has_schema_privilege(ledger_owner, 'edi_p3_audit', 'USAGE')
       OR NOT has_table_privilege(ledger_owner, source_view, 'SELECT') THEN
        RAISE EXCEPTION 'checkpoint native capture or ledger is not the expected P3 source' USING ERRCODE = '55000';
    END IF;

    IF EXISTS (
        SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        WHERE c.oid = binding AND a.grantee <> ledger_owner
    ) OR EXISTS (
        SELECT FROM pg_attribute c CROSS JOIN LATERAL aclexplode(c.attacl) a
        WHERE c.attrelid = binding AND a.grantee <> ledger_owner
    ) THEN
        RAISE EXCEPTION 'checkpoint binding has a non-owner ACL' USING ERRCODE = '55000';
    END IF;
END;
$preflight$;

GRANT CONNECT ON DATABASE edi_p2 TO edi_checkpoint_reader;
CREATE SCHEMA edi_p3_audit_checkpoint AUTHORIZATION edi_p3_audit_export_owner;
SET LOCAL ROLE edi_p3_audit_export_owner;

DO $binding$
BEGIN
    IF (SELECT count(*) = 1 AND bool_and(singleton AND account COLLATE "C" ~ '^[a-z0-9]{3,24}$'
              AND ledger_id <> '00000000-0000-0000-0000-000000000000'::uuid)
        FROM (SELECT singleton, account, ledger_id FROM edi_p3_audit_export.blob_destination LIMIT 2) b) IS NOT TRUE THEN
        RAISE EXCEPTION 'checkpoint requires a single bound ledger' USING ERRCODE = '55000';
    END IF;
END;
$binding$;

\ir _observation.sql
CREATE FUNCTION edi_p3_audit_checkpoint.observe() RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT CASE WHEN session_user = 'edi_checkpoint_reader'
                     AND current_setting('transaction_read_only') = 'on'
                     AND current_setting('transaction_isolation') = 'repeatable read'
                THEN (:p3_checkpoint_select)
                ELSE '{"error":"invalid_checkpoint_session"}'::jsonb
           END;
END;
\unset p3_checkpoint_select

REVOKE ALL ON SCHEMA edi_p3_audit_checkpoint FROM PUBLIC;
REVOKE ALL ON FUNCTION edi_p3_audit_checkpoint.observe() FROM PUBLIC;
GRANT USAGE ON SCHEMA edi_p3_audit_checkpoint TO edi_checkpoint_reader;
GRANT EXECUTE ON FUNCTION edi_p3_audit_checkpoint.observe() TO edi_checkpoint_reader;

DO $acl$
DECLARE
    reader oid := 'edi_checkpoint_reader'::regrole;
    owner_oid oid := 'edi_p3_audit_export_owner'::regrole;
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_namespace n
        WHERE n.nspname = 'edi_p3_audit_checkpoint' AND n.nspowner = owner_oid
        AND (SELECT count(*) = 1 AND bool_and(a.grantee = reader AND a.grantor = owner_oid
                                             AND a.privilege_type = 'USAGE' AND NOT a.is_grantable)
             FROM aclexplode(n.nspacl) a WHERE a.grantee <> owner_oid)
    ) OR NOT EXISTS (
        SELECT FROM pg_proc p
        WHERE p.oid = 'edi_p3_audit_checkpoint.observe()'::regprocedure
          AND p.proowner = owner_oid AND p.prosecdef AND p.provolatile = 's' AND p.prosqlbody IS NOT NULL
          AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
          AND (SELECT count(*) = 1 AND bool_and(a.grantee = reader AND a.grantor = owner_oid
                                               AND a.privilege_type = 'EXECUTE' AND NOT a.is_grantable)
               FROM aclexplode(p.proacl) a WHERE a.grantee <> owner_oid)
    ) THEN
        RAISE EXCEPTION 'unexpected checkpoint interface privileges' USING ERRCODE = '55000';
    END IF;
END;
$acl$;
COMMIT;
