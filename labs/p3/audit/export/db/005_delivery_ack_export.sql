-- One-time socket-lab ledger for the opt-in delivery ACK projection.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '1500ms';

DO $preflight$
DECLARE
    capture_owner oid := to_regrole('edi_p3_audit_owner');
    source_view oid := to_regclass('edi_p3_audit.delivery_acks');
    writer oid := to_regrole('edi_p3_ack_export_runner');
    reader oid := to_regrole('edi_p3_ack_checkpoint_reader');
BEGIN
    IF current_database() <> 'edi_p2' OR current_setting('server_version_num')::integer / 10000 <> 17
       OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses') <> ''
       OR current_setting('unix_socket_permissions') <> '0700'
       OR current_user <> session_user OR NOT EXISTS (
           SELECT FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
           WHERE d.datname = current_database() AND r.rolname = current_user AND r.rolsuper)
       OR to_regrole('edi_p3_ack_export_owner') IS NOT NULL
       OR to_regnamespace('edi_p3_audit_ack_export') IS NOT NULL
       OR to_regnamespace('edi_p3_audit_ack_checkpoint') IS NOT NULL
       OR NOT pg_try_advisory_xact_lock(3041701) THEN
        RAISE EXCEPTION 'ACK export requires a fresh ledger on the disposable PostgreSQL 17 edi_p2 socket lab'
            USING ERRCODE = '55000';
    END IF;

    IF NOT EXISTS (SELECT FROM pg_roles WHERE oid = capture_owner
                   AND NOT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
       OR EXISTS (SELECT FROM pg_auth_members WHERE capture_owner IN (roleid, member))
       OR NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'edi_p3_audit' AND nspowner = capture_owner)
       OR NOT EXISTS (SELECT FROM pg_class WHERE oid = source_view
                      AND relowner = capture_owner AND relkind = 'v' AND reloptions IS NULL)
       OR NOT EXISTS (SELECT FROM pg_class WHERE oid = to_regclass('edi_p3_audit.ack_capture')
                      AND relowner = capture_owner AND relkind = 'r' AND relpersistence = 'p'
                      AND NOT relrowsecurity AND NOT relhassubclass)
       OR regexp_replace(btrim(pg_get_viewdef(source_view, false)), '[[:space:]]+', ' ', 'g') IS DISTINCT FROM
            'SELECT tenant_id, agreement_id, message_key, delivery_id, ack_id, kind, accepted, actor_role, message_sha256, received_at FROM edi_p3_audit.ack_capture;'
       OR NOT EXISTS (
           SELECT FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
           JOIN pg_class c ON c.oid = t.tgrelid
           WHERE c.oid = to_regclass('edi.ack') AND c.relkind = 'r' AND c.relrowsecurity AND c.relforcerowsecurity
             AND t.tgname = 'p3_ack_capture' AND NOT t.tgisinternal AND t.tgenabled = 'O' AND t.tgtype = 5
             AND t.tgqual IS NULL AND t.tgnargs = 0 AND p.oid = to_regprocedure('edi_p3_audit.capture_ack()')
             AND p.proowner = capture_owner AND p.prorettype = 'trigger'::regtype AND p.prosecdef
             AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']) THEN
        RAISE EXCEPTION 'ACK export requires the stock delivery ACK capture view and trigger' USING ERRCODE = '55000';
    END IF;

    IF (SELECT count(*) FROM pg_roles WHERE oid IN (writer, reader) AND rolcanlogin
             AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) <> 2
       OR EXISTS (SELECT FROM pg_auth_members WHERE writer IN (roleid, member, grantor)
                                                    OR reader IN (roleid, member, grantor))
       OR EXISTS (SELECT FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass
                                           AND refobjid IN (writer, reader) AND deptype = 'o')
       OR EXISTS (
           SELECT FROM (VALUES (writer), (reader)) r(id)
           WHERE has_database_privilege(r.id, current_database(), 'CREATE,TEMPORARY,CONNECT WITH GRANT OPTION')
              OR EXISTS (
                  SELECT FROM pg_namespace n WHERE has_schema_privilege(r.id, n.oid, 'CREATE')
                     OR (n.nspname IN ('edi', 'edi_p3_audit', 'edi_p3_audit_export', 'edi_p3_audit_checkpoint')
                         AND has_schema_privilege(r.id, n.oid, 'USAGE'))))
       OR EXISTS (
           SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
           CROSS JOIN (VALUES (writer), (reader)) r(id)
           WHERE n.nspname IN ('edi', 'edi_p3_audit', 'edi_p3_audit_export', 'edi_p3_audit_checkpoint')
             AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege(r.id, c.oid, 'SELECT,USAGE,UPDATE')
                      WHEN c.relkind IN ('r', 'v', 'm', 'p', 'f') THEN
                          has_table_privilege(r.id, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                          OR has_any_column_privilege(r.id, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
                      ELSE false END)
       OR EXISTS (
           SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
           WHERE n.nspname IN ('edi', 'edi_p3_audit', 'edi_p3_audit_export', 'edi_p3_audit_checkpoint')
             AND (has_function_privilege(writer, p.oid, 'EXECUTE') OR has_function_privilege(reader, p.oid, 'EXECUTE'))) THEN
        RAISE EXCEPTION 'ACK export requires isolated, unprivileged writer and reader logins' USING ERRCODE = '55000';
    END IF;
END;
$preflight$;

CREATE ROLE edi_p3_ack_export_owner NOLOGIN;
GRANT USAGE ON SCHEMA edi_p3_audit TO edi_p3_ack_export_owner;
GRANT SELECT ON edi_p3_audit.delivery_acks TO edi_p3_ack_export_owner;
GRANT CONNECT ON DATABASE edi_p2 TO edi_p3_ack_export_runner, edi_p3_ack_checkpoint_reader;
CREATE SCHEMA edi_p3_audit_ack_export AUTHORIZATION edi_p3_ack_export_owner;
CREATE SCHEMA edi_p3_audit_ack_checkpoint AUTHORIZATION edi_p3_ack_export_owner;
SET LOCAL ROLE edi_p3_ack_export_owner;

CREATE TABLE edi_p3_audit_ack_export.destination (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    ledger_id uuid NOT NULL CHECK (ledger_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    blob_binding jsonb CHECK (jsonb_typeof(blob_binding) = 'object')
);
\if :{?ack_blob_binding}
SELECT set_config('edi_p3_audit_ack_export.blob_binding', :'ack_blob_binding', true) AS ack_binding \gset
DO $bind$
DECLARE
    raw text := current_setting('edi_p3_audit_ack_export.blob_binding');
    binding jsonb;
    identity_keys text[] := ARRAY['writerClientId', 'verifyClientId', 'reconcileClientId'];
    binding_keys text[] := identity_keys || ARRAY['account', 'container'];
BEGIN
    IF NOT (raw IS JSON OBJECT WITH UNIQUE KEYS) THEN
        RAISE EXCEPTION 'invalid ACK Blob binding' USING ERRCODE = '22023';
    END IF;
    binding := raw::jsonb;
    IF NOT (binding ?& binding_keys) OR binding - binding_keys <> '{}'::jsonb
       OR jsonb_typeof(binding->'account') <> 'string'
       OR binding->>'account' COLLATE "C" !~ '^[a-z0-9]{3,24}$'
       OR binding->>'container' COLLATE "C" IS DISTINCT FROM 'audit-ack-worm'
       OR NOT (
           SELECT count(DISTINCT value) = 3 AND bool_and(jsonb_typeof(value) = 'string'
               AND (value #>> '{}') COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
               AND value <> '"00000000-0000-0000-0000-000000000000"'::jsonb)
           FROM jsonb_each(binding) WHERE key = ANY(identity_keys)
       ) THEN
        RAISE EXCEPTION 'invalid ACK Blob binding' USING ERRCODE = '22023';
    END IF;
    INSERT INTO edi_p3_audit_ack_export.destination (ledger_id, blob_binding) VALUES (gen_random_uuid(), binding);
END;
$bind$;
\else
INSERT INTO edi_p3_audit_ack_export.destination (ledger_id) VALUES (gen_random_uuid());
\endif

CREATE TABLE edi_p3_audit_ack_export.batches (
    batch_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (batch_id > 0),
    records jsonb NOT NULL CHECK (jsonb_array_length(records) BETWEEN 1 AND 100),
    blob_write_intent jsonb,
    verified_sha256 text COLLATE "C" CHECK (verified_sha256 ~ '^[0-9a-f]{64}$')
);
CREATE UNIQUE INDEX single_pending_batch ON edi_p3_audit_ack_export.batches ((true)) WHERE verified_sha256 IS NULL;

CREATE TABLE edi_p3_audit_ack_export.claimed_acks (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text COLLATE "C" NOT NULL,
    message_key text COLLATE "C" NOT NULL,
    kind text COLLATE "C" NOT NULL,
    batch_id bigint NOT NULL REFERENCES edi_p3_audit_ack_export.batches (batch_id),
    PRIMARY KEY (tenant_id, agreement_id, message_key, kind)
);

CREATE FUNCTION edi_p3_audit_ack_export.writer_allowed(p_ledger_id uuid, p_blob_binding jsonb) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT session_user = 'edi_p3_ack_export_runner'
       AND current_database() = 'edi_p2' AND inet_server_addr() IS NULL
       AND current_setting('server_version_num')::integer / 10000 = 17
       AND current_setting('listen_addresses') = '' AND current_setting('unix_socket_permissions') = '0700'
       AND current_setting('transaction_isolation') = 'read committed'
       AND EXISTS (SELECT FROM edi_p3_audit_ack_export.destination
                   WHERE ledger_id = p_ledger_id AND blob_binding IS NOT DISTINCT FROM p_blob_binding);
END;

CREATE FUNCTION edi_p3_audit_ack_export.claim_batch(p_ledger_id uuid, p_limit integer, p_blob_binding jsonb) RETURNS jsonb
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $claim$
DECLARE
    pending_id bigint;
    pending_records jsonb;
    canonical_years boolean;
BEGIN
    IF NOT edi_p3_audit_ack_export.writer_allowed(p_ledger_id, p_blob_binding) THEN
        RAISE EXCEPTION 'invalid ACK export session or ledger binding' USING ERRCODE = '55000';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'ACK export batch limit must be between 1 and 100' USING ERRCODE = '22023';
    END IF;

    -- As in v1, the lock precedes fresh READ COMMITTED reads, not a time or sequence watermark.
    LOCK TABLE edi_p3_audit_ack_export.batches IN SHARE ROW EXCLUSIVE MODE;
    SELECT batch_id, records INTO pending_id, pending_records
    FROM edi_p3_audit_ack_export.batches WHERE verified_sha256 IS NULL;
    IF NOT FOUND THEN
        SELECT jsonb_agg(jsonb_build_object(
                   'tenant_id', tenant_id, 'agreement_id', agreement_id,
                   'message_key', message_key, 'kind', kind, 'accepted', accepted,
                   'delivery_id', delivery_id, 'ack_id', ack_id, 'actor_role', actor_role::text,
                   'message_sha256', message_sha256,
                   'received_at', to_char(received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
               ) ORDER BY tenant_id, agreement_id, message_key, kind),
               bool_and(received_at >= timestamptz '0001-01-01 00:00:00+00'
                        AND received_at < timestamptz '10000-01-01 00:00:00+00')
        INTO pending_records, canonical_years
        FROM (
            SELECT a.tenant_id COLLATE "C" AS tenant_id, a.agreement_id COLLATE "C" AS agreement_id,
                   a.message_key COLLATE "C" AS message_key, a.kind COLLATE "C" AS kind,
                   a.accepted, a.delivery_id, a.ack_id, a.actor_role, a.message_sha256, a.received_at
            FROM edi_p3_audit.delivery_acks a
            WHERE NOT EXISTS (
                SELECT FROM edi_p3_audit_ack_export.claimed_acks c
                WHERE (c.tenant_id, c.agreement_id, c.message_key, c.kind)
                    = (a.tenant_id, a.agreement_id, a.message_key, a.kind))
            ORDER BY tenant_id, agreement_id, message_key, kind
            LIMIT p_limit
        ) AS picked;

        IF pending_records IS NULL THEN
            RETURN 'null'::jsonb;
        END IF;
        IF NOT canonical_years THEN
            RAISE EXCEPTION 'ACK export capture timestamp out of range' USING ERRCODE = '22008';
        END IF;
        INSERT INTO edi_p3_audit_ack_export.batches (records) VALUES (pending_records)
        RETURNING batch_id INTO pending_id;
        INSERT INTO edi_p3_audit_ack_export.claimed_acks (tenant_id, agreement_id, message_key, kind, batch_id)
        SELECT tenant_id, agreement_id, message_key, kind, pending_id
        FROM jsonb_to_recordset(pending_records) AS a(tenant_id text, agreement_id text, message_key text, kind text);
    END IF;
    RETURN jsonb_build_object('batchId', pending_id, 'records', pending_records);
END;
$claim$;

CREATE FUNCTION edi_p3_audit_ack_export.record_blob_write_intent(
    p_ledger_id uuid, p_blob_binding jsonb, p_batch_id bigint, p_size integer, p_sha256 text
)
    RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $intent$
DECLARE
    expected jsonb;
    existing jsonb;
    verified text;
BEGIN
    IF p_blob_binding IS NULL OR NOT edi_p3_audit_ack_export.writer_allowed(p_ledger_id, p_blob_binding)
       OR NOT current_setting('fsync')::boolean OR current_setting('synchronous_commit') <> 'on' THEN
        RAISE EXCEPTION 'invalid ACK Blob write-intent session' USING ERRCODE = '55000';
    END IF;
    IF p_batch_id IS NULL OR p_batch_id <= 0 OR p_size IS NULL OR p_size NOT BETWEEN 1 AND 65535
       OR p_sha256 IS NULL OR p_sha256 COLLATE "C" !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid ACK Blob write intent' USING ERRCODE = '22023';
    END IF;
    expected := jsonb_build_object('projection', 'delivery_acks', 'ledgerId', replace(p_ledger_id::text, '-', ''),
                                  'blob', p_blob_binding, 'batchId', p_batch_id, 'size', p_size, 'sha256', p_sha256);

    LOCK TABLE edi_p3_audit_ack_export.batches IN SHARE ROW EXCLUSIVE MODE;
    SELECT blob_write_intent, verified_sha256 INTO existing, verified
    FROM edi_p3_audit_ack_export.batches WHERE batch_id = p_batch_id;
    IF NOT FOUND OR (existing IS NULL AND verified IS NOT NULL)
       OR (existing IS NOT NULL AND existing <> expected) THEN
        RAISE EXCEPTION 'missing batch or mismatched ACK Blob write intent' USING ERRCODE = '55000';
    END IF;
    IF existing IS NOT NULL THEN
        RETURN false;
    END IF;
    UPDATE edi_p3_audit_ack_export.batches SET blob_write_intent = expected WHERE batch_id = p_batch_id;
    RETURN true;
END;
$intent$;

CREATE FUNCTION edi_p3_audit_ack_export.mark_verified(
    p_ledger_id uuid, p_batch_id bigint, p_sha256 text, p_blob_binding jsonb
)
    RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $verified$
BEGIN
    IF NOT edi_p3_audit_ack_export.writer_allowed(p_ledger_id, p_blob_binding) THEN
        RAISE EXCEPTION 'invalid ACK export session or ledger binding' USING ERRCODE = '55000';
    END IF;
    IF p_batch_id IS NULL OR p_batch_id <= 0
       OR p_sha256 IS NULL OR p_sha256 COLLATE "C" !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'ACK export requires a positive batch ID and lowercase SHA-256' USING ERRCODE = '22023';
    END IF;

    LOCK TABLE edi_p3_audit_ack_export.batches IN SHARE ROW EXCLUSIVE MODE;
    IF p_blob_binding IS NOT NULL AND NOT EXISTS (
        SELECT FROM edi_p3_audit_ack_export.batches
        WHERE batch_id = p_batch_id AND blob_write_intent->>'sha256' COLLATE "C" = p_sha256
    ) THEN
        RETURN false;
    END IF;
    UPDATE edi_p3_audit_ack_export.batches SET verified_sha256 = p_sha256
    WHERE batch_id = p_batch_id AND verified_sha256 IS NULL;
    RETURN FOUND OR EXISTS (
        SELECT FROM edi_p3_audit_ack_export.batches WHERE batch_id = p_batch_id AND verified_sha256 = p_sha256);
END;
$verified$;

CREATE FUNCTION edi_p3_audit_ack_export.claim_batch(p_ledger_id uuid, p_limit integer) RETURNS jsonb
    LANGUAGE sql SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT edi_p3_audit_ack_export.claim_batch(p_ledger_id, p_limit, NULL::jsonb);
END;

CREATE FUNCTION edi_p3_audit_ack_export.mark_verified(p_ledger_id uuid, p_batch_id bigint, p_sha256 text)
    RETURNS boolean LANGUAGE sql SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT edi_p3_audit_ack_export.mark_verified(p_ledger_id, p_batch_id, p_sha256, NULL::jsonb);
END;

\ir ../checkpoint/_delivery_ack_observation.sql

REVOKE ALL ON SCHEMA edi_p3_audit_ack_export, edi_p3_audit_ack_checkpoint FROM PUBLIC;
REVOKE ALL ON edi_p3_audit_ack_export.destination, edi_p3_audit_ack_export.batches,
    edi_p3_audit_ack_export.claimed_acks FROM PUBLIC;
REVOKE ALL ON SEQUENCE edi_p3_audit_ack_export.batches_batch_id_seq FROM PUBLIC;
REVOKE ALL ON FUNCTION edi_p3_audit_ack_export.writer_allowed(uuid, jsonb),
    edi_p3_audit_ack_export.claim_batch(uuid, integer), edi_p3_audit_ack_export.claim_batch(uuid, integer, jsonb),
    edi_p3_audit_ack_export.record_blob_write_intent(uuid, jsonb, bigint, integer, text),
    edi_p3_audit_ack_export.mark_verified(uuid, bigint, text),
    edi_p3_audit_ack_export.mark_verified(uuid, bigint, text, jsonb),
    edi_p3_audit_ack_checkpoint.observe() FROM PUBLIC;
GRANT USAGE ON SCHEMA edi_p3_audit_ack_export TO edi_p3_ack_export_runner;
GRANT EXECUTE ON FUNCTION edi_p3_audit_ack_export.claim_batch(uuid, integer),
    edi_p3_audit_ack_export.claim_batch(uuid, integer, jsonb), edi_p3_audit_ack_export.mark_verified(uuid, bigint, text),
    edi_p3_audit_ack_export.record_blob_write_intent(uuid, jsonb, bigint, integer, text),
    edi_p3_audit_ack_export.mark_verified(uuid, bigint, text, jsonb) TO edi_p3_ack_export_runner;
GRANT USAGE ON SCHEMA edi_p3_audit_ack_checkpoint TO edi_p3_ack_checkpoint_reader;
GRANT EXECUTE ON FUNCTION edi_p3_audit_ack_checkpoint.observe() TO edi_p3_ack_checkpoint_reader;

COMMIT;
