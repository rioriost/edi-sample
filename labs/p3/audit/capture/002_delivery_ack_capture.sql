-- Opt-in stock PostgreSQL 17 lab only; apply once after 001_capture.sql.
\set ON_ERROR_STOP on

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $preflight$
DECLARE
    owner_oid oid := to_regrole('edi_p3_audit_owner');
    collector_oid oid := to_regrole('edi_p3_audit_collector');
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
        RAISE EXCEPTION 'P3 ACK capture requires a direct owner login to the disposable PostgreSQL 17 edi_p2 socket lab';
    END IF;
    PERFORM pg_advisory_xact_lock(3041701);
    IF NOT EXISTS (
           SELECT FROM pg_namespace
           WHERE nspname = 'edi_p3_audit' AND nspowner = owner_oid
       ) OR NOT EXISTS (
           SELECT FROM pg_class WHERE oid = to_regclass('edi_p3_audit.events')
             AND relkind = 'v' AND relowner = owner_oid
       ) OR (SELECT count(*) FROM pg_roles WHERE oid IN (owner_oid, collector_oid)
             AND NOT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) <> 2
       OR EXISTS (
           SELECT FROM pg_auth_members WHERE roleid = owner_oid OR member IN (owner_oid, collector_oid)
       ) THEN
        RAISE EXCEPTION 'P3 ACK capture requires the stock P3 capture schema and roles';
    END IF;
    IF (SELECT count(*) FROM pg_class
        WHERE oid IN (to_regclass('edi.ack'), to_regclass('edi.delivery_attempt'), to_regclass('edi.inbox'))
          AND relkind = 'r' AND relrowsecurity AND relforcerowsecurity) <> 3 THEN
        RAISE EXCEPTION 'P3 ACK capture requires the P2 ACK, attempt and inbox tables with forced RLS';
    END IF;
END;
$preflight$;

GRANT SELECT (tenant_id, agreement_id, message_key, delivery_id) ON edi.delivery_attempt TO edi_p3_audit_owner;
CREATE POLICY p3_ack_capture_source ON edi.delivery_attempt FOR SELECT TO edi_p3_audit_owner
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

SET LOCAL ROLE edi_p3_audit_owner;

CREATE TABLE edi_p3_audit.ack_capture (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id IN ('edi_tenant_a', 'edi_tenant_b')),
    agreement_id text NOT NULL CHECK (agreement_id = 'order-v1'),
    message_key text COLLATE "C" NOT NULL CHECK (message_key ~ '^[A-Za-z0-9_-]{1,64}$'),
    delivery_id uuid NOT NULL,
    ack_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('transport', 'functional', 'business')),
    accepted boolean NOT NULL,
    actor_role name NOT NULL CHECK (actor_role::text = tenant_id),
    message_sha256 text COLLATE "C" NOT NULL CHECK (message_sha256 ~ '^[0-9a-f]{64}$'),
    received_at timestamptz NOT NULL CHECK (isfinite(received_at)),
    PRIMARY KEY (tenant_id, agreement_id, message_key, kind)
);

CREATE FUNCTION edi_p3_audit.capture_ack() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $capture$
DECLARE
    attempt_id uuid;
    digest text;
BEGIN
    IF TG_RELID <> 'edi.ack'::regclass OR TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'Unexpected P3 ACK capture source';
    END IF;
    IF NEW.received_at IS DISTINCT FROM transaction_timestamp() THEN
        RAISE EXCEPTION 'P3 ACK capture requires the native transaction timestamp'
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT a.delivery_id, i.raw_hash INTO STRICT attempt_id, digest
    FROM edi.delivery_attempt a JOIN edi.inbox i USING (tenant_id, agreement_id, message_key)
    WHERE (a.tenant_id, a.agreement_id, a.message_key) = (NEW.tenant_id, NEW.agreement_id, NEW.message_key);
    INSERT INTO edi_p3_audit.ack_capture
        (tenant_id, agreement_id, message_key, delivery_id, kind, accepted, actor_role, message_sha256, received_at)
    VALUES (NEW.tenant_id, NEW.agreement_id, NEW.message_key, attempt_id, NEW.kind, NEW.accepted,
            session_user, digest, NEW.received_at);
    RETURN NULL;
END;
$capture$;

CREATE VIEW edi_p3_audit.delivery_acks AS
    SELECT tenant_id, agreement_id, message_key, delivery_id, ack_id, kind, accepted,
           actor_role, message_sha256, received_at
    FROM edi_p3_audit.ack_capture;

REVOKE ALL ON edi_p3_audit.ack_capture, edi_p3_audit.delivery_acks FROM PUBLIC;
REVOKE ALL ON FUNCTION edi_p3_audit.capture_ack() FROM PUBLIC;
GRANT SELECT ON edi_p3_audit.delivery_acks TO edi_p3_audit_collector;

RESET ROLE;
CREATE TRIGGER p3_ack_capture AFTER INSERT ON edi.ack
    FOR EACH ROW EXECUTE FUNCTION edi_p3_audit.capture_ack();

COMMIT;
