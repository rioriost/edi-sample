-- Internal include: run in the transaction of a guarded capture entrypoint.
GRANT USAGE ON SCHEMA edi TO edi_p3_audit_owner;
GRANT SELECT (tenant_id, agreement_id, message_key, raw_hash) ON edi.inbox TO edi_p3_audit_owner;
DROP POLICY IF EXISTS p3_capture_source ON edi.inbox;
CREATE POLICY p3_capture_source ON edi.inbox FOR SELECT TO edi_p3_audit_owner
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

CREATE SCHEMA IF NOT EXISTS edi_p3_audit AUTHORIZATION edi_p3_audit_owner;
SET LOCAL ROLE edi_p3_audit_owner;

CREATE TABLE IF NOT EXISTS edi_p3_audit.capture (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id IN ('edi_tenant_a', 'edi_tenant_b')),
    agreement_id text NOT NULL CHECK (agreement_id = 'order-v1'),
    message_key text COLLATE "C" NOT NULL CHECK (message_key ~ '^[A-Za-z0-9_-]{1,64}$'),
    event text COLLATE "C" NOT NULL CHECK (event IN ('received', 'applied', 'rejected')),
    actor_role name NOT NULL CHECK (actor_role::text = tenant_id),
    message_sha256 text COLLATE "C" NOT NULL CHECK (message_sha256 ~ '^[0-9a-f]{64}$'),
    occurred_at timestamptz NOT NULL CHECK (isfinite(occurred_at)),
    PRIMARY KEY (tenant_id, agreement_id, message_key, event)
);

CREATE OR REPLACE FUNCTION edi_p3_audit.capture_event() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $capture$
DECLARE
    digest text;
BEGIN
    IF TG_RELID <> 'edi.audit'::regclass OR TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'Unexpected P3 audit capture source';
    END IF;
    IF NEW.occurred_at IS DISTINCT FROM transaction_timestamp() THEN
        RAISE EXCEPTION 'P3 capture requires the native transaction timestamp'
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT raw_hash INTO STRICT digest FROM edi.inbox
    WHERE (tenant_id, agreement_id, message_key) = (NEW.tenant_id, NEW.agreement_id, NEW.message_key);
    INSERT INTO edi_p3_audit.capture
        (tenant_id, agreement_id, message_key, event, actor_role, message_sha256, occurred_at)
    VALUES (NEW.tenant_id, NEW.agreement_id, NEW.message_key, NEW.event,
            session_user, digest, NEW.occurred_at);
    RETURN NULL;
END;
$capture$;

CREATE OR REPLACE VIEW edi_p3_audit.events AS
    SELECT tenant_id, agreement_id, message_key, event, actor_role, message_sha256, occurred_at
    FROM edi_p3_audit.capture;

REVOKE ALL ON SCHEMA edi_p3_audit FROM PUBLIC;
REVOKE ALL ON edi_p3_audit.capture, edi_p3_audit.events FROM PUBLIC;
REVOKE ALL ON FUNCTION edi_p3_audit.capture_event() FROM PUBLIC;
GRANT USAGE ON SCHEMA edi_p3_audit TO edi_p3_audit_collector;
GRANT SELECT ON edi_p3_audit.events TO edi_p3_audit_collector;

RESET ROLE;
GRANT CONNECT ON DATABASE edi_p2 TO edi_p3_audit_collector;
