-- Internal include: run as the export owner in a guarded migration transaction.
CREATE TABLE IF NOT EXISTS edi_p3_audit_export.batches (
    batch_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (batch_id > 0),
    records jsonb NOT NULL CHECK (jsonb_array_length(records) BETWEEN 1 AND 100),
    verified_sha256 text COLLATE "C" CHECK (verified_sha256 ~ '^[0-9a-f]{64}$')
);

CREATE UNIQUE INDEX IF NOT EXISTS single_pending_batch ON edi_p3_audit_export.batches ((true))
    WHERE verified_sha256 IS NULL;

CREATE TABLE IF NOT EXISTS edi_p3_audit_export.claimed_events (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text COLLATE "C" NOT NULL,
    message_key text COLLATE "C" NOT NULL,
    event text COLLATE "C" NOT NULL,
    batch_id bigint NOT NULL REFERENCES edi_p3_audit_export.batches (batch_id),
    PRIMARY KEY (tenant_id, agreement_id, message_key, event)
);

CREATE OR REPLACE FUNCTION edi_p3_audit_export.claim_batch(p_limit integer) RETURNS jsonb
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $claim$
DECLARE
    pending_id bigint;
    pending_records jsonb;
    canonical_years boolean;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'P3 export requires READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'P3 export batch limit must be between 1 and 100' USING ERRCODE = '22023';
    END IF;

    -- The statements following this lock take fresh READ COMMITTED snapshots.
    LOCK TABLE edi_p3_audit_export.batches IN SHARE ROW EXCLUSIVE MODE;
    SELECT batch_id, records INTO pending_id, pending_records
    FROM edi_p3_audit_export.batches WHERE verified_sha256 IS NULL;
    IF FOUND THEN
        RETURN jsonb_build_object('batchId', pending_id, 'records', pending_records);
    END IF;

    SELECT jsonb_agg(jsonb_build_object(
               'tenant_id', tenant_id, 'agreement_id', agreement_id,
               'message_key', message_key, 'event', event,
               'actor_role', actor_role::text, 'message_sha256', message_sha256,
               'occurred_at', to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
           ) ORDER BY tenant_id, agreement_id, message_key, event),
           bool_and(occurred_at >= timestamptz '0001-01-01 00:00:00+00'
                    AND occurred_at < timestamptz '10000-01-01 00:00:00+00')
    INTO pending_records, canonical_years
    FROM (
        SELECT e.tenant_id COLLATE "C" AS tenant_id, e.agreement_id COLLATE "C" AS agreement_id,
               e.message_key COLLATE "C" AS message_key, e.event COLLATE "C" AS event,
               e.actor_role, e.message_sha256, e.occurred_at
        FROM edi_p3_audit.events e
        WHERE NOT EXISTS (
            SELECT FROM edi_p3_audit_export.claimed_events c
            WHERE (c.tenant_id, c.agreement_id, c.message_key, c.event)
                = (e.tenant_id, e.agreement_id, e.message_key, e.event)
        )
        ORDER BY tenant_id, agreement_id, message_key, event
        LIMIT p_limit
    ) AS picked;

    IF pending_records IS NULL THEN
        RETURN 'null'::jsonb;
    END IF;
    IF NOT canonical_years THEN
        RAISE EXCEPTION 'P3 export capture timestamp out of range' USING ERRCODE = '22008';
    END IF;

    INSERT INTO edi_p3_audit_export.batches (records) VALUES (pending_records)
    RETURNING batch_id INTO pending_id;
    INSERT INTO edi_p3_audit_export.claimed_events (tenant_id, agreement_id, message_key, event, batch_id)
    SELECT tenant_id, agreement_id, message_key, event, pending_id
    FROM jsonb_to_recordset(pending_records) AS e(tenant_id text, agreement_id text, message_key text, event text);
    RETURN jsonb_build_object('batchId', pending_id, 'records', pending_records);
END;
$claim$;

CREATE OR REPLACE FUNCTION edi_p3_audit_export.mark_verified(p_batch_id bigint, p_sha256 text) RETURNS boolean
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $verified$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'P3 export requires READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    IF p_batch_id IS NULL OR p_batch_id <= 0
       OR p_sha256 IS NULL OR p_sha256 COLLATE "C" !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'P3 export requires a positive batch ID and lowercase SHA-256' USING ERRCODE = '22023';
    END IF;

    LOCK TABLE edi_p3_audit_export.batches IN SHARE ROW EXCLUSIVE MODE;
    UPDATE edi_p3_audit_export.batches SET verified_sha256 = p_sha256
    WHERE batch_id = p_batch_id AND verified_sha256 IS NULL;
    IF FOUND THEN
        RETURN true;
    END IF;
    RETURN EXISTS (
        SELECT FROM edi_p3_audit_export.batches WHERE batch_id = p_batch_id AND verified_sha256 = p_sha256
    );
END;
$verified$;

REVOKE ALL ON SCHEMA edi_p3_audit_export FROM PUBLIC;
REVOKE ALL ON edi_p3_audit_export.batches, edi_p3_audit_export.claimed_events FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA edi_p3_audit_export FROM PUBLIC;
REVOKE ALL ON FUNCTION edi_p3_audit_export.claim_batch(integer),
    edi_p3_audit_export.mark_verified(bigint, text) FROM PUBLIC;
GRANT USAGE ON SCHEMA edi_p3_audit_export TO edi_p3_audit_export_executor;
GRANT EXECUTE ON FUNCTION edi_p3_audit_export.claim_batch(integer),
    edi_p3_audit_export.mark_verified(bigint, text) TO edi_p3_audit_export_executor;
