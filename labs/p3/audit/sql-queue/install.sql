-- Install once as the schema owner. Supply existing publisher and receiver roles.
-- Grant read_receipt separately to the approved receipt reader, if needed.
\set ON_ERROR_STOP on
BEGIN;
CREATE SCHEMA edi_notice;
REVOKE ALL ON SCHEMA edi_notice FROM PUBLIC;

CREATE TABLE edi_notice.queue_identity (
    singleton boolean PRIMARY KEY CHECK (singleton),
    queue_id uuid NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO edi_notice.queue_identity (singleton) VALUES (true);

CREATE TABLE edi_notice.notices (
    notification_id uuid PRIMARY KEY,
    reason text NOT NULL CHECK (reason IN
        ('backlog_age_exceeded', 'reconciliation_anomaly', 'collector_unavailable')),
    queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    received_at timestamptz
);
CREATE INDEX pending_notice_order ON edi_notice.notices (queued_at, notification_id)
    WHERE received_at IS NULL;

CREATE FUNCTION edi_notice.check_queue(expected_queue uuid)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    actual_queue uuid;
BEGIN
    SELECT queue_id INTO STRICT actual_queue FROM edi_notice.queue_identity WHERE singleton;
    IF expected_queue IS DISTINCT FROM actual_queue THEN
        RAISE EXCEPTION 'Queue identity mismatch';
    END IF;
    RETURN true;
END;
$$;

CREATE FUNCTION edi_notice.enqueue(expected_queue uuid, notice_id uuid, notice_reason text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM edi_notice.check_queue(expected_queue);
    INSERT INTO edi_notice.notices (notification_id, reason) VALUES (notice_id, notice_reason)
        ON CONFLICT (notification_id) DO NOTHING;
    IF NOT EXISTS (SELECT FROM edi_notice.notices WHERE notification_id = notice_id AND reason = notice_reason) THEN
        RAISE EXCEPTION 'Conflicting notice ID';
    END IF;
    RETURN true;
END;
$$;

-- The database receipt is the consumer's only effect in this sample.
CREATE FUNCTION edi_notice.receive(expected_queue uuid)
RETURNS TABLE (notification_id uuid, reason text, received_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM edi_notice.check_queue(expected_queue);
    RETURN QUERY
        WITH pending AS (
            SELECT n.notification_id FROM edi_notice.notices n
            WHERE n.received_at IS NULL ORDER BY n.queued_at, n.notification_id
            LIMIT 1 FOR UPDATE SKIP LOCKED
        )
        UPDATE edi_notice.notices n SET received_at = clock_timestamp()
        FROM pending p WHERE n.notification_id = p.notification_id
        RETURNING n.notification_id, n.reason, n.received_at;
END;
$$;

CREATE FUNCTION edi_notice.read_receipt(expected_queue uuid, notice_id uuid)
RETURNS TABLE (notification_id uuid, reason text, received_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM edi_notice.check_queue(expected_queue);
    RETURN QUERY
        SELECT n.notification_id, n.reason, n.received_at
        FROM edi_notice.notices n
        WHERE n.notification_id = notice_id AND n.received_at IS NOT NULL;
END;
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA edi_notice FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA edi_notice FROM PUBLIC;
GRANT USAGE ON SCHEMA edi_notice TO :"publisher", :"receiver";
GRANT EXECUTE ON FUNCTION edi_notice.check_queue(uuid) TO :"publisher";
GRANT EXECUTE ON FUNCTION edi_notice.enqueue(uuid, uuid, text) TO :"publisher";
GRANT EXECUTE ON FUNCTION edi_notice.receive(uuid) TO :"receiver";
COMMIT;
SELECT queue_id FROM edi_notice.queue_identity;
