-- Internal include: run as the export owner in a guarded migration transaction.
CREATE OR REPLACE FUNCTION edi_p3_audit_export.reconciliation_health() RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $health$
    WITH source_assignments AS (
        SELECT tenant_id, agreement_id, message_key, event, e.occurred_at, c.batch_id
        FROM edi_p3_audit.events e
        FULL JOIN edi_p3_audit_export.claimed_events c USING (tenant_id, agreement_id, message_key, event)
    ),
    assignment_batches AS (
        SELECT batch_id, bool_and(occurred_at IS NOT NULL) AS all_have_source,
               jsonb_agg(jsonb_build_array(tenant_id, agreement_id, message_key, event)
                   ORDER BY tenant_id COLLATE "C", agreement_id COLLATE "C", message_key COLLATE "C", event COLLATE "C")
                   AS assigned_keys
        FROM source_assignments
        WHERE batch_id IS NOT NULL
        GROUP BY batch_id
    ),
    batch_health AS (
        SELECT b.batch_id, b.verified_sha256 IS NOT NULL AS verified,
               coalesce(a.all_have_source AND a.assigned_keys = (
                   SELECT jsonb_agg(jsonb_build_array(r->'tenant_id', r->'agreement_id', r->'message_key', r->'event')
                       ORDER BY (r->>'tenant_id') COLLATE "C", (r->>'agreement_id') COLLATE "C",
                                (r->>'message_key') COLLATE "C", (r->>'event') COLLATE "C")
                   FROM jsonb_array_elements(b.records) AS rec(r)
               ), false) AS consistent
        FROM edi_p3_audit_export.batches b LEFT JOIN assignment_batches a USING (batch_id)
    ),
    event_health AS (
        SELECT s.occurred_at,
               s.batch_id IS NOT NULL AND (s.occurred_at IS NULL OR b.batch_id IS NULL) AS orphaned_assignment,
               CASE WHEN s.occurred_at IS NULL THEN NULL
                    WHEN s.batch_id IS NULL THEN 'unassigned'
                    WHEN NOT coalesce(b.consistent, false) THEN 'inconsistent'
                    WHEN b.verified THEN 'verified'
                    ELSE 'pending' END AS status
        FROM source_assignments s LEFT JOIN batch_health b USING (batch_id)
    )
    SELECT jsonb_build_object(
        'schemaVersion', 1,
        'sourceEvents', count(occurred_at),
        'unassignedEvents', count(*) FILTER (WHERE status = 'unassigned'),
        'pendingEvents', count(*) FILTER (WHERE status = 'pending'),
        'verifiedEvents', count(*) FILTER (WHERE status = 'verified'),
        'inconsistentEvents', count(*) FILTER (WHERE status = 'inconsistent'),
        'orphanedAssignments', count(*) FILTER (WHERE orphaned_assignment),
        'inconsistentBatches', (SELECT count(*) FROM batch_health WHERE NOT consistent),
        'oldestUnverifiedEventAtUtc', to_char(
            min(occurred_at) FILTER (WHERE status <> 'verified') AT TIME ZONE 'UTC',
            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
    )
    FROM event_health;
$health$;

GRANT USAGE ON SCHEMA edi_p3_audit_export TO edi_p3_audit_export_reconciler;
REVOKE ALL ON FUNCTION edi_p3_audit_export.reconciliation_health()
    FROM PUBLIC, edi_p3_audit_export_reconciler;
GRANT EXECUTE ON FUNCTION edi_p3_audit_export.reconciliation_health() TO edi_p3_audit_export_reconciler;

DO $acl$
BEGIN
    IF EXISTS (
        SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
        WHERE p.oid = 'edi_p3_audit_export.reconciliation_health()'::regprocedure
          AND a.grantee <> p.proowner
          AND (a.grantee <> 'edi_p3_audit_export_reconciler'::regrole OR a.is_grantable)
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 reconciliation function privileges';
    END IF;
END;
$acl$;
