-- Fixed SELECT shared by the direct rehearsal and the installed reader.
SELECT $projection$
WITH target_rows AS MATERIALIZED (
    SELECT account, replace(ledger_id::text, '-', '') AS "ledgerId"
    FROM edi_p3_audit_export.blob_destination
    LIMIT 2
), ledger AS MATERIALIZED (
    SELECT batch_id, records, verified_sha256
    FROM edi_p3_audit_export.batches
    LIMIT 33
), source_rows AS MATERIALIZED (
    SELECT tenant_id, agreement_id, message_key, event, actor_role::text AS actor_role, message_sha256, occurred_at
    FROM edi_p3_audit.events
    LIMIT 3201
), assignments AS MATERIALIZED (
    SELECT tenant_id, agreement_id, message_key, event, batch_id AS "batchId"
    FROM edi_p3_audit_export.claimed_events
    LIMIT 3201
), scope AS MATERIALIZED (
    SELECT (SELECT count(*) FROM ledger) <= 32
       AND (SELECT count(*) FROM source_rows) <= 3200 AND (SELECT count(*) FROM assignments) <= 3200
       AND NOT EXISTS (SELECT FROM target_rows WHERE account COLLATE "C" !~ '^[a-z0-9]{3,24}$')
       AND NOT EXISTS (SELECT FROM ledger WHERE verified_sha256 COLLATE "C" !~ '^[0-9a-f]{64}$')
       AND NOT EXISTS (SELECT FROM source_rows WHERE tenant_id COLLATE "C" !~ '^[a-z0-9_-]{1,63}$'
            OR actor_role <> tenant_id OR agreement_id <> 'order-v1' OR event NOT IN ('received', 'applied', 'rejected')
            OR message_key COLLATE "C" !~ '^[A-Za-z0-9_-]{1,64}$' OR message_sha256 COLLATE "C" !~ '^[0-9a-f]{64}$'
            OR occurred_at < timestamptz '0001-01-01 00:00:00+00'
            OR occurred_at >= timestamptz '10000-01-01 00:00:00+00')
       AND NOT EXISTS (SELECT FROM assignments WHERE tenant_id COLLATE "C" !~ '^[a-z0-9_-]{1,63}$'
            OR agreement_id <> 'order-v1' OR event NOT IN ('received', 'applied', 'rejected')
            OR message_key COLLATE "C" !~ '^[A-Za-z0-9_-]{1,64}$')
       AND NOT EXISTS (SELECT FROM source_rows GROUP BY tenant_id, agreement_id, message_key, event HAVING count(*) > 1)
       AND NOT EXISTS (SELECT FROM assignments GROUP BY tenant_id, agreement_id, message_key, event HAVING count(*) > 1)
    AS ok
), native AS MATERIALIZED (
    SELECT tenant_id, agreement_id, message_key, event, actor_role, message_sha256,
           to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_at
    FROM source_rows, scope WHERE scope.ok
), per_batch AS (
    SELECT a."batchId", jsonb_agg(to_jsonb(n)
        ORDER BY n.tenant_id COLLATE "C", n.agreement_id COLLATE "C", n.message_key COLLATE "C", n.event COLLATE "C")
        AS native_records
    FROM assignments a JOIN native n USING (tenant_id, agreement_id, message_key, event)
    GROUP BY a."batchId"
)
SELECT CASE WHEN scope.ok THEN jsonb_build_object(
    'schemaVersion', 1,
    'targets', COALESCE((SELECT jsonb_agg(to_jsonb(t)) FROM target_rows t), '[]'::jsonb),
    'batches', COALESCE((SELECT jsonb_agg(jsonb_build_object('batchId', b.batch_id, 'verifiedSha256', b.verified_sha256,
                                       'recordsMatch', COALESCE(b.records = p.native_records, false)))
                         FROM ledger b LEFT JOIN per_batch p ON p."batchId" = b.batch_id), '[]'::jsonb),
    'source', COALESCE((SELECT jsonb_agg(to_jsonb(n)) FROM native n), '[]'::jsonb),
    'memberships', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assignments a), '[]'::jsonb)
) ELSE '{"error":"invalid_or_oversized_observation"}'::jsonb END
FROM scope
$projection$ AS p3_checkpoint_select \gset
