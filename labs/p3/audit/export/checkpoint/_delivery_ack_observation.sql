-- Internal include; installed with and owned by the independent ACK ledger owner.
CREATE FUNCTION edi_p3_audit_ack_checkpoint.observe() RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT CASE WHEN session_user = 'edi_p3_ack_checkpoint_reader'
                     AND current_database() = 'edi_p2' AND inet_server_addr() IS NULL
                     AND current_setting('server_version_num')::integer / 10000 = 17
                     AND current_setting('listen_addresses') = '' AND current_setting('unix_socket_permissions') = '0700'
                     AND current_setting('transaction_read_only') = 'on'
                     AND current_setting('transaction_isolation') = 'repeatable read'
                THEN (
        WITH ledger AS MATERIALIZED (
            SELECT batch_id, records, verified_sha256 FROM edi_p3_audit_ack_export.batches LIMIT 33
        ), source_rows AS MATERIALIZED (
            SELECT tenant_id, agreement_id, message_key, delivery_id, ack_id, kind, accepted,
                   actor_role, message_sha256, received_at FROM edi_p3_audit.delivery_acks LIMIT 3201
        ), assignments AS MATERIALIZED (
            SELECT tenant_id, agreement_id, message_key, kind, batch_id AS "batchId"
            FROM edi_p3_audit_ack_export.claimed_acks LIMIT 3201
        ), scope AS MATERIALIZED (
            SELECT (SELECT count(*) FROM ledger) <= 32
               AND (SELECT count(*) FROM source_rows) <= 3200 AND (SELECT count(*) FROM assignments) <= 3200
               AND NOT EXISTS (SELECT FROM source_rows
                    WHERE tenant_id NOT IN ('edi_tenant_a', 'edi_tenant_b') OR actor_role::text <> tenant_id
                       OR agreement_id <> 'order-v1' OR kind NOT IN ('transport', 'functional', 'business')
                       OR message_key COLLATE "C" !~ '^[A-Za-z0-9_-]{1,64}$'
                       OR message_sha256 COLLATE "C" !~ '^[0-9a-f]{64}$'
                       OR received_at < timestamptz '0001-01-01 00:00:00+00'
                       OR received_at >= timestamptz '10000-01-01 00:00:00+00')
               AND NOT EXISTS (SELECT FROM assignments
                    WHERE tenant_id NOT IN ('edi_tenant_a', 'edi_tenant_b') OR agreement_id <> 'order-v1'
                       OR kind NOT IN ('transport', 'functional', 'business')
                       OR message_key COLLATE "C" !~ '^[A-Za-z0-9_-]{1,64}$')
            AS ok
        ), native AS MATERIALIZED (
            SELECT tenant_id, agreement_id, message_key, delivery_id::text, ack_id::text, kind, accepted,
                   actor_role::text, message_sha256,
                   to_char(received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS received_at
            FROM source_rows, scope WHERE scope.ok
        ), per_batch AS (
            SELECT a."batchId", jsonb_agg(to_jsonb(n)
                ORDER BY n.tenant_id COLLATE "C", n.agreement_id COLLATE "C",
                         n.message_key COLLATE "C", n.kind COLLATE "C") AS native_records
            FROM assignments a JOIN native n USING (tenant_id, agreement_id, message_key, kind)
            GROUP BY a."batchId"
        )
        SELECT CASE WHEN scope.ok THEN jsonb_build_object(
            'projection', 'delivery_acks',
            'ledgerId', (SELECT replace(ledger_id::text, '-', '') FROM edi_p3_audit_ack_export.destination),
            'batches', COALESCE((SELECT jsonb_agg(jsonb_build_object('batchId', b.batch_id,
                'verifiedSha256', b.verified_sha256, 'recordsMatch', COALESCE(b.records = p.native_records, false)))
                FROM ledger b LEFT JOIN per_batch p ON p."batchId" = b.batch_id), '[]'::jsonb),
            'source', COALESCE((SELECT jsonb_agg(to_jsonb(n)) FROM native n), '[]'::jsonb),
            'memberships', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assignments a), '[]'::jsonb)
        ) || COALESCE((SELECT jsonb_build_object('blob', blob_binding) FROM edi_p3_audit_ack_export.destination
                       WHERE blob_binding IS NOT NULL), '{}'::jsonb)
          ELSE '{"error":"invalid_or_oversized_observation"}'::jsonb END
        FROM scope
    ) ELSE '{"error":"invalid_checkpoint_session"}'::jsonb END;
END;
