WITH scope AS (
    SELECT $1::text AS tenant_id, 'order-v1'::text AS agreement_id, $2::text AS message_key
), snapshot AS (
    SELECT s.tenant_id, s.agreement_id, s.message_key,
        to_jsonb(i) AS inbox, to_jsonb(o) AS orders, to_jsonb(e) AS effects,
        b.published, encode(sha256(b.payload), 'hex') AS payload_sha256,
        to_jsonb(c) AS consumer, to_jsonb(d) AS delivery, to_jsonb(t) AS attempt,
        a.events, k.acks, x.conflicts
    FROM scope s
    LEFT JOIN edi.inbox i USING (tenant_id, agreement_id, message_key)
    LEFT JOIN edi.orders o USING (tenant_id, agreement_id, message_key)
    LEFT JOIN edi.effect_ledger e USING (tenant_id, agreement_id, message_key)
    LEFT JOIN edi.outbox b USING (tenant_id, agreement_id, message_key)
    LEFT JOIN edi.consumer_ledger c USING (tenant_id, agreement_id, message_key)
    LEFT JOIN edi.delivery d USING (tenant_id, agreement_id, message_key)
    LEFT JOIN edi.delivery_attempt t USING (tenant_id, agreement_id, message_key)
    CROSS JOIN LATERAL (
        SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.event), '[]'::jsonb) AS events
        FROM edi.audit a WHERE (a.tenant_id, a.agreement_id, a.message_key)
            = (s.tenant_id, s.agreement_id, s.message_key)
    ) a
    CROSS JOIN LATERAL (
        SELECT coalesce(jsonb_agg(to_jsonb(k) ORDER BY k.kind), '[]'::jsonb) AS acks
        FROM edi.ack k WHERE (k.tenant_id, k.agreement_id, k.message_key)
            = (s.tenant_id, s.agreement_id, s.message_key)
    ) k
    CROSS JOIN LATERAL (
        SELECT count(*)::integer AS conflicts
        FROM edi.dedup_conflict x WHERE (x.tenant_id, x.agreement_id, x.message_key)
            = (s.tenant_id, s.agreement_id, s.message_key)
    ) x
)
SELECT ARRAY[
    (inbox IS NOT NULL)::integer, (orders IS NOT NULL)::integer, (effects IS NOT NULL)::integer,
    (published IS NOT NULL)::integer, jsonb_array_length(events), (consumer IS NOT NULL)::integer,
    (delivery IS NOT NULL)::integer, (attempt IS NOT NULL)::integer, jsonb_array_length(acks), conflicts
], encode(sha256(convert_to(to_jsonb(snapshot)::text, 'UTF8')), 'hex'),
    attempt->>'delivery_id',
    to_char((acks->0->>'received_at')::timestamptz AT TIME ZONE 'UTC',
            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    coalesce(inbox->>'state' = 'applied' AND (inbox->>'fence')::integer = 1
        AND inbox->>'raw_hash' = $3::text
        AND orders->>'order_id' = $4::text AND (orders->>'quantity')::integer = $5::integer
        AND (orders->>'unit_price_minor')::integer = 125
        AND (orders->>'total_minor')::integer = 125 * $5::integer AND orders->>'currency' = 'USD'
        AND effects->>'business_key' = $4::text AND effects->>'effect_type' = 'create_order'
        AND published AND payload_sha256 = $6::text
        AND events->0->>'event' = 'applied' AND events->1->>'event' = 'received'
        AND consumer->>'consumer' = 'delivery' AND delivery->>'state' = 'transport_confirmed'
        AND acks->0->>'kind' = 'transport' AND (acks->0->>'accepted')::boolean, false)
FROM snapshot;
