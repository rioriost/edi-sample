SELECT json_build_object(
    'session', json_build_object(
        'database', current_database(),
        'user', current_user,
        'session_user', session_user,
        'scope', current_setting('edi.tenant_id', true),
        'server_major', current_setting('server_version_num')::integer / 10000,
        'read_only', current_setting('transaction_read_only') = 'on',
        'row_security', json_build_object(
            'inbox', row_security_active('edi.inbox'::regclass),
            'dedup_conflict', row_security_active('edi.dedup_conflict'::regclass),
            'orders', row_security_active('edi.orders'::regclass),
            'effect_ledger', row_security_active('edi.effect_ledger'::regclass),
            'outbox', row_security_active('edi.outbox'::regclass),
            'audit', row_security_active('edi.audit'::regclass),
            'consumer_ledger', row_security_active('edi.consumer_ledger'::regclass),
            'delivery', row_security_active('edi.delivery'::regclass),
            'delivery_attempt', row_security_active('edi.delivery_attempt'::regclass),
            'ack', row_security_active('edi.ack'::regclass)
        )
    ),
    'tables', json_build_object(
        'inbox', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key,
                                    state, raw_hash, fence, lease_until IS NULL) AS row_data
            FROM edi.inbox LIMIT 65) AS bounded),
        'dedup_conflict', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key, observed_hash) AS row_data
            FROM edi.dedup_conflict LIMIT 65) AS bounded),
        'orders', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key, order_id,
                                    quantity, unit_price_minor, total_minor, currency) AS row_data
            FROM edi.orders LIMIT 65) AS bounded),
        'effect_ledger', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key, effect_type, business_key) AS row_data
            FROM edi.effect_ledger LIMIT 65) AS bounded),
        'outbox', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key,
                                    published, encode(payload_sha256, 'hex')) AS row_data
            FROM edi.outbox LIMIT 65) AS bounded),
        'audit', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key, event) AS row_data
            FROM edi.audit LIMIT 65) AS bounded),
        'consumer_ledger', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key, consumer) AS row_data
            FROM edi.consumer_ledger LIMIT 65) AS bounded),
        'delivery', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key, state) AS row_data
            FROM edi.delivery LIMIT 65) AS bounded),
        'delivery_attempt', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key, delivery_id::text) AS row_data
            FROM edi.delivery_attempt LIMIT 65) AS bounded),
        'ack', (SELECT coalesce(json_agg(row_data), '[]'::json) FROM (
            SELECT json_build_array(tenant_id, agreement_id, message_key, kind, accepted) AS row_data
            FROM edi.ack LIMIT 65) AS bounded)
    )
)
