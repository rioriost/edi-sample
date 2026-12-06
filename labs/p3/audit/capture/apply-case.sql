-- Exercise the SQL transaction shape in Session::claim / Session::apply_with_store.
BEGIN;
SELECT set_config('edi.tenant_id', session_user, true) AS tenant \gset
UPDATE edi.inbox SET state = 'leased', fence = fence + 1,
    lease_until = clock_timestamp() + interval '30 seconds'
WHERE message_key = :'key' AND state = 'pending'
RETURNING fence \gset
COMMIT;

BEGIN;
SELECT set_config('edi.tenant_id', session_user, true) AS tenant \gset
SELECT 1 AS locked FROM edi.inbox
WHERE message_key = :'key' AND state = 'leased' AND fence = :fence
    AND lease_until > clock_timestamp()
FOR UPDATE \gset

WITH inserted AS (
    INSERT INTO edi.orders
        (tenant_id, agreement_id, order_id, message_key, quantity, unit_price_minor, total_minor, currency)
    VALUES (session_user, 'order-v1', :'order_id', :'key', 2, 125, 250, 'USD')
    ON CONFLICT (tenant_id, agreement_id, order_id) DO NOTHING
    RETURNING 1
)
SELECT EXISTS (SELECT FROM inserted) AS applied \gset
\if :applied
\set state applied
INSERT INTO edi.effect_ledger (tenant_id, agreement_id, message_key, effect_type, business_key)
VALUES (session_user, 'order-v1', :'key', 'create_order', :'order_id');
INSERT INTO edi.outbox (tenant_id, agreement_id, message_key, payload)
VALUES (session_user, 'order-v1', :'key', convert_to('synthetic payload', 'UTF8'));
\else
\set state rejected
\endif
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
VALUES (session_user, 'order-v1', :'key', :'state');
UPDATE edi.inbox SET state = :'state', lease_until = NULL
WHERE message_key = :'key' AND state = 'leased' AND fence = :fence
    AND lease_until > clock_timestamp()
RETURNING state \gset
\if :commit
COMMIT;
\else
ROLLBACK;
\endif
