-- Synthetic rows in all ten tables; never load into a non-fixture database.
\set ON_ERROR_STOP on
BEGIN;

INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash, state, fence)
VALUES ('edi_tenant_a', 'order-v1', 'synthetic-a', repeat('a', 64), 'applied', 1),
       ('edi_tenant_b', 'order-v1', 'synthetic-b', repeat('b', 64), 'applied', 2);
INSERT INTO edi.dedup_conflict (tenant_id, agreement_id, message_key, observed_hash)
SELECT tenant_id, agreement_id, message_key, repeat('c', 64) FROM edi.inbox;
INSERT INTO edi.orders (tenant_id, agreement_id, order_id, message_key, quantity,
                        unit_price_minor, total_minor, currency)
SELECT tenant_id, agreement_id, 'order-' || message_key, message_key, 2, 100, 200, 'JPY' FROM edi.inbox;
INSERT INTO edi.effect_ledger (tenant_id, agreement_id, message_key, effect_type, business_key)
SELECT tenant_id, agreement_id, message_key, 'create_order', order_id FROM edi.orders;
INSERT INTO edi.outbox (tenant_id, agreement_id, message_key, payload, published)
SELECT tenant_id, agreement_id, message_key, convert_to(message_key, 'UTF8'), true FROM edi.inbox;
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
SELECT tenant_id, agreement_id, message_key, 'applied' FROM edi.inbox;
INSERT INTO edi.consumer_ledger (tenant_id, agreement_id, message_key, consumer)
SELECT tenant_id, agreement_id, message_key, 'delivery' FROM edi.inbox;
INSERT INTO edi.delivery (tenant_id, agreement_id, message_key, state)
SELECT tenant_id, agreement_id, message_key, 'transport_confirmed' FROM edi.inbox;
INSERT INTO edi.delivery_attempt (tenant_id, agreement_id, message_key, delivery_id)
VALUES ('edi_tenant_a', 'order-v1', 'synthetic-a', '00000000-0000-0000-0000-000000000001'),
       ('edi_tenant_b', 'order-v1', 'synthetic-b', '00000000-0000-0000-0000-000000000002');
INSERT INTO edi.ack (tenant_id, agreement_id, message_key, kind, accepted)
SELECT tenant_id, agreement_id, message_key, 'transport', true FROM edi.inbox;

COMMIT;
