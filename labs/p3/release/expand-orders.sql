-- Synthetic expand/backfill fixture; only for the disposable release lab.
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '15s';

ALTER TABLE edi.orders ADD COLUMN IF NOT EXISTS fulfillment_priority text;
ALTER TABLE edi.orders ALTER COLUMN fulfillment_priority SET DEFAULT 'standard';

UPDATE edi.orders SET fulfillment_priority = 'standard'
WHERE fulfillment_priority IS NULL;

ALTER TABLE edi.orders ALTER COLUMN fulfillment_priority SET NOT NULL;
COMMIT;
