-- Internal include: run through a migration wrapper inside its transaction.
GRANT edi_runtime TO edi_tenant_a, edi_tenant_b;

-- The isolated database must not let runtime roles own temporary objects either.
DO $database_acl$
BEGIN
    EXECUTE format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END;
$database_acl$;

CREATE SCHEMA edi;
REVOKE ALL ON SCHEMA edi FROM PUBLIC;
GRANT USAGE ON SCHEMA edi TO edi_runtime;

CREATE TABLE edi.inbox (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL CHECK (agreement_id = 'order-v1'),
    message_key text NOT NULL,
    raw_hash text COLLATE "C" NOT NULL CHECK (raw_hash ~ '^[0-9a-f]{64}$'),
    direction text NOT NULL DEFAULT 'inbound' CHECK (direction = 'inbound'),
    control_scope text NOT NULL DEFAULT 'order-v1' CHECK (control_scope = 'order-v1'),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'leased', 'applied', 'rejected')),
    fence bigint NOT NULL DEFAULT 0 CHECK (fence >= 0),
    lease_until timestamptz,
    PRIMARY KEY (tenant_id, agreement_id, message_key),
    CHECK ((state = 'leased') = (lease_until IS NOT NULL))
);

CREATE TABLE edi.dedup_conflict (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL,
    message_key text NOT NULL,
    observed_hash text COLLATE "C" NOT NULL CHECK (observed_hash ~ '^[0-9a-f]{64}$'),
    observed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agreement_id, message_key, observed_hash),
    FOREIGN KEY (tenant_id, agreement_id, message_key) REFERENCES edi.inbox
);

CREATE TABLE edi.orders (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL,
    order_id text NOT NULL,
    message_key text NOT NULL,
    quantity integer NOT NULL CHECK (quantity > 0),
    unit_price_minor bigint NOT NULL CHECK (unit_price_minor >= 0),
    total_minor bigint NOT NULL CHECK (total_minor >= 0),
    currency text COLLATE "C" NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    PRIMARY KEY (tenant_id, agreement_id, order_id),
    UNIQUE (tenant_id, agreement_id, message_key),
    UNIQUE (tenant_id, agreement_id, message_key, order_id),
    FOREIGN KEY (tenant_id, agreement_id, message_key) REFERENCES edi.inbox,
    CHECK (quantity::numeric * unit_price_minor = total_minor)
);

CREATE TABLE edi.effect_ledger (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL,
    message_key text NOT NULL,
    effect_type text NOT NULL CHECK (effect_type = 'create_order'),
    business_key text NOT NULL,
    PRIMARY KEY (tenant_id, agreement_id, message_key, effect_type, business_key),
    FOREIGN KEY (tenant_id, agreement_id, message_key) REFERENCES edi.inbox,
    -- Bind the effect to the order created by this message, not another order in the tenant.
    FOREIGN KEY (tenant_id, agreement_id, message_key, business_key)
        REFERENCES edi.orders (tenant_id, agreement_id, message_key, order_id)
        DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE edi.outbox (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL,
    message_key text NOT NULL,
    payload bytea NOT NULL,
    published boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, agreement_id, message_key),
    FOREIGN KEY (tenant_id, agreement_id, message_key)
        REFERENCES edi.orders (tenant_id, agreement_id, message_key)
);

CREATE TABLE edi.audit (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL,
    message_key text NOT NULL,
    event text NOT NULL CHECK (event IN ('received', 'applied', 'rejected')),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agreement_id, message_key, event),
    FOREIGN KEY (tenant_id, agreement_id, message_key) REFERENCES edi.inbox
);

CREATE TABLE edi.consumer_ledger (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL,
    message_key text NOT NULL,
    consumer text NOT NULL CHECK (consumer = 'delivery'),
    PRIMARY KEY (tenant_id, agreement_id, message_key, consumer),
    FOREIGN KEY (tenant_id, agreement_id, message_key) REFERENCES edi.outbox
);

CREATE TABLE edi.delivery (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL,
    message_key text NOT NULL,
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'sending', 'unknown', 'transport_confirmed')),
    PRIMARY KEY (tenant_id, agreement_id, message_key),
    FOREIGN KEY (tenant_id, agreement_id, message_key) REFERENCES edi.outbox
);

CREATE TABLE edi.delivery_attempt (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL,
    message_key text NOT NULL,
    delivery_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    started_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agreement_id, message_key),
    FOREIGN KEY (tenant_id, agreement_id, message_key) REFERENCES edi.delivery
);

CREATE TABLE edi.ack (
    tenant_id text COLLATE "C" NOT NULL,
    agreement_id text NOT NULL,
    message_key text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('transport', 'functional', 'business')),
    accepted boolean NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agreement_id, message_key, kind),
    FOREIGN KEY (tenant_id, agreement_id, message_key) REFERENCES edi.delivery_attempt
);

ALTER TABLE edi.inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.inbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.inbox TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

ALTER TABLE edi.dedup_conflict ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.dedup_conflict FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.dedup_conflict TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

ALTER TABLE edi.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.orders FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.orders TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

ALTER TABLE edi.effect_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.effect_ledger FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.effect_ledger TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

ALTER TABLE edi.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.outbox TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

ALTER TABLE edi.audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.audit TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

ALTER TABLE edi.consumer_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.consumer_ledger FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.consumer_ledger TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

ALTER TABLE edi.delivery ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.delivery FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.delivery TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

-- An ambiguous send may be reconciled, but cannot be requeued for this partner.
CREATE POLICY delivery_no_requeue ON edi.delivery AS RESTRICTIVE FOR UPDATE TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (
        tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), '')
        AND state <> 'queued'
    );

ALTER TABLE edi.delivery_attempt ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.delivery_attempt FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.delivery_attempt TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

ALTER TABLE edi.ack ENABLE ROW LEVEL SECURITY;
ALTER TABLE edi.ack FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON edi.ack TO edi_runtime
    USING (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''))
    WITH CHECK (tenant_id = session_user::text AND tenant_id = nullif(current_setting('edi.tenant_id', true), ''));

REVOKE ALL ON ALL TABLES IN SCHEMA edi FROM PUBLIC;
GRANT SELECT, INSERT ON edi.inbox, edi.dedup_conflict, edi.orders, edi.effect_ledger,
    edi.outbox, edi.audit, edi.consumer_ledger, edi.delivery, edi.ack
    TO edi_runtime;
GRANT SELECT, INSERT (tenant_id, agreement_id, message_key, started_at)
    ON edi.delivery_attempt TO edi_runtime;
GRANT UPDATE (state, fence, lease_until) ON edi.inbox TO edi_runtime;
GRANT UPDATE (published) ON edi.outbox TO edi_runtime;
GRANT UPDATE (state) ON edi.delivery TO edi_runtime;
