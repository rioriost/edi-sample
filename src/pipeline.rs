use crate::{BrokerDelivery, BrokerReceiver, ConsumeOutcome, OutboxMessage, RawStore, domain, raw};
use postgres::{Client, Config, NoTls, Transaction};
use serde::{Deserialize, Serialize};
use std::{io, path::Path, time::Duration};
use thiserror::Error;

#[cfg(feature = "p3-pitr-fixture")]
#[path = "../exercises/p3-pitr/fixture.rs"]
pub(crate) mod p3_pitr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Tenant {
    A,
    B,
}

impl Tenant {
    pub fn role(self) -> &'static str {
        match self {
            Self::A => "edi_tenant_a",
            Self::B => "edi_tenant_b",
        }
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    InvalidOrder(#[from] domain::DomainError),
    #[error("invalid operation input")]
    InvalidInput,
    #[error("the operation is not authorized for this tenant")]
    WrongTenant,
    #[error("the raw object does not match the stored receipt")]
    RawMismatch,
    #[error("local raw storage operation failed")]
    Storage(#[from] io::Error),
    #[error("remote raw storage operation failed")]
    RawBackend,
    #[error("PostgreSQL operation failed")]
    Database(#[from] postgres::Error),
    #[cfg(feature = "horizondb")]
    #[error("HorizonDB TLS configuration is invalid")]
    HorizonDbTls,
    #[cfg(feature = "horizondb")]
    #[error("HorizonDB managed identity could not provide an access token")]
    HorizonDbCredential,
    #[cfg(feature = "horizondb")]
    #[error("HorizonDB connection failed")]
    HorizonDbConnection,
    #[error("canonical order serialization failed")]
    Serialization(#[from] serde_json::Error),
    #[error("the claim is expired or has been replaced")]
    StaleClaim,
    #[error("the broker event has no corresponding outbox entry")]
    MissingEvent,
    #[error("invalid broker message")]
    InvalidBrokerMessage,
    #[error("broker operation did not confirm success")]
    BrokerTransport,
    #[error("the delivery is not in the expected state")]
    DeliveryState,
    #[error("invalid delivery ID")]
    InvalidDeliveryId,
    #[error("unknown delivery")]
    UnknownDelivery,
    #[error("the acknowledgment contradicts an existing result")]
    AckConflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receipt {
    Stored,
    Duplicate,
    Quarantined,
}

#[derive(Debug)]
pub struct Claim {
    tenant: Tenant,
    key: String,
    hash: String,
    fence: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub(crate) tenant: Tenant,
    pub(crate) key: String,
}

#[must_use = "settle the attempt or explicitly record it as interrupted"]
pub struct Delivery {
    tenant: Tenant,
    key: String,
    delivery_id: String,
    payload: Vec<u8>,
}

impl Delivery {
    pub fn delivery_id(&self) -> &str {
        &self.delivery_id
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Confirmed,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Acknowledgment {
    Functional,
    Business,
}

pub struct Session {
    tenant: Tenant,
    db: Client,
}

impl Session {
    /// Connects only to the local Unix socket and fixed lab database, never to an Azure endpoint.
    pub fn connect(socket: &Path, tenant: Tenant) -> Result<Self, Error> {
        let db = Config::new()
            .host_path(socket)
            .user(tenant.role())
            .dbname("edi_local")
            .connect(NoTls)?;
        Self::authorize(db, tenant)
    }

    pub(crate) fn authorize(mut db: Client, tenant: Tenant) -> Result<Self, Error> {
        let row = db.query_one("SELECT session_user::text, current_user::text", &[])?;
        if row.try_get::<_, &str>(0)? != tenant.role()
            || row.try_get::<_, &str>(1)? != tenant.role()
        {
            return Err(Error::WrongTenant);
        }
        Ok(Self { tenant, db })
    }

    fn tx(&mut self) -> Result<Transaction<'_>, Error> {
        let mut tx = self.db.transaction()?;
        tx.query_one(
            "SELECT set_config('edi.tenant_id', $1, true)",
            &[&self.tenant.role()],
        )?;
        Ok(tx)
    }

    fn ensure_tenant(&self, tenant: Tenant) -> Result<(), Error> {
        if self.tenant != tenant {
            return Err(Error::WrongTenant);
        }
        Ok(())
    }

    pub fn receive(&mut self, root: &Path, bytes: &[u8]) -> Result<Receipt, Error> {
        self.receive_with_store(root, bytes)
    }

    pub fn receive_with_store(
        &mut self,
        store: &(impl RawStore + ?Sized),
        bytes: &[u8],
    ) -> Result<Receipt, Error> {
        let order = domain::parse_order(bytes)?;
        let hash = raw::digest(bytes);
        store.store(self.tenant, &hash, bytes)?;
        let tenant = self.tenant.role();
        let mut tx = self.tx()?;
        let inserted = tx.execute(
            "INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
             VALUES ($1, 'order-v1', $2, $3) ON CONFLICT DO NOTHING",
            &[&tenant, &order.message_key, &hash],
        )?;
        let result = if inserted == 1 {
            audit(&mut tx, tenant, &order.message_key, "received")?;
            Receipt::Stored
        } else {
            let existing: String = tx
                .query_one(
                    "SELECT raw_hash FROM edi.inbox
                     WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
                    &[&tenant, &order.message_key],
                )?
                .get(0);
            if existing == hash {
                Receipt::Duplicate
            } else {
                tx.execute(
                    "INSERT INTO edi.dedup_conflict (tenant_id, agreement_id, message_key, observed_hash)
                     VALUES ($1, 'order-v1', $2, $3) ON CONFLICT DO NOTHING",
                    &[&tenant, &order.message_key, &hash],
                )?;
                Receipt::Quarantined
            }
        };
        tx.commit()?;
        Ok(result)
    }

    pub fn claim(&mut self, key: &str, lease: Duration) -> Result<Option<Claim>, Error> {
        let millis = lease.as_millis();
        if !domain::valid_key(key) || !(1..=60_000).contains(&millis) {
            return Err(Error::InvalidInput);
        }
        let millis = i64::try_from(millis).map_err(|_| Error::InvalidInput)?;
        let tenant = self.tenant;
        let mut tx = self.tx()?;
        let claim = tx
            .query_opt(
                "UPDATE edi.inbox SET state='leased', fence=fence+1,
                    lease_until=clock_timestamp() + $3::bigint * interval '1 millisecond'
                 WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2
                   AND (state='pending' OR (state='leased' AND lease_until <= clock_timestamp()))
                 RETURNING fence, raw_hash",
                &[&tenant.role(), &key, &millis],
            )?
            .map(|r| Claim {
                tenant,
                key: key.to_owned(),
                fence: r.get(0),
                hash: r.get(1),
            });
        tx.commit()?;
        Ok(claim)
    }

    /// Returns true if an order was applied; false for another message claiming the same order ID.
    pub fn apply(&mut self, root: &Path, claim: &Claim) -> Result<bool, Error> {
        self.apply_with_store(root, claim)
    }

    #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
    pub fn claim_and_apply_with_store(
        &mut self,
        store: &(impl RawStore + ?Sized),
        key: &str,
        lease: Duration,
    ) -> Result<Option<bool>, Error> {
        self.claim(key, lease)?
            .map(|claim| self.apply_with_store(store, &claim))
            .transpose()
    }

    pub fn apply_with_store(
        &mut self,
        store: &(impl RawStore + ?Sized),
        claim: &Claim,
    ) -> Result<bool, Error> {
        self.ensure_tenant(claim.tenant)?;
        let bytes = store.load(claim.tenant, &claim.hash)?;
        if bytes.len() > domain::MAX_ENVELOPE_BYTES || raw::digest(&bytes) != claim.hash {
            return Err(Error::RawMismatch);
        }
        let order = domain::parse_order(&bytes)?;
        if order.message_key != claim.key {
            return Err(Error::RawMismatch);
        }
        let payload = serde_json::to_vec(&order)?;
        let tenant = self.tenant.role();
        let mut tx = self.tx()?;
        let locked = tx.query_opt(
            "SELECT 1 FROM edi.inbox
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2
               AND state='leased' AND fence=$3 AND lease_until > clock_timestamp()
             FOR UPDATE",
            &[&tenant, &claim.key, &claim.fence],
        )?;
        if locked.is_none() {
            tx.rollback()?;
            return Err(Error::StaleClaim);
        }
        let applied = tx.execute(
            "INSERT INTO edi.orders (tenant_id, agreement_id, order_id, message_key, quantity,
                unit_price_minor, total_minor, currency)
             VALUES ($1, 'order-v1', $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, agreement_id, order_id) DO NOTHING",
            &[
                &tenant,
                &order.order_id,
                &claim.key,
                &order.quantity,
                &order.unit_price_minor,
                &order.total_minor,
                &order.currency,
            ],
        )? == 1;
        if applied {
            tx.execute(
                "INSERT INTO edi.effect_ledger (tenant_id, agreement_id, message_key, effect_type, business_key)
                 VALUES ($1, 'order-v1', $2, 'create_order', $3)",
                &[&tenant, &claim.key, &order.order_id],
            )?;
            tx.execute(
                "INSERT INTO edi.outbox (tenant_id, agreement_id, message_key, payload)
                 VALUES ($1, 'order-v1', $2, $3)",
                &[&tenant, &claim.key, &payload],
            )?;
        }
        let state = if applied { "applied" } else { "rejected" };
        audit(&mut tx, tenant, &claim.key, state)?;
        let changed = tx.execute(
            "UPDATE edi.inbox SET state=$4, lease_until=NULL
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2
               AND state='leased' AND fence=$3 AND lease_until > clock_timestamp()",
            &[&tenant, &claim.key, &claim.fence, &state],
        )?;
        if changed != 1 {
            tx.rollback()?;
            return Err(Error::StaleClaim);
        }
        tx.commit()?;
        Ok(applied)
    }

    /// `send` must return success only after the broker accepts the message.
    pub fn publish(
        &mut self,
        key: &str,
        send: impl FnOnce(&OutboxMessage) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        let Some(event) = self.event_to_publish(key)? else {
            return Ok(false);
        };
        send(&OutboxMessage::encode(&event)?)?;
        self.mark_published(&event)?;
        Ok(true)
    }

    /// Relays up to `limit` pending events (1–32) in message key order for this tenant.
    /// `send` must confirm broker acceptance. This is at-least-once: an unconfirmed send
    /// or publish mark can cause the same message ID to be sent on a later call. Concurrent
    /// relays can also send the same ID.
    /// The first error stops the batch without retrying or undoing prior marks.
    pub fn relay_outbox(
        &mut self,
        limit: u16,
        mut send: impl FnMut(&OutboxMessage) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        if !(1..=32).contains(&limit) {
            return Err(Error::InvalidInput);
        }
        let tenant = self.tenant.role();
        let keys = {
            let mut tx = self.tx()?;
            let rows = tx.query(
                "SELECT message_key FROM edi.outbox
                 WHERE tenant_id=$1 AND agreement_id='order-v1' AND NOT published
                 ORDER BY message_key COLLATE \"C\" LIMIT $2",
                &[&tenant, &i64::from(limit)],
            )?;
            tx.commit()?;
            rows.into_iter()
                .map(|row| row.get::<_, String>(0))
                .collect::<Vec<_>>()
        };
        let mut published = 0;
        for key in keys {
            if self.publish(&key, &mut send)? {
                published += 1;
            }
        }
        Ok(published)
    }

    /// The receiver supplies the broker ID and body from this tenant's Peek-Lock queue.
    /// Completion is attempted only after the consumer transaction commits.
    pub fn consume_message(
        &mut self,
        message_id: &str,
        body: &[u8],
        complete: impl FnOnce() -> Result<(), Error>,
    ) -> Result<bool, Error> {
        let event = OutboxMessage::decode(self.tenant, message_id, body)?;
        let created = self.consume(&event)?;
        complete()?;
        Ok(created)
    }

    /// Receives and settles at most one delivery. Only malformed or foreign envelopes are
    /// dead-lettered; valid deliveries complete after commit, even if already consumed.
    /// Receive, database and settlement errors propagate without another settlement attempt.
    pub fn receive_from_broker(
        &mut self,
        broker: &mut impl BrokerReceiver,
    ) -> Result<ConsumeOutcome, Error> {
        let event = match broker.receive()? {
            None => return Ok(ConsumeOutcome::Empty),
            Some(BrokerDelivery::Malformed) => None,
            Some(BrokerDelivery::Envelope { message_id, body }) => {
                match OutboxMessage::decode(self.tenant, &message_id, &body) {
                    Ok(event) => Some(event),
                    Err(Error::InvalidBrokerMessage | Error::WrongTenant) => None,
                    Err(error) => return Err(error),
                }
            }
        };
        let Some(event) = event else {
            broker.dead_letter()?;
            return Ok(ConsumeOutcome::DeadLettered);
        };
        let created = self.consume(&event)?;
        broker.complete()?;
        Ok(if created {
            ConsumeOutcome::Created
        } else {
            ConsumeOutcome::Duplicate
        })
    }

    pub fn event_to_publish(&mut self, key: &str) -> Result<Option<Event>, Error> {
        if !domain::valid_key(key) {
            return Err(Error::InvalidInput);
        }
        let tenant = self.tenant;
        let mut tx = self.tx()?;
        let found = tx.query_opt(
            "SELECT 1 FROM edi.outbox
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND NOT published",
            &[&tenant.role(), &key],
        )?;
        tx.commit()?;
        Ok(found.map(|_| Event {
            tenant,
            key: key.to_owned(),
        }))
    }

    /// Call only after the broker accepts the event. Publishing twice can produce the same event.
    pub fn mark_published(&mut self, event: &Event) -> Result<(), Error> {
        self.ensure_tenant(event.tenant)?;
        let mut tx = self.tx()?;
        let updated = tx.execute(
            "UPDATE edi.outbox SET published=true
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
            &[&event.tenant.role(), &event.key],
        )?;
        if updated != 1 {
            return Err(Error::MissingEvent);
        }
        tx.commit()?;
        Ok(())
    }

    /// Broker completion belongs after this transaction commits, including duplicate consumption.
    pub fn consume(&mut self, event: &Event) -> Result<bool, Error> {
        self.ensure_tenant(event.tenant)?;
        let tenant = event.tenant.role();
        let mut tx = self.tx()?;
        if tx
            .query_opt(
                "SELECT 1 FROM edi.outbox
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
                &[&tenant, &event.key],
            )?
            .is_none()
        {
            return Err(Error::MissingEvent);
        }
        let created = tx.execute(
            "INSERT INTO edi.consumer_ledger (tenant_id, agreement_id, message_key, consumer)
             VALUES ($1, 'order-v1', $2, 'delivery') ON CONFLICT DO NOTHING",
            &[&tenant, &event.key],
        )? == 1;
        if created {
            tx.execute(
                "INSERT INTO edi.delivery (tenant_id, agreement_id, message_key)
                 VALUES ($1, 'order-v1', $2)",
                &[&tenant, &event.key],
            )?;
        }
        tx.commit()?;
        Ok(created)
    }

    /// Persists the only allowed attempt before exposing its ID and payload to the sender.
    pub fn start_delivery(&mut self, key: &str) -> Result<Option<Delivery>, Error> {
        if !domain::valid_key(key) {
            return Err(Error::InvalidInput);
        }
        let tenant = self.tenant;
        let mut tx = self.tx()?;
        let updated = tx.execute(
            "UPDATE edi.delivery SET state='sending'
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND state='queued'",
            &[&tenant.role(), &key],
        )?;
        let delivery = if updated == 0 {
            None
        } else {
            let delivery_id = tx
                .query_one(
                    "INSERT INTO edi.delivery_attempt (tenant_id, agreement_id, message_key)
                     VALUES ($1, 'order-v1', $2) RETURNING delivery_id::text",
                    &[&tenant.role(), &key],
                )?
                .get(0);
            let payload = tx
                .query_one(
                    "SELECT payload FROM edi.outbox
                     WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
                    &[&tenant.role(), &key],
                )?
                .get(0);
            Some(Delivery {
                tenant,
                key: key.to_owned(),
                delivery_id,
                payload,
            })
        };
        tx.commit()?;
        Ok(delivery)
    }

    pub fn finish_delivery(&mut self, delivery: Delivery, outcome: Transport) -> Result<(), Error> {
        self.ensure_tenant(delivery.tenant)?;
        let tenant = delivery.tenant.role();
        let state = match outcome {
            Transport::Confirmed => "transport_confirmed",
            Transport::Uncertain => "unknown",
        };
        let mut tx = self.tx()?;
        let changed = tx.execute(
            "UPDATE edi.delivery SET state=$3
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND state='sending'",
            &[&tenant, &delivery.key, &state],
        )?;
        if changed != 1 {
            return Err(Error::DeliveryState);
        }
        if outcome == Transport::Confirmed {
            ack(&mut tx, tenant, &delivery.key, "transport", true)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Operator action after confirming the old sender has stopped. Never queues a retry.
    pub fn mark_interrupted(&mut self, key: &str) -> Result<bool, Error> {
        if !domain::valid_key(key) {
            return Err(Error::InvalidInput);
        }
        let tenant = self.tenant.role();
        let mut tx = self.tx()?;
        let changed = tx.execute(
            "UPDATE edi.delivery SET state='unknown'
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND state='sending'",
            &[&tenant, &key],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    pub fn record_ack(
        &mut self,
        delivery_id: &str,
        kind: Acknowledgment,
        accepted: bool,
    ) -> Result<(), Error> {
        if !valid_delivery_id(delivery_id) {
            return Err(Error::InvalidDeliveryId);
        }
        let tenant = self.tenant.role();
        let mut tx = self.tx()?;
        let attempt = tx
            .query_opt(
                "SELECT message_key FROM edi.delivery_attempt
                 WHERE tenant_id=$1 AND agreement_id='order-v1' AND delivery_id=$2::text::uuid",
                &[&tenant, &delivery_id],
            )?
            .ok_or(Error::UnknownDelivery)?;
        let key = attempt.get(0);
        let kind = match kind {
            Acknowledgment::Functional => "functional",
            Acknowledgment::Business => "business",
        };
        ack(&mut tx, tenant, key, kind, accepted)?;
        tx.commit()?;
        Ok(())
    }
}

fn valid_delivery_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

fn audit(tx: &mut Transaction<'_>, tenant: &str, key: &str, event: &str) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
         VALUES ($1, 'order-v1', $2, $3)",
        &[&tenant, &key, &event],
    )?;
    Ok(())
}

fn ack(
    tx: &mut Transaction<'_>,
    tenant: &str,
    key: &str,
    kind: &str,
    accepted: bool,
) -> Result<(), Error> {
    let rows = tx.execute(
        "INSERT INTO edi.ack (tenant_id, agreement_id, message_key, kind, accepted)
         VALUES ($1, 'order-v1', $2, $3, $4) ON CONFLICT DO NOTHING",
        &[&tenant, &key, &kind, &accepted],
    )?;
    if rows == 0 {
        let previous: bool = tx
            .query_one(
                "SELECT accepted FROM edi.ack
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND kind=$3",
                &[&tenant, &key, &kind],
            )?
            .get(0);
        if previous != accepted {
            return Err(Error::AckConflict);
        }
    }
    Ok(())
}
