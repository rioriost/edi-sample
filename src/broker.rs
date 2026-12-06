use crate::{Error, Event, Tenant, domain::valid_key};
use serde::{Deserialize, Serialize};

const AGREEMENT: &str = "order-v1";
const MAX_BODY_BYTES: usize = 256;

pub enum BrokerDelivery {
    Envelope { message_id: String, body: Vec<u8> },
    Malformed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsumeOutcome {
    Empty,
    Created,
    Duplicate,
    DeadLettered,
}

/// A receiver for this session's tenant queue, using Peek-Lock settlement.
pub trait BrokerReceiver {
    /// Receives at most one locked message, retaining it for settlement. Transport
    /// uncertainty is an error, not a malformed delivery.
    fn receive(&mut self) -> Result<Option<BrokerDelivery>, Error>;

    fn complete(&mut self) -> Result<(), Error>;

    /// Dead-letters the locked message using the adapter's fixed reason.
    fn dead_letter(&mut self) -> Result<(), Error>;
}

pub struct OutboxMessage {
    message_id: String,
    body: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    tenant: &'a str,
    agreement: &'a str,
    message_key: &'a str,
}

impl OutboxMessage {
    fn id(tenant: Tenant, key: &str) -> String {
        format!("{}:{AGREEMENT}:{key}", tenant.role())
    }

    pub(crate) fn encode(event: &Event) -> Result<Self, Error> {
        let envelope = Envelope {
            tenant: event.tenant.role(),
            agreement: AGREEMENT,
            message_key: &event.key,
        };
        Ok(Self {
            message_id: Self::id(event.tenant, &event.key),
            body: serde_json::to_vec(&envelope)?,
        })
    }

    pub(crate) fn decode(tenant: Tenant, message_id: &str, body: &[u8]) -> Result<Event, Error> {
        if body.len() > MAX_BODY_BYTES || body.trim_ascii_start().first() != Some(&b'{') {
            return Err(Error::InvalidBrokerMessage);
        }
        let envelope: Envelope<'_> =
            serde_json::from_slice(body).map_err(|_| Error::InvalidBrokerMessage)?;
        if envelope.tenant != tenant.role() {
            return Err(Error::WrongTenant);
        }
        if envelope.agreement != AGREEMENT
            || !valid_key(envelope.message_key)
            || message_id != Self::id(tenant, envelope.message_key)
        {
            return Err(Error::InvalidBrokerMessage);
        }
        Ok(Event {
            tenant,
            key: envelope.message_key.to_owned(),
        })
    }

    pub fn message_id(&self) -> &str {
        &self.message_id
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_envelope_rejects_noncanonical_shape_and_unbounded_fields() {
        let id = "edi_tenant_a:order-v1:k";
        for body in [
            br#"["edi_tenant_a","order-v1","k"]"#.as_slice(),
            br#"{"tenant":"edi_tenant_a","agreement":"order-v1","message_key":"k","amount":42}"#,
            br#"{"tenant":"edi_tenant_a","agreement":"order-v1","message_key":"k","message_key":"k"}"#,
            br#"{"tenant":"edi_tenant_a","agreement":"order-v2","message_key":"k"}"#,
            br#"{"tenant":"edi_tenant_a","agreement":"order-v1","message_key":"k/other"}"#,
        ] {
            assert!(matches!(
                OutboxMessage::decode(Tenant::A, id, body),
                Err(Error::InvalidBrokerMessage)
            ));
        }
        let mut too_large = vec![b' '; MAX_BODY_BYTES];
        too_large.extend(br#"{"tenant":"edi_tenant_a","agreement":"order-v1","message_key":"k"}"#);
        assert!(matches!(
            OutboxMessage::decode(Tenant::A, id, &too_large),
            Err(Error::InvalidBrokerMessage)
        ));
    }
}
