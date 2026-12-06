use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_ENVELOPE_BYTES: usize = 20 * 1024;
const MAX_KEY_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Order {
    pub message_key: String,
    pub order_id: String,
    pub quantity: i32,
    pub unit_price_minor: i64,
    pub total_minor: i64,
    pub currency: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    #[error("order envelope exceeds 20 KiB")]
    TooLarge,
    #[error("invalid order envelope JSON")]
    InvalidJson,
    #[error("invalid message key")]
    InvalidMessageKey,
    #[error("invalid order ID")]
    InvalidOrderId,
    #[error("quantity must be positive")]
    InvalidQuantity,
    #[error("unit price must be nonnegative")]
    InvalidUnitPrice,
    #[error("currency must be three uppercase ASCII letters")]
    InvalidCurrency,
    #[error("order total exceeds the supported range")]
    TotalOverflow,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrderEnvelope {
    message_key: String,
    order_id: String,
    quantity: i32,
    unit_price_minor: i64,
    currency: String,
}

pub fn valid_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_KEY_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub fn parse_order(raw: &[u8]) -> Result<Order, DomainError> {
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Err(DomainError::TooLarge);
    }

    // Serde also accepts positional arrays for structs; this envelope requires named fields.
    if raw.trim_ascii_start().first() != Some(&b'{') {
        return Err(DomainError::InvalidJson);
    }
    let envelope: OrderEnvelope =
        serde_json::from_slice(raw).map_err(|_| DomainError::InvalidJson)?;

    if !valid_key(&envelope.message_key) {
        return Err(DomainError::InvalidMessageKey);
    }
    if !valid_key(&envelope.order_id) {
        return Err(DomainError::InvalidOrderId);
    }
    if envelope.quantity <= 0 {
        return Err(DomainError::InvalidQuantity);
    }
    if envelope.unit_price_minor < 0 {
        return Err(DomainError::InvalidUnitPrice);
    }
    let currency = envelope.currency.as_bytes();
    if currency.len() != 3 || !currency.iter().all(u8::is_ascii_uppercase) {
        return Err(DomainError::InvalidCurrency);
    }

    let total_minor = envelope
        .unit_price_minor
        .checked_mul(i64::from(envelope.quantity))
        .ok_or(DomainError::TotalOverflow)?;

    Ok(Order {
        message_key: envelope.message_key,
        order_id: envelope.order_id,
        quantity: envelope.quantity,
        unit_price_minor: envelope.unit_price_minor,
        total_minor,
        currency: envelope.currency,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const VALID_JSON: &[u8] =
        br#"{"currency":"USD","unit_price_minor":12345,"quantity":3,"order_id":"Order-2","message_key":"source_1"}"#;

    fn parse_with(field: &str, value: Value) -> Result<Order, DomainError> {
        let mut envelope: Value = serde_json::from_slice(VALID_JSON).unwrap();
        envelope[field] = value;
        parse_order(&serde_json::to_vec(&envelope).unwrap())
    }

    #[test]
    fn parses_exact_minor_units_and_serializes_in_canonical_order() {
        let order = parse_order(VALID_JSON).unwrap();
        assert_eq!(
            order,
            Order {
                message_key: "source_1".into(),
                order_id: "Order-2".into(),
                quantity: 3,
                unit_price_minor: 12_345,
                total_minor: 37_035,
                currency: "USD".into(),
            }
        );
        assert_eq!(
            serde_json::to_vec(&order).unwrap().as_slice(),
            br#"{"message_key":"source_1","order_id":"Order-2","quantity":3,"unit_price_minor":12345,"total_minor":37035,"currency":"USD"}"#
        );
    }

    #[test]
    fn enforces_exact_byte_limit_before_parsing() {
        let mut raw = VALID_JSON.to_vec();
        raw.resize(20 * 1024, b' ');
        assert!(parse_order(&raw).is_ok());

        raw.push(b' ');
        assert!(matches!(parse_order(&raw), Err(DomainError::TooLarge)));
        raw[0] = b'!';
        assert!(matches!(parse_order(&raw), Err(DomainError::TooLarge)));
    }

    #[test]
    fn rejects_invalid_and_foreign_json() {
        let invalid: &[&[u8]] = &[
            b"",
            b"{",
            b"{\"message_key\":\"\xff\",\"order_id\":\"b\",\"quantity\":1,\"unit_price_minor\":0,\"currency\":\"USD\"}",
            br#"["a","b",1,0,"USD"]"#,
            br#"{"message_key":"a","order_id":"b","quantity":1,"unit_price_minor":0}"#,
            br#"{"message_key":"a","order_id":"b","quantity":1,"unit_price_minor":0,"currency":"USD","tenant_id":"private-tenant"}"#,
            br#"{"message_key":"a","order_id":"b","quantity":1,"quantity":1,"unit_price_minor":0,"currency":"USD"}"#,
        ];
        for raw in invalid {
            let error = parse_order(raw).unwrap_err();
            assert!(matches!(error, DomainError::InvalidJson));
            assert_eq!(error.to_string(), "invalid order envelope JSON");
        }
    }

    #[test]
    fn validates_both_identifiers_with_the_same_boundary_rules() {
        assert!(valid_key(&"A0-_".repeat(16)));
        for invalid in ["", "a b", "a/b", "é", &"a".repeat(65)] {
            assert!(!valid_key(invalid));
        }
        assert!(matches!(
            parse_with("message_key", json!("")),
            Err(DomainError::InvalidMessageKey)
        ));
        assert!(matches!(
            parse_with("order_id", json!("a/b")),
            Err(DomainError::InvalidOrderId)
        ));
    }

    #[test]
    fn rejects_invalid_numeric_values_and_currency() {
        for quantity in [0, -1] {
            assert!(matches!(
                parse_with("quantity", json!(quantity)),
                Err(DomainError::InvalidQuantity)
            ));
        }
        assert!(matches!(
            parse_with("unit_price_minor", json!(-1)),
            Err(DomainError::InvalidUnitPrice)
        ));
        for (field, value) in [
            ("quantity", json!(i64::from(i32::MAX) + 1)),
            ("unit_price_minor", json!(i64::MAX as u64 + 1)),
            ("unit_price_minor", json!(1.5)),
        ] {
            assert!(matches!(
                parse_with(field, value),
                Err(DomainError::InvalidJson)
            ));
        }
        for currency in ["US", "usd", "USDD", "UŞ", "US0"] {
            assert!(matches!(
                parse_with("currency", json!(currency)),
                Err(DomainError::InvalidCurrency)
            ));
        }
    }

    #[test]
    fn accepts_in_range_totals_and_rejects_multiplication_overflow() {
        let zero_price = parse_with("unit_price_minor", json!(0)).unwrap();
        assert_eq!(zero_price.total_minor, 0);
        let raw = br#"{"message_key":"a","order_id":"b","quantity":1,"unit_price_minor":9223372036854775807,"currency":"USD"}"#;
        assert_eq!(parse_order(raw).unwrap().total_minor, i64::MAX);
        assert!(matches!(
            parse_with("unit_price_minor", json!(i64::MAX)),
            Err(DomainError::TotalOverflow)
        ));
    }
}
