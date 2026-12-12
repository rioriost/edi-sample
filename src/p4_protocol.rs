use crate::{
    Tenant,
    domain::{self, DomainError, MAX_ENVELOPE_BYTES, Order},
    raw,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum P4Error {
    #[error("AS2, EDIFACT, or X12 payload exceeds 20 KiB")]
    EnvelopeTooLarge,
    #[error("unknown or inactive partner agreement")]
    UnknownAgreement,
    #[error("partner authentication or certificate fingerprint mismatch")]
    AuthenticationFailed,
    #[error("AS2 message integrity check (MIC) mismatch")]
    MicMismatch,
    #[error("invalid EDIFACT interchange syntax: {0}")]
    InvalidEdifact(&'static str),
    #[error("invalid ANSI X12 interchange syntax: {0}")]
    InvalidX12(&'static str),
    #[error(transparent)]
    InvalidOrder(#[from] DomainError),
    #[error("acknowledgment conflicts with an existing recorded outcome on the same axis")]
    AckConflict,
    #[error("cannot automatically resend an uncertain delivery to a non-idempotent partner")]
    UnsafeAutoResend,
    #[error("control plane unavailable and agreement is not present in verified cache")]
    ControlPlaneUnavailable,
    #[error("cell migration transition is invalid from the current phase")]
    InvalidMigrationPhase,
    #[error("source cell write and egress fences must both be confirmed before cutover")]
    SourceFenceIncomplete,
    #[error("in-flight deliveries must be drained or parked as UNKNOWN before fencing")]
    InFlightDeliveriesRemain,
    #[error("delta copy digest or count does not match source cell ledger")]
    DeltaVerificationFailed,
    #[error("operation rejected due to stale routing epoch or fenced cell")]
    StaleRoutingEpoch,
    #[error("tenant rate limit exceeded in fair scheduler")]
    RateLimited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerAgreement {
    pub agreement_id: String,
    pub tenant: String,
    pub as2_from: String,
    pub as2_to: String,
    pub expected_cert_sha256: String,
    pub partner_supports_idempotent_retry: bool,
}

impl PartnerAgreement {
    pub fn resolved_tenant(&self) -> Result<Tenant, P4Error> {
        match self.tenant.as_str() {
            "edi_tenant_a" => Ok(Tenant::A),
            "edi_tenant_b" => Ok(Tenant::B),
            _ => Err(P4Error::UnknownAgreement),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct As2InboundRequest<'a> {
    pub agreement_id: &'a str,
    pub as2_from: &'a str,
    pub as2_to: &'a str,
    pub message_id: &'a str,
    pub cert_sha256: &'a str,
    pub claimed_mic_sha256: &'a str,
    /// Optional unauthenticated header/query hint; must be ignored in favor of agreement resolution.
    pub unauthenticated_tenant_hint: Option<&'a str>,
    pub raw_wire_bytes: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MdnDisposition {
    Processed,
    ErrorAuthenticationFailed,
    ErrorIntegrityCheckFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct As2Mdn {
    pub as2_from: String,
    pub as2_to: String,
    pub original_message_id: String,
    pub computed_mic_sha256: String,
    pub disposition: MdnDisposition,
    pub durable_receipt_committed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAs2Envelope {
    pub tenant: Tenant,
    pub agreement_id: String,
    pub message_id: String,
    pub wire_sha256: String,
    pub order: Order,
}

/// Computes the exact SHA-256 Message Integrity Check (MIC) over the unmodified wire bytes.
pub fn compute_mic_sha256(raw_wire_bytes: &[u8]) -> String {
    let digest = Sha256::digest(raw_wire_bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Verifies the AS2 envelope against the partner agreement over exact wire bytes before parsing.
/// Never trusts `unauthenticated_tenant_hint`; resolves `Tenant` solely from the authenticated agreement.
#[allow(
    clippy::result_large_err,
    reason = "AS2 verification returns optional signed MDN disposition alongside P4Error"
)]
pub fn verify_as2_and_parse_edifact(
    agreements: &BTreeMap<String, PartnerAgreement>,
    req: &As2InboundRequest<'_>,
) -> Result<(VerifiedAs2Envelope, As2Mdn), (P4Error, Option<As2Mdn>)> {
    verify_as2_with_parser(agreements, req, parse_edifact_orders)
}

/// Verifies the AS2 envelope against the partner agreement over exact wire bytes and parses an
/// ANSI ASC X12 `850` Purchase Order interchange into a canonical `domain::Order`.
#[allow(
    clippy::result_large_err,
    reason = "AS2 verification returns optional signed MDN disposition alongside P4Error"
)]
pub fn verify_as2_and_parse_x12_850(
    agreements: &BTreeMap<String, PartnerAgreement>,
    req: &As2InboundRequest<'_>,
) -> Result<(VerifiedAs2Envelope, As2Mdn), (P4Error, Option<As2Mdn>)> {
    verify_as2_with_parser(agreements, req, parse_x12_850)
}

/// Verifies the AS2 envelope over exact wire bytes and auto-detects UN/EDIFACT (`UNB+`) or
/// ANSI ASC X12 (`ISA*`) purchase order interchanges, normalizing either into `domain::Order`.
#[allow(
    clippy::result_large_err,
    reason = "AS2 verification returns optional signed MDN disposition alongside P4Error"
)]
pub fn verify_as2_and_parse_order(
    agreements: &BTreeMap<String, PartnerAgreement>,
    req: &As2InboundRequest<'_>,
) -> Result<(VerifiedAs2Envelope, As2Mdn), (P4Error, Option<As2Mdn>)> {
    verify_as2_with_parser(agreements, req, |raw_bytes| {
        let trimmed = raw_bytes
            .iter()
            .copied()
            .skip_while(|b| matches!(b, b' ' | b'\r' | b'\n' | b'\t'))
            .take(4)
            .collect::<Vec<u8>>();
        if trimmed.starts_with(b"ISA*") {
            parse_x12_850(raw_bytes)
        } else {
            parse_edifact_orders(raw_bytes)
        }
    })
}

#[allow(
    clippy::result_large_err,
    reason = "AS2 verification returns optional signed MDN disposition alongside P4Error"
)]
fn verify_as2_with_parser<F>(
    agreements: &BTreeMap<String, PartnerAgreement>,
    req: &As2InboundRequest<'_>,
    parser: F,
) -> Result<(VerifiedAs2Envelope, As2Mdn), (P4Error, Option<As2Mdn>)>
where
    F: FnOnce(&[u8]) -> Result<Order, P4Error>,
{
    if req.raw_wire_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err((P4Error::EnvelopeTooLarge, None));
    }
    let Some(agreement) = agreements.get(req.agreement_id) else {
        return Err((P4Error::UnknownAgreement, None));
    };
    let tenant = agreement.resolved_tenant().map_err(|e| (e, None))?;
    let computed_mic = compute_mic_sha256(req.raw_wire_bytes);

    let auth_ok = req.as2_from == agreement.as2_from
        && req.as2_to == agreement.as2_to
        && bool::from(
            req.cert_sha256
                .as_bytes()
                .ct_eq(agreement.expected_cert_sha256.as_bytes()),
        );
    if !auth_ok {
        return Err((
            P4Error::AuthenticationFailed,
            Some(As2Mdn {
                as2_from: req.as2_to.to_owned(),
                as2_to: req.as2_from.to_owned(),
                original_message_id: req.message_id.to_owned(),
                computed_mic_sha256: computed_mic,
                disposition: MdnDisposition::ErrorAuthenticationFailed,
                durable_receipt_committed: false,
            }),
        ));
    }

    let mic_ok = bool::from(
        computed_mic
            .as_bytes()
            .ct_eq(req.claimed_mic_sha256.as_bytes()),
    );
    if !mic_ok {
        return Err((
            P4Error::MicMismatch,
            Some(As2Mdn {
                as2_from: agreement.as2_to.clone(),
                as2_to: agreement.as2_from.clone(),
                original_message_id: req.message_id.to_owned(),
                computed_mic_sha256: computed_mic,
                disposition: MdnDisposition::ErrorIntegrityCheckFailed,
                durable_receipt_committed: false,
            }),
        ));
    }

    let order = parser(req.raw_wire_bytes).map_err(|e| (e, None))?;
    let mdn = As2Mdn {
        as2_from: agreement.as2_to.clone(),
        as2_to: agreement.as2_from.clone(),
        original_message_id: req.message_id.to_owned(),
        computed_mic_sha256: computed_mic.clone(),
        disposition: MdnDisposition::Processed,
        durable_receipt_committed: true,
    };
    Ok((
        VerifiedAs2Envelope {
            tenant,
            agreement_id: agreement.agreement_id.clone(),
            message_id: req.message_id.to_owned(),
            wire_sha256: computed_mic,
            order,
        },
        mdn,
    ))
}

/// Parses a bounded synthetic EDIFACT ORDERS D.96A interchange into a canonical `domain::Order`.
///
/// Expected segments (separated by `'` with optional ASCII whitespace/newlines between segments):
/// - `UNB+UNOA:3+<sender>+<recipient>+<date>:<time>+<interchange_ref>'`
/// - `UNH+<message_key>+ORDERS:D:96A:UN'`
fn validate_order_for_format(
    order: &Order,
    invalid: fn(&'static str) -> P4Error,
) -> Result<(), P4Error> {
    if !domain::valid_key(&order.message_key) || !domain::valid_key(&order.order_id) {
        return Err(invalid("message_key and order_id must satisfy valid_key"));
    }
    if order.quantity <= 0 {
        return Err(invalid("quantity must be > 0"));
    }
    if order.unit_price_minor < 0 {
        return Err(invalid("unit_price_minor must be >= 0"));
    }
    if order.currency.len() != 3 || !order.currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(invalid("currency must be 3 uppercase ASCII letters"));
    }
    let expected_total = i64::from(order.quantity)
        .checked_mul(order.unit_price_minor)
        .ok_or_else(|| invalid("total overflow"))?;
    if order.total_minor != expected_total {
        return Err(invalid("total_minor != quantity * unit_price_minor"));
    }
    Ok(())
}

/// - `BGM+220+<order_id>+9'`
/// - `CUX+2:<currency>:9'`
/// - `QTY+21:<quantity>'`
/// - `PRI+AAA:<unit_price_minor>'`
/// - `UNT+6+<message_key>'`
/// - `UNZ+1+<interchange_ref>'`
pub fn parse_edifact_orders(raw_bytes: &[u8]) -> Result<Order, P4Error> {
    if raw_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(P4Error::EnvelopeTooLarge);
    }
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| P4Error::InvalidEdifact("non-UTF8 bytes in interchange"))?;
    let trimmed_interchange = text.trim_matches([' ', '\r', '\n', '\t']);
    if trimmed_interchange.is_empty() {
        return Err(P4Error::InvalidEdifact("empty EDIFACT interchange"));
    }
    let Some(without_final_terminator) = trimmed_interchange.strip_suffix('\'') else {
        return Err(P4Error::InvalidEdifact("missing segment terminator"));
    };

    let mut segments = Vec::new();
    for part in without_final_terminator.split('\'') {
        let seg = part.trim_start_matches([' ', '\r', '\n', '\t']);
        if seg.is_empty() {
            return Err(P4Error::InvalidEdifact("empty segment in interchange"));
        }
        if segments.len() >= 32 {
            return Err(P4Error::InvalidEdifact("segment count exceeds limit"));
        }
        segments.push(seg);
    }
    if segments.len() != 8 {
        return Err(P4Error::InvalidEdifact(
            "expected exactly 8 segments in ORDERS interchange",
        ));
    }

    let unb: Vec<&str> = segments[0].split('+').collect();
    if unb.len() != 6
        || unb[0] != "UNB"
        || unb[1] != "UNOA:3"
        || !domain::valid_key(unb[2])
        || !domain::valid_key(unb[3])
        || !domain::valid_key(unb[5])
    {
        return Err(P4Error::InvalidEdifact("invalid UNB header"));
    }
    let Some((unb_date, unb_time)) = unb[4].split_once(':') else {
        return Err(P4Error::InvalidEdifact("invalid UNB timestamp"));
    };
    if unb_date.is_empty()
        || unb_time.is_empty()
        || !unb_date.bytes().all(|b| b.is_ascii_digit())
        || !unb_time.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(P4Error::InvalidEdifact("invalid UNB timestamp digits"));
    }
    let interchange_ref = unb[5];

    let unh: Vec<&str> = segments[1].split('+').collect();
    if unh.len() != 3 || unh[0] != "UNH" || unh[2] != "ORDERS:D:96A:UN" {
        return Err(P4Error::InvalidEdifact("invalid UNH header"));
    }
    let message_key = unh[1];

    let bgm: Vec<&str> = segments[2].split('+').collect();
    if bgm.len() != 4 || bgm[0] != "BGM" || bgm[1] != "220" || bgm[3] != "9" {
        return Err(P4Error::InvalidEdifact("invalid BGM segment"));
    }
    let order_id = bgm[2];

    let cux = segments[3]
        .strip_prefix("CUX+2:")
        .and_then(|s| s.strip_suffix(":9"))
        .ok_or(P4Error::InvalidEdifact("invalid CUX segment"))?;

    let qty_str = segments[4]
        .strip_prefix("QTY+21:")
        .ok_or(P4Error::InvalidEdifact("invalid QTY segment"))?;
    let quantity: i32 = qty_str
        .parse()
        .map_err(|_| P4Error::InvalidEdifact("invalid QTY integer"))?;

    let pri_str = segments[5]
        .strip_prefix("PRI+AAA:")
        .ok_or(P4Error::InvalidEdifact("invalid PRI segment"))?;
    let unit_price_minor: i64 = pri_str
        .parse()
        .map_err(|_| P4Error::InvalidEdifact("invalid PRI integer"))?;

    let unt: Vec<&str> = segments[6].split('+').collect();
    if unt.len() != 3 || unt[0] != "UNT" || unt[1] != "6" || unt[2] != message_key {
        return Err(P4Error::InvalidEdifact("UNT trailer mismatch"));
    }

    let unz: Vec<&str> = segments[7].split('+').collect();
    if unz.len() != 3 || unz[0] != "UNZ" || unz[1] != "1" || unz[2] != interchange_ref {
        return Err(P4Error::InvalidEdifact("UNZ trailer mismatch"));
    }

    let canonical_json = serde_json::json!({
        "message_key": message_key,
        "order_id": order_id,
        "quantity": quantity,
        "unit_price_minor": unit_price_minor,
        "currency": cux,
    });
    let bytes = serde_json::to_vec(&canonical_json).map_err(|_| DomainError::InvalidJson)?;
    Ok(domain::parse_order(&bytes)?)
}

/// Formats a canonical `domain::Order` as a deterministic EDIFACT ORDERS D.96A interchange,
/// padded with trailing spaces after the final segment if requested for exact size testing.
pub fn format_edifact_orders(
    sender: &str,
    recipient: &str,
    interchange_ref: &str,
    order: &Order,
    pad_to_bytes: Option<usize>,
) -> Result<Vec<u8>, P4Error> {
    if !domain::valid_key(sender)
        || !domain::valid_key(recipient)
        || !domain::valid_key(interchange_ref)
    {
        return Err(P4Error::InvalidEdifact(
            "sender, recipient, and interchange_ref must satisfy valid_key",
        ));
    }
    validate_order_for_format(order, P4Error::InvalidEdifact)?;

    let body = format!(
        "UNB+UNOA:3+{sender}+{recipient}+261206:1200+{interchange_ref}'\n\
         UNH+{}+ORDERS:D:96A:UN'\n\
         BGM+220+{}+9'\n\
         CUX+2:{}:9'\n\
         QTY+21:{}'\n\
         PRI+AAA:{}'\n\
         UNT+6+{}'\n\
         UNZ+1+{interchange_ref}'",
        order.message_key,
        order.order_id,
        order.currency,
        order.quantity,
        order.unit_price_minor,
        order.message_key
    );
    let mut bytes = body.into_bytes();
    if let Some(target_len) = pad_to_bytes {
        if target_len > MAX_ENVELOPE_BYTES {
            return Err(P4Error::EnvelopeTooLarge);
        }
        if target_len < bytes.len() {
            return Err(P4Error::InvalidEdifact(
                "pad_to_bytes smaller than encoded payload",
            ));
        }
        bytes.resize(target_len, b' ');
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(P4Error::EnvelopeTooLarge);
    }
    Ok(bytes)
}

/// Parses a bounded ANSI ASC X12 `850` (004010/005010) Purchase Order interchange into a
/// canonical `domain::Order`.
///
/// Expected segments (separated by `~` with optional ASCII whitespace/newlines between segments):
/// - `ISA*00*          *00*          *ZZ*<sender>*ZZ*<recipient>*<date>*<time>*U*00401*<control_number>*0*P*>~`
/// - `GS*PO*<sender>*<recipient>*<date>*<time>*<control_number>*X*004010~`
/// - `ST*850*<message_key>~`
/// - `BEG*00*SA*<order_id>**<date>~`
/// - `CUR*BY*<currency>~`
/// - `PO1*1*<quantity>*EA*<unit_price_minor>~`
/// - `CTT*1~`
/// - `SE*6*<message_key>~`
/// - `GE*1*<control_number>~`
/// - `IEA*1*<control_number>~`
pub fn parse_x12_850(raw_bytes: &[u8]) -> Result<Order, P4Error> {
    if raw_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(P4Error::EnvelopeTooLarge);
    }
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| P4Error::InvalidX12("non-UTF8 bytes in X12 interchange"))?;
    let trimmed_interchange = text.trim_matches([' ', '\r', '\n', '\t']);
    if trimmed_interchange.is_empty() {
        return Err(P4Error::InvalidX12("empty X12 interchange"));
    }
    let Some(without_final_terminator) = trimmed_interchange.strip_suffix('~') else {
        return Err(P4Error::InvalidX12("missing segment terminator"));
    };

    let mut segments = Vec::new();
    for part in without_final_terminator.split('~') {
        let seg = part.trim_start_matches([' ', '\r', '\n', '\t']);
        if seg.is_empty() {
            return Err(P4Error::InvalidX12("empty segment in X12 interchange"));
        }
        if segments.len() >= 32 {
            return Err(P4Error::InvalidX12("segment count exceeds limit"));
        }
        segments.push(seg);
    }
    if segments.len() != 10 {
        return Err(P4Error::InvalidX12(
            "expected exactly 10 segments in X12 850 interchange",
        ));
    }

    let isa: Vec<&str> = segments[0].split('*').collect();
    if isa.len() != 17
        || isa[0] != "ISA"
        || isa[5] != "ZZ"
        || isa[7] != "ZZ"
        || !domain::valid_key(isa[6].trim())
        || !domain::valid_key(isa[8].trim())
        || !domain::valid_key(isa[13])
    {
        return Err(P4Error::InvalidX12("invalid ISA header"));
    }
    let sender = isa[6].trim();
    let recipient = isa[8].trim();
    let control_number = isa[13];

    let gs: Vec<&str> = segments[1].split('*').collect();
    if gs.len() != 9
        || gs[0] != "GS"
        || gs[1] != "PO"
        || gs[2] != sender
        || gs[3] != recipient
        || gs[6] != control_number
    {
        return Err(P4Error::InvalidX12("invalid GS functional group header"));
    }

    let st: Vec<&str> = segments[2].split('*').collect();
    if st.len() != 3 || st[0] != "ST" || st[1] != "850" {
        return Err(P4Error::InvalidX12("invalid ST*850 transaction set header"));
    }
    let message_key = st[2];

    let beg: Vec<&str> = segments[3].split('*').collect();
    if beg.len() != 6
        || beg[0] != "BEG"
        || beg[1] != "00"
        || beg[2] != "SA"
        || !beg[4].is_empty()
        || beg[5].is_empty()
        || !beg[5].bytes().all(|b| b.is_ascii_digit())
    {
        return Err(P4Error::InvalidX12("invalid BEG segment"));
    }
    let order_id = beg[3];

    let cur: Vec<&str> = segments[4].split('*').collect();
    if cur.len() != 3 || cur[0] != "CUR" || cur[1] != "BY" {
        return Err(P4Error::InvalidX12("invalid CUR segment"));
    }
    let currency = cur[2];

    let po1: Vec<&str> = segments[5].split('*').collect();
    if po1.len() != 5 || po1[0] != "PO1" || po1[1] != "1" || po1[3] != "EA" {
        return Err(P4Error::InvalidX12("invalid PO1 baseline item segment"));
    }
    let quantity: i32 = po1[2]
        .parse()
        .map_err(|_| P4Error::InvalidX12("invalid PO1 quantity integer"))?;
    let unit_price_minor: i64 = po1[4]
        .parse()
        .map_err(|_| P4Error::InvalidX12("invalid PO1 unit price minor integer"))?;

    if segments[6] != "CTT*1" {
        return Err(P4Error::InvalidX12(
            "invalid CTT transaction totals segment",
        ));
    }

    let se: Vec<&str> = segments[7].split('*').collect();
    if se.len() != 3 || se[0] != "SE" || se[1] != "6" || se[2] != message_key {
        return Err(P4Error::InvalidX12("SE transaction set trailer mismatch"));
    }

    let ge: Vec<&str> = segments[8].split('*').collect();
    if ge.len() != 3 || ge[0] != "GE" || ge[1] != "1" || ge[2] != control_number {
        return Err(P4Error::InvalidX12("GE functional group trailer mismatch"));
    }

    let iea: Vec<&str> = segments[9].split('*').collect();
    if iea.len() != 3 || iea[0] != "IEA" || iea[1] != "1" || iea[2] != control_number {
        return Err(P4Error::InvalidX12("IEA interchange trailer mismatch"));
    }

    let canonical_json = serde_json::json!({
        "message_key": message_key,
        "order_id": order_id,
        "quantity": quantity,
        "unit_price_minor": unit_price_minor,
        "currency": currency,
    });
    let bytes = serde_json::to_vec(&canonical_json).map_err(|_| DomainError::InvalidJson)?;
    Ok(domain::parse_order(&bytes)?)
}

/// Formats a canonical `domain::Order` as a deterministic ANSI ASC X12 `850` Purchase Order
/// interchange, padded with trailing spaces after the final segment if requested.
pub fn format_x12_850(
    sender: &str,
    recipient: &str,
    control_number: &str,
    order: &Order,
    pad_to_bytes: Option<usize>,
) -> Result<Vec<u8>, P4Error> {
    if !domain::valid_key(sender)
        || !domain::valid_key(recipient)
        || !domain::valid_key(control_number)
    {
        return Err(P4Error::InvalidX12(
            "sender, recipient, and control_number must satisfy valid_key",
        ));
    }
    validate_order_for_format(order, P4Error::InvalidX12)?;

    let body = format!(
        "ISA*00*          *00*          *ZZ*{sender}*ZZ*{recipient}*261206*1200*U*00401*{control_number}*0*P*>~\n\
         GS*PO*{sender}*{recipient}*20261206*1200*{control_number}*X*004010~\n\
         ST*850*{}~\n\
         BEG*00*SA*{}**20261206~\n\
         CUR*BY*{}~\n\
         PO1*1*{}*EA*{}~\n\
         CTT*1~\n\
         SE*6*{}~\n\
         GE*1*{control_number}~\n\
         IEA*1*{control_number}~",
        order.message_key,
        order.order_id,
        order.currency,
        order.quantity,
        order.unit_price_minor,
        order.message_key
    );
    let mut bytes = body.into_bytes();
    if let Some(target_len) = pad_to_bytes {
        if target_len > MAX_ENVELOPE_BYTES {
            return Err(P4Error::EnvelopeTooLarge);
        }
        if target_len < bytes.len() {
            return Err(P4Error::InvalidX12(
                "pad_to_bytes smaller than encoded payload",
            ));
        }
        bytes.resize(target_len, b' ');
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(P4Error::EnvelopeTooLarge);
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryAxisState {
    Queued,
    Sending,
    TransportConfirmed,
    Unknown,
    Retryable,
    DeadLetter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FunctionalAckState {
    Awaiting,
    Accepted,
    RejectedAck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BusinessAckState {
    BusinessPending,
    BusinessAccepted,
    BusinessRejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AckAxis {
    TransportMdn,
    /// UN/EDIFACT `CONTRL` syntax/functional acknowledgment.
    FunctionalContrl,
    /// ANSI ASC X12 `997` (or `999`) functional acknowledgment.
    FunctionalX12_997,
    /// UN/EDIFACT `ORDRSP` order response (business acceptance/rejection).
    BusinessOrdrsp,
    /// ANSI ASC X12 `855` Purchase Order Acknowledgment (business acceptance/rejection).
    BusinessX12_855,
}

/// Tracks the orthogonal state dimensions specified in §4 (`Delivery`, `FunctionalACK`, `BusinessACK`).
/// Ensures MDN receipt, EDIFACT `CONTRL`, and `ORDRSP` business outcomes are recorded independently,
/// out-of-order arrival is supported, and negative functional/business ACKs never trigger transport retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiAxisDeliveryTracker {
    pub tenant: String,
    pub agreement_id: String,
    pub message_key: String,
    pub delivery_id: String,
    pub partner_supports_idempotent_retry: bool,
    pub delivery_state: DeliveryAxisState,
    pub transport_mdn_accepted: Option<bool>,
    pub functional_ack: FunctionalAckState,
    pub business_ack: BusinessAckState,
}

impl MultiAxisDeliveryTracker {
    pub fn new(
        tenant: Tenant,
        agreement_id: impl Into<String>,
        message_key: impl Into<String>,
        delivery_id: impl Into<String>,
        partner_supports_idempotent_retry: bool,
    ) -> Self {
        Self {
            tenant: tenant.role().to_owned(),
            agreement_id: agreement_id.into(),
            message_key: message_key.into(),
            delivery_id: delivery_id.into(),
            partner_supports_idempotent_retry,
            delivery_state: DeliveryAxisState::Sending,
            transport_mdn_accepted: None,
            functional_ack: FunctionalAckState::Awaiting,
            business_ack: BusinessAckState::BusinessPending,
        }
    }

    pub fn mark_transport_uncertain(&mut self) {
        if self.delivery_state == DeliveryAxisState::Sending
            && self.functional_ack == FunctionalAckState::Awaiting
            && self.business_ack == BusinessAckState::BusinessPending
        {
            self.delivery_state = DeliveryAxisState::Unknown;
        }
    }

    pub fn record_ack(&mut self, axis: AckAxis, accepted: bool) -> Result<(), P4Error> {
        match axis {
            AckAxis::TransportMdn => {
                if let Some(existing) = self.transport_mdn_accepted {
                    if existing != accepted {
                        return Err(P4Error::AckConflict);
                    }
                    return Ok(());
                }
                if !accepted
                    && (self.functional_ack != FunctionalAckState::Awaiting
                        || self.business_ack != BusinessAckState::BusinessPending)
                {
                    return Err(P4Error::AckConflict);
                }
                self.transport_mdn_accepted = Some(accepted);
                self.delivery_state = if accepted {
                    DeliveryAxisState::TransportConfirmed
                } else {
                    DeliveryAxisState::Retryable
                };
                Ok(())
            }
            AckAxis::FunctionalContrl | AckAxis::FunctionalX12_997 => {
                let target = if accepted {
                    FunctionalAckState::Accepted
                } else {
                    FunctionalAckState::RejectedAck
                };
                if self.functional_ack != FunctionalAckState::Awaiting
                    && self.functional_ack != target
                {
                    return Err(P4Error::AckConflict);
                }
                self.functional_ack = target;
                // Observing a functional CONTRL or X12 997 proves transport reached the partner even if MDN arrived late.
                if self.delivery_state == DeliveryAxisState::Unknown
                    || self.delivery_state == DeliveryAxisState::Sending
                {
                    self.delivery_state = DeliveryAxisState::TransportConfirmed;
                }
                Ok(())
            }
            AckAxis::BusinessOrdrsp | AckAxis::BusinessX12_855 => {
                let target = if accepted {
                    BusinessAckState::BusinessAccepted
                } else {
                    BusinessAckState::BusinessRejected
                };
                if self.business_ack != BusinessAckState::BusinessPending
                    && self.business_ack != target
                {
                    return Err(P4Error::AckConflict);
                }
                self.business_ack = target;
                if self.delivery_state == DeliveryAxisState::Unknown
                    || self.delivery_state == DeliveryAxisState::Sending
                {
                    self.delivery_state = DeliveryAxisState::TransportConfirmed;
                }
                Ok(())
            }
        }
    }

    /// Attempts to requeue an `Unknown` delivery. Rejects automatic resend unless the partner
    /// contract explicitly guarantees idempotent retry OR an operator supplies explicit authorization.
    /// Never resends once functional or business ACK has already been recorded.
    pub fn request_resend(&mut self, operator_authorized: bool) -> Result<(), P4Error> {
        if self.functional_ack != FunctionalAckState::Awaiting
            || self.business_ack != BusinessAckState::BusinessPending
        {
            return Err(P4Error::UnsafeAutoResend);
        }
        match self.delivery_state {
            DeliveryAxisState::Retryable => {
                self.transport_mdn_accepted = None;
                self.delivery_state = DeliveryAxisState::Queued;
                Ok(())
            }
            DeliveryAxisState::Unknown => {
                if self.partner_supports_idempotent_retry || operator_authorized {
                    self.transport_mdn_accepted = None;
                    self.delivery_state = DeliveryAxisState::Queued;
                    Ok(())
                } else {
                    Err(P4Error::UnsafeAutoResend)
                }
            }
            _ => Err(P4Error::UnsafeAutoResend),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MigrationPhase {
    Active,
    IngressStopped,
    Drained,
    SourceFenced,
    DeltaVerified,
    CutOver,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellRouteEntry {
    pub tenant: String,
    pub active_cell_id: String,
    pub target_cell_id: Option<String>,
    pub routing_epoch: u64,
    pub phase: MigrationPhase,
    pub in_flight_deliveries: usize,
    pub unknown_deliveries_parked: usize,
    pub source_db_write_fenced: bool,
    pub source_egress_fenced: bool,
    pub source_ledger_digest: Option<String>,
}

/// Control-plane multi-cell router and migration coordinator (§2, `R14`, `INV-01..04`).
#[derive(Debug, Clone)]
pub struct CellControlPlane {
    agreements: BTreeMap<String, PartnerAgreement>,
    routes: BTreeMap<String, CellRouteEntry>,
    verified_cache: BTreeMap<String, (String, u64)>,
    control_plane_online: bool,
}

impl CellControlPlane {
    pub fn new(agreements: BTreeMap<String, PartnerAgreement>) -> Self {
        Self {
            agreements,
            routes: BTreeMap::new(),
            verified_cache: BTreeMap::new(),
            control_plane_online: true,
        }
    }

    pub fn set_control_plane_online(&mut self, online: bool) {
        self.control_plane_online = online;
    }

    pub fn register_tenant_cell(
        &mut self,
        tenant: Tenant,
        cell_id: impl Into<String>,
        initial_epoch: u64,
    ) -> Result<(), P4Error> {
        if !self.control_plane_online {
            return Err(P4Error::ControlPlaneUnavailable);
        }
        let tenant_key = tenant.role().to_owned();
        let cell_id = cell_id.into();
        self.verified_cache
            .insert(tenant_key.clone(), (cell_id.clone(), initial_epoch));
        self.routes.insert(
            tenant_key.clone(),
            CellRouteEntry {
                tenant: tenant_key,
                active_cell_id: cell_id,
                target_cell_id: None,
                routing_epoch: initial_epoch,
                phase: MigrationPhase::Active,
                in_flight_deliveries: 0,
                unknown_deliveries_parked: 0,
                source_db_write_fenced: false,
                source_egress_fenced: false,
                source_ledger_digest: None,
            },
        );
        Ok(())
    }

    /// Resolves `(Tenant, cell_id, routing_epoch)` strictly from the authenticated `agreement_id`.
    /// When the control plane is offline, falls back to the verified cache for existing active routes.
    pub fn resolve_route_for_agreement(
        &self,
        agreement_id: &str,
    ) -> Result<(Tenant, String, u64), P4Error> {
        let agreement = self
            .agreements
            .get(agreement_id)
            .ok_or(P4Error::UnknownAgreement)?;
        let tenant = agreement.resolved_tenant()?;
        let tenant_key = tenant.role();
        if self.control_plane_online {
            let entry = self
                .routes
                .get(tenant_key)
                .ok_or(P4Error::UnknownAgreement)?;
            if entry.phase != MigrationPhase::Active && entry.phase != MigrationPhase::CutOver {
                return Err(P4Error::StaleRoutingEpoch);
            }
            Ok((tenant, entry.active_cell_id.clone(), entry.routing_epoch))
        } else {
            let (cell_id, epoch) = self
                .verified_cache
                .get(tenant_key)
                .ok_or(P4Error::ControlPlaneUnavailable)?;
            Ok((tenant, cell_id.clone(), *epoch))
        }
    }

    /// Verifies that a worker/sender operating on `(tenant, cell_id, worker_epoch)` is still authorized.
    pub fn verify_worker_fence(
        &self,
        tenant: Tenant,
        cell_id: &str,
        worker_epoch: u64,
    ) -> Result<(), P4Error> {
        let entry = self
            .routes
            .get(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.active_cell_id != cell_id || entry.routing_epoch != worker_epoch {
            return Err(P4Error::StaleRoutingEpoch);
        }
        if entry.phase != MigrationPhase::Active && entry.phase != MigrationPhase::CutOver {
            return Err(P4Error::StaleRoutingEpoch);
        }
        Ok(())
    }

    pub fn begin_migration(
        &mut self,
        tenant: Tenant,
        target_cell_id: impl Into<String>,
        in_flight_deliveries: usize,
    ) -> Result<(), P4Error> {
        if !self.control_plane_online {
            return Err(P4Error::ControlPlaneUnavailable);
        }
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::Active && entry.phase != MigrationPhase::CutOver {
            return Err(P4Error::InvalidMigrationPhase);
        }
        entry.target_cell_id = Some(target_cell_id.into());
        entry.in_flight_deliveries = in_flight_deliveries;
        entry.source_db_write_fenced = false;
        entry.source_egress_fenced = false;
        entry.source_ledger_digest = None;
        entry.phase = MigrationPhase::IngressStopped;
        self.verified_cache.remove(tenant.role());
        Ok(())
    }

    /// Drains in-flight deliveries: any unconfirmed send is parked as `UNKNOWN` rather than retried.
    pub fn drain_in_flight_to_unknown(&mut self, tenant: Tenant) -> Result<usize, P4Error> {
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::IngressStopped {
            return Err(P4Error::InvalidMigrationPhase);
        }
        let parked = entry.in_flight_deliveries;
        entry.unknown_deliveries_parked += parked;
        entry.in_flight_deliveries = 0;
        entry.phase = MigrationPhase::Drained;
        Ok(parked)
    }

    /// Records confirmation of both the source cell DB write fence and the network/credential egress fence.
    pub fn confirm_source_fences(
        &mut self,
        tenant: Tenant,
        db_write_fenced: bool,
        egress_fenced: bool,
        source_ledger_digest: impl Into<String>,
    ) -> Result<(), P4Error> {
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::Drained {
            return Err(P4Error::InvalidMigrationPhase);
        }
        if entry.in_flight_deliveries > 0 {
            return Err(P4Error::InFlightDeliveriesRemain);
        }
        entry.source_db_write_fenced = db_write_fenced;
        entry.source_egress_fenced = egress_fenced;
        if !entry.source_db_write_fenced || !entry.source_egress_fenced {
            return Err(P4Error::SourceFenceIncomplete);
        }
        entry.source_ledger_digest = Some(source_ledger_digest.into());
        entry.phase = MigrationPhase::SourceFenced;
        Ok(())
    }

    pub fn verify_delta_copy(
        &mut self,
        tenant: Tenant,
        target_ledger_digest: &str,
    ) -> Result<(), P4Error> {
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::SourceFenced {
            return Err(P4Error::InvalidMigrationPhase);
        }
        if entry.source_ledger_digest.as_deref() != Some(target_ledger_digest) {
            return Err(P4Error::DeltaVerificationFailed);
        }
        entry.phase = MigrationPhase::DeltaVerified;
        Ok(())
    }

    pub fn cutover_epoch(&mut self, tenant: Tenant) -> Result<u64, P4Error> {
        if !self.control_plane_online {
            return Err(P4Error::ControlPlaneUnavailable);
        }
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::DeltaVerified {
            return Err(P4Error::InvalidMigrationPhase);
        }
        if !entry.source_db_write_fenced || !entry.source_egress_fenced {
            return Err(P4Error::SourceFenceIncomplete);
        }
        let target = entry
            .target_cell_id
            .take()
            .ok_or(P4Error::InvalidMigrationPhase)?;
        entry.active_cell_id = target.clone();
        entry.routing_epoch += 1;
        entry.phase = MigrationPhase::CutOver;
        self.verified_cache
            .insert(tenant.role().to_owned(), (target, entry.routing_epoch));
        Ok(entry.routing_epoch)
    }

    pub fn route_entry(&self, tenant: Tenant) -> Option<&CellRouteEntry> {
        self.routes.get(tenant.role())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityEvaluation {
    pub required_cells: usize,
    pub effective_cell_capacity_mps: usize,
    pub total_messages: usize,
    pub total_raw_bytes: usize,
    pub ingress_p50_ms: u64,
    pub ingress_p95_ms: u64,
    pub ingress_p99_ms: u64,
    pub processing_p50_ms: u64,
    pub processing_p95_ms: u64,
    pub processing_p99_ms: u64,
    pub max_cell_share_bps: u64,
    pub slo_passed: bool,
}

#[derive(Debug, Clone)]
pub struct CapacitySample {
    pub tenant_id: String,
    pub cell_id: String,
    pub raw_bytes: usize,
    pub ingress_latency_ms: u64,
    pub processing_latency_ms: u64,
}

/// Evaluates P4 cell sizing, tenant/cell skew, and p99 latency SLO gates (§8, `R12`):
/// - `ingress p99 <= 500 ms` for 20 KiB envelopes
/// - `internal processing p99 <= 5,000 ms`
/// - `effective_cell_capacity = floor(validated_cell_capacity_mps * headroom_pct / 100)`
pub fn evaluate_capacity_and_slo(
    peak_rate_mps: usize,
    validated_cell_capacity_mps: usize,
    headroom_pct: usize,
    samples: &[CapacitySample],
) -> CapacityEvaluation {
    let clamped_headroom = headroom_pct.min(100);
    let effective =
        ((validated_cell_capacity_mps as u128 * clamped_headroom as u128) / 100) as usize;
    let required_cells = if effective == 0 {
        0
    } else {
        peak_rate_mps.div_ceil(effective)
    };

    let mut ingress: Vec<u64> = samples.iter().map(|s| s.ingress_latency_ms).collect();
    let mut proc_lat: Vec<u64> = samples.iter().map(|s| s.processing_latency_ms).collect();
    ingress.sort_unstable();
    proc_lat.sort_unstable();

    let total_messages = samples.len();
    let total_raw_bytes = samples.iter().map(|s| s.raw_bytes).sum();

    let mut cell_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for sample in samples {
        *cell_counts.entry(sample.cell_id.as_str()).or_insert(0) += 1;
    }
    let max_cell_count = cell_counts.values().copied().max().unwrap_or(0);
    let max_cell_share_bps = if total_messages == 0 {
        0
    } else {
        ((max_cell_count as u64) * 10_000) / (total_messages as u64)
    };

    let ingress_p50_ms = percentile(&ingress, 50);
    let ingress_p95_ms = percentile(&ingress, 95);
    let ingress_p99_ms = percentile(&ingress, 99);
    let processing_p50_ms = percentile(&proc_lat, 50);
    let processing_p95_ms = percentile(&proc_lat, 95);
    let processing_p99_ms = percentile(&proc_lat, 99);

    let slo_passed = total_messages > 0
        && required_cells > 0
        && ingress_p99_ms <= 500
        && processing_p99_ms <= 5_000;

    CapacityEvaluation {
        required_cells,
        effective_cell_capacity_mps: effective,
        total_messages,
        total_raw_bytes,
        ingress_p50_ms,
        ingress_p95_ms,
        ingress_p99_ms,
        processing_p50_ms,
        processing_p95_ms,
        processing_p99_ms,
        max_cell_share_bps,
        slo_passed,
    }
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() as u128 * pct as u128).div_ceil(100)) as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

/// Per-tenant fair scheduler with per-window quota to prevent noisy-neighbor starvation across cells.
#[derive(Debug, Clone)]
pub struct FairTenantScheduler {
    max_per_tenant_per_window: usize,
    counts: BTreeMap<String, usize>,
    known_digests: BTreeSet<String>,
}

impl FairTenantScheduler {
    pub fn new(max_per_tenant_per_window: usize) -> Self {
        Self {
            max_per_tenant_per_window,
            counts: BTreeMap::new(),
            known_digests: BTreeSet::new(),
        }
    }

    pub fn admit(&mut self, tenant_id: &str, raw_wire_bytes: &[u8]) -> Result<String, P4Error> {
        if raw_wire_bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(P4Error::EnvelopeTooLarge);
        }
        let count = self.counts.entry(tenant_id.to_owned()).or_insert(0);
        if *count >= self.max_per_tenant_per_window {
            return Err(P4Error::RateLimited);
        }
        *count += 1;
        let digest = raw::digest(raw_wire_bytes);
        self.known_digests.insert(digest.clone());
        Ok(digest)
    }

    pub fn reset_window(&mut self) {
        self.counts.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_agreements() -> BTreeMap<String, PartnerAgreement> {
        let mut map = BTreeMap::new();
        map.insert(
            "order-v1".to_owned(),
            PartnerAgreement {
                agreement_id: "order-v1".to_owned(),
                tenant: "edi_tenant_a".to_owned(),
                as2_from: "PARTNER_A".to_owned(),
                as2_to: "HORIZON_EDI".to_owned(),
                expected_cert_sha256: "cert-fp-tenant-a-001".to_owned(),
                partner_supports_idempotent_retry: false,
            },
        );
        map.insert(
            "order-v1-b".to_owned(),
            PartnerAgreement {
                agreement_id: "order-v1-b".to_owned(),
                tenant: "edi_tenant_b".to_owned(),
                as2_from: "PARTNER_B".to_owned(),
                as2_to: "HORIZON_EDI".to_owned(),
                expected_cert_sha256: "cert-fp-tenant-b-002".to_owned(),
                partner_supports_idempotent_retry: true,
            },
        );
        map
    }

    #[test]
    fn verifies_as2_exact_wire_bytes_mic_and_ignores_unauthenticated_tenant_hint() {
        let agreements = sample_agreements();
        let expected_order = Order {
            message_key: "MSG_A_001".to_owned(),
            order_id: "ORD_A_100".to_owned(),
            quantity: 12,
            unit_price_minor: 2_500,
            total_minor: 30_000,
            currency: "JPY".to_owned(),
        };
        let wire_bytes = format_edifact_orders(
            "PARTNER_A",
            "HORIZON_EDI",
            "IC_REF_01",
            &expected_order,
            Some(MAX_ENVELOPE_BYTES),
        )
        .unwrap();
        assert_eq!(wire_bytes.len(), MAX_ENVELOPE_BYTES);
        let mic = compute_mic_sha256(&wire_bytes);

        let req = As2InboundRequest {
            agreement_id: "order-v1",
            as2_from: "PARTNER_A",
            as2_to: "HORIZON_EDI",
            message_id: "<as2-msg-001@partner-a.example>",
            cert_sha256: "cert-fp-tenant-a-001",
            claimed_mic_sha256: &mic,
            // Malicious or misconfigured hint trying to route into tenant B:
            unauthenticated_tenant_hint: Some("edi_tenant_b"),
            raw_wire_bytes: &wire_bytes,
        };
        let (verified, mdn) = verify_as2_and_parse_edifact(&agreements, &req).unwrap();
        assert_eq!(verified.tenant, Tenant::A);
        assert_eq!(verified.order, expected_order);
        assert_eq!(mdn.disposition, MdnDisposition::Processed);
        assert!(mdn.durable_receipt_committed);
        assert_eq!(mdn.computed_mic_sha256, mic);

        // Mutating even a single trailing whitespace byte on the wire must fail MIC verification
        // and emit a negative MDN with `durable_receipt_committed == false`.
        let mut tampered = wire_bytes.clone();
        tampered.pop();
        let bad_req = As2InboundRequest {
            raw_wire_bytes: &tampered,
            ..req
        };
        let (err, neg_mdn) = verify_as2_and_parse_edifact(&agreements, &bad_req).unwrap_err();
        assert_eq!(err, P4Error::MicMismatch);
        let neg_mdn = neg_mdn.unwrap();
        assert_eq!(
            neg_mdn.disposition,
            MdnDisposition::ErrorIntegrityCheckFailed
        );
        assert!(!neg_mdn.durable_receipt_committed);
    }

    #[test]
    fn tracks_four_separate_ack_dimensions_and_blocks_unsafe_auto_resend() {
        let mut tracker = MultiAxisDeliveryTracker::new(
            Tenant::A,
            "order-v1",
            "MSG_A_001",
            "11111111-2222-4333-8444-555555555555",
            false,
        );
        tracker.mark_transport_uncertain();
        assert_eq!(tracker.delivery_state, DeliveryAxisState::Unknown);
        // Non-idempotent partner must not be auto-resent without operator authorization:
        assert_eq!(
            tracker.request_resend(false),
            Err(P4Error::UnsafeAutoResend)
        );

        // Out-of-order functional CONTRL arrives before AS2 MDN and proves transport succeeded:
        tracker.record_ack(AckAxis::FunctionalContrl, true).unwrap();
        assert_eq!(
            tracker.delivery_state,
            DeliveryAxisState::TransportConfirmed
        );
        assert_eq!(tracker.functional_ack, FunctionalAckState::Accepted);

        // Business ORDRSP rejects the order on business grounds (e.g., out of stock),
        // while Transport MDN arrives confirming wire receipt:
        tracker.record_ack(AckAxis::BusinessOrdrsp, false).unwrap();
        tracker.record_ack(AckAxis::TransportMdn, true).unwrap();
        assert_eq!(tracker.business_ack, BusinessAckState::BusinessRejected);
        assert_eq!(tracker.transport_mdn_accepted, Some(true));

        // Duplicate identical ACK is idempotent; contradictory ACK on the same axis fails:
        tracker.record_ack(AckAxis::BusinessOrdrsp, false).unwrap();
        assert_eq!(
            tracker.record_ack(AckAxis::BusinessOrdrsp, true),
            Err(P4Error::AckConflict)
        );
        // Negative business ACK must never be resent even with operator flag:
        assert_eq!(tracker.request_resend(true), Err(P4Error::UnsafeAutoResend));
    }

    #[test]
    fn enforces_cell_migration_drain_dual_fences_delta_verify_and_epoch_cutover() {
        let agreements = sample_agreements();
        let mut cp = CellControlPlane::new(agreements);
        cp.register_tenant_cell(Tenant::A, "cell-je-01", 1).unwrap();
        cp.register_tenant_cell(Tenant::B, "cell-je-02", 1).unwrap();

        let (tenant, cell, epoch) = cp.resolve_route_for_agreement("order-v1").unwrap();
        assert_eq!((tenant, cell.as_str(), epoch), (Tenant::A, "cell-je-01", 1));

        // Control plane outage uses verified cache for existing routes but blocks new migrations:
        cp.set_control_plane_online(false);
        assert_eq!(
            cp.resolve_route_for_agreement("order-v1").unwrap(),
            (Tenant::A, "cell-je-01".to_owned(), 1)
        );
        assert_eq!(
            cp.begin_migration(Tenant::A, "cell-je-03", 2),
            Err(P4Error::ControlPlaneUnavailable)
        );
        cp.set_control_plane_online(true);

        // Start migration with 2 in-flight deliveries:
        cp.begin_migration(Tenant::A, "cell-je-03", 2).unwrap();
        assert_eq!(
            cp.verify_worker_fence(Tenant::A, "cell-je-01", 1),
            Err(P4Error::StaleRoutingEpoch)
        );
        // Cannot fence before draining in-flight deliveries:
        assert_eq!(
            cp.confirm_source_fences(Tenant::A, true, true, "digest-v1"),
            Err(P4Error::InvalidMigrationPhase)
        );
        let parked = cp.drain_in_flight_to_unknown(Tenant::A).unwrap();
        assert_eq!(parked, 2);

        // DB write fence alone without egress fence is rejected (§2 R14):
        assert_eq!(
            cp.confirm_source_fences(Tenant::A, true, false, "digest-v1"),
            Err(P4Error::SourceFenceIncomplete)
        );
        cp.confirm_source_fences(Tenant::A, true, true, "digest-v1")
            .unwrap();

        // Delta mismatch blocks cutover:
        assert_eq!(
            cp.verify_delta_copy(Tenant::A, "wrong-digest"),
            Err(P4Error::DeltaVerificationFailed)
        );
        cp.verify_delta_copy(Tenant::A, "digest-v1").unwrap();

        let new_epoch = cp.cutover_epoch(Tenant::A).unwrap();
        assert_eq!(new_epoch, 2);
        assert_eq!(
            cp.resolve_route_for_agreement("order-v1").unwrap(),
            (Tenant::A, "cell-je-03".to_owned(), 2)
        );
        // Old cell and old epoch remain strictly denied:
        assert_eq!(
            cp.verify_worker_fence(Tenant::A, "cell-je-01", 1),
            Err(P4Error::StaleRoutingEpoch)
        );
        assert_eq!(
            cp.verify_worker_fence(Tenant::A, "cell-je-03", 1),
            Err(P4Error::StaleRoutingEpoch)
        );
        cp.verify_worker_fence(Tenant::A, "cell-je-03", 2).unwrap();
    }

    #[test]
    fn evaluates_20kib_capacity_sizing_fair_scheduling_and_latency_slo() {
        let mut scheduler = FairTenantScheduler::new(100);
        let mut samples = Vec::with_capacity(200);
        for i in 0..200 {
            let tenant = if i < 100 {
                "edi_tenant_a"
            } else {
                "edi_tenant_b"
            };
            let cell = if i < 100 { "cell-01" } else { "cell-02" };
            let order = Order {
                message_key: format!("MSG_{i:04}"),
                order_id: format!("ORD_{i:04}"),
                quantity: 5,
                unit_price_minor: 1_000,
                total_minor: 5_000,
                currency: "JPY".to_owned(),
            };
            let wire = format_edifact_orders(
                "PARTNER_A",
                "HORIZON_EDI",
                "IC_01",
                &order,
                Some(MAX_ENVELOPE_BYTES),
            )
            .unwrap();
            scheduler.admit(tenant, &wire).unwrap();
            samples.push(CapacitySample {
                tenant_id: tenant.to_owned(),
                cell_id: cell.to_owned(),
                raw_bytes: wire.len(),
                ingress_latency_ms: 120 + (i as u64 % 300),
                processing_latency_ms: 800 + (i as u64 * 15),
            });
        }
        // 101st message in the same window for tenant A is throttled by fair scheduler:
        assert_eq!(
            scheduler.admit("edi_tenant_a", b"{}"),
            Err(P4Error::RateLimited)
        );

        // §8 arithmetic sizing: 2,000 msg/s peak, 400 msg/s validated cell capacity, 60% headroom -> 240 msg/s effective -> 9 cells.
        let eval = evaluate_capacity_and_slo(2_000, 400, 60, &samples);
        assert_eq!(eval.effective_cell_capacity_mps, 240);
        assert_eq!(eval.required_cells, 9);
        assert_eq!(eval.total_messages, 200);
        assert_eq!(eval.total_raw_bytes, 200 * MAX_ENVELOPE_BYTES);
        assert!(eval.ingress_p99_ms <= 500);
        assert!(eval.processing_p99_ms <= 5_000);
        assert_eq!(eval.max_cell_share_bps, 5_000);
        assert!(eval.slo_passed);
    }

    #[test]
    fn verifies_as2_and_ansi_x12_850_with_997_and_855_ack_axes() {
        let agreements = sample_agreements();
        let expected_order = Order {
            message_key: "MSG_US_850_01".to_owned(),
            order_id: "PO_US_9001".to_owned(),
            quantity: 25,
            unit_price_minor: 4_995,
            total_minor: 124_875,
            currency: "USD".to_owned(),
        };
        let wire_bytes = format_x12_850(
            "PARTNER_A",
            "HORIZON_EDI",
            "000000901",
            &expected_order,
            Some(MAX_ENVELOPE_BYTES),
        )
        .unwrap();
        assert_eq!(wire_bytes.len(), MAX_ENVELOPE_BYTES);
        let mic = compute_mic_sha256(&wire_bytes);

        let req = As2InboundRequest {
            agreement_id: "order-v1",
            as2_from: "PARTNER_A",
            as2_to: "HORIZON_EDI",
            message_id: "<as2-x12-850@partner-a.example>",
            cert_sha256: "cert-fp-tenant-a-001",
            claimed_mic_sha256: &mic,
            unauthenticated_tenant_hint: Some("edi_tenant_b"),
            raw_wire_bytes: &wire_bytes,
        };
        let (verified, mdn) = verify_as2_and_parse_order(&agreements, &req).unwrap();
        assert_eq!(verified.tenant, Tenant::A);
        assert_eq!(verified.order, expected_order);
        assert_eq!(mdn.disposition, MdnDisposition::Processed);
        assert!(mdn.durable_receipt_committed);

        // Verify X12 997 functional ACK and X12 855 business ACK state machine parity
        let mut tracker = MultiAxisDeliveryTracker::new(
            Tenant::A,
            "order-v1",
            "MSG_US_850_01",
            "22222222-3333-4444-8555-666666666666",
            false,
        );
        tracker.mark_transport_uncertain();
        tracker
            .record_ack(AckAxis::FunctionalX12_997, true)
            .unwrap();
        assert_eq!(
            tracker.delivery_state,
            DeliveryAxisState::TransportConfirmed
        );
        assert_eq!(tracker.functional_ack, FunctionalAckState::Accepted);

        tracker.record_ack(AckAxis::BusinessX12_855, true).unwrap();
        assert_eq!(tracker.business_ack, BusinessAckState::BusinessAccepted);
        assert_eq!(
            tracker.record_ack(AckAxis::BusinessX12_855, false),
            Err(P4Error::AckConflict)
        );
    }
}
