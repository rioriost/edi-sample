use super::{LEASE, Lab, envelope, run_lean};
use edi_local::{
    Acknowledgment, Claim, Delivery, Error, Event, Receipt, Session, Tenant, Transport,
};
use postgres::{Client, error::SqlState};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

const TENANTS: [Tenant; 2] = [Tenant::A, Tenant::B];
const TENANT_TAGS: [char; 2] = ['a', 'b'];
const MESSAGE_TAGS: [char; 2] = ['x', 'y'];

#[derive(Clone, Copy)]
enum Action {
    Receive(i32),
    Claim,
    Expire,
    Apply(usize),
    Foreign(usize),
    Abort(usize),
    Offer,
    Publish,
    Consume(usize),
    Start,
    Finish(Transport),
    Interrupt,
    Ack(usize, Acknowledgment, bool),
}

struct Step {
    tenant: usize,
    message: usize,
    action: Action,
}

impl Step {
    fn oracle_arg(&self) -> String {
        let (action, arg) = match self.action {
            Action::Receive(tag) => ("receive", format!(":{tag}")),
            Action::Claim => ("claim", String::new()),
            Action::Expire => ("expire", String::new()),
            Action::Apply(fence) => ("apply", format!(":{fence}")),
            Action::Foreign(fence) => ("foreign", format!(":{fence}")),
            Action::Abort(fence) => ("abort", format!(":{fence}")),
            Action::Offer => ("offer", String::new()),
            Action::Publish => ("publish", String::new()),
            Action::Consume(source) => ("consume", format!(":{}", TENANT_TAGS[source])),
            Action::Start => ("start", String::new()),
            Action::Finish(Transport::Confirmed) => ("finish", ":confirmed".into()),
            Action::Finish(Transport::Uncertain) => ("finish", ":uncertain".into()),
            Action::Interrupt => ("interrupt", String::new()),
            Action::Ack(owner, kind, accepted) => {
                let kind = match kind {
                    Acknowledgment::Business => "business",
                    Acknowledgment::Functional => "functional",
                };
                (
                    "ack",
                    format!(":{}:{kind}:{}", TENANT_TAGS[owner], u8::from(accepted)),
                )
            }
        };
        format!(
            "{action}:{}:{}{arg}",
            TENANT_TAGS[self.tenant], MESSAGE_TAGS[self.message]
        )
    }
}

fn ledger_scenario(tenant: usize, first: usize) -> Vec<Step> {
    use Action::*;
    let step = |tenant, message, action| Step {
        tenant,
        message,
        action,
    };
    let primary = |message, action| step(tenant, message, action);
    let peer = |message, action| step(1 - tenant, message, action);
    let second = 1 - first;
    vec![
        primary(first, Claim),
        primary(first, Expire),
        primary(first, Receive(2)),
        primary(first, Receive(2)),
        primary(first, Receive(1)),
        primary(first, Receive(1)),
        peer(first, Receive(1)),
        primary(first, Claim),
        primary(first, Claim),
        peer(first, Claim),
        primary(first, Foreign(1)),
        primary(first, Expire),
        primary(first, Expire),
        primary(first, Apply(1)),
        primary(first, Claim),
        primary(first, Apply(1)),
        primary(first, Abort(2)),
        primary(second, Receive(1)),
        primary(second, Claim),
        peer(second, Receive(2)),
        peer(second, Claim),
        primary(first, Apply(2)),
        primary(first, Apply(2)),
        primary(first, Claim),
        primary(second, Apply(1)),
        primary(second, Apply(1)),
        peer(second, Apply(1)),
        peer(first, Apply(1)),
        peer(first, Receive(2)),
    ]
}

fn delivery_scenario(tenant: usize, message: usize) -> Vec<Step> {
    use Acknowledgment::{Business, Functional};
    use Action::*;
    use Transport::{Confirmed, Uncertain};
    let other = 1 - tenant;
    let primary = |action| Step {
        tenant,
        message,
        action,
    };
    let peer = |action| Step {
        tenant: other,
        message,
        action,
    };
    let sibling = |action| Step {
        tenant,
        message: 1 - message,
        action,
    };
    let mut steps = vec![
        primary(Offer),
        primary(Start),
        primary(Ack(tenant, Business, true)),
        primary(Receive(1)),
        peer(Receive(2)),
        primary(Claim),
        peer(Claim),
        primary(Offer),
        primary(Apply(1)),
        peer(Apply(1)),
        primary(Offer),
        primary(Offer),
        peer(Offer),
        primary(Start),
        primary(Consume(other)),
        primary(Consume(tenant)),
        primary(Consume(tenant)),
        primary(Publish),
        primary(Publish),
        primary(Offer),
        peer(Publish),
        peer(Consume(other)),
        primary(Ack(tenant, Business, true)),
        primary(Start),
        primary(Start),
        peer(Start),
        primary(Ack(other, Functional, true)),
        peer(Ack(tenant, Business, false)),
        primary(Ack(tenant, Business, false)),
        peer(Ack(other, Business, true)),
        peer(Finish(Confirmed)),
        peer(Ack(other, Functional, false)),
    ];
    if message == 0 {
        steps.extend([primary(Interrupt), primary(Finish(Confirmed))]);
    } else {
        steps.push(primary(Finish(Uncertain)));
    }
    steps.extend([
        primary(Interrupt),
        primary(Consume(tenant)),
        primary(Start),
        primary(Ack(tenant, Business, false)),
        primary(Ack(tenant, Business, true)),
        primary(Ack(tenant, Functional, true)),
        primary(Ack(tenant, Functional, false)),
        peer(Consume(other)),
        peer(Start),
        peer(Interrupt),
        peer(Ack(other, Functional, false)),
        peer(Ack(other, Functional, true)),
        sibling(Receive(2)),
        sibling(Claim),
        sibling(Apply(1)),
        sibling(Offer),
        sibling(Start),
    ]);
    steps
}

#[derive(Default)]
struct Handles {
    event: Option<Event>,
    attempt: Option<Delivery>,
    delivery_id: Option<String>,
}

struct Trace<'a> {
    lab: &'a Lab,
    admin: Client,
    sessions: [Session; 2],
    claims: [[Vec<Claim>; 2]; 2],
    handles: [[Handles; 2]; 2],
    keys: [String; 2],
    order: String,
}

impl<'a> Trace<'a> {
    fn new(lab: &'a Lab, name: &str, index: usize) -> Self {
        let order = format!("{name}-trace-{index}");
        Self {
            lab,
            admin: lab.db("edi_bootstrap"),
            sessions: TENANTS.map(|tenant| lab.runtime(tenant)),
            claims: Default::default(),
            handles: Default::default(),
            keys: MESSAGE_TAGS.map(|message| format!("{order}-{message}")),
            order,
        }
    }

    fn perform(&mut self, step: &Step) -> &'static str {
        let tenant = step.tenant;
        let message = step.message;
        let key = &self.keys[message];
        let session = &mut self.sessions[tenant];
        match step.action {
            Action::Receive(tag) => {
                let bytes = envelope(key, &self.order, tag);
                match session.receive(self.lab.raw.path(), &bytes).unwrap() {
                    Receipt::Stored => "stored",
                    Receipt::Duplicate => "duplicate",
                    Receipt::Quarantined => "quarantined",
                }
            }
            Action::Claim => {
                if let Some(claim) = session.claim(key, LEASE).unwrap() {
                    self.claims[tenant][message].push(claim);
                    "claimed"
                } else {
                    "no-claim"
                }
            }
            Action::Expire => match self
                .admin
                .execute(
                    "UPDATE edi.inbox SET lease_until=clock_timestamp()-interval '1 second'
                     WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2
                       AND state='leased' AND lease_until > clock_timestamp()",
                    &[&TENANTS[tenant].role(), key],
                )
                .unwrap()
            {
                1 => "expired",
                0 => "no-expiry",
                count => panic!("expired {count} inbox rows"),
            },
            Action::Apply(fence) | Action::Foreign(fence) | Action::Abort(fence) => {
                let owner = if matches!(step.action, Action::Foreign(_)) {
                    1 - tenant
                } else {
                    tenant
                };
                let abort = matches!(step.action, Action::Abort(_));
                let claim = &self.claims[owner][message][fence - 1];
                if abort {
                    // Fail the audit insert after order, effect and outbox writes.
                    self.admin
                        .batch_execute(
                            "ALTER TABLE edi.audit ADD CONSTRAINT trace_abort
                             CHECK (event <> 'applied') NOT VALID",
                        )
                        .unwrap();
                }
                let result = session.apply(self.lab.raw.path(), claim);
                if abort {
                    self.admin
                        .batch_execute("ALTER TABLE edi.audit DROP CONSTRAINT trace_abort")
                        .unwrap();
                }
                match result {
                    Ok(true) => "applied",
                    Ok(false) => "rejected",
                    Err(Error::StaleClaim) => "stale",
                    Err(Error::WrongTenant) => "wrong-tenant",
                    Err(Error::Database(e))
                        if abort
                            && e.code() == Some(&SqlState::CHECK_VIOLATION)
                            && e.as_db_error().and_then(|e| e.constraint())
                                == Some("trace_abort") =>
                    {
                        "aborted"
                    }
                    Err(error) => panic!("unexpected apply error: {error:?}"),
                }
            }
            Action::Offer => match session.event_to_publish(key).unwrap() {
                Some(event) => {
                    let handle = &mut self.handles[tenant][message].event;
                    if let Some(previous) = handle {
                        assert_eq!(&event, previous);
                    }
                    *handle = Some(event);
                    "offered"
                }
                None => "no-event",
            },
            Action::Publish => {
                session
                    .mark_published(self.handles[tenant][message].event.as_ref().unwrap())
                    .unwrap();
                "published"
            }
            Action::Consume(source) => {
                let event = self.handles[source][message].event.as_ref().unwrap();
                match session.consume(event) {
                    Ok(true) => "consumed",
                    Ok(false) => "duplicate-event",
                    Err(Error::WrongTenant) => "wrong-tenant",
                    Err(error) => panic!("unexpected consume error: {error:?}"),
                }
            }
            Action::Start => match session.start_delivery(key).unwrap() {
                Some(attempt) => {
                    let handle = &mut self.handles[tenant][message];
                    let outbox = self
                        .admin
                        .query_one(
                            "SELECT payload FROM edi.outbox
                             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
                            &[&TENANTS[tenant].role(), key],
                        )
                        .unwrap();
                    assert_eq!(attempt.payload(), outbox.get::<_, &[u8]>(0));
                    let payload: serde_json::Value =
                        serde_json::from_slice(attempt.payload()).unwrap();
                    assert_eq!(payload["message_key"], key.as_str());
                    assert_eq!(payload["order_id"], self.order.as_str());
                    assert!(
                        handle.delivery_id.is_none(),
                        "second authorized send for {key}"
                    );
                    handle.delivery_id = Some(attempt.delivery_id().to_owned());
                    handle.attempt = Some(attempt);
                    "started"
                }
                None => "no-attempt",
            },
            Action::Finish(outcome) => {
                let attempt = self.handles[tenant][message].attempt.take().unwrap();
                match (session.finish_delivery(attempt, outcome), outcome) {
                    (Ok(()), Transport::Confirmed) => "transport-confirmed",
                    (Ok(()), Transport::Uncertain) => "transport-unknown",
                    (Err(Error::DeliveryState), _) => "delivery-state",
                    (Err(error), _) => panic!("unexpected transport error: {error:?}"),
                }
            }
            Action::Interrupt => {
                // Reconciliation does not reuse the sender's connection.
                let mut restarted = self.lab.runtime(TENANTS[tenant]);
                let interrupted = restarted.mark_interrupted(key).unwrap();
                self.sessions[tenant] = restarted;
                if interrupted {
                    "interrupted"
                } else {
                    "no-interruption"
                }
            }
            Action::Ack(owner, kind, accepted) => {
                let id = self.handles[owner][message]
                    .delivery_id
                    .as_deref()
                    .unwrap_or("00000000-0000-0000-0000-000000000000");
                match session.record_ack(id, kind, accepted) {
                    Ok(()) => "acknowledged",
                    Err(Error::UnknownDelivery) => "unknown-delivery",
                    Err(Error::AckConflict) => "ack-conflict",
                    Err(error) => panic!("unexpected acknowledgment error: {error:?}"),
                }
            }
        }
    }

    fn snapshot(&mut self, action_result: &str) -> String {
        let mut line = action_result.to_owned();
        for (tenant_index, tenant) in TENANTS.into_iter().enumerate() {
            for (message, key) in self.keys.iter().enumerate() {
                let row = self
                    .admin
                    .query_one(
                        "WITH scope AS (
                            SELECT $1::text AS tenant_id, 'order-v1'::text AS agreement_id, $2::text AS message_key
                         )
                         SELECT COALESCE(i.state, 'missing'), COALESCE(i.fence, 0),
                                COALESCE(i.lease_until <= clock_timestamp(), false), i.raw_hash,
                                (SELECT count(*) FROM edi.dedup_conflict JOIN scope USING (tenant_id, agreement_id, message_key)),
                                (SELECT count(*) FROM edi.orders JOIN scope USING (tenant_id, agreement_id, message_key)),
                                (SELECT count(*) FROM edi.effect_ledger JOIN scope USING (tenant_id, agreement_id, message_key)),
                                (SELECT count(*) FROM edi.outbox JOIN scope USING (tenant_id, agreement_id, message_key)),
                                (SELECT count(*) FROM edi.audit JOIN scope USING (tenant_id, agreement_id, message_key) WHERE event='received'),
                                (SELECT count(*) FROM edi.audit JOIN scope USING (tenant_id, agreement_id, message_key) WHERE event='applied'),
                                (SELECT count(*) FROM edi.audit JOIN scope USING (tenant_id, agreement_id, message_key) WHERE event='rejected'),
                                (SELECT published FROM edi.outbox JOIN scope USING (tenant_id, agreement_id, message_key)),
                                (SELECT count(*) FROM edi.consumer_ledger JOIN scope USING (tenant_id, agreement_id, message_key)),
                                (SELECT state FROM edi.delivery JOIN scope USING (tenant_id, agreement_id, message_key)),
                                (SELECT delivery_id::text FROM edi.delivery_attempt JOIN scope USING (tenant_id, agreement_id, message_key)),
                                (SELECT accepted FROM edi.ack JOIN scope USING (tenant_id, agreement_id, message_key) WHERE kind='transport'),
                                (SELECT accepted FROM edi.ack JOIN scope USING (tenant_id, agreement_id, message_key) WHERE kind='functional'),
                                (SELECT accepted FROM edi.ack JOIN scope USING (tenant_id, agreement_id, message_key) WHERE kind='business')
                         FROM scope LEFT JOIN edi.inbox i USING (tenant_id, agreement_id, message_key)",
                        &[&tenant.role(), key],
                    )
                    .unwrap();
                let tag = match row.get::<_, Option<&str>>(3) {
                    None => 0,
                    Some(hash) => (1..=2)
                        .find(|tag| {
                            format!("{:x}", Sha256::digest(envelope(key, &self.order, *tag)))
                                == hash
                        })
                        .expect("unexpected persisted raw hash"),
                };
                write!(
                    line,
                    "|{},{},{},{tag}",
                    row.get::<_, &str>(0),
                    row.get::<_, i64>(1),
                    u8::from(row.get::<_, bool>(2))
                )
                .unwrap();
                for column in 4..11 {
                    write!(line, ",{}", row.get::<_, i64>(column)).unwrap();
                }
                let delivery_id: Option<&str> = row.get(14);
                assert_eq!(
                    delivery_id,
                    self.handles[tenant_index][message].delivery_id.as_deref(),
                    "persisted attempt ID for {tenant:?}/{key}"
                );
                write!(
                    line,
                    ",{},{},{},{}",
                    u8::from(row.get::<_, Option<bool>>(11).unwrap_or(false)),
                    row.get::<_, i64>(12),
                    row.get::<_, Option<&str>>(13).unwrap_or("none"),
                    u8::from(delivery_id.is_some())
                )
                .unwrap();
                for column in 15..18 {
                    let ack = match row.get::<_, Option<bool>>(column) {
                        None => "none",
                        Some(true) => "accepted",
                        Some(false) => "rejected",
                    };
                    write!(line, ",{ack}").unwrap();
                }
            }
        }
        line
    }
}

fn run_traces(name: &str, scenario: fn(usize, usize) -> Vec<Step>) {
    let lab = Lab::new();
    let mut matched = 0;
    for (index, (tenant, first)) in [(0, 0), (0, 1), (1, 0), (1, 1)].into_iter().enumerate() {
        let steps = scenario(tenant, first);
        let output = run_lean(
            "spec/lean/LocalLedger.lean",
            steps.iter().map(Step::oracle_arg),
        );
        assert_eq!(output.lines().count(), steps.len(), "trace {index} length");
        let mut trace = Trace::new(&lab, name, index);
        for (offset, (step, expected)) in steps.iter().zip(output.lines()).enumerate() {
            let result = trace.perform(step);
            assert_eq!(
                trace.snapshot(result),
                expected,
                "trace {index}, step {} ({})",
                offset + 1,
                step.oracle_arg()
            );
            matched += 1;
        }
    }
    println!("Lean/Rust/SQL: {matched} matched {name} transitions across four traces.");
}

#[test]
#[ignore = "requires Lean 4.19.0 and the disposable PostgreSQL 17 lab"]
fn lean_ledger_trace_matches_postgres() {
    run_traces("ledger", ledger_scenario);
}

#[test]
#[ignore = "requires Lean 4.19.0 and the disposable PostgreSQL 17 lab"]
fn lean_delivery_trace_matches_postgres() {
    run_traces("delivery", delivery_scenario);
}
