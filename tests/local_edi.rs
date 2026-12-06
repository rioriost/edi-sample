use edi_local::{Acknowledgment, Error, Receipt, Session, Tenant, Transport};
use postgres::{Client, Config, NoTls, error::SqlState};
use serde_json::{Value, json};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::{fs, thread, time::Duration};
use tempfile::TempDir;

#[path = "local_edi/cloud_boundaries.rs"]
mod cloud_boundaries;
#[cfg(feature = "partner-https")]
#[path = "local_edi/durable_routing.rs"]
mod durable_routing;
#[path = "local_edi/https.rs"]
mod https;
#[path = "local_edi/ledger_trace.rs"]
mod ledger_trace;
#[path = "local_edi/recovery.rs"]
mod recovery;
#[cfg(feature = "service-bus")]
#[path = "local_edi/service_bus.rs"]
mod service_bus;

const LEASE: Duration = Duration::from_secs(30);

struct Lab {
    socket: PathBuf,
    raw: TempDir,
}

impl Lab {
    fn new() -> Self {
        let socket = PathBuf::from(
            std::env::var_os("EDI_PG_SOCKET").expect("run scripts/test-edi-local.sh"),
        );
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .canonicalize()
            .unwrap();
        assert_eq!(socket.parent(), Some(root.join("target").as_path()));
        assert_eq!(socket.canonicalize().unwrap(), socket);
        assert!(
            socket
                .file_name()
                .and_then(|name| name.to_str()?.strip_prefix("edi-local."))
                .is_some_and(
                    |suffix| suffix.len() == 8 && suffix.bytes().all(|c| c.is_ascii_alphanumeric())
                )
        );
        let work = socket.symlink_metadata().unwrap();
        let pg = socket.join(".s.PGSQL.5432").symlink_metadata().unwrap();
        assert!(work.is_dir() && work.permissions().mode() & 0o777 == 0o700);
        assert!(pg.file_type().is_socket() && pg.permissions().mode() & 0o777 == 0o700);
        let raw = tempfile::tempdir_in(&socket).unwrap();
        Self { socket, raw }
    }

    fn runtime(&self, tenant: Tenant) -> Session {
        Session::connect(&self.socket, tenant).unwrap()
    }

    fn db(&self, user: &str) -> Client {
        Config::new()
            .host_path(&self.socket)
            .user(user)
            .dbname("edi_local")
            .connect(NoTls)
            .unwrap()
    }
}

fn envelope(message: &str, order: &str, quantity: i32) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "message_key": message,
        "order_id": order,
        "quantity": quantity,
        "unit_price_minor": 125,
        "currency": "USD",
    }))
    .unwrap()
}

fn count(db: &mut Client, table: &str, key: &str) -> i64 {
    db.query_one(
        &format!("SELECT count(*) FROM edi.{table} WHERE message_key=$1"),
        &[&key],
    )
    .unwrap()
    .get(0)
}

fn receive_and_apply(worker: &mut Session, raw: &Path, key: &str, order: &str) {
    assert_eq!(
        worker.receive(raw, &envelope(key, order, 2)).unwrap(),
        Receipt::Stored
    );
    let claim = worker.claim(key, LEASE).unwrap().unwrap();
    assert!(worker.apply(raw, &claim).unwrap());
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn two_tenants_share_keys_without_sharing_effects_or_acknowledgments() {
    let lab = Lab::new();
    let mut a = lab.runtime(Tenant::A);
    let mut b = lab.runtime(Tenant::B);
    let key = "shared-control";
    let order = "shared-order";
    let mut admin = lab.db("edi_bootstrap");
    for (tenant, session, quantity) in [(Tenant::A, &mut a, 2), (Tenant::B, &mut b, 3)] {
        let bytes = envelope(key, order, quantity);
        assert_eq!(
            session.receive(lab.raw.path(), &bytes).unwrap(),
            Receipt::Stored
        );
        let hash: String = admin
            .query_one(
                "SELECT raw_hash FROM edi.inbox WHERE tenant_id=$1 AND message_key=$2",
                &[&tenant.role(), &key],
            )
            .unwrap()
            .get(0);
        assert_eq!(
            fs::read(lab.raw.path().join(tenant.role()).join(hash)).unwrap(),
            bytes
        );
    }
    assert!(a.event_to_publish(key).unwrap().is_none());
    let claim_a = a.claim(key, LEASE).unwrap().unwrap();
    assert!(matches!(
        b.apply(lab.raw.path(), &claim_a),
        Err(Error::WrongTenant)
    ));
    assert!(a.apply(lab.raw.path(), &claim_a).unwrap());
    let claim_b = b.claim(key, LEASE).unwrap().unwrap();
    assert!(b.apply(lab.raw.path(), &claim_b).unwrap());
    let event_a = a.event_to_publish(key).unwrap().unwrap();
    let event_b = b.event_to_publish(key).unwrap().unwrap();
    assert_ne!(event_a, event_b);
    assert!(matches!(b.consume(&event_a), Err(Error::WrongTenant)));

    for invalid_id in [
        key,
        "12345678-9abc-4def-8Abc-123456789abc",
        "123456789abc4def8abc123456789abc",
    ] {
        assert!(matches!(
            a.record_ack(invalid_id, Acknowledgment::Business, false),
            Err(Error::InvalidDeliveryId)
        ));
    }

    let mut partner = Vec::new();
    for (tenant, session, event, quantity) in [
        (Tenant::A, &mut a, event_a, 2),
        (Tenant::B, &mut b, event_b, 3),
    ] {
        session.mark_published(&event).unwrap();
        assert!(session.consume(&event).unwrap());
        assert!(matches!(
            session.record_ack(
                "00000000-0000-0000-0000-000000000000",
                Acknowledgment::Business,
                false
            ),
            Err(Error::UnknownDelivery)
        ));
        let error = admin
            .execute(
                "INSERT INTO edi.ack (tenant_id, agreement_id, message_key, kind, accepted)
                 VALUES ($1, 'order-v1', $2, 'business', false)",
                &[&tenant.role(), &key],
            )
            .unwrap_err();
        assert_eq!(error.code(), Some(&SqlState::FOREIGN_KEY_VIOLATION));

        let attempt = session.start_delivery(key).unwrap().unwrap();
        let delivery_id = attempt.delivery_id().to_owned();
        assert_eq!(
            admin
                .query_one(
                    "SELECT delivery_id::text FROM edi.delivery_attempt
                     WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
                    &[&tenant.role(), &key],
                )
                .unwrap()
                .get::<_, String>(0),
            delivery_id
        );
        let payload: Value = serde_json::from_slice(attempt.payload()).unwrap();
        assert_eq!(payload["message_key"], key);
        assert_eq!(payload["order_id"], order);
        assert_eq!(payload["total_minor"], quantity * 125);
        session
            .record_ack(&delivery_id, Acknowledgment::Functional, true)
            .unwrap();
        session
            .finish_delivery(attempt, Transport::Confirmed)
            .unwrap();
        session
            .record_ack(&delivery_id, Acknowledgment::Business, false)
            .unwrap();
        session
            .record_ack(&delivery_id, Acknowledgment::Business, false)
            .unwrap();
        assert!(matches!(
            session.record_ack(&delivery_id, Acknowledgment::Business, true),
            Err(Error::AckConflict)
        ));
        partner.push((delivery_id, payload));
    }
    assert_eq!(partner.len(), 2);
    assert_ne!(partner[0].0, partner[1].0);
    assert!(matches!(
        b.record_ack(&partner[0].0, Acknowledgment::Business, false),
        Err(Error::UnknownDelivery)
    ));
    assert_eq!(count(&mut admin, "orders", key), 2);
    assert_eq!(count(&mut admin, "effect_ledger", key), 2);
    assert_eq!(count(&mut admin, "outbox", key), 2);
    assert_eq!(count(&mut admin, "audit", key), 4);
    assert_eq!(count(&mut admin, "delivery_attempt", key), 2);
    assert_eq!(count(&mut admin, "ack", key), 6);
    assert_eq!(
        admin
            .query_one(
                "SELECT count(*) FROM edi.ack WHERE message_key=$1 AND accepted=(kind<>'business')",
                &[&key]
            )
            .unwrap()
            .get::<_, i64>(0),
        6
    );

    let mut actor = lab.db(Tenant::A.role());
    assert_eq!(count(&mut actor, "orders", key), 0);
    let mut transaction = actor.transaction().unwrap();
    transaction
        .query_one(
            "SELECT set_config('edi.tenant_id','edi_tenant_a',true)",
            &[],
        )
        .unwrap();
    assert_eq!(
        transaction
            .query_one(
                "SELECT tenant_id FROM edi.orders WHERE message_key=$1",
                &[&key]
            )
            .unwrap()
            .get::<_, String>(0),
        Tenant::A.role()
    );
    transaction.commit().unwrap();
    assert_eq!(count(&mut actor, "orders", key), 0);
    let mut transaction = actor.transaction().unwrap();
    transaction
        .query_one(
            "SELECT set_config('edi.tenant_id','edi_tenant_b',true)",
            &[],
        )
        .unwrap();
    assert_eq!(
        transaction
            .query_one(
                "SELECT count(*) FROM edi.orders WHERE message_key=$1",
                &[&key]
            )
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    let error = transaction
        .execute(
            "INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
         VALUES ('edi_tenant_b','order-v1','denied',repeat('a',64))",
            &[],
        )
        .unwrap_err();
    assert_eq!(error.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    transaction.rollback().unwrap();
    assert_eq!(count(&mut admin, "inbox", "denied"), 0);
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn durable_receipt_is_deduplicated_and_conflicting_bytes_are_quarantined() {
    let lab = Lab::new();
    let key = "concurrent-receipt";
    let payload = envelope(key, "same-order", 1);
    let barrier = Arc::new(Barrier::new(2));
    let results = thread::scope(|scope| {
        let attempts: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    let mut worker = lab.runtime(Tenant::A);
                    worker.receive(lab.raw.path(), &payload).unwrap()
                })
            })
            .collect();
        attempts
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(results.contains(&Receipt::Stored) && results.contains(&Receipt::Duplicate));
    let mut worker = lab.runtime(Tenant::A);
    let conflicting = envelope(key, "same-order", 2);
    assert_eq!(
        worker.receive(lab.raw.path(), &conflicting).unwrap(),
        Receipt::Quarantined
    );
    assert_eq!(
        worker.receive(lab.raw.path(), &conflicting).unwrap(),
        Receipt::Quarantined
    );
    assert_eq!(
        worker.receive(lab.raw.path(), &payload).unwrap(),
        Receipt::Duplicate
    );

    let mut admin = lab.db("edi_bootstrap");
    assert_eq!(count(&mut admin, "inbox", key), 1);
    assert_eq!(count(&mut admin, "audit", key), 1);
    assert_eq!(count(&mut admin, "dedup_conflict", key), 1);
    assert_eq!(
        fs::read_dir(lab.raw.path().join(Tenant::A.role()))
            .unwrap()
            .count(),
        2
    );
    let unusable = lab.raw.path().join("not-a-directory");
    fs::write(&unusable, b"").unwrap();
    assert!(matches!(
        worker.receive(&unusable, &envelope("raw-write-failure", "unaccepted", 1)),
        Err(Error::Storage(_))
    ));
    assert_eq!(count(&mut admin, "inbox", "raw-write-failure"), 0);
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn apply_rolls_back_atomically_and_a_replaced_claim_cannot_commit() {
    let lab = Lab::new();
    let mut worker = lab.runtime(Tenant::A);
    let key = "fail-before-commit";
    let bytes = envelope(key, "transactional-order", 7);
    assert_eq!(
        worker.receive(lab.raw.path(), &bytes).unwrap(),
        Receipt::Stored
    );
    let old = worker.claim(key, LEASE).unwrap().unwrap();
    let mut admin = lab.db("edi_bootstrap");
    admin.execute(
        "UPDATE edi.inbox SET lease_until=clock_timestamp()-interval '1 second' WHERE message_key=$1",
        &[&key],
    ).unwrap();
    let current = worker.claim(key, LEASE).unwrap().unwrap();
    assert!(matches!(
        worker.apply(lab.raw.path(), &old),
        Err(Error::StaleClaim)
    ));
    admin
        .batch_execute(
            "ALTER TABLE edi.audit ADD CONSTRAINT lab_fault
         CHECK (message_key <> 'fail-before-commit' OR event <> 'applied')",
        )
        .unwrap();
    let failure = worker.apply(lab.raw.path(), &current);
    admin
        .batch_execute("ALTER TABLE edi.audit DROP CONSTRAINT lab_fault")
        .unwrap();
    assert!(
        matches!(failure, Err(Error::Database(e)) if e.code() == Some(&SqlState::CHECK_VIOLATION))
    );
    for table in ["orders", "outbox", "effect_ledger"] {
        assert_eq!(count(&mut admin, table, key), 0);
    }
    assert_eq!(count(&mut admin, "audit", key), 1);
    assert!(worker.event_to_publish(key).unwrap().is_none());
    assert!(worker.apply(lab.raw.path(), &current).unwrap());
    assert_eq!(
        worker.receive(lab.raw.path(), &bytes).unwrap(),
        Receipt::Duplicate
    );
    assert!(matches!(
        worker.apply(lab.raw.path(), &current),
        Err(Error::StaleClaim)
    ));
    for table in ["orders", "outbox", "effect_ledger"] {
        assert_eq!(count(&mut admin, table, key), 1);
    }
    assert_eq!(count(&mut admin, "audit", key), 2);

    let duplicate_order = "different-control-same-order";
    assert_eq!(
        worker
            .receive(
                lab.raw.path(),
                &envelope(duplicate_order, "transactional-order", 1)
            )
            .unwrap(),
        Receipt::Stored
    );
    let claim = worker.claim(duplicate_order, LEASE).unwrap().unwrap();
    assert!(!worker.apply(lab.raw.path(), &claim).unwrap());
    assert_eq!(count(&mut admin, "effect_ledger", duplicate_order), 0);
    assert!(worker.event_to_publish(duplicate_order).unwrap().is_none());
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn duplicated_publication_and_interrupted_non_idempotent_sends_never_resend() {
    let lab = Lab::new();
    let mut mock_partner = Vec::new();
    for key in [
        "interrupted-before-send",
        "interrupted-after-send",
        "explicit-timeout",
    ] {
        let mut worker = lab.runtime(Tenant::A);
        receive_and_apply(&mut worker, lab.raw.path(), key, key);
        let event = worker.event_to_publish(key).unwrap().unwrap();
        let replay = worker.event_to_publish(key).unwrap().unwrap();
        assert_eq!(event, replay);
        assert!(worker.consume(&event).unwrap());
        assert!(!worker.consume(&replay).unwrap());
        worker.mark_published(&replay).unwrap();
        assert!(worker.event_to_publish(key).unwrap().is_none());
        let attempt = worker.start_delivery(key).unwrap().unwrap();
        if key != "interrupted-before-send" {
            mock_partner.push(attempt.payload().to_vec());
        }
        if key == "explicit-timeout" {
            worker
                .finish_delivery(attempt, Transport::Uncertain)
                .unwrap();
        } else {
            drop(attempt);
        }
        drop(worker);
        let mut recovery = lab.runtime(Tenant::A);
        assert!(recovery.start_delivery(key).unwrap().is_none());
        assert_eq!(
            recovery.mark_interrupted(key).unwrap(),
            key != "explicit-timeout"
        );
        assert!(recovery.start_delivery(key).unwrap().is_none());
        assert!(!recovery.consume(&event).unwrap());
        let mut admin = lab.db("edi_bootstrap");
        assert_eq!(count(&mut admin, "consumer_ledger", key), 1);
        assert_eq!(count(&mut admin, "delivery_attempt", key), 1);
        assert_eq!(count(&mut admin, "ack", key), 0);
        let state: String = admin
            .query_one(
                "SELECT state FROM edi.delivery WHERE message_key=$1",
                &[&key],
            )
            .unwrap()
            .get(0);
        assert_eq!(state, "unknown");
    }
    assert_eq!(mock_partner.len(), 2);
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn concurrent_workers_commit_one_order_and_authorize_one_send() {
    let lab = Lab::new();
    let keys = ["contending-order-first", "contending-order-second"];
    let mut setup = lab.runtime(Tenant::A);
    for key in keys {
        assert_eq!(
            setup
                .receive(lab.raw.path(), &envelope(key, "contending-order", 1))
                .unwrap(),
            Receipt::Stored
        );
    }

    let ready = Barrier::new(2);
    let applied = thread::scope(|scope| {
        let workers = keys.map(|key| {
            let lab = &lab;
            let ready = &ready;
            scope.spawn(move || {
                ready.wait();
                let mut worker = lab.runtime(Tenant::A);
                let claim = worker.claim(key, LEASE).unwrap().unwrap();
                worker.apply(lab.raw.path(), &claim).unwrap()
            })
        });
        workers.map(|worker| worker.join().unwrap())
    });
    assert_ne!(applied[0], applied[1]);
    let (winner, loser) = if applied[0] {
        (keys[0], keys[1])
    } else {
        (keys[1], keys[0])
    };
    let mut admin = lab.db("edi_bootstrap");
    for table in ["orders", "effect_ledger", "outbox"] {
        assert_eq!(count(&mut admin, table, winner), 1);
        assert_eq!(count(&mut admin, table, loser), 0);
    }
    let event = setup.event_to_publish(winner).unwrap().unwrap();
    setup.mark_published(&event).unwrap();
    setup.consume(&event).unwrap();

    let authorized = thread::scope(|scope| {
        let workers = [0, 1].map(|_| {
            scope.spawn(|| {
                ready.wait();
                let mut worker = lab.runtime(Tenant::A);
                worker.start_delivery(winner).unwrap()
            })
        });
        workers.map(|worker| worker.join().unwrap())
    });
    assert_eq!(count(&mut admin, "delivery_attempt", winner), 1);
    let [first, second] = authorized;
    let attempt = match (first, second) {
        (Some(attempt), None) | (None, Some(attempt)) => attempt,
        _ => panic!("expected exactly one authorized send"),
    };
    setup
        .finish_delivery(attempt, Transport::Confirmed)
        .unwrap();
    assert_eq!(count(&mut admin, "ack", winner), 1);
}

#[test]
#[ignore = "requires Lean 4.19.0 and the disposable PostgreSQL 17 lab"]
fn lean_oracle_matches_rust_and_postgres() {
    let lab = Lab::new();
    let mut worker = lab.runtime(Tenant::A);
    let mut admin = lab.db("edi_bootstrap");
    let max = i128::from(i64::MAX);
    let mut operands = vec![
        (0, 0),
        (-1, 0),
        (1, -1),
        (1, 0),
        (1, 1),
        (1, max),
        (1, max + 1),
        (2, max / 2),
        (2, max / 2 + 1),
        (3, max / 3),
        (3, max / 3 + 1),
        (i128::from(i32::MAX), 0),
        (i128::from(i32::MAX) + 1, 0),
        (i128::from(i32::MIN) - 1, 0),
        (1, i128::from(i64::MIN) - 1),
    ];
    for seed in 1..=32 {
        let qty = (seed * 7_919) % 20_971 + 1;
        operands.extend([
            (qty, seed * 1_234_567),
            (qty, max / qty),
            (qty, max / qty + 1),
        ]);
    }

    let output = run_lean(
        "spec/lean/LocalOrder.lean",
        operands
            .iter()
            .flat_map(|(q, p)| [q.to_string(), p.to_string()]),
    );
    let results: Vec<_> = output.lines().collect();
    assert_eq!(results.len(), operands.len());
    let mut applied = 0;
    let mut rejected = 0;
    for (i, ((q, p), result)) in operands.into_iter().zip(results).enumerate() {
        let key = format!("oracle-{i}");
        let envelope = format!(
            r#"{{"message_key":"{key}","order_id":"{key}","quantity":{q},"unit_price_minor":{p},"currency":"JPY"}}"#
        );
        let rust = edi_local::domain::parse_order(envelope.as_bytes());
        if result == "reject" {
            assert!(rust.is_err(), "Rust accepted Lean rejection for vector {i}");
            assert!(matches!(
                worker.receive(lab.raw.path(), envelope.as_bytes()),
                Err(Error::InvalidOrder(_))
            ));
            rejected += 1;
        } else {
            let total: i64 = result
                .strip_prefix("ok:")
                .expect("oracle output tag")
                .parse()
                .expect("signed amount");
            let order = rust.expect("Rust rejected Lean acceptance");
            assert_eq!(order.total_minor, total, "vector {i}");
            receive_amount_trace(
                &lab,
                &mut worker,
                &mut admin,
                (&key, envelope.as_bytes()),
                (q, p, total),
            );
            applied += 1;
        }
    }
    assert!(applied > 0 && rejected > 0);
    let saved: (i64, i64) = admin
        .query_one(
            "SELECT (SELECT count(*) FROM edi.inbox WHERE message_key LIKE 'oracle-%'),
                (SELECT count(*) FROM edi.orders WHERE message_key LIKE 'oracle-%')",
            &[],
        )
        .map(|r| (r.get(0), r.get(1)))
        .unwrap();
    assert_eq!(saved, (applied, applied));
    println!("Lean/Rust/SQL: {applied} exact persisted totals; {rejected} rejected vectors.");
}

fn run_lean(file: &str, args: impl IntoIterator<Item = String>) -> String {
    let lean = std::env::var_os("LEAN_BIN").expect("run scripts/test-edi-local.sh --lean");
    let output = Command::new(lean)
        .args(["--run", "--", file])
        .args(args)
        .output()
        .expect("start Lean oracle");
    assert!(
        output.status.success(),
        "Lean oracle {file} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 oracle output")
}

fn receive_amount_trace(
    lab: &Lab,
    worker: &mut Session,
    admin: &mut Client,
    (key, envelope): (&str, &[u8]),
    (quantity, price, total): (i128, i128, i64),
) {
    assert_eq!(
        worker.receive(lab.raw.path(), envelope).unwrap(),
        Receipt::Stored
    );
    let claim = worker.claim(key, LEASE).unwrap().unwrap();
    assert!(worker.apply(lab.raw.path(), &claim).unwrap());
    let row = admin
        .query_one(
            "SELECT o.quantity, o.unit_price_minor, o.total_minor, e.payload
         FROM edi.orders o JOIN edi.outbox e USING (tenant_id, agreement_id, message_key)
         WHERE o.tenant_id=$1 AND o.agreement_id='order-v1' AND o.message_key=$2",
            &[&Tenant::A.role(), &key],
        )
        .unwrap();
    assert_eq!(i128::from(row.get::<_, i32>(0)), quantity, "SQL quantity");
    assert_eq!(i128::from(row.get::<_, i64>(1)), price, "SQL unit price");
    assert_eq!(row.get::<_, i64>(2), total, "SQL total");
    let raw: Vec<u8> = row.get(3);
    let canonical: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(canonical["quantity"], row.get::<_, i32>(0));
    assert_eq!(canonical["unit_price_minor"], row.get::<_, i64>(1));
    assert_eq!(canonical["total_minor"], total);
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn p4_as2_edifact_and_p5_graph_ai_pipeline_integrates_with_postgres_ledger() {
    use edi_local::domain::Order;
    use edi_local::p4_protocol::{
        AckAxis, As2InboundRequest, BusinessAckState, CellControlPlane, DeliveryAxisState,
        FunctionalAckState, MdnDisposition, MultiAxisDeliveryTracker, P4Error, PartnerAgreement,
        compute_mic_sha256, format_edifact_orders, verify_as2_and_parse_edifact,
    };
    use edi_local::p5_graph_ai::{
        AdvisoryEnrichmentOutcome, AiGovernanceBoundary, CandidateClaim, CopilotToolAction,
        CrossCompanyGrant, EdgeKind, GraphEdgeSpec, P5Error, PreviewFeatureState,
        ProjectionDeltaEvent, SupplyChainGraphEngine, VertexKind,
    };
    use std::collections::{BTreeMap, BTreeSet};

    let lab = Lab::new();
    let mut agreements = BTreeMap::new();
    let agreement = PartnerAgreement {
        agreement_id: "order-v1".to_string(),
        tenant: Tenant::A.role().to_string(),
        as2_from: "PARTNER-AS2-A".to_string(),
        as2_to: "HORIZON-AS2-HUB".to_string(),
        expected_cert_sha256:
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        partner_supports_idempotent_retry: false,
    };
    agreements.insert(agreement.agreement_id.clone(), agreement.clone());

    let expected_order = Order {
        message_key: "p4p5-msg-1".to_string(),
        order_id: "p4p5-ord-1".to_string(),
        quantity: 4,
        unit_price_minor: 2_500,
        total_minor: 10_000,
        currency: "JPY".to_string(),
    };
    let wire = format_edifact_orders(
        &agreement.as2_from,
        &agreement.as2_to,
        "ICREF01",
        &expected_order,
        None,
    )
    .expect("valid EDIFACT ORDERS");
    let claimed_mic = compute_mic_sha256(&wire);
    let req = As2InboundRequest {
        agreement_id: "order-v1",
        as2_from: &agreement.as2_from,
        as2_to: &agreement.as2_to,
        message_id: "<p4p5-msg-1@partner-a.example>",
        cert_sha256: &agreement.expected_cert_sha256,
        claimed_mic_sha256: &claimed_mic,
        unauthenticated_tenant_hint: Some("edi_tenant_b"),
        raw_wire_bytes: &wire,
    };

    let (verified, mdn) =
        verify_as2_and_parse_edifact(&agreements, &req).expect("valid AS2 + EDIFACT");
    assert_eq!(verified.tenant, Tenant::A);
    assert_eq!(verified.order.total_minor, 10_000);
    assert_eq!(mdn.disposition, MdnDisposition::Processed);
    assert!(mdn.durable_receipt_committed);

    // Cell control plane routes Tenant::A at epoch 1 and fences stale epochs after migration.
    let mut cp = CellControlPlane::new(agreements);
    cp.register_tenant_cell(Tenant::A, "cell-01", 1).unwrap();
    let (routed_tenant, cell_id, epoch) = cp.resolve_route_for_agreement("order-v1").unwrap();
    assert_eq!((routed_tenant, cell_id.as_str(), epoch), (Tenant::A, "cell-01", 1));
    assert!(cp.verify_worker_fence(Tenant::A, &cell_id, epoch).is_ok());

    // AI advisory failure (circuit open / budget exhausted) must fail open and never block PostgreSQL EDI.
    let mut ai = AiGovernanceBoundary::new(
        PreviewFeatureState::ApprovedEnabled,
        "text-embedding-3-small",
        "2026-01",
        1536,
    );
    ai.set_circuit_breaker_open(true);
    let candidate = CandidateClaim {
        claim_id: "claim-p4p5-1".into(),
        tenant: Tenant::A.role().into(),
        proposed_from_id: "lot-p4p5-1".into(),
        proposed_to_id: "p4p5-ord-1".into(),
        proposed_edge_kind: EdgeKind::Contains,
        source_document_id: "p4p5-msg-1".into(),
        model_id: "gpt-4o-mini".into(),
        model_version: "2026-01".into(),
        confidence_bps: 9200,
    };
    assert_eq!(
        ai.try_advisory_enrichment(Tenant::A, 50, candidate).unwrap(),
        AdvisoryEnrichmentOutcome::SkippedCircuitOpenOrBudgetExhausted
    );
    assert_eq!(
        AiGovernanceBoundary::authorize_copilot_tool(CopilotToolAction::MutateBusinessOrder),
        Err(P5Error::ForbiddenCopilotToolAction)
    );

    // Persist verified canonical order through the real PostgreSQL 17 transactional pipeline.
    let mut worker_a = lab.runtime(verified.tenant);
    let canonical_bytes = serde_json::to_vec(&json!({
        "message_key": verified.order.message_key,
        "order_id": verified.order.order_id,
        "quantity": verified.order.quantity,
        "unit_price_minor": verified.order.unit_price_minor,
        "currency": verified.order.currency,
    }))
    .unwrap();
    assert_eq!(
        worker_a.receive(lab.raw.path(), &canonical_bytes).unwrap(),
        Receipt::Stored
    );
    let claim = worker_a.claim("p4p5-msg-1", LEASE).unwrap().unwrap();
    assert!(worker_a.apply(lab.raw.path(), &claim).unwrap());
    let event = worker_a.event_to_publish("p4p5-msg-1").unwrap().unwrap();
    worker_a.mark_published(&event).unwrap();
    worker_a.consume(&event).unwrap();
    let attempt = worker_a.start_delivery("p4p5-msg-1").unwrap().unwrap();
    worker_a
        .finish_delivery(attempt, Transport::Confirmed)
        .unwrap();

    // Track 4 separate ACK dimensions in P4 without conflating transport MDN, CONTRL, and ORDRSP.
    let mut ack_tracker = MultiAxisDeliveryTracker::new(
        Tenant::A,
        "order-v1",
        "p4p5-msg-1",
        "deliv-p4p5-1",
        false,
    );
    ack_tracker.record_ack(AckAxis::TransportMdn, true).unwrap();
    ack_tracker
        .record_ack(AckAxis::FunctionalContrl, true)
        .unwrap();
    ack_tracker
        .record_ack(AckAxis::BusinessOrdrsp, true)
        .unwrap();
    assert_eq!(
        ack_tracker.delivery_state,
        DeliveryAxisState::TransportConfirmed
    );
    assert_eq!(ack_tracker.functional_ack, FunctionalAckState::Accepted);
    assert_eq!(ack_tracker.business_ack, BusinessAckState::BusinessAccepted);
    assert_eq!(
        ack_tracker.request_resend(false),
        Err(P4Error::UnsafeAutoResend)
    );

    // Project committed PostgreSQL order into P5 Supply Chain Graph and verify INV-06 grant isolation.
    let mut admin = lab.db("edi_bootstrap");
    let row = admin
        .query_one(
            "SELECT order_id, total_minor FROM edi.orders WHERE tenant_id = $1 AND message_key = $2",
            &[&Tenant::A.role(), &"p4p5-msg-1"],
        )
        .unwrap();
    let committed_order_id: String = row.get(0);
    let committed_total_minor: i64 = row.get(1);
    assert_eq!(committed_order_id, "p4p5-ord-1");
    assert_eq!(committed_total_minor, 10_000);

    let mut graph = SupplyChainGraphEngine::new();
    graph
        .ingest_committed_event(ProjectionDeltaEvent {
            tenant: Tenant::A,
            partition_id: "part-a".into(),
            sequence_no: 1,
            event_id: "ev-a-1".into(),
            source_document_id: "p4p5-msg-1".into(),
            canonical_vertex_id: "lot-p4p5-1".into(),
            vertex_kind: VertexKind::Lot,
            entity_version: 1,
            committed_at_ms: 1_000,
            tombstone: false,
            edges: vec![GraphEdgeSpec {
                from_id: "lot-p4p5-1".into(),
                to_id: committed_order_id.clone(),
                kind: EdgeKind::Contains,
                valid_from_ms: 1_000,
                valid_to_ms: None,
            }],
        })
        .unwrap();
    graph
        .ingest_committed_event(ProjectionDeltaEvent {
            tenant: Tenant::A,
            partition_id: "part-a".into(),
            sequence_no: 2,
            event_id: "ev-a-2".into(),
            source_document_id: "p4p5-msg-1".into(),
            canonical_vertex_id: committed_order_id.clone(),
            vertex_kind: VertexKind::Order,
            entity_version: 1,
            committed_at_ms: 1_100,
            tombstone: false,
            edges: vec![GraphEdgeSpec {
                from_id: committed_order_id.clone(),
                to_id: "ship-b-p4p5-1".into(),
                kind: EdgeKind::Fulfills,
                valid_from_ms: 1_100,
                valid_to_ms: None,
            }],
        })
        .unwrap();
    graph
        .ingest_committed_event(ProjectionDeltaEvent {
            tenant: Tenant::B,
            partition_id: "part-b".into(),
            sequence_no: 1,
            event_id: "ev-b-1".into(),
            source_document_id: "p4p5-msg-b-1".into(),
            canonical_vertex_id: "ship-b-p4p5-1".into(),
            vertex_kind: VertexKind::Shipment,
            entity_version: 1,
            committed_at_ms: 1_200,
            tombstone: false,
            edges: Vec::new(),
        })
        .unwrap();

    // Without cross-company grant, Tenant::B shipment is excluded.
    let impact_no_grant = graph
        .recall_lot_impact(Tenant::A, "part-a", "lot-p4p5-1", 4, 2_000)
        .unwrap();
    assert_eq!(
        impact_no_grant.reached_canonical_ids,
        vec!["lot-p4p5-1", "p4p5-ord-1"]
    );

    // Granting and then revoking immediately updates traversal visibility.
    let mut allowed_ids = BTreeSet::new();
    allowed_ids.insert("ship-b-p4p5-1".into());
    graph.upsert_cross_company_grant(CrossCompanyGrant {
        grant_id: "grant-ab-p4p5".into(),
        from_tenant: Tenant::B.role().into(),
        to_tenant: Tenant::A.role().into(),
        allowed_canonical_ids: allowed_ids,
        grant_version: 1,
        revoked: false,
    });
    let impact_with_grant = graph
        .recall_lot_impact(Tenant::A, "part-a", "lot-p4p5-1", 4, 2_000)
        .unwrap();
    assert_eq!(
        impact_with_grant.reached_canonical_ids,
        vec!["lot-p4p5-1", "p4p5-ord-1", "ship-b-p4p5-1"]
    );
    graph.revoke_cross_company_grant("grant-ab-p4p5").unwrap();
    let impact_after_revoke = graph
        .recall_lot_impact(Tenant::A, "part-a", "lot-p4p5-1", 4, 2_000)
        .unwrap();
    assert_eq!(
        impact_after_revoke.reached_canonical_ids,
        vec!["lot-p4p5-1", "p4p5-ord-1"]
    );
}

