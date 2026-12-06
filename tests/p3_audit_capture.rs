use edi_local::{Acknowledgment, Delivery, Error, Receipt, Session, Tenant, Transport};
use postgres::{Client, Config, NoTls, error::SqlState};
use std::{
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

const KEY: &str = "capture-worker-01";
const ORDER: &[u8] = br#"{"message_key":"capture-worker-01","order_id":"order-01","quantity":2,"unit_price_minor":125,"currency":"USD"}"#;
const OTHER_ORDER: &[u8] = br#"{"message_key":"capture-worker-01","order_id":"order-01","quantity":3,"unit_price_minor":125,"currency":"USD"}"#;
const LEASE: Duration = Duration::from_secs(60);

fn connect(socket: &Path, role: &str) -> Client {
    Config::new()
        .host_path(socket)
        .dbname("edi_local")
        .user(role)
        .connect(NoTls)
        .unwrap()
}

fn assert_effects(admin: &mut Client, state: &str, fence: i64, effects: i64) {
    let row = admin
        .query_one(
            "SELECT state, fence, ARRAY[
                (SELECT count(*) FROM edi.orders),
                (SELECT count(*) FROM edi.effect_ledger),
                (SELECT count(*) FROM edi.outbox)
            ] FROM edi.inbox",
            &[],
        )
        .unwrap();
    assert_eq!(
        (row.get::<_, &str>(0), row.get::<_, i64>(1)),
        (state, fence)
    );
    assert_eq!(row.get::<_, Vec<i64>>(2), [effects; 3]);
}

fn audit_snapshot(admin: &mut Client, collector: &mut Client, events: &[&str]) -> Vec<SystemTime> {
    let native = admin
        .query(
            "SELECT tenant_id, agreement_id, message_key, event,
                    tenant_id, encode(sha256($1::bytea), 'hex'), occurred_at
             FROM edi.audit ORDER BY event",
            &[&ORDER],
        )
        .unwrap();
    let captured = collector
        .query(
            "SELECT tenant_id, agreement_id, message_key, event,
                    actor_role::text, message_sha256, occurred_at
             FROM edi_p3_audit.events ORDER BY event",
            &[],
        )
        .unwrap();
    assert_eq!(native.len(), events.len(), "native audit rows");
    assert_eq!(captured.len(), events.len(), "captured audit rows");
    captured
        .iter()
        .zip(native)
        .zip(events)
        .map(|((captured, native), &event)| {
            let tenant = Tenant::A.role();
            let metadata: [&str; 6] = std::array::from_fn(|i| captured.get(i));
            let source: [&str; 6] = std::array::from_fn(|i| native.get(i));
            assert_eq!(metadata, source, "projection and original-payload SHA-256");
            assert_eq!(metadata[..5], [tenant, "order-v1", KEY, event, tenant]);
            let timestamp = captured.get::<_, SystemTime>(6);
            assert_eq!(timestamp, native.get::<_, SystemTime>(6));
            timestamp
        })
        .collect()
}

fn start_delivery(worker: &mut Session) -> Delivery {
    let event = worker.event_to_publish(KEY).unwrap().unwrap();
    worker.mark_published(&event).unwrap();
    assert!(worker.consume(&event).unwrap());
    worker.start_delivery(KEY).unwrap().unwrap()
}

fn ack_snapshot(
    admin: &mut Client,
    collector: &mut Client,
    expected: &[(Tenant, &str, bool, &str)],
) -> Vec<(String, SystemTime)> {
    let native = admin
        .query(
            "SELECT a.tenant_id, a.agreement_id, a.message_key, d.delivery_id::text, a.kind,
                    a.accepted, a.tenant_id,
                    encode(sha256(CASE a.tenant_id WHEN 'edi_tenant_a' THEN $1::bytea ELSE $2::bytea END), 'hex'),
                    a.received_at
             FROM edi.ack a JOIN edi.delivery_attempt d USING (tenant_id, agreement_id, message_key)
             ORDER BY a.tenant_id, a.kind",
            &[&ORDER, &OTHER_ORDER],
        )
        .unwrap();
    let captured = collector
        .query(
            "SELECT tenant_id, agreement_id, message_key, delivery_id::text, kind,
                    accepted, actor_role::text, message_sha256, received_at, ack_id::text
             FROM edi_p3_audit.delivery_acks ORDER BY tenant_id, kind",
            &[],
        )
        .unwrap();
    assert_eq!(native.len(), expected.len(), "native ACKs");
    assert_eq!(captured.len(), expected.len(), "captured ACKs");
    captured
        .iter()
        .zip(native)
        .zip(expected)
        .map(
            |((captured, native), &(tenant, kind, accepted, delivery_id))| {
                let metadata: [&str; 5] = std::array::from_fn(|i| captured.get(i));
                let source: [&str; 5] = std::array::from_fn(|i| native.get(i));
                assert_eq!(metadata, source);
                assert_eq!(
                    metadata,
                    [tenant.role(), "order-v1", KEY, delivery_id, kind]
                );
                assert_eq!(captured.get::<_, bool>(5), native.get::<_, bool>(5));
                assert_eq!(captured.get::<_, bool>(5), accepted);
                assert_eq!(captured.get::<_, &str>(6), tenant.role());
                assert_eq!(captured.get::<_, &str>(7), native.get::<_, &str>(7));
                let received_at = captured.get::<_, SystemTime>(8);
                assert_eq!(received_at, native.get::<_, SystemTime>(8));
                (captured.get(9), received_at)
            },
        )
        .collect()
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 capture lab"]
fn order_v1_capture_commits_and_replay_is_idempotent() {
    let socket = PathBuf::from(
        env::var_os("P3_CAPTURE_SOCKET").expect("run labs/p3/audit/capture/test-rust-worker.sh"),
    )
    .canonicalize()
    .unwrap();
    let lab = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("labs/p3/audit/capture")
        .canonicalize()
        .unwrap();
    assert_eq!(socket.parent(), Some(lab.as_path()));
    let name = socket.file_name().unwrap().to_string_lossy();
    assert!(name.starts_with(".worker."));
    let raw = socket.join("raw");
    fs::create_dir(&raw).unwrap();
    let mut admin = connect(&socket, "edi_bootstrap");
    let mut collector = connect(&socket, "edi_p3_capture_reader");
    let mut worker = Session::connect(&socket, Tenant::A).unwrap();

    assert_eq!(worker.receive(&raw, ORDER).unwrap(), Receipt::Stored);
    assert_effects(&mut admin, "pending", 0, 0);
    let received = audit_snapshot(&mut admin, &mut collector, &["received"]);
    let claim = worker.claim(KEY, LEASE).unwrap().unwrap();

    // Fail at commit only if the real capture trigger inserted the applied event.
    admin
        .batch_execute(
            "CREATE FUNCTION edi_p3_audit.test_fail_apply_commit() RETURNS trigger
                LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
                BEGIN
                    RAISE EXCEPTION 'injected P3 apply commit failure' USING ERRCODE = 'P3001';
                END;
                $$;
             CREATE CONSTRAINT TRIGGER test_fail_apply_commit
                AFTER INSERT ON edi_p3_audit.capture DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW WHEN (NEW.event = 'applied')
                EXECUTE FUNCTION edi_p3_audit.test_fail_apply_commit();",
        )
        .unwrap();
    let failure = worker.apply(&raw, &claim).unwrap_err();
    assert!(
        matches!(&failure, Error::Database(e) if e.code().is_some_and(|c| c.code() == "P3001")),
        "unexpected apply error: {failure:?}"
    );
    assert_effects(&mut admin, "leased", 1, 0);
    assert_eq!(
        audit_snapshot(&mut admin, &mut collector, &["received"]),
        received
    );
    admin
        .batch_execute(
            "DROP TRIGGER test_fail_apply_commit ON edi_p3_audit.capture;
             DROP FUNCTION edi_p3_audit.test_fail_apply_commit();",
        )
        .unwrap();

    assert!(worker.apply(&raw, &claim).unwrap());
    assert_effects(&mut admin, "applied", 1, 1);
    let committed = audit_snapshot(&mut admin, &mut collector, &["applied", "received"]);
    assert_eq!(committed[1..], received, "receipt is unchanged by apply");

    let mut replay = Session::connect(&socket, Tenant::A).unwrap();
    assert_eq!(replay.receive(&raw, ORDER).unwrap(), Receipt::Duplicate);
    assert!(replay.claim(KEY, LEASE).unwrap().is_none());
    assert!(matches!(replay.apply(&raw, &claim), Err(Error::StaleClaim)));
    assert_effects(&mut admin, "applied", 1, 1);
    assert_eq!(
        audit_snapshot(&mut admin, &mut collector, &["applied", "received"]),
        committed
    );
    println!(
        "receive=Ok(Receipt::Stored) claim=Ok(Some(Claim)) injected_apply=Err(Error::Database) sqlstate=P3001 apply=Ok(true)"
    );
    println!(
        "replay_receive=Ok(Receipt::Duplicate) replay_claim=Ok(None) replay_apply=Err(Error::StaleClaim)"
    );
    println!("replay unchanged: two native and two captured events; one order, effect and outbox");

    let delivery = start_delivery(&mut worker);
    let delivery_id = delivery.delivery_id().to_owned();
    assert!(ack_snapshot(&mut admin, &mut collector, &[]).is_empty());
    admin
        .batch_execute(
            "CREATE FUNCTION edi_p3_audit.test_fail_ack_commit() RETURNS trigger
                LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
                BEGIN
                    RAISE EXCEPTION 'injected P3 ACK commit failure' USING ERRCODE = 'P3002';
                END;
                $$;
             CREATE CONSTRAINT TRIGGER test_fail_ack_commit
                AFTER INSERT ON edi_p3_audit.ack_capture DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW EXECUTE FUNCTION edi_p3_audit.test_fail_ack_commit();",
        )
        .unwrap();
    let failure = worker
        .record_ack(&delivery_id, Acknowledgment::Functional, true)
        .unwrap_err();
    assert!(
        matches!(&failure, Error::Database(e) if e.code().is_some_and(|c| c.code() == "P3002")),
        "unexpected ACK error: {failure:?}"
    );
    assert!(ack_snapshot(&mut admin, &mut collector, &[]).is_empty());
    admin
        .batch_execute(
            "DROP TRIGGER test_fail_ack_commit ON edi_p3_audit.ack_capture;
             DROP FUNCTION edi_p3_audit.test_fail_ack_commit();",
        )
        .unwrap();

    worker
        .finish_delivery(delivery, Transport::Confirmed)
        .unwrap();
    worker
        .record_ack(&delivery_id, Acknowledgment::Functional, true)
        .unwrap();
    worker
        .record_ack(&delivery_id, Acknowledgment::Business, false)
        .unwrap();
    assert_eq!(
        audit_snapshot(&mut admin, &mut collector, &["applied", "received"]),
        committed
    );

    let mut other = Session::connect(&socket, Tenant::B).unwrap();
    assert_eq!(other.receive(&raw, OTHER_ORDER).unwrap(), Receipt::Stored);
    let claim = other.claim(KEY, LEASE).unwrap().unwrap();
    assert!(other.apply(&raw, &claim).unwrap());
    let other_delivery = start_delivery(&mut other);
    let other_id = other_delivery.delivery_id().to_owned();
    other
        .finish_delivery(other_delivery, Transport::Uncertain)
        .unwrap();
    other
        .record_ack(&other_id, Acknowledgment::Business, true)
        .unwrap();
    let expected = [
        (Tenant::A, "business", false, delivery_id.as_str()),
        (Tenant::A, "functional", true, delivery_id.as_str()),
        (Tenant::A, "transport", true, delivery_id.as_str()),
        (Tenant::B, "business", true, other_id.as_str()),
    ];
    let acks = ack_snapshot(&mut admin, &mut collector, &expected);
    assert_eq!(
        acks.iter()
            .map(|(id, _)| id)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        expected.len(),
        "each committed ACK has a distinct durable audit ID"
    );
    replay
        .record_ack(&delivery_id, Acknowledgment::Functional, true)
        .unwrap();
    assert!(matches!(
        replay.record_ack(&delivery_id, Acknowledgment::Business, true),
        Err(Error::AckConflict)
    ));
    assert!(matches!(
        other.record_ack(&delivery_id, Acknowledgment::Functional, true),
        Err(Error::UnknownDelivery)
    ));
    assert_eq!(ack_snapshot(&mut admin, &mut collector, &expected), acks);

    let mut tenant = connect(&socket, Tenant::A.role());
    for (actor, sql) in [
        (&mut collector, "SELECT * FROM edi_p3_audit.ack_capture"),
        (&mut tenant, "SELECT * FROM edi_p3_audit.delivery_acks"),
    ] {
        assert_eq!(
            actor.batch_execute(sql).unwrap_err().code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE)
        );
    }
    for sql in [
        "SELECT * FROM edi.ack",
        "SELECT * FROM edi.delivery_attempt",
        "DELETE FROM edi_p3_audit.delivery_acks",
    ] {
        assert_eq!(
            collector.batch_execute(sql).unwrap_err().code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE)
        );
    }
    println!(
        "ACK commit failure rolled back both rows; four ACKs match native metadata; replay and cross-tenant attempt unchanged"
    );
}
