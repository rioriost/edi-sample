use edi_local::{Claim, Error, Receipt, Session, Tenant};
use postgres::{Client, Config, NoTls, error::SqlState};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{env, fs, path::Path, time::Duration};

const EXPAND: &str = include_str!("../labs/p3/release/expand-orders.sql");
const LEASE: Duration = Duration::from_secs(60);

struct Order<'a> {
    key: &'a str,
    id: &'a str,
    quantity: i32,
}

impl Order<'_> {
    fn apply(&self, worker: &mut Session, raw: &Path) -> (Vec<u8>, Claim) {
        let body = serde_json::to_vec(&json!({
            "message_key": self.key, "order_id": self.id, "quantity": self.quantity,
            "unit_price_minor": 125, "currency": "USD",
        }))
        .unwrap();
        assert_eq!(worker.receive(raw, &body).unwrap(), Receipt::Stored);
        let claim = worker.claim(self.key, LEASE).unwrap().unwrap();
        assert!(worker.apply(raw, &claim).unwrap());
        (body, claim)
    }

    fn replay(&self, worker: &mut Session, raw: &Path, body: &[u8], claim: &Claim) {
        assert_eq!(worker.receive(raw, body).unwrap(), Receipt::Duplicate);
        assert!(worker.claim(self.key, LEASE).unwrap().is_none());
        assert!(matches!(worker.apply(raw, claim), Err(Error::StaleClaim)));
    }

    fn assert_applied(&self, snapshot: &Value, index: usize) {
        let inbox = &snapshot["inbox"][index];
        assert_eq!(inbox["message_key"], self.key);
        assert_eq!(inbox["state"], "applied");
        assert_eq!(inbox["fence"], 1);
        assert_eq!(inbox["lease_until"], Value::Null);

        let fields = json!({
            "message_key": self.key, "order_id": self.id, "quantity": self.quantity,
            "unit_price_minor": 125, "total_minor": self.quantity * 125, "currency": "USD",
        });
        let mut order = fields.clone();
        order["tenant_id"] = json!(Tenant::A.role());
        order["agreement_id"] = json!("order-v1");
        assert_eq!(snapshot["orders"][index], order);

        let effect = &snapshot["effects"][index];
        assert_eq!(effect["message_key"], self.key);
        assert_eq!(effect["business_key"], self.id);
        assert_eq!(effect["effect_type"], "create_order");
        let outbox = &snapshot["outbox"][index];
        assert_eq!(outbox["message_key"], self.key);
        assert_eq!(outbox["published"], false);
        assert_eq!(
            serde_json::from_str::<Value>(outbox["payload"].as_str().unwrap()).unwrap(),
            fields,
        );
        for (offset, event) in ["applied", "received"].iter().enumerate() {
            let audit = &snapshot["audit"][index * 2 + offset];
            assert_eq!(audit["message_key"], self.key);
            assert_eq!(audit["event"], *event);
        }
    }
}

fn connect(socket: &Path, role: &str) -> Client {
    Config::new()
        .host_path(socket)
        .dbname("edi_local")
        .user(role)
        .connect(NoTls)
        .unwrap()
}

fn ledger(admin: &mut Client, orders: usize) -> Value {
    let row = admin
        .query_one(
            "SELECT jsonb_build_object(
                'inbox', (SELECT jsonb_agg(i ORDER BY message_key) FROM edi.inbox i),
                'orders', (SELECT jsonb_agg(to_jsonb(o) - 'fulfillment_priority' ORDER BY message_key)
                           FROM edi.orders o),
                'effects', (SELECT jsonb_agg(e ORDER BY message_key) FROM edi.effect_ledger e),
                'outbox', (SELECT jsonb_agg(to_jsonb(b) ||
                              jsonb_build_object('payload', convert_from(payload, 'UTF8'))
                              ORDER BY message_key) FROM edi.outbox b),
                'audit', (SELECT jsonb_agg(a ORDER BY message_key, event) FROM edi.audit a)
            )::text",
            &[],
        )
        .unwrap();
    let snapshot: Value = serde_json::from_str(row.get(0)).unwrap();
    for (table, count) in [
        ("inbox", orders),
        ("orders", orders),
        ("effects", orders),
        ("outbox", orders),
        ("audit", orders * 2),
    ] {
        assert_eq!(snapshot[table].as_array().unwrap().len(), count, "{table}");
    }
    snapshot
}

fn permissions(admin: &mut Client) -> String {
    admin
        .query_one(
            "SELECT jsonb_build_array(
                (SELECT jsonb_build_array(datdba, datacl) FROM pg_database WHERE datname=current_database()),
                (SELECT jsonb_build_array(nspowner, nspacl) FROM pg_namespace WHERE nspname='edi'),
                (SELECT jsonb_agg(jsonb_build_array(relname, relowner, relacl, relrowsecurity,
                                                   relforcerowsecurity) ORDER BY relname)
                 FROM pg_class WHERE relnamespace='edi'::regnamespace),
                (SELECT jsonb_agg(jsonb_build_array(c.relname, a.attname, a.attacl) ORDER BY c.relname, a.attname)
                 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
                 WHERE c.relnamespace='edi'::regnamespace AND a.attacl IS NOT NULL),
                (SELECT jsonb_agg(p ORDER BY tablename, policyname) FROM pg_policies p WHERE schemaname='edi'),
                (SELECT jsonb_agg(r ORDER BY rolname) FROM pg_roles r),
                (SELECT jsonb_agg(m ORDER BY oid) FROM pg_auth_members m),
                (SELECT jsonb_agg(d ORDER BY oid) FROM pg_default_acl d)
            )::text",
            &[],
        )
        .unwrap()
        .get(0)
}

fn assert_tenant_boundary(socket: &Path, orders: i64, expanded: bool) {
    for (role, visible) in [(Tenant::A.role(), orders), (Tenant::B.role(), 0)] {
        let mut actor = connect(socket, role);
        // Even a spoofed tenant setting cannot let tenant B read tenant A's orders.
        actor
            .query_one(
                "SELECT set_config('edi.tenant_id', $1, false)",
                &[&Tenant::A.role()],
            )
            .unwrap();
        let row = actor
            .query_one("SELECT count(*) FROM edi.orders", &[])
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), visible, "{role} visibility");
        let update = if expanded {
            "UPDATE edi.orders SET fulfillment_priority='expedited'"
        } else {
            "UPDATE edi.orders SET currency='USD'"
        };
        let error = actor.execute(update, &[]).unwrap_err();
        assert_eq!(error.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    }
}

fn priorities(admin: &mut Client) -> Vec<String> {
    admin
        .query_one(
            "SELECT ARRAY(SELECT fulfillment_priority FROM edi.orders ORDER BY message_key)",
            &[],
        )
        .unwrap()
        .get(0)
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 release lab"]
fn unchanged_worker_survives_additive_migration() {
    let socket = fs::canonicalize(
        env::var_os("P3_RELEASE_SOCKET").expect("run labs/p3/release/test-migration-compat.sh"),
    )
    .unwrap();
    let lab = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("labs/p3/release")
        .canonicalize()
        .unwrap();
    assert_eq!(socket.parent(), Some(lab.as_path()));
    assert!(
        socket
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".compat-")
    );
    let raw = socket.join("raw");
    fs::create_dir(&raw).unwrap();

    let old = Order {
        key: "migration-01",
        id: "order-01",
        quantity: 2,
    };
    let new = Order {
        key: "migration-02",
        id: "order-02",
        quantity: 3,
    };
    let mut admin = connect(&socket, "edi_bootstrap");
    let mut worker = Session::connect(&socket, Tenant::A).unwrap();
    let (old_body, old_claim) = old.apply(&mut worker, &raw);
    assert!(
        admin
            .query_opt(
                "SELECT 1 FROM pg_attribute WHERE attrelid='edi.orders'::regclass
                 AND attname='fulfillment_priority' AND NOT attisdropped",
                &[],
            )
            .unwrap()
            .is_none(),
        "baseline schema was already expanded",
    );
    let before = ledger(&mut admin, 1);
    old.assert_applied(&before, 0);
    let baseline_permissions = permissions(&mut admin);
    assert_tenant_boundary(&socket, 1, false);
    drop(worker);
    println!("baseline: one order, effect and outbox row; two audit events");

    admin.batch_execute(EXPAND).unwrap();
    assert_eq!(permissions(&mut admin), baseline_permissions);
    assert_eq!(priorities(&mut admin), ["standard"]);
    assert_eq!(
        ledger(&mut admin, 1),
        before,
        "backfill changed legacy fields"
    );
    let mut worker = Session::connect(&socket, Tenant::A).unwrap();
    old.replay(&mut worker, &raw, &old_body, &old_claim);
    assert_eq!(
        ledger(&mut admin, 1),
        before,
        "legacy replay changed the ledger"
    );

    let (new_body, new_claim) = new.apply(&mut worker, &raw);
    assert_eq!(priorities(&mut admin), ["standard", "standard"]);
    let expanded = ledger(&mut admin, 2);
    new.assert_applied(&expanded, 1);
    for (table, rows) in before.as_object().unwrap() {
        let rows = rows.as_array().unwrap();
        assert_eq!(
            &expanded[table].as_array().unwrap()[..rows.len()],
            rows,
            "new order changed legacy {table} rows",
        );
    }
    assert_tenant_boundary(&socket, 2, true);
    println!(
        "expand: old order backfilled and replayed; same worker applied the new order with default"
    );

    assert_eq!(
        admin
            .execute(
                "UPDATE edi.orders SET fulfillment_priority='expedited' WHERE message_key=$1",
                &[&new.key],
            )
            .unwrap(),
        1,
    );
    admin.batch_execute(EXPAND).unwrap();
    assert_eq!(priorities(&mut admin), ["standard", "expedited"]);
    assert_eq!(permissions(&mut admin), baseline_permissions);
    assert_tenant_boundary(&socket, 2, true);
    old.replay(&mut worker, &raw, &old_body, &old_claim);
    new.replay(&mut worker, &raw, &new_body, &new_claim);
    assert_eq!(
        ledger(&mut admin, 2),
        expanded,
        "rerun/replays changed the ledger"
    );
    println!("rerun: ACLs/RLS and custom priority preserved; both replays were idempotent");
    println!("final: two orders, effects and outbox rows; four audit events");
    println!(
        "synthetic migration sha256={:x}",
        Sha256::digest(EXPAND.as_bytes())
    );
}
