use azure_core::Uuid;
use edi_local::{HorizonDb, Receipt, Tenant};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, DirBuilder},
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

const LEASE: Duration = Duration::from_secs(30);
const USAGE: &str =
    "usage: p3-audit-worm-orders WRITER PE_IP DB_CA_PEM RUN_UUID CLIENT_A CLIENT_B PRIVATE_WORK";

fn uuid(raw: &str) -> Option<Uuid> {
    let value = Uuid::parse_str(raw).ok()?;
    (!value.is_nil() && value.hyphenated().to_string() == raw).then_some(value)
}

fn lab_writer(host: &str) -> bool {
    let Some((cluster, rest)) = host.split_once(".rw.") else {
        return false;
    };
    let Some(suffix) = cluster.strip_prefix("azhdp3wormdb") else {
        return false;
    };
    let Some(route) = rest.strip_suffix(".japaneast.horizondb.azure.com") else {
        return false;
    };
    suffix.len() == 13
        && suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && (1..=63).contains(&route.len())
        && !route.starts_with('-')
        && !route.ends_with('-')
        && route
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn fixture(run: Uuid, label: &str) -> (String, Vec<u8>) {
    let key = format!("p3worm-{}-{label}", run.simple());
    let order = json!({
        "message_key": key, "order_id": format!("audit-{label}-{}", run.simple()),
        "quantity": 2, "unit_price_minor": 125, "currency": "USD",
    });
    (key, order.to_string().into_bytes())
}

fn exact_path(path: &Path) -> bool {
    fs::canonicalize(path).is_ok_and(|resolved| resolved == path)
        && fs::metadata(path)
            .is_ok_and(|meta| meta.is_dir() && meta.permissions().mode() & 0o777 == 0o700)
}

fn run() -> Result<(), &'static str> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [writer, ip, ca, run, client_a, client_b, work] = args.as_slice() else {
        return Err(USAGE);
    };
    let run = uuid(run).ok_or("run-scope")?;
    let a = uuid(client_a).ok_or("identity-scope")?;
    let b = uuid(client_b).ok_or("identity-scope")?;
    let address = ip.parse::<Ipv4Addr>().map_err(|_| "private-endpoint")?;
    let [first, second, third, last] = address.octets();
    if !lab_writer(writer)
        || [first, second, third] != [10, 67, 0]
        || !(69..127).contains(&last)
        || a == b
        || a == run
        || b == run
    {
        return Err("lab-scope");
    }
    let dns = (format!("{writer}."), 5432)
        .to_socket_addrs()
        .map_err(|_| "private-dns")?;
    let expected = SocketAddr::from((address, 5432));
    let addresses: Vec<_> = dns.collect();
    if addresses.is_empty() || addresses.iter().any(|actual| *actual != expected) {
        return Err("private-dns");
    }
    let work = PathBuf::from(work);
    if !exact_path(&work) {
        return Err("private-work");
    }
    let endpoints =
        [("a", Tenant::A, client_a), ("b", Tenant::B, client_b)].map(|(label, tenant, client)| {
            HorizonDb::new(tenant, writer, client, Path::new(ca))
                .map(|db| (label, db))
                .map_err(|_| "db-config")
        });
    let [a, b] = endpoints;
    let peers = [a?, b?];

    // Keep a reservation even after failure; it cannot authorize a second invocation.
    let raw = work.join(format!("order-run-{}", run.simple()));
    DirBuilder::new()
        .mode(0o700)
        .create(&raw)
        .map_err(|_| "run-reservation")?;
    let mut verified = Vec::new();
    for (label, db) in peers {
        let (key, payload) = fixture(run, label);
        let mut session = db.connect().map_err(|_| "tenant-connect")?;
        if session.receive(&raw, &payload).map_err(|_| "receive")? != Receipt::Stored {
            return Err("not-fresh-order");
        }
        let claim = session
            .claim(&key, LEASE)
            .map_err(|_| "claim")?
            .ok_or("order-not-claimed")?;
        if !session.apply(&raw, &claim).map_err(|_| "apply")? {
            return Err("order-not-applied");
        }
        if session.receive(&raw, &payload).map_err(|_| "replay")? != Receipt::Duplicate
            || session.claim(&key, LEASE).map_err(|_| "replay")?.is_some()
        {
            return Err("duplicate-effect");
        }
        verified.push((label, key, format!("{:x}", Sha256::digest(&payload))));
    }
    for (label, key, sha256) in verified {
        println!("edi-p3-audit-worm-orders/v1 tenant={label} key={key} sha256={sha256}");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match tokio::task::spawn_blocking(run).await {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(step)) => {
            eprintln!("edi-p3-audit-worm-orders: {step}");
            ExitCode::FAILURE
        }
        Err(_) => {
            eprintln!("edi-p3-audit-worm-orders: worker-stopped");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_dedicated_private_writer_names_are_accepted() {
        let wanted = "azhdp3wormdb1a2b3c4d5e6f7.rw.az-jpe.japaneast.horizondb.azure.com";
        assert!(lab_writer(wanted));
        for wrong in [
            wanted.replace("wormdb", "ediha"),
            wanted.replace("japaneast", "japanwest"),
            wanted.replace(".rw.", ".ro."),
            format!("{wanted}.example.net"),
        ] {
            assert!(!lab_writer(&wrong));
        }
    }

    #[test]
    fn generated_orders_pin_keys_and_have_distinct_payloads() {
        let run = uuid("7e13f083-012d-47dc-9323-6329c710eb39").unwrap();
        let (a, body_a) = fixture(run, "a");
        let (b, body_b) = fixture(run, "b");
        assert_eq!(a, "p3worm-7e13f083012d47dc93236329c710eb39-a");
        assert_eq!(b, "p3worm-7e13f083012d47dc93236329c710eb39-b");
        assert_ne!(body_a, body_b);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body_a).unwrap()["message_key"],
            a
        );
    }
}
