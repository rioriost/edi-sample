use super::*;
use crate::horizondb::{
    connect_db, db_config,
    tests::{WRITER, ca, server, startup_message, test_client},
    tls_connector,
};
use serde_json::json;
use std::fs;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const LAB_WRITER: &str = "azhdp3edihaabcdefghijklm.rw.cluster-id.japaneast.horizondb.azure.com";
const ACCOUNT: &str = "stp3edihaabcdefghijklm";
const RUN: &str = "01234567-89ab-cdef-0123-456789abcdef";
const KEY: &str = "p3ha-0123456789abcdef0123456789abcdef-01";

#[test]
fn dispatch_intent_requires_the_bound_key_and_writes_only_metadata() {
    let observer = P3HaDiagnostics::configure_scope(Some(OsStr::new(RUN)), LAB_WRITER, None)
        .unwrap()
        .unwrap();
    let mut trace = Vec::new();
    assert!(
        observer
            .write_dispatch(&mut trace, "another-key", RUN, b"hello")
            .is_err()
    );
    assert!(
        observer
            .write_dispatch(&mut trace, KEY, "not-a-uuid", b"hello")
            .is_err()
    );
    assert!(trace.is_empty());
    observer
        .write_dispatch(&mut trace, KEY, RUN, b"hello")
        .unwrap();
    assert_eq!(
        String::from_utf8(trace).unwrap(),
        format!(
            "edi-p3-edi-ha/v1 dispatch-started key={KEY} delivery_id={RUN} sha256=2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\n"
        )
    );
}

#[test]
fn held_intent_is_sealed_once_without_overwriting_a_previous_attempt() {
    let observer = configure(LAB_WRITER, ACCOUNT, RUN).unwrap().unwrap();
    let work = tempfile::tempdir_in(".").unwrap();
    let intent = work.path().join("dispatch-intent.raw");
    assert!(
        observer
            .seal_dispatch(work.path(), "wrong-key", RUN, b"synthetic body")
            .is_err()
    );
    assert!(!intent.exists());
    let payload = b"synthetic body";
    let raw = observer
        .seal_dispatch(work.path(), KEY, RUN, payload)
        .unwrap();
    assert_eq!(fs::read(&intent).unwrap(), raw);
    assert!(!raw.windows(payload.len()).any(|bytes| bytes == payload));
    assert_eq!(
        intent.metadata().unwrap().permissions().mode() & 0o777,
        0o400
    );
    assert_eq!(
        observer
            .seal_dispatch(work.path(), KEY, RUN, b"different body")
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&intent).unwrap(), raw);
}

fn configure(
    writer: &str,
    account: &str,
    run: &str,
) -> Result<Option<P3HaDiagnostics>, &'static str> {
    P3HaDiagnostics::configure(Some(OsStr::new(run)), writer, account)
}

#[test]
fn requires_an_explicit_plan_uuid_and_matching_dedicated_japan_east_assets() {
    assert!(
        P3HaDiagnostics::configure(None, WRITER, "p2account")
            .unwrap()
            .is_none()
    );
    assert!(
        P3HaDiagnostics::configure(None, LAB_WRITER, ACCOUNT)
            .unwrap()
            .is_none()
    );
    assert!(configure(LAB_WRITER, ACCOUNT, RUN).unwrap().is_some());

    for (writer, account) in [
        (WRITER.to_owned(), ACCOUNT),
        (LAB_WRITER.replace("abcdefghijklm", "abcdefghijkl"), ACCOUNT),
        (
            LAB_WRITER.replace("abcdefghijklm", "abcd-fghijklm"),
            ACCOUNT,
        ),
        (LAB_WRITER.replace(".rw.", ".ro."), ACCOUNT),
        (LAB_WRITER.replace("cluster-id", "-cluster-id"), ACCOUNT),
        (LAB_WRITER.replace("japaneast", "japanwest"), ACCOUNT),
        (format!("{LAB_WRITER}."), ACCOUNT),
        (LAB_WRITER.to_owned(), "stp3edihaabcdefghijklm0"),
        (LAB_WRITER.to_owned(), "stp3edihaabcdefghijkln"),
    ] {
        assert!(configure(&writer, account, RUN).is_err());
    }

    for invalid in [
        "",
        "00000000-0000-0000-0000-000000000000",
        &RUN.to_uppercase(),
        &RUN.replace('-', ""),
    ] {
        assert!(configure(LAB_WRITER, ACCOUNT, invalid).is_err());
    }
}

#[test]
fn correlates_only_watcher_keys_and_generated_ingress_orders() {
    let diagnostics = configure(LAB_WRITER, ACCOUNT, RUN).unwrap().unwrap();
    assert!(diagnostics.matches_key(KEY));
    assert!(diagnostics.matches_key(&format!("{}32", &KEY[..KEY.len() - 2])));
    for suffix in ["00", "1", "33", "0a", "01\n", "１２"] {
        assert!(!diagnostics.matches_key(&format!("{}{suffix}", &KEY[..KEY.len() - 2])));
    }
    assert!(!diagnostics.matches_key(&KEY.replace("01234567", "11234567")));
    assert!(!diagnostics.matches_key(&KEY.to_uppercase()));

    let order = json!({
        "message_key": KEY, "order_id": KEY, "quantity": 2, "unit_price_minor": 125,
        "currency": "JPY",
    });
    let key = |tenant, body: &serde_json::Value| {
        diagnostics.ingress_key(tenant, &serde_json::to_vec(body).unwrap())
    };
    assert_eq!(key(Tenant::A, &order).as_deref(), Some(KEY));
    assert!(key(Tenant::B, &order).is_none());
    for (field, value) in [
        ("order_id", json!("not-the-generated-order")),
        ("currency", json!("USD")),
        ("unit_price_minor", json!(1)),
        ("quantity", json!(0)),
    ] {
        let mut modified = order.clone();
        modified[field] = value;
        assert!(key(Tenant::A, &modified).is_none());
    }
    assert!(diagnostics.ingress_key(Tenant::A, b"{").is_none());
}

#[derive(Clone, Copy)]
enum Failure {
    Startup(&'static str),
    Statement(&'static str),
    RoleCheck(&'static str),
    Disconnect,
    Plaintext,
}

async fn observe_failure(operation: Operation<'static>, failure: Failure) -> Option<String> {
    let issuer = ca();
    let roots = issuer.pem();
    let acceptor = server(&issuer, &[&rustls::version::TLS13]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        assert_eq!(
            startup_message(&mut socket).await,
            80877103u32.to_be_bytes()
        );
        if matches!(failure, Failure::Plaintext) {
            socket.write_u8(b'N').await.unwrap();
            return;
        }
        socket.write_u8(b'S').await.unwrap();
        let mut stream = acceptor.accept(socket).await.unwrap();
        startup_message(&mut stream).await;
        let code = match failure {
            Failure::Startup(code) => code,
            Failure::Disconnect => return,
            Failure::Statement(code) | Failure::RoleCheck(code) => {
                stream
                    .write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")
                    .await
                    .unwrap();
                if matches!(failure, Failure::Statement(_)) {
                    assert_eq!(stream.read_u8().await.unwrap(), b'Q');
                    assert_eq!(startup_message(&mut stream).await, b"START TRANSACTION\0");
                } else {
                    for kind in [b'P', b'D', b'S'] {
                        assert_eq!(stream.read_u8().await.unwrap(), kind);
                        startup_message(&mut stream).await;
                    }
                }
                code
            }
            Failure::Plaintext => unreachable!(),
        };
        let fields =
            format!("SERROR\0C{code}\0Mprivate server message mentions 08006\0Dprivate detail\0\0");
        stream.write_u8(b'E').await.unwrap();
        stream.write_u32((4 + fields.len()) as u32).await.unwrap();
        stream.write_all(fields.as_bytes()).await.unwrap();
        if !matches!(failure, Failure::Startup(_)) {
            stream.write_all(b"Z\0\0\0\x05I").await.unwrap();
        }
        let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
    });
    let deadline = Duration::from_secs(3);
    let client = tokio::task::spawn_blocking(move || {
        if matches!(failure, Failure::Statement(_)) {
            let mut client = test_client(addr, WRITER, roots.as_bytes(), deadline).unwrap();
            return operation.line(&client.batch_execute("START TRANSACTION").unwrap_err());
        }
        let mut config = db_config(Tenant::A, WRITER, addr.ip());
        config.port(addr.port());
        let mut line = None;
        let result = connect_db(
            Tenant::A,
            config,
            tls_connector(roots.as_bytes()).unwrap(),
            deadline,
            |error| line = operation.line(error),
        );
        assert!(matches!(result, Err(Error::HorizonDbConnection)));
        line
    });
    let line = timeout(deadline * 2, client).await.unwrap().unwrap();
    timeout(deadline * 2, peer).await.unwrap().unwrap();
    line
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_actual_allowlisted_server_errors_produce_a_fixed_marker() {
    let ingress = Operation::Ingress(KEY);
    let apply = Operation::Apply(KEY);
    for (operation, failure, expected) in [
        (
            ingress,
            Failure::Startup("57P01"),
            Some(("ingress", "57P01")),
        ),
        (apply, Failure::Statement("08007"), Some(("apply", "08007"))),
        (
            ingress,
            Failure::Statement("08006"),
            Some(("ingress", "08006")),
        ),
        (ingress, Failure::Startup("28P01"), None),
        (apply, Failure::Statement("57014"), None),
        (apply, Failure::RoleCheck("57P01"), None),
        (apply, Failure::Plaintext, None),
        (ingress, Failure::Disconnect, None),
    ] {
        assert_eq!(
            observe_failure(operation, failure).await,
            expected.map(|(stage, code)| format!(
                "edi-p3-edi-ha/v1 at_stage={stage} key={KEY} sqlstate={code}"
            ))
        );
    }
}
