use super::{DATABASE, PORT, StartupTls, read_pem, tls_connector_with_versions, valid_writer};
use crate::Tenant;
use postgres::{
    Config, IsolationLevel, SimpleQueryMessage,
    config::{SslMode, SslNegotiation},
};
use std::{
    env,
    ffi::OsString,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr},
    panic,
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::time::Instant;

const INVENTORY: &str = include_str!("../../labs/p3/edi-ha/sql-observer/inventory.sql");
const MAX_TIMEOUT_MS: u64 = 45_000;
const MAX_TOKEN: usize = 16_384;
const MAX_RESULT: usize = 65_536;

struct Arguments {
    tenant: Tenant,
    fqdn: String,
    addr: Ipv4Addr,
    ca: PathBuf,
    timeout: Duration,
}

impl Arguments {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let tenant = match args.next()?.to_str()? {
            "a" => Tenant::A,
            "b" => Tenant::B,
            _ => return None,
        };
        let fqdn = args.next()?.into_string().ok()?;
        let addr: Ipv4Addr = args.next()?.to_str()?.parse().ok()?;
        let ca = PathBuf::from(args.next()?);
        let timeout = args.next()?;
        let millis = timeout.to_str()?;
        if args.next().is_some()
            || !valid_observer_writer(&fqdn)
            || !matches!(addr.octets(), [10, 66, 0, 68..=126])
            || !ca.is_absolute()
            || !millis.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let timeout = millis.parse().ok()?;
        (1..=MAX_TIMEOUT_MS).contains(&timeout).then(|| Self {
            tenant,
            fqdn,
            addr,
            ca,
            timeout: Duration::from_millis(timeout),
        })
    }
}

fn valid_observer_writer(host: &str) -> bool {
    valid_writer(host)
        && host.ends_with(".japaneast.horizondb.azure.com")
        && host
            .split_once('.')
            .and_then(|(cluster, _)| cluster.strip_prefix("azhdp3ediha"))
            .is_some_and(|suffix| {
                suffix.len() == 13
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
}

fn disable_dumps() -> bool {
    // Both UID checks matter if the binary is accidentally installed setuid.
    // SAFETY: These calls have no pointers except for the initialized rlimit.
    unsafe {
        if libc::getuid() == 0 || libc::geteuid() == 0 {
            return false;
        }
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            let zero: libc::c_ulong = 0;
            if libc::prctl(libc::PR_SET_DUMPABLE, zero, zero, zero, zero) != 0 {
                return false;
            }
        }
    }
    true
}

fn read_token(input: impl Read) -> Option<String> {
    let mut token = Vec::new();
    input
        .take((MAX_TOKEN + 1) as u64)
        .read_to_end(&mut token)
        .ok()?;
    if token.len() > MAX_TOKEN {
        return None;
    }
    let token = String::from_utf8(token).ok()?;
    let mut segments = token.split('.');
    for _ in 0..3 {
        let segment = segments.next()?;
        if segment.is_empty()
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
    }
    segments.next().is_none().then_some(token)
}

fn bounded_inventory(messages: &[SimpleQueryMessage], token: &str) -> Option<String> {
    let [
        SimpleQueryMessage::RowDescription(columns),
        SimpleQueryMessage::Row(row),
        SimpleQueryMessage::CommandComplete(1),
    ] = messages
    else {
        return None;
    };
    if columns.len() != 1 {
        return None;
    }
    let json = row.try_get(0).ok()??;
    // The approved fixture fields are ASCII and never need JSON escapes.
    if json.len() > MAX_RESULT
        || !json.is_ascii()
        || json.contains(['\r', '\n', '\\'])
        || json.contains(token)
    {
        return None;
    }
    serde_json::from_str::<serde_json::Value>(json)
        .ok()?
        .is_object()
        .then(|| json.to_owned())
}

fn checkout(
    tenant: Tenant,
    fqdn: &str,
    addr: SocketAddr,
    ca: &[u8],
    token: &str,
    deadline: Instant,
) -> Option<String> {
    let tls = tls_connector_with_versions(ca, &[&rustls::version::TLS13]).ok()?;
    let (login, scope) = match tenant {
        Tenant::A => ("edi_observer_a", "SET LOCAL edi.tenant_id = 'edi_tenant_a'"),
        Tenant::B => ("edi_observer_b", "SET LOCAL edi.tenant_id = 'edi_tenant_b'"),
    };
    let remaining = deadline.checked_duration_since(Instant::now())?;
    let mut config = Config::new();
    config
        .host(fqdn)
        .hostaddr(addr.ip()) // The single numeric address is dialed; host is only for TLS.
        .port(addr.port())
        .dbname(DATABASE)
        .user(login)
        .password(token)
        .application_name("edi-p3-sql-observer")
        .ssl_mode(SslMode::Require)
        // StartupTls sends the standard PostgreSQL SSLRequest before the TLS handshake.
        .ssl_negotiation(SslNegotiation::Direct)
        .connect_timeout(remaining)
        .options(
            "-c default_transaction_read_only=on -c search_path=pg_catalog -c row_security=on \
             -c statement_timeout=45000 -c idle_in_transaction_session_timeout=45000",
        )
        .notice_callback(|_| {});
    let mut db = config
        .connect(StartupTls {
            inner: tls,
            deadline,
            startup: Arc::new(AtomicBool::new(true)),
        })
        .ok()?;
    drop(config);
    let mut tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .ok()?;
    let inventory = tx
        .batch_execute(scope)
        .and_then(|()| tx.simple_query(INVENTORY))
        .ok()
        .and_then(|messages| bounded_inventory(&messages, token));
    // Keep StartupTls's stream deadline enabled through rollback and disconnect.
    tx.rollback().ok()?;
    db.close().ok()?;
    if Instant::now() >= deadline {
        return None;
    }
    inventory
}

fn observe(args: Arguments) -> Option<String> {
    let deadline = Instant::now() + args.timeout;
    let ca = read_pem(&args.ca).ok()?;
    let token = read_token(io::stdin().lock())?;
    checkout(
        args.tenant,
        &args.fqdn,
        (args.addr, PORT).into(),
        &ca,
        &token,
        deadline,
    )
}

pub(super) fn run() -> ExitCode {
    panic::set_hook(Box::new(|_| {}));
    let result = panic::catch_unwind(|| {
        if !disable_dumps() {
            return None;
        }
        observe(Arguments::parse(env::args_os().skip(1))?)
    });
    if let Ok(Some(json)) = result {
        let mut output = io::stdout().lock();
        if output.write_all(json.as_bytes()).is_ok() && output.flush().is_ok() {
            return ExitCode::SUCCESS;
        }
    }
    let _ = writeln!(io::stderr().lock(), "edi-p3-sql-observer: failed");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::horizondb::{
        PG_SSL_REQUEST,
        tests::{WRITER, ca, server, startup_message},
    };
    use rustls::version::{TLS12, TLS13};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time,
    };

    const LAB_WRITER: &str = "azhdp3ediha01abcde234fgh.rw.lab-1.japaneast.horizondb.azure.com";
    const TOKEN: &str = "mock_header.mock-claims.mock-signature";
    const TEST_RESULT: &str = r#"{"session":{},"tables":{}}"#;

    #[test]
    fn cli_rejects_addresses_and_options_outside_the_observer_allowlist() {
        let valid = ["a", LAB_WRITER, "10.66.0.68", "/ca.pem", "1"];
        let parse = |values: &[&str]| Arguments::parse(values.iter().map(OsString::from));
        assert!(parse(&valid).is_some());
        assert!(parse(&["b", LAB_WRITER, "10.66.0.126", "/ca.pem", "45000"]).is_some());
        for (index, bad) in [
            (0, "A"),
            (0, "edi_observer_a"),
            (1, WRITER),
            (
                1,
                "azhdp3ediha01abcde234fgh.ro.lab-1.japaneast.horizondb.azure.com",
            ),
            (
                1,
                "azhdp3ediha01abcde234fgh.rw.-lab.japaneast.horizondb.azure.com",
            ),
            (
                1,
                "azhdp3ediha01abcde234fgh.rw.lab-1.japanwest.horizondb.azure.com",
            ),
            (
                1,
                "azhdp3ediha01abcde234fghX.rw.lab-1.japaneast.horizondb.azure.com",
            ),
            (
                1,
                "azhdp3ediha01abcde234fg.rw.lab-1.japaneast.horizondb.azure.com",
            ),
            (2, "10.66.0.67"),
            (2, "10.66.0.127"),
            (2, "10.66.1.68"),
            (2, "127.0.0.1"),
            (2, "::ffff:10.66.0.68"),
            (2, "10.66.0.68:5432"),
            (3, "ca.pem"),
            (4, "0"),
            (4, "+1"),
            (4, "1.0"),
            (4, "1 "),
            (4, "45001"),
        ] {
            let mut args = valid;
            args[index] = bad;
            assert!(parse(&args).is_none());
        }
        assert!(parse(&valid[..4]).is_none());
        let mut extra = valid.to_vec();
        extra.push("extra");
        assert!(parse(&extra).is_none());
    }

    #[test]
    fn token_accepts_only_three_unpadded_ascii_segments_at_eof() {
        assert_eq!(read_token(TOKEN.as_bytes()).as_deref(), Some(TOKEN));
        for invalid in [
            "", "a.b", "a.b.c.d", "a..c", ".b.c", "a.b.", "a.b.c=", "a.b.+", "a.b.c\n", "a.b. c",
            "a.b.ü",
        ] {
            assert!(read_token(invalid.as_bytes()).is_none());
        }
        let mut max = format!("a.b.{}", "c".repeat(MAX_TOKEN - 4));
        assert!(read_token(max.as_bytes()).is_some());
        max.push('c');
        assert!(read_token(max.as_bytes()).is_none());
    }

    async fn ssl_request(socket: &mut TcpStream) {
        let mut request = [0; PG_SSL_REQUEST.len()];
        socket.read_exact(&mut request).await.unwrap();
        assert_eq!(request, PG_SSL_REQUEST);
    }

    async fn expect_query(stream: &mut (impl AsyncRead + Unpin), sql: &str) {
        assert_eq!(stream.read_u8().await.unwrap(), b'Q');
        assert_eq!(stream.read_u32().await.unwrap() as usize, 5 + sql.len());
        let mut request = vec![0; sql.len() + 1];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request.pop(), Some(0));
        assert_eq!(request, sql.as_bytes());
    }

    async fn message(stream: &mut (impl AsyncWrite + Unpin), kind: u8, body: &[u8]) {
        stream.write_u8(kind).await.unwrap();
        stream.write_u32((body.len() + 4) as u32).await.unwrap();
        stream.write_all(body).await.unwrap();
    }

    async fn command_complete(stream: &mut (impl AsyncWrite + Unpin), tag: &[u8], status: &[u8]) {
        message(stream, b'C', tag).await;
        message(stream, b'Z', status).await;
    }

    async fn synthetic_snapshot(
        tenant: Tenant,
        json: String,
        stall_rollback: bool,
    ) -> Option<String> {
        let authority = ca();
        let tls = server(&authority, &[&TLS13]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            ssl_request(&mut socket).await;
            socket.write_u8(b'S').await.unwrap();
            let mut stream = tls.accept(socket).await.unwrap();
            assert_eq!(stream.get_ref().1.server_name(), Some(WRITER));
            let startup = startup_message(&mut stream).await;
            let login = match tenant {
                Tenant::A => b"user\0edi_observer_a\0",
                Tenant::B => b"user\0edi_observer_b\0",
            };
            assert!(startup.windows(login.len()).any(|field| field == login));
            assert!(
                startup
                    .windows(16)
                    .any(|field| field == b"database\0edi_p2\0")
            );
            message(&mut stream, b'R', &3u32.to_be_bytes()).await;
            assert_eq!(stream.read_u8().await.unwrap(), b'p');
            assert_eq!(
                startup_message(&mut stream).await,
                format!("{TOKEN}\0").as_bytes()
            );
            message(&mut stream, b'R', &0u32.to_be_bytes()).await;
            message(&mut stream, b'Z', b"I").await;

            expect_query(
                &mut stream,
                "START TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
            )
            .await;
            command_complete(&mut stream, b"START TRANSACTION\0", b"T").await;
            let scope = format!("SET LOCAL edi.tenant_id = '{}'", tenant.role());
            expect_query(&mut stream, &scope).await;
            command_complete(&mut stream, b"SET\0", b"T").await;
            expect_query(&mut stream, INVENTORY).await;
            // RowDescription: one JSON column in text format.
            message(
                &mut stream,
                b'T',
                b"\0\x01json\0\0\0\0\0\0\0\0\0\0\x72\xff\xff\xff\xff\xff\xff\0\0",
            )
            .await;
            let mut row = vec![0, 1];
            row.extend_from_slice(&(json.len() as u32).to_be_bytes());
            row.extend_from_slice(json.as_bytes());
            message(&mut stream, b'D', &row).await;
            command_complete(&mut stream, b"SELECT 1\0", b"T").await;

            expect_query(&mut stream, "ROLLBACK").await;
            if stall_rollback {
                assert!(matches!(
                    time::timeout(Duration::from_secs(3), stream.read_u8()).await,
                    Ok(Err(_))
                ));
            } else {
                command_complete(&mut stream, b"ROLLBACK\0", b"I").await;
                assert_eq!(stream.read_u8().await.unwrap(), b'X');
                assert_eq!(startup_message(&mut stream).await, b"");
            }
        });
        let limit = if stall_rollback { 700 } else { 5_000 };
        let result = tokio::task::spawn_blocking(move || {
            checkout(
                tenant,
                WRITER,
                addr,
                authority.pem().as_bytes(),
                TOKEN,
                Instant::now() + Duration::from_millis(limit),
            )
        })
        .await
        .unwrap();
        peer.await.unwrap();
        result
    }

    #[tokio::test]
    async fn uses_one_tls13_transaction_with_the_derived_login_scope_and_fixed_query() {
        for tenant in [Tenant::A, Tenant::B] {
            assert_eq!(
                synthetic_snapshot(tenant, TEST_RESULT.to_owned(), false)
                    .await
                    .as_deref(),
                Some(TEST_RESULT)
            );
        }
    }

    #[test]
    #[ignore = "requires the disposable PostgreSQL 17 SSL fixture in sql-observer/test_postgres.py"]
    fn reads_real_pg17_over_tls13_with_scram() {
        use sha2::{Digest, Sha256};
        use std::io::BufRead;

        let port = env::var("P3_OBSERVER_TEST_PORT").unwrap().parse().unwrap();
        let trust = std::fs::read(env::var_os("P3_OBSERVER_TEST_CA").unwrap()).unwrap();
        let tokens: Vec<_> = io::stdin().lock().lines().map(Result::unwrap).collect();
        assert_eq!(tokens.len(), 2);
        let addr = (Ipv4Addr::LOCALHOST, port).into();
        let read = |tenant, token: &str| {
            checkout(
                tenant,
                LAB_WRITER,
                addr,
                &trust,
                token,
                Instant::now() + Duration::from_secs(5),
            )
        };
        for ((tenant, suffix), token) in [(Tenant::A, "a"), (Tenant::B, "b")]
            .into_iter()
            .zip(&tokens)
        {
            let raw = read(tenant, token).expect("fixture SQL checkout failed");
            let result: serde_json::Value = serde_json::from_str(&raw).unwrap();
            let session = &result["session"];
            let login = format!("edi_observer_{suffix}");
            assert_eq!(session["user"], login);
            assert_eq!(session["session_user"], login);
            assert_eq!(session["scope"], tenant.role());
            assert_eq!(session["server_major"], 17);
            assert_eq!(session["read_only"], true);
            let tables = result["tables"].as_object().unwrap();
            assert_eq!(tables.len(), 10);
            let key = format!("synthetic-{suffix}");
            for (table, data) in tables {
                let rows = data.as_array().unwrap();
                assert_eq!(rows.len(), 1, "{table}");
                assert_eq!(rows[0][0], tenant.role(), "{table}");
                assert_eq!(rows[0][2], key, "{table}");
                assert_eq!(session["row_security"][table], true, "{table}");
            }
            assert_eq!(
                tables["outbox"][0][4],
                format!("{:x}", Sha256::digest(key.as_bytes()))
            );
        }
        assert!(read(Tenant::A, &tokens[1]).is_none());
    }

    #[tokio::test]
    async fn rejects_invalid_oversized_or_unrolled_back_results() {
        let prefix = r#"{"value":""#;
        let at_limit = format!("{prefix}{}\"}}", "a".repeat(MAX_RESULT - prefix.len() - 2));
        assert_eq!(at_limit.len(), MAX_RESULT);
        assert!(
            synthetic_snapshot(Tenant::A, at_limit.clone(), false)
                .await
                .is_some()
        );
        let oversized = format!(" {at_limit}");
        for value in [
            oversized,
            "not json".into(),
            format!(r#"{{"echo":"{TOKEN}"}}"#),
            format!(r#"{{"echo":["{}"]}}"#, TOKEN.replace('.', r"\u002e")),
        ] {
            assert!(synthetic_snapshot(Tenant::A, value, false).await.is_none());
        }
        assert!(
            synthetic_snapshot(Tenant::B, TEST_RESULT.to_owned(), true)
                .await
                .is_none()
        );
    }

    #[derive(PartialEq)]
    enum Rejection {
        WrongCa,
        WrongName,
        OldTls,
        NoTls,
    }

    #[tokio::test]
    async fn refuses_wrong_trust_name_old_tls_and_plaintext_without_reconnecting() {
        use Rejection::*;
        for rejection in [WrongCa, WrongName, OldTls, NoTls] {
            let authority = ca();
            let tls = server(
                &authority,
                &[if rejection == OldTls { &TLS12 } else { &TLS13 }],
            );
            let pinned = if rejection == WrongCa {
                ca().pem()
            } else {
                authority.pem()
            };
            let host = if rejection == WrongName {
                LAB_WRITER
            } else {
                WRITER
            };
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client = tokio::task::spawn_blocking(move || {
                checkout(
                    Tenant::A,
                    host,
                    addr,
                    pinned.as_bytes(),
                    TOKEN,
                    Instant::now() + Duration::from_secs(5),
                )
            });
            let (mut socket, _) = listener.accept().await.unwrap();
            ssl_request(&mut socket).await;
            if rejection == NoTls {
                socket.write_u8(b'N').await.unwrap();
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            } else {
                socket.write_u8(b'S').await.unwrap();
                assert!(tls.accept(socket).await.is_err());
            }
            assert!(client.await.unwrap().is_none());
            assert!(
                time::timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
        }
    }
}
