use super::*;
use azure_core::{
    Bytes,
    credentials::TokenRequestOptions,
    http::{StatusCode, Url, headers::Headers},
    time::OffsetDateTime,
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use std::{io::Write, os::unix::fs::symlink, process::Command, sync::atomic::AtomicUsize};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub(super) const WRITER: &str = "cluster-1.rw.clusterid.japaneast.horizondb.azure.com";
const OTHER_WRITER: &str = "cluster-2.rw.clusterid.japaneast.horizondb.azure.com";
const CLIENT_ID: &str = "4ac68564-24dc-457f-9f62-eb3fa0df3299";
const TEST_PASSWORD: &str = "synthetic-password";

pub(super) fn ca() -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

pub(super) fn server(
    ca: &CertifiedIssuer<'static, KeyPair>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> TlsAcceptor {
    let params = CertificateParams::new(vec![WRITER.into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = params.signed_by(&key, ca).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

#[test]
fn constructor_validates_configuration_locally() {
    let mut ca_pem = tempfile::NamedTempFile::new_in(".").unwrap();
    let configure = |host, id| HorizonDb::new(Tenant::A, host, id, ca_pem.path());
    assert!(matches!(
        configure(WRITER, CLIENT_ID),
        Err(Error::HorizonDbTls)
    ));
    ca_pem.write_all(ca().pem().as_bytes()).unwrap();

    let configure = |host, id| HorizonDb::new(Tenant::A, host, id, ca_pem.path());
    let connector = configure(WRITER, CLIENT_ID).unwrap();
    assert!(matches!(
        connector.connect(),
        Err(Error::HorizonDbConnection)
    ));
    let directory = tempfile::tempdir_in(".").unwrap();
    let alias = directory.path().join("trusted-ca.pem");
    symlink(ca_pem.path().canonicalize().unwrap(), &alias).unwrap();
    assert!(HorizonDb::new(Tenant::A, WRITER, CLIENT_ID, &alias).is_ok());
    let fifo = directory.path().join("not-a-file");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    assert!(matches!(
        HorizonDb::new(Tenant::A, WRITER, CLIENT_ID, &fifo),
        Err(Error::HorizonDbTls)
    ));
    for host in [
        "cluster.ro.id.japaneast.horizondb.azure.com",
        "cluster.rw.id.japaneast.privatelink.horizondb.azure.com",
        "cluster.rw.id.japaneast.horizondb.azure.cn",
        "cluster.rw.id.japaneast.horizondb.azure.com.evil.example",
        "cluster.rw.id.japaneast.horizondb.azure.com.",
        "cluster.rw.id.japaneast.horizondb.azure.com:5432",
        "cluster.rw.id.japaneast.horizondb.azure.com hostaddr=127.0.0.1",
        "cluster.rw..japaneast.horizondb.azure.com",
        "cluster.rw.id.-japaneast.horizondb.azure.com",
        "cluster.rw.id.japan_east.horizondb.azure.com",
        "127.0.0.1",
        "/var/run/postgresql",
    ] {
        assert!(matches!(
            configure(host, CLIENT_ID),
            Err(Error::InvalidInput)
        ));
    }
    for id in ["00000000-0000-0000-0000-000000000000", "not-a-client-id"] {
        assert!(matches!(configure(WRITER, id), Err(Error::InvalidInput)));
    }
}

#[derive(Debug)]
struct SyntheticCredential {
    token: Option<&'static str>,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl TokenCredential for SyntheticCredential {
    async fn get_token(
        &self,
        scopes: &[&str],
        options: Option<TokenRequestOptions<'_>>,
    ) -> azure_core::Result<AccessToken> {
        assert_eq!(
            scopes,
            &["https://ossrdbms-aad.database.windows.net/.default"]
        );
        assert!(options.is_none());
        self.calls.fetch_add(1, Ordering::Relaxed);
        let token = self
            .token
            .ok_or_else(|| azure_core::Error::from(ErrorKind::Credential))?;
        Ok(AccessToken::new(
            token,
            OffsetDateTime::from_unix_timestamp(4102444800).unwrap(),
        ))
    }
}

#[tokio::test]
async fn supplied_credential_is_lazy_and_errors_do_not_fall_back() {
    let mut ca_pem = tempfile::NamedTempFile::new_in(".").unwrap();
    let rejected = Arc::new(SyntheticCredential {
        token: None,
        calls: AtomicUsize::new(0),
    });
    assert!(matches!(
        HorizonDb::with_token_credential(Tenant::B, "bad.example", rejected.clone(), ca_pem.path()),
        Err(Error::InvalidInput)
    ));
    assert!(matches!(
        HorizonDb::with_token_credential(Tenant::B, WRITER, rejected.clone(), ca_pem.path()),
        Err(Error::HorizonDbTls)
    ));
    assert_eq!(rejected.calls.load(Ordering::Relaxed), 0);
    ca_pem.write_all(ca().pem().as_bytes()).unwrap();

    for token in [Some("synthetic-token"), Some(""), None] {
        let credential = Arc::new(SyntheticCredential {
            token,
            calls: AtomicUsize::new(0),
        });
        let db =
            HorizonDb::with_token_credential(Tenant::B, WRITER, credential.clone(), ca_pem.path())
                .unwrap();
        assert_eq!(credential.calls.load(Ordering::Relaxed), 0);
        match token {
            Some(expected) if !expected.is_empty() => {
                assert_eq!(db.request_token().await.unwrap().token.secret(), expected);
            }
            _ => assert!(matches!(
                db.request_token().await,
                Err(Error::HorizonDbCredential)
            )),
        }
        assert_eq!(credential.calls.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn held_writer_validates_and_pins_the_private_endpoint() {
    let mut ca_pem = tempfile::NamedTempFile::new_in(".").unwrap();
    let path = ca_pem.path().to_owned();
    let credential = Arc::new(SyntheticCredential {
        token: Some(TEST_PASSWORD),
        calls: AtomicUsize::new(0),
    });
    let configure =
        |host, ip| HorizonDb::with_held_token_credential(host, ip, credential.clone(), &path);
    let first = Ipv4Addr::new(10, 66, 0, 68);
    assert!(matches!(configure(WRITER, first), Err(Error::HorizonDbTls)));
    ca_pem.write_all(ca().pem().as_bytes()).unwrap();

    for ip in ["10.66.0.67", "10.66.0.127", "10.66.1.68", "127.0.0.1"] {
        assert!(matches!(
            configure(WRITER, ip.parse().unwrap()),
            Err(Error::InvalidInput)
        ));
    }
    for host in ["cluster.ro.id.japaneast.horizondb.azure.com", "127.0.0.1"] {
        assert!(matches!(configure(host, first), Err(Error::InvalidInput)));
    }

    for (calls, ip) in [first, Ipv4Addr::new(10, 66, 0, 126)]
        .into_iter()
        .enumerate()
    {
        let db = configure(WRITER, ip).unwrap();
        assert_eq!(credential.calls.load(Ordering::Relaxed), calls);
        let config = db.authenticated_config().await.unwrap();
        assert_eq!(config.get_hostaddrs(), &[IpAddr::V4(ip)]);
        assert!(matches!(
            config.get_hosts(),
            [postgres::config::Host::Tcp(host)] if host == WRITER
        ));
        assert_eq!(config.get_user(), Some("edi_tenant_a"));
        assert_eq!(config.get_dbname(), Some("edi_p2"));
    }
    assert_eq!(credential.calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn dedicated_configuration_keeps_role_and_database_bound_to_the_same_tenant() {
    let mut ca_pem = tempfile::NamedTempFile::new_in(".").unwrap();
    ca_pem.write_all(ca().pem().as_bytes()).unwrap();
    for (tenant, role, database) in [
        (Tenant::A, "edi_tenant_a", "edi_dbt_a"),
        (Tenant::B, "edi_tenant_b", "edi_dbt_b"),
    ] {
        let db = HorizonDb::from_validated_writer(
            TenancyMode::DatabasePerTenant,
            tenant,
            WRITER,
            Some(Ipv4Addr::new(10, 241, 1, 4)),
            ca_pem.path(),
            || {
                Ok(Arc::new(SyntheticCredential {
                    token: Some(TEST_PASSWORD),
                    calls: AtomicUsize::new(0),
                }))
            },
        )
        .unwrap();
        let config = db.authenticated_config().await.unwrap();
        assert_eq!(config.get_user(), Some(role));
        assert_eq!(config.get_dbname(), Some(database));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires the disposable PostgreSQL 17 tenancy fixtures"]
async fn managed_edi_contract_on_pg17() {
    use crate::{Acknowledgment, Receipt, Transport};
    use std::{
        os::unix::fs::{FileTypeExt, PermissionsExt},
        path::PathBuf,
    };

    let work = PathBuf::from(
        std::env::var_os("EDI_PG_SOCKET")
            .expect("run scripts/test-edi-local.sh --tenancy-contract"),
    );
    let target = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap()
        .join("target");
    assert_eq!(work.parent(), Some(target.as_path()));
    assert_eq!(work.canonicalize().unwrap(), work);
    assert!(
        work.file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("edi-local."))
            .is_some_and(
                |suffix| suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
            )
    );
    assert_eq!(
        work.symlink_metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    let socket = work.join(".s.PGSQL.5432").symlink_metadata().unwrap();
    assert!(socket.file_type().is_socket() && socket.permissions().mode() & 0o777 == 0o700);

    let mode = TenancyMode::from_env().unwrap();
    let mut ca_pem = tempfile::NamedTempFile::new_in(&work).unwrap();
    ca_pem.write_all(ca().pem().as_bytes()).unwrap();
    let raw = tempfile::tempdir_in(&work).unwrap();
    let key = "tenancy-contract";
    let mut tenant_a: Option<(String, Vec<u8>, String)> = None;

    for (tenant, quantity) in [(Tenant::A, 2), (Tenant::B, 3)] {
        let db = HorizonDb::from_validated_writer(
            mode,
            tenant,
            WRITER,
            Some(Ipv4Addr::LOCALHOST),
            ca_pem.path(),
            || {
                Ok(Arc::new(SyntheticCredential {
                    token: Some(TEST_PASSWORD),
                    calls: AtomicUsize::new(0),
                }))
            },
        )
        .unwrap();
        let placement = db.authenticated_config().await.unwrap();
        // Keep the managed database/user and startup options, but use only the disposable socket.
        let mut local = Config::new();
        local
            .host_path(&work)
            .user(placement.get_user().unwrap())
            .dbname(placement.get_dbname().unwrap())
            .options(placement.get_options().unwrap())
            .ssl_mode(SslMode::Disable);

        tokio::task::block_in_place(|| {
            let mut session =
                connect_db(tenant, local.clone(), db.tls, STARTUP_TIMEOUT, |_| {}).unwrap();
            let bytes = serde_json::to_vec(&serde_json::json!({
                "message_key": key, "order_id": "same-order", "quantity": quantity,
                "unit_price_minor": 125, "currency": "JPY",
            }))
            .unwrap();
            assert_eq!(
                session.receive(raw.path(), &bytes).unwrap(),
                Receipt::Stored
            );
            assert_eq!(
                session.receive(raw.path(), &bytes).unwrap(),
                Receipt::Duplicate
            );
            let claim = session
                .claim(key, Duration::from_secs(30))
                .unwrap()
                .unwrap();
            assert!(session.apply(raw.path(), &claim).unwrap());
            assert!(
                session
                    .claim(key, Duration::from_secs(30))
                    .unwrap()
                    .is_none()
            );
            let mut message = None;
            assert!(
                session
                    .publish(key, |event| {
                        message = Some((event.message_id().to_owned(), event.body().to_vec()));
                        Ok(())
                    })
                    .unwrap()
            );
            let (id, body) = message.unwrap();
            if let Some((foreign_id, foreign_body, foreign_ack)) = &tenant_a {
                assert!(matches!(
                    session.consume_message(foreign_id, foreign_body, || panic!(
                        "foreign delivery was settled"
                    )),
                    Err(Error::WrongTenant)
                ));
                assert!(matches!(
                    session.record_ack(foreign_ack, Acknowledgment::Functional, true),
                    Err(Error::UnknownDelivery)
                ));
            }
            assert!(session.consume_message(&id, &body, || Ok(())).unwrap());
            assert!(!session.consume_message(&id, &body, || Ok(())).unwrap());
            let delivery = session.start_delivery(key).unwrap().unwrap();
            let payload: serde_json::Value = serde_json::from_slice(delivery.payload()).unwrap();
            assert_eq!(payload["total_minor"], quantity * 125);
            let ack = delivery.delivery_id().to_owned();
            let confirmed = tenant == Tenant::A;
            let transport = if confirmed {
                Transport::Confirmed
            } else {
                Transport::Uncertain
            };
            session.finish_delivery(delivery, transport).unwrap();
            assert!(session.start_delivery(key).unwrap().is_none());
            for _ in 0..2 {
                session
                    .record_ack(&ack, Acknowledgment::Functional, true)
                    .unwrap();
            }
            assert!(matches!(
                session.record_ack(&ack, Acknowledgment::Functional, false),
                Err(Error::AckConflict)
            ));

            let mut reader = local.connect(postgres::NoTls).unwrap();
            let mut tx = reader.transaction().unwrap();
            tx.query_one(
                "SELECT set_config('edi.tenant_id', session_user, true)",
                &[],
            )
            .unwrap();
            let ledger = tx.query_one(
                "SELECT ARRAY[
                   (SELECT count(*) FROM edi.effect_ledger WHERE message_key = $1),
                   (SELECT count(*) FROM edi.delivery_attempt WHERE message_key = $1),
                   (SELECT count(*) FROM edi.ack WHERE message_key = $1 AND kind = 'transport'),
                   (SELECT count(*) FROM edi.ack WHERE message_key = $1 AND kind = 'functional' AND accepted)
                 ], (SELECT state FROM edi.delivery WHERE message_key = $1)",
                &[&key],
            ).unwrap();
            assert_eq!(
                ledger.get::<_, Vec<i64>>(0),
                [1, 1, i64::from(confirmed), 1]
            );
            assert_eq!(
                ledger.get::<_, &str>(1),
                if confirmed {
                    "transport_confirmed"
                } else {
                    "unknown"
                }
            );
            tx.commit().unwrap();
            if confirmed {
                tenant_a = Some((id, body, ack));
            }
        });
    }
}

#[test]
fn rejects_dns_answers_outside_the_private_endpoint_path() {
    let address = |ip| SocketAddr::new(ip, PORT);
    let private = address("10.2.3.4".parse().unwrap());
    let public = address("192.0.2.1".parse().unwrap());
    let loopback = address("127.0.0.1".parse().unwrap());
    assert_eq!(
        private_writer_address([private].into_iter()).unwrap(),
        private.ip()
    );
    assert!(private_writer_address([private, public].into_iter()).is_err());
    assert!(private_writer_address([loopback].into_iter()).is_err());
}

#[tokio::test]
async fn restricts_the_sdk_to_the_vm_identity_request_without_network() {
    #[derive(Debug)]
    struct InspectSdkRequest;

    #[async_trait::async_trait]
    impl HttpClient for InspectSdkRequest {
        async fn execute_request(&self, request: &Request) -> azure_core::Result<AsyncRawResponse> {
            assert!(is_vm_token_request(request, CLIENT_ID));
            let response = serde_json::json!({
                "access_token": "synthetic-token",
                "expires_on": "4102444800",
                "token_type": "Bearer",
                "resource": RESOURCE,
            });
            let body = Bytes::from(serde_json::to_vec(&response).unwrap());
            Ok(AsyncRawResponse::new(
                StatusCode::Ok,
                Headers::new(),
                Box::pin(futures_util::stream::once(future::ready(Ok(body)))),
            ))
        }
    }

    let credential = vm_credential(
        CLIENT_ID.to_owned(),
        Transport::new(Arc::new(InspectSdkRequest)),
    )
    .unwrap();
    let token = credential.get_token(&[SCOPE], None).await.unwrap();
    assert_eq!(token.token.secret(), "synthetic-token");

    let http = ImdsTransport {
        http: reqwest::Client::builder().build().unwrap(),
        client_id: CLIENT_ID.to_owned(),
    };
    let make_request = |endpoint: &str, id: &str| {
        let mut url = Url::parse(endpoint).unwrap();
        url.query_pairs_mut().extend_pairs([
            ("api-version", "2019-08-01"),
            ("resource", RESOURCE),
            ("client_id", id),
        ]);
        let mut request = Request::new(url, Method::Get);
        request.insert_header("metadata", "true");
        request
    };
    let vm_endpoint = "http://169.254.169.254/metadata/identity/oauth2/token";
    assert!(is_vm_token_request(
        &make_request(vm_endpoint, CLIENT_ID),
        CLIENT_ID
    ));

    let mut with_secret = make_request(vm_endpoint, CLIENT_ID);
    with_secret.insert_header("x-identity-header", "alternate-source-secret");
    for request in [
        make_request(
            "http://127.0.0.1:8/metadata/identity/oauth2/token",
            CLIENT_ID,
        ),
        make_request(vm_endpoint, "other-client"),
        make_request("http://169.254.169.254/imds", CLIENT_ID),
        make_request(
            "http://169.254.169.254/metadata/identity/oauth2/token?resource=other",
            CLIENT_ID,
        ),
        with_secret,
    ] {
        let result = http.execute_request(&request).await;
        assert!(matches!(result, Err(error) if matches!(error.kind(), ErrorKind::Credential)));
    }
}

pub(super) async fn startup_message(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let length = stream.read_u32().await.unwrap();
    assert!((4..4096).contains(&length));
    let mut body = vec![0; length as usize - 4];
    stream.read_exact(&mut body).await.unwrap();
    body
}

pub(super) fn test_client(
    addr: SocketAddr,
    host: &str,
    ca: &[u8],
    timeout: Duration,
) -> Result<postgres::Client, postgres::Error> {
    let mut config = db_config(Tenant::A, host, addr.ip());
    config.port(addr.port()).password(TEST_PASSWORD);
    config.connect(StartupTls {
        inner: tls_connector(ca).unwrap(),
        deadline: Instant::now() + timeout,
        startup: Arc::new(AtomicBool::new(true)),
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Peer {
    Matching,
    WrongHost,
    WrongCa,
    Unencrypted,
}

async fn check_tls(peer: Peer, version: &'static rustls::SupportedProtocolVersion) {
    let issuer = ca();
    let server = server(&issuer, &[version]);
    let roots = if peer == Peer::WrongCa {
        ca().pem()
    } else {
        issuer.pem()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        assert_eq!(
            startup_message(&mut socket).await,
            80877103u32.to_be_bytes()
        );
        if peer == Peer::Unencrypted {
            socket.write_u8(b'N').await.unwrap();
            assert_eq!(
                socket.read(&mut [0]).await.unwrap(),
                0,
                "client must not send plaintext"
            );
            return;
        }
        socket.write_u8(b'S').await.unwrap();
        let stream = server.accept(socket).await;
        if peer != Peer::Matching {
            assert!(stream.is_err());
            return;
        }
        let mut stream = stream.unwrap();
        assert_eq!(stream.get_ref().1.server_name(), Some(WRITER));
        let startup = startup_message(&mut stream).await;
        assert!(
            startup
                .windows(18)
                .any(|bytes| bytes == b"user\0edi_tenant_a\0")
        );
        assert!(
            startup
                .windows(16)
                .any(|bytes| bytes == b"database\0edi_p2\0")
        );
        stream.write_all(b"R\0\0\0\x08\0\0\0\x03").await.unwrap(); // AuthenticationCleartextPassword
        assert_eq!(stream.read_u8().await.unwrap(), b'p');
        assert_eq!(startup_message(&mut stream).await, b"synthetic-password\0");
        stream
            .write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")
            .await
            .unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'X');
    });
    let accepted = tokio::task::spawn_blocking(move || {
        let host = if peer == Peer::WrongHost {
            OTHER_WRITER
        } else {
            WRITER
        };
        test_client(addr, host, roots.as_bytes(), Duration::from_secs(5)).is_ok()
    })
    .await
    .unwrap();
    assert_eq!(accepted, peer == Peer::Matching);
    service.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_validates_sni_and_trust_before_sending_credentials() {
    check_tls(Peer::Matching, &rustls::version::TLS13).await;
    check_tls(Peer::Matching, &rustls::version::TLS12).await;
    for peer in [Peer::WrongHost, Peer::WrongCa, Peer::Unencrypted] {
        check_tls(peer, &rustls::version::TLS13).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn held_writer_dials_the_numeric_socket_and_requires_tls_13() {
    let issuer = ca();
    let mut ca_pem = tempfile::NamedTempFile::new_in(".").unwrap();
    ca_pem.write_all(issuer.pem().as_bytes()).unwrap();
    for (hostname, version, accepted) in [
        (WRITER, &rustls::version::TLS12, false),
        (OTHER_WRITER, &rustls::version::TLS13, false),
        (WRITER, &rustls::version::TLS13, true),
    ] {
        let server = server(&issuer, &[version]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let credential = Arc::new(SyntheticCredential {
            token: Some(TEST_PASSWORD),
            calls: AtomicUsize::new(0),
        });
        let mut db = HorizonDb::with_held_token_credential(
            hostname,
            Ipv4Addr::new(10, 66, 0, 68),
            credential,
            ca_pem.path(),
        )
        .unwrap();
        // The public constructor rejects loopback; replace only the destination for this fixture.
        db.private_endpoint = Some(Ipv4Addr::LOCALHOST);
        let mut config = db.authenticated_config().await.unwrap();
        config.port(port);

        let client = tokio::task::spawn_blocking(move || {
            connect_db(db.tenant, config, db.tls, Duration::from_secs(5), |_| {})
        });
        let service = async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            assert_eq!(
                startup_message(&mut socket).await,
                80877103u32.to_be_bytes()
            );
            socket.write_u8(b'S').await.unwrap();
            let stream = server.accept(socket).await;
            if !accepted {
                assert!(stream.is_err());
                return;
            }
            let mut stream = stream.unwrap();
            assert_eq!(stream.get_ref().1.server_name(), Some(WRITER));
            startup_message(&mut stream).await;
            stream.write_all(b"R\0\0\0\x08\0\0\0\x03").await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'p');
            assert_eq!(startup_message(&mut stream).await, b"synthetic-password\0");
            stream
                .write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")
                .await
                .unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'P');
            let query = startup_message(&mut stream).await;
            let roles = b"FROM pg_catalog.pg_roles";
            assert!(query.windows(roles.len()).any(|bytes| bytes == roles));
        };
        let (result, ()) = time::timeout(Duration::from_secs(8), async {
            tokio::join!(client, service)
        })
        .await
        .unwrap();
        // The fixture closes before answering the startup authorization query.
        assert!(matches!(result.unwrap(), Err(Error::HorizonDbConnection)));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn startup_deadline_covers_ssl_request_tls_handshake_and_authentication() {
    let issuer = ca();
    let server = server(&issuer, &[&rustls::version::TLS13]);
    let roots = issuer.pem();
    for (allow_tls, complete_handshake) in [(false, false), (true, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = server.clone();
        let service = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            assert_eq!(
                startup_message(&mut socket).await,
                80877103u32.to_be_bytes()
            );
            if allow_tls {
                socket.write_u8(b'S').await.unwrap();
            }
            if complete_handshake {
                let mut stream = server.accept(socket).await.unwrap();
                startup_message(&mut stream).await;
                future::pending::<()>().await;
            } else {
                future::pending::<()>().await;
            }
        });
        let roots = roots.clone();
        let client = tokio::task::spawn_blocking(move || {
            test_client(addr, WRITER, roots.as_bytes(), Duration::from_millis(250)).is_err()
        });
        let result = time::timeout(Duration::from_secs(3), client).await;
        service.abort();
        assert!(result.unwrap().unwrap());
    }
}
