use super::{LEASE, Lab, count, envelope};
use edi_local::{Acknowledgment, Tenant, Transport};
use serde_json::json;
use std::io::{BufRead, BufReader, Write, read_to_string};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::{fs, thread, time::Duration};
use tempfile::TempDir;

#[cfg(feature = "partner-https")]
use super::durable_routing::{RecoveryLeg, RecoveryRouting};
#[cfg(feature = "partner-https")]
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::SystemTime,
};
#[cfg(feature = "partner-https")]
use tokio::{
    io::copy_bidirectional, net::TcpListener, net::TcpStream, runtime::Runtime, sync::oneshot,
};

const JSON: &str = "Content-Type: application/json";

pub(super) struct LoopbackHttps {
    child: Child,
    endpoint: String,
}

impl Drop for LoopbackHttps {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl LoopbackHttps {
    pub(super) fn start_gateway(lab: &Lab, tls: &TlsFixture) -> Self {
        Self::start_local_gateway(&lab.socket, lab.raw.path(), tls)
    }

    pub(super) fn start_local_gateway(socket: &Path, raw: &Path, tls: &TlsFixture) -> Self {
        Self::start_command(Self::local_gateway_command(socket, raw, tls), "")
    }

    #[cfg(feature = "partner-https")]
    pub(super) fn orders_url(&self) -> String {
        format!("{}/orders", self.endpoint)
    }

    #[cfg(feature = "partner-https")]
    pub(super) fn recovered_ingress(
        &self,
        runtime: &Runtime,
        routing: &RecoveryRouting,
    ) -> LoopbackRelay {
        let peer = self
            .endpoint
            .strip_prefix("https://")
            .unwrap()
            .parse()
            .unwrap();
        LoopbackRelay::start(
            runtime,
            peer,
            "/orders",
            routing,
            RecoveryLeg::RecoveredIngress,
        )
    }

    #[cfg(feature = "partner-https")]
    pub(super) fn stop(&mut self) {
        assert!(self.child.try_wait().expect("check gateway").is_none());
        self.child.kill().expect("stop gateway");
        self.child.wait().expect("reap gateway");
    }

    fn local_gateway_command(socket: &Path, raw: &Path, tls: &TlsFixture) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_edi-local-gateway"));
        command
            .env_remove("EDI_DEPLOYMENT_PROFILE")
            .arg(socket)
            .arg(raw);
        Self::gateway_command(command, tls)
    }

    fn gateway_command(mut command: Command, tls: &TlsFixture) -> Command {
        command
            .arg(&tls.certificate)
            .arg(tls.dir.path().join("key.pem"))
            .arg(tls.dir.path().join("credentials.json"));
        command
    }

    fn start_command(command: Command, suffix: &str) -> Self {
        let (mut server, url) = Self::launch_command(command);
        let port = url
            .trim()
            .strip_prefix("https://127.0.0.1:")
            .and_then(|value| value.strip_suffix(suffix))
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .expect("HTTPS fixture must report a loopback port and the expected path");
        server.endpoint = format!("https://127.0.0.1:{port}{suffix}");
        server
    }

    fn launch_command(mut command: Command) -> (Self, String) {
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start loopback HTTPS fixture");
        let mut server = Self {
            child,
            endpoint: String::new(),
        };
        let stdout = server.child.stdout.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
            let _ = sender.send(result);
        });
        let url = receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("HTTPS fixture did not become ready")
            .expect("read fixture readiness");
        (server, url)
    }
}

#[cfg(feature = "partner-https")]
pub(super) struct LoopbackRelay {
    endpoint: String,
    stop: oneshot::Sender<()>,
    denied: Arc<AtomicUsize>,
    relay: tokio::task::JoinHandle<io::Result<()>>,
}

#[cfg(feature = "partner-https")]
impl LoopbackRelay {
    fn start(
        runtime: &Runtime,
        peer: SocketAddr,
        path: &str,
        routing: &RecoveryRouting,
        leg: RecoveryLeg,
    ) -> Self {
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
        let listener = runtime
            .block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind loopback route");
        let endpoint = format!("https://{}{path}", listener.local_addr().unwrap());
        let (stop, mut shutdown) = oneshot::channel();
        let routing = routing.clone();
        let denied = Arc::new(AtomicUsize::new(0));
        let refusals = Arc::clone(&denied);
        let relay = runtime.spawn(async move {
            loop {
                let (mut client, _) = tokio::select! {
                    biased;
                    _ = &mut shutdown => return Ok(()),
                    accepted = listener.accept() => accepted?,
                };
                match routing.admits(leg) {
                    Ok(true) => {}
                    result => {
                        if let Err(error) = result {
                            eprintln!("loopback routing authority unavailable: {error}");
                        }
                        refusals.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                }
                tokio::time::timeout(Duration::from_secs(8), async {
                    let mut remote = TcpStream::connect(peer).await?;
                    copy_bidirectional(&mut client, &mut remote).await?;
                    Ok::<_, io::Error>(())
                })
                .await??;
            }
        });
        Self {
            endpoint,
            stop,
            denied,
            relay,
        }
    }

    pub(super) fn url(&self) -> &str {
        &self.endpoint
    }

    pub(super) fn finish(self, runtime: &Runtime) {
        drop(self.stop);
        runtime
            .block_on(self.relay)
            .expect("join loopback relay")
            .expect("relay loopback HTTPS");
    }
}

#[cfg(feature = "partner-https")]
pub(super) struct LoopbackPartner {
    // Reap the server before removing its private files.
    server: LoopbackHttps,
    dir: TempDir,
    ca: PathBuf,
    journal: PathBuf,
}

#[cfg(feature = "partner-https")]
impl LoopbackPartner {
    pub(super) fn start(mode: &str) -> Self {
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};

        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("server.pem");
        let key_path = dir.path().join("server-key.pem");
        let ca = dir.path().join("ca.pem");
        let mut roots = CertificateParams::default();
        roots.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(roots, KeyPair::generate().unwrap()).unwrap();
        let private_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .signed_by(&private_key, &issuer)
            .unwrap();
        private_file(&cert_path, &leaf.pem());
        private_file(&key_path, &private_key.serialize_pem());
        private_file(&ca, &issuer.pem());

        let journal = dir.path().join("deliveries.jsonl");
        let mut command = Command::new("python3");
        command
            .args(["-I", "-B", "labs/p2-delivery/partner.py"])
            .arg(&cert_path)
            .arg(&key_path)
            .arg(&journal)
            .arg(mode);
        let server = LoopbackHttps::start_command(command, "/deliveries");
        Self {
            server,
            dir,
            ca,
            journal,
        }
    }

    pub(super) fn journal(&self) -> &Path {
        &self.journal
    }

    pub(super) fn dispatch(&self, socket: &Path, tenant: &str, key: &str) -> Output {
        self.dispatch_at(&self.server.endpoint, socket, tenant, key)
    }

    pub(super) fn egress_routes(
        &self,
        runtime: &Runtime,
        routing: &RecoveryRouting,
    ) -> (LoopbackRelay, LoopbackRelay) {
        let peer = self
            .server
            .endpoint
            .strip_prefix("https://")
            .unwrap()
            .strip_suffix("/deliveries")
            .unwrap()
            .parse()
            .unwrap();
        (
            LoopbackRelay::start(
                runtime,
                peer,
                "/deliveries",
                routing,
                RecoveryLeg::SourceEgress,
            ),
            LoopbackRelay::start(
                runtime,
                peer,
                "/deliveries",
                routing,
                RecoveryLeg::RecoveredEgress,
            ),
        )
    }

    pub(super) fn dispatch_through(
        &self,
        route: &LoopbackRelay,
        socket: &Path,
        tenant: &str,
        key: &str,
    ) -> Output {
        self.dispatch_at(&route.endpoint, socket, tenant, key)
    }

    fn dispatch_at(&self, endpoint: &str, socket: &Path, tenant: &str, key: &str) -> Output {
        Self::dispatch_command(socket, tenant, key)
            .args(["--send", endpoint])
            .arg(&self.ca)
            .output()
            .expect("run loopback partner dispatcher")
    }

    pub(super) fn assert_fenced(&self, route: &LoopbackRelay) -> SystemTime {
        let before = route.denied.load(Ordering::SeqCst);
        let (_, reply) = self.request(route, "00000000-0000-4000-8000-000000000000", b"{}");
        let error = reply.expect_err("the fenced route reached HTTPS");
        assert!(error.is_connect() && !error.is_timeout(), "{error:?}");
        assert_eq!(route.denied.load(Ordering::SeqCst), before + 1);
        SystemTime::now()
    }

    pub(super) fn send_observed(
        &self,
        route: &LoopbackRelay,
        delivery: &edi_local::Delivery,
    ) -> SystemTime {
        let id = delivery.delivery_id();
        let (sent_at, reply) = self.request(route, id, delivery.payload());
        let reply = reply.expect("send to loopback partner");
        assert_eq!(reply.status(), reqwest::StatusCode::NO_CONTENT);
        let mut echoes = reply.headers().get_all("x-edi-delivery-id").iter();
        assert!(
            echoes
                .next()
                .is_some_and(|echo| echo.as_bytes() == id.as_bytes())
                && echoes.next().is_none(),
            "loopback partner must echo exactly one matching delivery ID"
        );
        sent_at
    }

    fn request(
        &self,
        route: &LoopbackRelay,
        id: &str,
        payload: &[u8],
    ) -> (SystemTime, Result<reqwest::Response, reqwest::Error>) {
        use reqwest::{Certificate, Client, header::CONTENT_TYPE};
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("start loopback sender runtime")
            .block_on(async {
                let ca = Certificate::from_pem(&fs::read(&self.ca).expect("read loopback CA"))
                    .expect("parse loopback CA");
                let client = Client::builder()
                    .tls_backend_rustls()
                    .tls_certs_only([ca])
                    .https_only(true)
                    .http1_only()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .pool_max_idle_per_host(0)
                    .timeout(Duration::from_secs(5))
                    .build()
                    .expect("build loopback sender client");
                let request = client
                    .post(&route.endpoint)
                    .header(CONTENT_TYPE, "application/json")
                    .header("x-edi-delivery-id", id)
                    .body(payload.to_vec());
                let sent_at = SystemTime::now();
                (sent_at, request.send().await)
            })
    }

    fn dispatch_command(socket: &Path, tenant: &str, key: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_edi-p2-dispatch"));
        command
            .env_remove("EDI_DEPLOYMENT_PROFILE")
            .arg(socket)
            .args([tenant, key]);
        command
    }
}

pub(super) struct TlsFixture {
    dir: TempDir,
    certificate: PathBuf,
}

impl TlsFixture {
    pub(super) fn new(partners: bool) -> Self {
        let tls = Self::with_new_certificate(tempfile::tempdir().unwrap());
        let token = || {
            let result = Command::new("openssl")
                .args(["rand", "-hex", "32"])
                .output()
                .unwrap();
            assert!(result.status.success(), "OpenSSL token generation failed");
            String::from_utf8(result.stdout).unwrap().trim().to_owned()
        };
        let a = token();
        let b = token();
        let mut credentials = json!({ "tenant_a": a, "tenant_b": b });
        if partners {
            let a = token();
            let b = token();
            credentials["partner_a"] = json!(a);
            credentials["partner_b"] = json!(b);
            tls.bearer_file("partner-a.header", &a);
            tls.bearer_file("partner-b.header", &b);
            private_file(
                &tls.dir.path().join("ambiguous-partner.header"),
                &format!("Authorization: Bearer {a}\nAuthorization: Bearer {b}\n"),
            );
        }
        private_file(
            &tls.dir.path().join("credentials.json"),
            &credentials.to_string(),
        );
        tls.bearer_file("a.header", &a);
        tls.bearer_file("b.header", &b);
        tls.bearer_file("invalid.header", &token());
        private_file(
            &tls.dir.path().join("ambiguous.header"),
            &format!("Authorization: Bearer {a}\nAuthorization: Bearer {b}\n"),
        );
        tls
    }

    fn with_new_certificate(dir: TempDir) -> Self {
        let certificate = dir.path().join("cert.pem");
        let result = Command::new("openssl")
            .args([
                "req",
                "-new",
                "-x509",
                "-sha256",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=edi-local",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "extendedKeyUsage=serverAuth",
            ])
            .arg("-keyout")
            .arg(dir.path().join("key.pem"))
            .arg("-out")
            .arg(&certificate)
            .output()
            .expect("generate isolated HTTPS certificate");
        assert!(
            result.status.success(),
            "OpenSSL certificate generation failed"
        );
        Self { dir, certificate }
    }

    fn bearer_file(&self, name: &str, token: &str) {
        private_file(
            &self.dir.path().join(name),
            &format!("Authorization: Bearer {token}\n"),
        );
    }

    fn request(
        &self,
        url: &str,
        header: Option<&str>,
        content_type: &str,
        body: &[u8],
        trust: bool,
    ) -> Output {
        let mut command = Command::new("curl");
        command.args([
            "--disable",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--silent",
            "--show-error",
            "--max-time",
            "10",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--header",
            content_type,
            "--data-binary",
            "@-",
        ]);
        if trust {
            command.arg("--cacert").arg(&self.certificate);
        }
        if let Some(header) = header {
            command
                .arg("--header")
                .arg(format!("@{}", self.dir.path().join(header).display()));
        }
        let mut child = command
            .arg(url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start curl");
        let written = child.stdin.take().unwrap().write_all(body);
        let output = child.wait_with_output().unwrap();
        if output.status.success() {
            written.expect("supply request body to curl");
        }
        output
    }

    pub(super) fn assert_status(
        &self,
        url: &str,
        header: Option<&str>,
        content_type: &str,
        body: &[u8],
        expected: &str,
    ) {
        let output = self.request(url, header, content_type, body, true);
        assert!(
            output.status.success(),
            "curl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            expected,
            "unexpected response for {url} using {header:?}"
        );
    }

    #[cfg(feature = "partner-https")]
    pub(super) fn assert_ingress_stopped(&self, url: &str, body: &[u8]) -> SystemTime {
        let output = self.request(url, Some("a.header"), JSON, body, true);
        assert_eq!(
            output.status.code(),
            Some(7),
            "expected curl connection refusal: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"000");
        SystemTime::now()
    }

    #[cfg(feature = "partner-https")]
    pub(super) fn assert_ingress_fenced(&self, route: &LoopbackRelay, body: &[u8]) {
        let before = route.denied.load(Ordering::SeqCst);
        let output = self.request(route.url(), Some("a.header"), JSON, body, true);
        assert!(!output.status.success() && output.status.code() != Some(28));
        assert_eq!(output.stdout, b"000");
        assert_eq!(route.denied.load(Ordering::SeqCst), before + 1);
    }
}

fn private_file(path: &Path, text: &str) {
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

#[cfg(all(feature = "horizondb", feature = "azure-blob"))]
#[test]
#[ignore = "requires curl and OpenSSL; makes only loopback requests"]
fn azure_p2_gateway_rejects_both_kinds_of_credential_from_another_tenant() {
    let tls = TlsFixture::new(true);
    let mut command = Command::new(env!("CARGO_BIN_EXE_edi-local-gateway"));
    command
        .env("EDI_DEPLOYMENT_PROFILE", "production-like")
        .args([
            "--azure-p2",
            "a",
            "p2-offline.rw.abcdef.japaneast.horizondb.azure.com",
        ])
        .arg(&tls.certificate)
        .args([
            "00000000-0000-0000-0000-000000000001",
            "syntheticp2",
            "00000000-0000-0000-0000-000000000002",
        ]);
    let gateway = LoopbackHttps::start_command(LoopbackHttps::gateway_command(command, &tls), "");

    for (route, a_header, b_header) in [
        ("orders", "a.header", "b.header"),
        ("acks", "partner-a.header", "partner-b.header"),
    ] {
        let url = format!("{}/{route}", gateway.endpoint);
        let content_type = "Content-Type: text/plain";
        tls.assert_status(&url, Some(b_header), content_type, b"", "401");
        tls.assert_status(&url, Some(a_header), content_type, b"", "415");
    }
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
#[test]
#[ignore = "requires non-root Linux, curl and OpenSSL; makes only loopback requests"]
fn held_gateway_announces_loopback_only_after_protected_pipe_and_exits_with_stalled_tls() {
    use std::{
        io::Read,
        net::{Ipv4Addr, TcpStream},
        time::{SystemTime, UNIX_EPOCH},
    };

    let tls = TlsFixture::new(true);
    let mut command = Command::new(env!("CARGO_BIN_EXE_edi-local-gateway"));
    command
        .env("EDI_DEPLOYMENT_PROFILE", "production-like")
        .args([
            "--p3-held-credentials-stdin",
            "a",
            "azhdp3ediha123456789abcd.rw.abcdef.japaneast.horizondb.azure.com",
            "10.66.0.68",
        ])
        .arg(&tls.certificate)
        .args([
            "00000000-0000-0000-0000-000000000001",
            "stp3ediha123456789abcd",
            "00000000-0000-0000-0000-000000000002",
        ])
        .env("EDI_P3_HA_RUN_ID", "12345678-9abc-4def-8abc-123456789abc")
        .env(
            "EDI_P3_HA_MESSAGE_KEY",
            "p3ha-123456789abc4def8abc123456789abc-01",
        )
        .env_remove("EDI_P3_HA_DELIVERY_ID");
    let child = LoopbackHttps::gateway_command(command, &tls)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut gateway = LoopbackHttps {
        child,
        endpoint: String::new(),
    };
    let stdout = gateway.child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            if stdout.read_line(&mut line).unwrap() == 0 || sender.send(line).is_err() {
                break;
            }
        }
    });
    let line = || receiver.recv_timeout(Duration::from_secs(5));
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } == 0 {
        assert_eq!(line().unwrap_err(), mpsc::RecvTimeoutError::Disconnected);
        assert_eq!(gateway.child.wait().unwrap().code(), Some(1));
        return;
    }

    assert_eq!(line().unwrap(), "held-credentials-ready\n");
    assert_eq!(
        receiver
            .recv_timeout(Duration::from_millis(75))
            .unwrap_err(),
        mpsc::RecvTimeoutError::Timeout
    );
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let mut monotonic = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the initialized timespec is a valid output for clock_gettime.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut monotonic) },
        0
    );
    let frame = json!({
        "version": 1,
        "deadline_unix_ms": wall.as_millis() as u64 + 20_000,
        "deadline_monotonic_ns": monotonic.tv_sec as u64 * 1_000_000_000
            + monotonic.tv_nsec as u64 + 3_000_000_000,
        "db": {"token": "synthetic.db.token", "expires_on": wall.as_secs() + 600},
        "blob": {"token": "synthetic.writer.token", "expires_on": wall.as_secs() + 600},
    });
    gateway
        .child
        .stdin
        .take()
        .unwrap()
        .write_all(frame.to_string().as_bytes())
        .unwrap();

    let url = line().unwrap();
    let port = url
        .strip_prefix("https://127.0.0.1:")
        .unwrap()
        .strip_suffix('\n')
        .unwrap()
        .parse::<u16>()
        .unwrap();
    assert_ne!(port, 0);
    let orders = format!("{}/orders", url.trim_end());
    tls.assert_status(&orders, Some("b.header"), JSON, b"{}", "401");
    tls.assert_status(&orders, Some("a.header"), JSON, b"{}", "400");

    let mut stalled = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stalled
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(line().unwrap_err(), mpsc::RecvTimeoutError::Disconnected);
    assert_eq!(gateway.child.wait().unwrap().code(), Some(1));
    assert_eq!(stalled.read(&mut [0]).unwrap(), 0);
    assert!(
        read_to_string(gateway.child.stderr.take().unwrap())
            .unwrap()
            .is_empty()
    );
}

#[test]
#[ignore = "requires curl and OpenSSL; makes only loopback requests"]
fn local_gateway_accepts_owner_only_held_credentials_over_verified_https() {
    let tls = TlsFixture::with_new_certificate(tempfile::tempdir_in(".").unwrap());
    let socket = tls.dir.path().join("socket");
    let raw = tls.dir.path().join("raw");
    fs::create_dir(&socket).unwrap();
    fs::create_dir(&raw).unwrap();
    let command = || LoopbackHttps::local_gateway_command(&socket, &raw, &tls);

    // Same compact bytes as the synthetic Python held-credential fixture.
    let [a, b, partner_a, partner_b, invalid] = [1, 2, 3, 4, 5].map(|i| format!("{i:064x}"));
    let credentials = tls.dir.path().join("credentials.json");
    private_file(
        &credentials,
        &format!(
            r#"{{"tenant_a":"{a}","tenant_b":"{b}","partner_a":"{partner_a}","partner_b":"{partner_b}"}}"#
        ),
    );
    let credential_mode = |mode| {
        fs::set_permissions(&credentials, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            fs::metadata(&credentials).unwrap().permissions().mode() & 0o777,
            mode
        );
    };
    credential_mode(0o400);
    let tenants = ["a.header", "b.header"];
    let partners = ["partner-a.header", "partner-b.header"];
    for (header, token) in tenants
        .into_iter()
        .chain(partners)
        .chain(["invalid.header"])
        .zip([a, b, partner_a, partner_b, invalid])
    {
        tls.bearer_file(header, &token);
    }

    let gateway = LoopbackHttps::start_command(command(), "");
    let text = "Content-Type: text/plain";
    let untrusted = tls.request(
        &format!("{}/orders", gateway.endpoint),
        None,
        text,
        b"",
        false,
    );
    assert_eq!(
        untrusted.status.code(),
        Some(60),
        "fixture trust is required"
    );

    // With no database, 415 proves authentication passed before any backend work.
    for (route, allowed, wrong_kind) in [("orders", tenants, partners), ("acks", partners, tenants)]
    {
        let url = format!("{}/{route}", gateway.endpoint);
        for header in allowed {
            tls.assert_status(&url, Some(header), text, b"", "415");
        }
        for header in wrong_kind.into_iter().chain(["invalid.header"]) {
            tls.assert_status(&url, Some(header), text, b"", "401");
        }
    }
    drop(gateway);

    credential_mode(0o440);
    let mut group_readable = command();
    group_readable.stderr(Stdio::piped());
    let (mut rejected, readiness) = LoopbackHttps::launch_command(group_readable);
    assert!(
        readiness.is_empty(),
        "0440 credentials must not start a listener"
    );
    assert_eq!(rejected.child.wait().unwrap().code(), Some(1));
    let stderr = read_to_string(rejected.child.stderr.take().unwrap()).unwrap();
    assert_eq!(
        stderr.trim_end(),
        "edi-local-gateway: invalid credentials file"
    );
}

#[test]
#[ignore = "requires curl, OpenSSL and the disposable PostgreSQL 17 lab"]
fn verified_https_authenticates_the_tenant_before_receipt_and_delivery() {
    let lab = Lab::new();
    let tls = TlsFixture::new(false);
    let gateway = LoopbackHttps::start_gateway(&lab, &tls);
    let url = format!("{}/orders", gateway.endpoint);
    let call = |header, kind, body: &[u8], expected| {
        tls.assert_status(&url, header, kind, body, expected);
    };
    let key = "https-shared-control";
    let order = "https-shared-order";
    let a = envelope(key, order, 2);
    let b = envelope(key, order, 3);
    let untrusted = tls.request(&url, Some("a.header"), JSON, &a, false);
    assert_eq!(
        untrusted.status.code(),
        Some(60),
        "untrusted certificate must fail verification"
    );
    call(None, JSON, b"not-json", "401");
    call(Some("invalid.header"), JSON, &a, "401");
    call(Some("ambiguous.header"), JSON, &a, "401");
    call(Some("a.header"), "Content-Type: text/plain", &a, "415");
    let mut impersonated = serde_json::from_slice::<serde_json::Value>(&a).unwrap();
    impersonated["tenant_id"] = json!(Tenant::B.role());
    call(
        Some("a.header"),
        JSON,
        &serde_json::to_vec(&impersonated).unwrap(),
        "400",
    );

    let mut admin = lab.db("edi_bootstrap");
    assert_eq!(count(&mut admin, "inbox", key), 0);
    let mut at_limit = a.clone();
    at_limit.resize(20 * 1024, b' ');
    let mut over_limit = at_limit.clone();
    over_limit.push(b' ');
    call(Some("a.header"), JSON, &over_limit, "413");
    assert_eq!(count(&mut admin, "inbox", key), 0);
    call(Some("a.header"), JSON, &at_limit, "201");
    call(Some("a.header"), JSON, &at_limit, "200");
    call(Some("a.header"), JSON, &b, "409");
    call(Some("b.header"), JSON, &b, "201");

    for (tenant, quantity) in [(Tenant::A, 2), (Tenant::B, 3)] {
        let mut worker = lab.runtime(tenant);
        let claim = worker.claim(key, LEASE).unwrap().unwrap();
        assert!(worker.apply(lab.raw.path(), &claim).unwrap());
        let event = worker.event_to_publish(key).unwrap().unwrap();
        worker.mark_published(&event).unwrap();
        assert!(worker.consume(&event).unwrap());
        let attempt = worker.start_delivery(key).unwrap().unwrap();
        let payload: serde_json::Value = serde_json::from_slice(attempt.payload()).unwrap();
        assert_eq!(payload["total_minor"], quantity * 125);
        assert_eq!(payload["message_key"], key);
        let delivery_id = attempt.delivery_id().to_owned();
        worker
            .finish_delivery(attempt, Transport::Confirmed)
            .unwrap();
        worker
            .record_ack(&delivery_id, Acknowledgment::Business, true)
            .unwrap();
    }
    assert_eq!(count(&mut admin, "effect_ledger", key), 2);
    assert_eq!(count(&mut admin, "delivery_attempt", key), 2);
    assert_eq!(count(&mut admin, "ack", key), 4);
}

#[test]
#[ignore = "requires curl, OpenSSL and the disposable PostgreSQL 17 lab"]
fn verified_https_ack_requires_the_partner_and_its_delivery_id() {
    let lab = Lab::new();
    let tls = TlsFixture::new(true);
    let gateway = LoopbackHttps::start_gateway(&lab, &tls);
    let orders = format!("{}/orders", gateway.endpoint);
    let acks = format!("{}/acks", gateway.endpoint);
    let key = "https-partner-shared-control";
    let prepare = |tenant, header, quantity| {
        let body = envelope(key, key, quantity);
        tls.assert_status(&orders, Some(header), JSON, &body, "201");
        let mut worker = lab.runtime(tenant);
        let claim = worker.claim(key, LEASE).unwrap().unwrap();
        assert!(worker.apply(lab.raw.path(), &claim).unwrap());
        let event = worker.event_to_publish(key).unwrap().unwrap();
        worker.mark_published(&event).unwrap();
        assert!(worker.consume(&event).unwrap());
        worker
    };
    let mut a = prepare(Tenant::A, "a.header", 2);
    let mut b = prepare(Tenant::B, "b.header", 3);
    let a_attempt = a.start_delivery(key).unwrap().unwrap();
    let b_attempt = b.start_delivery(key).unwrap().unwrap();
    let a_id = a_attempt.delivery_id().to_owned();
    let b_id = b_attempt.delivery_id().to_owned();
    assert_ne!(a_id, b_id);
    b.finish_delivery(b_attempt, Transport::Uncertain).unwrap();

    let body = |delivery_id: &str, kind: &str, accepted: bool| {
        serde_json::to_vec(&json!({
            "delivery_id": delivery_id,
            "kind": kind,
            "accepted": accepted,
        }))
        .unwrap()
    };
    let submit = |header, body: &[u8], status| {
        tls.assert_status(&acks, header, JSON, body, status);
    };
    let partner_a = Some("partner-a.header");
    let partner_b = Some("partner-b.header");
    let a_business = body(&a_id, "business", false);
    let b_functional = body(&b_id, "functional", true);
    for header in [None, Some("a.header"), Some("ambiguous-partner.header")] {
        submit(header, &a_business, "401");
    }
    tls.assert_status(&orders, partner_a, JSON, &envelope(key, key, 2), "401");
    submit(partner_a, &b_functional, "404");
    submit(
        partner_a,
        &body("00000000-0000-0000-0000-000000000000", "functional", true),
        "404",
    );
    submit(partner_a, &body("invalid-id", "functional", true), "400");
    submit(partner_a, &body(&a_id, "transport", true), "400");
    let mut foreign_scope: serde_json::Value = serde_json::from_slice(&a_business).unwrap();
    foreign_scope["tenant_id"] = json!(Tenant::B.role());
    submit(
        partner_a,
        &serde_json::to_vec(&foreign_scope).unwrap(),
        "400",
    );
    let mut limit = a_business.clone();
    limit.resize(1024, b' ');
    let mut oversized = limit.clone();
    oversized.push(b' ');
    submit(partner_a, &oversized, "413");

    let mut admin = lab.db("edi_bootstrap");
    assert_eq!(count(&mut admin, "ack", key), 0);
    submit(partner_a, &limit, "204");
    submit(partner_a, &a_business, "204");
    submit(partner_a, &body(&a_id, "business", true), "409");
    submit(partner_b, &b_functional, "204");
    submit(partner_a, &body(&a_id, "functional", true), "204");
    assert_eq!(count(&mut admin, "ack", key), 3);
    a.finish_delivery(a_attempt, Transport::Confirmed).unwrap();

    let rows = admin
        .query(
            "SELECT a.tenant_id, a.kind, a.accepted, d.state
             FROM edi.ack a JOIN edi.delivery d USING (tenant_id, agreement_id, message_key)
             WHERE a.message_key=$1 ORDER BY a.tenant_id, a.kind",
            &[&key],
        )
        .unwrap();
    let observed: Vec<(&str, &str, bool, &str)> = rows
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .collect();
    assert_eq!(
        observed,
        [
            (Tenant::A.role(), "business", false, "transport_confirmed"),
            (Tenant::A.role(), "functional", true, "transport_confirmed"),
            (Tenant::A.role(), "transport", true, "transport_confirmed"),
            (Tenant::B.role(), "functional", true, "unknown"),
        ]
    );
}

#[cfg(feature = "partner-https")]
#[test]
#[ignore = "requires Python 3, curl, OpenSSL and the disposable PostgreSQL 17 lab"]
fn synthetic_delivery_correlates_ack_and_never_resends_on_lost_response() {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    let lab = Lab::new();
    let tls = TlsFixture::new(true);
    let gateway = LoopbackHttps::start_gateway(&lab, &tls);
    let orders = format!("{}/orders", gateway.endpoint);
    let acks = format!("{}/acks", gateway.endpoint);

    let prepare = |tenant, suffix: &str, key: &str, quantity| {
        let header = format!("{suffix}.header");
        tls.assert_status(
            &orders,
            Some(&header),
            JSON,
            &envelope(key, key, quantity),
            "201",
        );
        let mut worker = lab.runtime(tenant);
        let claim = worker.claim(key, LEASE).unwrap().unwrap();
        assert!(worker.apply(lab.raw.path(), &claim).unwrap());
        let mut event = None;
        assert!(
            worker
                .publish(key, |message| {
                    event = Some((message.message_id().to_owned(), message.body().to_vec()));
                    Ok(())
                })
                .unwrap()
        );
        let (id, body) = event.unwrap();
        assert!(worker.consume_message(&id, &body, || Ok(())).unwrap());
        (worker, id, body)
    };
    let dispatch =
        |tenant: &str, key: &str| LoopbackPartner::dispatch_command(&lab.socket, tenant, key);

    let mut admin = lab.db("edi_bootstrap");
    for (mode, key, confirmed) in [
        ("confirm", "dispatch-confirm", true),
        ("drop", "dispatch-drop", false),
    ] {
        let partner = LoopbackPartner::start(mode);
        let mut expected = Vec::new();

        for (tenant, suffix, quantity) in [(Tenant::A, "a", 2), (Tenant::B, "b", 3)] {
            let (mut worker, id, body) = prepare(tenant, suffix, key, quantity);
            let send = || partner.dispatch(&lab.socket, suffix, key);
            let output = send();
            assert_eq!(output.status.code(), Some(i32::from(!confirmed)));
            let (status, state, ack_kinds) = if confirmed {
                (
                    b"dispatch=confirmed\n".as_slice(),
                    "transport_confirmed",
                    vec!["functional", "transport"],
                )
            } else {
                (
                    b"dispatch=unknown\n".as_slice(),
                    "unknown",
                    vec!["functional"],
                )
            };
            assert_eq!(output.stdout, status);
            let row = admin
                .query_one(
                    "SELECT a.delivery_id::text, o.payload FROM edi.delivery_attempt a
                         JOIN edi.outbox o USING (tenant_id, agreement_id, message_key)
                         WHERE a.tenant_id=$1 AND a.message_key=$2",
                    &[&tenant.role(), &key],
                )
                .unwrap();
            let delivery_id: String = row.get(0);
            let payload: Vec<u8> = row.get(1);
            expected.push(json!({
                "delivery_id": delivery_id,
                "sha256": format!("{:x}", Sha256::digest(&payload)),
            }));

            assert!(!worker.consume_message(&id, &body, || Ok(())).unwrap());
            let retry = send();
            assert!(retry.status.success());
            assert_eq!(retry.stdout, b"dispatch=not-authorized\n");

            let ack = json!({"delivery_id": delivery_id, "kind": "functional", "accepted": true});
            let other = if tenant == Tenant::A { "b" } else { "a" };
            for (partner, code) in [(other, "404"), (suffix, "204"), (suffix, "204")] {
                tls.assert_status(
                    &acks,
                    Some(&format!("partner-{partner}.header")),
                    JSON,
                    &serde_json::to_vec(&ack).unwrap(),
                    code,
                );
            }
            let rows = admin
                .query(
                    "SELECT a.kind, d.state FROM edi.ack a
                         JOIN edi.delivery d USING (tenant_id, agreement_id, message_key)
                         WHERE a.tenant_id=$1 AND a.message_key=$2 ORDER BY a.kind",
                    &[&tenant.role(), &key],
                )
                .unwrap();
            let observed: Vec<(&str, &str)> =
                rows.iter().map(|row| (row.get(0), row.get(1))).collect();
            let expected: Vec<_> = ack_kinds.into_iter().map(|kind| (kind, state)).collect();
            assert_eq!(observed, expected);
        }

        if !confirmed {
            let untrusted = "dispatch-untrusted";
            let _ = prepare(Tenant::A, "a", untrusted, 1);
            let invalid_endpoint = dispatch("a", untrusted)
                .args(["--send", "https://127.0.0.1:1234/not-deliveries"])
                .arg(&partner.ca)
                .output()
                .unwrap();
            assert!(!invalid_endpoint.status.success());
            assert!(invalid_endpoint.stdout.is_empty());
            assert_eq!(count(&mut admin, "delivery_attempt", untrusted), 0);
            let other_ca = partner.dir.path().join("untrusted-ca.pem");
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let roots = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
            private_file(&other_ca, &roots.pem());
            let output = dispatch("a", untrusted)
                .args(["--send", &partner.server.endpoint])
                .arg(&other_ca)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(output.stdout, b"dispatch=unknown\n");
            assert_eq!(count(&mut admin, "delivery_attempt", untrusted), 1);
            assert_eq!(count(&mut admin, "ack", untrusted), 0);

            let interrupted = "dispatch-interrupted";
            let (mut worker, _, _) = prepare(Tenant::A, "a", interrupted, 1);
            let id = worker
                .start_delivery(interrupted)
                .unwrap()
                .unwrap()
                .delivery_id()
                .to_owned();
            let mark = || {
                dispatch("a", interrupted)
                    .arg("--mark-interrupted-after-stop")
                    .output()
                    .unwrap()
            };
            let output = mark();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"dispatch=unknown\n");
            let output = mark();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"dispatch=not-sending\n");
            let output = partner.dispatch(&lab.socket, "a", interrupted);
            assert!(output.status.success());
            assert_eq!(output.stdout, b"dispatch=not-authorized\n");
            let row = admin
                .query_one(
                    "SELECT d.state, a.delivery_id::text FROM edi.delivery d
                         JOIN edi.delivery_attempt a USING (tenant_id, agreement_id, message_key)
                         WHERE d.message_key=$1",
                    &[&interrupted],
                )
                .unwrap();
            assert_eq!(row.get::<_, &str>(0), "unknown");
            assert_eq!(row.get::<_, &str>(1), id);
            assert_eq!(count(&mut admin, "ack", interrupted), 0);
        }

        let observed: Vec<Value> = fs::read_to_string(partner.journal())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(observed, expected);
        assert_eq!(count(&mut admin, "effect_ledger", key), 2);
        assert_eq!(count(&mut admin, "consumer_ledger", key), 2);
        assert_eq!(count(&mut admin, "delivery_attempt", key), 2);
    }
}
