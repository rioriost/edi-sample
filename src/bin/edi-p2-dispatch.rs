#[cfg(feature = "horizondb")]
use edi_local::HorizonDb;
#[cfg(feature = "p3-edi-ha-diagnostics")]
use edi_local::P3HaDiagnostics;
use edi_local::{DeploymentProfile, Session, TenancyMode, Tenant, Transport, domain::valid_key};
use reqwest::{
    Certificate, Client, Identity, StatusCode, Url,
    dns::{Name, Resolve, Resolving},
    header::{CONTENT_TYPE, HeaderMap, HeaderName},
    tls::Version,
};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

#[cfg(feature = "p3-edi-ha-diagnostics")]
#[path = "edi_p2_apply/held_credentials.rs"]
mod held_credentials;
#[cfg(feature = "p3-edi-ha-diagnostics")]
use held_credentials::{Budget, HeldDatabaseCredentials};

const USAGE: &str = "usage: edi-p2-dispatch SOCKET_DIR {a|b} MESSAGE_KEY {--send PARTNER_URL PARTNER_CA_PEM|--mark-interrupted-after-stop}\n       edi-p2-dispatch --horizondb {a|b} WRITER_FQDN DB_CA_PEM DB_UAMI_CLIENT_ID MESSAGE_KEY {--send PARTNER_URL PARTNER_CA_PEM|--mark-interrupted-after-stop}";
const HELD_FLAG: &str = "--p3-held-credentials-stdin";
#[cfg(feature = "p3-edi-ha-diagnostics")]
const HELD_USAGE: &str = "usage: edi-p2-dispatch --p3-held-credentials-stdin a WRITER DB_PE_IPV4 DB_CA_PEM DB_UAMI_CLIENT_ID MESSAGE_KEY --send PARTNER_URL PARTNER_CA_PEM [--partner-mtls CLIENT_PEM CLIENT_SHA256 CA_SHA256]";
#[cfg(feature = "p3-edi-ha-diagnostics")]
const DEADLINE: &str = "P3 held dispatch deadline expired; reconcile dispatch before proceeding";
const URL_ERROR: &str = "PARTNER_URL must be https://127.0.0.1:<nonzero port>/deliveries";
const CA_ERROR: &str = "invalid PARTNER_CA_PEM";
const MAX_CA_PEM: usize = 256 * 1024;
const CLIENT_IDENTITY_ERROR: &str = "invalid held partner TLS identity";
const MAX_CLIENT_PEM: usize = 8192;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const DELIVERY_ID: HeaderName = HeaderName::from_static("x-edi-delivery-id");

enum Database<'a> {
    Local(&'a Path),
    #[cfg(feature = "horizondb")]
    HorizonDb {
        writer: &'a str,
        ca: &'a Path,
        client_id: &'a str,
    },
}

enum Action {
    Send { url: Url, client: Client },
    MarkInterrupted,
}

enum Outcome {
    Confirmed,
    SendUnknown,
    NotAuthorized,
    Interrupted,
    NotSending,
}

#[derive(Clone, Copy, Default)]
struct DispatchBudget {
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    held: Option<Budget>,
}

impl DispatchBudget {
    fn remaining(self) -> Result<Option<Duration>, &'static str> {
        #[cfg(feature = "p3-edi-ha-diagnostics")]
        if let Some(budget) = self.held {
            return budget.remaining().map(Some).ok_or(DEADLINE);
        }
        Ok(None)
    }

    fn run<T>(
        self,
        operation: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        self.remaining()?;
        let result = operation();
        self.remaining()?;
        result
    }
}

fn partner_url(raw: &str) -> Result<Url, &'static str> {
    let port = raw
        .strip_prefix("https://127.0.0.1:")
        .and_then(|rest| rest.strip_suffix("/deliveries"))
        .ok_or(URL_ERROR)?;
    // Validate before the URL parser can normalize an alternate spelling.
    port.parse::<u16>()
        .ok()
        .filter(|value| *value != 0 && value.to_string() == port)
        .ok_or(URL_ERROR)?;
    Url::parse(raw).map_err(|_| URL_ERROR)
}

struct NoDns;

impl Resolve for NoDns {
    fn resolve(&self, _: Name) -> Resolving {
        Box::pin(async { Err(io::Error::other("DNS is disabled").into()) })
    }
}

struct PartnerMtls {
    identity: PathBuf,
    identity_pin: String,
    ca_pin: String,
}

fn sha256_matches(raw: &[u8], pin: &str) -> bool {
    format!("{:x}", Sha256::digest(raw)) == pin
}

impl PartnerMtls {
    fn identity(&self) -> Result<Identity, &'static str> {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&self.identity)
            .map_err(|_| CLIENT_IDENTITY_ERROR)?;
        let info = file.metadata().map_err(|_| CLIENT_IDENTITY_ERROR)?;
        // SAFETY: geteuid has no inputs or preconditions.
        let uid = unsafe { libc::geteuid() };
        if !info.is_file()
            || info.uid() != uid
            || info.nlink() != 1
            || info.mode() & 0o7777 != 0o400
        {
            return Err(CLIENT_IDENTITY_ERROR);
        }
        let mut pem = Vec::new();
        file.take((MAX_CLIENT_PEM + 1) as u64)
            .read_to_end(&mut pem)
            .map_err(|_| CLIENT_IDENTITY_ERROR)?;
        if pem.len() > MAX_CLIENT_PEM || !sha256_matches(&pem, &self.identity_pin) {
            return Err(CLIENT_IDENTITY_ERROR);
        }
        Identity::from_pem(&pem).map_err(|_| CLIENT_IDENTITY_ERROR)
    }
}

fn partner_client(ca: &Path, mtls: Option<&PartnerMtls>) -> Result<Client, &'static str> {
    if !fs::metadata(ca).is_ok_and(|metadata| metadata.is_file()) {
        return Err(CA_ERROR);
    }
    let flags = libc::O_NONBLOCK | if mtls.is_some() { libc::O_NOFOLLOW } else { 0 };
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(ca)
        .map_err(|_| CA_ERROR)?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err(CA_ERROR);
    }
    let mut pem = Vec::new();
    file.take((MAX_CA_PEM + 1) as u64)
        .read_to_end(&mut pem)
        .map_err(|_| CA_ERROR)?;
    if pem.len() > MAX_CA_PEM || mtls.is_some_and(|policy| !sha256_matches(&pem, &policy.ca_pin)) {
        return Err(CA_ERROR);
    }
    let certs = Certificate::from_pem_bundle(&pem).map_err(|_| CA_ERROR)?;
    if certs.is_empty() || (mtls.is_some() && certs.len() != 1) {
        return Err(CA_ERROR);
    }
    let mut builder = Client::builder()
        .tls_backend_rustls()
        .tls_certs_only(certs)
        .https_only(true)
        .http1_only()
        .dns_resolver(NoDns)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0)
        .timeout(REQUEST_TIMEOUT);
    if let Some(policy) = mtls {
        builder = builder
            .identity(policy.identity()?)
            .min_tls_version(Version::TLS_1_3)
            .max_tls_version(Version::TLS_1_3);
    }
    builder.build().map_err(|_| CA_ERROR)
}

fn confirmed(status: StatusCode, headers: &HeaderMap, id: &[u8]) -> bool {
    let mut echoes = headers.get_all(DELIVERY_ID).iter();
    status == StatusCode::NO_CONTENT
        && echoes.next().is_some_and(|echo| echo.as_bytes() == id)
        && echoes.next().is_none()
}

fn send(
    client: Client,
    url: Url,
    delivery_id: &str,
    payload: &[u8],
    budget: DispatchBudget,
) -> Result<Transport, &'static str> {
    budget.run(|| {
        let request = client
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .header(DELIVERY_ID, delivery_id)
            .body(payload.to_vec());
        let request = match budget.remaining()? {
            Some(remaining) => request.timeout(remaining.min(REQUEST_TIMEOUT)),
            None => request,
        };
        let reply = tokio::runtime::Handle::current().block_on(request.send());
        Ok(
            if reply.is_ok_and(|reply| {
                confirmed(reply.status(), reply.headers(), delivery_id.as_bytes())
            }) {
                Transport::Confirmed
            } else {
                Transport::Uncertain
            },
        )
    })
}

fn dispatch_delivery(
    mut session: Session,
    key: &str,
    url: Url,
    client: Client,
    #[cfg(feature = "p3-edi-ha-diagnostics")] diagnostics: Option<&P3HaDiagnostics>,
    budget: DispatchBudget,
) -> Result<Outcome, &'static str> {
    let Some(delivery) = budget.run(|| {
        session
            .start_delivery(key)
            .map_err(|_| "failed to start delivery in the database")
    })?
    else {
        return Ok(Outcome::NotAuthorized);
    };
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    if let Some(run) = diagnostics {
        budget.run(|| {
            let recorded = if budget.held.is_some() {
                run.record_held_dispatch(key, &delivery)
            } else {
                run.record_dispatch(key, &delivery)
            };
            recorded.map_err(|_| "dispatch evidence was not recorded; send not attempted")
        })?;
    }
    let outcome = send(
        client,
        url,
        delivery.delivery_id(),
        delivery.payload(),
        budget,
    )?;
    budget.run(|| {
        session
            .finish_delivery(delivery, outcome)
            .map_err(|_| "failed to settle delivery in the database; check delivery state")
    })?;
    Ok(match outcome {
        Transport::Confirmed => Outcome::Confirmed,
        Transport::Uncertain => Outcome::SendUnknown,
    })
}

fn run(args: &[OsString], tenancy: TenancyMode) -> Result<Outcome, &'static str> {
    #[cfg(not(feature = "horizondb"))]
    if args.first().is_some_and(|arg| arg == "--horizondb") {
        return Err("--horizondb requires the horizondb feature");
    }
    let (database, tenant, key, tail) = match args {
        #[cfg(feature = "horizondb")]
        [flag, tenant, writer, ca, client_id, key, tail @ ..] if flag == "--horizondb" => (
            Database::HorizonDb {
                writer: writer.to_str().ok_or(USAGE)?,
                ca: Path::new(ca),
                client_id: client_id.to_str().ok_or(USAGE)?,
            },
            tenant,
            key,
            tail,
        ),
        [socket, tenant, key, tail @ ..] if socket != "--horizondb" => {
            let socket = Path::new(socket);
            if !socket.is_absolute() {
                return Err("SOCKET_DIR must be an absolute path");
            }
            (Database::Local(socket), tenant, key, tail)
        }
        _ => return Err(USAGE),
    };
    let tenant = match tenant.to_str() {
        Some("a") => Tenant::A,
        Some("b") => Tenant::B,
        _ => return Err(USAGE),
    };
    let key = key
        .to_str()
        .filter(|key| valid_key(key))
        .ok_or("invalid message key")?;
    let action = match tail {
        [flag, url, ca] if flag == "--send" => Action::Send {
            url: partner_url(url.to_str().ok_or(URL_ERROR)?)?,
            client: partner_client(Path::new(ca), None)?,
        },
        [flag] if flag == "--mark-interrupted-after-stop" => Action::MarkInterrupted,
        _ => return Err(USAGE),
    };

    #[cfg(feature = "p3-edi-ha-diagnostics")]
    let diagnostics = match &database {
        Database::Local(_) => None,
        Database::HorizonDb { writer, .. } => P3HaDiagnostics::from_dispatch_env(writer, key)?,
    };
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    if diagnostics.is_some() {
        tenancy.require_shared()?;
        if !matches!(action, Action::Send { .. }) {
            return Err("P3 EDI HA allows only a new synthetic dispatch");
        }
    }
    let mut session = match database {
        Database::Local(socket) => {
            tenancy.require_shared()?;
            Session::connect(socket, tenant)
        }
        #[cfg(feature = "horizondb")]
        Database::HorizonDb {
            writer,
            ca,
            client_id,
        } => HorizonDb::new_for_mode(tenancy, tenant, writer, client_id, ca)
            .map_err(|_| "invalid P2 HorizonDB configuration")?
            .connect(),
    }
    .map_err(|_| "database connection failed")?;
    match action {
        Action::Send { url, client } => dispatch_delivery(
            session,
            key,
            url,
            client,
            #[cfg(feature = "p3-edi-ha-diagnostics")]
            diagnostics.as_ref(),
            DispatchBudget::default(),
        ),
        Action::MarkInterrupted => session
            .mark_interrupted(key)
            .map(|changed| {
                if changed {
                    Outcome::Interrupted
                } else {
                    Outcome::NotSending
                }
            })
            .map_err(|_| "failed to reconcile delivery in the database"),
    }
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
struct HeldDispatch {
    writer: String,
    db_ip: std::net::Ipv4Addr,
    db_ca: std::path::PathBuf,
    key: String,
    url: Url,
    partner_ca: std::path::PathBuf,
    partner_mtls: Option<PartnerMtls>,
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
impl HeldDispatch {
    fn parse(args: &[OsString]) -> Result<Self, &'static str> {
        let [
            tenant,
            writer,
            db_ip,
            db_ca,
            db_id,
            key,
            action,
            url,
            partner_ca,
            transport @ ..,
        ] = args
        else {
            return Err(HELD_USAGE);
        };
        if tenant != "a" || action != "--send" {
            return Err(HELD_USAGE);
        }
        let canonical_db_id = db_id.to_str().is_some_and(|id| {
            azure_core::Uuid::parse_str(id)
                .is_ok_and(|uuid| !uuid.is_nil() && uuid.to_string() == id)
        });
        // The launcher binds this client ID to the grant; the leaf never uses it to acquire one.
        if !Path::new(db_ca).is_absolute()
            || !Path::new(partner_ca).is_absolute()
            || !canonical_db_id
        {
            return Err("invalid P3 held dispatch configuration");
        }
        let partner_mtls = match transport {
            [] => None,
            [flag, path, identity_pin, ca_pin]
                if flag == "--partner-mtls" && Path::new(path).is_absolute() =>
            {
                let pin = |value: &OsString| {
                    value
                        .to_str()
                        .filter(|pin| {
                            pin.len() == 64
                                && pin
                                    .bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                                && pin.bytes().any(|b| b != b'0')
                        })
                        .map(str::to_owned)
                        .ok_or(HELD_USAGE)
                };
                Some(PartnerMtls {
                    identity: path.into(),
                    identity_pin: pin(identity_pin)?,
                    ca_pin: pin(ca_pin)?,
                })
            }
            _ => return Err(HELD_USAGE),
        };
        Ok(Self {
            writer: writer.to_str().ok_or(HELD_USAGE)?.to_owned(),
            db_ip: db_ip
                .to_str()
                .ok_or(HELD_USAGE)?
                .parse()
                .map_err(|_| HELD_USAGE)?,
            db_ca: db_ca.into(),
            key: key.to_str().ok_or(HELD_USAGE)?.to_owned(),
            url: partner_url(url.to_str().ok_or(URL_ERROR)?)?,
            partner_ca: partner_ca.into(),
            partner_mtls,
        })
    }
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
fn arm_deadline(budget: Budget) -> Result<(), &'static str> {
    // Keep the watchdog armed through output and runtime teardown, even if a
    // blocking SQL or evidence operation cannot be canceled.
    std::thread::Builder::new()
        .spawn(move || {
            while let Some(delay) = budget.poll_interval() {
                std::thread::sleep(delay);
            }
            // SAFETY: _exit terminates the process without waiting on I/O or
            // Rust cleanup. The parent must reap and reconcile in-flight work.
            unsafe { libc::_exit(1) };
        })
        .map(|_| ())
        .map_err(|_| "P3 held dispatch watchdog unavailable")
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
async fn run_held(args: &[OsString]) -> Result<Outcome, &'static str> {
    let dispatch = HeldDispatch::parse(args)?;
    let diagnostics = P3HaDiagnostics::from_dispatch_env(&dispatch.writer, &dispatch.key)?
        .ok_or("P3 held dispatch requires EDI_P3_HA_RUN_ID")?;
    if !cfg!(target_os = "linux") {
        return Err("P3 held dispatch requires Linux");
    }

    std::panic::set_hook(Box::new(|_| {}));
    let HeldDatabaseCredentials { budget, db } =
        HeldDatabaseCredentials::from_stdin().map_err(|error| {
            if error == held_credentials::DEADLINE {
                DEADLINE
            } else {
                "P3 held dispatch credentials unavailable"
            }
        })?;
    arm_deadline(budget)?;
    let budget = DispatchBudget { held: Some(budget) };
    let result = tokio::task::spawn_blocking(move || {
        let client =
            budget.run(|| partner_client(&dispatch.partner_ca, dispatch.partner_mtls.as_ref()))?;
        let db = budget.run(|| {
            HorizonDb::with_held_token_credential(
                &dispatch.writer,
                dispatch.db_ip,
                db,
                &dispatch.db_ca,
            )
            .map_err(|_| "invalid P3 held HorizonDB configuration")
        })?;
        let session = budget.run(|| db.connect().map_err(|_| "database connection failed"))?;
        dispatch_delivery(
            session,
            &dispatch.key,
            dispatch.url,
            client,
            Some(&diagnostics),
            budget,
        )
    })
    .await;
    budget.remaining()?;
    result.map_err(|_| "background dispatch worker failed")?
}

async fn run_command() -> Result<Outcome, &'static str> {
    let profile = DeploymentProfile::from_env()?;
    let args: Vec<_> = env::args_os().skip(1).collect();
    let held = args.first().is_some_and(|arg| arg == HELD_FLAG);
    let tenancy = TenancyMode::from_env()?;
    if held || args.first().is_some_and(|arg| arg == "--horizondb") {
        profile.require_production_like()?;
    }
    if held {
        tenancy.require_shared()?;
        #[cfg(feature = "p3-edi-ha-diagnostics")]
        {
            run_held(&args[1..]).await
        }
        #[cfg(not(feature = "p3-edi-ha-diagnostics"))]
        Err("--p3-held-credentials-stdin requires the p3-edi-ha-diagnostics feature")
    } else {
        tokio::task::spawn_blocking(move || run(&args, tenancy))
            .await
            .unwrap_or(Err("background dispatch worker failed"))
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 1)]
async fn main() -> ExitCode {
    let outcome = match run_command().await {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("edi-p2-dispatch: {error}");
            return ExitCode::FAILURE;
        }
    };
    let status = match outcome {
        Outcome::Confirmed => "confirmed",
        Outcome::SendUnknown | Outcome::Interrupted => "unknown",
        Outcome::NotAuthorized => "not-authorized",
        Outcome::NotSending => "not-sending",
    };
    println!("dispatch={status}");
    if matches!(outcome, Outcome::SendUnknown) {
        eprintln!("edi-p2-dispatch: partner outcome is uncertain; no retry was attempted");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    fn held_cli_accepts_only_one_tenant_a_send() {
        let valid = [
            "a",
            "azhdp3edihaabcdefghijklm.rw.id.japaneast.horizondb.azure.com",
            "10.66.0.68",
            "/pinned/db.pem",
            "78f7991d-e6e3-48c6-b117-cf6a89280a70",
            "p3ha-4bdd71ebb9f148c1936d671b35935547-01",
            "--send",
            "https://127.0.0.1:123/deliveries",
            "/pinned/partner.pem",
        ]
        .map(OsString::from);
        assert_eq!(
            HeldDispatch::parse(&valid).unwrap().db_ip.octets(),
            [10, 66, 0, 68]
        );
        assert!(HeldDispatch::parse(&valid[..8]).is_err());
        let mtls = [
            "--partner-mtls",
            "/pinned/client.pem",
            &"a".repeat(64),
            &"b".repeat(64),
        ]
        .map(OsString::from);
        assert!(
            HeldDispatch::parse(&[valid.as_slice(), mtls.as_slice()].concat())
                .unwrap()
                .partner_mtls
                .is_some()
        );
        assert!(
            HeldDispatch::parse(&[valid.as_slice(), &[OsString::from("extra")]].concat()).is_err()
        );
        for (index, bad) in [
            (0, "b"),
            (2, "writer.example.test"),
            (2, "::ffff:10.66.0.68"),
            (3, "relative.pem"),
            (4, "00000000-0000-0000-0000-000000000000"),
            (4, "78F7991D-E6E3-48C6-B117-CF6A89280A70"),
            (6, "--mark-interrupted-after-stop"),
            (7, "https://127.0.0.2:123/deliveries"),
        ] {
            let mut args = valid.clone();
            args[index] = bad.into();
            assert!(HeldDispatch::parse(&args).is_err());
        }
    }

    #[test]
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    fn held_boundaries_do_not_run_or_accept_late_work() {
        let open = Duration::from_secs(2);
        for (wall, mono) in [(open, Duration::ZERO), (Duration::ZERO, open)] {
            let budget = DispatchBudget {
                held: Some(Budget::test_for(wall, mono)),
            };
            assert_eq!(
                budget.run::<()>(|| panic!("expired work ran")),
                Err(DEADLINE)
            );
        }
        let budget = DispatchBudget {
            held: Some(Budget::test_for(open, Duration::from_millis(250))),
        };
        let mut started = false;
        let result = budget.run(|| {
            started = true;
            while budget.remaining().is_ok() {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        });
        assert!(started);
        assert_eq!(result, Err(DEADLINE));
    }

    #[test]
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    fn held_watchdog_exits_process_with_blocking_work() {
        const CHILD: &str = "EDI_TEST_HELD_DISPATCH_WATCHDOG_CHILD";
        const TEST: &str = "tests::held_watchdog_exits_process_with_blocking_work";
        if env::var_os(CHILD).is_some() {
            let rt = tokio::runtime::Builder::new_multi_thread().build().unwrap();
            rt.block_on(async {
                tokio::task::spawn_blocking(|| {
                    arm_deadline(Budget::test_for(
                        Duration::from_secs(2),
                        Duration::from_millis(50),
                    ))
                    .unwrap();
                    std::thread::sleep(Duration::from_secs(1));
                    panic!("watchdog did not stop the process");
                })
                .await
                .unwrap();
            });
        } else {
            let result = std::process::Command::new(env::current_exe().unwrap())
                .env(CHILD, "1")
                .args(["--exact", TEST])
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(1));
        }
    }

    #[test]
    fn accepts_only_canonical_ipv4_loopback_delivery_urls() {
        for port in [1, 443, 65535] {
            let url = partner_url(&format!("https://127.0.0.1:{port}/deliveries")).unwrap();
            assert_eq!(url.port_or_known_default(), Some(port));
        }
        for url in [
            "http://127.0.0.1:123/deliveries",
            "https://127.1:123/deliveries",
            "https://127.0.0.2:123/deliveries",
            "https://localhost:123/deliveries",
            "https://[::1]:123/deliveries",
            "https://%31%32%37.0.0.1:123/deliveries",
            "https://user@127.0.0.1:123/deliveries",
            "https://127.0.0.1/deliveries",
            "https://127.0.0.1:0/deliveries",
            "https://127.0.0.1:0123/deliveries",
            "https://127.0.0.1:65536/deliveries",
            "https://127.0.0.1:123/x/../deliveries",
            "https://127.0.0.1:123/deliveries?",
            "https://127.0.0.1:123/deliveries#",
        ] {
            assert!(partner_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn rejects_missing_or_malformed_trust_roots() {
        let mut ca = tempfile::NamedTempFile::new_in(".").unwrap();
        assert!(partner_client(ca.path(), None).is_err());
        io::Write::write_all(
            &mut ca,
            b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(partner_client(ca.path(), None).is_err());
    }

    #[tokio::test]
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    async fn held_mtls_presents_only_the_pinned_client_identity() {
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
        use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
        use std::{os::unix::fs::PermissionsExt, sync::Arc};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::timeout,
        };
        use tokio_rustls::TlsAcceptor;

        let work = tempfile::tempdir().unwrap();
        let mut roots = CertificateParams::default();
        roots.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let authority = CertifiedIssuer::self_signed(roots, KeyPair::generate().unwrap()).unwrap();
        let server_key = KeyPair::generate().unwrap();
        let server = CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .signed_by(&server_key, &authority)
            .unwrap();
        let client_key = KeyPair::generate().unwrap();
        let client = CertificateParams::default()
            .signed_by(&client_key, &authority)
            .unwrap();
        let identity = work.path().join("client.pem");
        let pem = client.pem() + &client_key.serialize_pem();
        fs::write(&identity, &pem).unwrap();
        let ca = work.path().join("ca.pem");
        fs::write(&ca, authority.pem()).unwrap();
        let mut policy = PartnerMtls {
            identity: identity.clone(),
            identity_pin: format!("{:x}", Sha256::digest(pem.as_bytes())),
            ca_pin: format!("{:x}", Sha256::digest(authority.pem())),
        };
        assert_eq!(
            partner_client(&ca, Some(&policy)).unwrap_err(),
            CLIENT_IDENTITY_ERROR
        );
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o400)).unwrap();
        let valid_pin = std::mem::replace(&mut policy.identity_pin, "0".repeat(64));
        assert_eq!(
            partner_client(&ca, Some(&policy)).unwrap_err(),
            CLIENT_IDENTITY_ERROR
        );
        policy.identity_pin = valid_pin;
        let valid_ca = std::mem::replace(&mut policy.ca_pin, "0".repeat(64));
        assert_eq!(partner_client(&ca, Some(&policy)).unwrap_err(), CA_ERROR);
        policy.ca_pin = valid_ca;
        let client = client.der().clone();
        let mut roots = RootCertStore::empty();
        roots.add(authority.der().clone()).unwrap();
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        let config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server.der().clone()], server_key.into())
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = partner_url(&format!(
            "https://{}/deliveries",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let serve = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
                .unwrap();
            assert_eq!(socket.get_ref().1.peer_certificates(), Some(&[client][..]));
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 2048 {
                request.push(socket.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"POST /deliveries HTTP/1.1\r\n"));
            let mut payload = [0; 2];
            socket.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"{}");
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\nX-EDI-Delivery-ID: expected\r\n\r\n")
                .await
                .unwrap();
            socket.shutdown().await.unwrap();
        });
        let transport = tokio::task::spawn_blocking(move || {
            send(
                partner_client(&ca, Some(&policy)).unwrap(),
                url,
                "expected",
                b"{}",
                DispatchBudget::default(),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(transport, Transport::Confirmed);
        timeout(REQUEST_TIMEOUT, serve).await.unwrap().unwrap();
    }

    #[test]
    fn confirms_only_204_with_one_byte_matching_echo() {
        let mut headers = HeaderMap::new();
        let id = b"abc";
        assert!(!confirmed(StatusCode::NO_CONTENT, &headers, id));

        headers.insert(DELIVERY_ID, HeaderValue::from_static("abc, abc"));
        assert!(!confirmed(StatusCode::NO_CONTENT, &headers, id));
        headers.insert(DELIVERY_ID, HeaderValue::from_static("ABC"));
        assert!(!confirmed(StatusCode::NO_CONTENT, &headers, id));

        headers.insert(DELIVERY_ID, HeaderValue::from_static("abc"));
        assert!(confirmed(StatusCode::NO_CONTENT, &headers, id));
        assert!(!confirmed(StatusCode::OK, &headers, id));
        headers.append(DELIVERY_ID, HeaderValue::from_static("abc"));
        assert!(!confirmed(StatusCode::NO_CONTENT, &headers, id));
    }
}
