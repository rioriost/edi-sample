use axum::{
    Router,
    body::{Bytes, to_bytes},
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, WWW_AUTHENTICATE},
    },
    response::{IntoResponse, Response},
    routing::post,
};
use axum_server::tls_rustls::{RustlsConfig, from_tcp_rustls};
#[cfg(feature = "p3-edi-ha-diagnostics")]
use edi_local::P3HaDiagnostics;
use edi_local::{
    Acknowledgment, DeploymentProfile, Error, Receipt, Session, TenancyMode, Tenant,
    domain::{DomainError, MAX_ENVELOPE_BYTES},
};
#[cfg(all(feature = "horizondb", feature = "azure-blob"))]
use edi_local::{BlobRawStore, HorizonDb};
#[cfg(feature = "p3-edi-ha-diagnostics")]
use held_credentials::{Budget, HeldDatabaseCredentials, HeldGatewayCredentials};
use http_body_util::LengthLimitError;
use serde::Deserialize;
use std::{
    env,
    error::Error as _,
    fs::{File, Metadata},
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};
use subtle::ConstantTimeEq;

#[cfg(feature = "p3-edi-ha-diagnostics")]
#[path = "edi_p2_apply/held_credentials.rs"]
mod held_credentials;

const TOKEN_BYTES: usize = 64;
const MAX_ACK_BYTES: usize = 1024;
const HELD_FLAG: &str = "--p3-held-credentials-stdin";
const LOCAL_USAGE: &str =
    "usage: edi-local-gateway SOCKET_DIR RAW_ROOT TLS_CERT_PEM TLS_KEY_PEM CREDENTIALS_JSON";
#[cfg(all(feature = "horizondb", feature = "azure-blob"))]
const AZURE_USAGE: &str = "usage: edi-local-gateway --azure-p2 {a|b} WRITER_FQDN DB_CA_PEM DB_UAMI_CLIENT_ID BLOB_ACCOUNT BLOB_UAMI_CLIENT_ID TLS_CERT_PEM TLS_KEY_PEM CREDENTIALS_JSON";
#[cfg(feature = "p3-edi-ha-diagnostics")]
const HELD_USAGE: &str = "usage: edi-local-gateway --p3-held-credentials-stdin a WRITER DB_PE_IPV4 DB_CA_PEM DB_UAMI_CLIENT_ID BLOB_ACCOUNT RAW_WRITER_CLIENT_ID TLS_CERT TLS_KEY CREDENTIALS_JSON";
#[cfg(feature = "p3-edi-ha-diagnostics")]
const HELD_DEADLINE: &str = "P3 held gateway deadline expired";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialFile {
    tenant_a: String,
    tenant_b: String,
    partner_a: Option<String>,
    partner_b: Option<String>,
}

struct Credentials {
    orders: TokenPair,
    partners: Option<TokenPair>,
}

struct TokenPair {
    tenant_a: [u8; TOKEN_BYTES],
    tenant_b: [u8; TOKEN_BYTES],
}

impl Credentials {
    fn load(path: &Path) -> Option<Self> {
        // Check before opening to reject special files (e.g. FIFOs), then check the opened file.
        if !private_regular_file(&path.symlink_metadata().ok()?) {
            return None;
        }
        let mut file = File::open(path).ok()?;
        if !private_regular_file(&file.metadata().ok()?) {
            return None;
        }
        let mut json = Vec::new();
        file.read_to_end(&mut json).ok()?;
        Self::parse(&json)
    }

    fn parse(json: &[u8]) -> Option<Self> {
        if json.trim_ascii_start().first() != Some(&b'{') {
            return None;
        }
        let CredentialFile {
            tenant_a,
            tenant_b,
            partner_a,
            partner_b,
        } = serde_json::from_slice(json).ok()?;
        let orders = TokenPair::parse(tenant_a, tenant_b)?;
        let partners = match (partner_a, partner_b) {
            (None, None) => None,
            (Some(a), Some(b)) => {
                let pair = TokenPair::parse(a, b)?;
                if [&pair.tenant_a, &pair.tenant_b]
                    .into_iter()
                    .any(|token| orders.tenant(token).is_some())
                {
                    return None;
                }
                Some(pair)
            }
            _ => return None,
        };
        Some(Self { orders, partners })
    }
}

impl TokenPair {
    fn parse(tenant_a: String, tenant_b: String) -> Option<Self> {
        let tenant_a = token(tenant_a)?;
        let tenant_b = token(tenant_b)?;
        if bool::from(tenant_a.ct_eq(&tenant_b)) {
            return None;
        }
        Some(Self { tenant_a, tenant_b })
    }

    fn authenticate(&self, headers: &HeaderMap) -> Option<Tenant> {
        let value = single_header(headers, AUTHORIZATION)?.as_bytes();
        self.tenant(value.strip_prefix(b"Bearer ")?.try_into().ok()?)
    }

    fn tenant(&self, supplied: &[u8; TOKEN_BYTES]) -> Option<Tenant> {
        let matches_a = self.tenant_a.ct_eq(supplied);
        let matches_b = self.tenant_b.ct_eq(supplied);
        match (matches_a.unwrap_u8(), matches_b.unwrap_u8()) {
            (1, 0) => Some(Tenant::A),
            (0, 1) => Some(Tenant::B),
            _ => None,
        }
    }
}

fn token(value: String) -> Option<[u8; TOKEN_BYTES]> {
    let bytes: [u8; TOKEN_BYTES] = value.into_bytes().try_into().ok()?;
    bytes
        .iter()
        .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        .then_some(bytes)
}

fn private_regular_file(metadata: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if metadata.permissions().mode() & 0o077 != 0 {
            return false;
        }
    }
    metadata.is_file()
}

fn single_header(headers: &HeaderMap, name: HeaderName) -> Option<&HeaderValue> {
    let mut values = headers.get_all(name).into_iter();
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

fn is_json(headers: &HeaderMap) -> bool {
    single_header(headers, CONTENT_TYPE)
        .and_then(|header| header.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
}

struct Gateway {
    backend: Backend,
    credentials: Credentials,
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    held: Option<HeldAdmission>,
}

impl Gateway {
    fn check_budget(&self) -> Result<(), Error> {
        #[cfg(feature = "p3-edi-ha-diagnostics")]
        if let Some(admission) = &self.held {
            admission.budget.check().map_err(|_| Error::InvalidInput)?;
        }
        Ok(())
    }

    fn within_budget<T>(&self, action: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        self.check_budget()?;
        let result = action();
        self.check_budget()?;
        result
    }
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
enum HeldRequest {
    Order(String),
    FunctionalAck(String),
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
struct HeldAdmission {
    request: HeldRequest,
    budget: Budget,
    attempted: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
impl HeldAdmission {
    fn new(request: HeldRequest, budget: Budget) -> Self {
        Self {
            request,
            budget,
            attempted: false.into(),
        }
    }

    fn admit(&self, matches: bool) -> Result<(), StatusCode> {
        if !matches {
            return Err(StatusCode::BAD_REQUEST);
        }
        self.budget
            .check()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if self
            .attempted
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(StatusCode::CONFLICT);
        }
        Ok(())
    }

    fn admit_order(&self, bytes: &[u8]) -> Result<(), StatusCode> {
        self.admit(
            matches!(&self.request, HeldRequest::Order(expected) if bytes == expected.as_bytes()),
        )
    }

    fn admit_ack(&self, ack: &AckEnvelope) -> Result<(), StatusCode> {
        self.admit(
            matches!(&self.request, HeldRequest::FunctionalAck(expected) if &ack.delivery_id == expected)
                && ack.kind == Acknowledgment::Functional
                && ack.accepted,
        )
    }
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
struct HeldConfig<'a> {
    writer: &'a str,
    db_ip: Ipv4Addr,
    db_ca: &'a Path,
    account: &'a str,
    cert: &'a Path,
    tls_key: &'a Path,
    credentials: &'a Path,
    diagnostics: P3HaDiagnostics,
    request: HeldRequest,
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
impl<'a> HeldConfig<'a> {
    fn parse(
        args: &'a [PathBuf],
        message_key: Option<&str>,
        delivery_id: Option<&std::ffi::OsStr>,
    ) -> Result<Self, &'static str> {
        const INVALID: &str = "invalid P3 held gateway configuration";
        const SCOPE: &str = "invalid P3 held gateway diagnostic scope";
        let [
            tenant,
            writer,
            db_ip,
            db_ca,
            db_id,
            account,
            raw_writer_id,
            cert,
            tls_key,
            credentials,
        ] = args
        else {
            return Err(HELD_USAGE);
        };
        let writer = writer.to_str().ok_or(INVALID)?;
        let db_ip = db_ip
            .to_str()
            .ok_or(INVALID)?
            .parse()
            .map_err(|_| INVALID)?;
        let account = account.to_str().ok_or(INVALID)?;
        if tenant.as_os_str() != "a"
            || [db_ca, cert, tls_key, credentials]
                .into_iter()
                .any(|path| !path.is_absolute())
            || !db_id.to_str().is_some_and(canonical_id)
            || !raw_writer_id.to_str().is_some_and(canonical_id)
            || db_id == raw_writer_id
        {
            return Err(INVALID);
        }
        let message_key = message_key.ok_or(SCOPE)?;
        let diagnostics = P3HaDiagnostics::from_held_apply_env(writer, account, message_key)
            .map_err(|_| SCOPE)?;
        let request = match delivery_id {
            // The launcher correlates the random database-assigned delivery ID
            // with this message key before starting the ACK-only leaf.
            Some(id) => HeldRequest::FunctionalAck(
                id.to_str()
                    .filter(|id| canonical_id(id))
                    .ok_or(SCOPE)?
                    .to_owned(),
            ),
            None => HeldRequest::Order(format!(
                r#"{{"message_key":"{message_key}","order_id":"{message_key}","quantity":2,"unit_price_minor":125,"currency":"JPY"}}"#
            )),
        };
        Ok(Self {
            writer,
            db_ip,
            db_ca,
            account,
            cert,
            tls_key,
            credentials,
            diagnostics,
            request,
        })
    }
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
fn canonical_id(id: &str) -> bool {
    azure_core::Uuid::parse_str(id).is_ok_and(|uuid| !uuid.is_nil() && uuid.to_string() == id)
}

enum Backend {
    Local {
        socket_dir: PathBuf,
        raw_root: PathBuf,
    },
    #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
    Azure {
        tenant: Tenant,
        db: HorizonDb,
        store: BlobRawStore,
        #[cfg(feature = "p3-edi-ha-diagnostics")]
        diagnostics: Option<P3HaDiagnostics>,
    },
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    Held {
        db: HorizonDb,
        ingress: Option<(BlobRawStore, P3HaDiagnostics)>,
    },
}

impl Backend {
    fn allows(&self, _tenant: Tenant) -> bool {
        match self {
            Self::Local { .. } => true,
            #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
            Self::Azure { tenant, .. } => *tenant == _tenant,
            #[cfg(feature = "p3-edi-ha-diagnostics")]
            Self::Held { .. } => _tenant == Tenant::A,
        }
    }

    fn connect(&self, tenant: Tenant) -> Result<Session, Error> {
        if !self.allows(tenant) {
            return Err(Error::WrongTenant);
        }
        match self {
            Self::Local { socket_dir, .. } => Session::connect(socket_dir, tenant),
            #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
            Self::Azure { db, .. } => db.connect(),
            #[cfg(feature = "p3-edi-ha-diagnostics")]
            Self::Held { db, .. } => db.connect(),
        }
    }

    fn receive(&self, tenant: Tenant, bytes: &[u8]) -> Result<Receipt, Error> {
        #[cfg(feature = "p3-edi-ha-diagnostics")]
        if let Self::Held { db, ingress } = self {
            let (store, diagnostics) = ingress
                .as_ref()
                .filter(|_| self.allows(tenant))
                .ok_or(Error::WrongTenant)?;
            return diagnostics.receive_order(db, store, bytes);
        }
        #[cfg(feature = "p3-edi-ha-diagnostics")]
        if let Self::Azure {
            db,
            store,
            diagnostics: Some(diagnostics),
            ..
        } = self
            && self.allows(tenant)
        {
            return diagnostics.receive_order(db, store, bytes);
        }
        let mut session = self.connect(tenant)?;
        match self {
            Self::Local { raw_root, .. } => session.receive(raw_root, bytes),
            #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
            Self::Azure { store, .. } => session.receive_with_store(store, bytes),
            #[cfg(feature = "p3-edi-ha-diagnostics")]
            Self::Held { .. } => unreachable!(),
        }
    }
}

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, "Bearer")]).into_response()
}

async fn json_body(request: Request, limit: usize) -> Result<Bytes, StatusCode> {
    if !is_json(request.headers()) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    to_bytes(request.into_body(), limit).await.map_err(|error| {
        if error
            .source()
            .is_some_and(|source| source.is::<LengthLimitError>())
        {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        }
    })
}

async fn receive_order(State(state): State<Arc<Gateway>>, request: Request) -> Response {
    let Some(tenant) = state
        .credentials
        .orders
        .authenticate(request.headers())
        .filter(|&tenant| state.backend.allows(tenant))
    else {
        return unauthorized();
    };
    let bytes = match json_body(request, MAX_ENVELOPE_BYTES).await {
        Ok(bytes) => bytes,
        Err(status) => return status.into_response(),
    };

    #[cfg(feature = "p3-edi-ha-diagnostics")]
    if let Some(admission) = &state.held
        && let Err(status) = admission.admit_order(&bytes)
    {
        return status.into_response();
    }
    let result = tokio::task::spawn_blocking(move || {
        state.within_budget(|| state.backend.receive(tenant, &bytes))
    })
    .await;

    let status = match result {
        Ok(Ok(Receipt::Stored)) => StatusCode::CREATED,
        Ok(Ok(Receipt::Duplicate)) => StatusCode::OK,
        Ok(Ok(Receipt::Quarantined)) => StatusCode::CONFLICT,
        Ok(Err(Error::InvalidOrder(DomainError::TooLarge))) => StatusCode::PAYLOAD_TOO_LARGE,
        Ok(Err(Error::InvalidOrder(_))) => StatusCode::BAD_REQUEST,
        Ok(Err(_)) | Err(_) => {
            eprintln!("edi-local-gateway: order processing failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    status.into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckEnvelope {
    delivery_id: String,
    kind: Acknowledgment,
    accepted: bool,
}

async fn receive_ack(State(state): State<Arc<Gateway>>, request: Request) -> Response {
    let Some(tenant) = state
        .credentials
        .partners
        .as_ref()
        .and_then(|partners| partners.authenticate(request.headers()))
        .filter(|&tenant| state.backend.allows(tenant))
    else {
        return unauthorized();
    };
    let bytes = match json_body(request, MAX_ACK_BYTES).await {
        Ok(bytes) => bytes,
        Err(status) => return status.into_response(),
    };
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(ack) = serde_json::from_slice::<AckEnvelope>(&bytes) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    if let Some(admission) = &state.held
        && let Err(status) = admission.admit_ack(&ack)
    {
        return status.into_response();
    }

    let result = tokio::task::spawn_blocking(move || {
        let mut session = state.within_budget(|| state.backend.connect(tenant))?;
        state.within_budget(|| session.record_ack(&ack.delivery_id, ack.kind, ack.accepted))
    })
    .await;

    let status = match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        Ok(Err(Error::InvalidDeliveryId)) => StatusCode::BAD_REQUEST,
        Ok(Err(Error::UnknownDelivery)) => StatusCode::NOT_FOUND,
        Ok(Err(Error::AckConflict)) => StatusCode::CONFLICT,
        Ok(Err(_)) | Err(_) => {
            eprintln!("edi-local-gateway: acknowledgment processing failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    status.into_response()
}

async fn run() -> Result<(), &'static str> {
    let profile = DeploymentProfile::from_env()?;
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    let azure_mode = Path::new("--azure-p2");
    let tenancy = TenancyMode::from_env()?;
    if args
        .first()
        .is_some_and(|arg| arg == HELD_FLAG || arg == azure_mode)
    {
        profile.require_production_like()?;
    }
    if args.first().is_none_or(|arg| arg != azure_mode) {
        tenancy.require_shared()?;
    }
    if args.first().is_some_and(|arg| arg == HELD_FLAG) {
        #[cfg(feature = "p3-edi-ha-diagnostics")]
        return run_held(&args[1..]).await;
        #[cfg(not(feature = "p3-edi-ha-diagnostics"))]
        return Err("--p3-held-credentials-stdin requires the p3-edi-ha-diagnostics feature");
    }
    let (backend, cert, key, credential_path) = match args.as_slice() {
        #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
        [
            mode,
            tenant,
            writer,
            ca,
            db_id,
            account,
            blob_id,
            cert,
            key,
            credentials,
        ] if mode == azure_mode => {
            let tenant = match tenant.to_str() {
                Some("a") => Tenant::A,
                Some("b") => Tenant::B,
                _ => return Err(AZURE_USAGE),
            };
            let writer = writer.to_str().ok_or(AZURE_USAGE)?;
            let db = HorizonDb::new_for_mode(
                tenancy,
                tenant,
                writer,
                db_id.to_str().ok_or(AZURE_USAGE)?,
                ca,
            )
            .map_err(|_| "invalid P2 HorizonDB configuration")?;
            let account = account.to_str().ok_or(AZURE_USAGE)?;
            let store = BlobRawStore::new(tenant, account, blob_id.to_str().ok_or(AZURE_USAGE)?)
                .map_err(|_| "invalid P2 Blob configuration")?;
            #[cfg(feature = "p3-edi-ha-diagnostics")]
            let diagnostics = P3HaDiagnostics::from_env(writer, account)?;
            #[cfg(feature = "p3-edi-ha-diagnostics")]
            if diagnostics.is_some() {
                tenancy.require_shared()?;
            }
            let backend = Backend::Azure {
                tenant,
                db,
                store,
                #[cfg(feature = "p3-edi-ha-diagnostics")]
                diagnostics,
            };
            (backend, cert, key, credentials)
        }
        [socket_dir, raw_root, cert, key, credentials] if socket_dir != azure_mode => (
            Backend::Local {
                socket_dir: socket_dir.clone(),
                raw_root: raw_root.clone(),
            },
            cert,
            key,
            credentials,
        ),
        _ => {
            if args.first().is_some_and(|arg| arg == azure_mode) {
                #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
                return Err(AZURE_USAGE);
                #[cfg(not(all(feature = "horizondb", feature = "azure-blob")))]
                return Err("--azure-p2 requires the horizondb and azure-blob features");
            }
            return Err(LOCAL_USAGE);
        }
    };
    let credentials = Credentials::load(credential_path).ok_or("invalid credentials file")?;
    let tls = RustlsConfig::from_pem_file(cert, key)
        .await
        .map_err(|_| "cannot load TLS certificate and key")?;
    serve(
        Gateway {
            backend,
            credentials,
            #[cfg(feature = "p3-edi-ha-diagnostics")]
            held: None,
        },
        tls,
    )
    .await
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
fn read_held_file(path: &Path, max: usize, private: bool) -> Option<Vec<u8>> {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt as _};

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || (private && !private_regular_file(&metadata)) {
        return None;
    }
    let mut contents = Vec::new();
    file.take((max + 1) as u64)
        .read_to_end(&mut contents)
        .ok()?;
    (contents.len() <= max).then_some(contents)
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
async fn run_held(args: &[PathBuf]) -> Result<(), &'static str> {
    if !cfg!(target_os = "linux") {
        return Err("P3 held gateway requires Linux");
    }
    let message_key = env::var("EDI_P3_HA_MESSAGE_KEY").ok();
    let delivery_id = env::var_os("EDI_P3_HA_DELIVERY_ID");
    let config = HeldConfig::parse(args, message_key.as_deref(), delivery_id.as_deref())?;

    std::panic::set_hook(Box::new(|_| {}));
    let credential_error = |error| {
        if error == held_credentials::DEADLINE {
            HELD_DEADLINE
        } else {
            "P3 held gateway credentials unavailable"
        }
    };
    let (budget, db, raw_writer) = match &config.request {
        HeldRequest::Order(_) => {
            let HeldGatewayCredentials {
                budget,
                db,
                raw_writer,
            } = HeldGatewayCredentials::from_stdin().map_err(credential_error)?;
            (budget, db, Some(raw_writer))
        }
        HeldRequest::FunctionalAck(_) => {
            let HeldDatabaseCredentials { budget, db } =
                HeldDatabaseCredentials::from_stdin().map_err(credential_error)?;
            (budget, db, None)
        }
    };
    // Keep an independent watchdog armed through listener, request and runtime
    // shutdown: aborting a Tokio task cannot cancel blocking SQL or I/O.
    std::thread::Builder::new()
        .spawn(move || {
            while let Some(delay) = budget.poll_interval() {
                std::thread::sleep(delay);
            }
            // SAFETY: _exit terminates all threads without I/O or unwinding.
            // The launcher must reap and reconcile any in-flight side effect.
            unsafe { libc::_exit(1) };
        })
        .map_err(|_| "P3 held gateway watchdog unavailable")?;
    budget.check().map_err(|_| HELD_DEADLINE)?;

    let credentials = read_held_file(config.credentials, 4096, true)
        .and_then(|json| Credentials::parse(&json))
        .filter(|credentials| {
            matches!(config.request, HeldRequest::Order(_)) || credentials.partners.is_some()
        })
        .ok_or("invalid credentials file")?;
    let db = HorizonDb::with_held_token_credential(config.writer, config.db_ip, db, config.db_ca)
        .map_err(|_| "invalid P3 held HorizonDB configuration")?;
    let ingress = if let Some(raw_writer) = raw_writer {
        let store = BlobRawStore::with_token_credential(Tenant::A, config.account, raw_writer)
            .map_err(|_| "invalid P3 held Blob configuration")?;
        Some((store, config.diagnostics))
    } else {
        None
    };
    // Use the same rustls defaults as the existing listener (no TLS key log).
    let (Some(cert), Some(key)) = (
        read_held_file(config.cert, 256 * 1024, false),
        read_held_file(config.tls_key, 256 * 1024, false),
    ) else {
        return Err("cannot load TLS certificate and key");
    };
    let tls = RustlsConfig::from_pem(cert, key)
        .await
        .map_err(|_| "cannot load TLS certificate and key")?;
    serve(
        Gateway {
            backend: Backend::Held { db, ingress },
            credentials,
            held: Some(HeldAdmission::new(config.request, budget)),
        },
        tls,
    )
    .await
}

async fn serve(state: Gateway, tls: RustlsConfig) -> Result<(), &'static str> {
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    state.check_budget().map_err(|_| HELD_DEADLINE)?;
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| "cannot bind loopback listener")?;
    let addr = listener
        .local_addr()
        .map_err(|_| "cannot identify loopback listener")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "cannot configure loopback listener")?;
    let server = from_tcp_rustls(listener, tls).map_err(|_| "cannot configure TLS listener")?;
    let app = Router::new()
        .route("/orders", post(receive_order))
        .route("/acks", post(receive_ack))
        .with_state(Arc::new(state));

    {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "https://{addr}")
            .and_then(|()| stdout.flush())
            .map_err(|_| "cannot announce loopback listener")?;
    }

    server
        .serve(app.into_make_service())
        .await
        .map_err(|_| "TLS listener failed")
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("edi-local-gateway: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn partner_credentials_are_optional_but_cannot_be_partial_or_reused() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let orders =
            json!({ "tenant_a": "a".repeat(TOKEN_BYTES), "tenant_b": "b".repeat(TOKEN_BYTES) });
        std::fs::write(file.path(), orders.to_string()).unwrap();
        assert!(Credentials::load(file.path()).unwrap().partners.is_none());

        for partner_b in [None, Some("c"), Some("a")] {
            let mut config = orders.clone();
            config["partner_a"] = json!("c".repeat(TOKEN_BYTES));
            if let Some(partner_b) = partner_b {
                config["partner_b"] = json!(partner_b.repeat(TOKEN_BYTES));
            }
            std::fs::write(file.path(), config.to_string()).unwrap();
            assert!(Credentials::load(file.path()).is_none());
        }
    }

    #[cfg(feature = "p3-edi-ha-diagnostics")]
    async fn held_routes(route: HeldRequest, calls: &[(&str, char, &str, StatusCode)]) {
        let files = tempfile::tempdir_in(".").unwrap();
        let budget = Budget::test_for(
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(10),
        );
        let state = Arc::new(Gateway {
            backend: Backend::Local {
                socket_dir: files.path().to_owned(),
                raw_root: files.path().to_owned(),
            },
            credentials: Credentials {
                orders: TokenPair {
                    tenant_a: [b'a'; TOKEN_BYTES],
                    tenant_b: [b'b'; TOKEN_BYTES],
                },
                partners: Some(TokenPair {
                    tenant_a: [b'c'; TOKEN_BYTES],
                    tenant_b: [b'd'; TOKEN_BYTES],
                }),
            },
            held: Some(HeldAdmission::new(route, budget)),
        });
        for &(path, token, body, expected) in calls {
            let request = axum::http::Request::builder()
                .header(
                    AUTHORIZATION,
                    format!("Bearer {}", token.to_string().repeat(TOKEN_BYTES)),
                )
                .header(CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_owned()))
                .unwrap();
            let response = match path {
                "/orders" => receive_order(State(state.clone()), request).await,
                "/acks" => receive_ack(State(state.clone()), request).await,
                _ => unreachable!(),
            };
            assert_eq!(response.status(), expected);
        }
    }

    #[cfg(feature = "p3-edi-ha-diagnostics")]
    #[tokio::test]
    async fn held_ingress_rejects_nonfixture_bytes_without_consuming_the_attempt() {
        const ORDER: &str = r#"{"message_key":"p3ha-123456789abc4def8abc123456789abc-01","order_id":"p3ha-123456789abc4def8abc123456789abc-01","quantity":2,"unit_price_minor":125,"currency":"JPY"}"#;
        held_routes(
            HeldRequest::Order(ORDER.to_owned()),
            &[
                ("/orders", 'c', ORDER, StatusCode::UNAUTHORIZED),
                (
                    "/orders",
                    'a',
                    &ORDER.replace("-01", "-02"),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    "/orders",
                    'a',
                    &ORDER.replace("JPY", "USD"),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    "/orders",
                    'a',
                    &format!("{ORDER}\n"),
                    StatusCode::BAD_REQUEST,
                ),
                // Only the pinned fixture reaches the deliberately absent database.
                ("/orders", 'a', ORDER, StatusCode::INTERNAL_SERVER_ERROR),
                ("/orders", 'a', ORDER, StatusCode::CONFLICT),
            ],
        )
        .await;
    }

    #[cfg(feature = "p3-edi-ha-diagnostics")]
    #[tokio::test]
    async fn held_ack_requires_the_pinned_positive_functional_ack_and_does_not_retry() {
        const ID: &str = "12345678-9abc-4def-8abc-123456789abc";
        const ACK: &str = r#"{"delivery_id":"12345678-9abc-4def-8abc-123456789abc","kind":"functional","accepted":true}"#;
        held_routes(
            HeldRequest::FunctionalAck(ID.to_owned()),
            &[
                ("/acks", 'a', ACK, StatusCode::UNAUTHORIZED),
                (
                    "/acks",
                    'c',
                    &ACK.replace("9abc", "8abc"),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    "/acks",
                    'c',
                    &ACK.replace("true", "false"),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    "/acks",
                    'c',
                    &ACK.replace("functional", "business"),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    "/acks",
                    'c',
                    &format!(
                        "{}{}",
                        &ACK[..ACK.len() - 1],
                        r#","message_key":"untrusted"}"#
                    ),
                    StatusCode::BAD_REQUEST,
                ),
                ("/orders", 'a', r#"{}"#, StatusCode::BAD_REQUEST),
                ("/acks", 'c', ACK, StatusCode::INTERNAL_SERVER_ERROR),
                ("/acks", 'c', ACK, StatusCode::CONFLICT),
            ],
        )
        .await;
    }
}
