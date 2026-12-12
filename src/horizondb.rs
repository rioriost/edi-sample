use crate::{Error, Session, TenancyMode, Tenant};
use azure_core::{
    Uuid,
    credentials::{AccessToken, TokenCredential},
    error::ErrorKind,
    http::{AsyncRawResponse, ClientOptions, HttpClient, Method, Request, Transport},
};
use azure_identity::{ManagedIdentityCredential, ManagedIdentityCredentialOptions, UserAssignedId};
use futures_util::StreamExt;
use postgres::{
    Config, Socket,
    config::{SslMode, SslNegotiation},
    tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream},
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use std::{
    fmt, fs,
    future::{self, Future},
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    runtime::{Handle, RuntimeFlavor},
    time::{self, Instant, Sleep},
};
use tokio_postgres_rustls::MakeRustlsConnect;
use tracing::subscriber::{NoSubscriber, with_default};

#[cfg(feature = "p3-edi-ha-diagnostics")]
mod p3_edi_ha;
#[cfg(feature = "p3-pitr-fixture")]
#[path = "../exercises/p3-pitr/connection.rs"]
pub(crate) mod p3_pitr;
#[cfg(feature = "p3-edi-ha-diagnostics")]
pub use p3_edi_ha::P3HaDiagnostics;
#[cfg(feature = "p3-sql-observer")]
mod p3_sql_observer;

const DATABASE: &str = TenancyMode::SharedRls.database(Tenant::A);
const PORT: u16 = 5432;
const SCOPE: &str = "https://ossrdbms-aad.database.windows.net/.default";
const RESOURCE: &str = "https://ossrdbms-aad.database.windows.net";
const IMDS_HOST: &str = "169.254.169.254";
const IMDS_PATH: &str = "/metadata/identity/oauth2/token";
const MAX_IMDS_BODY: usize = 32 * 1024;
const MAX_CA_PEM: usize = 256 * 1024;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_TIMEOUT: Duration = Duration::from_secs(5);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const PG_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// Tenant-bound PostgreSQL access through a HorizonDB writer's private endpoint.
pub struct HorizonDb {
    tenant: Tenant,
    mode: TenancyMode,
    writer_fqdn: String,
    private_endpoint: Option<Ipv4Addr>,
    credential: Arc<dyn TokenCredential>,
    tls: MakeRustlsConnect,
}

impl fmt::Debug for HorizonDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HorizonDb").finish_non_exhaustive()
    }
}

impl HorizonDb {
    #[cfg(feature = "p3-pitr-fixture")]
    #[doc(hidden)]
    pub fn run_p3_pitr_fixture() -> std::process::ExitCode {
        crate::pipeline::p3_pitr::run()
    }

    /// Process entry point for the standalone P3 observer, not a writer connection.
    #[cfg(feature = "p3-sql-observer")]
    #[doc(hidden)]
    pub fn run_p3_sql_observer() -> std::process::ExitCode {
        p3_sql_observer::run()
    }

    /// Validate local configuration without making network requests.
    ///
    /// Use the canonical Azure public-cloud writer hostname, the tenant's
    /// user-assigned managed identity client UUID, and a trusted root CA bundle.
    pub fn new(
        tenant: Tenant,
        writer_fqdn: &str,
        managed_identity_client_id: &str,
        ca_pem: &Path,
    ) -> Result<Self, Error> {
        Self::new_for_mode(
            TenancyMode::SharedRls,
            tenant,
            writer_fqdn,
            managed_identity_client_id,
            ca_pem,
        )
    }

    /// Bind an operator-configured placement to a tenant, without a fallback database.
    pub fn new_for_mode(
        mode: TenancyMode,
        tenant: Tenant,
        writer_fqdn: &str,
        managed_identity_client_id: &str,
        ca_pem: &Path,
    ) -> Result<Self, Error> {
        if !valid_writer(writer_fqdn) {
            return Err(Error::InvalidInput);
        }
        let id = Uuid::parse_str(managed_identity_client_id).map_err(|_| Error::InvalidInput)?;
        if id.is_nil()
            || id.hyphenated().to_string() != managed_identity_client_id.to_ascii_lowercase()
        {
            return Err(Error::InvalidInput);
        }
        Self::from_validated_writer(mode, tenant, writer_fqdn, None, ca_pem, || {
            Ok(managed_identity(id)?)
        })
    }

    /// Validate local configuration and use only the supplied token credential.
    ///
    /// `connect` requests `https://ossrdbms-aad.database.windows.net/.default`
    /// after validating the writer's DNS answers. The credential must supply a
    /// token for the selected tenant's database role. This constructor does not
    /// request a token or discover a managed identity. Provider failures return
    /// [`Error::HorizonDbCredential`] without falling back.
    pub fn with_token_credential(
        tenant: Tenant,
        writer_fqdn: &str,
        credential: Arc<dyn TokenCredential>,
        ca_pem: &Path,
    ) -> Result<Self, Error> {
        if !valid_writer(writer_fqdn) {
            return Err(Error::InvalidInput);
        }
        Self::from_validated_writer(
            TenancyMode::SharedRls,
            tenant,
            writer_fqdn,
            None,
            ca_pem,
            || Ok(credential),
        )
    }

    /// Validate local configuration for the held P3 Tenant A writer.
    ///
    /// Only the specified private endpoint (`10.66.0.68` through `10.66.0.126`)
    /// is dialed. The canonical writer hostname is used for TLS 1.3 server
    /// authentication, not DNS lookup.
    /// The supplied credential is not asked for a token until `connect`.
    pub fn with_held_token_credential(
        writer_fqdn: &str,
        private_endpoint: Ipv4Addr,
        credential: Arc<dyn TokenCredential>,
        ca_pem: &Path,
    ) -> Result<Self, Error> {
        if !valid_writer(writer_fqdn) || !matches!(private_endpoint.octets(), [10, 66, 0, 68..=126])
        {
            return Err(Error::InvalidInput);
        }
        Self::from_validated_writer(
            TenancyMode::SharedRls,
            Tenant::A,
            writer_fqdn,
            Some(private_endpoint),
            ca_pem,
            || Ok(credential),
        )
    }

    fn from_validated_writer(
        mode: TenancyMode,
        tenant: Tenant,
        writer_fqdn: &str,
        private_endpoint: Option<Ipv4Addr>,
        ca_pem: &Path,
        credential: impl FnOnce() -> Result<Arc<dyn TokenCredential>, Error>,
    ) -> Result<Self, Error> {
        let pem = read_pem(ca_pem)?;
        let tls = if private_endpoint.is_some() {
            tls_connector_with_versions(&pem, &[&rustls::version::TLS13])?
        } else {
            tls_connector(&pem)?
        };
        let credential = with_default(NoSubscriber::default(), credential)?;
        Ok(Self {
            mode,
            tenant,
            writer_fqdn: writer_fqdn.to_owned(),
            private_endpoint,
            credential,
            tls,
        })
    }

    /// Connect from a Tokio multi-thread runtime's blocking pool with I/O and time enabled.
    ///
    /// Held connections use only their configured endpoint; otherwise only private
    /// IPv4 DNS answers are accepted. TLS uses the canonical hostname for
    /// certificate verification in either mode.
    pub fn connect(&self) -> Result<Session, Error> {
        self.connect_observing_startup(|_| {})
    }

    fn connect_observing_startup(
        &self,
        startup_failed: impl FnOnce(&postgres::Error),
    ) -> Result<Session, Error> {
        let runtime = Handle::try_current().map_err(|_| Error::HorizonDbConnection)?;
        if runtime.runtime_flavor() != RuntimeFlavor::MultiThread {
            return Err(Error::HorizonDbConnection);
        }
        with_default(NoSubscriber::default(), || {
            tokio::task::block_in_place(|| {
                let config = runtime.block_on(self.authenticated_config())?;
                connect_db(
                    self.tenant,
                    config,
                    self.tls.clone(),
                    STARTUP_TIMEOUT,
                    startup_failed,
                )
            })
        })
    }

    async fn authenticated_config(&self) -> Result<Config, Error> {
        let addr = if let Some(addr) = self.private_endpoint {
            IpAddr::V4(addr)
        } else {
            let absolute = format!("{}.", self.writer_fqdn);
            let addresses = time::timeout(
                DNS_TIMEOUT,
                tokio::net::lookup_host((absolute.as_str(), PORT)),
            )
            .await
            .map_err(|_| Error::HorizonDbConnection)?
            .map_err(|_| Error::HorizonDbConnection)?;
            private_writer_address(addresses)?
        };
        let token = self.request_token().await?;
        let mut config = db_config(self.tenant, &self.writer_fqdn, addr);
        config
            .dbname(self.mode.database(self.tenant))
            .password(token.token.secret());
        Ok(config)
    }

    async fn request_token(&self) -> Result<AccessToken, Error> {
        // This timeout also bounds the SDK's built-in VM retry policy.
        let token = time::timeout(TOKEN_TIMEOUT, self.credential.get_token(&[SCOPE], None))
            .await
            .map_err(|_| Error::HorizonDbCredential)?
            .map_err(|_| Error::HorizonDbCredential)?;
        if token.token.secret().is_empty() {
            return Err(Error::HorizonDbCredential);
        }
        Ok(token)
    }
}

fn valid_writer(host: &str) -> bool {
    let mut labels = host.split('.');
    let parts = (
        labels.next(),
        labels.next(),
        labels.next(),
        labels.next(),
        labels.next(),
        labels.next(),
        labels.next(),
        labels.next(),
    );
    matches!(
        parts,
        (Some(cluster), Some("rw"), Some(id), Some(region), Some("horizondb"), Some("azure"), Some("com"), None)
            if [cluster, id, region].into_iter().all(valid_label)
    )
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn read_pem(path: &Path) -> Result<Vec<u8>, Error> {
    if !fs::metadata(path)
        .map_err(|_| Error::HorizonDbTls)?
        .is_file()
    {
        return Err(Error::HorizonDbTls);
    }
    // Reject a FIFO even if a trusted path is replaced between metadata and open.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::HorizonDbTls)?;
    if !file.metadata().map_err(|_| Error::HorizonDbTls)?.is_file() {
        return Err(Error::HorizonDbTls);
    }
    let mut pem = Vec::new();
    file.take((MAX_CA_PEM + 1) as u64)
        .read_to_end(&mut pem)
        .map_err(|_| Error::HorizonDbTls)?;
    if pem.len() > MAX_CA_PEM {
        return Err(Error::HorizonDbTls);
    }
    Ok(pem)
}

fn tls_connector(pem: &[u8]) -> Result<MakeRustlsConnect, Error> {
    tls_connector_with_versions(pem, &[&rustls::version::TLS13, &rustls::version::TLS12])
}

fn tls_connector_with_versions(
    pem: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<MakeRustlsConnect, Error> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem) {
        roots
            .add(cert.map_err(|_| Error::HorizonDbTls)?)
            .map_err(|_| Error::HorizonDbTls)?;
    }
    if roots.is_empty() {
        return Err(Error::HorizonDbTls);
    }
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .map_err(|_| Error::HorizonDbTls)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(MakeRustlsConnect::new(config))
}

fn managed_identity(id: Uuid) -> Result<Arc<ManagedIdentityCredential>, Error> {
    // ManagedIdentityCredential selects its source from these variables in the SDK.
    if [
        "IDENTITY_ENDPOINT",
        "IDENTITY_HEADER",
        "IDENTITY_SERVER_THUMBPRINT",
        "IMDS_ENDPOINT",
        "MSI_ENDPOINT",
        "MSI_SECRET",
    ]
    .into_iter()
    .any(|key| std::env::var_os(key).is_some())
    {
        return Err(Error::HorizonDbCredential);
    }
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(TCP_TIMEOUT)
        .timeout(TOKEN_TIMEOUT)
        .build()
        .map_err(|_| Error::HorizonDbCredential)?;
    let client_id = id.to_string();
    let transport = Transport::new(Arc::new(ImdsTransport {
        http,
        client_id: client_id.clone(),
    }));
    vm_credential(client_id, transport)
}

fn vm_credential(
    client_id: String,
    transport: Transport,
) -> Result<Arc<ManagedIdentityCredential>, Error> {
    ManagedIdentityCredential::new(Some(ManagedIdentityCredentialOptions {
        user_assigned_id: Some(UserAssignedId::ClientId(client_id)),
        client_options: ClientOptions {
            transport: Some(transport),
            ..Default::default()
        },
    }))
    .map_err(|_| Error::HorizonDbCredential)
}

struct ImdsTransport {
    http: reqwest::Client,
    client_id: String,
}

impl fmt::Debug for ImdsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImdsTransport").finish_non_exhaustive()
    }
}

fn is_vm_token_request(request: &Request, client_id: &str) -> bool {
    let url = request.url();
    let headers = request.headers();
    if request.method() != Method::Get
        || url.scheme() != "http"
        || url.host_str() != Some(IMDS_HOST)
        || url.port_or_known_default() != Some(80)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != IMDS_PATH
        || url.fragment().is_some()
        || headers.get_optional_str(&"metadata".into()) != Some("true")
        || headers
            .get_optional_str(&"x-identity-header".into())
            .is_some()
        || headers
            .get_optional_str(&"x-forwarded-for".into())
            .is_some()
    {
        return false;
    }
    let mut seen = [false; 3];
    for (key, value) in url.query_pairs() {
        let i = match (key.as_ref(), value.as_ref()) {
            ("api-version", "2019-08-01") => 0,
            ("resource", RESOURCE) => 1,
            ("client_id", id) if id == client_id => 2,
            _ => return false,
        };
        if std::mem::replace(&mut seen[i], true) {
            return false;
        }
    }
    seen.into_iter().all(|value| value)
}

#[async_trait::async_trait]
impl HttpClient for ImdsTransport {
    async fn execute_request(&self, request: &Request) -> azure_core::Result<AsyncRawResponse> {
        if !is_vm_token_request(request, &self.client_id) {
            return Err(ErrorKind::Credential.into());
        }
        let (status, headers, body) = self.http.execute_request(request).await?.deconstruct();
        let bounded = body.scan(MAX_IMDS_BODY, |remaining, chunk| {
            future::ready(Some(chunk.and_then(|chunk| {
                *remaining = remaining
                    .checked_sub(chunk.len())
                    .ok_or_else(|| azure_core::Error::from(ErrorKind::Io))?;
                Ok(chunk)
            })))
        });
        Ok(AsyncRawResponse::new(status, headers, Box::pin(bounded)))
    }
}

fn private_writer_address(
    mut addresses: impl Iterator<Item = SocketAddr>,
) -> Result<IpAddr, Error> {
    let addr = addresses.next().ok_or(Error::HorizonDbConnection)?.ip();
    if std::iter::once(addr)
        .chain(addresses.map(|address| address.ip()))
        .all(|ip| matches!(ip, IpAddr::V4(ip) if ip.is_private()))
    {
        Ok(addr)
    } else {
        Err(Error::HorizonDbConnection)
    }
}

fn db_config(tenant: Tenant, fqdn: &str, addr: IpAddr) -> Config {
    let mut config = Config::new();
    config
        // The numeric hostaddr is the dial target; host is kept for TLS.
        .host(fqdn)
        .hostaddr(addr)
        .user(tenant.role())
        .dbname(DATABASE)
        .ssl_mode(SslMode::Require)
        // The TLS adapter itself performs standard PostgreSQL SSLRequest within its deadline.
        .ssl_negotiation(SslNegotiation::Direct)
        .connect_timeout(TCP_TIMEOUT)
        .tcp_user_timeout(Duration::from_secs(30))
        .keepalives_idle(Duration::from_secs(15))
        .keepalives_interval(Duration::from_secs(5))
        .keepalives_retries(3)
        .notice_callback(|_| {})
        .options(
            "-c search_path=pg_catalog -c statement_timeout=15000 -c lock_timeout=5000 \
             -c idle_in_transaction_session_timeout=15000 -c transaction_timeout=30000 \
             -c client_min_messages=warning",
        );
    config
}

fn connect_db(
    tenant: Tenant,
    config: Config,
    tls: MakeRustlsConnect,
    timeout: Duration,
    startup_failed: impl FnOnce(&postgres::Error),
) -> Result<Session, Error> {
    let database = config.get_dbname().ok_or(Error::HorizonDbConnection)?;
    let startup = Arc::new(AtomicBool::new(true));
    let mut db = config
        .connect(StartupTls {
            inner: tls,
            deadline: Instant::now() + timeout,
            startup: Arc::clone(&startup),
        })
        .map_err(|error| {
            startup_failed(&error);
            Error::HorizonDbConnection
        })?;
    let allowed = db
        .query_opt(
            "SELECT pg_catalog.current_database()::text = $1 AND rolcanlogin AND NOT
                (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
             FROM pg_catalog.pg_roles WHERE rolname = current_user",
            &[&database],
        )
        .map_err(|_| Error::HorizonDbConnection)?;
    let Some(row) = allowed else {
        return Err(Error::WrongTenant);
    };
    if !row
        .try_get::<_, bool>(0)
        .map_err(|_| Error::HorizonDbConnection)?
    {
        return Err(Error::WrongTenant);
    }
    let session = Session::authorize(db, tenant).map_err(|error| match error {
        Error::WrongTenant => Error::WrongTenant,
        _ => Error::HorizonDbConnection,
    })?;
    startup.store(false, Ordering::Relaxed);
    Ok(session)
}

struct StartupTls {
    inner: MakeRustlsConnect,
    deadline: Instant,
    startup: Arc<AtomicBool>,
}

impl MakeTlsConnect<Socket> for StartupTls {
    type Stream = StartupStream<<MakeRustlsConnect as MakeTlsConnect<Socket>>::Stream>;
    type TlsConnect = StartupConnect<<MakeRustlsConnect as MakeTlsConnect<Socket>>::TlsConnect>;
    type Error = <MakeRustlsConnect as MakeTlsConnect<Socket>>::Error;

    fn make_tls_connect(&mut self, hostname: &str) -> Result<Self::TlsConnect, Self::Error> {
        Ok(StartupConnect {
            inner: MakeTlsConnect::<Socket>::make_tls_connect(&mut self.inner, hostname)?,
            deadline: self.deadline,
            startup: Arc::clone(&self.startup),
        })
    }
}

struct StartupConnect<T> {
    inner: T,
    deadline: Instant,
    startup: Arc<AtomicBool>,
}

impl<T> TlsConnect<Socket> for StartupConnect<T>
where
    T: TlsConnect<Socket, Error = io::Error> + Send + 'static,
    T::Future: Send,
{
    type Stream = StartupStream<T::Stream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Stream>> + Send>>;

    fn connect(self, mut socket: Socket) -> Self::Future {
        Box::pin(async move {
            let inner = time::timeout_at(self.deadline, async {
                socket.write_all(&PG_SSL_REQUEST).await?;
                if socket.read_u8().await? != b'S' {
                    return Err(io::Error::other("server did not allow TLS"));
                }
                self.inner.connect(socket).await
            })
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
            Ok(StartupStream {
                inner,
                deadline: Box::pin(time::sleep_until(self.deadline)),
                startup: self.startup,
            })
        })
    }
}

struct StartupStream<T> {
    inner: T,
    deadline: Pin<Box<Sleep>>,
    startup: Arc<AtomicBool>,
}

impl<T> StartupStream<T> {
    fn check_deadline(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.startup.load(Ordering::Relaxed) && self.deadline.as_mut().poll(cx).is_ready() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

impl<T: TlsStream + Unpin> TlsStream for StartupStream<T> {
    fn channel_binding(&self) -> ChannelBinding {
        self.inner.channel_binding()
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StartupStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StartupStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
