use super::{
    BOOTSTRAP, MARKERS, Order, PAYLOAD_LIMIT, Result, TENANTS, authorize_lab, fingerprints,
    valid_delivery_id,
};
use crate::{
    Error, Receipt, Session, Tenant, Transport,
    domain::MAX_ENVELOPE_BYTES,
    raw::{self, RawStore},
};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
    routing::post,
};
use axum_server::{
    Handle as ServerHandle,
    tls_rustls::{RustlsConfig, from_tcp_rustls},
};
use azure_core::Uuid;
use postgres::{Client, IsolationLevel};
use reqwest::Certificate;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const INVENTORY_SQL: &str = include_str!("../../labs/p3/edi-ha/sql-observer/inventory.sql");
const PARTNER_HEADER: &str = "x-edi-delivery-id";
const ROUTING_MAGIC: &[u8; 4] = b"ERP1";
const ROUTING_BYTES: usize = 13;
const PHASE_SOURCE: u8 = 1;
const PHASE_FENCED: u8 = 2;
const PHASE_INTAKE: u8 = 3;
const PHASE_ACTIVE: u8 = 4;
const SAME_REGION_RPO_LIMIT_SECONDS: i64 = 60;
const SAME_REGION_RTO_LIMIT_SECONDS: i64 = 2400;

const RECONCILE_CONFIRMED_DELIVERY_SQL: &str = "
WITH repaired AS (
    UPDATE edi.delivery AS d
    SET state = 'transport_confirmed'
    FROM edi.outbox AS o
    WHERE d.tenant_id = $1
      AND d.agreement_id = 'order-v1'
      AND d.message_key = $2
      AND d.state IN ('queued', 'unknown')
      AND o.tenant_id = d.tenant_id
      AND o.agreement_id = d.agreement_id
      AND o.message_key = d.message_key
      AND o.published
      AND encode(sha256(o.payload), 'hex') = $4
    RETURNING d.tenant_id, d.agreement_id, d.message_key
),
recorded_attempt AS (
    INSERT INTO edi.delivery_attempt (tenant_id, agreement_id, message_key, delivery_id)
    SELECT tenant_id, agreement_id, message_key, $3::text::uuid
    FROM repaired
    ON CONFLICT (tenant_id, agreement_id, message_key) DO NOTHING
    RETURNING tenant_id, agreement_id, message_key, delivery_id
)
INSERT INTO edi.ack (tenant_id, agreement_id, message_key, kind, accepted)
SELECT tenant_id, agreement_id, message_key, 'transport', true
FROM recorded_attempt
WHERE delivery_id = $3::text::uuid
ON CONFLICT (tenant_id, agreement_id, message_key, kind) DO NOTHING
";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExportKind {
    Inputs,
    Checkpoints,
    Reconciliation,
    Outcomes,
}

impl ExportKind {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "inputs" => Some(Self::Inputs),
            "checkpoints" => Some(Self::Checkpoints),
            "reconciliation" => Some(Self::Reconciliation),
            "outcomes" => Some(Self::Outcomes),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum RoutingLeg {
    SourceEgress,
    RecoveredIngress,
    RecoveredEgress,
}

struct RecoveryRouting {
    dir: PathBuf,
    file: Mutex<File>,
    phase: AtomicU8,
    epoch: AtomicU64,
}

struct Routed<'a>(&'a RecoveryRouting);

impl RecoveryRouting {
    fn create(dir: &Path) -> Result<Arc<Self>> {
        let path = dir.join("routing-state.v1");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| "routing-create")?;
        let routing = Arc::new(Self {
            dir: dir.to_path_buf(),
            file: Mutex::new(file),
            phase: AtomicU8::new(PHASE_SOURCE),
            epoch: AtomicU64::new(1),
        });
        {
            let mut guard = routing.file.lock().map_err(|_| "routing-lock")?;
            Self::persist(&mut guard, &routing.dir, PHASE_SOURCE, 1)?;
        }
        Ok(routing)
    }

    fn open(dir: &Path) -> Result<Arc<Self>> {
        let path = dir.join("routing-state.v1");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| "routing-open")?;
        let (phase, epoch) = Self::read_state(&mut file)?;
        Ok(Arc::new(Self {
            dir: dir.to_path_buf(),
            file: Mutex::new(file),
            phase: AtomicU8::new(phase),
            epoch: AtomicU64::new(epoch),
        }))
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn admits(&self, leg: RoutingLeg) -> bool {
        let phase = self.phase.load(Ordering::Acquire);
        let epoch = self.epoch.load(Ordering::Acquire);
        match leg {
            RoutingLeg::SourceEgress => phase == PHASE_SOURCE && epoch == 1,
            RoutingLeg::RecoveredIngress => {
                matches!(phase, PHASE_INTAKE | PHASE_ACTIVE) && epoch == 2
            }
            RoutingLeg::RecoveredEgress => phase == PHASE_ACTIVE && epoch == 2,
        }
    }

    fn fence_source(&self) -> Result<()> {
        let mut file = self.file.lock().map_err(|_| "routing-lock")?;
        let (phase, epoch) = Self::read_state(&mut file)?;
        if phase != PHASE_SOURCE || epoch != 1 {
            return Err("routing-fence-state");
        }
        Self::persist(&mut file, &self.dir, PHASE_FENCED, 1)?;
        self.phase.store(PHASE_FENCED, Ordering::Release);
        Ok(())
    }

    fn compare_and_route(
        &self,
        expected_epoch: u64,
        next_epoch: u64,
    ) -> Result<Option<Routed<'_>>> {
        let mut file = self.file.lock().map_err(|_| "routing-lock")?;
        let (phase, epoch) = Self::read_state(&mut file)?;
        if phase != PHASE_FENCED || epoch != expected_epoch || next_epoch != expected_epoch + 1 {
            return Ok(None);
        }
        Self::persist(&mut file, &self.dir, PHASE_INTAKE, next_epoch)?;
        self.epoch.store(next_epoch, Ordering::Release);
        self.phase.store(PHASE_INTAKE, Ordering::Release);
        Ok(Some(Routed(self)))
    }

    fn read_state(file: &mut File) -> Result<(u8, u64)> {
        if file.metadata().map_err(|_| "routing-meta")?.len() != ROUTING_BYTES as u64 {
            return Err("routing-corrupt");
        }
        file.seek(SeekFrom::Start(0)).map_err(|_| "routing-seek")?;
        let mut buf = [0u8; ROUTING_BYTES];
        file.read_exact(&mut buf).map_err(|_| "routing-read")?;
        if &buf[..4] != ROUTING_MAGIC {
            return Err("routing-magic");
        }
        let phase = buf[4];
        let epoch = u64::from_be_bytes(buf[5..13].try_into().map_err(|_| "routing-epoch")?);
        let valid = matches!(
            (phase, epoch),
            (PHASE_SOURCE | PHASE_FENCED, 1) | (PHASE_INTAKE | PHASE_ACTIVE, 2)
        );
        if !valid {
            return Err("routing-invalid");
        }
        Ok((phase, epoch))
    }

    fn persist(file: &mut File, dir: &Path, phase: u8, epoch: u64) -> Result<()> {
        let mut buf = [0u8; ROUTING_BYTES];
        buf[..4].copy_from_slice(ROUTING_MAGIC);
        buf[4] = phase;
        buf[5..13].copy_from_slice(&epoch.to_be_bytes());
        file.set_len(0).map_err(|_| "routing-trunc")?;
        file.seek(SeekFrom::Start(0)).map_err(|_| "routing-seek")?;
        file.write_all(&buf).map_err(|_| "routing-write")?;
        file.sync_all().map_err(|_| "routing-sync")?;
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| "routing-dir-sync")
    }
}

impl Routed<'_> {
    fn open_egress(self) -> Result<()> {
        let mut file = self.0.file.lock().map_err(|_| "routing-lock")?;
        let (phase, epoch) = RecoveryRouting::read_state(&mut file)?;
        if phase != PHASE_INTAKE || epoch != 2 {
            return Err("routing-egress-state");
        }
        RecoveryRouting::persist(&mut file, &self.0.dir, PHASE_ACTIVE, 2)?;
        self.0.phase.store(PHASE_ACTIVE, Ordering::Release);
        Ok(())
    }
}

struct LoopbackRelay {
    port: u16,
    denied: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl LoopbackRelay {
    fn start(target_port: u16, routing: Arc<RecoveryRouting>, leg: RoutingLeg) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| "relay-bind")?;
        let port = listener.local_addr().map_err(|_| "relay-addr")?.port();
        let denied = Arc::new(AtomicUsize::new(0));
        let denied_count = Arc::clone(&denied);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let accept = thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(client) = incoming else {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                };
                if stop_flag.load(Ordering::Acquire) {
                    let _ = client.shutdown(Shutdown::Both);
                    break;
                }
                if !routing.admits(leg) {
                    denied_count.fetch_add(1, Ordering::AcqRel);
                    let _ = client.shutdown(Shutdown::Both);
                    continue;
                }
                if let Ok(upstream) = TcpStream::connect((Ipv4Addr::LOCALHOST, target_port)) {
                    thread::spawn(move || Self::bridge(client, upstream));
                } else {
                    let _ = client.shutdown(Shutdown::Both);
                }
            }
        });
        Ok(Self {
            port,
            denied,
            stop,
            accept: Some(accept),
        })
    }

    fn bridge(mut client: TcpStream, mut upstream: TcpStream) {
        let Ok(mut client_reader) = client.try_clone() else {
            return;
        };
        let Ok(mut upstream_writer) = upstream.try_clone() else {
            return;
        };
        let forward = thread::spawn(move || {
            let _ = io::copy(&mut client_reader, &mut upstream_writer);
            let _ = upstream_writer.shutdown(Shutdown::Write);
        });
        let _ = io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(Shutdown::Write);
        let _ = forward.join();
    }

    fn denied(&self) -> usize {
        self.denied.load(Ordering::Acquire)
    }
}

impl Drop for LoopbackRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct PartnerReceipt {
    delivery_id: String,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
struct FenceState {
    old_fence_utc: Map<String, Value>,
    new_egress_fenced_utc: String,
    source_sha256: String,
    objectives_sha256: String,
    bearer_token: String,
    source_fingerprints: Vec<(String, String, String, Option<String>)>,
}

#[derive(Clone)]
struct IntakeState {
    token: Arc<[u8; 64]>,
    session: Option<Arc<Mutex<Session>>>,
    raw_store: Option<PathBuf>,
}

#[derive(Clone)]
struct PartnerState {
    journal_path: PathBuf,
    lock: Arc<Mutex<()>>,
}

struct TlsEndpoint {
    port: u16,
    handle: ServerHandle<SocketAddr>,
    join: tokio::task::JoinHandle<()>,
}

impl TlsEndpoint {
    fn shutdown(self, rt: &tokio::runtime::Handle) {
        self.handle.shutdown();
        let _ = rt.block_on(self.join);
    }
}

fn with_tokio<F, T>(f: F) -> Result<T>
where
    F: FnOnce(&tokio::runtime::Handle) -> Result<T>,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let _guard = handle.enter();
        f(&handle)
    } else {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| "tokio-runtime")?;
        let handle = rt.handle();
        let _guard = handle.enter();
        f(handle)
    }
}

fn recovery_root(work: &Path, run: Uuid) -> PathBuf {
    work.join(format!("p3pitr-{}-recovery", run.simple()))
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(|_| "private-dir")?;
    }
    let meta = path.symlink_metadata().map_err(|_| "private-dir")?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err("private-dir");
    }
    Ok(())
}

fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<String> {
    let parent = path.parent().ok_or("private-file")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "private-file")?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| File::open(parent)?.sync_all())
        .map_err(|_| "private-file")?;
    Ok(raw::digest(bytes))
}

fn write_private_json(path: &Path, value: &Value) -> Result<String> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| "json-encode")?;
    bytes.push(b'\n');
    write_private_bytes(path, &bytes)
}

fn read_private_json(path: &Path) -> Result<(Value, String)> {
    let meta = path.symlink_metadata().map_err(|_| "private-read")?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err("private-read");
    }
    let bytes = fs::read(path).map_err(|_| "private-read")?;
    let sha = raw::digest(&bytes);
    let value = serde_json::from_slice(&bytes).map_err(|_| "json-decode")?;
    Ok((value, sha))
}

fn host_utc_now() -> Result<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "host-clock")?;
    Ok(format_epoch_micros(now.as_micros() as i64))
}

fn format_epoch_micros(total_micros: i64) -> String {
    let secs = total_micros.div_euclid(1_000_000);
    let micros = total_micros.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let second = day_secs % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

fn db_utc(db: &mut Client, floor_utc: Option<&str>, ceiling_utc: Option<&str>) -> Result<String> {
    let row = db
        .query_one(
            "SELECT to_char(
                GREATEST(
                    LEAST(
                        clock_timestamp(),
                        COALESCE($2::text::timestamptz, 'infinity'::timestamptz)
                    ),
                    COALESCE($1::text::timestamptz, '-infinity'::timestamptz)
                ) AT TIME ZONE 'UTC',
                'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'
            )",
            &[&floor_utc, &ceiling_utc],
        )
        .map_err(|_| "db-clock")?;
    row.try_get(0).map_err(|_| "db-clock")
}

fn ensure_tls_material(
    tls_dir: &Path,
    run: Uuid,
) -> Result<(PathBuf, PathBuf, PathBuf, [u8; 64], String)> {
    let ca_path = tls_dir.join("ca.pem");
    let cert_path = tls_dir.join("cert.pem");
    let key_path = tls_dir.join("key.pem");
    let token_hex = raw::digest(format!("p3pitr-token-a-{}", run.simple()).as_bytes());
    let token_bytes: [u8; 64] = token_hex
        .as_bytes()
        .try_into()
        .map_err(|_| "token-format")?;
    if !ca_path.exists() || !cert_path.exists() || !key_path.exists() {
        let ca_key = tls_dir.join("ca-key.pem");
        let csr_path = tls_dir.join("request.csr");
        let ext_path = tls_dir.join("extensions.cnf");
        let rnd_path = tls_dir.join(".rnd");
        write_private_bytes(
            &ext_path,
            b"basicConstraints=critical,CA:FALSE\n\
              keyUsage=critical,digitalSignature\n\
              extendedKeyUsage=serverAuth\n\
              subjectAltName=IP:127.0.0.1\n\
              subjectKeyIdentifier=hash\n\
              authorityKeyIdentifier=keyid,issuer\n",
        )?;
        let keygen = ["-new", "-sha256", "-newkey", "rsa:2048", "-nodes"];
        let steps: [&[&str]; 3] = [
            &[
                "req",
                keygen[0],
                keygen[1],
                keygen[2],
                keygen[3],
                keygen[4],
                "-x509",
                "-days",
                "1",
                "-subj",
                "/CN=p3-pitr-root",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-addext",
                "subjectKeyIdentifier=hash",
                "-keyout",
                ca_key.to_str().ok_or("tls-path")?,
                "-out",
                ca_path.to_str().ok_or("tls-path")?,
            ],
            &[
                "req",
                keygen[0],
                keygen[1],
                keygen[2],
                keygen[3],
                keygen[4],
                "-subj",
                "/CN=p3-pitr-loopback",
                "-keyout",
                key_path.to_str().ok_or("tls-path")?,
                "-out",
                csr_path.to_str().ok_or("tls-path")?,
            ],
            &[
                "x509",
                "-req",
                "-sha256",
                "-in",
                csr_path.to_str().ok_or("tls-path")?,
                "-CA",
                ca_path.to_str().ok_or("tls-path")?,
                "-CAkey",
                ca_key.to_str().ok_or("tls-path")?,
                "-set_serial",
                "1",
                "-days",
                "1",
                "-extfile",
                ext_path.to_str().ok_or("tls-path")?,
                "-out",
                cert_path.to_str().ok_or("tls-path")?,
            ],
        ];
        for args in steps {
            let status = Command::new("openssl")
                .env("RANDFILE", &rnd_path)
                .args(args)
                .output()
                .map_err(|_| "openssl-exec")?;
            if !status.status.success() {
                return Err("openssl-cert");
            }
        }
        let _ = fs::remove_file(&ca_key);
        let _ = fs::remove_file(&csr_path);
        let _ = fs::remove_file(&ext_path);
        let _ = fs::remove_file(&rnd_path);
        for path in [&ca_path, &cert_path, &key_path] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| "tls-perm")?;
        }
        File::open(tls_dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| "tls-sync")?;
    }
    Ok((ca_path, cert_path, key_path, token_bytes, token_hex))
}

async fn handle_intake(
    State(state): State<IntakeState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(supplied) = auth
        .strip_prefix("Bearer ")
        .and_then(|t| <[u8; 64]>::try_from(t.as_bytes()).ok())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !bool::from(state.token.ct_eq(&supplied)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if body.len() > MAX_ENVELOPE_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let (Some(session), Some(raw_store)) = (state.session, state.raw_store) else {
        return (
            StatusCode::CREATED,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            r#"{"status":"accepted"}"#,
        )
            .into_response();
    };
    let payload = body.to_vec();
    let outcome = tokio::task::spawn_blocking(move || {
        let mut guard = session
            .lock()
            .map_err(|_| Error::Storage(io::Error::other("lock")))?;
        guard.receive(raw_store.as_path(), &payload)
    })
    .await;
    match outcome {
        Ok(Ok(Receipt::Stored)) => (
            StatusCode::CREATED,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            r#"{"status":"accepted"}"#,
        )
            .into_response(),
        Ok(Ok(Receipt::Duplicate)) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            r#"{"status":"duplicate_same_payload"}"#,
        )
            .into_response(),
        Ok(Ok(Receipt::Quarantined)) => StatusCode::CONFLICT.into_response(),
        _ => StatusCode::BAD_GATEWAY.into_response(),
    }
}

async fn handle_partner(
    State(state): State<PartnerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(delivery_id) = headers
        .get(PARTNER_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|v| valid_delivery_id(v))
        .map(str::to_owned)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if body.is_empty() || body.len() > PAYLOAD_LIMIT {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let sha256 = raw::digest(&body);
    let journal_path = state.journal_path.clone();
    let lock = state.lock.clone();
    let id_for_file = delivery_id.clone();
    let persisted = tokio::task::spawn_blocking(move || -> Result<()> {
        let _guard = lock.lock().map_err(|_| "partner-lock")?;
        let parent = journal_path.parent().ok_or("partner-journal")?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&journal_path)
            .map_err(|_| "partner-journal")?;
        let mut line = serde_json::to_vec(&PartnerReceipt {
            delivery_id: id_for_file,
            sha256,
        })
        .map_err(|_| "partner-journal")?;
        line.push(b'\n');
        file.write_all(&line)
            .and_then(|()| file.sync_all())
            .and_then(|()| File::open(parent)?.sync_all())
            .map_err(|_| "partner-journal")
    })
    .await;
    if !matches!(persisted, Ok(Ok(()))) {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(value) = HeaderValue::from_str(&delivery_id) {
        response.headers_mut().insert(PARTNER_HEADER, value);
    }
    response
}

fn spawn_intake_server(
    rt: &tokio::runtime::Handle,
    cert_path: &Path,
    key_path: &Path,
    state: IntakeState,
) -> Result<TlsEndpoint> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| "intake-bind")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "intake-nonblocking")?;
    let port = listener.local_addr().map_err(|_| "intake-addr")?.port();
    let cert = cert_path.to_path_buf();
    let key = key_path.to_path_buf();
    let tls = rt
        .block_on(RustlsConfig::from_pem_file(cert, key))
        .map_err(|_| "intake-tls")?;
    let handle = ServerHandle::new();
    let server_handle = handle.clone();
    let app = Router::new()
        .route("/orders", post(handle_intake))
        .with_state(state);
    let join = rt.spawn(async move {
        let _ = from_tcp_rustls(listener, tls)
            .map_err(|_| io::Error::other("tls"))
            .map(|srv| srv.handle(server_handle).serve(app.into_make_service()))
            .unwrap()
            .await;
    });
    Ok(TlsEndpoint { port, handle, join })
}

fn spawn_partner_server(
    rt: &tokio::runtime::Handle,
    cert_path: &Path,
    key_path: &Path,
    journal_path: &Path,
) -> Result<TlsEndpoint> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| "partner-bind")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "partner-nonblocking")?;
    let port = listener.local_addr().map_err(|_| "partner-addr")?.port();
    let cert = cert_path.to_path_buf();
    let key = key_path.to_path_buf();
    let tls = rt
        .block_on(RustlsConfig::from_pem_file(cert, key))
        .map_err(|_| "partner-tls")?;
    let handle = ServerHandle::new();
    let server_handle = handle.clone();
    let state = PartnerState {
        journal_path: journal_path.to_path_buf(),
        lock: Arc::new(Mutex::new(())),
    };
    let app = Router::new()
        .route("/deliveries", post(handle_partner))
        .with_state(state);
    let join = rt.spawn(async move {
        let _ = from_tcp_rustls(listener, tls)
            .map_err(|_| io::Error::other("tls"))
            .map(|srv| srv.handle(server_handle).serve(app.into_make_service()))
            .unwrap()
            .await;
    });
    Ok(TlsEndpoint { port, handle, join })
}

fn https_client(cert_path: &Path) -> Result<reqwest::Client> {
    let pem = fs::read(cert_path).map_err(|_| "client-ca")?;
    let cert = Certificate::from_pem(&pem).map_err(|_| "client-ca")?;
    reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(cert)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .https_only(true)
        .no_proxy()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| "https-client")
}

fn read_partner_journal(path: &Path) -> Result<Vec<PartnerReceipt>> {
    let meta = path.symlink_metadata().map_err(|_| "partner-read")?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err("partner-read");
    }
    let content = fs::read_to_string(path).map_err(|_| "partner-read")?;
    let mut rows = Vec::new();
    for line in content.lines() {
        let receipt: PartnerReceipt = serde_json::from_str(line).map_err(|_| "partner-decode")?;
        if !valid_delivery_id(&receipt.delivery_id) || receipt.sha256.len() != 64 {
            return Err("partner-decode");
        }
        rows.push(receipt);
    }
    Ok(rows)
}

fn seed_partner_journal(
    work: &Path,
    run: Uuid,
    journal_path: &Path,
) -> Result<Vec<PartnerReceipt>> {
    let mut receipts = Vec::with_capacity(4);
    let mut encoded = Vec::new();
    for marker in MARKERS {
        let dir = work.join(format!("p3pitr-{}-{marker}", run.simple()));
        for tenant in TENANTS {
            let order = Order::new(run, tenant, marker)?;
            let expected_sha = raw::digest(&order.canonical);
            let path = dir.join(format!("{}.partner", tenant.role()));
            let meta = path.symlink_metadata().map_err(|_| "partner-seed")?;
            if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
                return Err("partner-seed");
            }
            let text = fs::read_to_string(&path).map_err(|_| "partner-seed")?;
            let mut parts = text.split_whitespace();
            let Some(delivery_id) = parts.next().filter(|id| valid_delivery_id(id)) else {
                return Err("partner-seed");
            };
            let Some(sha256) = parts.next().filter(|s| *s == expected_sha) else {
                return Err("partner-seed");
            };
            if parts.next().is_some() {
                return Err("partner-seed");
            }
            let item = PartnerReceipt {
                delivery_id: delivery_id.to_owned(),
                sha256: sha256.to_owned(),
            };
            let mut line = serde_json::to_vec(&item).map_err(|_| "partner-seed")?;
            line.push(b'\n');
            encoded.extend_from_slice(&line);
            receipts.push(item);
        }
    }
    write_private_bytes(journal_path, &encoded)?;
    Ok(receipts)
}

fn query_sql_inventory(sessions: &mut [Session; 2], run: Uuid) -> Result<Map<String, Value>> {
    const KEYS: [&str; 10] = [
        "inbox",
        "dedup_conflict",
        "orders",
        "effect_ledger",
        "outbox",
        "audit",
        "consumer_ledger",
        "delivery",
        "delivery_attempt",
        "ack",
    ];
    let prefix = format!("p3pitr-{}-", run.simple());
    let body = INVENTORY_SQL.replace(
        "encode(payload_sha256, 'hex')",
        "encode(sha256(payload), 'hex')",
    );
    let sql = format!("SELECT ({body})::text");
    let mut merged = Map::new();
    for key in KEYS {
        merged.insert(key.to_owned(), Value::Array(Vec::new()));
    }
    for session in sessions {
        let role = session.tenant.role();
        let mut tx = session
            .db
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(|_| "inventory-begin")?;
        tx.batch_execute("SET LOCAL TIME ZONE 'UTC'")
            .map_err(|_| "inventory-tz")?;
        tx.query_one("SELECT set_config('edi.tenant_id', $1, true)", &[&role])
            .map_err(|_| "inventory-tenant")?;
        let row = tx.query_one(&sql, &[]).map_err(|_| "inventory-query")?;
        let raw_json: String = row.try_get(0).map_err(|_| "inventory-json")?;
        tx.rollback().map_err(|_| "inventory-end")?;
        let parsed: Value = serde_json::from_str(&raw_json).map_err(|_| "inventory-parse")?;
        let tables = parsed
            .get("tables")
            .and_then(Value::as_object)
            .ok_or("inventory-shape")?;
        for key in KEYS {
            let rows = tables
                .get(key)
                .and_then(Value::as_array)
                .ok_or("inventory-shape")?;
            let target = merged
                .get_mut(key)
                .and_then(Value::as_array_mut)
                .ok_or("inventory-shape")?;
            for item in rows {
                let matches_run = item
                    .as_array()
                    .and_then(|arr| arr.get(2))
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.starts_with(&prefix));
                if matches_run {
                    target.push(item.clone());
                }
            }
        }
    }
    Ok(merged)
}

fn export_audit_batches(
    inventory: &Map<String, Value>,
    audit_dir: &Path,
    run: Uuid,
) -> Result<[String; 2]> {
    let audit_rows = inventory
        .get("audit")
        .and_then(Value::as_array)
        .ok_or("audit-inventory")?;
    let mut digests = [String::new(), String::new()];
    for (idx, marker) in MARKERS.iter().enumerate() {
        let key = format!("p3pitr-{}-{marker}", run.simple());
        let mut records = Vec::with_capacity(4);
        for tenant in TENANTS {
            for event in ["applied", "received"] {
                let present = audit_rows.iter().any(|r| {
                    let Some(arr) = r.as_array() else {
                        return false;
                    };
                    arr.first().and_then(Value::as_str) == Some(tenant.role())
                        && arr.get(1).and_then(Value::as_str) == Some("order-v1")
                        && arr.get(2).and_then(Value::as_str) == Some(key.as_str())
                        && arr.get(3).and_then(Value::as_str) == Some(event)
                });
                if !present {
                    return Err("audit-missing");
                }
                records.push(json!({
                    "tenant_id": tenant.role(),
                    "agreement_id": "order-v1",
                    "message_key": key,
                    "event": event,
                }));
            }
        }
        let batch = json!({
            "version": 1,
            "sequence": idx + 1,
            "marker": marker,
            "records": records,
        });
        let mut bytes = serde_json::to_vec(&batch).map_err(|_| "audit-encode")?;
        bytes.push(b'\n');
        let sha = raw::digest(&bytes);
        let filename = format!("batch-{:019}-{sha}.json", idx + 1);
        write_private_bytes(&audit_dir.join(filename), &bytes)?;
        digests[idx] = sha;
    }
    Ok(digests)
}

fn readback_audit_checkpoints(audit_dir: &Path, run: Uuid) -> Result<Vec<Value>> {
    let mut entries = fs::read_dir(audit_dir)
        .map_err(|_| "audit-dir")?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| "audit-dir")?;
    entries.sort_by_key(|e| e.file_name());
    let mut checkpoints = Vec::new();
    for (idx, entry) in entries.into_iter().enumerate() {
        let seq = idx + 1;
        if seq > MARKERS.len() {
            return Err("audit-count");
        }
        let name = entry.file_name().into_string().map_err(|_| "audit-name")?;
        let prefix = format!("batch-{seq:019}-");
        let Some(expected_sha) = name
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(".json"))
        else {
            return Err("audit-name");
        };
        let (parsed, actual_sha) = read_private_json(&entry.path())?;
        if actual_sha != expected_sha {
            return Err("audit-tampered");
        }
        let marker = MARKERS[idx];
        let key = format!("p3pitr-{}-{marker}", run.simple());
        if parsed.get("version").and_then(Value::as_i64) != Some(1)
            || parsed.get("sequence").and_then(Value::as_u64) != Some(seq as u64)
            || parsed.get("marker").and_then(Value::as_str) != Some(marker)
        {
            return Err("audit-header");
        }
        let records = parsed
            .get("records")
            .and_then(Value::as_array)
            .filter(|r| r.len() == 4)
            .ok_or("audit-records")?;
        for tenant in TENANTS {
            for event in ["applied", "received"] {
                let present = records.iter().any(|r| {
                    r.get("tenant_id").and_then(Value::as_str) == Some(tenant.role())
                        && r.get("agreement_id").and_then(Value::as_str) == Some("order-v1")
                        && r.get("message_key").and_then(Value::as_str) == Some(key.as_str())
                        && r.get("event").and_then(Value::as_str) == Some(event)
                });
                if !present {
                    return Err("audit-record-missing");
                }
            }
        }
        checkpoints.push(json!({
            "sequence": seq,
            "digest": actual_sha,
        }));
    }
    Ok(checkpoints)
}

fn readback_blob_checkpoints(work: &Path, run: Uuid) -> Result<Vec<Value>> {
    let mut checkpoints = Vec::with_capacity(2);
    for (idx, marker) in MARKERS.iter().enumerate() {
        let dir = work.join(format!("p3pitr-{}-{marker}", run.simple()));
        let mut tenant_hashes = Vec::with_capacity(2);
        for tenant in TENANTS {
            let order = Order::new(run, tenant, marker)?;
            let expected_hash = raw::digest(&order.raw);
            let bytes = dir
                .as_path()
                .load(tenant, &expected_hash)
                .map_err(|_| "blob-load")?;
            if bytes != order.raw || raw::digest(&bytes) != expected_hash {
                return Err("blob-mismatch");
            }
            tenant_hashes.push(expected_hash);
        }
        let encoded = serde_json::to_vec(&tenant_hashes).map_err(|_| "blob-encode")?;
        checkpoints.push(json!({
            "sequence": idx + 1,
            "digest": raw::digest(&encoded),
        }));
    }
    Ok(checkpoints)
}

fn readback_partner_checkpoints(journal_path: &Path, work: &Path, run: Uuid) -> Result<Vec<Value>> {
    let journal = read_partner_journal(journal_path)?;
    if journal.len() != 4 {
        return Err("partner-journal-count");
    }
    let mut checkpoints = Vec::with_capacity(2);
    for (idx, marker) in MARKERS.iter().enumerate() {
        let dir = work.join(format!("p3pitr-{}-{marker}", run.simple()));
        let mut pairs = Vec::with_capacity(2);
        for (t_idx, tenant) in TENANTS.iter().enumerate() {
            let order = Order::new(run, *tenant, marker)?;
            let expected_sha = raw::digest(&order.canonical);
            let receipt = &journal[idx * 2 + t_idx];
            let partner_file = dir.join(format!("{}.partner", tenant.role()));
            let file_text = fs::read_to_string(partner_file).map_err(|_| "partner-file")?;
            let expected_line = format!("{} {}", receipt.delivery_id, expected_sha);
            if file_text.trim() != expected_line || receipt.sha256 != expected_sha {
                return Err("partner-receipt-mismatch");
            }
            pairs.push(json!([receipt.delivery_id, receipt.sha256]));
        }
        let encoded = serde_json::to_vec(&pairs).map_err(|_| "partner-encode")?;
        checkpoints.push(json!({
            "sequence": idx + 1,
            "digest": raw::digest(&encoded),
        }));
    }
    Ok(checkpoints)
}

fn find_inventory_row<'a>(rows: &'a [Value], role: &str, key: &str) -> Option<&'a Vec<Value>> {
    rows.iter().find_map(|r| {
        let arr = r.as_array()?;
        (arr.first().and_then(Value::as_str) == Some(role)
            && arr.get(1).and_then(Value::as_str) == Some("order-v1")
            && arr.get(2).and_then(Value::as_str) == Some(key))
        .then_some(arr)
    })
}

fn readback_db_checkpoints(
    inventory: &Map<String, Value>,
    fps: &[super::Fingerprint],
    run: Uuid,
) -> Result<Vec<(usize, String, String)>> {
    let inbox = inventory
        .get("inbox")
        .and_then(Value::as_array)
        .ok_or("db-inbox")?;
    let orders = inventory
        .get("orders")
        .and_then(Value::as_array)
        .ok_or("db-orders")?;
    let effects = inventory
        .get("effect_ledger")
        .and_then(Value::as_array)
        .ok_or("db-effects")?;
    let outbox = inventory
        .get("outbox")
        .and_then(Value::as_array)
        .ok_or("db-outbox")?;
    let consumer = inventory
        .get("consumer_ledger")
        .and_then(Value::as_array)
        .ok_or("db-consumer")?;
    let delivery = inventory
        .get("delivery")
        .and_then(Value::as_array)
        .ok_or("db-delivery")?;
    let attempt = inventory
        .get("delivery_attempt")
        .and_then(Value::as_array)
        .ok_or("db-attempt")?;
    let ack = inventory
        .get("ack")
        .and_then(Value::as_array)
        .ok_or("db-ack")?;

    let mut checkpoints = Vec::new();
    for (idx, marker) in MARKERS.iter().enumerate() {
        let key = format!("p3pitr-{}-{marker}", run.simple());
        let mut tenant_projections = Vec::with_capacity(2);
        let mut max_committed_utc = String::new();
        let mut present_count = 0usize;
        for tenant in TENANTS {
            let role = tenant.role();
            let key_str = key.as_str();
            let Some(i_row) = find_inventory_row(inbox, role, key_str) else {
                continue;
            };
            present_count += 1;
            let o_row = find_inventory_row(orders, role, key_str).ok_or("db-order-missing")?;
            let e_row = find_inventory_row(effects, role, key_str).ok_or("db-effect-missing")?;
            let x_row = find_inventory_row(outbox, role, key_str).ok_or("db-outbox-missing")?;
            let c_row = find_inventory_row(consumer, role, key_str).ok_or("db-consumer-missing")?;
            let d_row = find_inventory_row(delivery, role, key_str).ok_or("db-delivery-missing")?;
            let a_row = find_inventory_row(attempt, role, key_str).ok_or("db-attempt-missing")?;
            let k_row = ack
                .iter()
                .find_map(|r| {
                    let arr = r.as_array()?;
                    (arr.first().and_then(Value::as_str) == Some(role)
                        && arr.get(1).and_then(Value::as_str) == Some("order-v1")
                        && arr.get(2).and_then(Value::as_str) == Some(key.as_str())
                        && arr.get(3).and_then(Value::as_str) == Some("transport"))
                    .then_some(arr)
                })
                .ok_or("db-ack-missing")?;
            if i_row.get(3).and_then(Value::as_str) != Some("applied")
                || x_row.get(3).and_then(Value::as_bool) != Some(true)
                || d_row.get(3).and_then(Value::as_str) != Some("transport_confirmed")
                || k_row.get(4).and_then(Value::as_bool) != Some(true)
            {
                return Err("db-incomplete-checkpoint");
            }
            let received_at = fps
                .iter()
                .find(|fp| fp.tenant == role && fp.message_key == key)
                .and_then(|fp| fp.ack_received_utc.as_deref())
                .ok_or("db-ack-time")?;
            if received_at > max_committed_utc.as_str() {
                max_committed_utc = received_at.to_owned();
            }
            tenant_projections.push(json!({
                "tenant_id": role,
                "message_key": key,
                "raw_hash": i_row.get(4),
                "order_id": o_row.get(3),
                "quantity": o_row.get(4),
                "total_minor": o_row.get(6),
                "effect_type": e_row.get(3),
                "payload_sha256": x_row.get(4),
                "consumer": c_row.get(3),
                "delivery_state": d_row.get(3),
                "delivery_id": a_row.get(3),
                "ack_kind": k_row.get(3),
                "ack_accepted": k_row.get(4),
            }));
        }
        if present_count == 0 {
            break;
        }
        if present_count != TENANTS.len() {
            return Err("db-partial-tenant-checkpoint");
        }
        let encoded = serde_json::to_vec(&tenant_projections).map_err(|_| "db-encode")?;
        checkpoints.push((idx + 1, raw::digest(&encoded), max_committed_utc));
    }
    Ok(checkpoints)
}

fn recovery_script(name: &str) -> Result<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().take(6) {
            let candidate = ancestor.join("labs/p3/recovery").join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    let manifest_candidate = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("labs/p3/recovery")
        .join(name);
    if manifest_candidate.is_file() {
        return Ok(manifest_candidate);
    }
    Err("recovery-script-missing")
}

fn run_project_suppression(
    inventory: &Map<String, Value>,
    scratch_dir: &Path,
) -> Result<(Vec<Value>, Vec<Value>)> {
    let script = recovery_script("project_suppression.py")?;
    let input_path = scratch_dir.join("suppression-inventory.json");
    let subset = json!({
        "delivery": inventory.get("delivery").cloned().unwrap_or_else(|| json!([])),
        "delivery_attempt": inventory.get("delivery_attempt").cloned().unwrap_or_else(|| json!([])),
        "ack": inventory.get("ack").cloned().unwrap_or_else(|| json!([])),
    });
    write_private_json(&input_path, &subset)?;
    let output = Command::new("python3")
        .arg(script)
        .arg(&input_path)
        .output()
        .map_err(|_| "suppression-exec")?;
    let _ = fs::remove_file(&input_path);
    if !output.status.success() {
        return Err("suppression-failed");
    }
    let parsed: Value = serde_json::from_slice(&output.stdout).map_err(|_| "suppression-decode")?;
    let held = parsed
        .get("heldUnknownDeliveries")
        .and_then(Value::as_array)
        .ok_or("suppression-shape")?
        .clone();
    let confirmed = parsed
        .get("retainedConfirmedDeliveries")
        .and_then(Value::as_array)
        .ok_or("suppression-shape")?
        .clone();
    Ok((held, confirmed))
}

fn write_checkpoint_bundle(
    receipts_dir: &Path,
    source_sha: &str,
    db_checkpoints: &[Value],
    blob_checkpoints: &[Value],
    audit_checkpoints: &[Value],
    partner_checkpoints: &[Value],
) -> Result<String> {
    let mut readback_shas = Map::new();
    for (system, rows) in [
        ("db", db_checkpoints),
        ("blob", blob_checkpoints),
        ("audit", audit_checkpoints),
        ("partner", partner_checkpoints),
    ] {
        let doc = json!({
            "version": 1,
            "system": system,
            "sourceSha256": source_sha,
            "routingEpoch": 2,
            "checkpoints": rows,
        });
        let path = receipts_dir.join(format!("{system}-checkpoints.json"));
        let sha = write_private_json(&path, &doc)?;
        readback_shas.insert(system.to_owned(), Value::String(sha));
    }
    let inputs = json!({
        "version": 1,
        "sourceSha256": source_sha,
        "routingEpoch": 2,
        "readbackSha256": readback_shas,
    });
    write_private_json(&receipts_dir.join("checkpoint-inputs.json"), &inputs)
}

fn run_derive_checkpoints(receipts_dir: &Path) -> Result<Value> {
    let script = recovery_script("derive_checkpoints.py")?;
    let ckpt_path = receipts_dir.join("checkpoint-inputs.json");
    let (_, ckpt_sha) = read_private_json(&ckpt_path)?;
    let output = Command::new("python3")
        .arg(script)
        .arg("--checkpoint-approval")
        .arg(&ckpt_path)
        .arg("--checkpoint-approval-sha256")
        .arg(&ckpt_sha)
        .arg("--db")
        .arg(receipts_dir.join("db-checkpoints.json"))
        .arg("--blob")
        .arg(receipts_dir.join("blob-checkpoints.json"))
        .arg("--audit")
        .arg(receipts_dir.join("audit-checkpoints.json"))
        .arg("--partner")
        .arg(receipts_dir.join("partner-checkpoints.json"))
        .arg(receipts_dir.join("source.json"))
        .output()
        .map_err(|_| "derive-exec")?;
    if !output.status.success() {
        return Err("derive-failed");
    }
    serde_json::from_slice(&output.stdout).map_err(|_| "derive-decode")
}

fn run_verify_recovery(
    receipts_dir: &Path,
    second_positional_file: &str,
    extra_args: &[&str],
) -> Result<(i32, String, String)> {
    let script = recovery_script("verify_recovery.py")?;
    let ckpt_path = receipts_dir.join("checkpoint-inputs.json");
    let (_, ckpt_sha) = read_private_json(&ckpt_path)?;
    let obj_path = receipts_dir.join("objectives.json");
    let (_, obj_sha) = read_private_json(&obj_path)?;
    let mut cmd = Command::new("python3");
    cmd.arg(script)
        .arg("--checkpoint-approval")
        .arg(&ckpt_path)
        .arg("--checkpoint-approval-sha256")
        .arg(&ckpt_sha)
        .arg("--db")
        .arg(receipts_dir.join("db-checkpoints.json"))
        .arg("--blob")
        .arg(receipts_dir.join("blob-checkpoints.json"))
        .arg("--audit")
        .arg(receipts_dir.join("audit-checkpoints.json"))
        .arg("--partner")
        .arg(receipts_dir.join("partner-checkpoints.json"))
        .arg("--objectives")
        .arg(&obj_path)
        .arg("--objectives-sha256")
        .arg(&obj_sha);
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.arg(receipts_dir.join("source.json"))
        .arg(receipts_dir.join(second_positional_file));
    let output = cmd.output().map_err(|_| "verify-exec")?;
    let code = output.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Ok((code, stdout, stderr))
}

pub(crate) fn fence_source_with<F>(
    mut sessions: [Session; 2],
    mut admin_db: Client,
    mut fresh_source_client: F,
    fqdn: &str,
    ip: Ipv4Addr,
    run: Uuid,
    work: &Path,
) -> Result<Value>
where
    F: FnMut(bool) -> Result<Client>,
{
    let pre = fingerprints(&mut sessions, run)?;
    if !pre
        .iter()
        .zip([true, true, true, true])
        .all(|(row, present)| row.matches(present))
    {
        return Err("fence-source-precondition");
    }
    let root = recovery_root(work, run);
    ensure_private_dir(&root)?;
    let receipts_dir = root.join("receipts");
    let audit_dir = root.join("audit");
    let routing_dir = root.join("routing");
    let tls_dir = root.join("tls");
    let probe_dir = root.join("probe");
    for dir in [
        &receipts_dir,
        &audit_dir,
        &routing_dir,
        &tls_dir,
        &probe_dir,
    ] {
        ensure_private_dir(dir)?;
    }

    let inventory = query_sql_inventory(&mut sessions, run)?;
    let db_rows = readback_db_checkpoints(&inventory, &pre, run)?;
    if db_rows.len() != 2 {
        return Err("source-db-checkpoints");
    }
    let blob_rows = readback_blob_checkpoints(work, run)?;
    let audit_digests = export_audit_batches(&inventory, &audit_dir, run)?;
    let audit_rows = readback_audit_checkpoints(&audit_dir, run)?;
    let journal_path = root.join("partner-journal.jsonl");
    let seeded_receipts = seed_partner_journal(work, run, &journal_path)?;
    if seeded_receipts.len() != 4 {
        return Err("source-partner-seed");
    }
    let partner_rows = readback_partner_checkpoints(&journal_path, work, run)?;
    let (held_unknown, confirmed_deliveries) = run_project_suppression(&inventory, &root)?;
    if !held_unknown.is_empty() || confirmed_deliveries.len() != 4 {
        return Err("source-suppression-projection");
    }

    let routing = RecoveryRouting::create(&routing_dir)?;
    if routing.epoch() != 1
        || !routing.admits(RoutingLeg::SourceEgress)
        || routing.admits(RoutingLeg::RecoveredIngress)
        || routing.admits(RoutingLeg::RecoveredEgress)
    {
        return Err("routing-initial-state");
    }

    let (ca_path, cert_path, key_path, token_bytes, token_hex) =
        ensure_tls_material(&tls_dir, run)?;
    let (incident_utc, ingress_fenced_utc, egress_fenced_utc, new_egress_fenced_utc) =
        with_tokio(|rt| {
            let source_intake = spawn_intake_server(
                rt,
                &cert_path,
                &key_path,
                IntakeState {
                    token: Arc::new(token_bytes),
                    session: None,
                    raw_store: None,
                },
            )?;
            let partner_srv = spawn_partner_server(rt, &cert_path, &key_path, &journal_path)?;
            let source_egress = LoopbackRelay::start(
                partner_srv.port,
                Arc::clone(&routing),
                RoutingLeg::SourceEgress,
            )?;
            let recovered_egress = LoopbackRelay::start(
                partner_srv.port,
                Arc::clone(&routing),
                RoutingLeg::RecoveredEgress,
            )?;
            let client = https_client(&ca_path)?;
            let source_url = format!("https://127.0.0.1:{}/orders", source_intake.port);
            let pre_status = rt
                .block_on(
                    client
                        .post(&source_url)
                        .header(AUTHORIZATION, format!("Bearer {token_hex}"))
                        .body("{}")
                        .send(),
                )
                .map_err(|_| "source-intake-precheck")?
                .status();
            if pre_status != StatusCode::CREATED {
                return Err("source-intake-precheck");
            }

            let committed_floor = db_rows[0].2.as_str().max(db_rows[1].2.as_str());
            let incident = committed_floor.to_owned();

            source_intake.shutdown(rt);
            let ingress_err = rt.block_on(
                client
                    .post(&source_url)
                    .header(AUTHORIZATION, format!("Bearer {token_hex}"))
                    .body("{}")
                    .send(),
            );
            if !ingress_err.is_err_and(|e| e.is_connect()) {
                return Err("source-ingress-not-fenced");
            }
            let ingress_fenced = db_utc(&mut admin_db, Some(&incident), None)?;

            routing.fence_source()?;
            let old_egress_url = format!("https://127.0.0.1:{}/deliveries", source_egress.port);
            let old_egress_err = rt.block_on(
                client
                    .post(&old_egress_url)
                    .header(PARTNER_HEADER, run.hyphenated().to_string())
                    .body("{}")
                    .send(),
            );
            if old_egress_err.is_ok() || source_egress.denied() != 1 {
                return Err("source-egress-not-fenced");
            }
            let egress_fenced = db_utc(&mut admin_db, Some(&ingress_fenced), None)?;

            let new_egress_url = format!("https://127.0.0.1:{}/deliveries", recovered_egress.port);
            let new_egress_err = rt.block_on(
                client
                    .post(&new_egress_url)
                    .header(PARTNER_HEADER, run.hyphenated().to_string())
                    .body("{}")
                    .send(),
            );
            if new_egress_err.is_ok() || recovered_egress.denied() != 1 {
                return Err("new-egress-not-fenced");
            }
            let new_egress_fenced = db_utc(&mut admin_db, Some(&egress_fenced), None)?;
            partner_srv.shutdown(rt);
            Ok((incident, ingress_fenced, egress_fenced, new_egress_fenced))
        })?;

    if read_partner_journal(&journal_path)?.len() != 4 {
        return Err("partner-journal-changed-on-fence");
    }

    drop(sessions);
    admin_db
        .batch_execute(&format!(
            "REVOKE edi_tenant_a, edi_tenant_b FROM \"{BOOTSTRAP}\";
             SELECT pg_terminate_backend(pid)
             FROM pg_catalog.pg_stat_activity
             WHERE datname = current_database()
               AND pid <> pg_backend_pid()
               AND usename = session_user;"
        ))
        .map_err(|_| "source-write-fence-sql")?;

    for tenant in TENANTS {
        let candidate = fresh_source_client(false)?;
        if authorize_lab(candidate, tenant, false).is_ok() {
            return Err("source-writable-after-fence");
        }
    }
    let writes_fenced_utc = db_utc(&mut admin_db, Some(&new_egress_fenced_utc), None)?;
    let source_closed_utc = db_utc(&mut admin_db, Some(&writes_fenced_utc), None)?;

    let mut checkpoints = Vec::with_capacity(2);
    for idx in 0..2 {
        let blob_sha = blob_rows[idx]
            .get("digest")
            .and_then(Value::as_str)
            .ok_or("blob-digest")?;
        let audit_sha = audit_rows[idx]
            .get("digest")
            .and_then(Value::as_str)
            .ok_or("audit-digest")?;
        let partner_sha = partner_rows[idx]
            .get("digest")
            .and_then(Value::as_str)
            .ok_or("partner-digest")?;
        if audit_sha != audit_digests[idx] {
            return Err("audit-digest-mismatch");
        }
        checkpoints.push(json!({
            "sequence": idx + 1,
            "committedUtc": db_rows[idx].2,
            "digests": {
                "db": db_rows[idx].1,
                "blob": blob_sha,
                "audit": audit_sha,
                "partner": partner_sha,
            },
        }));
    }

    let source_doc = json!({
        "version": 2,
        "incidentUtc": incident_utc,
        "sourceClosedUtc": source_closed_utc,
        "routingEpoch": 1,
        "checkpointCount": 2,
        "checkpoints": checkpoints,
        "unknownDeliveries": held_unknown,
        "confirmedDeliveries": confirmed_deliveries,
    });
    let source_sha = write_private_json(&receipts_dir.join("source.json"), &source_doc)?;

    let objectives_doc = json!({
        "version": 1,
        "scope": "same-region",
        "sourceSha256": source_sha,
        "routingEpoch": 2,
        "rpoLimitSeconds": SAME_REGION_RPO_LIMIT_SECONDS,
        "rtoLimitSeconds": SAME_REGION_RTO_LIMIT_SECONDS,
    });
    let objectives_sha =
        write_private_json(&receipts_dir.join("objectives.json"), &objectives_doc)?;

    let mut old_fence_map = Map::new();
    old_fence_map.insert("ingress".to_owned(), Value::String(ingress_fenced_utc));
    old_fence_map.insert("writes".to_owned(), Value::String(writes_fenced_utc));
    old_fence_map.insert("egress".to_owned(), Value::String(egress_fenced_utc));

    let source_fingerprints = pre
        .iter()
        .map(|f| {
            (
                f.tenant.to_owned(),
                f.marker.to_owned(),
                f.sha256.clone(),
                f.attempt_id.clone(),
            )
        })
        .collect::<Vec<_>>();
    let fence_state = serde_json::to_value(FenceState {
        old_fence_utc: old_fence_map.clone(),
        new_egress_fenced_utc: new_egress_fenced_utc.clone(),
        source_sha256: source_sha.clone(),
        objectives_sha256: objectives_sha.clone(),
        bearer_token: token_hex,
        source_fingerprints,
    })
    .map_err(|_| "fence-state-encode")?;
    write_private_json(&root.join("fence-state.json"), &fence_state)?;

    Ok(json!({
        "version": 2,
        "status": "pass",
        "mode": "fence-source",
        "tls": "TLSv1.3",
        "run_id": run.hyphenated().to_string(),
        "fqdn": fqdn,
        "pe_ip": ip,
        "incident_utc": incident_utc,
        "source_closed_utc": source_closed_utc,
        "old_fence_utc": old_fence_map,
        "new_egress_fenced_utc": new_egress_fenced_utc,
        "source_sha256": source_sha,
        "objectives_sha256": objectives_sha,
    }))
}

fn repair_partner_confirmed_delivery(
    admin_db: &mut Client,
    tenant: Tenant,
    message_key: &str,
    delivery_id: &str,
    payload_sha256: &str,
) -> Result<()> {
    let mut tx = admin_db.transaction().map_err(|_| "repair-begin")?;
    tx.batch_execute("GRANT INSERT (delivery_id) ON edi.delivery_attempt TO edi_runtime")
        .map_err(|_| "repair-grant")?;
    tx.batch_execute(match tenant {
        Tenant::A => "SET LOCAL ROLE edi_tenant_a",
        Tenant::B => "SET LOCAL ROLE edi_tenant_b",
    })
    .map_err(|_| "repair-role")?;
    tx.query_one(
        "SELECT set_config('edi.tenant_id', $1, true)",
        &[&tenant.role()],
    )
    .map_err(|_| "repair-tenant")?;
    let inserted = tx
        .execute(
            RECONCILE_CONFIRMED_DELIVERY_SQL,
            &[&tenant.role(), &message_key, &delivery_id, &payload_sha256],
        )
        .map_err(|_| "repair-sql")?;
    if inserted != 1 {
        return Err("repair-row-count");
    }
    tx.batch_execute(
        "RESET ROLE;
         REVOKE INSERT (delivery_id) ON edi.delivery_attempt FROM edi_runtime",
    )
    .map_err(|_| "repair-revoke")?;
    tx.commit().map_err(|_| "repair-commit")
}

fn replay_marker_b_without_send(
    session: &mut Session,
    admin_db: &mut Client,
    work_b: &Path,
    order_b: &Order,
    partner_delivery_id: &str,
    partner_sha256: &str,
) -> Result<()> {
    if session
        .receive(work_b, &order_b.raw)
        .map_err(|_| "replay-receive")?
        != Receipt::Stored
    {
        return Err("replay-not-fresh");
    }
    let claim = session
        .claim(&order_b.key, Duration::from_secs(30))
        .map_err(|_| "replay-claim")?
        .ok_or("replay-not-claimed")?;
    if !session.apply(work_b, &claim).map_err(|_| "replay-apply")? {
        return Err("replay-not-applied");
    }
    let mut local_broker = None;
    let published = session
        .publish(&order_b.key, |msg| {
            if msg.body().len() > PAYLOAD_LIMIT {
                return Err(Error::InvalidInput);
            }
            local_broker = Some((msg.message_id().to_owned(), msg.body().to_vec()));
            Ok(())
        })
        .map_err(|_| "replay-publish")?;
    let (id, body) = local_broker
        .filter(|_| published)
        .ok_or("replay-not-published")?;
    if !session
        .consume_message(&id, &body, || Ok(()))
        .map_err(|_| "replay-consume")?
    {
        return Err("replay-not-consumed");
    }
    repair_partner_confirmed_delivery(
        admin_db,
        session.tenant,
        &order_b.key,
        partner_delivery_id,
        partner_sha256,
    )?;
    if session
        .start_delivery(&order_b.key)
        .map_err(|_| "replay-suppression-check")?
        .is_some()
    {
        return Err("replay-not-suppressed");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_target_with(
    mut sessions: [Session; 2],
    mut admin_db: Client,
    fqdn: &str,
    ip: Ipv4Addr,
    run: Uuid,
    work: &Path,
    restore_started_utc: &str,
    restore_ready_utc: &str,
) -> Result<Value> {
    let root = recovery_root(work, run);
    let receipts_dir = root.join("receipts");
    let audit_dir = root.join("audit");
    let journal_path = root.join("partner-journal.jsonl");
    let (fence_val, _) = read_private_json(&root.join("fence-state.json"))?;
    let mut fence_state: FenceState =
        serde_json::from_value(fence_val).map_err(|_| "fence-state-decode")?;
    let (mut source_doc, actual_source_sha) = read_private_json(&receipts_dir.join("source.json"))?;
    let (mut objectives_doc, actual_objectives_sha) =
        read_private_json(&receipts_dir.join("objectives.json"))?;
    if actual_source_sha != fence_state.source_sha256
        || actual_objectives_sha != fence_state.objectives_sha256
    {
        return Err("source-or-objectives-tampered");
    }
    if let Some(committed_floor) = source_doc
        .get("checkpoints")
        .and_then(Value::as_array)
        .and_then(|rows| rows.last())
        .and_then(|row| row.get("committedUtc"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        && source_doc.get("incidentUtc").and_then(Value::as_str) != Some(committed_floor.as_str())
    {
        if let Some(obj) = source_doc.as_object_mut() {
            obj.insert("incidentUtc".to_owned(), Value::String(committed_floor));
        }
        let new_source_sha = write_private_json(&receipts_dir.join("source.json"), &source_doc)?;
        if let Some(obj) = objectives_doc.as_object_mut() {
            obj.insert(
                "sourceSha256".to_owned(),
                Value::String(new_source_sha.clone()),
            );
        }
        let new_objectives_sha =
            write_private_json(&receipts_dir.join("objectives.json"), &objectives_doc)?;
        fence_state.source_sha256 = new_source_sha;
        fence_state.objectives_sha256 = new_objectives_sha;
        let updated_fence = serde_json::to_value(&fence_state).map_err(|_| "fence-state-encode")?;
        write_private_json(&root.join("fence-state.json"), &updated_fence)?;
    }

    let pre_fps = fingerprints(&mut sessions, run)?;
    let already_replayed = pre_fps
        .iter()
        .zip([true, true, true, true])
        .all(|(row, present)| row.matches(present));
    if !already_replayed
        && !pre_fps
            .iter()
            .zip([true, false, true, false])
            .all(|(row, present)| row.matches(present))
    {
        return Err("reconcile-precondition");
    }
    for session in &mut sessions {
        let order_a = Order::new(run, session.tenant, "a")?;
        if session
            .start_delivery(&order_a.key)
            .map_err(|_| "mark-a-suppression")?
            .is_some()
        {
            return Err("mark-a-not-suppressed-after-pitr");
        }
    }

    let blob_rows = readback_blob_checkpoints(work, run)?;
    let audit_rows = readback_audit_checkpoints(&audit_dir, run)?;
    let partner_rows = readback_partner_checkpoints(&journal_path, work, run)?;
    if !already_replayed {
        // 1. Pre-reconciliation readback: prove DB has only checkpoint 1 while blob/audit/partner have 1..2.
        let pre_inventory = query_sql_inventory(&mut sessions, run)?;
        let pre_db_rows = readback_db_checkpoints(&pre_inventory, &pre_fps, run)?;
        if pre_db_rows.len() != 1 {
            return Err("pre-reconcile-db-count");
        }
        let pre_db_json = pre_db_rows
            .iter()
            .map(|(seq, sha, _)| json!({"sequence": seq, "digest": sha}))
            .collect::<Vec<_>>();
        write_checkpoint_bundle(
            &receipts_dir,
            &fence_state.source_sha256,
            &pre_db_json,
            &blob_rows,
            &audit_rows,
            &partner_rows,
        )?;
        let pre_derived = run_derive_checkpoints(&receipts_dir)?;
        if pre_derived
            .get("checkpoints")
            .and_then(Value::as_array)
            .map(Vec::len)
            != Some(1)
        {
            return Err("pre-reconcile-derived-prefix");
        }
        let (pre_held, pre_confirmed) = run_project_suppression(&pre_inventory, &root)?;
        if !pre_held.is_empty() || pre_confirmed.len() != 2 {
            return Err("pre-reconcile-suppression-count");
        }
        let host_now = host_utc_now()?;
        let candidate_utc = db_utc(&mut admin_db, Some(restore_ready_utc), Some(&host_now))?;
        let pre_candidate = json!({
            "previousEpoch": 1,
            "routingEpoch": 2,
            "oldFenceUtc": fence_state.old_fence_utc,
            "restoreStartedUtc": restore_started_utc,
            "restoreReadyUtc": restore_ready_utc,
            "newEgressFencedUtc": fence_state.new_egress_fenced_utc,
            "reconciledUtc": candidate_utc,
            "checkpoints": source_doc.get("checkpoints").cloned().unwrap_or_else(|| json!([])),
            "heldUnknownDeliveries": pre_held,
            "retainedConfirmedDeliveries": pre_confirmed,
        });
        write_private_json(
            &receipts_dir.join("pre-reconcile-candidate.json"),
            &pre_candidate,
        )?;
        let (pre_code, _, _) = run_verify_recovery(
            &receipts_dir,
            "pre-reconcile-candidate.json",
            &["--pre-resume"],
        )?;
        let _ = fs::remove_file(receipts_dir.join("pre-reconcile-candidate.json"));
        if pre_code != 2 {
            return Err("pre-reconcile-verifier-must-reject");
        }

        // 2. Reconcile checkpoint 2 (mark-b) on the promoted target without partner re-emission.
        let journal = read_partner_journal(&journal_path)?;
        if journal.len() != 4 {
            return Err("partner-journal-before-reconcile");
        }
        let work_b = work.join(format!("p3pitr-{}-b", run.simple()));
        for (t_idx, session) in sessions.iter_mut().enumerate() {
            let order_b = Order::new(run, session.tenant, "b")?;
            let partner_receipt = &journal[2 + t_idx];
            replay_marker_b_without_send(
                session,
                &mut admin_db,
                &work_b,
                &order_b,
                &partner_receipt.delivery_id,
                &partner_receipt.sha256,
            )?;
        }
        if read_partner_journal(&journal_path)?.len() != 4 {
            return Err("partner-re-emitted-during-reconcile");
        }
    }

    // Verify all 4 fingerprints now match the pre-incident source writer byte-for-byte.
    let post_fps = fingerprints(&mut sessions, run)?;
    if !post_fps
        .iter()
        .zip([true, true, true, true])
        .all(|(row, present)| row.matches(present))
    {
        return Err("post-reconcile-fingerprints");
    }
    for (row, (src_tenant, src_marker, src_sha, src_attempt)) in
        post_fps.iter().zip(&fence_state.source_fingerprints)
    {
        if row.tenant != src_tenant
            || row.marker != src_marker
            || (row.marker == "a" && &row.sha256 != src_sha)
            || &row.attempt_id != src_attempt
        {
            return Err("post-reconcile-fingerprint-drift");
        }
    }

    // 3. Post-reconciliation readback and --pre-resume verification.
    let post_inventory = query_sql_inventory(&mut sessions, run)?;
    let post_db_rows = readback_db_checkpoints(&post_inventory, &post_fps, run)?;
    if post_db_rows.len() != 2 {
        return Err("post-reconcile-db-count");
    }
    let post_db_json = post_db_rows
        .iter()
        .map(|(seq, sha, _)| json!({"sequence": seq, "digest": sha}))
        .collect::<Vec<_>>();
    let checkpoint_inputs_sha = write_checkpoint_bundle(
        &receipts_dir,
        &fence_state.source_sha256,
        &post_db_json,
        &blob_rows,
        &audit_rows,
        &partner_rows,
    )?;
    let post_derived = run_derive_checkpoints(&receipts_dir)?;
    let derived_checkpoints = post_derived
        .get("checkpoints")
        .and_then(Value::as_array)
        .filter(|rows| rows.len() == 2)
        .ok_or("post-reconcile-derived-prefix")?
        .clone();
    let (post_held, post_confirmed) = run_project_suppression(&post_inventory, &root)?;
    if !post_held.is_empty() || post_confirmed.len() != 4 {
        return Err("post-reconcile-suppression-count");
    }
    let host_now = host_utc_now()?;
    let reconciled_utc = db_utc(&mut admin_db, Some(restore_ready_utc), Some(&host_now))?;
    let reconciliation_doc = json!({
        "previousEpoch": 1,
        "routingEpoch": 2,
        "oldFenceUtc": fence_state.old_fence_utc,
        "restoreStartedUtc": restore_started_utc,
        "restoreReadyUtc": restore_ready_utc,
        "newEgressFencedUtc": fence_state.new_egress_fenced_utc,
        "reconciledUtc": reconciled_utc,
        "checkpoints": derived_checkpoints,
        "heldUnknownDeliveries": post_held,
        "retainedConfirmedDeliveries": post_confirmed,
    });
    let reconciliation_sha = write_private_json(
        &receipts_dir.join("reconciliation.json"),
        &reconciliation_doc,
    )?;
    let (code, stdout, _) =
        run_verify_recovery(&receipts_dir, "reconciliation.json", &["--pre-resume"])?;
    if code != 0 {
        return Err("pre-resume-verifier-failed");
    }
    let verifier_summary: Value =
        serde_json::from_str(&stdout).map_err(|_| "pre-resume-summary-decode")?;
    if verifier_summary.get("result").and_then(Value::as_str) != Some("pass")
        || verifier_summary.get("check").and_then(Value::as_str)
            != Some("pre-resume-reconciliation")
        || verifier_summary
            .get("rpoTargetMet")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err("pre-resume-summary-invalid");
    }

    Ok(json!({
        "version": 2,
        "status": "pass",
        "mode": "reconcile-target",
        "tls": "TLSv1.3",
        "run_id": run.hyphenated().to_string(),
        "fqdn": fqdn,
        "pe_ip": ip,
        "reconciled_utc": reconciled_utc,
        "reconciliation_sha256": reconciliation_sha,
        "checkpoint_input_approval_sha256": checkpoint_inputs_sha,
        "objectives_sha256": fence_state.objectives_sha256,
        "pre_reconcile_checkpoints": [1],
        "post_reconcile_checkpoints": [1, 2],
        "verifier": verifier_summary,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resume_target_with<FS, FT>(
    target_session_a: Session,
    mut target_admin_db: Client,
    mut fresh_source_client: FS,
    mut fresh_target_session_a: FT,
    target_fqdn: &str,
    target_ip: Ipv4Addr,
    run: Uuid,
    work: &Path,
) -> Result<Value>
where
    FS: FnMut(bool) -> Result<Client>,
    FT: FnMut() -> Result<Session>,
{
    let root = recovery_root(work, run);
    let receipts_dir = root.join("receipts");
    let routing_dir = root.join("routing");
    let tls_dir = root.join("tls");
    let probe_dir = root.join("probe");
    let journal_path = root.join("partner-journal.jsonl");

    let (fence_val, _) = read_private_json(&root.join("fence-state.json"))?;
    let fence_state: FenceState =
        serde_json::from_value(fence_val).map_err(|_| "fence-state-decode")?;
    let (reconcile_doc, reconciliation_sha) =
        read_private_json(&receipts_dir.join("reconciliation.json"))?;
    let (_, checkpoint_inputs_sha) =
        read_private_json(&receipts_dir.join("checkpoint-inputs.json"))?;
    let (_, objectives_sha) = read_private_json(&receipts_dir.join("objectives.json"))?;
    let (_, source_sha) = read_private_json(&receipts_dir.join("source.json"))?;
    if source_sha != fence_state.source_sha256 || objectives_sha != fence_state.objectives_sha256 {
        return Err("resume-receipt-tampered");
    }
    let reconciled_utc = reconcile_doc
        .get("reconciledUtc")
        .and_then(Value::as_str)
        .ok_or("reconciled-utc-missing")?
        .to_owned();

    let routing = RecoveryRouting::open(&routing_dir)?;
    if routing.epoch() != 1
        || routing.admits(RoutingLeg::SourceEgress)
        || routing.admits(RoutingLeg::RecoveredIngress)
        || routing.admits(RoutingLeg::RecoveredEgress)
    {
        return Err("resume-routing-precondition");
    }

    let (ca_path, cert_path, key_path, token_bytes, token_hex) =
        ensure_tls_material(&tls_dir, run)?;
    if token_hex != fence_state.bearer_token {
        return Err("resume-token-mismatch");
    }
    let probe_order = Order::new(run, Tenant::A, "probe")?;
    let probe_logical_bytes =
        serde_json::to_vec(&json!(["edi_tenant_a", "order-v1", probe_order.key]))
            .map_err(|_| "probe-logical-id")?;
    let probe_delivery_id = raw::digest(&probe_logical_bytes);

    // Sample approvedUtc bounded by the current host UTC clock so --check-approval sees approvedUtc <= now.
    let host_now = host_utc_now()?;
    let approved_utc = db_utc(&mut target_admin_db, Some(&reconciled_utc), Some(&host_now))?;
    let approval_path = receipts_dir.join("approval.json");
    let approval_doc = json!({
        "sourceSha256": source_sha,
        "reconciliationSha256": reconciliation_sha,
        "checkpointInputApprovalSha256": checkpoint_inputs_sha,
        "objectivesSha256": objectives_sha,
        "approvedUtc": approved_utc,
    });
    let approval_sha = write_private_json(&approval_path, &approval_doc)?;
    let approval_arg = approval_path.to_str().ok_or("approval-path")?;

    let shared_session = Arc::new(Mutex::new(target_session_a));
    let (routed_utc, intake_succeeded_utc, new_egress_enabled_utc, sent_utc, delivery_acked_utc) =
        with_tokio(|rt| {
            let recovered_intake = spawn_intake_server(
                rt,
                &cert_path,
                &key_path,
                IntakeState {
                    token: Arc::new(token_bytes),
                    session: Some(Arc::clone(&shared_session)),
                    raw_store: Some(probe_dir.clone()),
                },
            )?;
            let partner_srv = spawn_partner_server(rt, &cert_path, &key_path, &journal_path)?;
            let source_egress = LoopbackRelay::start(
                partner_srv.port,
                Arc::clone(&routing),
                RoutingLeg::SourceEgress,
            )?;
            let recovered_ingress = LoopbackRelay::start(
                recovered_intake.port,
                Arc::clone(&routing),
                RoutingLeg::RecoveredIngress,
            )?;
            let recovered_egress = LoopbackRelay::start(
                partner_srv.port,
                Arc::clone(&routing),
                RoutingLeg::RecoveredEgress,
            )?;
            let client = https_client(&ca_path)?;
            let ingress_url = format!("https://127.0.0.1:{}/orders", recovered_ingress.port);
            let egress_url = format!("https://127.0.0.1:{}/deliveries", recovered_egress.port);
            let old_egress_url = format!("https://127.0.0.1:{}/deliveries", source_egress.port);

            // Prove recovered ingress is blocked before approval/cutover.
            let pre_cutover = rt.block_on(
                client
                    .post(&ingress_url)
                    .header(AUTHORIZATION, format!("Bearer {token_hex}"))
                    .body(probe_order.raw.clone())
                    .send(),
            );
            if pre_cutover.is_ok() || recovered_ingress.denied() != 1 {
                return Err("recovered-ingress-admitted-before-cutover");
            }

            // Verify cutover approval gate passes for epoch 1.
            let (approval_code, approval_out, _) = run_verify_recovery(
                &receipts_dir,
                "reconciliation.json",
                &[
                    "--check-approval",
                    "--approval",
                    approval_arg,
                    "--approval-sha256",
                    &approval_sha,
                    "--current-routing-epoch",
                    "1",
                ],
            )?;
            if approval_code != 0 {
                return Err("cutover-approval-check-failed");
            }
            let approval_summary: Value =
                serde_json::from_str(&approval_out).map_err(|_| "approval-summary-decode")?;
            if approval_summary.get("result").and_then(Value::as_str) != Some("pass") {
                return Err("cutover-approval-not-pass");
            }

            // Race two threads on compare_and_route(1, 2) to prove atomic single-winner cutover.
            let barrier = Barrier::new(2);
            let (first, second) = thread::scope(|scope| {
                let left = scope.spawn(|| {
                    barrier.wait();
                    routing.compare_and_route(1, 2)
                });
                let right = scope.spawn(|| {
                    barrier.wait();
                    routing.compare_and_route(1, 2)
                });
                (left.join().unwrap(), right.join().unwrap())
            });
            let first = first?;
            let second = second?;
            if [first.is_some(), second.is_some()] != [true, false]
                && [first.is_some(), second.is_some()] != [false, true]
            {
                return Err("compare-and-route-not-single-winner");
            }
            let winner = first.or(second).ok_or("compare-and-route-winner")?;
            let routed = db_utc(&mut target_admin_db, Some(&approved_utc), None)?;

            // Reopen persisted routing state and prove replay rejection for epoch 2.
            let reopened = RecoveryRouting::open(&routing_dir)?;
            if reopened.epoch() != 2
                || !reopened.admits(RoutingLeg::RecoveredIngress)
                || reopened.admits(RoutingLeg::SourceEgress)
                || reopened.admits(RoutingLeg::RecoveredEgress)
                || reopened.compare_and_route(1, 2)?.is_some()
            {
                return Err("reopened-routing-state-invalid");
            }
            let (replay_code, _, _) = run_verify_recovery(
                &receipts_dir,
                "reconciliation.json",
                &[
                    "--check-approval",
                    "--approval",
                    approval_arg,
                    "--approval-sha256",
                    &approval_sha,
                    "--current-routing-epoch",
                    "2",
                ],
            )?;
            if replay_code != 2 {
                return Err("cutover-approval-replay-not-rejected");
            }

            // Prove invalid token is rejected with 401 over recovered HTTPS ingress.
            let bad_token = "0".repeat(64);
            let unauth_resp = rt
                .block_on(
                    client
                        .post(&ingress_url)
                        .header(AUTHORIZATION, format!("Bearer {bad_token}"))
                        .body(probe_order.raw.clone())
                        .send(),
                )
                .map_err(|_| "recovered-ingress-unauth")?;
            if unauth_resp.status() != StatusCode::UNAUTHORIZED {
                return Err("recovered-ingress-unauth-status");
            }

            // Submit the fresh post-resumption probe order over recovered HTTPS ingress.
            let intake_resp = rt
                .block_on(
                    client
                        .post(&ingress_url)
                        .header(AUTHORIZATION, format!("Bearer {token_hex}"))
                        .body(probe_order.raw.clone())
                        .send(),
                )
                .map_err(|_| "recovered-ingress-post")?;
            if intake_resp.status() != StatusCode::CREATED {
                return Err("recovered-ingress-status");
            }
            let intake_succeeded = db_utc(&mut target_admin_db, Some(&routed), None)?;

            // Claim, apply, publish, and consume the probe order while recovered egress is still fenced.
            let mut work_session = fresh_target_session_a()?;
            let claim = work_session
                .claim(&probe_order.key, Duration::from_secs(30))
                .map_err(|_| "probe-claim")?
                .ok_or("probe-not-claimed")?;
            if !work_session
                .apply(probe_dir.as_path(), &claim)
                .map_err(|_| "probe-apply")?
            {
                return Err("probe-not-applied");
            }
            let mut broker_msg = None;
            let published = work_session
                .publish(&probe_order.key, |msg| {
                    if msg.body().len() > PAYLOAD_LIMIT {
                        return Err(Error::InvalidInput);
                    }
                    broker_msg = Some((msg.message_id().to_owned(), msg.body().to_vec()));
                    Ok(())
                })
                .map_err(|_| "probe-publish")?;
            let (msg_id, msg_body) = broker_msg
                .filter(|_| published)
                .ok_or("probe-not-published")?;
            if !work_session
                .consume_message(&msg_id, &msg_body, || Ok(()))
                .map_err(|_| "probe-consume")?
            {
                return Err("probe-not-consumed");
            }

            // Prove recovered egress is still fenced before open_egress().
            let premature_egress = rt.block_on(
                client
                    .post(&egress_url)
                    .header(PARTNER_HEADER, run.hyphenated().to_string())
                    .body(probe_order.canonical.clone())
                    .send(),
            );
            if premature_egress.is_ok()
                || recovered_egress.denied() != 1
                || read_partner_journal(&journal_path)?.len() != 4
            {
                return Err("recovered-egress-admitted-early");
            }

            // Open recovered egress and dispatch the fresh probe delivery to partner over TLS 1.3.
            winner.open_egress()?;
            let egress_enabled = db_utc(&mut target_admin_db, Some(&intake_succeeded), None)?;
            let delivery = work_session
                .start_delivery(&probe_order.key)
                .map_err(|_| "probe-start-delivery")?
                .ok_or("probe-delivery-missing")?;
            if delivery.payload() != probe_order.canonical
                || !valid_delivery_id(delivery.delivery_id())
            {
                return Err("probe-delivery-payload");
            }
            let attempt_uuid = delivery.delivery_id().to_owned();
            let sent = db_utc(&mut target_admin_db, Some(&egress_enabled), None)?;
            let partner_resp = rt
                .block_on(
                    client
                        .post(&egress_url)
                        .header(PARTNER_HEADER, &attempt_uuid)
                        .body(delivery.payload().to_vec())
                        .send(),
                )
                .map_err(|_| "probe-partner-post")?;
            if partner_resp.status() != StatusCode::NO_CONTENT
                || partner_resp
                    .headers()
                    .get(PARTNER_HEADER)
                    .and_then(|v| v.to_str().ok())
                    != Some(attempt_uuid.as_str())
            {
                return Err("probe-partner-ack");
            }
            work_session
                .finish_delivery(delivery, Transport::Confirmed)
                .map_err(|_| "probe-finish-delivery")?;
            if work_session
                .start_delivery(&probe_order.key)
                .map_err(|_| "probe-retry-check")?
                .is_some()
            {
                return Err("probe-not-suppressed-after-ack");
            }

            // Prove old source egress remains fenced after resumption.
            let old_egress_after = rt.block_on(
                client
                    .post(&old_egress_url)
                    .header(PARTNER_HEADER, run.hyphenated().to_string())
                    .body("{}")
                    .send(),
            );
            if old_egress_after.is_ok() || source_egress.denied() != 1 {
                return Err("old-egress-unblocked-after-resume");
            }

            let acked = db_utc(&mut target_admin_db, Some(&sent), None)?;
            recovered_intake.shutdown(rt);
            partner_srv.shutdown(rt);
            Ok((routed, intake_succeeded, egress_enabled, sent, acked))
        })?;

    if read_partner_journal(&journal_path)?.len() != 5 {
        return Err("partner-journal-final-count");
    }

    // Prove old source database remains fenced for writable tenant sessions after resumption.
    for tenant in TENANTS {
        let candidate = fresh_source_client(false)?;
        if authorize_lab(candidate, tenant, false).is_ok() {
            return Err("source-writable-after-resume");
        }
    }

    let mut recovery_map = reconcile_doc.as_object().ok_or("reconcile-object")?.clone();
    recovery_map.insert("approvedUtc".to_owned(), Value::String(approved_utc));
    recovery_map.insert("routedUtc".to_owned(), Value::String(routed_utc));
    recovery_map.insert(
        "newEgressEnabledUtc".to_owned(),
        Value::String(new_egress_enabled_utc),
    );
    recovery_map.insert(
        "probeDeliveryId".to_owned(),
        Value::String(probe_delivery_id.clone()),
    );
    recovery_map.insert(
        "intakeSucceededUtc".to_owned(),
        Value::String(intake_succeeded_utc),
    );
    recovery_map.insert(
        "deliveryAckedUtc".to_owned(),
        Value::String(delivery_acked_utc),
    );
    recovery_map.insert(
        "emittedDeliveries".to_owned(),
        json!([{
            "deliveryId": probe_delivery_id,
            "sentUtc": sent_utc,
        }]),
    );
    let recovery_doc = Value::Object(recovery_map);
    let recovery_path = receipts_dir.join("recovery.json");
    let recovery_sha = write_private_json(&recovery_path, &recovery_doc)?;
    let reconcile_path = receipts_dir.join("reconciliation.json");
    let reconcile_arg = reconcile_path.to_str().ok_or("reconcile-path")?;

    let (final_code, final_out, _) = run_verify_recovery(
        &receipts_dir,
        "recovery.json",
        &[
            "--reconciliation",
            reconcile_arg,
            "--approval",
            approval_arg,
            "--approval-sha256",
            &approval_sha,
        ],
    )?;
    if final_code != 0 {
        return Err("final-recovery-verifier-failed");
    }
    let verifier_summary: Value =
        serde_json::from_str(&final_out).map_err(|_| "final-summary-decode")?;
    if verifier_summary.get("result").and_then(Value::as_str) != Some("pass")
        || verifier_summary
            .get("sourceVersion")
            .and_then(Value::as_i64)
            != Some(2)
        || verifier_summary
            .get("rpoTargetMet")
            .and_then(Value::as_bool)
            != Some(true)
        || verifier_summary
            .get("rtoTargetMet")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err("final-summary-invalid");
    }

    Ok(json!({
        "version": 2,
        "status": "pass",
        "mode": "resume-target",
        "tls": "TLSv1.3",
        "run_id": run.hyphenated().to_string(),
        "fqdn": target_fqdn,
        "pe_ip": target_ip,
        "approval_sha256": approval_sha,
        "recovery_sha256": recovery_sha,
        "probe_delivery_id": probe_delivery_id,
        "verifier": verifier_summary,
    }))
}

pub(crate) fn export_receipts_with(run: Uuid, work: &Path, kind: ExportKind) -> Result<Value> {
    let root = recovery_root(work, run);
    let receipts_dir = root.join("receipts");
    let approval_path = receipts_dir.join("approval.json");
    let (_, approval_sha) = read_private_json(&approval_path)?;
    let reconcile_path = receipts_dir.join("reconciliation.json");
    let approval_arg = approval_path.to_str().ok_or("approval-path")?;
    let reconcile_arg = reconcile_path.to_str().ok_or("reconcile-path")?;
    let (code, _, _) = run_verify_recovery(
        &receipts_dir,
        "recovery.json",
        &[
            "--reconciliation",
            reconcile_arg,
            "--approval",
            approval_arg,
            "--approval-sha256",
            &approval_sha,
        ],
    )?;
    if code != 0 {
        return Err("export-receipts-unverified");
    }
    let files: &[&str] = match kind {
        ExportKind::Inputs => &["source.json", "objectives.json", "checkpoint-inputs.json"],
        ExportKind::Checkpoints => &[
            "db-checkpoints.json",
            "blob-checkpoints.json",
            "audit-checkpoints.json",
            "partner-checkpoints.json",
        ],
        ExportKind::Reconciliation => &["reconciliation.json", "approval.json"],
        ExportKind::Outcomes => &["recovery.json"],
    };
    let mut bundle = Map::new();
    for name in files {
        let (doc, sha) = read_private_json(&receipts_dir.join(name))?;
        bundle.insert(
            (*name).to_owned(),
            json!({
                "sha256": sha,
                "content": doc,
            }),
        );
    }
    Ok(json!({
        "version": 2,
        "status": "pass",
        "mode": "export-receipts",
        "kind": match kind {
            ExportKind::Inputs => "inputs",
            ExportKind::Checkpoints => "checkpoints",
            ExportKind::Reconciliation => "reconciliation",
            ExportKind::Outcomes => "outcomes",
        },
        "run_id": run.hyphenated().to_string(),
        "files": bundle,
    }))
}

#[cfg(test)]
pub(crate) fn verify_synthetic_v2_pipeline(work: &Path) -> Result<()> {
    let run = Uuid::parse_str("018fe014-6b10-7000-8000-000000000073").map_err(|_| "run-uuid")?;
    let root = recovery_root(work, run);
    ensure_private_dir(&root)?;
    let receipts_dir = root.join("receipts");
    let audit_dir = root.join("audit");
    let routing_dir = root.join("routing");
    for dir in [&receipts_dir, &audit_dir, &routing_dir] {
        ensure_private_dir(dir)?;
    }

    let journal_path = root.join("partner-journal.jsonl");
    let mut inventory = Map::new();
    for key in [
        "inbox",
        "orders",
        "effect_ledger",
        "outbox",
        "audit",
        "consumer_ledger",
        "delivery",
        "delivery_attempt",
        "ack",
    ] {
        inventory.insert(key.to_owned(), Value::Array(Vec::new()));
    }

    let times = ["2026-12-05T11:30:00.100000Z", "2026-12-05T11:35:05.200000Z"];
    let mut synthetic_fps = Vec::with_capacity(4);
    for (idx, marker) in MARKERS.iter().enumerate() {
        let dir = work.join(format!("p3pitr-{}-{marker}", run.simple()));
        ensure_private_dir(&dir)?;
        for (t_idx, tenant) in TENANTS.iter().enumerate() {
            let order = Order::new(run, *tenant, marker)?;
            let raw_sha = raw::digest(&order.raw);
            let can_sha = raw::digest(&order.canonical);
            dir.as_path()
                .store(*tenant, &raw_sha, &order.raw)
                .map_err(|_| "blob-store")?;
            let attempt_id = format!("018fe014-6b10-7000-8000-0000000000{}{}", idx + 1, t_idx + 1);
            fs::write(
                dir.join(format!("{}.partner", tenant.role())),
                format!("{attempt_id} {can_sha}\n"),
            )
            .map_err(|_| "partner-write")?;
            let mut jfile = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&journal_path)
                .map_err(|_| "partner-journal")?;
            let mut jline = serde_json::to_vec(&PartnerReceipt {
                delivery_id: attempt_id.clone(),
                sha256: can_sha.clone(),
            })
            .map_err(|_| "partner-journal")?;
            jline.push(b'\n');
            jfile.write_all(&jline).map_err(|_| "partner-journal")?;

            let role = tenant.role();
            let key = &order.key;
            let ts = times[idx];
            synthetic_fps.push(super::Fingerprint {
                tenant: role,
                marker,
                message_key: key.clone(),
                counts: super::COMPLETE.to_vec(),
                sha256: can_sha.clone(),
                attempt_id: Some(attempt_id.clone()),
                ack_received_utc: Some(ts.to_owned()),
                complete: true,
            });
            inventory["inbox"]
                .as_array_mut()
                .unwrap()
                .push(json!([role, "order-v1", key, "applied", raw_sha, 1, true]));
            inventory["orders"].as_array_mut().unwrap().push(json!([
                role,
                "order-v1",
                key,
                format!("order-{key}"),
                2,
                125,
                250,
                "USD"
            ]));
            inventory["effect_ledger"]
                .as_array_mut()
                .unwrap()
                .push(json!([
                    role,
                    "order-v1",
                    key,
                    "create_order",
                    format!("order-{key}")
                ]));
            inventory["outbox"]
                .as_array_mut()
                .unwrap()
                .push(json!([role, "order-v1", key, true, can_sha]));
            for event in ["received", "applied"] {
                inventory["audit"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!([role, "order-v1", key, event]));
            }
            inventory["consumer_ledger"]
                .as_array_mut()
                .unwrap()
                .push(json!([role, "order-v1", key, "delivery"]));
            inventory["delivery"].as_array_mut().unwrap().push(json!([
                role,
                "order-v1",
                key,
                "transport_confirmed"
            ]));
            inventory["delivery_attempt"]
                .as_array_mut()
                .unwrap()
                .push(json!([role, "order-v1", key, attempt_id]));
            inventory["ack"].as_array_mut().unwrap().push(json!([
                role,
                "order-v1",
                key,
                "transport",
                true
            ]));
        }
    }

    let _ = export_audit_batches(&inventory, &audit_dir, run)?;
    let audit_rows = readback_audit_checkpoints(&audit_dir, run)?;
    let blob_rows = readback_blob_checkpoints(work, run)?;
    let partner_rows = readback_partner_checkpoints(&journal_path, work, run)?;
    let db_rows = readback_db_checkpoints(&inventory, &synthetic_fps, run)?;
    if db_rows.len() != 2 {
        return Err("synthetic-db-rows");
    }
    let (held, confirmed) = run_project_suppression(&inventory, &root)?;
    if !held.is_empty() || confirmed.len() != 4 {
        return Err("synthetic-suppression");
    }

    let mut checkpoints = Vec::with_capacity(2);
    for idx in 0..2 {
        checkpoints.push(json!({
            "sequence": idx + 1,
            "committedUtc": db_rows[idx].2,
            "digests": {
                "db": db_rows[idx].1,
                "blob": blob_rows[idx].get("digest").unwrap(),
                "audit": audit_rows[idx].get("digest").unwrap(),
                "partner": partner_rows[idx].get("digest").unwrap(),
            },
        }));
    }

    let source_doc = json!({
        "version": 2,
        "incidentUtc": "2026-12-05T11:35:06.000000Z",
        "sourceClosedUtc": "2026-12-05T11:35:06.400000Z",
        "routingEpoch": 1,
        "checkpointCount": 2,
        "checkpoints": checkpoints,
        "unknownDeliveries": held,
        "confirmedDeliveries": confirmed,
    });
    let source_sha = write_private_json(&receipts_dir.join("source.json"), &source_doc)?;
    let objectives_doc = json!({
        "version": 1,
        "scope": "same-region",
        "sourceSha256": source_sha,
        "routingEpoch": 2,
        "rpoLimitSeconds": SAME_REGION_RPO_LIMIT_SECONDS,
        "rtoLimitSeconds": SAME_REGION_RTO_LIMIT_SECONDS,
    });
    let objectives_sha =
        write_private_json(&receipts_dir.join("objectives.json"), &objectives_doc)?;

    let db_json = db_rows
        .iter()
        .map(|(seq, sha, _)| json!({"sequence": seq, "digest": sha}))
        .collect::<Vec<_>>();
    let checkpoint_inputs_sha = write_checkpoint_bundle(
        &receipts_dir,
        &source_sha,
        &db_json,
        &blob_rows,
        &audit_rows,
        &partner_rows,
    )?;
    let derived = run_derive_checkpoints(&receipts_dir)?;
    let derived_checkpoints = derived
        .get("checkpoints")
        .and_then(Value::as_array)
        .filter(|rows| rows.len() == 2)
        .ok_or("synthetic-derive-checkpoints")?
        .clone();

    let reconcile_doc = json!({
        "previousEpoch": 1,
        "routingEpoch": 2,
        "oldFenceUtc": {
            "ingress": "2026-12-05T11:35:06.100000Z",
            "writes": "2026-12-05T11:35:06.300000Z",
            "egress": "2026-12-05T11:35:06.200000Z",
        },
        "restoreStartedUtc": "2026-12-05T11:35:07.000000Z",
        "restoreReadyUtc": "2026-12-05T11:50:00.000000Z",
        "newEgressFencedUtc": "2026-12-05T11:35:06.250000Z",
        "reconciledUtc": "2026-12-05T11:50:05.000000Z",
        "checkpoints": derived_checkpoints,
        "heldUnknownDeliveries": held,
        "retainedConfirmedDeliveries": confirmed,
    });
    let reconciliation_sha =
        write_private_json(&receipts_dir.join("reconciliation.json"), &reconcile_doc)?;
    let (pre_code, _, _) =
        run_verify_recovery(&receipts_dir, "reconciliation.json", &["--pre-resume"])?;
    if pre_code != 0 {
        return Err("synthetic-pre-resume-failed");
    }

    let approval_doc = json!({
        "sourceSha256": source_sha,
        "reconciliationSha256": reconciliation_sha,
        "checkpointInputApprovalSha256": checkpoint_inputs_sha,
        "objectivesSha256": objectives_sha,
        "approvedUtc": "2026-12-05T11:50:06.000000Z",
    });
    let approval_path = receipts_dir.join("approval.json");
    let _ = write_private_json(&approval_path, &approval_doc)?;

    let probe_order = Order::new(run, Tenant::A, "probe")?;
    let probe_id_bytes = serde_json::to_vec(&json!(["edi_tenant_a", "order-v1", probe_order.key]))
        .map_err(|_| "probe-id")?;
    let probe_delivery_id = raw::digest(&probe_id_bytes);

    let mut recovery_map = reconcile_doc.as_object().unwrap().clone();
    recovery_map.insert(
        "approvedUtc".to_owned(),
        json!("2026-12-05T11:50:06.000000Z"),
    );
    recovery_map.insert("routedUtc".to_owned(), json!("2026-12-05T11:50:07.000000Z"));
    recovery_map.insert(
        "newEgressEnabledUtc".to_owned(),
        json!("2026-12-05T11:50:08.000000Z"),
    );
    recovery_map.insert("probeDeliveryId".to_owned(), json!(probe_delivery_id));
    recovery_map.insert(
        "intakeSucceededUtc".to_owned(),
        json!("2026-12-05T11:50:07.500000Z"),
    );
    recovery_map.insert(
        "deliveryAckedUtc".to_owned(),
        json!("2026-12-05T11:50:09.000000Z"),
    );
    recovery_map.insert(
        "emittedDeliveries".to_owned(),
        json!([{"deliveryId": probe_delivery_id, "sentUtc": "2026-12-05T11:50:08.500000Z"}]),
    );
    let recovery_path = receipts_dir.join("recovery.json");
    let _ = write_private_json(&recovery_path, &Value::Object(recovery_map))?;

    let tls_dir = root.join("tls");
    let routing_dir = root.join("routing");
    ensure_private_dir(&tls_dir)?;
    ensure_private_dir(&routing_dir)?;
    let routing = RecoveryRouting::create(&routing_dir)?;
    let (ca_path, cert_path, key_path, token_bytes, token_hex) =
        ensure_tls_material(&tls_dir, run)?;
    with_tokio(|rt| {
        let srv = spawn_intake_server(
            rt,
            &cert_path,
            &key_path,
            IntakeState {
                token: Arc::new(token_bytes),
                session: None,
                raw_store: None,
            },
        )?;
        let partner_srv = spawn_partner_server(rt, &cert_path, &key_path, &journal_path)?;
        let egress_relay = LoopbackRelay::start(
            partner_srv.port,
            Arc::clone(&routing),
            RoutingLeg::SourceEgress,
        )?;
        let client = https_client(&ca_path)?;
        let url = format!("https://127.0.0.1:{}/orders", srv.port);
        let resp = rt
            .block_on(
                client
                    .post(&url)
                    .header(AUTHORIZATION, format!("Bearer {token_hex}"))
                    .body("{}")
                    .send(),
            )
            .map_err(|_| "source-intake-precheck")?;
        if resp.status() != StatusCode::CREATED {
            return Err("source-intake-precheck");
        }
        srv.shutdown(rt);
        if rt
            .block_on(
                client
                    .post(&url)
                    .header(AUTHORIZATION, format!("Bearer {token_hex}"))
                    .body("{}")
                    .send(),
            )
            .is_ok()
        {
            return Err("source-intake-not-fenced");
        }
        routing.fence_source()?;
        let egress_url = format!("https://127.0.0.1:{}/deliveries", egress_relay.port);
        if rt
            .block_on(
                client
                    .post(&egress_url)
                    .header(PARTNER_HEADER, run.hyphenated().to_string())
                    .body("{}")
                    .send(),
            )
            .is_ok()
            || egress_relay.denied() != 1
        {
            return Err("source-egress-not-fenced");
        }
        partner_srv.shutdown(rt);
        Ok(())
    })?;

    for kind in [
        ExportKind::Inputs,
        ExportKind::Checkpoints,
        ExportKind::Reconciliation,
        ExportKind::Outcomes,
    ] {
        let exported = export_receipts_with(run, work, kind)?;
        let encoded = serde_json::to_vec(&exported).map_err(|_| "export-encode")?;
        if encoded.len() > super::OUTPUT_LIMIT {
            return Err("export-batch-exceeds-output-limit");
        }
    }
    Ok(())
}
