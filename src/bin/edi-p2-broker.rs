#[cfg(feature = "horizondb")]
use edi_local::HorizonDb;
use edi_local::{
    BrokerDelivery, BrokerReceiver, ConsumeOutcome, DEPLOYMENT_PROFILE_ENV, DeploymentProfile,
    Error, OutboxMessage, Session, TenancyMode, Tenant,
};
use serde::{Deserialize, Serialize};
use std::{
    env,
    path::Path,
    process::{ExitCode, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    runtime::{Builder, Runtime},
    time::timeout,
};

const FRAME_BYTES: usize = 2048;
const MAX_MESSAGE_ID: usize = 128;
const MAX_BODY_BYTES: usize = 256;
const STARTUP: Duration = Duration::from_secs(10);
const ROUND_TRIP: Duration = Duration::from_secs(30);
const SHUTDOWN: Duration = Duration::from_secs(5);
const RELAY_BATCH_SIZE: u16 = 16;
const LOCAL_USAGE: &str = "usage: edi-p2-broker {publish|consume} SOCKET_DIR {a|b} NAMESPACE_HOST BUS_UAMI_CLIENT_ID PYTHON BRIDGE";
#[cfg(feature = "horizondb")]
const AZURE_USAGE: &str = "usage: edi-p2-broker {publish|consume} --horizondb {a|b} WRITER_FQDN DB_CA_PEM DB_UAMI_CLIENT_ID NAMESPACE_HOST BUS_UAMI_CLIENT_ID PYTHON BRIDGE";
const HELD_FLAG: &str = "--p3-held-credentials-stdin";

#[cfg(all(feature = "p3-edi-ha-diagnostics", target_os = "linux"))]
#[path = "edi_p2_apply/held_credentials.rs"]
mod held_credentials;

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request<'a> {
    Send { message_id: &'a str, body: &'a str },
    Receive,
    Complete,
    DeadLetter,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Ready {},
    Ok {},
    Empty {},
    Message { message_id: String, body: String },
    Invalid {},
    Error { code: RemoteError },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RemoteError {
    Config,
    Protocol,
    Send,
    Receive,
    Complete,
    DeadLetter,
    Startup,
}

impl RemoteError {
    fn stage(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Protocol => "protocol",
            Self::Send => "send",
            Self::Receive => "receive",
            Self::Complete => "complete",
            Self::DeadLetter => "dead_letter",
            Self::Startup => "startup",
        }
    }
}

enum Fault {
    Io,
    Timeout,
    Protocol,
    Remote(RemoteError),
}

fn report(fault: Fault) -> Error {
    match fault {
        Fault::Io => eprintln!("edi-p2-broker: bridge I/O failed"),
        Fault::Timeout => {
            eprintln!("edi-p2-broker: bridge timed out; remote outcome may be unknown")
        }
        Fault::Protocol => eprintln!("edi-p2-broker: invalid bridge frame or state"),
        Fault::Remote(code) => {
            eprintln!("edi-p2-broker: bridge operation failed at {}", code.stage())
        }
    }
    Error::BrokerTransport
}

async fn read_reply(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Reply, Fault> {
    let mut line = Vec::new();
    reader
        .take(FRAME_BYTES as u64)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| Fault::Io)?;
    if line.is_empty() {
        return Err(Fault::Io);
    }
    if line.last() != Some(&b'\n') || line.trim_ascii_start().first() != Some(&b'{') {
        return Err(Fault::Protocol);
    }
    let reply: Reply = serde_json::from_slice(&line).map_err(|_| Fault::Protocol)?;
    match reply {
        Reply::Error { code } => Err(Fault::Remote(code)),
        Reply::Message {
            ref message_id,
            ref body,
        } if message_id.is_empty()
            || message_id.len() > MAX_MESSAGE_ID
            || body.len() > MAX_BODY_BYTES =>
        {
            Err(Fault::Protocol)
        }
        _ => Ok(reply),
    }
}

struct Bridge {
    rt: Runtime,
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Bridge {
    fn start(mut command: Command, profile: DeploymentProfile) -> Result<Self, Error> {
        let rt = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| report(Fault::Io))?;
        let mut child = {
            let _context = rt.enter();
            command
                .env_clear()
                .env(DEPLOYMENT_PROFILE_ENV, profile.id())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|_| report(Fault::Io))?
        };
        let input = child.stdin.take().ok_or_else(|| report(Fault::Io))?;
        let output = child.stdout.take().ok_or_else(|| report(Fault::Io))?;
        let mut bridge = Self {
            rt,
            child,
            input: Some(input),
            output: BufReader::new(output),
        };
        let result = bridge.rt.block_on(async {
            timeout(STARTUP, read_reply(&mut bridge.output))
                .await
                .map_err(|_| Fault::Timeout)?
        });
        match result {
            Ok(Reply::Ready {}) => Ok(bridge),
            Ok(_) => Err(report(Fault::Protocol)),
            Err(fault) => Err(report(fault)),
        }
    }

    fn request<T>(
        &mut self,
        request: Request<'_>,
        decode: impl FnOnce(Reply) -> Option<T>,
    ) -> Result<T, Error> {
        let input = self.input.as_mut().ok_or(Error::BrokerTransport)?;
        let result = self.rt.block_on(async {
            timeout(ROUND_TRIP, async {
                let mut line = serde_json::to_vec(&request).map_err(|_| Fault::Protocol)?;
                if line.len() >= FRAME_BYTES {
                    return Err(Fault::Protocol);
                }
                line.push(b'\n');
                input.write_all(&line).await.map_err(|_| Fault::Io)?;
                read_reply(&mut self.output).await
            })
            .await
            .map_err(|_| Fault::Timeout)?
        });
        match result.and_then(|reply| decode(reply).ok_or(Fault::Protocol)) {
            Ok(value) => Ok(value),
            Err(fault) => {
                self.abort();
                Err(report(fault))
            }
        }
    }

    fn send(&mut self, message: &OutboxMessage) -> Result<(), Error> {
        let body = std::str::from_utf8(message.body()).map_err(|_| report(Fault::Protocol))?;
        self.ack(Request::Send {
            message_id: message.message_id(),
            body,
        })
    }

    fn ack(&mut self, request: Request<'_>) -> Result<(), Error> {
        self.request(request, |reply| matches!(reply, Reply::Ok {}).then_some(()))
    }

    fn finish(&mut self) -> Result<(), Error> {
        drop(self.input.take());
        self.rt.block_on(async {
            let status = timeout(SHUTDOWN, self.child.wait())
                .await
                .map_err(|_| report(Fault::Timeout))?
                .map_err(|_| report(Fault::Io))?;
            if !status.success() {
                return Err(report(Fault::Io));
            }
            Ok(())
        })
    }

    fn abort(&mut self) {
        drop(self.input.take());
        let _ = self
            .rt
            .block_on(async { timeout(SHUTDOWN, self.child.kill()).await });
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            self.abort();
        }
    }
}

impl BrokerReceiver for Bridge {
    fn receive(&mut self) -> Result<Option<BrokerDelivery>, Error> {
        self.request(Request::Receive, |reply| match reply {
            Reply::Empty {} => Some(None),
            Reply::Invalid {} => Some(Some(BrokerDelivery::Malformed)),
            Reply::Message { message_id, body } => Some(Some(BrokerDelivery::Envelope {
                message_id,
                body: body.into_bytes(),
            })),
            _ => None,
        })
    }

    fn complete(&mut self) -> Result<(), Error> {
        self.ack(Request::Complete)
    }

    fn dead_letter(&mut self) -> Result<(), Error> {
        self.ack(Request::DeadLetter)
    }
}

fn run() -> Result<(), String> {
    let profile = DeploymentProfile::from_env()?;
    let args: Vec<_> = env::args_os().skip(1).collect();
    let azure = args.get(1).is_some_and(|arg| arg == "--horizondb");
    let held_mode = args.get(1).is_some_and(|arg| arg == HELD_FLAG);
    let tenancy = TenancyMode::from_env()?;
    if azure || held_mode {
        profile.require_production_like()?;
    }
    if !azure {
        tenancy.require_shared()?;
    }
    if held_mode {
        #[cfg(not(feature = "p3-edi-ha-diagnostics"))]
        return Err(
            "--p3-held-credentials-stdin requires the p3-edi-ha-diagnostics feature".into(),
        );
        #[cfg(all(feature = "p3-edi-ha-diagnostics", not(target_os = "linux")))]
        return Err("--p3-held-credentials-stdin requires Linux".into());
        #[cfg(all(feature = "p3-edi-ha-diagnostics", target_os = "linux"))]
        return held::run(&args).map_err(str::to_owned);
    }
    let usage = if azure {
        #[cfg(not(feature = "horizondb"))]
        return Err("--horizondb requires the horizondb feature".into());
        #[cfg(feature = "horizondb")]
        AZURE_USAGE
    } else {
        LOCAL_USAGE
    };
    let (mode, database, tenant, bus) = match args.as_slice() {
        [mode, socket, tenant, bus @ ..] if !azure && bus.len() == 4 => {
            if !Path::new(socket).is_absolute() {
                return Err("SOCKET_DIR must be an absolute path".into());
            }
            (mode, Database::Local(Path::new(socket)), tenant, bus)
        }
        #[cfg(feature = "horizondb")]
        [mode, flag, tenant, writer, ca, db_id, bus @ ..]
            if flag == "--horizondb" && bus.len() == 4 =>
        {
            let database = Database::Azure {
                writer: writer.to_str().ok_or(usage)?,
                ca: Path::new(ca),
                client_id: db_id.to_str().ok_or(usage)?,
            };
            (mode, database, tenant, bus)
        }
        _ => return Err(usage.into()),
    };
    let [host, client_id, python, bridge] = bus else {
        return Err(usage.into());
    };
    let tenant_id = match tenant.to_str() {
        Some("a") => Tenant::A,
        Some("b") => Tenant::B,
        _ => return Err(usage.into()),
    };
    let publish = match mode.to_str() {
        Some("publish") => true,
        Some("consume") => false,
        _ => return Err(usage.into()),
    };
    if ![python, bridge]
        .into_iter()
        .all(|arg| Path::new(arg).is_absolute())
    {
        return Err("PYTHON and BRIDGE must be absolute paths".into());
    }
    let mut command = Command::new(python);
    command
        .args(["-I", "-B"])
        .arg(bridge)
        .args([mode, tenant, host, client_id]);
    match database {
        Database::Local(socket) => {
            let session = Session::connect(socket, tenant_id).map_err(|e| e.to_string())?;
            run_worker(session, publish, command, profile)
        }
        #[cfg(feature = "horizondb")]
        Database::Azure {
            writer,
            ca,
            client_id,
        } => {
            let db = HorizonDb::new_for_mode(tenancy, tenant_id, writer, client_id, ca)
                .map_err(|e| e.to_string())?;
            let runtime = Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .map_err(|_| "cannot start HorizonDB worker runtime")?;
            runtime
                .block_on(runtime.spawn_blocking(move || {
                    let session = db.connect().map_err(|e| e.to_string())?;
                    run_worker(session, publish, command, profile)
                }))
                .map_err(|_| "background broker worker failed")?
        }
    }
}

enum Database<'a> {
    Local(&'a Path),
    #[cfg(feature = "horizondb")]
    Azure {
        writer: &'a str,
        ca: &'a Path,
        client_id: &'a str,
    },
}

fn run_worker(
    mut session: Session,
    publish: bool,
    command: Command,
    profile: DeploymentProfile,
) -> Result<(), String> {
    let mut bridge = Bridge::start(command, profile).map_err(|e| e.to_string())?;
    let result = if publish {
        session
            .relay_outbox(RELAY_BATCH_SIZE, |message| bridge.send(message))
            .map(|published| format!("published={published}"))
    } else {
        session
            .receive_from_broker(&mut bridge)
            .map(|outcome| match outcome {
                ConsumeOutcome::Empty => "broker=empty".into(),
                ConsumeOutcome::Created => "broker=created".into(),
                ConsumeOutcome::Duplicate => "broker=duplicate".into(),
                ConsumeOutcome::DeadLettered => "broker=dead-lettered".into(),
            })
    };
    if result.is_err() && bridge.input.is_some() {
        // Close the receiver without settling a delivery whose DB commit is unconfirmed.
        let _ = bridge.finish();
    }
    let output = result.map_err(|e| e.to_string())?;
    bridge.finish().map_err(|e| e.to_string())?;
    println!("{output}");
    Ok(())
}

#[cfg(all(feature = "p3-edi-ha-diagnostics", target_os = "linux"))]
mod held {
    use super::*;
    use crate::held_credentials::{
        Budget, DATABASE_SCOPE, Grant, MAX_FRAME, ScopedCredential, WipedBuffer, decode_object,
        object, read_stdin, validate_grant,
    };
    use azure_core::Uuid;
    use edi_local::P3HaDiagnostics;
    use std::{
        ffi::OsString,
        fs,
        future::Future,
        io::{self, Write},
        net::Ipv4Addr,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::fs::MetadataExt,
        },
        path::{Component, PathBuf},
        sync::{Arc, OnceLock},
        thread,
    };
    use subtle::ConstantTimeEq;

    const USAGE: &str = "usage: edi-p2-broker {publish|consume} --p3-held-credentials-stdin a WRITER DB_PE_IPV4 DB_CA_PEM DB_UAMI_CLIENT_ID BUS_HOST BUS_UAMI_CLIENT_ID PYTHON BRIDGE";
    const CONFIG: &str = "invalid P3 held broker configuration";
    const CREDENTIALS: &str = "invalid P3 held broker credential envelope";
    const FAILED: &str = "P3 held broker outcome unknown; reconcile before proceeding";
    const PROTECTED: &[u8] = b"{\"status\":\"credential-ready\"}\n";
    const MAX_BUS_FRAME: usize = MAX_FRAME / 2 + 512;

    struct Config<'a> {
        mode: &'a str,
        writer: &'a str,
        db_ip: Ipv4Addr,
        ca: &'a Path,
        bus_host: &'a str,
        bus_id: &'a str,
        python: &'a Path,
        bridge: &'a Path,
        event_prefix: String,
    }

    fn canonical_id(value: &str) -> Option<Uuid> {
        Uuid::parse_str(value)
            .ok()
            .filter(|id| !id.is_nil() && id.to_string() == value)
    }

    fn valid_bus_host(host: &str) -> bool {
        let Some((namespace, domain)) = host.split_once('.') else {
            return false;
        };
        namespace
            .strip_prefix("sb-edi-horizondb-p3-edi-ha-")
            .is_some_and(|tag| {
                tag.len() == 8
                    && tag
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            && (domain == "servicebus.windows.net"
                || domain
                    .strip_prefix('z')
                    .and_then(|domain| domain.strip_suffix(".servicebus.azure.net"))
                    .is_some_and(|zone| {
                        (1..=62).contains(&zone.len()) && zone.bytes().all(|b| b.is_ascii_digit())
                    }))
    }

    fn absolute_asset(path: &Path) -> bool {
        path.is_absolute()
            && path.file_name().is_some()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
    }

    impl<'a> Config<'a> {
        fn parse(args: &'a [OsString], run_id: Option<&str>) -> Result<Self, &'static str> {
            let [
                mode,
                flag,
                tenant,
                writer,
                db_ip,
                ca,
                db_id,
                bus_host,
                bus_id,
                python,
                bridge,
            ] = args
            else {
                return Err(USAGE);
            };
            if flag != HELD_FLAG || tenant != "a" {
                return Err(USAGE);
            }
            let mode = mode
                .to_str()
                .filter(|mode| matches!(*mode, "publish" | "consume"))
                .ok_or(USAGE)?;
            let run = run_id.and_then(canonical_id).ok_or(CONFIG)?;
            let db = db_id.to_str().and_then(canonical_id).ok_or(CONFIG)?;
            let bus_id = bus_id.to_str().ok_or(CONFIG)?;
            if canonical_id(bus_id).is_none_or(|id| id == db) {
                return Err(CONFIG);
            }
            let bus_host = bus_host
                .to_str()
                .filter(|h| valid_bus_host(h))
                .ok_or(CONFIG)?;
            let writer = writer.to_str().ok_or(CONFIG)?;
            let db_ip = db_ip.to_str().ok_or(CONFIG)?.parse().map_err(|_| CONFIG)?;
            let ca = Path::new(ca);
            let python = Path::new(python);
            let bridge = Path::new(bridge);
            if ![ca, python, bridge].into_iter().all(absolute_asset) {
                return Err(CONFIG);
            }
            let key_prefix = format!("p3ha-{}-", run.simple());
            P3HaDiagnostics::from_dispatch_env(writer, &format!("{key_prefix}01"))
                .map_err(|_| CONFIG)?
                .ok_or(CONFIG)?;
            Ok(Self {
                mode,
                writer,
                db_ip,
                ca,
                bus_host,
                bus_id,
                python,
                bridge,
                event_prefix: format!("edi_tenant_a:order-v1:{key_prefix}"),
            })
        }

        fn command(&self, budget: Budget) -> Result<Command, &'static str> {
            audit_asset(self.ca, false, budget)?;
            audit_asset(self.bridge, false, budget)?;
            audit_asset(self.python, true, budget)?;
            let mut command = Command::new(self.python);
            command.args(["-I", "-B"]).arg(self.bridge).args([
                HELD_FLAG,
                self.mode,
                "a",
                self.bus_host,
                self.bus_id,
            ]);
            Ok(command)
        }
    }

    fn audit_asset(path: &Path, interpreter: bool, budget: Budget) -> Result<(), &'static str> {
        let mut path = path.to_owned();
        // A venv interpreter can be a symlink. Audit every hop but execute the
        // original name so Python still locates the pinned venv.
        for _ in 0..8 {
            if !absolute_asset(&path) {
                return Err(CONFIG);
            }
            let mut inspected = PathBuf::new();
            let mut parts = path.components().peekable();
            let mut link = None;
            while let Some(part) = parts.next() {
                budget.check().map_err(|_| FAILED)?;
                inspected.push(part);
                let info = fs::symlink_metadata(&inspected).map_err(|_| CONFIG)?;
                let leaf = parts.peek().is_none();
                if info.uid() != 0 {
                    return Err(CONFIG);
                }
                if leaf && interpreter && info.is_symlink() {
                    let target = fs::read_link(&inspected).map_err(|_| CONFIG)?;
                    inspected.pop();
                    link = Some(inspected.join(target));
                    break;
                }
                if info.mode() & 0o022 != 0
                    || (!leaf && !info.is_dir())
                    || (leaf && (!info.is_file() || (interpreter && info.mode() & 0o111 == 0)))
                {
                    return Err(CONFIG);
                }
            }
            match link {
                Some(target) => path = target,
                None => return budget.check().map_err(|_| FAILED),
            }
        }
        Err(CONFIG)
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope<'a> {
        version: u8,
        deadline_unix_ms: u64,
        deadline_monotonic_ns: u64,
        #[serde(borrow, deserialize_with = "object")]
        db: Grant<'a>,
        #[serde(borrow, deserialize_with = "object")]
        bus: Grant<'a>,
    }

    #[derive(Serialize)]
    struct BridgeEnvelope<'a> {
        version: u8,
        deadline_unix_ms: u64,
        deadline_monotonic_ns: u64,
        bus: BusGrant<'a>,
    }

    #[derive(Serialize)]
    struct BusGrant<'a> {
        token: &'a str,
        expires_on: i64,
    }

    struct Credentials {
        budget: Budget,
        db: Arc<ScopedCredential>,
        bus_frame: WipedBuffer,
        bus_len: usize,
    }

    fn credentials(frame: &[u8]) -> Result<Credentials, &'static str> {
        let frame: Envelope<'_> = decode_object(frame).map_err(|_| CREDENTIALS)?;
        if frame.version != 1
            || frame
                .db
                .token
                .as_bytes()
                .ct_eq(frame.bus.token.as_bytes())
                .into()
        {
            return Err(CREDENTIALS);
        }
        let budget = Budget::from_deadlines(frame.deadline_unix_ms, frame.deadline_monotonic_ns)
            .map_err(|_| FAILED)?;
        let db =
            ScopedCredential::new(DATABASE_SCOPE, frame.db, budget).map_err(|_| CREDENTIALS)?;
        validate_grant(&frame.bus, budget).map_err(|_| CREDENTIALS)?;
        let bus = BridgeEnvelope {
            version: frame.version,
            deadline_unix_ms: frame.deadline_unix_ms,
            deadline_monotonic_ns: frame.deadline_monotonic_ns,
            bus: BusGrant {
                token: frame.bus.token,
                expires_on: frame.bus.expires_on,
            },
        };
        let mut bus_frame = WipedBuffer(vec![0; MAX_BUS_FRAME].into_boxed_slice());
        let bus_len = {
            let mut output = io::Cursor::new(bus_frame.0.as_mut());
            serde_json::to_writer(&mut output, &bus).map_err(|_| CREDENTIALS)?;
            Write::write_all(&mut output, b"\n").map_err(|_| CREDENTIALS)?;
            output.position() as usize
        };
        Ok(Credentials {
            budget,
            db: Arc::new(db),
            bus_frame,
            bus_len,
        })
    }

    struct WatchedChild {
        pid: libc::pid_t,
        pidfd: OwnedFd,
    }

    impl WatchedChild {
        fn new(child: &Child) -> io::Result<Self> {
            let pid: libc::pid_t = child
                .id()
                .and_then(|id| id.try_into().ok())
                .ok_or_else(|| io::Error::other("missing child PID"))?;
            // SAFETY: this opens a descriptor for the unreaped direct child.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: a successful pidfd_open returned a new descriptor.
            let pidfd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
            Ok(Self { pid, pidfd })
        }

        fn terminate(&self) {
            // SAFETY: the live fd pins the original child even if it has already been reaped.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.pidfd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                );
            }
            // This only runs after the cutoff, when the result is already unknown.
            // A concurrent Tokio wait may have reaped the child first.
            for _ in 0..20 {
                // SAFETY: waitpid cannot wait for an unrelated process or block with WNOHANG.
                let result =
                    unsafe { libc::waitpid(self.pid, std::ptr::null_mut(), libc::WNOHANG) };
                if result > 0
                    || (result < 0
                        && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn watchdog(budget: Budget) -> Result<Arc<OnceLock<WatchedChild>>, &'static str> {
        let child = Arc::new(OnceLock::<WatchedChild>::new());
        let watched = Arc::clone(&child);
        thread::Builder::new()
            .spawn(move || {
                while let Some(delay) = budget.poll_interval() {
                    thread::sleep(delay);
                }
                if let Some(child) = watched.get() {
                    child.terminate();
                }
                // SAFETY: a stalled DNS, SQL or runtime destructor cannot hold the process open.
                unsafe { libc::_exit(1) };
            })
            .map_err(|_| FAILED)?;
        Ok(child)
    }

    async fn phase<T>(
        budget: Budget,
        max: Duration,
        operation: impl Future<Output = Result<T, Fault>>,
    ) -> Result<T, Fault> {
        let remaining = budget.remaining().ok_or(Fault::Timeout)?;
        let result = tokio::select! {
            biased;
            () = budget.wait_closed() => Err(Fault::Timeout),
            result = timeout(remaining.min(max), operation) => result.map_err(|_| Fault::Timeout)?,
        };
        budget.check().map_err(|_| Fault::Timeout)?;
        result
    }

    fn clean_reply(reader: &BufReader<ChildStdout>) -> Result<(), Fault> {
        if !reader.buffer().is_empty() {
            return Err(Fault::Protocol);
        }
        Ok(())
    }

    struct HeldBridge {
        rt: Runtime,
        child: Child,
        input: Option<ChildStdin>,
        output: BufReader<ChildStdout>,
        budget: Budget,
        event_prefix: String,
    }

    impl HeldBridge {
        fn start(
            mut command: Command,
            budget: Budget,
            watch: &OnceLock<WatchedChild>,
            event_prefix: String,
            frame: WipedBuffer,
            frame_len: usize,
        ) -> Result<Self, &'static str> {
            let rt = Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| FAILED)?;
            // Keep the child in the supervisor's process group. Parent death
            // also kills this direct child, including the registration race.
            let parent = std::process::id() as libc::pid_t;
            // SAFETY: the closure uses only direct Linux syscalls in the forked child.
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGKILL as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    ) != 0
                        || libc::prctl(
                            libc::PR_SET_NO_NEW_PRIVS,
                            1 as libc::c_ulong,
                            0 as libc::c_ulong,
                            0 as libc::c_ulong,
                            0 as libc::c_ulong,
                        ) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        libc::_exit(1);
                    }
                    Ok(())
                });
            }
            budget.check().map_err(|_| FAILED)?;
            let mut child = {
                let _context = rt.enter();
                command
                    .env_clear()
                    .env(
                        DEPLOYMENT_PROFILE_ENV,
                        DeploymentProfile::ProductionLike.id(),
                    )
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .map_err(|_| FAILED)?
            };
            let input = child.stdin.take();
            let output = child.stdout.take();
            let (Some(input), Some(output)) = (input, output) else {
                let _ = child.start_kill();
                let _ = rt.block_on(phase(budget, SHUTDOWN, async {
                    child.wait().await.map_err(|_| Fault::Io)
                }));
                return Err(FAILED);
            };
            let mut bridge = Self {
                rt,
                child,
                input: Some(input),
                output: BufReader::new(output),
                budget,
                event_prefix,
            };
            watch
                .set(WatchedChild::new(&bridge.child).map_err(|_| FAILED)?)
                .map_err(|_| FAILED)?;
            let input = bridge.input.as_mut().ok_or(FAILED)?;
            bridge
                .rt
                .block_on(phase(budget, STARTUP, async {
                    let mut line = Vec::new();
                    (&mut bridge.output)
                        .take(PROTECTED.len() as u64)
                        .read_until(b'\n', &mut line)
                        .await
                        .map_err(|_| Fault::Io)?;
                    if line != PROTECTED {
                        return Err(Fault::Protocol);
                    }
                    clean_reply(&bridge.output)?;
                    budget.check().map_err(|_| Fault::Timeout)?;
                    input
                        .write_all(&frame.0[..frame_len])
                        .await
                        .map_err(|_| Fault::Io)?;
                    drop(frame);
                    budget.check().map_err(|_| Fault::Timeout)?;
                    if !matches!(read_reply(&mut bridge.output).await?, Reply::Ready {}) {
                        return Err(Fault::Protocol);
                    }
                    clean_reply(&bridge.output)
                }))
                .map_err(|_| FAILED)?;
            Ok(bridge)
        }

        fn request<T>(
            &mut self,
            request: Request<'_>,
            decode: impl FnOnce(Reply) -> Option<T>,
        ) -> Result<T, Error> {
            let input = self.input.as_mut().ok_or(Error::BrokerTransport)?;
            let result = self.rt.block_on(phase(self.budget, ROUND_TRIP, async {
                let mut line = serde_json::to_vec(&request).map_err(|_| Fault::Protocol)?;
                if line.len() >= FRAME_BYTES {
                    return Err(Fault::Protocol);
                }
                line.push(b'\n');
                input.write_all(&line).await.map_err(|_| Fault::Io)?;
                let reply = read_reply(&mut self.output).await?;
                clean_reply(&self.output)?;
                decode(reply).ok_or(Fault::Protocol)
            }));
            result.map_err(|_| Error::BrokerTransport)
        }

        fn send(&mut self, message: &OutboxMessage) -> Result<(), Error> {
            if !self.matches_event(message.message_id()) {
                return Err(Error::BrokerTransport);
            }
            let body = std::str::from_utf8(message.body()).map_err(|_| Error::BrokerTransport)?;
            self.ack(Request::Send {
                message_id: message.message_id(),
                body,
            })
        }

        fn matches_event(&self, id: &str) -> bool {
            id.strip_prefix(&self.event_prefix).is_some_and(|ordinal| {
                ordinal.len() == 2
                    && ("01"..="32").contains(&ordinal)
                    && ordinal.bytes().all(|b| b.is_ascii_digit())
            })
        }

        fn ack(&mut self, request: Request<'_>) -> Result<(), Error> {
            self.request(request, |reply| matches!(reply, Reply::Ok {}).then_some(()))
        }

        fn finish(&mut self) -> Result<(), &'static str> {
            drop(self.input.take());
            self.rt
                .block_on(phase(self.budget, SHUTDOWN, async {
                    if self.output.read(&mut [0]).await.map_err(|_| Fault::Io)? != 0 {
                        return Err(Fault::Protocol);
                    }
                    let status = self.child.wait().await.map_err(|_| Fault::Io)?;
                    status.success().then_some(()).ok_or(Fault::Io)
                }))
                .map_err(|_| FAILED)
        }
    }

    impl Drop for HeldBridge {
        fn drop(&mut self) {
            drop(self.input.take());
            if !matches!(self.child.try_wait(), Ok(Some(_))) {
                let _ = self.child.start_kill();
                let _ = self.rt.block_on(phase(self.budget, SHUTDOWN, async {
                    self.child.wait().await.map_err(|_| Fault::Io)
                }));
            }
        }
    }

    impl BrokerReceiver for HeldBridge {
        fn receive(&mut self) -> Result<Option<BrokerDelivery>, Error> {
            let got = self.request(Request::Receive, |reply| match reply {
                Reply::Empty {} => Some(None),
                Reply::Message { message_id, body } => Some(Some(BrokerDelivery::Envelope {
                    message_id,
                    body: body.into_bytes(),
                })),
                _ => None,
            })?;
            if let Some(BrokerDelivery::Envelope { message_id, .. }) = &got
                && !self.matches_event(message_id)
            {
                return Err(Error::BrokerTransport);
            }
            Ok(got)
        }

        fn complete(&mut self) -> Result<(), Error> {
            self.ack(Request::Complete)
        }

        fn dead_letter(&mut self) -> Result<(), Error> {
            Err(Error::BrokerTransport)
        }
    }

    pub(super) fn run(args: &[OsString]) -> Result<(), &'static str> {
        let run = env::var("EDI_P3_HA_RUN_ID").map_err(|_| CONFIG)?;
        let config = Config::parse(args, Some(&run))?;
        std::panic::set_hook(Box::new(|_| {}));
        // An unserviced stdout pipe must not hold readiness or final output open.
        // SAFETY: F_GETFL takes no extra argument; F_SETFL takes the integer flags.
        let flags = unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_SETFL, flags | libc::O_NONBLOCK) }
                != 0
        {
            return Err(FAILED);
        }
        let Credentials {
            budget,
            db,
            bus_frame,
            bus_len,
        } = {
            let (input, length) = read_stdin(MAX_FRAME).map_err(|_| CREDENTIALS)?;
            credentials(&input.0[..length])?
        };
        let watch = watchdog(budget)?;
        let command = config.command(budget)?;
        let db = HorizonDb::with_held_token_credential(config.writer, config.db_ip, db, config.ca)
            .map_err(|_| CONFIG)?;
        budget.check().map_err(|_| FAILED)?;
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|_| FAILED)?;
        let publish = config.mode == "publish";
        let result = runtime
            .block_on(runtime.spawn_blocking(move || {
                budget.check().map_err(|_| FAILED)?;
                let mut session = db.connect().map_err(|_| FAILED)?;
                budget.check().map_err(|_| FAILED)?;
                let mut bridge = HeldBridge::start(
                    command,
                    budget,
                    &watch,
                    config.event_prefix,
                    bus_frame,
                    bus_len,
                )?;
                budget.check().map_err(|_| FAILED)?;
                let result = if publish {
                    session
                        .relay_outbox(1, |message| bridge.send(message))
                        .map(|published| format!("published={published}"))
                } else {
                    session
                        .receive_from_broker(&mut bridge)
                        .and_then(|outcome| match outcome {
                            ConsumeOutcome::Empty => Ok("broker=empty".into()),
                            ConsumeOutcome::Created => Ok("broker=created".into()),
                            ConsumeOutcome::Duplicate => Ok("broker=duplicate".into()),
                            ConsumeOutcome::DeadLettered => Err(Error::BrokerTransport),
                        })
                }
                .map_err(|_| FAILED)?;
                bridge.finish()?;
                Ok::<_, &'static str>(result)
            }))
            .map_err(|_| FAILED)??;
        drop(runtime);
        budget.check().map_err(|_| FAILED)?;
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{result}")
            .and_then(|_| stdout.flush())
            .map_err(|_| FAILED)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::{Value, json};
        use std::{
            future,
            time::{SystemTime, UNIX_EPOCH},
        };

        const PREFIX: &str = "edi_tenant_a:order-v1:p3ha-4bdd71ebb9f148c1936d671b35935547-";
        const DB_TOKEN: &str = "synthetic.db.token";
        const BUS_TOKEN: &str = "synthetic.bus.token";

        fn envelope() -> Value {
            let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let mut mono = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: the kernel writes one initialized timespec.
            assert_eq!(
                unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono) },
                0
            );
            let mono = Duration::new(mono.tv_sec as u64, mono.tv_nsec as u32);
            json!({
                "version": 1,
                "deadline_unix_ms": (wall + Duration::from_secs(30)).as_millis() as u64,
                "deadline_monotonic_ns": (mono + Duration::from_secs(30)).as_nanos() as u64,
                "db": {"token": DB_TOKEN, "expires_on": wall.as_secs() + 599},
                "bus": {"token": BUS_TOKEN, "expires_on": wall.as_secs() + 600},
            })
        }

        #[test]
        fn two_strict_distinct_grants_forward_only_the_bus_grant() {
            let mut value = envelope();
            let good = value.to_string();
            let bus = credentials(good.as_bytes()).unwrap();
            let wire = &bus.bus_frame.0[..bus.bus_len];
            assert_eq!(wire.last(), Some(&b'\n'));
            assert_eq!(wire.iter().filter(|&&b| b == b'\n').count(), 1);
            value.as_object_mut().unwrap().remove("db");
            assert_eq!(serde_json::from_slice::<Value>(wire).unwrap(), value);
            for invalid in [
                format!("{good}{{}}"),
                good.replacen('{', "{\"version\":1,", 1),
                good.replace("\"bus\":", "\"blob\":"),
                good.replace(DB_TOKEN, BUS_TOKEN),
                good.replace(BUS_TOKEN, "not-a-jwt"),
                good.replace(
                    &value["bus"].to_string(),
                    &json!([value["bus"]["token"], value["bus"]["expires_on"]]).to_string(),
                ),
                good.replace(
                    &value["bus"]["expires_on"].to_string(),
                    &(value["deadline_unix_ms"].as_u64().unwrap() / 1000).to_string(),
                ),
            ] {
                assert!(credentials(invalid.as_bytes()).is_err());
            }
        }

        fn fake_bridge(
            script: &str,
            budget: Budget,
            watch: &OnceLock<WatchedChild>,
        ) -> Result<HeldBridge, &'static str> {
            let creds = credentials(envelope().to_string().as_bytes()).unwrap();
            let mut command = Command::new("/bin/sh");
            command
                .env("EDI_NOT_FOR_BRIDGE", "test")
                .args(["-ec", script]);
            HeldBridge::start(
                command,
                budget,
                watch,
                PREFIX.into(),
                creds.bus_frame,
                creds.bus_len,
            )
        }

        #[test]
        fn held_bridge_requires_handshake_and_never_sends_dead_letter() {
            let mut bridge = fake_bridge(
                r#"
test -z "${EDI_NOT_FOR_BRIDGE:-}"
test "${EDI_DEPLOYMENT_PROFILE:-}" = production-like
printf '%s\n' '{"status":"credential-ready"}'
IFS= read -r grant
case "$grant" in
    '{"version":1,"deadline_unix_ms":'*',"deadline_monotonic_ns":'*',"bus":{"token":"synthetic.bus.token","expires_on":'*'}}') ;;
    *) exit 2 ;;
esac
printf '%s\n' '{"status":"ready"}'
IFS= read -r request
test "$request" = '{"op":"receive"}'
printf '%s\n' '{"status":"message","message_id":"edi_tenant_a:order-v1:p3ha-4bdd71ebb9f148c1936d671b35935547-01","body":"{}"}'
IFS= read -r request
test "$request" = '{"op":"complete"}'
printf '%s\n' '{"status":"ok"}'
if IFS= read -r request; then exit 2; fi
"#,
                Budget::test_for(Duration::from_secs(3), Duration::from_secs(3)),
                &OnceLock::new(),
            )
            .unwrap();
            assert!(matches!(bridge.dead_letter(), Err(Error::BrokerTransport)));
            assert!(matches!(
                bridge.receive(),
                Ok(Some(BrokerDelivery::Envelope { .. }))
            ));
            bridge.complete().unwrap();
            bridge.finish().unwrap();
        }

        #[test]
        fn premature_sidecar_reply_kills_and_reaps_the_direct_child() {
            let watch = OnceLock::new();
            assert!(
                fake_bridge(
                    r#"
printf '%s\n%s\n' '{"status":"credential-ready"}' '{"status":"ready"}'
IFS= read -r grant
IFS= read -r next
"#,
                    Budget::test_for(Duration::from_secs(3), Duration::from_secs(3)),
                    &watch,
                )
                .is_err()
            );
            let pid = watch.get().unwrap().pid;
            // SAFETY: this is a nonblocking wait for a direct child PID of this test.
            assert_eq!(
                unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) },
                -1
            );
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
        }

        #[tokio::test]
        async fn dual_deadlines_bound_a_blocked_pipe_phase() {
            let quick = Duration::from_millis(25);
            let slow = Duration::from_secs(3);
            for (wall, mono) in [(quick, slow), (slow, quick)] {
                assert!(matches!(
                    phase(
                        Budget::test_for(wall, mono),
                        slow,
                        future::pending::<Result<(), Fault>>()
                    )
                    .await,
                    Err(Fault::Timeout)
                ));
            }
        }

        #[test]
        fn watchdog_kills_the_direct_child_while_the_worker_is_blocked() {
            const CHILD: &str = "EDI_TEST_HELD_BROKER_WATCHDOG_CHILD";
            if env::var_os(CHILD).is_some() {
                let budget = Budget::test_for(Duration::from_secs(3), Duration::from_millis(350));
                let watch = watchdog(budget).unwrap();
                let _bridge = fake_bridge(
                    r#"
printf '%s\n' '{"status":"credential-ready"}'
IFS= read -r grant
printf '%s\n' '{"status":"ready"}'
IFS= read -r request
"#,
                    budget,
                    &watch,
                )
                .unwrap();
                println!("held-child-pid={}", watch.get().unwrap().pid);
                thread::sleep(Duration::from_secs(1));
                panic!("deadline watchdog did not terminate the worker");
            }
            let result = std::process::Command::new(env::current_exe().unwrap())
                .env(CHILD, "1")
                .args([
                    "--exact",
                    "held::tests::watchdog_kills_the_direct_child_while_the_worker_is_blocked",
                    "--nocapture",
                ])
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(1));
            let text = std::str::from_utf8(&result.stdout).unwrap();
            let pid: libc::pid_t = text
                .lines()
                .find_map(|s| s.strip_prefix("held-child-pid="))
                .unwrap()
                .parse()
                .unwrap();
            // SAFETY: signal zero only checks whether this child PID still exists.
            assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("edi-p2-broker: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bridge_rejects_truncated_overlong_and_ambiguous_frames() {
        let mut overlong = vec![b' '; FRAME_BYTES];
        overlong.extend_from_slice(b"{\"status\":\"ok\"}\n");
        for mut invalid in [
            b"{\"status\":\"ok\"}".as_slice(),
            b"{\"status\":\"ok\",\"secret\":\"not expected\"}\n",
            b"{\"status\":\"ok\",\"status\":\"ready\"}\n",
            b"{\"status\":\"message\",\"message_id\":\"\",\"body\":\"test\"}\n",
            &overlong,
        ] {
            assert!(matches!(
                read_reply(&mut invalid).await,
                Err(Fault::Protocol)
            ));
        }
    }

    #[tokio::test]
    async fn broker_error_is_not_an_acknowledgment() {
        let mut reader = BufReader::new(
            b"{\"status\":\"error\",\"code\":\"complete\"}\n{\"status\":\"ok\"}\n".as_slice(),
        );
        assert!(matches!(
            read_reply(&mut reader).await,
            Err(Fault::Remote(RemoteError::Complete))
        ));
        assert!(matches!(read_reply(&mut reader).await, Ok(Reply::Ok {})));
    }

    #[test]
    fn child_pipe_keeps_delivery_until_explicit_settlement() {
        let mut command = Command::new("/bin/sh");
        command.args([
            "-ec",
            r#"
printf '%s\n' '{"status":"ready"}'
read -r request
test "$request" = '{"op":"receive"}'
printf '%s\n' '{"status":"message","message_id":"event","body":"{}"}'
read -r request
test "$request" = '{"op":"complete"}'
printf '%s\n' '{"status":"error","code":"complete"}'
read -r request
exit 2
"#,
        ]);
        let mut broker = Bridge::start(command, DeploymentProfile::DevelopmentTest).unwrap();
        let Some(BrokerDelivery::Envelope { message_id, body }) = broker.receive().unwrap() else {
            panic!("expected a locked delivery");
        };
        assert_eq!(
            (message_id.as_str(), body.as_slice()),
            ("event", b"{}".as_slice())
        );
        assert!(matches!(broker.complete(), Err(Error::BrokerTransport)));
        assert!(matches!(broker.receive(), Err(Error::BrokerTransport)));
    }
}
