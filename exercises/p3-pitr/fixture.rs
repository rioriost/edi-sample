use super::{Error, Receipt, Session, Tenant, Transport, valid_delivery_id};
use crate::{
    domain,
    horizondb::p3_pitr::{BOOTSTRAP, Endpoint},
    raw,
};
use azure_core::Uuid;
use postgres::{Client, IsolationLevel};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

const TENANTS: [Tenant; 2] = [Tenant::A, Tenant::B];
const MARKERS: [&str; 2] = ["a", "b"];
const PAYLOAD_LIMIT: usize = 256;
const OUTPUT_LIMIT: usize = 3072;
const EMPTY: [i32; 10] = [0; 10];
const COMPLETE: [i32; 10] = [1, 1, 1, 1, 2, 1, 1, 1, 1, 0];
const FINGERPRINT: &str = include_str!("fingerprint.sql");
type Result<T> = std::result::Result<T, &'static str>;

mod recovery;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    MarkA,
    MarkB,
    SourceCheck,
    RestoreCheck,
}

impl Mode {
    fn marker(self) -> Option<usize> {
        match self {
            Self::MarkA => Some(0),
            Self::MarkB => Some(1),
            _ => None,
        }
    }

    fn expected(self) -> [bool; 2] {
        [true, matches!(self, Self::MarkB | Self::SourceCheck)]
    }
}

struct Arguments<'a> {
    mode: Mode,
    endpoint: Endpoint<'a>,
    identity: Uuid,
    run: Uuid,
    work: Option<&'a Path>,
    cutoff: Option<&'a str>,
}

impl<'a> Arguments<'a> {
    fn parse(args: &'a [&str]) -> Option<Self> {
        let (mode, work, cutoff) = match args {
            ["mark-a", _, _, _, _, work] => (Mode::MarkA, Some(Path::new(work)), None),
            ["mark-b", _, _, _, _, work, point] if whole_utc(point) => {
                (Mode::MarkB, Some(Path::new(work)), Some(*point))
            }
            ["source-check", _, _, _, _] => (Mode::SourceCheck, None, None),
            ["restore-check", _, _, _, _] => (Mode::RestoreCheck, None, None),
            _ => return None,
        };
        let uuid = |s: &str| {
            let id = Uuid::parse_str(s).ok()?;
            (!id.is_nil() && id.hyphenated().to_string() == s).then_some(id)
        };
        let identity = uuid(args[3])?;
        let run = uuid(args[4])?;
        (identity != run && work.is_none_or(Path::is_absolute)).then_some(Self {
            mode,
            endpoint: Endpoint::parse(args[1], args[2], mode == Mode::RestoreCheck)?,
            identity,
            run,
            work,
            cutoff,
        })
    }
}

fn whole_utc(value: &str) -> bool {
    value.len() == 20
        && value.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 => b == b':',
            19 => b == b'Z',
            _ => b.is_ascii_digit(),
        })
}

fn valid_utc(value: &str) -> bool {
    if whole_utc(value) {
        return true;
    }
    let Some((prefix, frac)) = value.strip_suffix('Z').and_then(|s| s.split_once('.')) else {
        return false;
    };
    (1..=6).contains(&frac.len())
        && frac.bytes().all(|b| b.is_ascii_digit())
        && whole_utc(&format!("{prefix}Z"))
}

fn parse_uuid(value: &str) -> Option<Uuid> {
    let id = Uuid::parse_str(value).ok()?;
    (!id.is_nil() && id.hyphenated().to_string() == value).then_some(id)
}

enum RecoveryCommand<'a> {
    FenceSource {
        source: Endpoint<'a>,
        identity: Uuid,
        run: Uuid,
        work: &'a Path,
    },
    ReconcileTarget {
        target: Endpoint<'a>,
        identity: Uuid,
        run: Uuid,
        work: &'a Path,
        restore_started_utc: &'a str,
        restore_ready_utc: &'a str,
    },
    ResumeTarget {
        target: Endpoint<'a>,
        source: Endpoint<'a>,
        identity: Uuid,
        run: Uuid,
        work: &'a Path,
    },
    ExportReceipts {
        run: Uuid,
        work: &'a Path,
        kind: recovery::ExportKind,
    },
}

impl<'a> RecoveryCommand<'a> {
    fn parse(args: &'a [&str]) -> Option<Self> {
        match args {
            ["fence-source", fqdn, ip, identity, run, work] => {
                let identity = parse_uuid(identity)?;
                let run = parse_uuid(run)?;
                let work = Path::new(work);
                (identity != run && work.is_absolute()).then_some(Self::FenceSource {
                    source: Endpoint::parse(fqdn, ip, false)?,
                    identity,
                    run,
                    work,
                })
            }
            [
                "reconcile-target",
                fqdn,
                ip,
                identity,
                run,
                work,
                started,
                ready,
            ] if valid_utc(started) && valid_utc(ready) => {
                let identity = parse_uuid(identity)?;
                let run = parse_uuid(run)?;
                let work = Path::new(work);
                (identity != run && work.is_absolute()).then_some(Self::ReconcileTarget {
                    target: Endpoint::parse(fqdn, ip, true)?,
                    identity,
                    run,
                    work,
                    restore_started_utc: started,
                    restore_ready_utc: ready,
                })
            }
            [
                "resume-target",
                target_fqdn,
                target_ip,
                source_fqdn,
                source_ip,
                identity,
                run,
                work,
            ] => {
                let identity = parse_uuid(identity)?;
                let run = parse_uuid(run)?;
                let work = Path::new(work);
                (identity != run && work.is_absolute()).then_some(Self::ResumeTarget {
                    target: Endpoint::parse(target_fqdn, target_ip, true)?,
                    source: Endpoint::parse(source_fqdn, source_ip, false)?,
                    identity,
                    run,
                    work,
                })
            }
            ["export-receipts", run, work, kind] => {
                let run = parse_uuid(run)?;
                let work = Path::new(work);
                work.is_absolute().then_some(Self::ExportReceipts {
                    run,
                    work,
                    kind: recovery::ExportKind::parse(kind)?,
                })
            }
            _ => None,
        }
    }
}

// Neither the normal HorizonDB connection nor Session::authorize permits delegation.
fn authorize_lab(mut db: Client, tenant: Tenant, read_only: bool) -> Result<Session> {
    let correct = db
        .query_one(
            "WITH RECURSIVE inherited(roleid) AS (
                SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user
                UNION
                SELECT m.roleid FROM pg_catalog.pg_auth_members m
                JOIN inherited i ON m.member = i.roleid WHERE m.inherit_option
            )
            SELECT current_database() = 'edi_p2' AND session_user::text = $1
            AND current_user = session_user AND NOT r.rolsuper
            AND current_setting('server_version_num')::integer / 10000 = 17
            AND current_setting('row_security') = 'on'
            AND current_setting('default_transaction_read_only')::boolean = $2
            AND current_setting('transaction_read_only')::boolean = $2
            AND ($2 OR (NOT pg_is_in_recovery() AND current_setting('synchronous_commit') = 'on'))
            AND pg_get_userbyid(d.datdba) = session_user
            AND shobj_description(d.oid, 'pg_database') = 'edi-p3-ha-pitr-rust-v1',
            EXISTS (
                SELECT FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles t ON t.oid = m.roleid
                WHERE m.member = r.oid AND m.set_option AND NOT m.inherit_option AND t.rolname::text = $3
            ) AND NOT EXISTS (
                SELECT FROM inherited i JOIN pg_catalog.pg_roles t ON t.oid = i.roleid
                WHERE t.rolname::text = $3
            )
         FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_roles r
         WHERE d.datname = current_database() AND r.rolname = session_user",
            &[&BOOTSTRAP, &read_only, &tenant.role()],
        )
        .map_err(|_| "database-scope")?;
    if correct.try_get::<_, Option<bool>>(0).ok().flatten() != Some(true) {
        return Err("database-scope");
    }
    if correct.try_get::<_, bool>(1).ok() != Some(true) {
        return Err("tenant-delegation");
    }
    db.batch_execute(match tenant {
        Tenant::A => "SET ROLE edi_tenant_a",
        Tenant::B => "SET ROLE edi_tenant_b",
    })
    .map_err(|_| "tenant-set-role")?;
    let narrow = db.query_one(
        "SELECT current_user::text = $1 AND session_user::text = $2 AND rolcanlogin AND rolinherit
            AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
            AND NOT pg_has_role(current_user, session_user, 'MEMBER')
            AND NOT coalesce(pg_has_role(current_user, to_regrole('azure_pg_admin'), 'MEMBER'), false)
            AND pg_has_role(current_user, 'edi_runtime', 'USAGE')
            AND row_security_active('edi.inbox') AND row_security_active('edi.ack')
         FROM pg_catalog.pg_roles WHERE rolname = current_user",
        &[&tenant.role(), &BOOTSTRAP],
    ).map_err(|_| "tenant-scope")?;
    if narrow.try_get::<_, bool>(0).ok() != Some(true) {
        return Err("tenant-scope");
    }
    Ok(Session { tenant, db })
}

struct Order {
    key: String,
    raw: Vec<u8>,
    canonical: Vec<u8>,
    parsed: domain::Order,
}

impl Order {
    fn new(run: Uuid, tenant: Tenant, marker: &str) -> Result<Self> {
        let key = format!("p3pitr-{}-{marker}", run.simple());
        let raw = serde_json::to_vec(&json!({
            "message_key": key, "order_id": format!("order-{key}"),
            "quantity": if tenant == Tenant::A { 2 } else { 3 },
            "unit_price_minor": 125, "currency": "USD",
        }))
        .map_err(|_| "synthetic-order")?;
        let parsed = domain::parse_order(&raw).map_err(|_| "synthetic-order")?;
        let canonical = serde_json::to_vec(&parsed).map_err(|_| "synthetic-order")?;
        if raw.len().max(canonical.len()) > PAYLOAD_LIMIT {
            return Err("payload-bound");
        }
        Ok(Self {
            key,
            raw,
            canonical,
            parsed,
        })
    }
}

#[derive(Serialize)]
struct Fingerprint {
    tenant: &'static str,
    marker: &'static str,
    message_key: String,
    counts: Vec<i32>,
    sha256: String,
    attempt_id: Option<String>,
    ack_received_utc: Option<String>,
    #[serde(skip)]
    complete: bool,
}

impl Fingerprint {
    fn matches(&self, present: bool) -> bool {
        if present {
            self.counts == COMPLETE
                && self.complete
                && self.attempt_id.as_deref().is_some_and(valid_delivery_id)
                && self.ack_received_utc.is_some()
        } else {
            self.counts == EMPTY && self.attempt_id.is_none() && self.ack_received_utc.is_none()
        }
    }
}

fn fingerprints(sessions: &mut [Session; 2], run: Uuid) -> Result<Vec<Fingerprint>> {
    let mut result = Vec::with_capacity(4);
    for session in sessions {
        let tenant = session.tenant;
        let mut tx = session
            .db
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(|_| "read-only-begin")?;
        tx.batch_execute("SET LOCAL TIME ZONE 'UTC'")
            .map_err(|_| "fingerprint-clock")?;
        tx.query_one(
            "SELECT set_config('edi.tenant_id', $1, true)",
            &[&tenant.role()],
        )
        .map_err(|_| "fingerprint-tenant")?;
        for marker in MARKERS {
            let order = Order::new(run, tenant, marker)?;
            let row = tx
                .query_one(
                    FINGERPRINT,
                    &[
                        &tenant.role(),
                        &order.key,
                        &raw::digest(&order.raw),
                        &order.parsed.order_id,
                        &order.parsed.quantity,
                        &raw::digest(&order.canonical),
                    ],
                )
                .map_err(|_| "fingerprint-query")?;
            result.push(Fingerprint {
                tenant: tenant.role(),
                marker,
                message_key: order.key,
                counts: row.try_get(0).map_err(|_| "fingerprint-shape")?,
                sha256: row.try_get(1).map_err(|_| "fingerprint-shape")?,
                attempt_id: row.try_get(2).map_err(|_| "fingerprint-shape")?,
                ack_received_utc: row.try_get(3).map_err(|_| "fingerprint-shape")?,
                complete: row.try_get(4).map_err(|_| "fingerprint-shape")?,
            });
        }
        tx.rollback().map_err(|_| "read-only-end")?;
    }
    Ok(result)
}

fn matches_expected(fingerprints: &[Fingerprint], expected: [bool; 2]) -> bool {
    fingerprints.len() == 4
        && fingerprints
            .iter()
            .all(|row| row.matches(expected[usize::from(row.marker == "b")]))
}

fn clock(session: &mut Session, cutoff: Option<&str>) -> Result<(String, String)> {
    let row = session
        .db
        .query_one(
            r#"WITH stamp AS MATERIALIZED (SELECT clock_timestamp() AS ts)
           SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                  to_char((date_trunc('second', ts) + interval '1 second') AT TIME ZONE 'UTC',
                          'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                  coalesce(ts > $1::text::timestamptz, true)
           FROM stamp"#,
            &[&cutoff],
        )
        .map_err(|_| "server-clock")?;
    if row.try_get::<_, bool>(2).ok() != Some(true) {
        return Err("cutoff-not-passed");
    }
    Ok((
        row.try_get(0).map_err(|_| "server-clock")?,
        row.try_get(1).map_err(|_| "server-clock")?,
    ))
}

fn reserve(work: &Path, run: Uuid, marker: &str) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(work).map_err(|_| "private-work")?;
    if !meta.is_dir()
        || meta.mode() & 0o777 != 0o700
        || meta.uid() != unsafe { libc::geteuid() }
        || !fs::canonicalize(work).is_ok_and(|path| path == work)
    {
        return Err("private-work");
    }
    let path = work.join(format!("p3pitr-{}-{marker}", run.simple()));
    DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| "run-reservation")?;
    File::open(work)
        .and_then(|d| d.sync_all())
        .map_err(|_| "run-reservation")?;
    Ok(path)
}

fn commit_marker(session: &mut Session, order: &Order, work: &Path) -> Result<()> {
    if session.receive(work, &order.raw).map_err(|_| "receive")? != Receipt::Stored {
        return Err("not-fresh-inbox");
    }
    let claim = session
        .claim(&order.key, Duration::from_secs(30))
        .map_err(|_| "claim")?
        .ok_or("not-claimed")?;
    if !session.apply(work, &claim).map_err(|_| "apply")? {
        return Err("not-applied");
    }
    let mut local_broker = None;
    let published = session
        .publish(&order.key, |msg| {
            if msg.body().len() > PAYLOAD_LIMIT {
                return Err(Error::InvalidInput);
            }
            local_broker = Some((msg.message_id().to_owned(), msg.body().to_vec()));
            Ok(())
        })
        .map_err(|_| "publish")?;
    let (id, body) = local_broker.filter(|_| published).ok_or("not-published")?;
    if !session
        .consume_message(&id, &body, || Ok(()))
        .map_err(|_| "consume")?
    {
        return Err("not-consumed");
    }
    let delivery = session
        .start_delivery(&order.key)
        .map_err(|_| "delivery-attempt")?
        .ok_or("not-attempted")?;
    if delivery.payload() != order.canonical || !valid_delivery_id(delivery.delivery_id()) {
        return Err("partner-payload");
    }
    let mut receipt = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(work.join(format!("{}.partner", session.tenant.role())))
        .map_err(|_| "local-partner")?;
    writeln!(
        receipt,
        "{} {}",
        delivery.delivery_id(),
        raw::digest(delivery.payload())
    )
    .and_then(|()| receipt.sync_all())
    .and_then(|()| File::open(work)?.sync_all())
    .map_err(|_| "local-partner")?;
    session
        .finish_delivery(delivery, Transport::Confirmed)
        .map_err(|_| "transport-ack")
}

fn flush_restore_point(session: &mut Session) -> Result<()> {
    let can_checkpoint: bool = session
        .db
        .query_one(
            "SELECT pg_catalog.pg_has_role(session_user, 'pg_checkpoint', 'USAGE')",
            &[],
        )
        .and_then(|row| row.try_get(0))
        .map_err(|_| "checkpoint-capability")?;
    if !can_checkpoint {
        return Ok(());
    }
    session
        .db
        .batch_execute("RESET ROLE; CHECKPOINT; SET ROLE edi_tenant_a")
        .map_err(|_| "checkpoint-flush")?;
    let initial: i64 = session
        .db
        .query_one(
            "SELECT coalesce(archived_count, 0) FROM pg_catalog.pg_stat_archiver",
            &[],
        )
        .and_then(|row| row.try_get(0))
        .map_err(|_| "archiver-read")?;
    for _ in 0..330 {
        let current: i64 = session
            .db
            .query_one(
                "SELECT coalesce(archived_count, 0) FROM pg_catalog.pg_stat_archiver",
                &[],
            )
            .and_then(|row| row.try_get(0))
            .map_err(|_| "archiver-poll")?;
        if current > initial {
            session
                .db
                .batch_execute("RESET ROLE; CHECKPOINT; SET ROLE edi_tenant_a")
                .map_err(|_| "checkpoint-post-archive")?;
            std::thread::sleep(Duration::from_millis(1200));
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err("archiver-timeout")
}

fn exercise(mut sessions: [Session; 2], args: &Arguments<'_>) -> Result<Value> {
    let pre = fingerprints(&mut sessions, args.run)?;
    let mut before_write = None;
    let mut post_commit = None;
    let mut cutoff = args.cutoff.map(str::to_owned);
    let observed = if let Some(marker) = args.mode.marker() {
        if !matches_expected(&pre, [marker == 1, false]) {
            return Err("marker-precondition");
        }
        if let Some(point) = args.cutoff {
            let exact = format!("{}.000000Z", &point[..19]);
            if pre.iter().filter(|row| row.marker == "a").any(|row| {
                row.ack_received_utc
                    .as_deref()
                    .is_none_or(|t| t >= exact.as_str())
            }) {
                return Err("cutoff-before-a");
            }
            before_write = Some(clock(&mut sessions[0], Some(point))?.0);
        }
        let work = reserve(args.work.ok_or("private-work")?, args.run, MARKERS[marker])?;
        for session in &mut sessions {
            let order = Order::new(args.run, session.tenant, MARKERS[marker])?;
            commit_marker(session, &order, &work)?;
        }
        if marker == 0 {
            flush_restore_point(&mut sessions[0])?;
        }
        let (now, next_second) = clock(&mut sessions[0], None)?;
        post_commit = Some(now);
        if marker == 0 {
            cutoff = Some(next_second);
        }
        let post = fingerprints(&mut sessions, args.run)?;
        if marker == 1
            && pre
                .iter()
                .zip(&post)
                .any(|(before, after)| before.marker == "a" && before.sha256 != after.sha256)
        {
            return Err("marker-a-changed");
        }
        post
    } else {
        pre
    };
    if !matches_expected(&observed, args.mode.expected()) {
        return Err("unexpected-fingerprint");
    }
    Ok(json!({
        "version": 1, "status": "pass", "mode": args.mode, "tls": "TLSv1.3",
        "run_id": args.run.hyphenated().to_string(), "fqdn": args.endpoint.fqdn,
        "pe_ip": args.endpoint.ip, "database": "edi_p2",
        "post_commit_utc": post_commit, "restore_point_utc": cutoff,
        "before_write_utc": before_write, "fingerprints": observed,
    }))
}

fn disable_dumps() -> bool {
    // SAFETY: setrlimit reads an initialized structure; prctl takes only scalar arguments.
    unsafe {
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

fn run_fixture() -> Result<Value> {
    let args = env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| "arguments"))
        .collect::<Result<Vec<_>>>()?;
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    if !disable_dumps() {
        return Err("core-dump-protection");
    }
    if let Some(cmd) = RecoveryCommand::parse(&args) {
        return match cmd {
            RecoveryCommand::FenceSource {
                source,
                identity,
                run,
                work,
            } => {
                let connect = |tenant| authorize_lab(source.connect(identity, true)?, tenant, true);
                let sessions = [connect(TENANTS[0])?, connect(TENANTS[1])?];
                let admin = source.connect(identity, false)?;
                recovery::fence_source_with(
                    sessions,
                    admin,
                    |read_only| source.connect(identity, read_only),
                    source.fqdn,
                    source.ip,
                    run,
                    work,
                )
            }
            RecoveryCommand::ReconcileTarget {
                target,
                identity,
                run,
                work,
                restore_started_utc,
                restore_ready_utc,
            } => {
                let connect = |tenant| {
                    authorize_lab(target.connect_promoted(identity, false)?, tenant, false)
                };
                let sessions = [connect(TENANTS[0])?, connect(TENANTS[1])?];
                let admin = target.connect_promoted(identity, false)?;
                recovery::reconcile_target_with(
                    sessions,
                    admin,
                    target.fqdn,
                    target.ip,
                    run,
                    work,
                    restore_started_utc,
                    restore_ready_utc,
                )
            }
            RecoveryCommand::ResumeTarget {
                target,
                source,
                identity,
                run,
                work,
            } => {
                let session_a =
                    authorize_lab(target.connect_promoted(identity, false)?, Tenant::A, false)?;
                let admin = target.connect_promoted(identity, false)?;
                recovery::resume_target_with(
                    session_a,
                    admin,
                    |read_only| source.connect(identity, read_only),
                    || authorize_lab(target.connect_promoted(identity, false)?, Tenant::A, false),
                    target.fqdn,
                    target.ip,
                    run,
                    work,
                )
            }
            RecoveryCommand::ExportReceipts { run, work, kind } => {
                recovery::export_receipts_with(run, work, kind)
            }
        };
    }
    let args = Arguments::parse(&args).ok_or("arguments")?;
    let read_only = args.mode.marker().is_none();
    let connect = |tenant| {
        authorize_lab(
            args.endpoint.connect(args.identity, read_only)?,
            tenant,
            read_only,
        )
    };
    exercise([connect(TENANTS[0])?, connect(TENANTS[1])?], &args)
}

fn bounded_json(evidence: &Value) -> Result<String> {
    let line = serde_json::to_string(evidence).map_err(|_| "output-json")?;
    (line.len() < OUTPUT_LIMIT)
        .then_some(line)
        .ok_or("output-bound")
}

pub(crate) fn run() -> ExitCode {
    match run_fixture().and_then(|e| bounded_json(&e)) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(step) => {
            println!("{}", json!({"version": 1, "status": "fail", "step": step}));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
