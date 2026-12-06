use super::*;
use postgres::{Config, NoTls, error::SqlState};
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    process::Command,
    thread,
    time::Instant,
};

const SOURCE: &str = "azhdp3ha1234567890123.rw.sql-stamp.japaneast.horizondb.azure.com";
const RESTORE: &str = "azhdp3restore1234567890123.rw.sql-stamp.japaneast.horizondb.azure.com";
const CLIENT: &str = "7e13f083-012d-47dc-9323-6329c710eb39";
const RUN: &str = "4fb72620-cbc6-45f9-a040-9b2f3a5bb44e";
const SOURCE_IP: &str = "10.65.0.68";
const RESTORE_IP: &str = "10.65.0.69";

#[test]
fn cli_separates_the_source_writer_from_the_read_only_restore() {
    let mark = ["mark-a", SOURCE, SOURCE_IP, CLIENT, RUN, "/work"];
    assert!(Arguments::parse(&mark).is_some());
    assert!(Arguments::parse(&["restore-check", RESTORE, RESTORE_IP, CLIENT, RUN]).is_some());
    assert!(Arguments::parse(&["mark-b", SOURCE, SOURCE_IP, CLIENT, RUN, "/work"]).is_none());
    for (fqdn, ip) in [
        (RESTORE, RESTORE_IP),
        (SOURCE, "10.65.0.64"),
        (SOURCE, "10.65.0.127"),
        (SOURCE, "10.66.0.68"),
        (SOURCE, "10.65.0.068"),
        (
            "azhdp3ha1234567890123.rw.sql-stamp.japanwest.horizondb.azure.com",
            SOURCE_IP,
        ),
    ] {
        assert!(Arguments::parse(&["mark-a", fqdn, ip, CLIENT, RUN, "/work"]).is_none());
    }
    assert!(Arguments::parse(&["restore-check", SOURCE, SOURCE_IP, CLIENT, RUN]).is_none());
    assert!(
        Arguments::parse(&[
            "mark-b",
            SOURCE,
            SOURCE_IP,
            CLIENT,
            RUN,
            "/work",
            "2026-12-03T00:00:00.100Z"
        ])
        .is_none()
    );
    assert_eq!(
        Endpoint::parse(RESTORE, RESTORE_IP, true)
            .unwrap()
            .connect(Uuid::parse_str(CLIENT).unwrap(), false)
            .err(),
        Some("target-write"),
    );
    assert!(
        RecoveryCommand::parse(&[
            "fence-source",
            SOURCE,
            SOURCE_IP,
            CLIENT,
            RUN,
            "/work",
        ])
        .is_some()
    );
    assert!(
        RecoveryCommand::parse(&[
            "fence-source",
            RESTORE,
            RESTORE_IP,
            CLIENT,
            RUN,
            "/work",
        ])
        .is_none()
    );
    assert!(
        RecoveryCommand::parse(&[
            "reconcile-target",
            RESTORE,
            RESTORE_IP,
            CLIENT,
            RUN,
            "/work",
            "2026-12-05T10:00:00.123456Z",
            "2026-12-05T10:15:00.654321Z",
        ])
        .is_some()
    );
    assert!(
        RecoveryCommand::parse(&[
            "reconcile-target",
            SOURCE,
            SOURCE_IP,
            CLIENT,
            RUN,
            "/work",
            "2026-12-05T10:00:00Z",
            "2026-12-05T10:15:00Z",
        ])
        .is_none()
    );
    assert!(
        RecoveryCommand::parse(&[
            "resume-target",
            RESTORE,
            RESTORE_IP,
            SOURCE,
            SOURCE_IP,
            CLIENT,
            RUN,
            "/work",
        ])
        .is_some()
    );
    for kind in ["inputs", "checkpoints", "reconciliation", "outcomes"] {
        assert!(RecoveryCommand::parse(&["export-receipts", RUN, "/work", kind]).is_some());
    }
    assert!(RecoveryCommand::parse(&["export-receipts", RUN, "/work", "invalid"]).is_none());
}

#[test]
fn synthetic_v2_recovery_pipeline_and_export_size_limits() {
    let temp = Cluster::empty();
    recovery::verify_synthetic_v2_pipeline(temp.0.path()).unwrap();
}

fn pg(name: &str) -> Command {
    let executable = env::var_os("PG_BIN").map_or_else(
        || PathBuf::from(name),
        |path| PathBuf::from(path).join(name),
    );
    Command::new(executable)
}

fn checked(command: &mut Command) {
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct Cluster(tempfile::TempDir);

impl Cluster {
    fn empty() -> Self {
        let target = Path::new(env!("CARGO_MANIFEST_DIR"))
            .canonicalize()
            .unwrap()
            .join("target");
        let dir = tempfile::Builder::new()
            .prefix("p3pitr-")
            .tempdir_in(&target)
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    fn new() -> Self {
        let local = Self::empty();
        let socket = local.0.path();
        checked(pg("initdb").arg("-D").arg(socket.join("db")).args([
            "--username=edi_local_admin",
            "--auth-local=trust",
            "--auth-host=reject",
            "--locale=C",
            "--encoding=UTF8",
        ]));
        fs::create_dir(socket.join("wal")).unwrap();
        local.start(
            "\narchive_mode = on\n\
             archive_command = 'test ! -e \"../wal/%f\" && /bin/cp \"%p\" \"../wal/%f\"'\n",
        );
        local
    }

    fn start(&self, extra: &str) {
        let socket = self.0.path();
        let path = socket
            .to_str()
            .unwrap()
            .replace('\\', "\\\\")
            .replace('\'', "''");
        writeln!(
            OpenOptions::new().append(true).open(socket.join("db/postgresql.conf")).unwrap(),
            "\nlisten_addresses = ''\nunix_socket_directories = '{path}'\nunix_socket_permissions = 0700\n{extra}",
        ).unwrap();
        checked(
            self.pg_ctl()
                .args(["-w", "-t", "30", "start", "-l"])
                .arg(socket.join("pg.log")),
        );
    }

    fn base_backup(&self) -> Self {
        let restore = Self::empty();
        checked(
            Command::new("pg_basebackup")
                .arg("--host")
                .arg(self.0.path())
                .args([
                    "--port=5432",
                    "--username=edi_local_admin",
                    "--no-password",
                    "--checkpoint=fast",
                    "--wal-method=stream",
                    "--pgdata",
                ])
                .arg(restore.0.path().join("db")),
        );
        symlink(self.0.path().join("wal"), restore.0.path().join("wal")).unwrap();
        restore
    }

    fn archive_tail(&self) {
        let segment: String = self
            .connect("edi_local_admin", "postgres", false)
            .query_one("SELECT pg_walfile_name(pg_switch_wal())", &[])
            .unwrap()
            .get(0);
        let done = self
            .0
            .path()
            .join("db/pg_wal/archive_status")
            .join(format!("{segment}.done"));
        wait_for(|| done.is_file());
    }

    fn recover(&self, cutoff: &str) {
        // PostgreSQL's startup recovery_target_time requires a numeric time zone.
        let point = cutoff.trim_end_matches('Z').replace('T', " ");
        fs::write(self.0.path().join("db/recovery.signal"), b"").unwrap();
        self.start(&format!(
            "\narchive_mode = off\n\
             restore_command = 'test -f \"../wal/%f\" && /bin/cp \"../wal/%f\" \"%p\"'\n\
             recovery_target_time = '{point}+00'\n\
             recovery_target_action = 'pause'\n",
        ));
        let mut control = self.connect("edi_local_admin", "postgres", true);
        wait_for(|| {
            control.query_one(
            "SELECT CASE WHEN pg_is_in_recovery() THEN pg_get_wal_replay_pause_state() = 'paused' ELSE false END",
            &[],
        ).unwrap().get(0)
        });
    }

    fn pg_ctl(&self) -> Command {
        let mut command = pg("pg_ctl");
        command.arg("-D").arg(self.0.path().join("db"));
        command
    }

    fn connect(&self, user: &str, database: &str, read_only: bool) -> Client {
        Config::new()
            .host_path(self.0.path())
            .user(user)
            .dbname(database)
            .options(if read_only {
                "-c default_transaction_read_only=on"
            } else {
                ""
            })
            .connect(NoTls)
            .unwrap()
    }

    fn initialize(&self) {
        let mut admin = self.connect("edi_local_admin", "postgres", false);
        assert!(
            admin
                .query_one(
                    "SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses') = ''
                 AND current_setting('unix_socket_permissions') = '0700'
                 AND current_setting('server_version_num')::integer / 10000 = 17",
                    &[],
                )
                .unwrap()
                .get::<_, bool>(0)
        );
        admin
            .batch_execute(&format!(
                "CREATE ROLE \"{BOOTSTRAP}\" LOGIN CREATEDB CREATEROLE"
            ))
            .unwrap();
        checked(
            Command::new("psql")
                .arg("-X")
                .arg("-w")
                .arg("-q")
                .arg("-h")
                .arg(self.0.path())
                .args(["-p", "5432", "-U", BOOTSTRAP, "-d", "postgres", "-f"])
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("exercises/p3-pitr/bootstrap.sql")),
        );
    }

    fn sessions(&self, read_only: bool) -> [Session; 2] {
        TENANTS.map(|tenant| {
            authorize_lab(
                self.connect(BOOTSTRAP, "edi_p2", read_only),
                tenant,
                read_only,
            )
            .unwrap()
        })
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        if self
            .pg_ctl()
            .arg("status")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            checked(self.pg_ctl().args(["-m", "fast", "-w", "stop"]));
        }
    }
}

fn wait_for(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for fixture WAL"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "requires PG17 tools (PG_BIN or PATH), psql and pg_basebackup on PATH"]
fn native_markers_and_read_only_fingerprints_on_pg17() {
    let lab = Cluster::new();
    lab.initialize();
    let mut admin = lab.connect("edi_local_admin", "edi_p2", false);
    admin
        .batch_execute(&format!(
            "COMMENT ON DATABASE edi_p2 IS NULL;
             CREATE ROLE edi_inherit_probe;
             GRANT edi_tenant_a TO edi_inherit_probe WITH INHERIT TRUE, SET FALSE;
             GRANT edi_inherit_probe TO \"{BOOTSTRAP}\" WITH INHERIT TRUE, SET FALSE;"
        ))
        .unwrap();
    assert_eq!(
        authorize_lab(lab.connect(BOOTSTRAP, "edi_p2", false), Tenant::A, false).err(),
        Some("database-scope"),
    );
    admin
        .batch_execute("COMMENT ON DATABASE edi_p2 IS 'edi-p3-ha-pitr-rust-v1'")
        .unwrap();
    assert_eq!(
        authorize_lab(lab.connect(BOOTSTRAP, "edi_p2", false), Tenant::A, false).err(),
        Some("tenant-delegation"),
    );
    admin.batch_execute("DROP ROLE edi_inherit_probe").unwrap();
    drop(admin);
    let restored = lab.base_backup();
    let root = lab.0.path().to_str().unwrap();
    let mut delegated = lab.connect(BOOTSTRAP, "edi_p2", false);
    delegated.batch_execute("SET ROLE edi_tenant_a").unwrap();
    assert!(matches!(
        Session::authorize(delegated, Tenant::A),
        Err(Error::WrongTenant)
    ));

    let a_args = ["mark-a", SOURCE, SOURCE_IP, CLIENT, RUN, root];
    let a_args = Arguments::parse(&a_args).unwrap();
    let a = exercise(lab.sessions(false), &a_args).unwrap();
    assert!(bounded_json(&a).unwrap().len() < OUTPUT_LIMIT);
    assert_eq!(
        exercise(lab.sessions(false), &a_args),
        Err("marker-precondition")
    );

    let [mut left, _] = lab.sessions(true);
    let mut isolated = left.db.transaction().unwrap();
    isolated
        .batch_execute("SET LOCAL edi.tenant_id = 'edi_tenant_b'")
        .unwrap();
    assert_eq!(
        isolated
            .query_one("SELECT count(*) FROM edi.inbox", &[])
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    let write = isolated
        .batch_execute("UPDATE edi.inbox SET state = state WHERE false")
        .unwrap_err();
    assert_eq!(write.code(), Some(&SqlState::READ_ONLY_SQL_TRANSACTION));
    isolated.rollback().unwrap();

    let restore_args = ["restore-check", RESTORE, RESTORE_IP, CLIENT, RUN];
    let restore_args = Arguments::parse(&restore_args).unwrap();
    let cutoff = a["restore_point_utc"].as_str().unwrap();
    assert!(whole_utc(cutoff));
    let future = [
        "mark-b",
        SOURCE,
        SOURCE_IP,
        CLIENT,
        RUN,
        root,
        "2099-12-03T03:00:00Z",
    ];
    assert_eq!(
        exercise(lab.sessions(false), &Arguments::parse(&future).unwrap()),
        Err("cutoff-not-passed")
    );
    let b_args = ["mark-b", SOURCE, SOURCE_IP, CLIENT, RUN, root, cutoff];
    thread::sleep(Duration::from_millis(1100));
    let b = exercise(lab.sessions(false), &Arguments::parse(&b_args).unwrap()).unwrap();

    let source_args = ["source-check", SOURCE, SOURCE_IP, CLIENT, RUN];
    let after_b = exercise(lab.sessions(true), &Arguments::parse(&source_args).unwrap()).unwrap();
    assert_eq!(after_b["fingerprints"], b["fingerprints"]);
    assert_eq!(
        exercise(lab.sessions(true), &restore_args),
        Err("unexpected-fingerprint")
    );
    for i in [0, 2] {
        assert_eq!(a["fingerprints"][i], after_b["fingerprints"][i]);
        assert_eq!(a["fingerprints"][i + 1]["counts"], json!(EMPTY));
        assert_eq!(after_b["fingerprints"][i + 1]["counts"], json!(COMPLETE));
    }
    assert_ne!(
        after_b["fingerprints"][0]["attempt_id"],
        after_b["fingerprints"][2]["attempt_id"]
    );

    lab.archive_tail();
    let run_uuid = Uuid::parse_str(RUN).unwrap();
    let fenced = recovery::fence_source_with(
        lab.sessions(true),
        lab.connect(BOOTSTRAP, "edi_p2", false),
        |read_only| Ok(lab.connect(BOOTSTRAP, "edi_p2", read_only)),
        SOURCE,
        SOURCE_IP.parse().unwrap(),
        run_uuid,
        lab.0.path(),
    )
    .unwrap();
    assert!(bounded_json(&fenced).unwrap().len() < OUTPUT_LIMIT);
    let restore_started_utc = fenced["source_closed_utc"].as_str().unwrap();

    restored.recover(cutoff);
    let cutoff_image = exercise(restored.sessions(true), &restore_args).unwrap();
    assert_eq!(cutoff_image["fingerprints"], a["fingerprints"]);

    // Promote the PITR target cluster to writable (matching HorizonDB's restored ReadWrite endpoint)
    // and execute the measured v2 reconciliation, resumption, and receipt export flow.
    let mut promote_conn = restored.connect("edi_local_admin", "postgres", false);
    assert!(
        promote_conn
            .query_one("SELECT pg_promote(true, 30)", &[])
            .unwrap()
            .get::<_, bool>(0)
    );
    drop(promote_conn);
    let restore_ready_utc: String = restored
        .connect(BOOTSTRAP, "edi_p2", true)
        .query_one(
            "SELECT to_char(GREATEST(clock_timestamp(), $1::text::timestamptz) AT TIME ZONE 'UTC',
                            'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
            &[&restore_started_utc],
        )
        .unwrap()
        .get(0);

    let reconciled = recovery::reconcile_target_with(
        restored.sessions(false),
        restored.connect(BOOTSTRAP, "edi_p2", false),
        RESTORE,
        RESTORE_IP.parse().unwrap(),
        run_uuid,
        lab.0.path(),
        restore_started_utc,
        &restore_ready_utc,
    )
    .unwrap();
    assert!(bounded_json(&reconciled).unwrap().len() < OUTPUT_LIMIT);
    assert_eq!(reconciled["verifier"]["result"], "pass");
    assert_eq!(reconciled["verifier"]["check"], "pre-resume-reconciliation");

    let [target_session_a, _] = restored.sessions(false);
    let resumed = recovery::resume_target_with(
        target_session_a,
        restored.connect(BOOTSTRAP, "edi_p2", false),
        |read_only| Ok(lab.connect(BOOTSTRAP, "edi_p2", read_only)),
        || {
            authorize_lab(
                restored.connect(BOOTSTRAP, "edi_p2", false),
                Tenant::A,
                false,
            )
        },
        RESTORE,
        RESTORE_IP.parse().unwrap(),
        run_uuid,
        lab.0.path(),
    )
    .unwrap();
    assert!(bounded_json(&resumed).unwrap().len() < OUTPUT_LIMIT);
    assert_eq!(resumed["verifier"]["result"], "pass");
    assert_eq!(resumed["verifier"]["sourceVersion"], 2);
    assert_eq!(resumed["verifier"]["rpoTargetMet"], true);
    assert_eq!(resumed["verifier"]["rtoTargetMet"], true);

    for kind in [
        recovery::ExportKind::Inputs,
        recovery::ExportKind::Checkpoints,
        recovery::ExportKind::Reconciliation,
        recovery::ExportKind::Outcomes,
    ] {
        let exported = recovery::export_receipts_with(run_uuid, lab.0.path(), kind).unwrap();
        assert!(bounded_json(&exported).unwrap().len() < OUTPUT_LIMIT);
    }
}
