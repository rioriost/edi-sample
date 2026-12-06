use super::super::{
    LEASE, Lab,
    durable_routing::{self, RecoveryRouting},
    envelope,
    https::{LoopbackHttps, LoopbackPartner, LoopbackRelay, TlsFixture},
    receive_and_apply,
};
use edi_local::{Acknowledgment, Error, Event, RawStore, Session, Tenant, Transport};
use postgres::{Client, Config, NoTls, error::SqlState};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Barrier;
use std::time::{Duration, Instant, SystemTime};
use std::{env, fs, io, thread};
use tempfile::TempDir;

const SHARED: &str = "restore-shared";
const LATE: &str = "restore-late";
const QUEUED: &str = "restore-queued";
const PROBE: &str = "restore-probe";
const JSON: &str = "Content-Type: application/json";
const SOURCE_EPOCH: u64 = 1;
const RECOVERED_EPOCH: u64 = 2;
const FIXTURE_RPO_LIMIT_SECONDS: u64 = 30;
const FIXTURE_RTO_LIMIT_SECONDS: u64 = 300;
const CHECKPOINT_KEYS: [&str; 2] = [SHARED, LATE];
const TABLES: [&str; 5] = ["delivery", "delivery_attempt", "ack", "outbox", "inbox"];
const AUDIT_REHEARSAL: &str = "rehearse_audit_export.py";
const INVENTORY: &str = include_str!("../../labs/p3/edi-ha/sql-observer/inventory.sql");

#[test]
#[ignore = "run scripts/test-edi-local.sh --p3-recovery"]
fn restored_ledger_suppresses_restarts_and_exposes_late_confirmation() {
    let lab = Lab::new();
    if durable_routing::readback_child(&lab.socket) {
        return;
    }
    let mut maintenance = Config::new()
        .host_path(&lab.socket)
        .user("edi_bootstrap")
        .dbname("postgres")
        .connect(NoTls)
        .unwrap();
    let fixture = maintenance
        .query_one(
            "SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses') = ''
                     AND current_setting('unix_socket_permissions') = '0700'
                     AND current_setting('unix_socket_directories') = $1
                     AND current_setting('server_version_num')::integer / 10000 = 17,
                    current_setting('data_directory')",
            &[&lab.socket.to_str().unwrap()],
        )
        .unwrap();
    assert!(fixture.get::<_, bool>(0));
    assert_eq!(
        fs::canonicalize(fixture.get::<_, &str>(1)).unwrap(),
        fs::canonicalize(lab.socket.join("data")).unwrap()
    );
    assert_eq!(
        maintenance
            .query_one("SHOW track_commit_timestamp", &[])
            .unwrap()
            .get::<_, &str>(0),
        "on"
    );

    let mut a = lab.runtime(Tenant::A);
    let mut b = lab.runtime(Tenant::B);
    let audit_source = tempfile::tempdir_in(&lab.socket).unwrap();
    let audit_restored = tempfile::tempdir_in(&lab.socket).unwrap();
    let audit_early = tempfile::tempdir_in(&lab.socket).unwrap();
    let tls = TlsFixture::new(false);
    let mut source_gateway = LoopbackHttps::start_gateway(&lab, &tls);
    let source_orders = source_gateway.orders_url();
    let source_body = envelope(SHARED, SHARED, 2);
    tls.assert_status(&source_orders, Some("a.header"), JSON, &source_body, "201");
    let event_a = apply_and_queue(&mut a, lab.raw.path(), SHARED);
    let early_batches = export_audit(&lab, audit_source.path());
    copy_audit(audit_source.path(), audit_restored.path(), &early_batches);
    copy_audit(audit_source.path(), audit_early.path(), &early_batches);
    let event_b = queue(lab.raw.path(), &mut b, SHARED);
    queue(lab.raw.path(), &mut a, QUEUED);
    let event_late = queue(lab.raw.path(), &mut a, LATE);
    let late_batches = export_audit(&lab, audit_source.path());
    copy_audit(audit_source.path(), audit_restored.path(), &late_batches);

    let backup = pg(&lab, "pg_basebackup")
        .args(["--checkpoint=fast", "--wal-method=stream", "--pgdata"])
        .arg(lab.socket.join("pitr-data"))
        .output()
        .expect("run pg_basebackup");
    assert!(
        backup.status.success(),
        "physical base backup failed: {}",
        String::from_utf8_lossy(&backup.stderr)
    );
    let base_end = maintenance
        .query_one(
            "SELECT pg_current_wal_insert_lsn()::text, clock_timestamp()",
            &[],
        )
        .unwrap();
    let base_lsn = base_end.get::<_, &str>(0);
    let base_finished = base_end.get::<_, SystemTime>(1);

    let relay = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let partner = LoopbackPartner::start("confirm");
    let routing_dir = lab.socket.join(durable_routing::DIRECTORY);
    let routing = RecoveryRouting::create(&routing_dir, SOURCE_EPOCH).unwrap();
    let (source_egress, recovered_egress) = partner.egress_routes(&relay, &routing);
    assert!(
        routing
            .compare_and_route(SOURCE_EPOCH, RECOVERED_EPOCH)
            .unwrap()
            .is_none()
    );
    assert_dispatch(
        partner.dispatch_through(&source_egress, &lab.socket, "a", SHARED),
        b"dispatch=confirmed\n",
    );
    let [accepted]: [PartnerReceipt; 1] =
        read_partner_journal(partner.journal()).try_into().unwrap();
    let confirmed_id = accepted.delivery_id;
    a.record_ack(&confirmed_id, Acknowledgment::Business, false)
        .unwrap();
    let interrupted = b.start_delivery(SHARED).unwrap().unwrap();
    b.record_ack(interrupted.delivery_id(), Acknowledgment::Functional, true)
        .unwrap();
    drop(b);
    let active = project(&lab, &inventory(&lab));
    assert_eq!(active.status.code(), Some(2));
    assert!(active.stdout.is_empty());
    assert!(String::from_utf8_lossy(&active.stderr).contains("active delivery state"));
    assert!(lab.runtime(Tenant::B).mark_interrupted(SHARED).unwrap());

    let cutoff_rows = inventory(&lab);
    let at_cutoff = as_json(project(&lab, &cutoff_rows));
    let expected = json!({
        "heldUnknownDeliveries": [logical_id(Tenant::B, SHARED)],
        "retainedConfirmedDeliveries": [logical_id(Tenant::A, SHARED)]
    });
    assert_eq!(at_cutoff, expected);
    let partner_at_cutoff = lab.raw.path().join("partner-at-cutoff.jsonl");
    fs::copy(partner.journal(), &partner_at_cutoff).unwrap();
    let cutoff: SystemTime = maintenance
        .query_one("SELECT clock_timestamp()", &[])
        .unwrap()
        .get(0);
    let [cutoff_utc] = utc(&mut maintenance, [cutoff]);

    assert_dispatch(
        partner.dispatch_through(&source_egress, &lab.socket, "a", LATE),
        b"dispatch=confirmed\n",
    );
    drop(a);
    let journal = read_late_confirmation(&lab);
    let late_id = journal.attempt_id.clone();
    let fence_rows = inventory(&lab);
    let source_commits =
        native_ack_commits(&lab, CHECKPOINT_KEYS).map(|row| row.expect("missing source ACK"));
    assert!(base_finished < source_commits[0].committed_at);
    assert!(source_commits[0].committed_at < cutoff && cutoff < source_commits[1].committed_at);
    let at_fence = as_json(project(&lab, &fence_rows));
    let mut confirmed = [logical_id(Tenant::A, SHARED), logical_id(Tenant::A, LATE)];
    confirmed.sort();
    assert_eq!(at_fence["retainedConfirmedDeliveries"], json!(confirmed));
    assert_eq!(
        at_fence["heldUnknownDeliveries"],
        expected["heldUnknownDeliveries"]
    );
    let raw_hashes = CHECKPOINT_KEYS.map(|key| {
        let rows = checkpoint_rows(&fence_rows, "inbox", key);
        assert_eq!(rows.len(), 1);
        let row = rows[0];
        row[4].as_str().unwrap()
    });
    let partner_scope = CHECKPOINT_KEYS.map(|key| {
        let attempts = checkpoint_rows(&fence_rows, "delivery_attempt", key);
        let outbox = checkpoint_rows(&fence_rows, "outbox", key);
        assert_eq!(attempts.len(), 1);
        assert_eq!(outbox.len(), 1);
        PartnerReceipt {
            delivery_id: attempts[0][3].as_str().unwrap().to_owned(),
            sha256: outbox[0][4].as_str().unwrap().to_owned(),
        }
    });
    for (commit, receipt) in source_commits.iter().zip(&partner_scope) {
        assert_eq!(commit.attempt_id, receipt.delivery_id);
    }
    let current_partner =
        || partner_checkpoints(&read_partner_journal(partner.journal()), &partner_scope);
    let source_raw = lab.raw.path();
    let source = checkpoint_readbacks(
        &fence_rows,
        source_raw,
        &raw_hashes,
        current_partner(),
        audit_source.path(),
    )
    .unwrap();
    let raw_restore = tempfile::tempdir_in(&lab.socket).unwrap();
    let recovered_raw = raw_restore.path();
    let early_body = source_raw.load(Tenant::A, raw_hashes[0]).unwrap();
    let late_body = source_raw.load(Tenant::A, raw_hashes[1]).unwrap();
    recovered_raw
        .store(Tenant::A, raw_hashes[0], &early_body)
        .unwrap();
    recovered_raw
        .store(Tenant::B, raw_hashes[1], &late_body)
        .unwrap();

    let incident: SystemTime = maintenance
        .query_one("SELECT clock_timestamp()", &[])
        .unwrap()
        .get(0);
    assert!(source_commits[1].committed_at < incident);
    source_gateway.stop();
    let ingress_fenced = tls.assert_ingress_stopped(&source_orders, &source_body);
    routing.fence_source().unwrap();
    let egress_fenced = partner.assert_fenced(&source_egress);
    let recovered_egress_fenced = partner.assert_fenced(&recovered_egress);
    fence_source_database(&lab, &mut maintenance);
    let writes_fenced = SystemTime::now();
    assert_eq!(read_partner_journal(partner.journal()), partner_scope);
    let source_closed = SystemTime::now();
    assert!(
        incident <= ingress_fenced
            && ingress_fenced < egress_fenced
            && egress_fenced < recovered_egress_fenced
            && recovered_egress_fenced < writes_fenced
    );
    let started = SystemTime::now();
    archive_tail(&lab, &mut maintenance);
    let source_lab = &lab;
    let (lab, mut restored_control) = start_pitr(source_lab, &cutoff_utc);
    let replay = restored_control
        .query_one(
            "SELECT pg_last_wal_replay_lsn()::text, pg_last_wal_replay_lsn() > $1::text::pg_lsn,
                pg_last_xact_replay_timestamp()",
            &[&base_lsn],
        )
        .unwrap();
    let replay_lsn = replay.get::<_, &str>(0);
    let replayed_commit = replay.get::<_, SystemTime>(2);
    assert!(
        replay.get::<_, bool>(1),
        "replay must advance beyond the base backup"
    );
    assert!(source_commits[0].committed_at <= replayed_commit && replayed_commit <= cutoff);
    let denied = lab
        .db("edi_bootstrap")
        .batch_execute("DELETE FROM edi.ack WHERE false")
        .unwrap_err();
    assert_eq!(denied.code(), Some(&SqlState::READ_ONLY_SQL_TRANSACTION));
    let timing = RestoreTiming {
        incident,
        ingress_fenced,
        writes_fenced,
        egress_fenced,
        recovered_egress_fenced,
        source_closed,
        started,
        restored: SystemTime::now(),
    };
    let native_clock =
        CheckpointClock::Native(source_commits.each_ref().map(|ack| ack.committed_at));
    let mut check_pre_resume =
        |clock: CheckpointClock, suppression: &Value, readback: &CheckpointReadbacks| {
            pre_resume(
                &lab,
                &mut maintenance,
                &timing,
                (&at_fence, &source, clock),
                suppression,
                readback,
            )
        };
    assert_connections_blocked(source_lab);
    let restored = inventory(&lab);
    assert_eq!(
        restored, cutoff_rows,
        "restored attempts and ACKs must match the cutoff, not the base backup or incident"
    );
    assert!(restored["delivery"].as_array().unwrap().contains(&json!([
        Tenant::A.role(),
        "order-v1",
        LATE,
        "queued"
    ])));
    let suppression = as_json(project(&lab, &restored));
    assert_eq!(suppression, expected);
    let restored_commits = native_ack_commits(&lab, CHECKPOINT_KEYS);
    assert_eq!(
        restored_commits[0].as_ref(),
        Some(&source_commits[0]),
        "WAL replay must retain the original ACK tuple transaction and commit time"
    );
    assert!(
        restored_commits[1].is_none(),
        "late ACK must not cross the cutoff"
    );
    println!(
        "Local PITR paused read-only at {cutoff_utc}: WAL advanced from {base_lsn} to {replay_lsn}; early ACK retained, late ACK excluded."
    );
    let measure_prefix = |verified: &Value, recovered: &[Option<NativeAckCommit>; 2]| {
        native_prefix_age(timing.incident, verified, &source_commits, recovered)
    };

    let readback = checkpoint_readbacks(
        &restored,
        recovered_raw,
        &raw_hashes,
        current_partner(),
        audit_restored.path(),
    )
    .unwrap();
    let (_, observed, blocked) = check_pre_resume(native_clock, &suppression, &readback);
    assert_eq!(
        observed["readbackCounts"],
        json!({"db": 1, "blob": 1, "audit": 2, "partner": 2})
    );
    assert_eq!(observed["checkpoints"].as_array().unwrap().len(), 1);
    let backup_age = measure_prefix(&observed, &restored_commits);
    assert_eq!(blocked.status.code(), Some(2));
    assert!(blocked.stdout.is_empty());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("recovered suppression record"));

    restored_control
        .simple_query("SELECT pg_wal_replay_resume()")
        .unwrap();
    wait_for("the reconciler's writable PITR instance", || {
        restored_control
            .query_one("SELECT NOT pg_is_in_recovery()", &[])
            .unwrap()
            .get(0)
    });
    assert_eq!(
        restored_control
            .query_one("SELECT pg_last_wal_replay_lsn()::text", &[])
            .unwrap()
            .get::<_, &str>(0),
        replay_lsn,
        "promotion must not replay beyond the cutoff"
    );

    let wrong_payload = LateConfirmation {
        payload_sha256: "0".repeat(64),
        ..journal.clone()
    };
    assert_eq!(apply_late_fixture(&lab, &wrong_payload).unwrap(), 0);
    let reused_attempt = LateConfirmation {
        attempt_id: confirmed_id,
        ..journal.clone()
    };
    assert_eq!(
        apply_late_fixture(&lab, &reused_attempt)
            .unwrap_err()
            .code(),
        Some(&SqlState::UNIQUE_VIOLATION)
    );
    assert_eq!(
        inventory(&lab),
        restored,
        "failed reconciliation must be atomic"
    );
    assert_eq!(apply_late_fixture(&lab, &journal).unwrap(), 1);
    assert_eq!(apply_late_fixture(&lab, &journal).unwrap(), 0);
    assert_eq!(read_late_confirmation(&lab), journal);
    let repaired = inventory(&lab);
    assert_eq!(repaired, fence_rows);
    let repaired_commits = native_ack_commits(&lab, CHECKPOINT_KEYS);
    assert_eq!(repaired_commits[0], restored_commits[0]);
    assert!(repaired_commits[1].as_ref().unwrap().committed_at >= incident);
    let suppression = as_json(project(&lab, &repaired));
    let readback = checkpoint_readbacks(
        &repaired,
        recovered_raw,
        &raw_hashes,
        current_partner(),
        audit_restored.path(),
    )
    .unwrap();
    let (_, observed, delayed) =
        check_pre_resume(CheckpointClock::SyntheticGap, &suppression, &readback);
    assert_eq!(
        observed["readbackCounts"],
        json!({"db": 2, "blob": 1, "audit": 2, "partner": 2})
    );
    assert_eq!(measure_prefix(&observed, &repaired_commits), backup_age);
    assert_old_recovery_point(delayed);
    let (_, observed, partial_native) = check_pre_resume(native_clock, &suppression, &readback);
    assert_eq!(measure_prefix(&observed, &repaired_commits), backup_age);
    assert_native_rpo(&as_json(partial_native), 1, backup_age);
    partner.assert_fenced(&recovered_egress);

    // Simulate corruption on the restored side only; keep the correct key and byte length.
    let corrupt = recovered_raw.join(Tenant::A.role()).join(raw_hashes[1]);
    let mut damaged = late_body.clone();
    damaged[0] ^= 1;
    fs::write(&corrupt, damaged).unwrap();
    assert!(matches!(
        checkpoint_readbacks(
            &repaired,
            recovered_raw,
            &raw_hashes,
            current_partner(),
            audit_restored.path(),
        ),
        Err(Error::RawMismatch)
    ));
    fs::remove_file(&corrupt).unwrap();
    recovered_raw
        .store(Tenant::A, raw_hashes[1], &late_body)
        .unwrap();
    let archived_partner =
        partner_checkpoints(&read_partner_journal(&partner_at_cutoff), &partner_scope);
    let readback = checkpoint_readbacks(
        &repaired,
        recovered_raw,
        &raw_hashes,
        archived_partner,
        audit_restored.path(),
    )
    .unwrap();
    let (_, observed, delayed) =
        check_pre_resume(CheckpointClock::SyntheticGap, &suppression, &readback);
    assert_eq!(
        observed["readbackCounts"],
        json!({"db": 2, "blob": 2, "audit": 2, "partner": 1})
    );
    assert_eq!(measure_prefix(&observed, &repaired_commits), backup_age);
    assert_old_recovery_point(delayed);

    let readback = checkpoint_readbacks(
        &repaired,
        recovered_raw,
        &raw_hashes,
        current_partner(),
        audit_early.path(),
    )
    .unwrap();
    let (_, observed, delayed) =
        check_pre_resume(CheckpointClock::SyntheticGap, &suppression, &readback);
    assert_eq!(
        observed["readbackCounts"],
        json!({"db": 2, "blob": 2, "audit": 1, "partner": 2})
    );
    assert_eq!(measure_prefix(&observed, &repaired_commits), backup_age);
    assert_old_recovery_point(delayed);

    let audit_gap = tempfile::tempdir_in(&lab.socket).unwrap();
    copy_audit(audit_source.path(), audit_gap.path(), &late_batches);
    assert_invalid_audit(audit_gap.path());

    let incorrect_object = audit_early.path().join(&late_batches[0]);
    assert!(!incorrect_object.exists());
    fs::create_dir_all(incorrect_object.parent().unwrap()).unwrap();
    fs::copy(
        audit_source.path().join(&early_batches[0]),
        &incorrect_object,
    )
    .unwrap();
    assert_invalid_audit(audit_early.path());

    let readback = checkpoint_readbacks(
        &repaired,
        recovered_raw,
        &raw_hashes,
        current_partner(),
        audit_restored.path(),
    )
    .unwrap();
    partner.assert_fenced(&recovered_egress);
    let (evidence, observed, ready) = check_pre_resume(native_clock, &suppression, &readback);
    assert_eq!(
        observed["readbackCounts"],
        json!({"db": 2, "blob": 2, "audit": 2, "partner": 2})
    );
    let ready = as_json(ready);
    let reconciled_age = measure_prefix(&observed, &repaired_commits);
    assert!(Duration::ZERO < reconciled_age && reconciled_age < backup_age);
    assert_native_rpo(&ready, 2, reconciled_age);
    assert_eq!(ready["objectivesSha256"], evidence.objectives_pin);
    assert_eq!(
        ready["checkpointInputApprovalSha256"],
        observed["checkpointInputApprovalSha256"]
    );
    println!(
        "Local source transport-ACK commit age at incident (four-way prefix): \
         {:.6}s before reconciliation (1/2), {:.6}s after fixture reconciliation (2/2).",
        backup_age.as_secs_f64(),
        reconciled_age.as_secs_f64(),
    );

    let mut restarted_a = lab.runtime(Tenant::A);
    let mut restarted_b = lab.runtime(Tenant::B);
    for (session, event) in [(&mut restarted_a, event_a), (&mut restarted_b, event_b)] {
        assert!(
            !session.consume(&event).unwrap(),
            "broker replay must not requeue"
        );
        assert!(session.start_delivery(SHARED).unwrap().is_none());
    }
    assert!(!restarted_a.consume(&event_late).unwrap());
    assert!(restarted_a.start_delivery(LATE).unwrap().is_none());
    for (tenant, key) in [("a", SHARED), ("a", LATE), ("b", SHARED)] {
        assert_dispatch(
            partner.dispatch_through(&recovered_egress, &lab.socket, tenant, key),
            b"dispatch=not-authorized\n",
        );
    }
    assert_eq!(read_partner_journal(partner.journal()), partner_scope);
    restarted_a
        .record_ack(&late_id, Acknowledgment::Business, true)
        .unwrap();
    let after_replay = inventory(&lab);
    assert_eq!(
        after_replay["delivery_attempt"],
        repaired["delivery_attempt"]
    );
    assert!(after_replay["ack"].as_array().unwrap().contains(&json!([
        Tenant::A.role(),
        "order-v1",
        LATE,
        "business",
        true
    ])));
    let recovered_gateway = LoopbackHttps::start_local_gateway(&lab.socket, recovered_raw, &tls);
    let recovered_ingress = recovered_gateway.recovered_ingress(&relay, &routing);
    resume_probe(
        &lab,
        &mut maintenance,
        (&tls, recovered_raw),
        (&routing, &recovered_ingress, &recovered_egress, &partner),
        &partner_scope,
        (&evidence, &ready),
        timing.incident,
    );
    assert_ne!(source_orders, recovered_ingress.url());
    let after_probe = read_partner_journal(partner.journal());
    tls.assert_ingress_stopped(&source_orders, &source_body);
    assert_connections_blocked(source_lab);
    partner.assert_fenced(&source_egress);
    assert_eq!(read_partner_journal(partner.journal()), after_probe);

    let reloaded = RecoveryRouting::open(&routing_dir).unwrap();
    assert_eq!(reloaded.epoch().unwrap(), RECOVERED_EPOCH);
    assert!(
        reloaded
            .compare_and_route(SOURCE_EPOCH, RECOVERED_EPOCH)
            .unwrap()
            .is_none()
    );
    let reloaded_ingress = recovered_gateway.recovered_ingress(&relay, &reloaded);
    tls.assert_status(
        reloaded_ingress.url(),
        Some("invalid.header"),
        JSON,
        &source_body,
        "401",
    );
    fs::rename(
        routing_dir.join(durable_routing::STATE),
        routing_dir.join("state.withdrawn"),
    )
    .unwrap();
    assert_eq!(
        RecoveryRouting::open(&routing_dir).err().unwrap().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        RecoveryRouting::create(&routing_dir, SOURCE_EPOCH)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    tls.assert_ingress_fenced(&reloaded_ingress, &source_body);
    partner.assert_fenced(&recovered_egress);
    partner.assert_fenced(&source_egress);
    assert_eq!(read_partner_journal(partner.journal()), after_probe);
    reloaded_ingress.finish(&relay);
    println!(
        "Local routing authority survived independent reload; withdrawal fenced both recovered routes without resetting the epoch."
    );
    source_egress.finish(&relay);
    recovered_egress.finish(&relay);
    recovered_ingress.finish(&relay);
    // The queued delivery can acquire an attempt without sending it.
    assert!(restarted_a.start_delivery(QUEUED).unwrap().is_some());
    let [ingress, writes, egress, recovered] = utc(
        &mut maintenance,
        [
            ingress_fenced,
            writes_fenced,
            egress_fenced,
            recovered_egress_fenced,
        ],
    );
    println!(
        "Local fences observed at ingress {ingress}, writes {writes}, old egress {egress}, \
         recovered egress {recovered}; the old path stayed fenced after resumption."
    );
}

fn wait_for(description: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn archive_tail(lab: &Lab, maintenance: &mut Client) {
    let row = maintenance
        .query_one("SELECT pg_walfile_name(pg_switch_wal()), pg_size_bytes(current_setting('wal_segment_size'))", &[])
        .unwrap();
    let segment = row.get::<_, &str>(0);
    assert!(segment.len() == 24 && segment.bytes().all(|c| c.is_ascii_hexdigit()));
    let archived = lab.socket.join("wal").join(segment);
    let done = lab
        .socket
        .join("data/pg_wal/archive_status")
        .join(format!("{segment}.done"));
    wait_for("the source WAL archive", || done.is_file());
    assert_eq!(
        archived.metadata().unwrap().len(),
        row.get::<_, i64>(1) as u64
    );
}

fn start_pitr(source: &Lab, cutoff_utc: &str) -> (Lab, Client) {
    let data = source.socket.join("pitr-data");
    let socket = source.socket.join("r");
    assert!(
        socket
            .join(".s.PGSQL.5432")
            .as_os_str()
            .as_encoded_bytes()
            .len()
            < 104,
        "use a shorter path for the restored Unix socket"
    );
    fs::DirBuilder::new().mode(0o700).create(&socket).unwrap();
    let socket_path = socket
        .to_str()
        .unwrap()
        .replace('\\', "\\\\")
        .replace('\'', "''");
    // The startup recovery target needs a numeric UTC offset.
    let target_time = cutoff_utc.strip_suffix('Z').unwrap().replace('T', " ");
    writeln!(
        fs::OpenOptions::new()
            .append(true)
            .open(data.join("postgresql.conf"))
            .unwrap(),
        "\nunix_socket_directories = '{socket_path}'\n\
         archive_mode = off\n\
         restore_command = 'test -f \"../wal/%f\" && /bin/cp \"../wal/%f\" \"%p\"'\n\
         recovery_target_time = '{target_time}+00'\n\
         recovery_target_timeline = 'current'\n\
         recovery_target_action = 'pause'"
    )
    .unwrap();
    fs::write(data.join("recovery.signal"), b"").unwrap();
    let log = source.socket.join("pitr.log");
    let started = Command::new(pg_tool("pg_ctl"))
        .arg("-D")
        .arg(&data)
        .arg("-l")
        .arg(&log)
        .args(["-w", "-t", "30", "start"])
        .output()
        .expect("start PITR instance");
    assert!(
        started.status.success(),
        "PITR startup failed: {}\n{}",
        String::from_utf8_lossy(&started.stderr),
        fs::read_to_string(&log).unwrap_or_else(|err| err.to_string()),
    );
    let mut control = Config::new()
        .host_path(&socket)
        .user("edi_bootstrap")
        .dbname("postgres")
        .connect_timeout(Duration::from_secs(5))
        .connect(NoTls)
        .unwrap();
    wait_for("the read-only PITR target", || {
        let row = control.query_one(
            "SELECT pg_is_in_recovery(), CASE WHEN pg_is_in_recovery() THEN pg_get_wal_replay_pause_state() END",
            &[],
        ).unwrap();
        assert!(
            row.get::<_, bool>(0),
            "PITR instance must not promote before verification"
        );
        row.get::<_, &str>(1) == "paused"
    });
    let raw = tempfile::tempdir_in(&socket).unwrap();
    (Lab { socket, raw }, control)
}

fn fence_source_database(lab: &Lab, maintenance: &mut Client) {
    const WRITE_PROBE: &str = "UPDATE edi.inbox SET state = state WHERE false";
    let existing = [Tenant::A, Tenant::B].map(|tenant| {
        let mut client = lab.db(tenant.role());
        assert_eq!(client.execute(WRITE_PROBE, &[]).unwrap(), 0);
        (tenant, client)
    });
    maintenance
        .batch_execute("ALTER DATABASE edi_local WITH ALLOW_CONNECTIONS false")
        .unwrap();
    for (tenant, mut client) in existing {
        let pid: i32 = client
            .query_one("SELECT pg_backend_pid()", &[])
            .unwrap()
            .get(0);
        assert!(
            maintenance
                .query_one(
                    "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity
                     WHERE datname = 'edi_local' AND usename::text = $1 AND pid = $2",
                    &[&tenant.role(), &pid],
                )
                .unwrap()
                .get::<_, bool>(0)
        );
        assert!(client.execute(WRITE_PROBE, &[]).is_err());
    }
    assert!(
        maintenance
            .query_one(
                "SELECT NOT datallowconn AND NOT EXISTS (
                    SELECT FROM pg_stat_activity WHERE datname = 'edi_local'
                 ) FROM pg_database WHERE datname = 'edi_local'",
                &[],
            )
            .unwrap()
            .get::<_, bool>(0)
    );
    assert_connections_blocked(lab);
}

fn assert_connections_blocked(lab: &Lab) {
    for tenant in [Tenant::A, Tenant::B] {
        let Err(error) = Config::new()
            .host_path(&lab.socket)
            .user(tenant.role())
            .dbname("edi_local")
            .connect_timeout(Duration::from_secs(5))
            .connect(NoTls)
        else {
            panic!("source database still accepts {}", tenant.role());
        };
        assert_eq!(
            error.code(),
            Some(&SqlState::OBJECT_NOT_IN_PREREQUISITE_STATE),
            "{error:?}"
        );
    }
}

fn assert_dispatch(output: Output, expected: &[u8]) {
    assert!(
        output.status.success(),
        "dispatch failed: {:?}",
        output.status
    );
    assert_eq!(output.stdout, expected);
}

fn assert_old_recovery_point(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    let verdict: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(verdict["result"], "fail");
    assert_eq!(verdict["rpoSeconds"].as_f64(), Some(1200.0));
}

fn assert_native_rpo(verdict: &Value, prefix: usize, age: Duration) {
    assert_eq!(verdict["result"], "pass");
    assert_eq!(verdict["sourceVersion"], 2);
    assert_eq!(verdict["recoveredCheckpoints"], prefix);
    assert_eq!(
        Duration::from_secs_f64(verdict["rpoSeconds"].as_f64().unwrap()),
        age
    );
}

fn export_audit(lab: &Lab, sink: &Path) -> Vec<PathBuf> {
    let files: Vec<PathBuf> = serde_json::from_value(as_json(
        recovery_python(AUDIT_REHEARSAL)
            .arg("export")
            .arg(&lab.socket)
            .arg(sink)
            .output()
            .unwrap(),
    ))
    .unwrap();
    assert!(!files.is_empty());
    files
}

fn copy_audit(source: &Path, destination: &Path, paths: &[PathBuf]) {
    for path in paths {
        assert!(
            path.file_name().is_some()
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
        );
        let target = destination.join(path);
        assert!(!target.exists());
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(source.join(path), target).unwrap();
    }
}

fn audit_readback(store: &Path) -> Output {
    recovery_python(AUDIT_REHEARSAL)
        .arg("read")
        .arg(store)
        .output()
        .unwrap()
}

fn assert_invalid_audit(store: &Path) {
    let rejected = audit_readback(store);
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
}

#[derive(Debug, PartialEq, Eq)]
struct NativeAckCommit {
    attempt_id: String,
    xid: String,
    committed_at: SystemTime,
}

fn native_ack_commits<const N: usize>(lab: &Lab, keys: [&str; N]) -> [Option<NativeAckCommit>; N] {
    let mut reader = lab.db("edi_bootstrap");
    let mut tx = reader.build_transaction().read_only(true).start().unwrap();
    keys.map(|key| {
        tx.query_opt(
            "SELECT t.delivery_id::text, a.xmin::text, pg_catalog.pg_xact_commit_timestamp(a.xmin)
             FROM edi.ack a JOIN edi.delivery_attempt t USING (tenant_id, agreement_id, message_key)
             JOIN edi.delivery d USING (tenant_id, agreement_id, message_key)
             WHERE a.tenant_id = 'edi_tenant_a' AND a.agreement_id = 'order-v1' AND a.message_key = $1
               AND a.kind = 'transport' AND a.accepted AND d.state = 'transport_confirmed'",
            &[&key],
        )
        .unwrap()
        .map(|row| NativeAckCommit {
            attempt_id: row.get(0),
            xid: row.get(1),
            committed_at: row
                .get::<_, Option<SystemTime>>(2)
                .expect("native transport-ACK commit timestamp is unavailable"),
        })
    })
}

fn native_prefix_age(
    incident: SystemTime,
    verified: &Value,
    source: &[NativeAckCommit; 2],
    recovered: &[Option<NativeAckCommit>; 2],
) -> Duration {
    let count = verified["checkpoints"].as_array().unwrap().len();
    for (source, recovered) in source[..count].iter().zip(&recovered[..count]) {
        let recovered = recovered
            .as_ref()
            .expect("verified prefix lacks a transport ACK");
        assert_eq!(source.attempt_id, recovered.attempt_id);
    }
    incident
        .duration_since(source[count - 1].committed_at)
        .unwrap()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LateConfirmation {
    attempt_id: String,
    started_at: String,
    received_at: String,
    payload_sha256: String,
}

fn read_late_confirmation(lab: &Lab) -> LateConfirmation {
    let mut admin = lab.db("edi_bootstrap");
    let mut tx = admin.build_transaction().read_only(true).start().unwrap();
    tx.batch_execute("SET LOCAL TimeZone = 'UTC'; SET LOCAL DateStyle = 'ISO'")
        .unwrap();
    let row = tx
        .query_one(
            "SELECT delivery_id::text, started_at::text, received_at::text, encode(payload_sha256, 'hex')
             FROM edi.delivery JOIN edi.delivery_attempt USING (tenant_id, agreement_id, message_key)
             JOIN edi.ack USING (tenant_id, agreement_id, message_key)
             JOIN edi.outbox USING (tenant_id, agreement_id, message_key)
             WHERE tenant_id='edi_tenant_a' AND agreement_id='order-v1' AND message_key=$1
               AND state='transport_confirmed' AND kind='transport' AND accepted",
            &[&LATE],
        )
        .unwrap();
    LateConfirmation {
        attempt_id: row.get(0),
        started_at: row.get(1),
        received_at: row.get(2),
        payload_sha256: row.get(3),
    }
}

fn apply_late_fixture(lab: &Lab, journal: &LateConfirmation) -> Result<u64, postgres::Error> {
    // Test-only repair of one fixed synthetic row, not a production reconciliation path.
    lab.db("edi_bootstrap").execute(
        "WITH repaired AS (
             UPDATE edi.delivery d SET state='transport_confirmed'
             FROM edi.outbox o JOIN edi.consumer_ledger c USING (tenant_id, agreement_id, message_key)
             WHERE (d.tenant_id,d.agreement_id,d.message_key)=(o.tenant_id,o.agreement_id,o.message_key)
               AND d.tenant_id='edi_tenant_a' AND d.agreement_id='order-v1' AND d.message_key=$1
               AND o.published AND o.payload_sha256=decode($2,'hex') AND d.state='queued'
               AND NOT EXISTS (
                   SELECT FROM edi.delivery_attempt a
                   WHERE (a.tenant_id,a.agreement_id,a.message_key)=(d.tenant_id,d.agreement_id,d.message_key)
               )
             RETURNING d.tenant_id,d.agreement_id,d.message_key
         ), attempt AS (
             INSERT INTO edi.delivery_attempt (tenant_id,agreement_id,message_key,delivery_id,started_at)
             SELECT tenant_id,agreement_id,message_key,$3::text::uuid,$4::text::timestamptz FROM repaired
             RETURNING tenant_id,agreement_id,message_key
         )
         INSERT INTO edi.ack (tenant_id,agreement_id,message_key,kind,accepted,received_at)
         SELECT tenant_id,agreement_id,message_key,'transport',true,$5::text::timestamptz FROM attempt",
        &[&LATE, &journal.payload_sha256, &journal.attempt_id, &journal.started_at, &journal.received_at],
    )
}

fn queue(raw: &Path, session: &mut Session, key: &str) -> Event {
    receive_and_apply(session, raw, key, key);
    publish_and_consume(session, key)
}

fn apply_and_queue(session: &mut Session, raw: &Path, key: &str) -> Event {
    let claim = session.claim(key, LEASE).unwrap().unwrap();
    assert!(session.apply(raw, &claim).unwrap());
    publish_and_consume(session, key)
}

fn publish_and_consume(session: &mut Session, key: &str) -> Event {
    let event = session.event_to_publish(key).unwrap().unwrap();
    session.mark_published(&event).unwrap();
    assert!(session.consume(&event).unwrap());
    event
}

fn pg_tool(tool: &str) -> PathBuf {
    env::var_os("PG_BIN")
        .map(|bin| PathBuf::from(bin).join(tool))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from(tool))
}

fn pg(lab: &Lab, tool: &str) -> Command {
    let mut run = Command::new(pg_tool(tool));
    run.env_clear()
        .env("PATH", env::var_os("PATH").unwrap())
        .env("PGCONNECT_TIMEOUT", "5")
        .args(["--no-password", "--host"])
        .arg(&lab.socket)
        .args(["--port", "5432", "--username", "edi_bootstrap"]);
    run
}

fn inventory(lab: &Lab) -> Value {
    let mut result =
        json!({"delivery": [], "delivery_attempt": [], "ack": [], "outbox": [], "inbox": []});
    for (observer, tenant) in [("edi_observer_a", Tenant::A), ("edi_observer_b", Tenant::B)] {
        let mut reader = lab.db(observer);
        let mut tx = reader.build_transaction().read_only(true).start().unwrap();
        tx.query_one(
            "SELECT set_config('edi.tenant_id', $1, true)",
            &[&tenant.role()],
        )
        .unwrap();
        let raw: String = tx
            .query_one(&format!("SELECT ({INVENTORY})::text"), &[])
            .unwrap()
            .get(0);
        let snapshot: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(snapshot["session"]["session_user"], observer);
        assert_eq!(snapshot["session"]["user"], observer);
        assert_eq!(snapshot["session"]["scope"], tenant.role());
        assert_eq!(snapshot["session"]["read_only"], true);
        for table in TABLES {
            assert_eq!(snapshot["session"]["row_security"][table], true);
            let rows = snapshot["tables"][table].as_array().unwrap();
            assert!(rows.len() <= 64 && rows.iter().all(|row| row[0] == tenant.role()));
            let output = result[table].as_array_mut().unwrap();
            output.extend(rows.iter().cloned());
            output.sort_by_cached_key(Value::to_string);
        }
    }
    result
}

fn logical_id(tenant: Tenant, key: &str) -> String {
    sha256(&serde_json::to_vec(&json!([tenant.role(), "order-v1", key])).unwrap())
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn project(lab: &Lab, inventory: &Value) -> Output {
    let rows = lab.raw.path().join("delivery-tables.json");
    fs::write(
        &rows,
        json!({"delivery": inventory["delivery"], "delivery_attempt": inventory["delivery_attempt"],
               "ack": inventory["ack"]})
        .to_string(),
    )
    .unwrap();
    recovery_python("project_suppression.py")
        .arg(rows)
        .output()
        .unwrap()
}

fn checkpoint_rows<'a>(inventory: &'a Value, table: &str, key: &str) -> Vec<&'a Value> {
    inventory[table]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row[0] == Tenant::A.role() && row[1] == "order-v1" && row[2] == key)
        .collect()
}

fn db_checkpoints(inventory: &Value) -> Vec<Value> {
    CHECKPOINT_KEYS
        .iter()
        .enumerate()
        .filter_map(|(index, key)| {
            let delivery = checkpoint_rows(inventory, "delivery", key);
            let attempts = checkpoint_rows(inventory, "delivery_attempt", key);
            let acks: Vec<_> = checkpoint_rows(inventory, "ack", key)
                .into_iter()
                .filter(|row| row[3] == "transport")
                .collect();
            let outbox = checkpoint_rows(inventory, "outbox", key);
            let inbox = checkpoint_rows(inventory, "inbox", key);
            assert_eq!(delivery.len(), 1);
            assert_eq!(outbox.len(), 1);
            assert_eq!(inbox.len(), 1);
            assert_eq!(outbox[0][3], true);
            match delivery[0][3].as_str().unwrap() {
                "queued" => {
                    assert!(attempts.is_empty() && acks.is_empty());
                    None
                }
                "transport_confirmed" => {
                    assert_eq!(attempts.len(), 1);
                    assert_eq!(acks.len(), 1);
                    assert_eq!(acks[0][4], true);
                    let effect = json!([delivery[0], attempts[0], acks[0], outbox[0], inbox[0][4]]);
                    Some(json!({"sequence": index + 1,
                                "digest": sha256(&serde_json::to_vec(&effect).unwrap())}))
                }
                state => panic!("unexpected checkpoint delivery state: {state}"),
            }
        })
        .collect()
}

struct CheckpointReadbacks {
    db: Vec<Value>,
    blob: Vec<Value>,
    audit: Vec<Value>,
    partner: Vec<Value>,
}

impl CheckpointReadbacks {
    fn by_system(&self) -> [(&'static str, &[Value]); 4] {
        [
            ("db", &self.db),
            ("blob", &self.blob),
            ("audit", &self.audit),
            ("partner", &self.partner),
        ]
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct PartnerReceipt {
    delivery_id: String,
    sha256: String,
}

fn read_partner_journal(path: &Path) -> Vec<PartnerReceipt> {
    const LIMIT: u64 = 1024;
    let mut raw = Vec::new();
    fs::File::open(path)
        .unwrap()
        .take(LIMIT + 1)
        .read_to_end(&mut raw)
        .unwrap();
    assert!(raw.len() as u64 <= LIMIT && (raw.is_empty() || raw.ends_with(b"\n")));
    std::str::from_utf8(&raw)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn partner_checkpoints(receipts: &[PartnerReceipt], expected: &[PartnerReceipt]) -> Vec<Value> {
    assert!(
        expected.starts_with(receipts),
        "partner receipts must match the attempt and payload for the ordered source deliveries"
    );
    receipts
        .iter()
        .enumerate()
        .map(|(index, receipt)| {
            let effect = json!([receipt.delivery_id, receipt.sha256]);
            json!({"sequence": index + 1, "digest": sha256(&serde_json::to_vec(&effect).unwrap())})
        })
        .collect()
}

fn checkpoint_readbacks(
    inventory: &Value,
    raw: &Path,
    keys: &[&str],
    partner: Vec<Value>,
    audit_store: &Path,
) -> Result<CheckpointReadbacks, Error> {
    let mut blob = Vec::new();
    for (index, hash) in keys.iter().enumerate() {
        match raw.load(Tenant::A, hash) {
            Ok(body) => blob.push(json!({"sequence": index + 1, "digest": sha256(&body)})),
            Err(Error::Storage(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(CheckpointReadbacks {
        db: db_checkpoints(inventory),
        blob,
        audit: serde_json::from_value(as_json(audit_readback(audit_store))).unwrap(),
        partner,
    })
}

struct RestoreTiming {
    incident: SystemTime,
    ingress_fenced: SystemTime,
    writes_fenced: SystemTime,
    egress_fenced: SystemTime,
    recovered_egress_fenced: SystemTime,
    source_closed: SystemTime,
    started: SystemTime,
    restored: SystemTime,
}

#[derive(Clone, Copy)]
enum CheckpointClock {
    SyntheticGap,
    Native([SystemTime; 2]),
}

fn utc<const N: usize>(clock: &mut Client, samples: [SystemTime; N]) -> [String; N] {
    clock
        .query(
            r#"SELECT to_char(observed AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
               FROM unnest($1::timestamptz[]) WITH ORDINALITY AS sample(observed, position)
               ORDER BY position"#,
            &[&samples.as_slice()],
        )
        .unwrap()
        .iter()
        .map(|row| row.get::<_, String>(0))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

struct CheckpointEvidence {
    dir: TempDir,
    pin: String,
    objectives_pin: String,
}

impl CheckpointEvidence {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, script: &str) -> Command {
        let mut command = recovery_python(script);
        command
            .arg("--checkpoint-approval")
            .arg(self.path("checkpoint-inputs.json"))
            .args(["--checkpoint-approval-sha256", &self.pin]);
        for system in ["db", "blob", "audit", "partner"] {
            command
                .arg(format!("--{system}"))
                .arg(self.path(&format!("{system}-checkpoints.json")));
        }
        command
    }

    fn verify_final(&self, name: &str, receipt: &Value, approval_pin: &str) -> Output {
        let final_path = self.path(name);
        fs::write(&final_path, receipt.to_string()).unwrap();
        self.with_approval(approval_pin)
            .arg("--reconciliation")
            .arg(self.path("reconciliation.json"))
            .arg(self.path("source.json"))
            .arg(final_path)
            .output()
            .unwrap()
    }

    fn check_cutover(&self, approval_pin: &str, current_epoch: u64) -> Output {
        self.with_approval(approval_pin)
            .arg("--check-approval")
            .arg("--current-routing-epoch")
            .arg(current_epoch.to_string())
            .args([self.path("source.json"), self.path("reconciliation.json")])
            .output()
            .unwrap()
    }

    fn with_approval(&self, approval_pin: &str) -> Command {
        let mut command = self.verify();
        command
            .arg("--approval")
            .arg(self.path("approval.json"))
            .args(["--approval-sha256", approval_pin]);
        command
    }

    fn verify(&self) -> Command {
        let mut command = self.command("verify_recovery.py");
        command
            .arg("--objectives")
            .arg(self.path("objectives.json"))
            .args(["--objectives-sha256", &self.objectives_pin]);
        command
    }
}

fn pre_resume(
    lab: &Lab,
    clock: &mut Client,
    timing: &RestoreTiming,
    (source_deliveries, source, checkpoint_clock): (&Value, &CheckpointReadbacks, CheckpointClock),
    suppression: &Value,
    candidate: &CheckpointReadbacks,
) -> (CheckpointEvidence, Value, Output) {
    // Keep the 20-minute RPO threshold scenario without sleeping during the drill.
    let commit_times = match checkpoint_clock {
        CheckpointClock::SyntheticGap => {
            [timing.incident - Duration::from_secs(1200), timing.incident]
        }
        CheckpointClock::Native(commits) => commits,
    };
    let committed = utc(clock, commit_times);
    let [
        incident,
        ingress,
        writes,
        egress,
        recovered,
        source_closed,
        started,
        restored,
        reconciled,
    ] = utc(
        clock,
        [
            timing.incident,
            timing.ingress_fenced,
            timing.writes_fenced,
            timing.egress_fenced,
            timing.recovered_egress_fenced,
            timing.source_closed,
            timing.started,
            timing.restored,
            SystemTime::now(),
        ],
    );
    let original = source.by_system();
    assert!(original.iter().all(|(_, rows)| rows.len() == 2));
    let checkpoints: Vec<_> = committed
        .into_iter()
        .enumerate()
        .map(|(index, committed)| {
            let sequence = index + 1;
            let digests: serde_json::Map<_, _> = original
                .iter()
                .map(|(system, rows)| {
                    assert_eq!(rows[index]["sequence"], sequence);
                    (system.to_string(), rows[index]["digest"].clone())
                })
                .collect();
            json!({"sequence": sequence, "committedUtc": committed, "digests": digests})
        })
        .collect();
    let dir = tempfile::tempdir_in(lab.raw.path()).unwrap();
    let source_path = dir.path().join("source.json");
    let reconciliation_path = dir.path().join("reconciliation.json");
    let mut source_receipt = json!({
        "incidentUtc": incident, "routingEpoch": SOURCE_EPOCH, "checkpoints": checkpoints,
        "unknownDeliveries": source_deliveries["heldUnknownDeliveries"],
        "confirmedDeliveries": source_deliveries["retainedConfirmedDeliveries"]
    });
    if matches!(checkpoint_clock, CheckpointClock::Native(_)) {
        source_receipt["version"] = json!(2);
        source_receipt["sourceClosedUtc"] = json!(source_closed);
        source_receipt["checkpointCount"] = json!(checkpoints.len());
    }
    let source_bytes = serde_json::to_vec(&source_receipt).unwrap();
    let source_sha = sha256(&source_bytes);
    fs::write(&source_path, source_bytes).unwrap();
    let mut readback_hashes = serde_json::Map::new();
    for (system, rows) in candidate.by_system() {
        let body = serde_json::to_vec(&json!({
            "version": 1, "system": system, "sourceSha256": source_sha,
            "routingEpoch": RECOVERED_EPOCH, "checkpoints": rows
        }))
        .unwrap();
        let path = dir.path().join(format!("{system}-checkpoints.json"));
        readback_hashes.insert(system.to_owned(), json!(sha256(&body)));
        fs::write(&path, body).unwrap();
    }
    let approval_path = dir.path().join("checkpoint-inputs.json");
    let approval = serde_json::to_vec(&json!({
        "version": 1, "sourceSha256": source_sha,
        "routingEpoch": RECOVERED_EPOCH, "readbackSha256": readback_hashes
    }))
    .unwrap();
    let objectives = serde_json::to_vec(&json!({
        "version": 1, "scope": "same-region", "sourceSha256": source_sha, "routingEpoch": RECOVERED_EPOCH,
        "rpoLimitSeconds": FIXTURE_RPO_LIMIT_SECONDS, "rtoLimitSeconds": FIXTURE_RTO_LIMIT_SECONDS,
    }))
    .unwrap();
    let evidence = CheckpointEvidence {
        dir,
        pin: sha256(&approval),
        objectives_pin: sha256(&objectives),
    };
    fs::write(&approval_path, approval).unwrap();
    fs::write(evidence.path("objectives.json"), objectives).unwrap();
    let common = as_json(
        evidence
            .command("derive_checkpoints.py")
            .arg(&source_path)
            .output()
            .unwrap(),
    );
    fs::write(&reconciliation_path, json!({
        "previousEpoch": SOURCE_EPOCH, "routingEpoch": RECOVERED_EPOCH, "checkpoints": common["checkpoints"],
        "oldFenceUtc": {"ingress": ingress, "writes": writes, "egress": egress},
        "restoreStartedUtc": started, "restoreReadyUtc": restored, "newEgressFencedUtc": recovered,
        "reconciledUtc": reconciled,
        "heldUnknownDeliveries": suppression["heldUnknownDeliveries"],
        "retainedConfirmedDeliveries": suppression["retainedConfirmedDeliveries"]
    }).to_string()).unwrap();
    let result = evidence
        .verify()
        .arg("--pre-resume")
        .args([source_path, reconciliation_path])
        .output()
        .unwrap();
    (evidence, common, result)
}

fn resume_probe(
    lab: &Lab,
    clock: &mut Client,
    (tls, recovered_raw): (&TlsFixture, &Path),
    (routing, ingress, egress, partner): (
        &RecoveryRouting,
        &LoopbackRelay,
        &LoopbackRelay,
        &LoopbackPartner,
    ),
    prior_receipts: &[PartnerReceipt],
    (evidence, ready): (&CheckpointEvidence, &Value),
    incident: SystemTime,
) {
    let [approved] = utc(clock, [SystemTime::now()]);
    let approval = serde_json::to_vec(&json!({
        "sourceSha256": ready["sourceSha256"],
        "reconciliationSha256": ready["reconciliationSha256"],
        "checkpointInputApprovalSha256": ready["checkpointInputApprovalSha256"],
        "objectivesSha256": ready["objectivesSha256"],
        "approvedUtc": approved,
    }))
    .unwrap();
    let approval_pin = sha256(&approval);
    fs::write(evidence.path("approval.json"), approval).unwrap();
    let approvals = std::array::from_fn::<_, 2, _>(|_| {
        let cutover = as_json(evidence.check_cutover(&approval_pin, routing.epoch().unwrap()));
        assert_eq!(cutover["check"], "cutover-approval");
        assert_eq!(cutover["result"], "pass");
        assert_eq!(cutover["approvalSha256"], approval_pin);
        assert_eq!(cutover["approvedUtc"], approved);
        assert_eq!(cutover["previousEpoch"], SOURCE_EPOCH);
        assert_eq!(cutover["routingEpoch"], RECOVERED_EPOCH);
        for field in [
            "sourceVersion",
            "sourceSha256",
            "reconciliationSha256",
            "checkpointInputApprovalSha256",
            "objectivesSha256",
            "rpoSeconds",
        ] {
            assert_eq!(cutover[field], ready[field]);
        }
        cutover
    });
    let body = envelope(PROBE, PROBE, 2);
    let hash = sha256(&body);
    assert!(
        routing
            .compare_and_route(RECOVERED_EPOCH, RECOVERED_EPOCH + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(routing.epoch().unwrap(), SOURCE_EPOCH);
    tls.assert_ingress_fenced(ingress, &body);
    assert!(checkpoint_rows(&inventory(lab), "inbox", PROBE).is_empty());
    assert_eq!(
        recovered_raw
            .join(Tenant::A.role())
            .join(&hash)
            .symlink_metadata()
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    partner.assert_fenced(egress);
    assert_eq!(read_partner_journal(partner.journal()), prior_receipts);

    let barrier = Barrier::new(2);
    let compete = |receipt: &Value| {
        let previous = receipt["previousEpoch"].as_u64().unwrap();
        let next = receipt["routingEpoch"].as_u64().unwrap();
        barrier.wait();
        routing.compare_and_route(previous, next).unwrap()
    };
    let attempts = thread::scope(|scope| {
        let first = scope.spawn(|| compete(&approvals[0]));
        let second = compete(&approvals[1]);
        [first.join().unwrap(), second]
    });
    let mut winners = attempts.into_iter().flatten();
    let winner = winners.next().expect("a checked cutover must win");
    assert!(winners.next().is_none(), "approved epoch consumed twice");
    let routed = winner.at;
    assert_eq!(routing.epoch().unwrap(), RECOVERED_EPOCH);
    routing.assert_independent_intake_view(SOURCE_EPOCH, RECOVERED_EPOCH);
    let replayed = evidence.check_cutover(&approval_pin, routing.epoch().unwrap());
    assert_eq!(replayed.status.code(), Some(2));
    assert!(replayed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&replayed.stderr).contains("current routing epoch differs"));
    partner.assert_fenced(egress);

    let orders = ingress.url();
    tls.assert_status(orders, Some("invalid.header"), JSON, &body, "401");
    tls.assert_status(orders, Some("a.header"), JSON, &body, "201");
    let intake = SystemTime::now();
    assert_eq!(recovered_raw.load(Tenant::A, &hash).unwrap(), body);
    let mut resumed = lab.runtime(Tenant::A);
    apply_and_queue(&mut resumed, recovered_raw, PROBE);
    partner.assert_fenced(egress);
    assert_eq!(read_partner_journal(partner.journal()), prior_receipts);
    println!(
        "Local routing epoch {SOURCE_EPOCH} -> {RECOVERED_EPOCH}: one of two checked cutovers won; egress stayed fenced through fresh intake."
    );
    let enabled = winner.open_egress().unwrap();
    let delivery = resumed.start_delivery(PROBE).unwrap().unwrap();
    let expected = PartnerReceipt {
        delivery_id: delivery.delivery_id().to_owned(),
        sha256: sha256(delivery.payload()),
    };
    let sent = partner.send_observed(egress, &delivery);
    resumed
        .finish_delivery(delivery, Transport::Confirmed)
        .unwrap();
    let settled = SystemTime::now();
    let [commit] = native_ack_commits(lab, [PROBE]);
    let commit = commit.expect("missing fresh transport ACK");
    assert_eq!(commit.attempt_id, expected.delivery_id);
    let acked = commit.committed_at;
    assert!(sent <= acked && acked <= settled);

    let accepted = read_partner_journal(partner.journal());
    assert_eq!(
        accepted.strip_prefix(prior_receipts),
        Some(std::slice::from_ref(&expected))
    );
    let confirmed = inventory(lab);
    let [delivery]: [&Value; 1] = checkpoint_rows(&confirmed, "delivery", PROBE)
        .try_into()
        .unwrap();
    let [attempt]: [&Value; 1] = checkpoint_rows(&confirmed, "delivery_attempt", PROBE)
        .try_into()
        .unwrap();
    let [ack]: [&Value; 1] = checkpoint_rows(&confirmed, "ack", PROBE)
        .try_into()
        .unwrap();
    assert_eq!(delivery[3], "transport_confirmed");
    assert_eq!(attempt[3], expected.delivery_id);
    assert_eq!(ack[3], "transport");
    assert_eq!(ack[4], true);
    assert_dispatch(
        partner.dispatch_through(egress, &lab.socket, "a", PROBE),
        b"dispatch=not-authorized\n",
    );
    assert_eq!(read_partner_journal(partner.journal()), accepted);

    let [routed, enabled, intake, sent_utc, acked_utc] =
        utc(clock, [routed, enabled, intake, sent, acked]);
    assert!(
        approvals
            .iter()
            .all(|approval| approval["checkedUtc"].as_str().unwrap() <= routed.as_str())
    );
    let mut final_receipt: Value =
        serde_json::from_slice(&fs::read(evidence.path("reconciliation.json")).unwrap()).unwrap();
    let probe_id = logical_id(Tenant::A, PROBE);
    let resumption = json!({
        "approvedUtc": approved, "routedUtc": routed, "newEgressEnabledUtc": enabled,
        "probeDeliveryId": probe_id, "intakeSucceededUtc": intake, "deliveryAckedUtc": acked_utc,
        "emittedDeliveries": [{"deliveryId": probe_id, "sentUtc": sent_utc}],
    });
    final_receipt
        .as_object_mut()
        .unwrap()
        .extend(resumption.as_object().unwrap().clone());
    let report = as_json(evidence.verify_final("recovery.json", &final_receipt, &approval_pin));
    assert_eq!(report["result"], "pass");
    assert_eq!(report["approvalSha256"], approval_pin);
    assert_eq!(report["checkpointInputApprovalSha256"], evidence.pin);
    assert_eq!(report["objectivesSha256"], evidence.objectives_pin);
    assert_eq!(report["sourceVersion"], 2);
    assert_eq!(report["rpoSeconds"], ready["rpoSeconds"]);
    let local_rto = report["rtoSeconds"].as_f64().unwrap();
    assert!(local_rto > 0.0 && local_rto <= FIXTURE_RTO_LIMIT_SECONDS as f64);
    assert_eq!(
        Duration::from_secs_f64(local_rto),
        acked.duration_since(incident).unwrap()
    );
    println!("Local recovery drill: {local_rto:.6}s to the fresh settled HTTPS ACK.");

    final_receipt["emittedDeliveries"][0]["sentUtc"] = final_receipt["reconciledUtc"].clone();
    let early = evidence.verify_final("early-send.json", &final_receipt, &approval_pin);
    assert_eq!(early.status.code(), Some(2));
    assert!(early.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&early.stderr)
            .contains("outbound attempt outside the enabled resumption window")
    );
}

fn recovery_python(script: &str) -> Command {
    let mut run = Command::new("python3");
    run.arg("-EsB").arg(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("labs/p3/recovery")
            .join(script),
    );
    run
}

fn as_json(output: Output) -> Value {
    assert!(
        output.status.success(),
        "recovery verifier failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
