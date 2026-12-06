use super::{LEASE, Lab, count, envelope};
use edi_local::{Receipt, Session, Tenant};
use postgres::Client;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, thread};

#[path = "delivery_faults.rs"]
mod delivery_faults;
#[cfg(feature = "partner-https")]
#[path = "restore_suppression.rs"]
mod restore_suppression;

const RAW_ROOT_ENV: &str = "EDI_RECOVERY_RAW_ROOT";
const BEFORE_COMMIT: &str = "process-before-commit";
const AFTER_COMMIT: &str = "process-after-commit";
const WINDOW: Duration = Duration::from_secs(15);

fn child_raw_root() -> Option<PathBuf> {
    env::var_os(RAW_ROOT_ENV).map(PathBuf::from)
}

struct Worker(Child);

impl Worker {
    fn spawn(lab: &Lab, test: &str, variables: &[(&str, &str)]) -> Self {
        Self(
            Command::new(env::current_exe().unwrap())
                .args(["--ignored", "--exact", "--nocapture", test])
                .env("EDI_PG_SOCKET", &lab.socket)
                .env(RAW_ROOT_ENV, lab.raw.path())
                .envs(variables.iter().copied())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .expect("start isolated recovery worker"),
        )
    }

    fn assert_running(&mut self) {
        let status = self.0.try_wait().expect("query recovery worker");
        assert!(status.is_none(), "recovery worker exited early: {status:?}");
    }

    fn kill_and_wait(mut self) {
        self.assert_running();
        self.0.kill().expect("kill isolated recovery worker");
        let status = self.0.wait().expect("reap killed recovery worker");
        assert_eq!(status.signal(), Some(9), "worker was not killed by SIGKILL");
    }

    fn wait_success(mut self) {
        let status = wait_for("recovery worker to exit", || {
            self.0.try_wait().expect("query recovery worker")
        });
        assert!(status.success(), "recovery worker failed: {status}");
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn wait_for<T>(description: &str, mut condition: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WINDOW;
    loop {
        if let Some(value) = condition() {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn pause_until_killed() -> ! {
    loop {
        thread::park();
    }
}

#[test]
#[ignore = "requires subprocesses and the disposable PostgreSQL 17 lab"]
fn sigkill_before_and_after_business_commit_is_recoverable() {
    const TEST: &str = "recovery::sigkill_before_and_after_business_commit_is_recoverable";
    if let Some(raw) = child_raw_root() {
        let socket = PathBuf::from(env::var_os("EDI_PG_SOCKET").unwrap());
        let key = env::var("EDI_RECOVERY_APPLY_KEY").unwrap();
        let lease = match key.as_str() {
            BEFORE_COMMIT => Duration::from_secs(5),
            AFTER_COMMIT => LEASE,
            _ => panic!("unexpected recovery key"),
        };
        let mut session = Session::connect(&socket, Tenant::A).unwrap();
        let claim = session.claim(&key, lease).unwrap().unwrap();
        assert!(session.apply(&raw, &claim).unwrap());
        pause_until_killed();
    }

    let lab = Lab::new();
    let mut admin = lab.db("edi_bootstrap");
    for (key, fence) in [(BEFORE_COMMIT, 2), (AFTER_COMMIT, 1)] {
        let payload = envelope(key, key, 2);
        let mut ingress = lab.runtime(Tenant::A);
        assert_eq!(
            ingress.receive(lab.raw.path(), &payload).unwrap(),
            Receipt::Stored
        );
        if key == BEFORE_COMMIT {
            let mut locker = lab.db("edi_bootstrap");
            let mut lock = locker.transaction().unwrap();
            let locker_pid: i32 = lock
                .query_one("SELECT pg_backend_pid()", &[])
                .unwrap()
                .get(0);
            // Audit insertion follows the business and outbox writes but precedes commit.
            lock.batch_execute("LOCK TABLE edi.audit IN SHARE MODE")
                .unwrap();
            let mut worker = Worker::spawn(&lab, TEST, &[("EDI_RECOVERY_APPLY_KEY", key)]);
            let writer_pid: i32 = wait_for("writer to block on the audit insert", || {
                worker.assert_running();
                admin
                    .query_opt(
                        "SELECT l.pid FROM pg_locks l JOIN pg_stat_activity a USING (pid)
                         WHERE l.relation = 'edi.audit'::regclass AND NOT l.granted
                           AND l.mode='RowExclusiveLock' AND a.usename=$1
                           AND $2 = ANY(pg_blocking_pids(l.pid))",
                        &[&Tenant::A.role(), &locker_pid],
                    )
                    .unwrap()
                    .map(|row| row.get(0))
            });
            worker.kill_and_wait();
            lock.rollback().unwrap();
            wait_for("disconnected writer's transaction to end", || {
                admin
                    .query_opt(
                        "SELECT pid FROM pg_stat_activity WHERE pid=$1",
                        &[&writer_pid],
                    )
                    .unwrap()
                    .is_none()
                    .then_some(())
            });
            assert_eq!(inbox_state(&mut admin, key), ("leased".into(), 1));
            for table in ["orders", "effect_ledger", "outbox"] {
                assert_eq!(count(&mut admin, table, key), 0);
            }
            assert_eq!(count(&mut admin, "audit", key), 1);
        } else {
            let mut worker = Worker::spawn(&lab, TEST, &[("EDI_RECOVERY_APPLY_KEY", key)]);
            wait_for("committed inbox before terminating writer", || {
                worker.assert_running();
                (inbox_state(&mut admin, key).0 == "applied").then_some(())
            });
            worker.kill_and_wait();
        }

        let mut restarted = lab.runtime(Tenant::A);
        assert_eq!(
            restarted.receive(lab.raw.path(), &payload).unwrap(),
            Receipt::Duplicate
        );
        if key == BEFORE_COMMIT {
            let claim = wait_for("lease expiry and reclaim", || {
                restarted.claim(key, LEASE).unwrap()
            });
            assert!(restarted.apply(lab.raw.path(), &claim).unwrap());
        }
        assert!(restarted.claim(key, LEASE).unwrap().is_none());
        assert_eq!(inbox_state(&mut admin, key), ("applied".into(), fence));
        for table in ["orders", "effect_ledger", "outbox"] {
            assert_eq!(count(&mut admin, table, key), 1);
        }
        assert_eq!(count(&mut admin, "audit", key), 2);
        let event = restarted.event_to_publish(key).unwrap().unwrap();
        restarted.mark_published(&event).unwrap();
        assert!(restarted.consume(&event).unwrap());
        assert!(!restarted.consume(&event).unwrap());
        assert_eq!(count(&mut admin, "consumer_ledger", key), 1);
    }
}

fn inbox_state(admin: &mut Client, key: &str) -> (String, i64) {
    let row = admin
        .query_one(
            "SELECT state, fence FROM edi.inbox WHERE tenant_id=$1 AND message_key=$2",
            &[&Tenant::A.role(), &key],
        )
        .unwrap();
    (row.get(0), row.get(1))
}
