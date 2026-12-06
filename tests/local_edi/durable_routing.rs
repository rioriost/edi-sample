use serde::{Deserialize, Serialize};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;
use tempfile::NamedTempFile;

pub(super) const STATE: &str = "state.json";
pub(super) const DIRECTORY: &str = "routing-authority";
const LOCK: &str = "lock";
const READBACK_EPOCHS: &str = "EDI_FIXTURE_ROUTE_READBACK_EPOCHS";
const READBACK_OK: &str = "Independent routing process retained intake-only epoch.";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryPhase {
    Source(u64),
    Fenced(u64),
    Intake(u64),
    Active(u64),
}

#[derive(Clone, Copy)]
pub(super) enum RecoveryLeg {
    SourceEgress,
    RecoveredIngress,
    RecoveredEgress,
}

#[derive(Clone)]
pub(super) struct RecoveryRouting(PathBuf);

pub(super) struct Routed<'a> {
    routing: &'a RecoveryRouting,
    epoch: u64,
    pub(super) at: SystemTime,
}

impl RecoveryRouting {
    pub(super) fn create(dir: &Path, epoch: u64) -> io::Result<Self> {
        DirBuilder::new().mode(0o700).create(dir)?;
        let routing = Self(dir.to_owned());
        let lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(LOCK))?;
        lock.lock()?;
        routing.publish(RecoveryPhase::Source(epoch))?;
        File::open(
            dir.parent()
                .ok_or_else(|| io::Error::other("missing authority parent"))?,
        )?
        .sync_all()?;
        Ok(routing)
    }

    pub(super) fn open(dir: &Path) -> io::Result<Self> {
        let routing = Self(dir.to_owned());
        routing.phase()?;
        Ok(routing)
    }

    fn regular(&self, name: &str, write: bool) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(write)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.0.join(name))?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other(
                "routing authority input is not a regular file",
            ));
        }
        Ok(file)
    }

    fn read_state(&self) -> io::Result<RecoveryPhase> {
        // A writer may have exited after rename but before syncing the directory.
        File::open(&self.0)?.sync_all()?;
        let mut bytes = Vec::new();
        self.regular(STATE, false)?
            .take(65)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized routing state",
            ));
        }
        serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn publish(&self, phase: RecoveryPhase) -> io::Result<()> {
        let mut temp = NamedTempFile::new_in(&self.0)?;
        temp.write_all(&serde_json::to_vec(&phase)?)?;
        temp.as_file().sync_all()?;
        temp.persist(self.0.join(STATE))
            .map_err(|error| error.error)?;
        File::open(&self.0)?.sync_all()
    }

    fn phase(&self) -> io::Result<RecoveryPhase> {
        let lock = self.regular(LOCK, false)?;
        lock.lock_shared()?;
        self.read_state()
    }

    fn update(
        &self,
        next: impl FnOnce(RecoveryPhase) -> Option<RecoveryPhase>,
    ) -> io::Result<Option<SystemTime>> {
        // Lock the stable file, not the state inode replaced by rename.
        let lock = self.regular(LOCK, true)?;
        lock.lock()?;
        let Some(phase) = next(self.read_state()?) else {
            return Ok(None);
        };
        self.publish(phase)?;
        Ok(Some(SystemTime::now()))
    }

    pub(super) fn epoch(&self) -> io::Result<u64> {
        use RecoveryPhase::*;
        Ok(match self.phase()? {
            Source(epoch) | Fenced(epoch) | Intake(epoch) | Active(epoch) => epoch,
        })
    }

    pub(super) fn fence_source(&self) -> io::Result<()> {
        if self
            .update(|phase| match phase {
                RecoveryPhase::Source(epoch) => Some(RecoveryPhase::Fenced(epoch)),
                _ => None,
            })?
            .is_some()
        {
            return Ok(());
        }
        Err(io::Error::other("expected an active source route"))
    }

    pub(super) fn compare_and_route(
        &self,
        previous: u64,
        next: u64,
    ) -> io::Result<Option<Routed<'_>>> {
        let switched_at = self.update(|phase| {
            (phase == RecoveryPhase::Fenced(previous) && next > previous)
                .then_some(RecoveryPhase::Intake(next))
        })?;
        Ok(switched_at.map(|at| Routed {
            routing: self,
            epoch: next,
            at,
        }))
    }

    pub(super) fn admits(&self, leg: RecoveryLeg) -> io::Result<bool> {
        use RecoveryLeg::*;
        use RecoveryPhase::*;
        Ok(matches!(
            (leg, self.phase()?),
            (SourceEgress, Source(_))
                | (RecoveredIngress, Intake(_) | Active(_))
                | (RecoveredEgress, Active(_))
        ))
    }

    pub(super) fn assert_independent_intake_view(&self, previous: u64, current: u64) {
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "--nocapture",
                "recovery::restore_suppression::restored_ledger_suppresses_restarts_and_exposes_late_confirmation",
            ])
            .env("EDI_PG_SOCKET", self.0.parent().unwrap())
            .env(READBACK_EPOCHS, format!("{previous}:{current}"))
            .output()
            .expect("start an independent route readback process");
        assert!(
            result.status.success()
                && String::from_utf8_lossy(&result.stdout)
                    .lines()
                    .any(|line| line == READBACK_OK),
            "durable route readback failed: {}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

impl Routed<'_> {
    pub(super) fn open_egress(self) -> io::Result<SystemTime> {
        self.routing
            .update(|phase| {
                (phase == RecoveryPhase::Intake(self.epoch))
                    .then_some(RecoveryPhase::Active(self.epoch))
            })?
            .ok_or_else(|| io::Error::other("the winning intake epoch is no longer current"))
    }
}

pub(super) fn readback_child(socket: &Path) -> bool {
    let Some(epochs) = std::env::var_os(READBACK_EPOCHS) else {
        return false;
    };
    let (previous, current) = epochs.to_str().unwrap().split_once(':').unwrap();
    let (previous, current) = (previous.parse().unwrap(), current.parse().unwrap());
    let routing = RecoveryRouting::open(&socket.join(DIRECTORY)).unwrap();
    assert_eq!(routing.epoch().unwrap(), current);
    assert!(routing.admits(RecoveryLeg::RecoveredIngress).unwrap());
    assert!(!routing.admits(RecoveryLeg::SourceEgress).unwrap());
    assert!(!routing.admits(RecoveryLeg::RecoveredEgress).unwrap());
    assert!(
        routing
            .compare_and_route(previous, current)
            .unwrap()
            .is_none()
    );
    println!("{READBACK_OK}");
    true
}
