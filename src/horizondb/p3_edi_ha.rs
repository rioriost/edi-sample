use super::{HorizonDb, valid_writer};
use crate::{BlobRawStore, Delivery, Error, Receipt, Session, Tenant, domain::parse_order};
use azure_core::Uuid;
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::OsStr,
    fs::{File, Permissions},
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    time::Duration,
};

#[cfg(test)]
mod tests;

/// Local stderr evidence for a single synthetic P3 run, never an HTTP diagnostic.
///
/// Build with `p3-edi-ha-diagnostics`, keep the P2 command arguments, and set
/// `EDI_P3_HA_RUN_ID` to the watcher plan's canonical run UUID in each process.
/// A private collector can match `edi-p3-edi-ha/v1 at_stage=... key=... sqlstate=...`
/// on stderr. A marker records a server error, not transaction state, failover,
/// or permission to resume; missing markers leave failures unclassified.
pub struct P3HaDiagnostics {
    key_prefix: String,
}

impl P3HaDiagnostics {
    pub fn from_env(writer: &str, account: &str) -> Result<Option<Self>, &'static str> {
        Self::configure(env::var_os("EDI_P3_HA_RUN_ID").as_deref(), writer, account)
    }

    /// Require diagnostic opt-in and a synthetic key for the held apply leaf.
    #[doc(hidden)]
    pub fn from_held_apply_env(
        writer: &str,
        account: &str,
        key: &str,
    ) -> Result<Self, &'static str> {
        Self::from_env(writer, account)?
            .filter(|run| run.matches_key(key))
            .ok_or("invalid P3 held apply diagnostic scope")
    }

    pub fn from_dispatch_env(writer: &str, key: &str) -> Result<Option<Self>, &'static str> {
        let value = env::var_os("EDI_P3_HA_RUN_ID");
        let diagnostics = Self::configure_scope(value.as_deref(), writer, None)?;
        if diagnostics
            .as_ref()
            .is_some_and(|run| !run.matches_key(key))
        {
            return Err("invalid P3 EDI HA dispatch key");
        }
        Ok(diagnostics)
    }

    fn configure(
        opt_in: Option<&OsStr>,
        writer: &str,
        account: &str,
    ) -> Result<Option<Self>, &'static str> {
        Self::configure_scope(opt_in, writer, Some(account))
    }

    fn configure_scope(
        opt_in: Option<&OsStr>,
        writer: &str,
        account: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        const INVALID: &str = "invalid P3 EDI HA diagnostic configuration";
        let Some(opt_in) = opt_in else {
            return Ok(None);
        };
        let run = opt_in.to_str().ok_or(INVALID)?;
        let id = Uuid::parse_str(run).map_err(|_| INVALID)?;
        if id.is_nil() || id.hyphenated().to_string() != run {
            return Err(INVALID);
        }
        let suffix = writer
            .split('.')
            .next()
            .and_then(|label| label.strip_prefix("azhdp3ediha"))
            .ok_or(INVALID)?;
        if !valid_writer(writer)
            || !writer.ends_with(".japaneast.horizondb.azure.com")
            || suffix.len() != 13
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || account.is_some_and(|name| name.strip_prefix("stp3ediha") != Some(suffix))
        {
            return Err(INVALID);
        }
        Ok(Some(Self {
            key_prefix: format!("p3ha-{}-", id.simple()),
        }))
    }

    pub fn record_dispatch(&self, key: &str, delivery: &Delivery) -> io::Result<()> {
        self.write_dispatch(
            io::stderr().lock(),
            key,
            delivery.delivery_id(),
            delivery.payload(),
        )
    }

    #[doc(hidden)]
    pub fn record_held_dispatch(&self, key: &str, delivery: &Delivery) -> io::Result<()> {
        let raw = self.seal_dispatch(
            Path::new("."),
            key,
            delivery.delivery_id(),
            delivery.payload(),
        )?;
        let mut output = io::stderr().lock();
        output.write_all(&raw)?;
        output.flush()
    }

    fn seal_dispatch(
        &self,
        work: &Path,
        key: &str,
        delivery_id: &str,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut raw = Vec::new();
        self.write_dispatch(&mut raw, key, delivery_id, payload)?;
        let mut temporary = tempfile::NamedTempFile::new_in(work)?;
        temporary.write_all(&raw)?;
        temporary
            .as_file()
            .set_permissions(Permissions::from_mode(0o400))?;
        temporary.as_file().sync_all()?;
        temporary
            .persist_noclobber(work.join("dispatch-intent.raw"))
            .map_err(|error| error.error)?;
        File::open(work)?.sync_all()?;
        Ok(raw)
    }

    fn write_dispatch(
        &self,
        mut output: impl Write,
        key: &str,
        delivery_id: &str,
        payload: &[u8],
    ) -> io::Result<()> {
        if !self.matches_key(key)
            || !Uuid::parse_str(delivery_id)
                .is_ok_and(|id| !id.is_nil() && id.hyphenated().to_string() == delivery_id)
        {
            return Err(io::Error::other("invalid P3 EDI HA dispatch evidence"));
        }
        let hash = Sha256::digest(payload);
        writeln!(
            output,
            "edi-p3-edi-ha/v1 dispatch-started key={key} delivery_id={delivery_id} sha256={hash:x}"
        )?;
        output.flush()
    }

    fn matches_key(&self, key: &str) -> bool {
        key.strip_prefix(&self.key_prefix).is_some_and(|ordinal| {
            ordinal.len() == 2
                && ordinal.as_bytes().iter().all(u8::is_ascii_digit)
                && ("01"..="32").contains(&ordinal)
        })
    }

    fn ingress_key(&self, tenant: Tenant, bytes: &[u8]) -> Option<String> {
        let order = parse_order(bytes).ok()?;
        let quantity = if tenant == Tenant::A { 2 } else { 3 };
        (self.matches_key(&order.message_key)
            && order.order_id == order.message_key
            && order.quantity == quantity
            && order.unit_price_minor == 125
            && order.currency == "JPY")
            .then_some(order.message_key)
    }

    pub fn receive_order(
        &self,
        db: &HorizonDb,
        store: &BlobRawStore,
        bytes: &[u8],
    ) -> Result<Receipt, Error> {
        let key = self.ingress_key(db.tenant, bytes);
        observe(db, key.as_deref().map(Operation::Ingress), |mut session| {
            session.receive_with_store(store, bytes)
        })
    }

    pub fn apply_order(
        &self,
        db: &HorizonDb,
        store: &BlobRawStore,
        key: &str,
        lease: Duration,
    ) -> Result<Option<bool>, Error> {
        observe(
            db,
            self.matches_key(key).then_some(Operation::Apply(key)),
            |mut session| session.claim_and_apply_with_store(store, key, lease),
        )
    }
}

#[derive(Clone, Copy)]
enum Operation<'a> {
    Ingress(&'a str),
    Apply(&'a str),
}

impl Operation<'_> {
    fn report(self, error: &postgres::Error) {
        if let Some(line) = self.line(error) {
            let _ = writeln!(io::stderr().lock(), "{line}");
        }
    }

    fn line(self, error: &postgres::Error) -> Option<String> {
        let sqlstate = match error.as_db_error()?.code().code() {
            code @ ("08006" | "08007" | "57P01") => code,
            _ => return None,
        };
        let (stage, key) = match self {
            Self::Ingress(key) => ("ingress", key),
            Self::Apply(key) => ("apply", key),
        };
        Some(format!(
            "edi-p3-edi-ha/v1 at_stage={stage} key={key} sqlstate={sqlstate}"
        ))
    }
}

fn observe<T>(
    db: &HorizonDb,
    operation: Option<Operation<'_>>,
    run: impl FnOnce(Session) -> Result<T, Error>,
) -> Result<T, Error> {
    let Some(operation) = operation else {
        return run(db.connect()?);
    };
    // Observe startup of this connection, not the subsequent authorization checks.
    let session = db.connect_observing_startup(|error| operation.report(error))?;
    let result = run(session);
    if let Err(Error::Database(error)) = &result {
        operation.report(error);
    }
    result
}
