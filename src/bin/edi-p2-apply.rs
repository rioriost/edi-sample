#[cfg(feature = "p3-edi-ha-diagnostics")]
use edi_local::P3HaDiagnostics;
use edi_local::{
    BlobRawStore, DeploymentProfile, HorizonDb, TenancyMode, Tenant, domain::valid_key,
};
use std::{env, path::Path, process::ExitCode, time::Duration};

#[cfg(feature = "p3-edi-ha-diagnostics")]
#[path = "edi_p2_apply/held_credentials.rs"]
mod held_credentials;

const LEASE: Duration = Duration::from_secs(30);
const USAGE: &str = "usage: edi-p2-apply {a|b} WRITER_FQDN DB_CA_PEM DB_UAMI_CLIENT_ID BLOB_ACCOUNT BLOB_UAMI_CLIENT_ID MESSAGE_KEY";

async fn run() -> Result<&'static str, String> {
    DeploymentProfile::from_env()?.require_production_like()?;
    let mode = TenancyMode::from_env()?;
    let args: Vec<_> = env::args_os().skip(1).collect();
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    if args
        .first()
        .is_some_and(|arg| arg == "--p3-held-credentials-stdin")
    {
        mode.require_shared()?;
        return run_held(&args[1..]).await;
    }

    let [tenant, writer, ca, db_id, account, blob_id, key] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let tenant = match tenant.to_str() {
        Some("a") => Tenant::A,
        Some("b") => Tenant::B,
        _ => return Err(USAGE.into()),
    };
    let key = key
        .to_str()
        .filter(|key| valid_key(key))
        .ok_or("invalid message key")?
        .to_owned();
    let writer = writer.to_str().ok_or(USAGE)?;
    let db = HorizonDb::new_for_mode(
        mode,
        tenant,
        writer,
        db_id.to_str().ok_or(USAGE)?,
        Path::new(ca),
    )
    .map_err(|_| "invalid P2 HorizonDB configuration")?;
    let account = account.to_str().ok_or(USAGE)?;
    let store = BlobRawStore::new(tenant, account, blob_id.to_str().ok_or(USAGE)?)
        .map_err(|_| "invalid P2 Blob configuration")?;
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    let diagnostics = P3HaDiagnostics::from_env(writer, account)?;
    #[cfg(feature = "p3-edi-ha-diagnostics")]
    if diagnostics.is_some() {
        mode.require_shared()?;
    }

    tokio::task::spawn_blocking(move || {
        apply(
            db,
            store,
            &key,
            #[cfg(feature = "p3-edi-ha-diagnostics")]
            diagnostics,
        )
    })
    .await
    .map_err(|_| "background apply failed")?
    .map_err(|error| error.to_string())
}

fn apply(
    db: HorizonDb,
    store: BlobRawStore,
    key: &str,
    #[cfg(feature = "p3-edi-ha-diagnostics")] diagnostics: Option<P3HaDiagnostics>,
) -> Result<&'static str, edi_local::Error> {
    let apply = || db.connect()?.claim_and_apply_with_store(&store, key, LEASE);
    let outcome = {
        #[cfg(feature = "p3-edi-ha-diagnostics")]
        if let Some(diagnostics) = diagnostics {
            diagnostics.apply_order(&db, &store, key, LEASE)
        } else {
            apply()
        }
        #[cfg(not(feature = "p3-edi-ha-diagnostics"))]
        apply()
    }?;
    Ok(match outcome {
        None => "apply=not-claimed",
        Some(true) => "apply=applied",
        Some(false) => "apply=rejected",
    })
}

#[cfg(feature = "p3-edi-ha-diagnostics")]
async fn run_held(args: &[std::ffi::OsString]) -> Result<&'static str, String> {
    use azure_core::Uuid;
    use held_credentials::{DEADLINE, HeldCredentials};

    const INVALID: &str = "invalid P3 held apply configuration";
    let [
        tenant,
        writer,
        db_ip,
        ca,
        db_id,
        account,
        raw_reader_id,
        key,
    ] = args
    else {
        return Err(INVALID.into());
    };
    let writer = writer.to_str().ok_or(INVALID)?.to_owned();
    let db_ip = db_ip
        .to_str()
        .ok_or(INVALID)?
        .parse()
        .map_err(|_| INVALID)?;
    let account = account.to_str().ok_or(INVALID)?.to_owned();
    let key = key.to_str().ok_or(INVALID)?.to_owned();
    let ca = std::path::PathBuf::from(ca);
    let canonical_id = |id: &std::ffi::OsString| {
        id.to_str()
            .and_then(|id| {
                Uuid::parse_str(id)
                    .ok()
                    .filter(|uuid| uuid.to_string() == id)
            })
            .is_some_and(|id| !id.is_nil())
    };
    if tenant != "a"
        || !ca.is_absolute()
        || !canonical_id(db_id)
        || !canonical_id(raw_reader_id)
        || db_id == raw_reader_id
    {
        return Err(INVALID.into());
    }
    let diagnostics = P3HaDiagnostics::from_held_apply_env(&writer, &account, &key)?;

    // Nothing in the credential-bearing branch is allowed to print panic details.
    std::panic::set_hook(Box::new(|_| {}));
    let HeldCredentials {
        budget,
        db,
        raw_reader,
    } = HeldCredentials::from_stdin()?;
    let worker = tokio::task::spawn_blocking(move || {
        budget.check()?;
        let db = HorizonDb::with_held_token_credential(&writer, db_ip, db, &ca)
            .map_err(|_| "invalid P3 held HorizonDB configuration")?;
        let store = BlobRawStore::with_token_credential(Tenant::A, &account, raw_reader)
            .map_err(|_| "invalid P2 Blob configuration")?;
        budget.check()?;
        apply(db, store, &key, Some(diagnostics)).map_err(|error| match error {
            edi_local::Error::HorizonDbCredential => "P3 held HorizonDB credential rejected".into(),
            _ => error.to_string(),
        })
    });
    tokio::select! {
        biased;
        _ = budget.wait_closed() => {
            // Dropping a Tokio blocking task does not stop it. The parent still
            // needs to fence/reap this process and reconcile any uncertain write.
            eprintln!("edi-p2-apply: {DEADLINE}");
            std::process::exit(1);
        }
        outcome = worker => {
            budget.check()?;
            outcome.map_err(|_| "background apply failed")?
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(outcome) => {
            println!("{outcome}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("edi-p2-apply: {error}");
            ExitCode::FAILURE
        }
    }
}
