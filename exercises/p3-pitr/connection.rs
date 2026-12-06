use super::{
    DNS_TIMEOUT, PORT, SCOPE, StartupTls, TOKEN_TIMEOUT, db_config, managed_identity, read_pem,
    tls_connector_with_versions, valid_writer,
};
use crate::{Tenant, raw};
use azure_core::{Uuid, credentials::TokenCredential};
use postgres::Client;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::{net::lookup_host, runtime::Handle, time};
use tracing::subscriber::{NoSubscriber, with_default};

pub(crate) const BOOTSTRAP: &str = "id-edi-horizondb-p3-ha-pitr-bootstrap";
const CA: &str = "/etc/edi-horizondb-p3-ha-pitr/horizondb.pem";
const ROOTS: [&str; 2] = [
    "c741f70f4b2a8d88bf2e71c14122ef53ef10eba0cfa5e64cfa20f418853073e0",
    "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
];
const CONNECTION_LIMIT: Duration = Duration::from_secs(340);

pub(crate) struct Endpoint<'a> {
    pub(crate) fqdn: &'a str,
    pub(crate) ip: Ipv4Addr,
    restore: bool,
}

impl<'a> Endpoint<'a> {
    pub(crate) fn parse(fqdn: &'a str, ip: &str, restore: bool) -> Option<Self> {
        let address: Ipv4Addr = ip.parse().ok()?;
        let prefix = if restore { "azhdp3restore" } else { "azhdp3ha" };
        let suffix = fqdn.split_once('.')?.0.strip_prefix(prefix)?;
        // Keep this scope identical to the existing HA/PITR guest profile.
        (valid_writer(fqdn)
            && fqdn.ends_with(".japaneast.horizondb.azure.com")
            && suffix.len() == 13
            && suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && matches!(address.octets(), [10, 65, 0, 65..=126])
            && address.to_string() == ip)
            .then_some(Self {
                fqdn,
                ip: address,
                restore,
            })
    }

    pub(crate) fn connect(&self, identity: Uuid, read_only: bool) -> Result<Client, &'static str> {
        if self.restore && !read_only {
            return Err("target-write");
        }
        self.connect_inner(identity, read_only)
    }

    pub(crate) fn connect_promoted(
        &self,
        identity: Uuid,
        read_only: bool,
    ) -> Result<Client, &'static str> {
        self.connect_inner(identity, read_only)
    }

    fn connect_inner(&self, identity: Uuid, read_only: bool) -> Result<Client, &'static str> {
        let pem = read_pem(Path::new(CA)).map_err(|_| "lab-ca")?;
        if pem.len() > 16384 || !pinned_roots(&pem) {
            return Err("lab-ca");
        }
        let tls =
            tls_connector_with_versions(&pem, &[&rustls::version::TLS13]).map_err(|_| "lab-ca")?;
        let runtime = Handle::try_current().map_err(|_| "runtime")?;
        with_default(NoSubscriber::default(), || {
            let token = runtime.block_on(async {
                let expected = SocketAddr::from((self.ip, PORT));
                let host = format!("{}.", self.fqdn);
                let mut answers = time::timeout(DNS_TIMEOUT, lookup_host((host.as_str(), PORT)))
                    .await
                    .map_err(|_| "private-dns")?
                    .map_err(|_| "private-dns")?;
                if answers.next() != Some(expected) || answers.any(|addr| addr != expected) {
                    return Err("private-dns");
                }
                let credential = managed_identity(identity).map_err(|_| "bootstrap-identity")?;
                let token = time::timeout(TOKEN_TIMEOUT, credential.get_token(&[SCOPE], None))
                    .await
                    .map_err(|_| "bootstrap-token")?
                    .map_err(|_| "bootstrap-token")?;
                if token.token.secret().is_empty() {
                    return Err("bootstrap-token");
                }
                Ok(token)
            })?;
            let mut config = db_config(Tenant::A, self.fqdn, self.ip.into());
            let options = format!(
                "{} -c default_transaction_read_only={} -c synchronous_commit=on \
                 -c row_security=on -c timezone=UTC",
                config.get_options().ok_or("connection-options")?,
                if read_only { "on" } else { "off" },
            );
            config
                .user(BOOTSTRAP)
                .password(token.token.secret())
                .application_name("p3-pitr-fixture")
                .options(&options)
                .connect(StartupTls {
                    inner: tls,
                    deadline: time::Instant::now() + CONNECTION_LIMIT,
                    startup: Arc::new(AtomicBool::new(true)),
                })
                .map_err(|_| "bootstrap-connect")
        })
    }
}

fn pinned_roots(pem: &[u8]) -> bool {
    let mut seen = [false; 2];
    for cert in CertificateDer::pem_slice_iter(pem) {
        let Ok(cert) = cert else {
            return false;
        };
        let hash = raw::digest(cert.as_ref());
        let Some(index) = ROOTS.iter().position(|pin| *pin == hash) else {
            return false;
        };
        if std::mem::replace(&mut seen[index], true) {
            return false;
        }
    }
    seen == [true, true]
}
