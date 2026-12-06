use crate::{Error, Tenant, domain::MAX_ENVELOPE_BYTES};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use tempfile::NamedTempFile;

/// Content-addressed raw storage. `store` must durably create or verify the exact bytes
/// without overwriting an existing object. Implementations must isolate tenant namespaces.
pub trait RawStore {
    fn store(&self, tenant: Tenant, hash: &str, bytes: &[u8]) -> Result<(), Error>;
    fn load(&self, tenant: Tenant, hash: &str) -> Result<Vec<u8>, Error>;
}

pub(crate) fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

pub(crate) fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

impl RawStore for Path {
    fn store(&self, tenant: Tenant, hash: &str, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > MAX_ENVELOPE_BYTES || digest(bytes) != hash {
            return Err(Error::RawMismatch);
        }
        let directory = self.join(tenant.role());
        fs::create_dir_all(&directory)?;
        let mut temporary = NamedTempFile::new_in(&directory)?;
        temporary.write_all(bytes)?;
        temporary.as_file().sync_all()?;
        let path = directory.join(hash);
        match temporary.persist_noclobber(&path) {
            Ok(_) => {}
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                if self.load(tenant, hash)? != bytes {
                    return Err(Error::RawMismatch);
                }
            }
            Err(error) => return Err(error.error.into()),
        }
        File::open(directory)?.sync_all()?;
        File::open(self)?.sync_all()?;
        Ok(())
    }

    fn load(&self, tenant: Tenant, hash: &str) -> Result<Vec<u8>, Error> {
        if !valid_hash(hash) {
            return Err(Error::InvalidInput);
        }
        let mut raw = Vec::new();
        File::open(self.join(tenant.role()).join(hash))?
            .take((MAX_ENVELOPE_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_ENVELOPE_BYTES || digest(&raw) != hash {
            return Err(Error::RawMismatch);
        }
        Ok(raw)
    }
}
