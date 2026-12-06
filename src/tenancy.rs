use crate::Tenant;
use std::{env, ffi::OsStr};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TenancyMode {
    #[default]
    SharedRls,
    DatabasePerTenant,
}

impl TenancyMode {
    pub fn from_env() -> Result<Self, &'static str> {
        Self::resolve(env::var_os("EDI_TENANCY_MODE").as_deref())
    }

    fn resolve(value: Option<&OsStr>) -> Result<Self, &'static str> {
        match value {
            None => Ok(Self::SharedRls),
            Some(value) if value == "shared_rls" => Ok(Self::SharedRls),
            Some(value) if value == "database_per_tenant" => Ok(Self::DatabasePerTenant),
            Some(_) => Err("invalid EDI_TENANCY_MODE; expected shared_rls or database_per_tenant"),
        }
    }

    pub fn require_shared(self) -> Result<(), &'static str> {
        match self {
            Self::SharedRls => Ok(()),
            Self::DatabasePerTenant => {
                Err("database_per_tenant requires the standard managed HorizonDB path")
            }
        }
    }

    pub const fn database(self, tenant: Tenant) -> &'static str {
        match (self, tenant) {
            (Self::SharedRls, _) => "edi_p2",
            (Self::DatabasePerTenant, Tenant::A) => "edi_dbt_a",
            (Self::DatabasePerTenant, Tenant::B) => "edi_dbt_b",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_opt_in_selects_a_dedicated_database() {
        let resolve = |value: Option<&str>| TenancyMode::resolve(value.map(OsStr::new));
        assert_eq!(resolve(None).unwrap(), TenancyMode::SharedRls);
        assert_eq!(resolve(Some("shared_rls")).unwrap(), TenancyMode::SharedRls);
        assert_eq!(
            resolve(Some("database_per_tenant")).unwrap(),
            TenancyMode::DatabasePerTenant
        );
        for value in ["", " database_per_tenant", "dedicated_cluster"] {
            assert!(resolve(Some(value)).is_err());
        }
    }
}
