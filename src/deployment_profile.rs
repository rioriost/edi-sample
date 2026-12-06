use std::{env, ffi::OsStr};

pub const DEPLOYMENT_PROFILE_ENV: &str = "EDI_DEPLOYMENT_PROFILE";
pub const DEFAULT_DEPLOYMENT_PROFILE: DeploymentProfile = DeploymentProfile::DevelopmentTest;

const INVALID: &str =
    "invalid EDI_DEPLOYMENT_PROFILE; expected exactly development-test or production-like";
const MANAGED: &str = "managed EDI requires EDI_DEPLOYMENT_PROFILE=production-like";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeploymentProfile {
    DevelopmentTest,
    ProductionLike,
}

impl DeploymentProfile {
    pub fn from_env() -> Result<Self, &'static str> {
        Self::resolve(env::var_os(DEPLOYMENT_PROFILE_ENV).as_deref())
    }

    fn resolve(value: Option<&OsStr>) -> Result<Self, &'static str> {
        match value {
            None => Ok(DEFAULT_DEPLOYMENT_PROFILE),
            Some(value) if value == Self::DevelopmentTest.id() => Ok(Self::DevelopmentTest),
            Some(value) if value == Self::ProductionLike.id() => Ok(Self::ProductionLike),
            Some(_) => Err(INVALID),
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::DevelopmentTest => "development-test",
            Self::ProductionLike => "production-like",
        }
    }

    pub fn require_production_like(self) -> Result<(), &'static str> {
        match self {
            Self::DevelopmentTest => Err(MANAGED),
            Self::ProductionLike => Ok(()),
        }
    }
}
