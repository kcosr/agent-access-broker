//! Deployment agreement is independent of process ownership. A process may
//! claim an approved deployment, but startup never creates or changes it.
//! Mutations run inside the caller's exclusive, ordered transaction.

mod build;
mod encoding;
mod settings;
mod storage;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::driver::DriverError;
pub use build::BuildIdentity;
pub use settings::RuntimeInputs;
pub(crate) use storage::bootstrap;

pub(crate) const DDL: &str = include_str!("deployment/schema.sql");

#[derive(Clone, Debug, thiserror::Error)]
pub enum DeploymentError {
    #[error("cannot read or update deployment approval")]
    Driver(#[from] DriverError),
    #[error("incomplete or invalid deployment approval, settings or build")]
    Invalid,
    #[error("deployment approval or ownership changed")]
    Mismatch,
}

/// Validated inputs for this process, or the exact target measured by a
/// separately staged release. Never populate this from the database row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDeployment {
    pub deployment_id: Uuid,
    pub configuration_revision: i64,
    pub key_set_revision: i64,
    pub settings_digest: [u8; 32],
    pub build: BuildIdentity,
}

#[cfg(any(test, feature = "test-support"))]
impl LocalDeployment {
    pub fn fixture() -> Self {
        Self {
            deployment_id: Uuid::new_v4(),
            configuration_revision: 1,
            key_set_revision: 1,
            settings_digest: [1; 32],
            build: BuildIdentity::fixture(1),
        }
    }
}

/// A pending revision has already superseded its predecessor. Only the
/// target can claim it and finish reconciliation before publishing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentApproval {
    pub deployment_id: Uuid,
    pub configuration_revision: i64,
    pub key_set_revision: i64,
    pub settings_digest: [u8; 32],
    pub admission_revision: i64,
    pub allowed_builds: Vec<BuildIdentity>,
    pub pending: bool,
}

/// Explicit operator approval of a bidirectionally qualified patch. The
/// predecessor and the target are captured before the reload is signalled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseApproval {
    pub expected: DeploymentApproval,
    pub candidate: LocalDeployment,
    pub action: ReleaseAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseAction {
    AdmitBidirectionalPatchV1,
    RetireOtherBuild,
}

impl DeploymentApproval {
    pub fn initial(local: &LocalDeployment) -> Result<Self, DeploymentError> {
        let state = Self {
            deployment_id: local.deployment_id,
            configuration_revision: local.configuration_revision,
            key_set_revision: local.key_set_revision,
            settings_digest: local.settings_digest,
            admission_revision: 1,
            allowed_builds: vec![local.build.clone()],
            pending: false,
        };
        state.validate()?;
        Ok(state)
    }

    fn validate(&self) -> Result<(), DeploymentError> {
        if self.deployment_id.is_nil()
            || self.configuration_revision < 1
            || self.key_set_revision < 1
            || self.admission_revision < 1
            || self.settings_digest == [0; 32]
            || !matches!(self.allowed_builds.len(), 1 | 2)
            || (self.pending && self.allowed_builds.len() != 1)
            || !self.allowed_builds.is_sorted_by(|a, b| a < b)
            || !self.allowed_builds.iter().all(BuildIdentity::is_valid)
        {
            return Err(DeploymentError::Invalid);
        }
        Ok(())
    }

    fn same_settings(&self, local: &LocalDeployment) -> bool {
        self.deployment_id == local.deployment_id
            && self.configuration_revision == local.configuration_revision
            && self.key_set_revision == local.key_set_revision
            && self.settings_digest == local.settings_digest
    }

    pub fn admits(&self, local: &LocalDeployment) -> bool {
        self.validate().is_ok()
            && self.same_settings(local)
            && self.allowed_builds.contains(&local.build)
    }

    /// Called only for an authorized configuration change. Keep the
    /// currently admitted build and freeze shared settings while mixed.
    fn revised(&self, target: &LocalDeployment, pending: bool) -> Result<Self, DeploymentError> {
        self.validate()?;
        if self.pending
            || self.allowed_builds.as_slice() != std::slice::from_ref(&target.build)
            || self.deployment_id != target.deployment_id
            || self.configuration_revision.checked_add(1) != Some(target.configuration_revision)
            || target.key_set_revision < self.key_set_revision
        {
            return Err(DeploymentError::Mismatch);
        }
        let mut next = Self::initial(target)?;
        next.admission_revision = self.admission_revision;
        next.pending = pending;
        Ok(next)
    }
}

impl ReleaseApproval {
    /// Compute the only possible target of this request. No version ranges
    /// or inferred compatibility, and no change to the running owner's rights.
    pub fn target(&self, running: &LocalDeployment) -> Result<DeploymentApproval, DeploymentError> {
        let mut next = self.expected.clone();
        if !next.admits(running) || next.pending || !next.same_settings(&self.candidate) {
            return Err(DeploymentError::Mismatch);
        }
        let candidate = &self.candidate.build;
        match self.action {
            ReleaseAction::AdmitBidirectionalPatchV1
                if next.allowed_builds.len() == 1 && candidate != &running.build =>
            {
                next.allowed_builds.push(candidate.clone());
                next.allowed_builds.sort();
            }
            ReleaseAction::RetireOtherBuild
                if next.allowed_builds.len() == 2 && candidate == &running.build =>
            {
                next.allowed_builds.retain(|build| build == candidate);
            }
            _ => return Err(DeploymentError::Mismatch),
        }
        next.admission_revision = next
            .admission_revision
            .checked_add(1)
            .ok_or(DeploymentError::Invalid)?;
        next.validate()?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests;
