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
    #[error("{0}")]
    Revision(RevisionMismatch),
}

/// Only revision numbers and a comparison result can reach the reload log.
#[derive(Clone, Copy, Debug)]
pub struct RevisionMismatch {
    candidate: i64,
    approved: i64,
    required: i64,
    same_settings: bool,
}

impl std::fmt::Display for RevisionMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            candidate,
            approved,
            required,
            same_settings,
        } = *self;
        let comparison = if same_settings {
            "match"
        } else {
            "differ from"
        };
        write!(
            f,
            "Measured shared settings {comparison} approved revision {approved}. "
        )?;
        if candidate < approved {
            write!(
                f,
                "Candidate revision {candidate} is stale. Start from the approved files. "
            )?;
        } else if candidate > required {
            write!(
                f,
                "Candidate revision {candidate} skips revision {required}. "
            )?;
        } else {
            write!(f, "The candidate also uses revision {candidate}. ")?;
        }
        if same_settings {
            write!(
                f,
                "Keep configuration_revision at {approved} for local-only edits. "
            )?;
        }
        write!(
            f,
            "For an intended shared change based on the approved settings, set configuration_revision to {required} and verify again."
        )
    }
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

    /// Check a proposed advance against this approval alone. A running
    /// owner must still check its own eligibility and repeat admission.
    pub fn check_reload_change(&self, target: &LocalDeployment) -> Result<(), DeploymentError> {
        self.revised(target, false).map(drop)
    }

    /// Keep the admitted build and freeze shared settings while mixed.
    fn revised(&self, target: &LocalDeployment, pending: bool) -> Result<Self, DeploymentError> {
        self.validate()?;
        if self.pending
            || self.allowed_builds.as_slice() != std::slice::from_ref(&target.build)
            || self.deployment_id != target.deployment_id
            || target.key_set_revision < self.key_set_revision
        {
            return Err(DeploymentError::Mismatch);
        }
        let mut next = Self::initial(target)?;
        let required = self
            .configuration_revision
            .checked_add(1)
            .ok_or(DeploymentError::Mismatch)?;
        if target.configuration_revision != required {
            return Err(DeploymentError::Revision(RevisionMismatch {
                candidate: target.configuration_revision,
                approved: self.configuration_revision,
                required,
                same_settings: self.key_set_revision == target.key_set_revision
                    && self.settings_digest == target.settings_digest,
            }));
        }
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
