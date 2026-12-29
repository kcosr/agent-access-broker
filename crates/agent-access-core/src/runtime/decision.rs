//! A managed catalog publication replaces the runtime, including its policy
//! handle. A caller waiting in the old runtime must see later grant edits in
//! the new one. Candidate construction and writers still read their own basis.
use super::*;
use std::sync::OnceLock;

pub(super) type ManagedDecisions = Arc<OnceLock<Box<dyn Fn() -> Option<Active> + Send + Sync>>>;

/// Pin the host snapshot without cloning its runtime or introducing a host
/// dependency. The host pointer and the runtime in it have one lifetime.
pub(crate) struct Active(Arc<dyn AsRef<BrokerRuntime> + Send + Sync>);

impl std::ops::Deref for Active {
    type Target = BrokerRuntime;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().as_ref()
    }
}

impl BrokerRuntime {
    /// Bind the host's live runtime for final authorization after asynchronous
    /// lookups. Capture a weak reference to the host to avoid an ownership cycle.
    /// Managed replacements inherit this binding. File reload binds its own.
    pub fn bind_managed_decisions<S: AsRef<BrokerRuntime> + Send + Sync + 'static>(
        &self,
        current: impl Fn() -> Option<Arc<S>> + Send + Sync + 'static,
    ) {
        self.managed_decisions
            .get_or_init(|| Box::new(move || current().map(|active| Active(active))));
    }

    pub(crate) fn current_managed_runtime(&self) -> Option<Active> {
        self.managed_decisions.get()?()
            .filter(|active| active.config_generation == self.config_generation)
    }

    /// Sample both handles while the confirmation lock excludes publication.
    /// Keep the lock out of grant selection, provider work and credentials.
    pub(super) fn decision_context(
        &self,
    ) -> Result<(Option<Active>, Arc<PolicySnapshot>), ProviderError> {
        let capture = || {
            let live = self.current_managed_runtime();
            let snapshot = live.as_deref().unwrap_or(self).policy_snapshot();
            (live, snapshot)
        };
        let Some(store) = self
            .managed_store()
            .filter(|_| self.config().policy.authority == "managed")
        else {
            return Ok(capture());
        };
        store
            .with_current_policy(|| {
                let (live, snapshot) = capture();
                let versions = crate::postgresql::schema::PolicyVersions {
                    generation: snapshot.generation(),
                    catalog: live.as_deref().unwrap_or(self).import_catalog_revision(),
                };
                (versions, (live, snapshot))
            })
            .ok_or_else(|| {
                ProviderError::error(
                    ReasonCode::ManagedStoreUnavailable,
                    "managed policy confirmation is unavailable",
                )
            })
    }

    pub(super) fn decision_policy(
        &self,
        selection: Option<(&str, &str)>,
    ) -> Result<Arc<PolicySnapshot>, ProviderError> {
        let (live, snapshot) = self.decision_context()?;
        let active = live.as_deref().unwrap_or(self);
        if let Some((service, action)) = selection
            && !self.selection_current(active, service, action)
        {
            return Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                "selected imported action is no longer available",
            ));
        }
        Ok(snapshot)
    }
}

/// A completed metadata lookup cannot be reused under different authority.
/// No operation was dispatched and no account switch or replay occurred.
pub(super) fn lookup_conflict() -> ProviderError {
    ProviderError::deny(
        ReasonCode::VersionConflict,
        "authorization changed while resolving the operation's scope",
    )
    .with_result(json!({"executionState":"not_dispatched","retrySafe":true}))
}
