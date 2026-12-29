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
        let (available, (live, snapshot)) = if let Some(store) = self
            .managed_store()
            .filter(|_| self.config().policy.authority == "managed")
        {
            store.with_current_policy(|| {
                let (live, snapshot) = capture();
                let versions = crate::postgresql::schema::PolicyVersions {
                    generation: snapshot.generation(),
                    catalog: live.as_deref().unwrap_or(self).import_catalog_revision(),
                };
                (versions, (live, snapshot))
            })
        } else {
            (true, capture())
        };
        // Standalone runtimes have no host. A previously bound runtime,
        // however, can retain a detached policy after a catalog edit.
        // Never fall back to it after a file reload or host retirement.
        if self.managed_decisions.get().is_some() && live.is_none() {
            return Err(ProviderError::deny(
                ReasonCode::VersionConflict,
                "configuration changed before authorization",
            ));
        }
        if !available {
            return Err(ProviderError::error(
                ReasonCode::ManagedStoreUnavailable,
                "managed policy confirmation is unavailable",
            ));
        }
        Ok((live, snapshot))
    }

    pub(super) fn decision_policy(
        &self,
        selection: Option<(&str, &str)>,
    ) -> Result<Arc<PolicySnapshot>, ProviderError> {
        let (live, snapshot) = self.decision_context()?;
        let active = live.as_deref().unwrap_or(self);
        // The pinned descriptor and its types remain valid only for the
        // same action. Native types are fixed by config. Each imported
        // type has one owner and its declarations are part of that
        // service's execution fence. Grant and resource data come from
        // the active policy, including after an unrelated catalog swap.
        if let Some((service, action)) = selection
            && self
                .import_actions
                .get(service)
                .is_some_and(|actions| actions.contains_key(action))
            && !self.selection_current(active, service, action)
        {
            return Err(denied_action(self.command_enforced(service, action)));
        }
        Ok(snapshot)
    }
}

/// A retired selection must not reveal more than an ordinary denial.
pub(super) fn denied_action(command_enforced: bool) -> ProviderError {
    ProviderError::deny(
        ReasonCode::ServiceActionDenied,
        if command_enforced {
            "policy denied command action"
        } else {
            "policy denied service action for resolved scopes"
        },
    )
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
