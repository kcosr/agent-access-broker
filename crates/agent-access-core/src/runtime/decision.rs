//! A managed catalog publication replaces the runtime, including its policy
//! handle. A caller waiting in the old runtime must see later grant edits in
//! the new one. Candidate construction and writers still read their own basis.
use super::*;
use std::sync::OnceLock;

pub(super) type ManagedDecisions = Arc<DecisionSource>;

#[derive(Default)]
pub(super) struct DecisionSource {
    current: OnceLock<Box<dyn Fn() -> Option<Active> + Send + Sync>>,
    retired: OnceLock<(Arc<PolicySnapshot>, u64)>,
}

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
            .current
            .get_or_init(|| Box::new(move || current().map(|active| Active(active))));
    }

    /// Close one configuration under the publication lock. A request that
    /// already owns that configuration must retain its final policy, including
    /// grants withdrawn on a subsequent managed replacement. Retaining just
    /// the policy avoids keeping providers, store locks or a host cycle alive.
    pub fn replace_configured_decisions(&mut self, previous: &Self) {
        previous.managed_decisions.retired.get_or_init(|| {
            (
                previous.policy_snapshot(),
                previous.import_catalog_revision(),
            )
        });
        self.managed_decisions = Default::default();
    }

    pub(crate) fn current_managed_runtime(&self) -> Option<Active> {
        self.managed_decisions.current.get()?()
            .filter(|active| active.config_generation == self.config_generation)
    }

    /// A managed publication may have detached the catalog of the admitted
    /// request before a file reload retired its whole lifecycle. Its last
    /// policy can describe a different catalog. Never project them together.
    pub(super) fn check_discovery_catalog(
        &self,
        live: Option<&Active>,
    ) -> Result<(), ProviderError> {
        if live.is_none()
            && self.managed_decisions.current.get().is_some()
            && self
                .managed_decisions
                .retired
                .get()
                .is_none_or(|(_, catalog)| *catalog != self.import_catalog_revision())
        {
            return Err(ProviderError::deny(
                ReasonCode::VersionConflict,
                "discovery catalog retired before selection",
            ));
        }
        Ok(())
    }

    /// Sample both handles while the confirmation lock excludes publication.
    /// Keep the lock out of grant selection, provider work and credentials.
    pub(super) fn decision_context(
        &self,
    ) -> Result<(Option<Active>, Arc<PolicySnapshot>), ProviderError> {
        let capture = || {
            let live = self.current_managed_runtime();
            let retired = self.managed_decisions.retired.get();
            let detached = live.is_none()
                && retired.is_none()
                && self.managed_decisions.current.get().is_some();
            let (snapshot, catalog) = if let Some(current) = &live {
                (current.policy_snapshot(), current.import_catalog_revision())
            } else if let Some((policy, catalog)) = retired {
                (policy.clone(), *catalog)
            } else {
                (self.policy_snapshot(), self.import_catalog_revision())
            };
            let versions = crate::postgresql::schema::PolicyVersions {
                generation: snapshot.generation(),
                catalog,
            };
            (versions, (live, snapshot, detached))
        };
        let (available, (live, snapshot, detached)) = if let Some(store) = self
            .managed_store()
            .filter(|_| self.config().policy.authority == "managed")
        {
            store.with_current_policy(capture)
        } else {
            (true, capture().1)
        };
        if detached {
            return Err(ProviderError::deny(
                ReasonCode::VersionConflict,
                "authorization owner retired before authorization",
            )
            .with_result(json!({"executionState":"not_dispatched","retrySafe":true})));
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
