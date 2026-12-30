//! Execution fences outlive the catalog that first admitted a request.
//! Reuse a fence only for the exact same execution. Never reactivate one.
use super::*;
use crate::imports::ImportedCredentialPurpose::{Execution, Transport};

pub(in crate::runtime) type ActionFences = BTreeMap<String, BTreeMap<String, Arc<AtomicBool>>>;

impl ImportedServiceRecord {
    pub(crate) fn same_service_execution(&self, next: &Self) -> bool {
        next.version >= self.version
            && self.version >= next.execution_version
            && self.status == next.status
            && self.same_execution_contract(&next.definition, next.accepted_metadata.as_ref())
            && self.gateway_routes == next.gateway_routes
            && [Execution, Transport]
                .into_iter()
                .all(|purpose| self.slot_versions.get(&purpose) == next.slot_versions.get(&purpose))
    }
}

impl BrokerRuntime {
    pub(super) fn prepare_action_fences(&self, previous: Option<&Self>) -> ActionFences {
        self.imported_catalog
            .services
            .iter()
            .map(|record| {
                let record: &ImportedServiceRecord = record;
                let service = &record.definition.service;
                let old = previous.filter(|old| {
                    old.import_dispatch
                        .get(service)
                        .is_some_and(|prior| Arc::ptr_eq(prior, &self.import_dispatch[service]))
                });
                let prior = old.and_then(|old| old.imported_catalog.service(service));
                // A shared record still has exactly the same enabled actions.
                // Never carry retired flags forward.
                if prior.is_some_and(|prior| std::ptr::eq(prior, record))
                    && let Some(flags) = old.and_then(|old| old.import_actions.get(service))
                    && flags.values().all(|flag| flag.load(Ordering::Acquire))
                {
                    return (service.clone(), flags.clone());
                }
                let prior: BTreeMap<_, _> = prior
                    .into_iter()
                    .flat_map(|record| &record.actions)
                    .map(|entry| (&entry.definition.action, entry))
                    .collect();
                let mut actions = BTreeMap::new();
                if record.status == ImportedServiceStatus::Enabled
                    && self.imported_executable_available(service)
                {
                    for entry in record
                        .actions
                        .iter()
                        .filter(|e| e.status == ImportedActionStatus::Enabled)
                    {
                        let action = &entry.definition.action;
                        let flag = old
                            .filter(|_| {
                                prior.get(action).is_some_and(|previous| *previous == entry)
                            })
                            .and_then(|old| old.import_actions.get(service)?.get(action))
                            .filter(|flag| flag.load(Ordering::Acquire))
                            .cloned()
                            .unwrap_or_else(|| Arc::new(AtomicBool::new(true)));
                        actions.insert(action.clone(), flag);
                    }
                }
                (service.clone(), actions)
            })
            .collect()
    }

    /// Only a selection live in the original catalog has a flag to retire.
    /// An action already unavailable at intake follows ordinary admission and
    /// denial, including the usual rate charge.
    pub fn queued_action_check(
        &self,
        service: &str,
        action: &str,
    ) -> impl Fn() -> Result<(), ProviderError> + Send + Sync + use<> {
        let selected = self
            .import_actions
            .get(service)
            .and_then(|actions| actions.get(action))
            .cloned();
        // The prepared command map already identifies executable command
        // imports. HTTP admissions need no catalog scan or endpoint parse.
        let command_enforced = selected.is_some()
            && self.command_providers.contains_key(service)
            && self.command_enforced(service, action);
        move || {
            if selected
                .as_ref()
                .is_some_and(|flag| !flag.load(Ordering::Acquire))
            {
                return Err(crate::runtime::decision::denied_action(command_enforced));
            }
            Ok(())
        }
    }

    /// The projection of this runtime already has validated executables.
    /// Only enabled actions on those executables have a fence. Use it when
    /// building the catalog and its diagnostics so each action doesn't parse
    /// the whole destination allowlist again. Dispatch also checks the service.
    pub(in crate::runtime) fn compiled_action_current(&self, service: &str, action: &str) -> bool {
        self.import_actions.get(service).is_none_or(|actions| {
            actions
                .get(action)
                .is_some_and(|flag| flag.load(Ordering::Acquire))
        })
    }

    /// A prepared action may use the replacement only if it retains the
    /// original execution fence. Never adopt a newly enabled action.
    pub fn selection_current(&self, current: &Self, service: &str, action: &str) -> bool {
        match (
            self.import_actions.get(service),
            current.import_actions.get(service),
        ) {
            (None, None) => true,
            (Some(old), Some(new)) => old
                .get(action)
                .zip(new.get(action))
                .is_some_and(|(a, b)| Arc::ptr_eq(a, b) && a.load(Ordering::Acquire)),
            _ => false,
        }
    }

    /// Share the immutable defaults with the scheduler to resolve a rate
    /// against the same publication as the eventual admission and charge.
    pub fn shared_invocation_limits(&self) -> Arc<crate::ConfiguredInvocationLimits> {
        self.invocation_limits.clone()
    }
}
