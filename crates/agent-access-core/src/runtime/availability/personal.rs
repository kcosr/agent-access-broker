//! Personal dependencies are determined from effective grants before any
//! material is read. A slot is observed once per request, including when
//! several services share the same connection or OAuth registration.
use super::*;
use crate::access::{CredentialState, PersonalCredential, UpstreamFact};
use crate::managed_store::{
    CredentialExpiration,
    credential_discovery::{TokenCheck, TokenResult},
};
use chrono::DateTime;

pub(super) struct PersonalCheck {
    pub fact: UpstreamFact,
    // File-backed personal credentials have no managed expiration. They
    // still use their ordinary local availability check during discovery.
    pub checked: Option<Result<(), UnavailableCredential>>,
}

impl DiscoverySelection<'_> {
    /// Same policy-only setup test as BrokerRuntime, on this exact publication.
    pub fn has_any_per_user_policy_for_service(
        &self,
        identity: &IdentityContext,
        service: &str,
    ) -> bool {
        self.policy().is_some_and(|snapshot| {
            self.runtime()
                .services
                .get(service)
                .is_some_and(|descriptor| {
                    has_per_user_setup_grant(identity, descriptor, &snapshot.grants)
                })
        })
    }

    /// The caller projection needs neither service credentials nor local
    /// per-user secret files. Keep authorized dependencies even if an action
    /// would subsequently be hidden for missing or expired credentials.
    pub async fn personal_dependencies(
        &self,
        identity: &IdentityContext,
        context: &ExecutionContext,
        selected: Option<&str>,
        now: DateTime<Utc>,
    ) -> Option<Vec<UpstreamFact>> {
        let snapshot = self.policy()?;
        if !Self::allows_api_services(identity) || !identity.authenticated {
            return Some(Vec::new());
        }
        let runtime = self.runtime();
        let token = parsed_agent_invoke_token_caveats(identity).ok()?;
        let descriptors =
            runtime.visible_service_descriptors_for_service(identity, context, snapshot, selected);
        let services = runtime.selected_personal_services(
            identity,
            context,
            snapshot,
            token.as_ref(),
            &descriptors,
        );
        Some(
            runtime
                .personal_checks(identity, &services, false, now)
                .await
                .into_values()
                .map(|check| check.fact)
                .collect(),
        )
    }
}

impl BrokerRuntime {
    /// The portal has already selected services using the management setup
    /// rules. Never borrow an invocation's request view for an owner read.
    pub async fn owner_personal_dependencies(
        &self,
        identity: &IdentityContext,
        services: &[String],
        now: DateTime<Utc>,
    ) -> Vec<UpstreamFact> {
        if !identity.authenticated {
            return Vec::new();
        }
        self.personal_checks(identity, services, true, now)
            .await
            .into_values()
            .map(|check| check.fact)
            .collect()
    }

    /// Run the same winning-mode, resource and lookup decisions as service
    /// availability. Looking for *any* per-user grant would disclose a
    /// shadowed credential. A scoped grant must cover a permitted region.
    pub(super) fn selected_personal_services(
        &self,
        identity: &IdentityContext,
        context: &ExecutionContext,
        snapshot: &PolicySnapshot,
        token: Option<&ParsedAgentInvokeTokenCaveats<'_>>,
        descriptors: &[SelectedService<'_>],
    ) -> Vec<String> {
        if !identity.authenticated {
            return Vec::new();
        }
        descriptors
            .iter()
            .filter(|selected| {
                let service = selected.name();
                if !selected.is_invoke()
                    || !self.effective_credentials.per_user.contains_key(service)
                {
                    return false;
                }
                selected.actions.iter().any(|action| {
                    if !selected.descriptor.credentials.execution_required
                        && !action.lookup.credential_required()
                    {
                        return false;
                    }
                    let name = &action.action;
                    let personal_lookup = if action.lookup.before_policy() {
                        match self.plan_pre_scope_lookup(snapshot, identity, context, service, name)
                        {
                            PreScopeLookupPlan::UsePerUserCredential => true,
                            PreScopeLookupPlan::NoCandidateGrant => return false,
                            PreScopeLookupPlan::UseSharedLookupCredential => false,
                        }
                    } else {
                        false
                    };
                    // A personal pre-scope lookup is needed for either
                    // winning execution mode, but only in an eligible region.
                    let needs_personal = |mode: &str| personal_lookup || mode == "per_user";
                    if self.action_containment_scope(service, name).is_some() {
                        return self.containment_has_access(
                            snapshot,
                            identity,
                            context,
                            service,
                            name,
                            token,
                            needs_personal,
                        );
                    }
                    if action.resource_scope.is_none() {
                        return self
                            .scope_free_action_modes(snapshot, identity, context, service, name)
                            .iter()
                            .any(|mode| needs_personal(mode));
                    }
                    if action.supplemental_to.is_some() {
                        return self
                            .compound_resource_clauses(
                                snapshot,
                                identity,
                                context,
                                service,
                                name,
                                token,
                                needs_personal,
                            )
                            .is_ok_and(|regions| !regions.is_empty());
                    }
                    !self
                        .effective_resource_clauses_for_modes(
                            snapshot,
                            identity,
                            context,
                            service,
                            name,
                            token,
                            needs_personal,
                        )
                        .is_empty()
                })
            })
            .map(|service| service.name().to_owned())
            .collect()
    }

    pub(super) async fn personal_checks(
        &self,
        identity: &IdentityContext,
        services: &[String],
        owner_view: bool,
        now: DateTime<Utc>,
    ) -> BTreeMap<String, PersonalCheck> {
        let mut facts = BTreeMap::new();
        let mut token_services = BTreeMap::<&str, Vec<&str>>::new();
        let mut oauth = BTreeMap::new();
        for service in services {
            match self.personal_selection(service, identity) {
                Some((connection, crate::Selection::Token(_))) => {
                    token_services
                        .entry(connection.id)
                        .or_default()
                        .push(service);
                }
                Some((_, crate::Selection::OAuth(config))) => {
                    oauth.insert(service.clone(), config.binding());
                }
                None if !owner_view => {
                    let fact = self.personal_fact(
                        service,
                        format!("local:{service}"),
                        PersonalCredential::from_deadline(
                            CredentialState::Unknown,
                            None,
                            false,
                            now,
                        ),
                    );
                    facts.insert(
                        service.clone(),
                        PersonalCheck {
                            fact,
                            checked: None,
                        },
                    );
                }
                _ => {}
            }
        }
        if !token_services.is_empty() {
            self.inspect_tokens(identity, token_services, owner_view, now, &mut facts)
                .await;
        }
        if !oauth.is_empty() {
            let mut inspections = match &self.oauth {
                Some(manager) => {
                    manager
                        .inspect_credentials(
                            &identity.principal,
                            &oauth,
                            owner_view,
                            |service| self.snapshot_registration(service, identity),
                            now,
                        )
                        .await
                }
                None => BTreeMap::new(),
            };
            for (service, binding) in oauth {
                let inspection = inspections.remove(&service);
                if owner_view
                    && inspection
                        .as_ref()
                        .is_some_and(|i| i.login_required && i.setup_required)
                {
                    continue;
                }
                let key = format!("oauth:{}", binding.registration);
                let (fact, checked) = if let Some(inspected) = inspection {
                    let result = inspected
                        .availability
                        .map_err(UnavailableCredential::from_oauth);
                    let state = state(&result, inspected.setup_required);
                    let mut fact =
                        self.personal_fact(&service, key, PersonalCredential::oauth(state));
                    fact.generation = inspected.generation;
                    fact.reconnect = inspected.reconnect;
                    (fact, result)
                } else {
                    (
                        self.personal_fact(
                            &service,
                            key,
                            PersonalCredential::oauth(CredentialState::Unknown),
                        ),
                        Err(UnavailableCredential::missing()),
                    )
                };
                facts.insert(
                    service,
                    PersonalCheck {
                        fact,
                        checked: Some(checked),
                    },
                );
            }
        }
        facts
    }

    fn personal_fact(
        &self,
        service: &str,
        key: String,
        credential: PersonalCredential,
    ) -> UpstreamFact {
        UpstreamFact {
            key,
            service: service.into(),
            label: self.services.get(service).map_or_else(
                || service.to_owned(),
                |descriptor| descriptor.display_name.clone(),
            ),
            credential,
            generation: String::new(),
            reconnect: false,
            invalid: false,
            owner_href: None,
        }
    }

    async fn inspect_tokens(
        &self,
        identity: &IdentityContext,
        consumers: BTreeMap<&str, Vec<&str>>,
        owner_view: bool,
        now: DateTime<Utc>,
        facts: &mut BTreeMap<String, PersonalCheck>,
    ) {
        let resources = self
            .managed_store
            .as_ref()
            .zip(self.credential_key_ring.as_ref());
        let mut results = BTreeMap::new();
        let mut pending = BTreeMap::new();
        let mut failure = UnavailableCredential::missing();
        if let Some((store, ring)) = resources {
            for (&connection, services) in &consumers {
                // The connection and the principal kind uniquely determine
                // the profile list. Imported contracts are per connection.
                let Some((&service, aliases)) = services.split_first() else {
                    continue;
                };
                let Some((_, crate::Selection::Token(profiles))) =
                    self.personal_selection(service, identity)
                else {
                    continue;
                };
                let requirement = match self.imported_connection_requirement(connection) {
                    Ok(requirement) => requirement,
                    Err(error) => {
                        results.insert(connection.to_owned(), Err(error));
                        continue;
                    }
                };
                let check = TokenCheck {
                    profiles,
                    requirement,
                };
                if !owner_view
                    && aliases
                        .iter()
                        .all(|alias| self.snapshot_registration(alias, identity))
                    && let Some(inspected) = self
                        .select_request_credential(service, identity, async {
                            store.snapshot_discovery_token(
                                ring,
                                &identity.principal,
                                connection,
                                &check,
                                now,
                            )
                        })
                        .await
                {
                    results.insert(connection.to_owned(), inspected);
                } else {
                    pending.insert(connection.to_owned(), check);
                }
            }
            if !pending.is_empty() {
                match store
                    .inspect_discovery_tokens(ring, &identity.principal, &pending, now)
                    .await
                {
                    Ok(live) => results.extend(live),
                    Err(error) => failure = UnavailableCredential::from_store(error),
                }
            }
        }
        for (connection, services) in consumers {
            let observed = TokenObservation::new(results.remove(connection), &failure, now);
            for service in services {
                let mut fact = self.personal_fact(
                    service,
                    format!("token:{connection}"),
                    observed.credential.clone(),
                );
                fact.generation = observed.generation.clone();
                fact.invalid = observed.invalid;
                facts.insert(
                    service.to_owned(),
                    PersonalCheck {
                        fact,
                        checked: Some(observed.checked.clone()),
                    },
                );
            }
        }
    }
}

struct TokenObservation {
    credential: PersonalCredential,
    generation: String,
    invalid: bool,
    checked: Result<(), UnavailableCredential>,
}

impl TokenObservation {
    fn new(
        result: Option<TokenResult>,
        failure: &UnavailableCredential,
        now: DateTime<Utc>,
    ) -> Self {
        let mut generation = String::new();
        let mut expiration = Some(CredentialExpiration::Unknown);
        let mut missing = false;
        let checked = match result {
            Some(Ok(inspected)) => {
                missing = inspected.generation.is_none();
                generation = inspected.generation.unwrap_or_default();
                expiration = inspected.expiration;
                inspected
                    .availability
                    .map_err(UnavailableCredential::from_store)
            }
            Some(Err(error)) => {
                missing = matches!(error, ManagedStoreError::CredentialNotFound);
                Err(UnavailableCredential::from_store(error))
            }
            None => Err(failure.clone()),
        };
        let status = if generation.is_empty() && !missing {
            CredentialState::Unknown
        } else {
            state(&checked, missing)
        };
        let credential = PersonalCredential::from_deadline(
            status,
            expiration.and_then(CredentialExpiration::deadline),
            expiration == Some(CredentialExpiration::Never),
            now,
        );
        Self {
            credential,
            generation,
            invalid: expiration.is_none(),
            checked,
        }
    }
}

fn state(result: &Result<(), UnavailableCredential>, missing: bool) -> CredentialState {
    match result {
        _ if missing => CredentialState::SetupRequired,
        Ok(()) => CredentialState::Available,
        Err(unavailable) if unavailable.unknown => CredentialState::Unknown,
        Err(_) => CredentialState::Unavailable,
    }
}
