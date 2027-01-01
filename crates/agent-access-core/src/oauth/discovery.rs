//! Local OAuth inspection for a set of already authorized service bindings.
//! Read a registration once, but check each profile's consent/target separately.
use super::*;

pub(crate) struct Inspection {
    pub generation: String,
    pub setup_required: bool,
    pub reconnect: bool,
    pub login_required: bool,
    pub availability: Result<(), OAuthError>,
}

impl OAuthManager {
    pub(crate) async fn inspect_credentials(
        &self,
        owner: &str,
        bindings: &BTreeMap<String, OAuthBinding>,
        owner_view: bool,
        snapshot_eligible: impl Fn(&str) -> bool,
        as_of: chrono::DateTime<Utc>,
    ) -> BTreeMap<String, Inspection> {
        let mut slots = BTreeMap::new();
        let mut live = BTreeMap::new();
        let mut results = BTreeMap::new();
        let store = &self.inner.store;
        // A command must not borrow a co-consumer's snapshot eligibility.
        let require_live: BTreeSet<_> = bindings
            .iter()
            .filter(|(service, _)| owner_view || !snapshot_eligible(service))
            .map(|(_, binding)| &binding.registration)
            .collect();
        for (service, binding) in bindings {
            let id = &binding.registration;
            let registration = match self.active().and_then(|()| self.profile(binding)) {
                Ok((registration, _)) => registration,
                Err(error) => {
                    results.insert(
                        service.clone(),
                        Inspection {
                            generation: String::new(),
                            setup_required: false,
                            reconnect: false,
                            login_required: false,
                            availability: Err(error),
                        },
                    );
                    continue;
                }
            };
            if slots.contains_key(id) || live.contains_key(id) {
                continue;
            }
            if !require_live.contains(id)
                && let Some(slot) = store.snapshot_oauth_metadata(
                    &self.inner.ring,
                    owner,
                    id,
                    &registration.fingerprint,
                )
            {
                slots.insert(id.clone(), slot);
            } else {
                live.insert(id.clone(), registration.fingerprint.clone());
            }
        }
        if !live.is_empty() {
            match store
                .inspect_discovery_oauth(&self.inner.ring, owner, &live)
                .await
            {
                Ok(rows) => {
                    slots.extend(
                        rows.into_iter()
                            .map(|(id, slot)| (id, slot.map(|slot| (slot, as_of)))),
                    );
                }
                Err(error) => {
                    slots.extend(live.into_keys().map(|id| (id, Err(error.clone()))));
                }
            }
        }
        let clock = tokio::sync::OnceCell::new();
        let mut logins = BTreeMap::new();
        for (service, binding) in bindings {
            if results.contains_key(service) {
                continue;
            }
            let id = &binding.registration;
            let mut generation = String::new();
            let mut setup_required = false;
            let mut availability = match slots.get(id) {
                None => Err(OAuthError::Storage),
                Some(Err(error)) => {
                    // A slot that has never existed uses the same invocation
                    // error as an established connection needing consent.
                    setup_required = *error == OAuthError::ReconnectRequired;
                    Err(error.clone())
                }
                Some(Ok((slot, observed))) => {
                    if let Some(connection) = &slot.connection {
                        generation = connection.id.clone();
                    } else {
                        setup_required = true;
                    }
                    self.check_discovery_slot(
                        binding,
                        slot,
                        as_of.max(*observed).timestamp(),
                        &clock,
                    )
                    .await
                }
            };
            let mut reconnect = !generation.is_empty()
                && matches!(
                    availability,
                    Err(OAuthError::ReconnectRequired | OAuthError::RefreshUncertain)
                );
            let mut login_required = false;
            if (reconnect || (owner_view && setup_required))
                && let Ok(registration) = self.registration(id)
                && let Some(login) = &registration.config.login_binding
            {
                let result = async {
                    let provider = login_binding::login_provider(login)?;
                    let linked = match logins.entry(provider) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(store.oauth_linked_login_subject(owner, provider).await)
                        }
                    };
                    login_binding::owner_id(
                        login,
                        linked.as_ref().map_err(Clone::clone)?.as_deref(),
                    )
                }
                .await;
                if let Err(error) = result {
                    reconnect = false;
                    login_required = error == OAuthError::LoginBindingRequired;
                    if owner_view && !login_required {
                        availability = Err(error);
                        setup_required = false;
                    }
                }
            }
            results.insert(
                service.clone(),
                Inspection {
                    generation,
                    setup_required,
                    reconnect,
                    login_required,
                    availability,
                },
            );
        }
        results
    }
}
