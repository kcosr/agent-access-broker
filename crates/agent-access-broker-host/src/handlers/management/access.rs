//! Personal credential setup and availability for the signed-in owner.
use super::{connections, oauth};
use crate::state::RuntimeSnapshot;
use agent_access_core::{
    IdentityContext, Selection,
    access::{CredentialState, UpstreamFact},
};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;

fn credential_href(row: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("credential", row)
        .finish();
    format!("/ui/credentials?{query}")
}

/// The caller has verified the browser session and its current self-service
/// authority. A user's setup grants can span more than one execution context,
/// including gateway services. Neither admin inventory nor rows retained for
/// cleanup alone are setup targets.
pub(crate) async fn owner_upstream(
    snapshot: &RuntimeSnapshot,
    identity: &IdentityContext,
    now: DateTime<Utc>,
) -> (Vec<UpstreamFact>, bool) {
    let Ok(selected) = snapshot.runtime.discovery_selection() else {
        return (Vec::new(), true);
    };
    let runtime = selected.runtime();
    let credentials = runtime.effective_credentials();

    // Walk the service bindings once. Pin the same catalog and setup policy
    // for every consumer before passing the authorized set to the batch read.
    let mut targets = BTreeMap::new();
    for service in credentials.per_user.keys() {
        let Some(connection) = credentials.personal_connection(service) else {
            continue;
        };
        if !selected.has_any_per_user_policy_for_service(identity, service) {
            continue;
        }
        let row = match connection.select(identity.principal_kind) {
            Selection::Unavailable => continue,
            Selection::Token(_) => connection.id.to_owned(),
            Selection::OAuth(binding) => {
                // Apply the same import checks as OAuth setup. An administrator's
                // discovery-only access does not imply a personal grant.
                if !oauth::service_usable_for_setup(runtime, service) {
                    continue;
                }
                format!("oauth:{}", binding.registration)
            }
        };
        targets.insert(service.clone(), (connection.id, row));
    }
    if targets.is_empty() {
        return (Vec::new(), false);
    }

    let services = targets.keys().cloned().collect::<Vec<_>>();
    let mut facts = runtime
        .owner_personal_dependencies(identity, &services, now)
        .await;
    let mut incomplete = false;
    facts.retain_mut(|fact| {
        let Some((connection, row)) = targets.get(&fact.service) else {
            incomplete = true;
            return false;
        };
        fact.label = connections::display_name(runtime, connection);
        fact.owner_href = Some(credential_href(row));
        incomplete |= fact.credential.state == CredentialState::Unknown;
        true
    });
    (facts, incomplete)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_select_one_owner_row() {
        assert_eq!(
            credential_href("atlassian"),
            "/ui/credentials?credential=atlassian"
        );
        assert_eq!(
            credential_href("oauth:gitlab"),
            "/ui/credentials?credential=oauth%3Agitlab"
        );
        assert_eq!(
            credential_href("oauth:one&credential=two"),
            "/ui/credentials?credential=oauth%3Aone%26credential%3Dtwo"
        );
    }
}
