//! Import preconditions are evaluated after the checked writer has verified
//! both published revisions and the original portal credential.
use super::*;

/// A retained grant on the service or affected action requires explicit
/// confirmation before this edit can proceed.
pub enum UnconfirmedImportChange {
    Bindings,
    Service,
    Action(String),
    Acceptance(BTreeSet<String>),
}

impl ManagedStore {
    pub(super) async fn require_import_admin(
        &self,
        tx: &Session,
        actor: &str,
    ) -> Result<(), ManagedStoreError> {
        if let Some(original) = self
            .deferred_writer
            .as_ref()
            .and_then(|writer| writer.actor.as_ref())
        {
            // begin_publication rechecked the active human administrator and
            // their credential in this transaction. Bind that same person to
            // the mutation and require an admin token or a live browser login.
            if actor != original.principal || !matches!(original.scope, PolicyWriteScope::Global) {
                return Err(ManagedStoreError::RightMissing);
            }
            return match (&original.token_class, original.browser_session) {
                (BrokerTokenClass::Admin, false) | (BrokerTokenClass::UserManage, true) => Ok(()),
                _ => Err(ManagedStoreError::BrokerTokenClassDenied),
            };
        }
        // Static administration is fenced by the configuration lifecycle.
        // It and direct store calls still require the active database role.
        let principal = principal_by_id_without_groups(tx, actor).await?;
        if principal.status != "active" {
            return Err(ManagedStoreError::PrincipalDisabled);
        }
        if principal.role != PrincipalRole::Admin {
            return Err(ManagedStoreError::RightMissing);
        }
        Ok(())
    }
}

impl UnconfirmedImportChange {
    /// Read only this service's retained action lists. Disabled grants
    /// still count and a deleted grant never needs confirmation.
    pub(super) async fn missing_confirmation(
        &self,
        tx: &Session,
        service: &str,
    ) -> Result<Option<&'static str>, ManagedStoreError> {
        use UnconfirmedImportChange::*;
        let rows = tx
            .fetch(
                "SELECT actions_json FROM policy_grants WHERE service = $1 AND status != 'deleted'",
                bind![service],
                |row| row.get::<String>(0),
            )
            .await?;
        for row in rows {
            let actions: Vec<String> = serde_json::from_str(&row?).map_err(|_| {
                ManagedStoreError::SchemaInvalid("policy grant actions are malformed".into())
            })?;
            let message = match self {
                Bindings => {
                    "credential binding changes affect existing grants; confirmAffectedGrants is required"
                }
                Service => "enabling this service restores existing grants; confirm is required",
                Action(action) if actions.contains(action) => {
                    "enabling this action restores existing grants; confirm is required"
                }
                Acceptance(changed) if actions.iter().any(|action| changed.contains(action)) => {
                    "accepted changes affect existing grants; confirmAffectedGrants is required"
                }
                Action(_) | Acceptance(_) => continue,
            };
            return Ok(Some(message));
        }
        Ok(None)
    }
}
