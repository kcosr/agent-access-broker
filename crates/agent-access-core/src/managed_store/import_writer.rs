//! A portal import is prepared before publication is serialized. Its original
//! credential and deadline must still authorize this specific transaction.
use super::*;
use crate::imports::ImportedTypeUsage;
use tokio::time::Instant;

/// Proof identifies the admitted credential, never its raw value.
pub enum ImportCredential {
    AdminToken(String),
    BrowserSession(String),
    /// Static administration is fenced by the configuration lifecycle.
    Classless,
}

/// A retained grant on the service or affected action requires explicit
/// confirmation before this edit can proceed.
pub enum UnconfirmedImportChange {
    Bindings,
    Service,
    Action(String),
    Acceptance(BTreeSet<String>),
}

/// Transaction preconditions for a prepared portal import. Discovery also
/// retains precisely the stored type inputs used to plan its quarantine.
pub struct PreparedImportWriter {
    pub principal: String,
    pub credential: ImportCredential,
    pub deadline: Instant,
    pub unconfirmed: Option<UnconfirmedImportChange>,
    pub discovery_usage: Option<ImportedTypeUsage>,
}

/// Bound only by the runtime under the publication lock.
pub(super) struct ImportWriter {
    pub(super) base: Arc<ImportedCatalog>,
    policy_generation: Option<u64>,
    checks: PreparedImportWriter,
}

impl ManagedStore {
    /// Scope the proof to the handle performing this write. The published
    /// runtime retains its own ordinary store handle.
    pub(crate) fn for_import_writer(
        &self,
        checks: PreparedImportWriter,
        base: Arc<ImportedCatalog>,
        policy_generation: Option<u64>,
    ) -> Self {
        Self {
            import_writer: Some(Arc::new(ImportWriter {
                base,
                policy_generation,
                checks,
            })),
            ..self.clone()
        }
    }

    pub(super) fn require_import_admin(
        &self,
        tx: &Connection,
        actor: &str,
    ) -> Result<(), ManagedStoreError> {
        let principal = principal_by_id_without_groups(tx, actor)?;
        if principal.status != "active" {
            return Err(ManagedStoreError::PrincipalDisabled);
        }
        if principal.role != PrincipalRole::Admin {
            return Err(ManagedStoreError::RightMissing);
        }
        let Some(writer) = &self.import_writer else {
            return Ok(());
        };
        if actor != writer.checks.principal {
            return Err(ManagedStoreError::RightMissing);
        }
        match &writer.checks.credential {
            ImportCredential::Classless => (),
            _ if principal.kind != "user" => return Err(ManagedStoreError::RightMissing),
            ImportCredential::AdminToken(id) => {
                let token =
                    broker_token_by_id_principal_class(tx, id, actor, BrokerTokenClass::Admin)?;
                if token.revoked_at.is_some() {
                    return Err(ManagedStoreError::BrokerTokenRevoked);
                }
                if timestamp_is_past(token.expires_at.as_deref()) {
                    return Err(ManagedStoreError::BrokerTokenExpired);
                }
                if token.paused_at.is_some() {
                    return Err(ManagedStoreError::BrokerTokenPaused);
                }
            }
            ImportCredential::BrowserSession(id) => {
                if !access_keys::live_browser_session(tx, actor, id)? {
                    return Err(ManagedStoreError::BrokerTokenRevoked);
                }
            }
        }
        if let Some(generation) = writer.policy_generation
            && policy_revision(tx)?.generation != generation
        {
            return Err(ManagedStoreError::VersionConflict);
        }
        if Instant::now() >= writer.checks.deadline {
            return Err(ManagedStoreError::Unavailable(
                "import publication wait expired".into(),
            ));
        }
        Ok(())
    }

    /// Read only this service's retained action lists. Disabled grants
    /// still count and a deleted grant never needs confirmation.
    pub(super) fn missing_import_confirmation(
        &self,
        tx: &Connection,
        service: &str,
    ) -> Result<Option<&'static str>, ManagedStoreError> {
        use UnconfirmedImportChange::*;
        let Some(change) = self
            .import_writer
            .as_ref()
            .and_then(|writer| writer.checks.unconfirmed.as_ref())
        else {
            return Ok(None);
        };
        let mut statement = tx
            .prepare(
                "SELECT actions_json FROM policy_grants WHERE service = ?1 AND status != 'deleted'",
            )
            .map_err(sql_unavailable)?;
        let rows = statement
            .query_map([service], |row| row.get::<_, String>(0))
            .map_err(sql_unavailable)?;
        for row in rows {
            let actions: Vec<String> = serde_json::from_str(&row.map_err(sql_unavailable)?)
                .map_err(|_| {
                    ManagedStoreError::SchemaInvalid("policy grant actions are malformed".into())
                })?;
            let message = match change {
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

    pub(super) fn recheck_discovery_usage(&self, tx: &Connection) -> Result<(), ManagedStoreError> {
        if let Some(usage) = self
            .import_writer
            .as_ref()
            .and_then(|writer| writer.checks.discovery_usage.as_ref())
            && !usage.is_empty()
            && imported_resource_types::type_usage(tx, usage.keys().map(String::as_str))? != *usage
        {
            return Err(ManagedStoreError::VersionConflict);
        }
        Ok(())
    }
}
