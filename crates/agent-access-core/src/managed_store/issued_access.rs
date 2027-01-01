//! Private inputs to the access summary. The host checks each owner permission
//! independently and projects these facts into the viewer's response.
use super::*;
use crate::{BrokerRuntime, IdentityContext};

// Each source holds one repeatable-read transaction with the driver's
// overall snapshot deadline. Bound individual reads independently of the
// much smaller number of notices that will fit in a response.
pub(super) const DEADLINE_BATCH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDeadline {
    pub token_id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyDeadline {
    pub key_id: String,
    pub name: String,
    pub affected_types: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub whole_key: bool,
    pub all_uses_end: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantDeadline {
    pub grant_id: String,
    pub application_id: String,
    pub name: String,
    pub deadline: DateTime<Utc>,
    pub rotates: bool,
    pub lapsed: bool,
    pub short_idle: bool,
    /// Last finite credential end for a lapsed owner grant. Caller reads
    /// never inspect the other credentials issued under their grant.
    pub live_until: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerTokenDeadline {
    pub token_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub application: bool,
    pub grant: Option<GrantDeadline>,
}

impl BrokerRuntime {
    fn deadline_store(&self) -> Result<&ManagedStore, ManagedStoreError> {
        self.managed_store()
            .ok_or_else(|| ManagedStoreError::Unavailable("managed storage is disabled".into()))
    }

    pub async fn owner_agent_deadlines(
        &self,
        principal: &str,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<AgentDeadline>, ManagedStoreError> {
        self.deadline_store()?
            .agent_deadlines(principal, as_of)
            .await
    }

    pub async fn owner_key_deadlines(
        &self,
        principal: &str,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<KeyDeadline>, ManagedStoreError> {
        self.deadline_store()?
            .key_deadlines(principal, self.access_key_types(), as_of)
            .await
    }

    pub async fn owner_grant_deadlines(
        &self,
        principal: &str,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<GrantDeadline>, ManagedStoreError> {
        self.deadline_store()?
            .grant_deadlines(principal, self.applications(), as_of)
            .await
    }

    /// Only the post-admission identity selects the presented token. An
    /// attested application key, username or static principal never does.
    pub async fn caller_token_deadline(
        &self,
        identity: &IdentityContext,
        as_of: DateTime<Utc>,
    ) -> Result<Option<CallerTokenDeadline>, ManagedStoreError> {
        let Some(source) = identity
            .source
            .as_ref()
            .filter(|s| s.kind == "broker_tokens")
        else {
            return Ok(None);
        };
        let (true, Some(token_id), Some(class)) = (
            identity.authenticated,
            source.token_id.as_deref(),
            source.token_class.as_ref(),
        ) else {
            return Err(ManagedStoreError::BrokerTokenNotFound);
        };
        let (facts, application_id) = self
            .deadline_store()?
            .presented_deadline(
                &identity.principal,
                token_id,
                class,
                self.applications(),
                as_of,
            )
            .await?;
        if !self.matches_admitted_deadline(identity, facts.expires_at, application_id.as_deref()) {
            return Err(ManagedStoreError::BrokerTokenNotFound);
        }
        Ok(Some(facts))
    }
}

pub(super) fn token_time(value: &str) -> Result<DateTime<Utc>, ManagedStoreError> {
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.to_utc())
        .map_err(|_| ManagedStoreError::SchemaInvalid("invalid Broker token timestamp".into()))
}

impl ManagedStore {
    pub(super) async fn agent_deadlines(
        &self,
        principal: &str,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<AgentDeadline>, ManagedStoreError> {
        validate_principal_id(principal)?;
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let floor = access_keys::expiration_floor(as_of);
            let mut after = String::new();
            let mut deadlines = Vec::new();
            loop {
                let rows = tx
                    .records(
                        "SELECT token_id, name, created_at, expires_at FROM main.broker_tokens
                     WHERE principal_id = $1 AND token_class = 'agent_invoke'
                       AND application_access_id IS NULL AND application_grant_id IS NULL
                       AND revoked_at IS NULL AND paused_at IS NULL AND paused_by IS NULL
                       AND expires_at > $2 AND token_id > $3 ORDER BY token_id LIMIT $4",
                        bind![principal, floor, after, DEADLINE_BATCH],
                    )
                    .await?;
                for row in &rows {
                    after = row.get(0)?;
                    let expires_at = token_time(&row.get::<String>(3)?)?;
                    if expires_at > as_of {
                        deadlines.push(AgentDeadline {
                            token_id: after.clone(),
                            name: row.get(1)?,
                            created_at: token_time(&row.get::<String>(2)?)?,
                            expires_at,
                        });
                    }
                }
                if rows.len() < DEADLINE_BATCH {
                    return Ok(deadlines);
                }
            }
        }
        .await;
        tx.finish(result).await
    }
}
