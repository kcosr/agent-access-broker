//! Read-only status of a confidential application's own access tokens.
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationTokenUse {
    Broker,
    AccessKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplicationTokenStatus {
    Inactive,
    Active {
        exp: i64,
        token_use: ApplicationTokenUse,
    },
}

impl Serialize for ApplicationTokenStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Inactive {
            active: bool,
        }
        #[derive(Serialize)]
        struct Active {
            active: bool,
            exp: i64,
            token_use: ApplicationTokenUse,
        }
        match self {
            Self::Inactive => Inactive { active: false }.serialize(serializer),
            Self::Active { exp, token_use } => Active {
                active: true,
                exp: *exp,
                token_use: *token_use,
            }
            .serialize(serializer),
        }
    }
}

impl ManagedStore {
    /// RFC 7662 status of a token minted through this application. Refresh
    /// tokens and other clients' tokens are inactive. This read neither
    /// records use nor renews membership.
    pub async fn introspect_application_token(
        &self,
        hasher: &BrokerTokenHasher,
        application_id: &str,
        registration: Option<&ApplicationRegistration>,
        access_key_types: &AccessKeyTypes,
        token: &str,
    ) -> Result<ApplicationTokenStatus, ManagedStoreError> {
        validate_application_id(application_id)?;
        let hash = hasher.hash(token)?;
        let policy = self.account_username_policy();
        let tx = self.begin(Class::Snapshot).await?;
        let now = Utc::now();
        let result = async {
            let registration = registration.filter(|current| {
                current.application_id == application_id
                    && current.client_type == ApplicationClientType::Confidential
            });
            let Some(terms) = registration.and_then(|current| current.terms.as_ref()) else {
                return Ok(ApplicationTokenStatus::Inactive);
            };
            let (expiry, token_use) = if is_access_key(token) {
                let Some(record) = access_keys::token_by(&tx, "key_hash", &hash)
                    .await?
                    .filter(|record| record.origin == AccessKeyOrigin::Application)
                else {
                    return Ok(ApplicationTokenStatus::Inactive);
                };
                if key_access(&tx, &record.key_id, &normalized_timestamp(now))
                    .await?
                    .is_none_or(|access| access.application_id != application_id)
                {
                    return Ok(ApplicationTokenStatus::Inactive);
                }
                let current = |id: &str| {
                    registration
                        .filter(|current| current.application_id == id)
                        .cloned()
                };
                let AccessKeyResolution::Active(facts) = access_keys::evaluate(
                    self.microsoft_directory,
                    &tx,
                    &policy,
                    access_key_types,
                    &current,
                    &record,
                    now,
                )
                .await?
                else {
                    return Ok(ApplicationTokenStatus::Inactive);
                };
                (facts.expires_at, ApplicationTokenUse::AccessKey)
            } else {
                let owned: bool = tx
                    .fetch_one(
                        "SELECT EXISTS(SELECT 1 FROM broker_tokens t
                 JOIN application_access a ON a.access_id = t.application_access_id
                 JOIN application_grants g ON g.grant_id = t.application_grant_id
                   AND g.access_id = a.access_id
                 JOIN principals p ON p.principal_id = t.principal_id
                 WHERE t.token_hash = $1 AND a.application_id = $2
                   AND g.rotates = 0 AND g.client_id IS NULL
                   AND a.enabled = 1 AND p.status = 'active')",
                        bind![hash, application_id],
                        |row| row.get(0),
                    )
                    .await
                    .map_err(sql_unavailable)?;
                if !owned {
                    return Ok(ApplicationTokenStatus::Inactive);
                }
                let Some(record) = broker_token_by_hash(&tx, &hash).await? else {
                    return Ok(ApplicationTokenStatus::Inactive);
                };
                if record.revoked_at.is_some()
                    || record.paused_at.is_some()
                    || !token_within_terms(&record.scopes.to_string(), terms)
                {
                    return Ok(ApplicationTokenStatus::Inactive);
                }
                (record.expires_at, ApplicationTokenUse::Broker)
            };
            let Some(expiry) = expiry else {
                return Ok(ApplicationTokenStatus::Inactive);
            };
            let expires = DateTime::parse_from_rfc3339(&expiry).map_err(|_| {
                ManagedStoreError::SchemaInvalid("application token expiry is invalid".into())
            })?;
            let status = if expires <= now {
                ApplicationTokenStatus::Inactive
            } else {
                ApplicationTokenStatus::Active {
                    exp: expires.timestamp(),
                    token_use,
                }
            };
            Ok(status)
        }
        .await;
        tx.finish(result).await
    }
}
