//! Identity-token facts for a resolving service, independent of Broker-tool access.
use super::access_keys::{account_standing_and_groups, owner};
use super::*;

/// The canonical SHA-256 spelling accepted for an identity token.
pub fn is_identity_token_fingerprint(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// The complete current identity of a person's stored token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityTokenFacts {
    /// Internal account ID; never part of the resolution answer.
    pub principal_id: String,
    pub subject: AccessKeySubject,
    pub username_incarnation: String,
    pub groups: Vec<String>,
}

/// Unknown fingerprints have no metadata; known inactive tokens retain their reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityTokenResolution {
    Unknown,
    Active(IdentityTokenFacts),
    Inactive {
        owner: Option<AccessKeySubject>,
        reason: AccessKeyInactiveReason,
    },
}

impl Serialize for IdentityTokenResolution {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Active<'a> {
            active: bool,
            subject: &'a AccessKeySubject,
            username_incarnation: &'a str,
            groups: &'a [String],
        }
        #[derive(Serialize)]
        struct Inactive<'a> {
            active: bool,
            owner: &'a Option<AccessKeySubject>,
            reason: AccessKeyInactiveReason,
        }
        #[derive(Serialize)]
        struct Unknown {
            active: bool,
        }
        match self {
            Self::Unknown => Unknown { active: false }.serialize(serializer),
            Self::Active(facts) => Active {
                active: true,
                subject: &facts.subject,
                username_incarnation: &facts.username_incarnation,
                groups: &facts.groups,
            }
            .serialize(serializer),
            Self::Inactive { owner, reason } => Inactive {
                active: false,
                owner,
                reason: *reason,
            }
            .serialize(serializer),
        }
    }
}

impl ManagedStore {
    /// Resolve only a fingerprint of a stored human identity token. Account standing
    /// is the same as for access keys; the token's Enabled and Read-only settings
    /// control Broker tools and are deliberately not consulted here. This read
    /// neither decrypts the token nor changes it or its settings.
    pub async fn resolve_identity_token_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<IdentityTokenResolution, ManagedStoreError> {
        if !is_identity_token_fingerprint(fingerprint) {
            return Ok(IdentityTokenResolution::Unknown);
        }
        self.record_live_forwarded_identity_lookup();
        let policy = self.account_username_policy();
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let principal: Option<String> = tx
                .fetch_optional(
                    "SELECT t.principal_id FROM principal_identity_tokens t
                 JOIN principals p ON p.principal_id = t.principal_id
                 WHERE t.fingerprint = $1 AND p.kind = 'user'",
                    bind![fingerprint],
                    |row| row.get(0),
                )
                .await
                .map_err(sql_unavailable)?;
            let resolved = match principal {
                Some(principal) => {
                    identity_token_standing(self.microsoft_directory, &tx, &policy, &principal)
                        .await?
                }
                None => IdentityTokenResolution::Unknown,
            };
            Ok(resolved)
        }
        .await;
        tx.finish(result).await
    }
}

/// Shared by fingerprint lookup and the peer-credential operation, in the
/// transaction that locates the token or local account.
pub(super) async fn identity_token_standing(
    directory_on: bool,
    conn: &Session,
    policy: &crate::AccountUsernamePolicy,
    principal_id: &str,
) -> Result<IdentityTokenResolution, ManagedStoreError> {
    let account = owner(conn, principal_id)
        .await?
        .ok_or(ManagedStoreError::PrincipalNotFound)?;
    let current_owner = account_usernames::name_of(conn, policy, principal_id)
        .await?
        .filter(|name| name.state == AccountUsernameState::Usable)
        .map(|name| AccessKeySubject {
            kind: AccessKeySubjectKind::User,
            id: name.account_username,
        });
    match account_standing_and_groups(directory_on, conn, policy, &account, principal_id).await? {
        Ok((name, groups)) => Ok(IdentityTokenResolution::Active(IdentityTokenFacts {
            principal_id: principal_id.into(),
            subject: AccessKeySubject {
                kind: AccessKeySubjectKind::User,
                id: name.account_username,
            },
            username_incarnation: name.incarnation,
            groups,
        })),
        Err(problem) => Ok(IdentityTokenResolution::Inactive {
            owner: current_owner,
            reason: problem.reason(),
        }),
    }
}

#[cfg(test)]
#[path = "identity_resolution_tests.rs"]
mod tests;
