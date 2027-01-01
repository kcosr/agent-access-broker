//! Local human identity-token reads after kernel peer identification.
use super::*;

/// The result of an exact local account lookup. Secrets have no Debug or
/// serialization implementation; only the local listener may release them.
pub enum LocalIdentityToken {
    Found {
        principal_id: String,
        token: zeroize::Zeroizing<String>,
    },
    Refused {
        principal_id: Option<String>,
        reason: &'static str,
    },
    /// Reading or decrypting the matched person's token failed. The caller
    /// audits the person and answers `unavailable`; the error holds no secret.
    Unavailable {
        principal_id: String,
        error: ManagedStoreError,
    },
}

impl ManagedStore {
    /// Read the token of the human with exactly this OS login name. Matching,
    /// account standing and decryption share one transaction. The caller must
    /// identify the OS peer independently; headers and body input cannot do so.
    pub async fn local_identity_token(
        &self,
        account_name: &str,
        ring: &CredentialKeyRing,
    ) -> Result<LocalIdentityToken, ManagedStoreError> {
        let policy = self.account_username_policy();
        let tx = self.begin(Class::Snapshot).await?;
        let mut known_principal = None;
        let result = async {
            let principal: Option<String> = tx
                .fetch_optional(
                    "SELECT n.principal_id FROM account_usernames n
                     JOIN principals p ON p.principal_id = n.principal_id
                     WHERE n.account_username = $1 COLLATE \"C\" AND p.kind = 'user'",
                    bind![account_name],
                    |row| row.get(0),
                )
                .await?;
            let Some(principal_id) = principal else {
                return Ok(LocalIdentityToken::Refused {
                    principal_id: None,
                    reason: "no_matching_account",
                });
            };
            known_principal = Some(principal_id.clone());
            match identity_resolution::identity_token_standing(
                self.microsoft_directory,
                &tx,
                &policy,
                &principal_id,
            )
            .await?
            {
                IdentityTokenResolution::Active(_) => {}
                IdentityTokenResolution::Inactive { reason, .. } => {
                    return Ok(LocalIdentityToken::Refused {
                        principal_id: Some(principal_id),
                        reason: reason.as_str(),
                    });
                }
                IdentityTokenResolution::Unknown => {
                    unreachable!("standing is for a stored account")
                }
            }
            let encrypted: Option<(String, Vec<u8>, Vec<u8>)> = tx
                .fetch_optional(
                    "SELECT key_id, nonce, ciphertext FROM principal_identity_tokens
             WHERE principal_id = $1 AND fingerprint IS NOT NULL",
                    bind![&principal_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .await
                .map_err(sql_unavailable)?;
            let Some((key, nonce, ciphertext)) = encrypted else {
                return Ok(LocalIdentityToken::Refused {
                    principal_id: Some(principal_id),
                    reason: "identity_token_unavailable",
                });
            };
            let token = zeroize::Zeroizing::new(identity_tokens::decrypt(
                ring,
                &principal_id,
                &key,
                &nonce,
                &ciphertext,
            )?);
            Ok(LocalIdentityToken::Found {
                principal_id,
                token,
            })
        }
        .await;
        // Complete every lookup, including ordinary refusals. Preserve the
        // person for audit if decryption or snapshot completion failed.
        match (tx.finish(result).await, known_principal) {
            (Err(error), Some(principal_id)) => Ok(LocalIdentityToken::Unavailable {
                principal_id,
                error,
            }),
            (outcome, _) => outcome,
        }
    }
}

#[cfg(test)]
#[path = "local_identity_tests.rs"]
mod tests;
