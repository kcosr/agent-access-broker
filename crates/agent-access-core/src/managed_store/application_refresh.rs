//! Rotation and revocation for an installed application's grant.
use super::*;

const REFRESH_SECRET_BYTES: usize = 32;
const REFRESH_RETRY_SECONDS: i64 = 60;
const REFRESH_RETRY_KEY_CONTEXT: &[u8] = b"agent-access/application-refresh/retry/v1";
const INSTALLED_GRANT_MAX_LIVE_BROKER_TOKENS: i64 = 16;

struct InstalledRefreshToken([u8; REFRESH_HANDLE_BYTES + REFRESH_SECRET_BYTES]);

impl InstalledRefreshToken {
    fn parse(token: &str) -> Option<Self> {
        let encoded = token.strip_prefix(REFRESH_TOKEN_PREFIX)?;
        if encoded.len() != 64 {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    fn encode(&self) -> String {
        format!("{REFRESH_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(self.0))
    }

    fn handle(&self) -> &[u8] {
        &self.0[..REFRESH_HANDLE_BYTES]
    }

    fn secret(&self) -> &[u8] {
        &self.0[REFRESH_HANDLE_BYTES..]
    }

    fn handle_hash(&self, hasher: &BrokerTokenHasher) -> Result<String, ManagedStoreError> {
        hasher.hmac_base64url(REFRESH_HANDLE_KEY_CONTEXT, self.handle())
    }

    fn with_secret(&self, secret: &[u8; REFRESH_SECRET_BYTES]) -> Self {
        let mut bytes = self.0;
        bytes[REFRESH_HANDLE_BYTES..].copy_from_slice(secret);
        Self(bytes)
    }

    fn retry_cipher(&self) -> Result<Aes256Gcm, ManagedStoreError> {
        // The retired secret is the keying material, so the stored hashes and
        // Broker hash key alone cannot recover the current token.
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.secret())
            .map_err(|_| invalid_refresh_state())?;
        mac.update(REFRESH_RETRY_KEY_CONTEXT);
        mac.update(self.handle());
        Aes256Gcm::new_from_slice(&mac.finalize().into_bytes()).map_err(|_| invalid_refresh_state())
    }
}

pub(super) fn issue_refresh_token(
    hasher: &BrokerTokenHasher,
) -> Result<(String, String), ManagedStoreError> {
    let mut bytes = [0; REFRESH_HANDLE_BYTES + REFRESH_SECRET_BYTES];
    OsRng.fill_bytes(&mut bytes);
    let token = InstalledRefreshToken(bytes);
    Ok((token.encode(), token.handle_hash(hasher)?))
}

pub(super) struct InstalledGrant {
    pub(super) grant_id: String,
    pub(super) access_id: String,
    pub(super) principal_id: String,
    pub(super) last_used_at: String,
    current_hash: String,
}

pub(super) struct InstalledRefresh {
    pub(super) grant: InstalledGrant,
    presented: InstalledRefreshToken,
    presented_hash: String,
}

pub(super) struct SealedSecret {
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

impl SealedSecret {
    fn seal(
        presented: &InstalledRefreshToken,
        current: &InstalledRefreshToken,
        current_hash: &str,
    ) -> Result<Self, ManagedStoreError> {
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = presented
            .retry_cipher()?
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: current.secret(),
                    aad: current_hash.as_bytes(),
                },
            )
            .map_err(|_| invalid_refresh_state())?;
        Ok(Self { nonce, ciphertext })
    }

    fn recover(
        self,
        presented: &InstalledRefreshToken,
        current_hash: &str,
        hasher: &BrokerTokenHasher,
    ) -> Result<String, ManagedStoreError> {
        let secret = presented
            .retry_cipher()?
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: current_hash.as_bytes(),
                },
            )
            .map_err(|_| invalid_refresh_state())?;
        let secret = secret
            .as_slice()
            .try_into()
            .map_err(|_| invalid_refresh_state())?;
        let token = presented.with_secret(secret).encode();
        if !constant_time_eq(hasher.hash(&token)?.as_bytes(), current_hash.as_bytes()) {
            return Err(invalid_refresh_state());
        }
        Ok(token)
    }
}

fn invalid_refresh_state() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("installed application refresh state is invalid".into())
}

pub(super) enum RefreshClassification {
    Unknown,
    Current(InstalledRefresh),
    Retry(InstalledRefresh, SealedSecret),
    Superseded,
    Reuse(InstalledGrant),
}

fn live_owned_grant(
    conn: &Connection,
    registration: &ApplicationRegistration,
    handle_hash: &str,
    idle_ttl: Option<u64>,
    now: DateTime<Utc>,
) -> Result<Option<InstalledGrant>, ManagedStoreError> {
    let grant = conn
        .query_row(
            "SELECT g.grant_id, g.access_id, a.principal_id, g.last_used_at, g.refresh_token_hash
             FROM application_grants g JOIN application_access a ON a.access_id = g.access_id
             WHERE g.refresh_handle_hash = ?1 AND g.rotates = 1 AND a.application_id = ?2
               AND g.client_id_url IS ?3",
            params![
                handle_hash,
                registration.application_id,
                registration.client_id_url
            ],
            |row| {
                Ok(InstalledGrant {
                    grant_id: row.get(0)?,
                    access_id: row.get(1)?,
                    principal_id: row.get(2)?,
                    last_used_at: row.get(3)?,
                    current_hash: row.get(4)?,
                })
            },
        )
        .optional()
        .map_err(sql_unavailable)?;
    if let (Some(grant), Some(idle_ttl)) = (&grant, idle_ttl)
        && rotating_grant_lapsed(&grant.last_used_at, now, idle_ttl)?
        && !grant_has_live_broker_token(conn, &grant.grant_id, &normalized_timestamp(now))?
    {
        return Ok(None);
    }
    Ok(grant)
}

pub(super) fn classify_refresh(
    conn: &Connection,
    hasher: &BrokerTokenHasher,
    registration: &ApplicationRegistration,
    token: &str,
    idle_ttl: Option<u64>,
    now: DateTime<Utc>,
) -> Result<RefreshClassification, ManagedStoreError> {
    let Some(presented) = InstalledRefreshToken::parse(token) else {
        return Ok(RefreshClassification::Unknown);
    };
    let Some(grant) = live_owned_grant(
        conn,
        registration,
        &presented.handle_hash(hasher)?,
        idle_ttl,
        now,
    )?
    else {
        return Ok(RefreshClassification::Unknown);
    };
    let presented_hash = hasher.hash(token)?;
    if constant_time_eq(presented_hash.as_bytes(), grant.current_hash.as_bytes()) {
        return Ok(RefreshClassification::Current(InstalledRefresh {
            grant,
            presented,
            presented_hash,
        }));
    }
    let retired = conn
        .query_row(
            "SELECT retired_at, retry_secret_nonce, retry_secret_ciphertext
             FROM application_grant_retired_tokens WHERE grant_id = ?1 AND refresh_token_hash = ?2",
            params![grant.grant_id, presented_hash],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<Vec<u8>>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(sql_unavailable)?;
    if let Some((retired_at, nonce, ciphertext)) = retired {
        let retired_at = DateTime::parse_from_rfc3339(&retired_at)
            .map_err(|_| invalid_refresh_state())?
            .with_timezone(&Utc);
        if retired_at >= retry_cutoff(now) {
            return match (nonce, ciphertext) {
                (Some(nonce), Some(ciphertext)) => Ok(RefreshClassification::Retry(
                    InstalledRefresh {
                        grant,
                        presented,
                        presented_hash,
                    },
                    SealedSecret {
                        nonce: nonce.try_into().map_err(|_| invalid_refresh_state())?,
                        ciphertext,
                    },
                )),
                (None, None) => Ok(RefreshClassification::Superseded),
                _ => Err(invalid_refresh_state()),
            };
        }
    }
    Ok(RefreshClassification::Reuse(grant))
}

fn retry_cutoff(now: DateTime<Utc>) -> DateTime<Utc> {
    now - Duration::seconds(REFRESH_RETRY_SECONDS)
}

pub(super) fn purge_retired_tokens(
    conn: &Connection,
    now: DateTime<Utc>,
) -> Result<(), ManagedStoreError> {
    conn.execute(
        "DELETE FROM application_grant_retired_tokens WHERE retired_at < ?1",
        [retry_cutoff(now).to_rfc3339_opts(SecondsFormat::Nanos, true)],
    )
    .map_err(sql_unavailable)?;
    Ok(())
}

/// Updates refresh state for a classified current token or retry. The caller
/// has already checked that the grant can mint and will issue the Broker token
/// in this same transaction.
pub(super) fn refresh_for_mint(
    conn: &Connection,
    hasher: &BrokerTokenHasher,
    refresh: InstalledRefresh,
    retry: Option<SealedSecret>,
    now: DateTime<Utc>,
) -> Result<MintedGrant, ManagedStoreError> {
    let InstalledRefresh {
        grant,
        presented,
        presented_hash,
    } = refresh;
    let grant_time = now.to_rfc3339_opts(SecondsFormat::Nanos, true);
    let current = normalized_timestamp(now);
    let refresh_token = if let Some(retry) = retry {
        retry.recover(&presented, &grant.current_hash, hasher)?
    } else {
        let mut secret = [0; REFRESH_SECRET_BYTES];
        OsRng.fill_bytes(&mut secret);
        let next = presented.with_secret(&secret);
        let raw_next = next.encode();
        let next_hash = hasher.hash(&raw_next)?;
        let sealed = SealedSecret::seal(&presented, &next, &next_hash)?;
        conn.execute(
            "UPDATE application_grant_retired_tokens
             SET retry_secret_nonce = NULL, retry_secret_ciphertext = NULL
             WHERE grant_id = ?1 AND retry_secret_ciphertext IS NOT NULL",
            [&grant.grant_id],
        )
        .map_err(sql_unavailable)?;
        conn.execute(
            "INSERT INTO application_grant_retired_tokens
             (grant_id, refresh_token_hash, retired_at, retry_secret_nonce, retry_secret_ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                grant.grant_id,
                presented_hash,
                grant_time,
                sealed.nonce.as_slice(),
                sealed.ciphertext
            ],
        )
        .map_err(sql_unavailable)?;
        conn.execute(
            "UPDATE application_grants SET refresh_token_hash = ?2 WHERE grant_id = ?1",
            params![grant.grant_id, next_hash],
        )
        .map_err(sql_unavailable)?;
        raw_next
    };
    record_refresh_use(
        conn,
        &grant.grant_id,
        &grant.access_id,
        &grant_time,
        &current,
    )?;
    let ended_oldest_broker_token = evict_oldest_live_token(conn, &grant.grant_id, &current)?;
    Ok(MintedGrant {
        grant_id: grant.grant_id,
        refresh_token: Some(refresh_token),
        replaced_tokens: 0,
        evicted_grant: None,
        ended_oldest_broker_token,
    })
}

fn evict_oldest_live_token(
    conn: &Connection,
    grant_id: &str,
    now: &str,
) -> Result<bool, ManagedStoreError> {
    conn.execute(
        "UPDATE broker_tokens SET revoked_at = ?2, revoked_by = 'system:application_grant_token_limit'
         WHERE token_id = (
           SELECT token_id FROM broker_tokens WHERE application_grant_id = ?1
             AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)
             AND (SELECT COUNT(*) FROM broker_tokens WHERE application_grant_id = ?1
               AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)) >= ?3
           ORDER BY RTRIM(REPLACE(created_at, '+00:00', 'Z'), 'Z'), token_id LIMIT 1
         )",
        params![grant_id, now, INSTALLED_GRANT_MAX_LIVE_BROKER_TOKENS],
    )
    .map(|count| count != 0)
    .map_err(sql_unavailable)
}

impl ManagedStore {
    pub(super) fn installed_idle_ttl(&self, registration: &ApplicationRegistration) -> Option<u64> {
        self.application_idle_ttls
            .get(&registration.application_id)
            .copied()
            .or_else(|| {
                registration
                    .terms
                    .as_ref()
                    .map(|terms| terms.refresh_idle_ttl_seconds)
            })
    }

    /// An installed client may end a grant by its refresh handle or revoke one
    /// Broker token of a grant that belongs to that same client.
    pub fn revoke_installed_application_token(
        &self,
        hasher: &BrokerTokenHasher,
        registration: &ApplicationRegistration,
        token: &str,
    ) -> Result<ApplicationRevocation, ManagedStoreError> {
        validate_application_id(&registration.application_id)?;
        if registration.client_type != ApplicationClientType::Public {
            return Ok(ApplicationRevocation::Unknown);
        }
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let now = Utc::now();
        let current = normalized_timestamp(now);
        let actor = format!("application:{}", registration.application_id);
        let outcome = if let Some(token) = InstalledRefreshToken::parse(token) {
            if let Some(grant) = live_owned_grant(
                &tx,
                registration,
                &token.handle_hash(hasher)?,
                self.installed_idle_ttl(registration),
                now,
            )? {
                let revoked_tokens = end_grant(&tx, &grant.grant_id, &actor, &current)?;
                ApplicationRevocation::InstalledGrant {
                    principal_id: grant.principal_id,
                    access_id: grant.access_id,
                    grant_id: grant.grant_id,
                    revoked_tokens,
                }
            } else {
                ApplicationRevocation::Unknown
            }
        } else {
            revoke_installed_broker_token(
                &tx,
                registration,
                &hasher.hash(token)?,
                &actor,
                &current,
            )?
        };
        tx.commit().map_err(sql_unavailable)?;
        Ok(outcome)
    }
}

fn revoke_installed_broker_token(
    conn: &Connection,
    registration: &ApplicationRegistration,
    token_hash: &str,
    actor: &str,
    now: &str,
) -> Result<ApplicationRevocation, ManagedStoreError> {
    conn.query_row(
        "UPDATE broker_tokens SET revoked_at = ?2, revoked_by = ?3
         WHERE token_hash = ?1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)
           AND EXISTS (SELECT 1 FROM application_grants g
             JOIN application_access a ON a.access_id = g.access_id
             WHERE g.grant_id = broker_tokens.application_grant_id
               AND g.access_id = broker_tokens.application_access_id
               AND g.rotates = 1 AND a.application_id = ?4 AND g.client_id_url IS ?5)
         RETURNING token_id, principal_id, application_access_id",
        params![
            token_hash,
            now,
            actor,
            registration.application_id,
            registration.client_id_url
        ],
        |row| {
            Ok(ApplicationRevocation::AccessToken {
                token_id: row.get(0)?,
                principal_id: row.get(1)?,
                access_id: row.get(2)?,
            })
        },
    )
    .optional()
    .map(|revocation| revocation.unwrap_or(ApplicationRevocation::Unknown))
    .map_err(sql_unavailable)
}
