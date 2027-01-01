//! Pending remote revocations of the OAuth token families the Broker ends:
//! one row per ended family, whose tokens stay encrypted only until each has
//! a final outcome. The OAuth manager's revocation passes work through them;
//! see `crate::oauth::revocation`.
//!
//! The encrypted payload's AAD binds the row's identity (revocation ID,
//! owner, registration, registration fingerprint, family ID and cause) and
//! its key, so a payload cannot move to another row or back into an OAuth
//! slot. Its state, schedule and the refresh attempt whose outcome may still
//! add a successor are plain columns, rewritten without re-encryption; the
//! attempt stays named after the payload is erased, so a late successor is
//! still captured.
mod retirement;
mod returns;

use super::*;
use crate::oauth::revocation::{KeptFamily, RevocationCause, RevocationMaterial};
use crate::oauth::{OAuthError, RemoteRevocation};
use crate::postgresql::late_return;

const AAD_DOMAIN: &str = "broker-oauth-revocation";
const COLUMNS: &str = "revocation_id,owner_principal_id,registration_id,config_fingerprint,family_id,cause,state,refresh_attempt_id,due_at,key_id,nonce,ciphertext";

/// One stored revocation with its payload decrypted. `material` is `None`
/// once every known token has a final outcome; the row then only answers
/// for its owner's connection until `due_at`, when it is pruned.
/// `refresh_attempt` names the refresh in flight when the family ended
/// until its process reports what it did, whether or not the payload still
/// awaits it.
pub(crate) struct RevocationRow {
    pub(crate) id: String,
    pub(crate) owner: String,
    pub(crate) registration: String,
    pub(crate) fingerprint: String,
    pub(crate) family_id: String,
    pub(crate) cause: RevocationCause,
    pub(crate) state: RemoteRevocation,
    pub(crate) refresh_attempt: Option<String>,
    pub(crate) due_at: i64,
    pub(crate) material: Option<RevocationMaterial>,
}

/// A family to keep for revocation: the registration that issued it, as
/// its fingerprint identifies it, why the Broker ended it and the family as
/// [`crate::oauth::revocation::KeptFamily`] describes it.
pub(crate) struct NewRevocation<'a> {
    pub(crate) owner: &'a str,
    pub(crate) registration: &'a str,
    pub(crate) fingerprint: &'a str,
    pub(crate) cause: RevocationCause,
    pub(crate) family: KeptFamily,
    pub(crate) now: i64,
}

/// What principal disablement needs to keep an owner's families for
/// revocation inside its own transaction: the key ring and, for each
/// registration whose dialect revokes, its current fingerprint. The active
/// OAuth configuration sets it.
#[derive(Clone)]
pub(crate) struct RevocationCapture {
    pub(crate) ring: CredentialKeyRing,
    pub(crate) registrations: BTreeMap<String, String>,
}

pub(super) struct StoredRow {
    pub(super) id: String,
    pub(super) owner: String,
    pub(super) registration: String,
    pub(super) fingerprint: String,
    pub(super) family_id: String,
    pub(super) cause: String,
    pub(super) state: String,
    pub(super) refresh_attempt: Option<String>,
    pub(super) due_at: i64,
    pub(super) key: Option<String>,
    pub(super) nonce: Option<Vec<u8>>,
    pub(super) ciphertext: Option<Vec<u8>>,
}

impl StoredRow {
    fn identity(&self) -> Identity<'_> {
        (
            &self.id,
            &self.owner,
            &self.registration,
            &self.fingerprint,
            &self.family_id,
        )
    }
}

impl RevocationRow {
    fn identity(&self) -> Identity<'_> {
        (
            &self.id,
            &self.owner,
            &self.registration,
            &self.fingerprint,
            &self.family_id,
        )
    }
}

fn from_row(row: &Record) -> Decoded<StoredRow> {
    Ok(StoredRow {
        id: row.get(0)?,
        owner: row.get(1)?,
        registration: row.get(2)?,
        fingerprint: row.get(3)?,
        family_id: row.get(4)?,
        cause: row.get(5)?,
        state: row.get(6)?,
        refresh_attempt: row.get(7)?,
        due_at: row.get(8)?,
        key: row.get(9)?,
        nonce: row.get(10)?,
        ciphertext: row.get(11)?,
    })
}

/// A row's bound identity: revocation ID, owner, registration, registration
/// fingerprint and family ID.
type Identity<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str);

/// The authenticated data of a row's payload under `key`.
pub(super) fn aad(
    (id, owner, registration, fingerprint, family): Identity<'_>,
    cause: &str,
    key: &str,
) -> Vec<u8> {
    serde_json::to_vec(&(
        AAD_DOMAIN,
        1,
        id,
        owner,
        registration,
        fingerprint,
        family,
        cause,
        key,
    ))
    .expect("string tuple")
}

pub(crate) fn cipher(ring: &CredentialKeyRing, key: &str) -> Result<Aes256Gcm, ManagedStoreError> {
    let bytes = ring
        .keys
        .get(key)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(key.into()))?;
    Aes256Gcm::new_from_slice(bytes)
        .map_err(|_| ManagedStoreError::EncryptionKeyInvalid(key.into()))
}

fn encrypt(
    ring: &CredentialKeyRing,
    identity: Identity<'_>,
    cause: &str,
    material: &RevocationMaterial,
    key: &str,
) -> Result<EncryptedSecret, ManagedStoreError> {
    let plaintext =
        serde_json::to_vec(material).map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher(ring, key)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad(identity, cause, key),
            },
        )
        .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    Ok(EncryptedSecret {
        key_id: key.into(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

fn decrypt(
    ring: &CredentialKeyRing,
    row: &StoredRow,
) -> Result<Option<RevocationMaterial>, ManagedStoreError> {
    let (Some(key), Some(nonce), Some(ciphertext)) = (&row.key, &row.nonce, &row.ciphertext) else {
        return Ok(None);
    };
    let nonce: [u8; 12] = nonce
        .as_slice()
        .try_into()
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let plaintext = cipher(ring, key)?
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad(row.identity(), &row.cause, key),
            },
        )
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let crate::ObjectOnly(material): crate::ObjectOnly<RevocationMaterial> =
        serde_json::from_slice(&plaintext)
            .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    if !material.well_formed() {
        return Err(ManagedStoreError::CredentialDecryptFailed);
    }
    Ok(Some(material))
}

fn invalid_row() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("OAuth revocation row is invalid".into())
}

pub(super) fn decode(
    ring: &CredentialKeyRing,
    row: StoredRow,
) -> Result<RevocationRow, ManagedStoreError> {
    let material = decrypt(ring, &row)?;
    Ok(RevocationRow {
        cause: RevocationCause::parse(&row.cause).ok_or_else(invalid_row)?,
        state: RemoteRevocation::parse_stored(&row.state).ok_or_else(invalid_row)?,
        id: row.id,
        owner: row.owner,
        registration: row.registration,
        fingerprint: row.fingerprint,
        family_id: row.family_id,
        refresh_attempt: row.refresh_attempt,
        due_at: row.due_at,
        material,
    })
}

/// Stores a new revocation, with each of its tokens due at once, and
/// returns its ID.
pub(crate) async fn insert(
    conn: &Session,
    ring: &CredentialKeyRing,
    new: NewRevocation<'_>,
) -> Result<String, ManagedStoreError> {
    let id = Uuid::new_v4().to_string();
    let cause = new.cause.as_str();
    let KeptFamily {
        family_id,
        refresh_attempt,
        material,
    } = new.family;
    let encrypted = encrypt(
        ring,
        (
            &id,
            new.owner,
            new.registration,
            new.fingerprint,
            &family_id,
        ),
        cause,
        &material,
        ring.active_key_id(),
    )?;
    let at = now_string();
    conn.execute(
        &format!(
            "INSERT INTO oauth_revocations({COLUMNS},created_at,updated_at,payload_version)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13,1)"
        ),
        bind![
            id,
            new.owner,
            new.registration,
            new.fingerprint,
            family_id,
            cause,
            material.state().as_str(),
            refresh_attempt,
            material.next_due(new.now),
            encrypted.key_id,
            encrypted.nonce,
            encrypted.ciphertext,
            at,
        ],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(id)
}

/// Rewrites `row`'s state, refresh attempt, schedule and payload under the
/// active key, or erases the payload once `material` is `None`.
async fn write(
    conn: &Session,
    ring: &CredentialKeyRing,
    row: &RevocationRow,
) -> Result<(), ManagedStoreError> {
    let encrypted = row
        .material
        .as_ref()
        .map(|material| {
            encrypt(
                ring,
                row.identity(),
                row.cause.as_str(),
                material,
                ring.active_key_id(),
            )
        })
        .transpose()?;
    conn.execute(
        "UPDATE oauth_revocations
         SET state=$2, refresh_attempt_id=$3, due_at=$4, payload_version=$5, key_id=$6, nonce=$7,
             ciphertext=$8, updated_at=$9
         WHERE revocation_id=$1",
        bind![
            row.id,
            row.state.as_str(),
            row.refresh_attempt,
            row.due_at,
            encrypted.as_ref().map(|_| 1),
            encrypted.as_ref().map(|e| e.key_id.clone()),
            encrypted.as_ref().map(|e| e.nonce.clone()),
            encrypted.as_ref().map(|e| e.ciphertext.clone()),
            now_string(),
        ],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}

async fn read_one(
    conn: &Session,
    ring: &CredentialKeyRing,
    id: &str,
) -> Result<Option<RevocationRow>, ManagedStoreError> {
    conn.fetch_optional(
        &format!("SELECT {COLUMNS} FROM oauth_revocations WHERE revocation_id=$1"),
        bind![id],
        from_row,
    )
    .await
    .map_err(sql_unavailable)?
    .map(|row| decode(ring, row))
    .transpose()
}

/// Keeps every family of `owner`'s slots that a revoking registration
/// issued, then deletes the slots. Principal disablement calls it inside
/// its transaction, so the owner's connections end and their families are
/// kept atomically. Returns how many families it kept.
pub(super) async fn end_owner_slots(
    conn: &Session,
    capture: Option<&RevocationCapture>,
    owner: &str,
) -> Result<usize, ManagedStoreError> {
    let mut kept = 0;
    if let Some(capture) = capture {
        for (registration, state) in oauth::owner_slots(conn, &capture.ring, owner).await? {
            let Some(fingerprint) = capture.registrations.get(&registration) else {
                continue;
            };
            if state.config_fingerprint != *fingerprint {
                continue;
            }
            let now = oauth::clock(conn).await?;
            let Some(family) = crate::oauth::revocation::slot_family(&state, now) else {
                continue;
            };
            insert(
                conn,
                &capture.ring,
                NewRevocation {
                    owner,
                    registration: &registration,
                    fingerprint,
                    cause: RevocationCause::PrincipalDisabled,
                    family,
                    now,
                },
            )
            .await?;
            kept += 1;
        }
    }
    conn.execute(
        "DELETE FROM oauth_slots WHERE owner_principal_id=$1",
        bind![owner],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(kept)
}

/// Every revocation still holding tokens decrypts under `ring`.
pub(super) async fn check_ready(
    conn: &Session,
    ring: Option<&CredentialKeyRing>,
) -> Result<(), ManagedStoreError> {
    let statement =
        &format!("SELECT {COLUMNS} FROM oauth_revocations WHERE ciphertext IS NOT NULL");
    let rows = collect_rows(
        conn.fetch(statement, bind![], from_row)
            .await
            .map_err(sql_unavailable)?,
    )?;
    for row in rows {
        let ring = ring.ok_or_else(|| {
            ManagedStoreError::EncryptionKeyMissing(row.key.clone().unwrap_or_default())
        })?;
        decode(ring, row)?;
    }
    Ok(())
}

/// Re-encrypt revocations and deposited successors, keeping their state,
/// schedule and outcomes. A busy permit skips its receipt for this pass.
/// Return that conflict so the operator knows to retry before key retirement.
pub(super) async fn rewrap(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    from: &str,
    to: &str,
) -> Result<(u64, u64), ManagedStoreError> {
    let statement = format!(
        "SELECT {COLUMNS} FROM oauth_revocations
         WHERE key_id=$1 AND ($2 IS NULL OR revocation_id>$2)
         ORDER BY revocation_id LIMIT $3 FOR UPDATE"
    );
    let mut pages = rewrap::Pages::<String>::new(
        store,
        from,
        "SELECT count(*) FROM oauth_revocations WHERE key_id=$1",
    )
    .await?;
    while let Some((transaction, after, limit)) = pages.next().await? {
        let tx = &transaction;
        let result = async {
            let rows = tx
                .fetch(&statement, bind![from, after, limit], from_row)
                .await?;
            let mut ids = Vec::new();
            let mut changes = rewrap::Changes::default();
            for row in rows {
                let row = row?;
                let material = decrypt(ring, &row)?.ok_or_else(invalid_row)?;
                let encrypted = encrypt(ring, row.identity(), &row.cause, &material, to)?;
                changes.push(row.nonce.ok_or_else(invalid_row)?, encrypted);
                ids.push(row.id);
            }
            let written = tx
                .execute(
                    "UPDATE oauth_revocations AS m
                 SET key_id=$2, nonce=p.nonce, ciphertext=p.ciphertext
                 FROM unnest($3,$4,$5,$6) AS p(id,previous,nonce,ciphertext)
                 WHERE m.revocation_id=p.id AND m.key_id=$1 AND m.nonce=p.previous",
                    bind![
                        from,
                        to,
                        ids,
                        changes.previous,
                        changes.nonces,
                        changes.ciphertexts
                    ],
                )
                .await?;
            changes.checked(ids.pop(), written)
        }
        .await;
        pages.finish(transaction, result).await?;
    }
    let (written, conflicts) = pages.counts();
    let mut pages = rewrap::Pages::<Uuid>::new(
        store,
        from,
        "SELECT count(*) FROM main.oauth_refresh_results WHERE key_id=$1",
    )
    .await?;
    while let Some((transaction, after, limit)) = pages.next().await? {
        let tx = &transaction;
        let result = async {
            let (last, visited, written) =
                late_return::rewrap(tx.raw(), ring, from, to, after.copied(), limit)
                    .await
                    .map_err(|error| match error {
                        late_return::Error::Driver(error) => ManagedStoreError::from(error),
                        late_return::Error::Crypto(error) => error,
                        _ => ManagedStoreError::CredentialDecryptFailed,
                    })?;
            Ok(rewrap::Page {
                last,
                visited,
                written,
            })
        }
        .await;
        pages.finish(transaction, result).await?;
    }
    let (returns, return_conflicts) = pages.counts();
    Ok((written + returns, conflicts + return_conflicts))
}

/// A removed or replaced registration can no longer safely revoke. Clear
/// both the correlation and its deposit capability before that configuration
/// can be selected again. OAuth disablement removes every registration.
pub(super) async fn abandon_retired(conn: &Session, now: i64) -> Result<u64, ManagedStoreError> {
    let changed = conn
        .execute(
            "UPDATE oauth_revocations AS v
         SET state = CASE WHEN state = 'unconfirmed' OR refresh_attempt_id IS NOT NULL
                          THEN 'unconfirmed' ELSE 'failed' END,
             refresh_attempt_id=NULL, due_at=$1, payload_version=NULL, key_id=NULL,
             nonce=NULL, ciphertext=NULL, updated_at=$2
         WHERE (ciphertext IS NOT NULL OR refresh_attempt_id IS NOT NULL)
           AND NOT EXISTS (SELECT 1 FROM oauth_registrations r
             WHERE r.registration_id=v.registration_id AND r.fingerprint=v.config_fingerprint)",
            bind![
                now + crate::oauth::revocation::RETENTION_SECONDS,
                now_string()
            ],
        )
        .await?;
    conn.execute(
        "DELETE FROM oauth_refresh_permits AS p WHERE NOT EXISTS (
             SELECT 1 FROM oauth_registrations r WHERE r.registration_id=p.registration_id
               AND r.fingerprint=p.config_fingerprint)",
        bind![],
    )
    .await?;
    Ok(changed)
}

impl ManagedStore {
    /// The stored states of `owner`'s `registration` revocations.
    pub(crate) async fn oauth_revocation_states(
        &self,
        owner: &str,
        registration: &str,
    ) -> Result<Vec<RemoteRevocation>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let statement = "SELECT state FROM oauth_revocations
                 WHERE owner_principal_id=$1 AND registration_id=$2";
            let states = collect_rows(
                conn.fetch(statement, bind![owner, registration], |row| {
                    row.get::<String>(0)
                })
                .await
                .map_err(sql_unavailable)?,
            )?;
            states
                .iter()
                .map(|state| RemoteRevocation::parse_stored(state).ok_or_else(invalid_row))
                .collect()
        }
        .await;
        conn.finish(result).await
    }

    /// The states of every revocation of `owner`'s families, by
    /// registration, configured or not.
    pub(crate) async fn oauth_revocation_states_by_registration(
        &self,
        owner: &str,
    ) -> Result<BTreeMap<String, Vec<RemoteRevocation>>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let statement = "SELECT registration_id,state FROM oauth_revocations
                 WHERE owner_principal_id=$1";
            let rows = collect_rows(
                conn.fetch(statement, bind![owner], |row| {
                    Ok((row.get::<String>(0)?, row.get::<String>(1)?))
                })
                .await
                .map_err(sql_unavailable)?,
            )?;
            let mut states = BTreeMap::<String, Vec<RemoteRevocation>>::new();
            for (registration, state) in rows {
                states
                    .entry(registration)
                    .or_default()
                    .push(RemoteRevocation::parse_stored(&state).ok_or_else(invalid_row)?);
            }
            Ok(states)
        }
        .await;
        conn.finish(result).await
    }

    /// Up to `limit` revocations due at `now`, earliest first.
    pub(crate) async fn oauth_revocations_due(
        &self,
        now: i64,
        limit: usize,
    ) -> Result<Vec<String>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let statement = "SELECT revocation_id FROM oauth_revocations
                 WHERE due_at<=$1 AND ciphertext IS NOT NULL
                 ORDER BY due_at, revocation_id LIMIT $2";
            collect_rows(
                conn.fetch(statement, bind![now, limit as i64], |row| row.get(0))
                    .await
                    .map_err(sql_unavailable)?,
            )
        }
        .await;
        conn.finish(result).await
    }

    /// Read the earliest outstanding due date and the database clock together.
    pub(crate) async fn oauth_revocation_next_due(
        &self,
    ) -> Result<(Option<i64>, i64), ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            conn.fetch_one(
                "SELECT MIN(due_at), floor(extract(epoch FROM clock_timestamp()))::bigint
                   FROM oauth_revocations WHERE ciphertext IS NOT NULL",
                bind![],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .await
            .map_err(sql_unavailable)
        }
        .await;
        conn.finish(result).await
    }

    /// Deletes the finished revocations whose answering period ended.
    pub(crate) async fn oauth_revocations_prune(&self, now: i64) -> Result<u64, ManagedStoreError> {
        let conn = self.begin(Class::Exclusive).await?;
        let result = async {
            let deleted = conn
                .execute(
                    "DELETE FROM oauth_revocations AS v WHERE ciphertext IS NULL AND due_at<=$1
                 AND NOT EXISTS (SELECT 1 FROM oauth_refresh_permits p
                     WHERE p.attempt_id::text=v.refresh_attempt_id
                       AND p.owner_principal_id=v.owner_principal_id
                       AND p.registration_id=v.registration_id
                       AND p.config_fingerprint=v.config_fingerprint
                       AND p.family_id=v.family_id)",
                    bind![now],
                )
                .await
                .map_err(sql_unavailable)?;
            Ok(deleted as u64)
        }
        .await;
        conn.finish(result).await
    }

    pub(crate) async fn oauth_revocation_read(
        &self,
        ring: &CredentialKeyRing,
        id: &str,
    ) -> Result<Option<RevocationRow>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = read_one(&conn, ring, id).await;
        conn.finish(result).await
    }

    /// Applies `change` to revocation `id` as it is now, in one transaction,
    /// and returns the stored result.
    pub(crate) async fn oauth_revocation_update(
        &self,
        ring: &CredentialKeyRing,
        id: &str,
        change: impl FnOnce(&mut RevocationRow),
    ) -> Result<Option<RevocationRow>, ManagedStoreError> {
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let Some(mut row) = read_one(&tx, ring, id).await? else {
                return Ok(None);
            };
            change(&mut row);
            write(&tx, ring, &row).await?;
            Ok(Some(row))
        }
        .await;
        if matches!(result, Ok(None)) {
            tx.rollback().await?;
            return Ok(None);
        }
        tx.finish(result).await
    }

    /// Applies `change`, in one transaction, to the revocation of
    /// `owner`'s `registration` family `family` that still names refresh
    /// attempt `attempt`, whether or not it holds tokens any more, and
    /// returns the stored result. `None` when no revocation names it.
    pub(crate) async fn oauth_revocation_settle(
        &self,
        ring: &CredentialKeyRing,
        (owner, registration, family): (&str, &str, &str),
        attempt: &str,
        permit: Option<&late_return::Permit>,
        change: impl FnOnce(&mut RevocationRow, i64) -> Result<(), ManagedStoreError>,
    ) -> Result<Option<RevocationRow>, OAuthError> {
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let Some(stored) = tx
                .fetch_optional(
                    &format!(
                        "SELECT {COLUMNS} FROM oauth_revocations
                     WHERE owner_principal_id=$1 AND registration_id=$2 AND family_id=$3
                       AND refresh_attempt_id=$4"
                    ),
                    bind![owner, registration, family, attempt],
                    from_row,
                )
                .await
                .map_err(sql_unavailable)?
            else {
                return Ok(None);
            };
            let mut row = decode(ring, stored)?;
            oauth::check_configuration(&tx, registration, &row.fingerprint).await?;
            if let Some(permit) = permit {
                let b = &permit.identity.binding;
                if b.owner != owner
                    || b.registration != registration
                    || b.family_id != family
                    || b.fingerprint != row.fingerprint
                    || permit.identity.attempt_id.to_string() != attempt
                {
                    return Err(OAuthError::Stale);
                }
                permit.finish(tx.raw()).await?;
            }
            change(&mut row, oauth::clock(&tx).await?)?;
            write(&tx, ring, &row).await?;
            Ok(Some(row))
        }
        .await;
        if matches!(result, Ok(None)) {
            tx.rollback().await?;
            return Ok(None);
        }
        oauth::finish(tx, result).await
    }

    /// Lets principal disablement keep revoking registrations' families:
    /// the active OAuth configuration sets it, and disablement clears it.
    pub(crate) fn configure_oauth_revocation(&self, capture: Option<RevocationCapture>) {
        *self.oauth_revocation.lock().unwrap() = capture;
    }

    pub(super) fn oauth_revocation_capture(&self) -> Option<RevocationCapture> {
        self.oauth_revocation.lock().unwrap().clone()
    }

    /// Test support: makes every revocation still holding tokens due now,
    /// with each of its pending tokens, as if every retry wait had ended.
    /// A refresh still awaited keeps its expiry. Decrypts with the key ring
    /// the active OAuth configuration set. Returns how many it changed.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn oauth_revocations_due_now(&self) -> Result<usize, ManagedStoreError> {
        let ring = self
            .oauth_revocation_capture()
            .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing("oauth".into()))?
            .ring;
        let ids: Vec<String> = {
            let conn = self.begin(Class::Snapshot).await?;
            let statement =
                "SELECT revocation_id FROM oauth_revocations WHERE ciphertext IS NOT NULL";
            let result =
                async { collect_rows(conn.fetch(statement, bind![], |row| row.get(0)).await?) }
                    .await;
            conn.finish(result).await?
        };
        for id in &ids {
            self.oauth_revocation_update(&ring, id, |row| {
                if let Some(material) = row.material.as_mut() {
                    material.make_due();
                }
                row.due_at = 0;
            })
            .await?;
        }
        Ok(ids.len())
    }
}

#[cfg(test)]
#[path = "oauth_revocation_tests.rs"]
mod tests;
