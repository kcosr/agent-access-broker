use super::*;

/// One human's identity-token row: whether a secret is configured and the
/// path settings, which secret writes keep.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdentityTokenMetadata {
    pub principal_id: String,
    pub configured: bool,
    pub enabled: bool,
    pub read_only: bool,
    pub revision: i64,
    pub updated_at: String,
}

/// A change to the identity token's path settings; absent fields keep their value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdentityTokenSettingsUpdate {
    pub enabled: Option<bool>,
    pub read_only: Option<bool>,
}

impl ManagedStore {
    pub fn configure_identity_token_encryption(&self, key_ring: Option<CredentialKeyRing>) {
        *self.identity_key_ring.lock().unwrap() = key_ring;
    }

    /// Completes a new human's row, which the creation trigger made: with a
    /// key ring, a generated secret is written into it.
    pub(super) async fn initialize_identity_token(
        &self,
        conn: &Session,
        principal: &str,
        kind: &str,
    ) -> Result<(), ManagedStoreError> {
        if kind != "user" {
            return Ok(());
        }
        // Standalone store consumers opt into encrypted inventory through configuration.
        let keys = self.identity_key_ring.lock().unwrap().clone();
        match keys.as_ref() {
            Some(ring) => set_token(conn, ring, principal, &Uuid::new_v4().to_string()).await,
            None => require_row(conn, principal).await,
        }
    }

    pub async fn identity_token_metadata(
        &self,
        principal: &str,
    ) -> Result<IdentityTokenMetadata, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async { metadata(&conn, principal).await }.await;
        conn.finish(result).await
    }

    pub async fn set_identity_token(
        &self,
        principal: &str,
        token: &str,
        ring: &CredentialKeyRing,
    ) -> Result<IdentityTokenMetadata, ManagedStoreError> {
        let tx = self.begin(Class::Exclusive).await?;
        let mut change = request_snapshot::Change::Principal(principal.to_owned());
        let staged = async {
            require_interactive_principal(&principal_by_id_without_groups(&tx, principal).await?)?;
            identity_access::identity_access_conn(&tx, principal).await?;
            set_token(&tx, ring, principal, token).await?;
            let collides_other_key: bool = tx
                .fetch_one(
                    "SELECT EXISTS (SELECT 1 FROM access_keys
                      WHERE origin='application' AND broker_tools_fingerprint=$1
                        AND principal_id<>$2)",
                    bind![
                        format!("sha256:{}", sha256_hex(token.as_bytes())),
                        principal
                    ],
                    |row| row.get(0),
                )
                .await
                .map_err(sql_unavailable)?;
            if collides_other_key {
                change = request_snapshot::Change::All;
            }
            let result = metadata(&tx, principal).await?;
            Ok(result)
        }
        .await;
        tx.changing(change).finish(staged).await
    }

    pub async fn reveal_identity_token(
        &self,
        principal: &str,
        ring: &CredentialKeyRing,
    ) -> Result<String, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
        require_interactive_principal(&principal_by_id_without_groups(&conn, principal).await?)?;
        let (key, nonce, ciphertext): (String, Vec<u8>, Vec<u8>) = conn.fetch_optional(
            "SELECT key_id, nonce, ciphertext FROM principal_identity_tokens WHERE principal_id=$1 AND fingerprint IS NOT NULL", bind![principal],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).await.map_err(sql_unavailable)?.ok_or_else(|| input_invalid("identity token is not configured"))?;
        decrypt(ring, principal, &key, &nonce, &ciphertext)
    }.await;
        conn.finish(result).await
    }

    pub async fn remove_identity_token(
        &self,
        principal: &str,
    ) -> Result<IdentityTokenMetadata, ManagedStoreError> {
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
            require_interactive_principal(&principal_by_id_without_groups(&tx, principal).await?)?;
            identity_access::identity_access_conn(&tx, principal).await?;
            let changed = tx
            .execute(
                "UPDATE principal_identity_tokens SET fingerprint=NULL, key_id=NULL, nonce=NULL,
                 ciphertext=NULL, revision=revision+1, updated_at=$2 WHERE principal_id=$1",
                bind![principal, now_string()],
            )
            .await
            .map_err(sql_unavailable)?;
            require_updated(changed)?;
            let result = metadata(&tx, principal).await?;
            Ok(result)
        }
        .await;
        tx.changing(request_snapshot::Change::Principal(principal.to_owned()))
            .finish(staged)
            .await
    }

    /// Changes the token's path settings, never its secret. A change advances
    /// the revision once, which ends fingerprint sessions; a no-op writes
    /// nothing. Returns the metadata before and after, read in the transaction.
    pub async fn update_identity_token_settings(
        &self,
        principal: &str,
        update: IdentityTokenSettingsUpdate,
        expected_revision: i64,
    ) -> Result<(IdentityTokenMetadata, IdentityTokenMetadata), ManagedStoreError> {
        validate_principal_id(principal)?;
        if update.enabled.is_none() && update.read_only.is_none() {
            return Err(input_invalid(
                "identity token update requires enabled or readOnly",
            ));
        }
        if expected_revision < 1 {
            return Err(input_invalid("expectedRevision must be positive"));
        }
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
            require_interactive_principal(&principal_by_id_without_groups(&tx, principal).await?)?;
            identity_access::identity_access_conn(&tx, principal).await?;
            let before = metadata(&tx, principal).await?;
            if before.revision != expected_revision {
                return Err(ManagedStoreError::IdentityVersionConflict);
            }
            let enabled = update.enabled.unwrap_or(before.enabled);
            let read_only = update.read_only.unwrap_or(before.read_only);
            if (enabled, read_only) != (before.enabled, before.read_only) {
                let changed = tx
                    .execute(
                        "UPDATE principal_identity_tokens SET enabled=$2, read_only=$3,
                     revision=revision+1, updated_at=$4 WHERE principal_id=$1",
                        bind![principal, enabled, read_only, now_string()],
                    )
                    .await
                    .map_err(sql_unavailable)?;
                require_updated(changed)?;
            }
            let after = metadata(&tx, principal).await?;
            Ok((before, after))
        }
        .await;
        tx.changing(request_snapshot::Change::Principal(principal.to_owned()))
            .finish(staged)
            .await
    }

    #[cfg(test)]
    pub async fn resolve_identity_fingerprint(
        &self,
        fingerprint: &str,
        registration: &(dyn Fn(&str) -> Option<crate::ApplicationRegistration> + Sync),
        access_key_types: &crate::AccessKeyTypes,
    ) -> Result<(PrincipalRecord, Vec<String>), ManagedStoreError> {
        let resolved = self
            .resolve_identity_fingerprint_with_proof(fingerprint, registration, access_key_types)
            .await?;
        Ok((resolved.principal, resolved.policy_groups))
    }
}

async fn metadata(
    conn: &Session,
    principal: &str,
) -> Result<IdentityTokenMetadata, ManagedStoreError> {
    require_interactive_principal(&principal_by_id_without_groups(conn, principal).await?)?;
    conn.fetch_optional(
        "SELECT fingerprint IS NOT NULL, enabled, read_only, revision, updated_at
         FROM principal_identity_tokens WHERE principal_id=$1",
        bind![principal],
        |row| {
            Ok(IdentityTokenMetadata {
                principal_id: principal.into(),
                configured: row.get(0)?,
                enabled: row.get(1)?,
                read_only: row.get(2)?,
                revision: row.get(3)?,
                updated_at: row.get(4)?,
            })
        },
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or_else(missing_row)
}
/// Every human has exactly one row. A missing row is corruption, never a
/// not-configured default, and no operation recreates it.
pub(super) fn missing_row() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("human identity token inventory is missing".into())
}
async fn require_row(conn: &Session, principal: &str) -> Result<(), ManagedStoreError> {
    let exists: bool = conn
        .fetch_one(
            "SELECT EXISTS(SELECT 1 FROM principal_identity_tokens WHERE principal_id=$1)",
            bind![principal],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if !exists {
        return Err(missing_row());
    }
    Ok(())
}
fn require_updated(changed: u64) -> Result<(), ManagedStoreError> {
    if changed == 0 {
        return Err(missing_row());
    }
    Ok(())
}
fn aad(principal: &str, key: &str) -> String {
    format!("aw-identity-token:v1:{}:{principal}:{key}", principal.len())
}
fn encrypt(
    ring: &CredentialKeyRing,
    principal: &str,
    key: &str,
    token: &str,
) -> Result<EncryptedSecret, ManagedStoreError> {
    let key_bytes = ring
        .keys
        .get(key)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(key.into()))?;
    let cipher = Aes256Gcm::new_from_slice(key_bytes)
        .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: token.as_bytes(),
                aad: aad(principal, key).as_bytes(),
            },
        )
        .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    Ok(EncryptedSecret {
        key_id: key.into(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}
pub(super) fn decrypt(
    ring: &CredentialKeyRing,
    principal: &str,
    key: &str,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<String, ManagedStoreError> {
    let key_bytes = ring
        .keys
        .get(key)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(key.into()))?;
    let cipher = Aes256Gcm::new_from_slice(key_bytes)
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let nonce: [u8; 12] = nonce
        .try_into()
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let value = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: aad(principal, key).as_bytes(),
            },
        )
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    String::from_utf8(value).map_err(|_| ManagedStoreError::CredentialDecryptFailed)
}
async fn set_token(
    conn: &Session,
    ring: &CredentialKeyRing,
    principal: &str,
    token: &str,
) -> Result<(), ManagedStoreError> {
    if token.len() < 32
        || token.len() > 4096
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return Err(input_invalid(
            "identity token must be 32-4096 RFC 9110 token bytes",
        ));
    }
    // An access key registered here would be accepted by fingerprint
    // whatever its expiry or revocation.
    if has_access_key_prefix(token) {
        return Err(input_invalid(
            "identity token must not start with the reserved access-key prefix",
        ));
    }
    let fingerprint = format!("sha256:{}", sha256_hex(token.as_bytes()));
    let encrypted = encrypt(ring, principal, ring.active_key_id(), token)?;
    // Only the secret columns change, so the path settings survive rotation.
    let changed = conn
        .execute(
            "UPDATE principal_identity_tokens SET fingerprint=$2, key_id=$3, nonce=$4,
             ciphertext=$5, revision=revision+1, updated_at=$6 WHERE principal_id=$1",
            bind![
                principal,
                fingerprint,
                encrypted.key_id,
                encrypted.nonce,
                encrypted.ciphertext,
                now_string()
            ],
        )
        .await
        .map_err(|error| match error {
            ref e if e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) => {
                input_invalid("identity token is already assigned")
            }
            other => sql_unavailable(other),
        })?;
    require_updated(changed)
}
pub(super) async fn check_ready(
    conn: &Session,
    ring: Option<&CredentialKeyRing>,
) -> Result<(), ManagedStoreError> {
    let stmt = "SELECT principal_id,key_id,nonce,ciphertext,fingerprint FROM principal_identity_tokens WHERE fingerprint IS NOT NULL";
    let rows = conn
        .fetch(stmt, bind![], |r| {
            Ok((
                r.get::<String>(0)?,
                r.get::<String>(1)?,
                r.get::<Vec<u8>>(2)?,
                r.get::<Vec<u8>>(3)?,
                r.get::<String>(4)?,
            ))
        })
        .await
        .map_err(sql_unavailable)?;
    for row in rows {
        let (p, k, n, c, h) = row.map_err(sql_unavailable)?;
        let ring = ring.ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(k.clone()))?;
        let token = decrypt(ring, &p, &k, &n, &c)?;
        check_token(&p, &token, &h)?;
    }
    Ok(())
}

fn check_token(p: &str, token: &str, fingerprint: &str) -> Result<(), ManagedStoreError> {
    if format!("sha256:{}", sha256_hex(token.as_bytes())) != fingerprint {
        return Err(ManagedStoreError::CredentialDecryptFailed);
    }
    // A value stored before the prefix was reserved is refused here, so
    // the Broker does not serve while it could be accepted by fingerprint.
    if has_access_key_prefix(token) {
        return Err(ManagedStoreError::CredentialInvalid(format!(
            "the identity token of principal {p} starts with the reserved access-key prefix; remove or replace it"
        )));
    }
    Ok(())
}

pub(super) async fn rewrap(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    from: &str,
    to: &str,
) -> Result<u64, ManagedStoreError> {
    let mut pages = rewrap::Pages::<String>::new(
        store,
        from,
        "SELECT count(*) FROM principal_identity_tokens WHERE key_id=$1",
    )
    .await?;
    while let Some((transaction, after, limit)) = pages.next().await? {
        let tx = &transaction;
        let result = async {
            let rows = tx
                .fetch(
                    "SELECT principal_id,revision,nonce,ciphertext,fingerprint
                 FROM principal_identity_tokens WHERE key_id=$1 AND ($2 IS NULL OR principal_id>$2)
                 ORDER BY principal_id LIMIT $3 FOR UPDATE",
                    bind![from, after, limit],
                    |r| {
                        Ok((
                            r.get::<String>(0)?,
                            r.get::<i64>(1)?,
                            r.get::<Vec<u8>>(2)?,
                            r.get::<Vec<u8>>(3)?,
                            r.get::<String>(4)?,
                        ))
                    },
                )
                .await?;
            let mut ids = Vec::new();
            let mut revisions = Vec::new();
            let mut changes = rewrap::Changes::default();
            for row in rows {
                let (principal, revision, nonce, ciphertext, fingerprint) = row?;
                let raw =
                    zeroize::Zeroizing::new(decrypt(ring, &principal, from, &nonce, &ciphertext)?);
                check_token(&principal, &raw, &fingerprint)?;
                changes.push(nonce, encrypt(ring, &principal, to, &raw)?);
                ids.push(principal);
                revisions.push(revision);
            }
            let written = tx
                .execute(
                    "UPDATE principal_identity_tokens AS m
                 SET key_id=$2, nonce=p.nonce, ciphertext=p.ciphertext
                 FROM unnest($3,$4,$5,$6,$7) AS p(id,revision,previous,nonce,ciphertext)
                 WHERE m.principal_id=p.id AND m.revision=p.revision
                   AND m.key_id=$1 AND m.nonce=p.previous",
                    bind![
                        from,
                        to,
                        ids,
                        revisions,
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
    let (written, _) = pages.counts();
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn store() -> (tempfile::TempDir, ManagedStore, CredentialKeyRing) {
        let dir = tempfile::TempDir::new().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let ring = CredentialKeyRing {
            active_key: "one".into(),
            keys: Arc::new(BTreeMap::from([
                ("one".into(), [1; 32]),
                ("two".into(), [2; 32]),
            ])),
        };
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        store.configure_identity_token_encryption(Some(ring.clone()));
        (dir, store, ring)
    }
    async fn user(store: &ManagedStore, id: &str) {
        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: id.into(),
                    kind: "user".into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn rewrap_rolls_back_a_short_update_and_retries_only_unchanged_key_pages() {
        fn require_send<F: Future + Send>(future: F) -> F {
            future
        }
        let (_dir, store, ring) = store().await;
        for id in 0..65 {
            user(&store, &format!("person-{id:03}")).await;
        }
        let first = store.identity_token_metadata("person-000").await.unwrap();
        let last = store
            .reveal_identity_token("person-064", &ring)
            .await
            .unwrap();
        let db = store.pg_client().await;
        // A dropped row in the second batch must fail the entire page even
        // when PostgreSQL reports a successful command for the other rows.
        db.batch_execute(
            "CREATE FUNCTION main.skip_one_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF OLD.principal_id = 'person-048' THEN RETURN NULL; END IF;
               RETURN NEW;
             END; $$;
             CREATE TRIGGER skip_one_rotation BEFORE UPDATE OF key_id ON main.principal_identity_tokens
             FOR EACH ROW EXECUTE FUNCTION main.skip_one_rotation()",
        ).await.unwrap();
        let result = require_send(store.rewrap_credentials(&ring, "one", "two", "admin")).await;
        assert!(matches!(result, Err(ManagedStoreError::VersionConflict)));
        db.batch_execute(
            "DROP TRIGGER skip_one_rotation ON main.principal_identity_tokens;
             DROP FUNCTION main.skip_one_rotation()",
        )
        .await
        .unwrap();
        let split = db.query_one(
            "SELECT count(*) FILTER (WHERE key_id='two'), max(principal_id) FILTER (WHERE key_id='two')
               FROM main.principal_identity_tokens",
            &[],
        ).await.unwrap();
        assert_eq!(split.get::<_, i64>(0), 32);
        assert_eq!(split.get::<_, String>(1), "person-031");
        store.check_ready(Some(&ring)).await.unwrap();
        assert_eq!(
            store.active_credential_key_ids().await.unwrap(),
            ["one", "two"]
        );
        for (from, count) in [("one", 33), ("one", 0), ("two", 65)] {
            let summary = store
                .rewrap_credentials(&ring, from, "two", "admin")
                .await
                .unwrap();
            assert_eq!((summary.rewrapped, summary.conflicts), (count, 0));
        }
        assert_eq!(store.active_credential_key_ids().await.unwrap(), ["two"]);
        let two = CredentialKeyRing {
            active_key: "two".into(),
            keys: Arc::new(BTreeMap::from([("two".into(), [2; 32])])),
        };
        store.check_ready(Some(&two)).await.unwrap();
        assert_eq!(
            first,
            store.identity_token_metadata("person-000").await.unwrap()
        );
        assert!(
            last == store
                .reveal_identity_token("person-064", &two)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn inventory_refuses_the_access_key_prefix_on_write_and_at_readiness() {
        let (_dir, store, ring) = store().await;
        user(&store, "alice").await;
        let before = store.identity_token_metadata("alice").await.unwrap();
        // A well-formed access key, and any other value with its prefix.
        for token in [
            "aab_ak_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v".to_string(),
            format!("aab_ak_{}", "x".repeat(40)),
            format!("aab_ak_{}", "y".repeat(25)),
        ] {
            assert!(matches!(
                store.set_identity_token("alice", &token, &ring).await,
                Err(ManagedStoreError::InputInvalid(message)) if message.contains("access-key prefix")
            ));
        }
        assert_eq!(
            store.identity_token_metadata("alice").await.unwrap(),
            before
        );
        store.check_ready(Some(&ring)).await.unwrap();

        // A value stored before the prefix was reserved keeps the store from
        // being ready, so it cannot be accepted by fingerprint.
        let stored = "aab_ak_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v";
        let encrypted = encrypt(&ring, "alice", ring.active_key_id(), stored).unwrap();
        store
            .pg_client()
            .await
            .execute(
                "UPDATE principal_identity_tokens SET fingerprint=$2, key_id=$3, nonce=$4,
                 ciphertext=$5 WHERE principal_id=$1",
                &[
                    &"alice",
                    &format!("sha256:{}", sha256_hex(stored.as_bytes())),
                    &encrypted.key_id,
                    &encrypted.nonce,
                    &encrypted.ciphertext,
                ],
            )
            .await
            .unwrap();
        assert!(matches!(
            store.check_ready(Some(&ring)).await,
            Err(ManagedStoreError::CredentialInvalid(message))
                if message.contains("alice") && !message.contains(stored)
        ));
        store.remove_identity_token("alice").await.unwrap();
        store.check_ready(Some(&ring)).await.unwrap();
    }
    #[tokio::test]
    async fn generated_inventory_is_uuid_encrypted_unique_and_pause_survives_rotation() {
        let (_dir, store, ring) = store().await;
        user(&store, "alice").await;
        user(&store, "bob").await;
        let raw = store.reveal_identity_token("alice", &ring).await.unwrap();
        let uuid = Uuid::parse_str(&raw).unwrap();
        assert_eq!(uuid.get_version_num(), 4);
        assert_eq!(uuid.to_string(), raw);
        let hash = format!("sha256:{}", sha256_hex(raw.as_bytes()));
        assert_eq!(
            store
                .resolve_identity_fingerprint(&hash, &|_| None, &crate::AccessKeyTypes::default())
                .await
                .unwrap()
                .0
                .principal_id,
            "alice"
        );
        assert!(store.set_identity_token("bob", &raw, &ring).await.is_err());
        assert!(
            !serde_json::to_string(&store.identity_token_metadata("alice").await.unwrap())
                .unwrap()
                .contains(&raw)
        );
        assert!(!format!("{:?}", store).contains(&raw));
        let version = store.identity_access("alice").await.unwrap().version;
        store
            .set_identity_access_paused("alice", true, version, "admin")
            .await
            .unwrap();
        assert!(
            store
                .resolve_identity_fingerprint(&hash, &|_| None, &crate::AccessKeyTypes::default())
                .await
                .is_err()
        );
        store.remove_identity_token("alice").await.unwrap();
        store
            .set_identity_token("alice", &raw, &ring)
            .await
            .unwrap();
        assert!(store.identity_access("alice").await.unwrap().paused);
        assert!(
            store
                .resolve_identity_fingerprint(&hash, &|_| None, &crate::AccessKeyTypes::default())
                .await
                .is_err()
        );
        let version = store.identity_access("alice").await.unwrap().version;
        store
            .set_identity_access_paused("alice", false, version, "admin")
            .await
            .unwrap();
        assert!(
            store
                .resolve_identity_fingerprint(&hash, &|_| None, &crate::AccessKeyTypes::default())
                .await
                .is_ok()
        );
        store.set_principal_enabled("alice", false).await.unwrap();
        assert!(
            store
                .resolve_identity_fingerprint(&hash, &|_| None, &crate::AccessKeyTypes::default())
                .await
                .is_err()
        );
        store.set_principal_enabled("alice", true).await.unwrap();
        assert!(
            store
                .resolve_identity_fingerprint(&hash, &|_| None, &crate::AccessKeyTypes::default())
                .await
                .is_ok()
        );
        let conn = store.pg_client().await;
        let cipher: Vec<u8> = {
            let r = conn
                .query_one(
                    "SELECT ciphertext FROM principal_identity_tokens WHERE principal_id='alice'",
                    &[],
                )
                .await
                .unwrap();
            r.get(0)
        };
        assert!(!cipher.windows(raw.len()).any(|w| w == raw.as_bytes()));
    }
    #[tokio::test]
    async fn removal_survives_existing_principal_update_and_rewrap_preserves_lookup() {
        let (_dir, store, ring) = store().await;
        user(&store, "alice").await;
        let raw = store.reveal_identity_token("alice", &ring).await.unwrap();
        assert_eq!(
            store
                .rewrap_credentials(&ring, "one", "two", "admin")
                .await
                .unwrap()
                .rewrapped,
            1
        );
        let ring2 = CredentialKeyRing {
            active_key: "two".into(),
            keys: Arc::new(BTreeMap::from([("two".into(), [2; 32])])),
        };
        store.check_ready(Some(&ring2)).await.unwrap();
        assert_eq!(
            store.reveal_identity_token("alice", &ring2).await.unwrap(),
            raw
        );
        assert!(
            store
                .check_ready(Some(&CredentialKeyRing {
                    active_key: "one".into(),
                    keys: Arc::new(BTreeMap::from([("one".into(), [1; 32])]))
                }))
                .await
                .is_err()
        );
        store.remove_identity_token("alice").await.unwrap();
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "alice".into(),
                    kind: "user".into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        assert!(
            !store
                .identity_token_metadata("alice")
                .await
                .unwrap()
                .configured
        );
    }
    #[tokio::test]
    async fn import_validates_exact_bearer_bytes() {
        let (_dir, store, ring) = store().await;
        user(&store, "alice").await;
        for invalid in [
            "short".into(),
            format!("{}\n", Uuid::new_v4()),
            format!("{}=", Uuid::new_v4()),
            "x".repeat(4097),
        ] {
            assert!(
                store
                    .set_identity_token("alice", &invalid, &ring)
                    .await
                    .is_err()
            );
        }
    }
}
