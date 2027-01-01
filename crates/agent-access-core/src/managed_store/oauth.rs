//! Authenticated, typed OAuth slot snapshots. All family/cache/flow changes are one commit.
use super::*;
use crate::oauth::{OAuthBinding, OAuthError, OAuthManagementAdmission, SlotState};

fn aad(owner: &str, registration: &str, generation: &str, fingerprint: &str, key: &str) -> Vec<u8> {
    serde_json::to_vec(&(
        "broker-oauth-slot",
        1,
        owner,
        registration,
        generation,
        fingerprint,
        key,
    ))
    .expect("string tuple")
}

fn encrypt(
    ring: &CredentialKeyRing,
    owner: &str,
    registration: &str,
    state: &SlotState,
    key: &str,
) -> Result<EncryptedSecret, ManagedStoreError> {
    let plaintext =
        serde_json::to_vec(state).map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    encrypt_plaintext(
        ring,
        (owner, registration),
        (&state.generation, &state.config_fingerprint),
        &plaintext,
        key,
    )
}

fn encrypt_plaintext(
    ring: &CredentialKeyRing,
    (owner, registration): (&str, &str),
    (generation, fingerprint): (&str, &str),
    plaintext: &[u8],
    key: &str,
) -> Result<EncryptedSecret, ManagedStoreError> {
    let key_bytes = ring
        .keys
        .get(key)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(key.into()))?;
    let cipher = Aes256Gcm::new_from_slice(key_bytes)
        .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    if plaintext.len() > 1024 * 1024 - 16 {
        return Err(ManagedStoreError::CredentialEncryptFailed);
    }
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad(owner, registration, generation, fingerprint, key),
            },
        )
        .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    Ok(EncryptedSecret {
        key_id: key.into(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

pub(super) struct Row {
    pub(super) owner: String,
    pub(super) registration: String,
    pub(super) generation: String,
    pub(super) fingerprint: String,
    pub(super) key: String,
    pub(super) nonce: Vec<u8>,
    pub(super) ciphertext: Vec<u8>,
}
pub(super) fn from_row(r: &Record) -> Decoded<Row> {
    Ok(Row {
        owner: r.get(0)?,
        registration: r.get(1)?,
        generation: r.get(2)?,
        fingerprint: r.get(3)?,
        key: r.get(4)?,
        nonce: r.get(5)?,
        ciphertext: r.get(6)?,
    })
}
pub(super) fn decrypt(ring: &CredentialKeyRing, row: &Row) -> Result<SlotState, ManagedStoreError> {
    let key = ring
        .keys
        .get(&row.key)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(row.key.clone()))?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let nonce: [u8; 12] = row
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &row.ciphertext,
                aad: &aad(
                    &row.owner,
                    &row.registration,
                    &row.generation,
                    &row.fingerprint,
                    &row.key,
                ),
            },
        )
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let crate::ObjectOnly(state): crate::ObjectOnly<SlotState> =
        serde_json::from_slice(&plain).map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    if state.generation != row.generation || state.config_fingerprint != row.fingerprint {
        return Err(ManagedStoreError::CredentialDecryptFailed);
    }
    Ok(state)
}
/// Rewrites a stored slot's plaintext JSON in place, under the same
/// generation and fingerprint, as an earlier version might have stored it.
#[cfg(test)]
pub(crate) async fn edit_stored_slot_json(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    owner: &str,
    registration: &str,
    edit: impl FnOnce(&mut serde_json::Value),
) {
    let conn = store.begin(Class::Exclusive).await.unwrap();
    let row = conn
        .fetch_one(
            &format!(
                "SELECT {COLUMNS} FROM oauth_slots WHERE owner_principal_id=$1 AND registration_id=$2"
            ),
            bind![owner, registration],
            from_row,
        ).await
        .unwrap();
    let mut state = serde_json::to_value(decrypt(ring, &row).unwrap()).unwrap();
    edit(&mut state);
    let encrypted = encrypt_plaintext(
        ring,
        (owner, registration),
        (&row.generation, &row.fingerprint),
        &serde_json::to_vec(&state).unwrap(),
        &row.key,
    )
    .unwrap();
    conn.execute(
        "UPDATE oauth_slots SET nonce=$3, ciphertext=$4 WHERE owner_principal_id=$1 AND registration_id=$2",
        bind![owner, registration, encrypted.nonce, encrypted.ciphertext],
    ).await
    .unwrap();
    conn.commit().await.unwrap();
}

pub(super) const COLUMNS: &str =
    "owner_principal_id,registration_id,generation,config_fingerprint,key_id,nonce,ciphertext";

/// A configured registration as activation reconciles stored slots with
/// it.
pub(crate) struct ReconciledRegistration {
    pub(crate) fingerprint: String,
    pub(crate) credential_revision: String,
    /// Whether its dialect revokes the families the Broker ends.
    pub(crate) revokes: bool,
}

/// Every slot `owner` holds, decrypted, by registration.
pub(super) async fn owner_slots(
    conn: &Session,
    ring: &CredentialKeyRing,
    owner: &str,
) -> Result<Vec<(String, SlotState)>, ManagedStoreError> {
    let statement = &format!("SELECT {COLUMNS} FROM oauth_slots WHERE owner_principal_id=$1");
    let rows = collect_rows(
        conn.fetch(statement, bind![owner], from_row)
            .await
            .map_err(sql_unavailable)?,
    )?;
    rows.into_iter()
        .map(|row| Ok((row.registration.clone(), decrypt(ring, &row)?)))
        .collect()
}
pub(super) async fn read(
    conn: &Session,
    ring: &CredentialKeyRing,
    owner: &str,
    registration: &str,
) -> Result<Option<SlotState>, ManagedStoreError> {
    let row = conn
        .fetch_optional(
            &format!(
                "SELECT {COLUMNS} FROM oauth_slots
                WHERE owner_principal_id=$1 AND registration_id=$2"
            ),
            bind![owner, registration],
            from_row,
        )
        .await?;
    row.map(|r| decrypt(ring, &r)).transpose()
}
pub(super) async fn write(
    conn: &Session,
    ring: &CredentialKeyRing,
    owner: &str,
    registration: &str,
    state: &SlotState,
) -> Result<(), ManagedStoreError> {
    let encrypted = encrypt(ring, owner, registration, state, ring.active_key_id())?;
    conn.execute(
        "INSERT INTO oauth_slots(
           owner_principal_id, registration_id, generation, config_fingerprint,
           payload_version, key_id, nonce, ciphertext, updated_at, discovery_revision
         ) VALUES($1,$2,$3,$4,1,$5,$6,$7,$8,$9)
         ON CONFLICT(owner_principal_id,registration_id) DO UPDATE SET
           generation=excluded.generation, config_fingerprint=excluded.config_fingerprint,
           key_id=excluded.key_id, nonce=excluded.nonce, ciphertext=excluded.ciphertext,
           updated_at=excluded.updated_at, discovery_revision=excluded.discovery_revision",
        bind![
            owner,
            registration,
            state.generation,
            state.config_fingerprint,
            encrypted.key_id,
            encrypted.nonce,
            encrypted.ciphertext,
            now_string(),
            state.discovery_revision(),
        ],
    )
    .await?;
    Ok(())
}

pub(crate) async fn check_session(
    conn: &Session,
    owner: &str,
    session: &str,
) -> Result<(), OAuthError> {
    require_self_service(conn, owner)
        .await
        .map_err(|error| match error {
            ManagedStoreError::SelfServiceDisabled => OAuthError::SelfServiceDisabled,
            ManagedStoreError::PrincipalDisabled | ManagedStoreError::PrincipalNotFound => {
                OAuthError::Principal
            }
            other => other.into(),
        })?;
    let allowed: bool = conn
        .fetch_one(
            "SELECT EXISTS(
           SELECT 1 FROM browser_sessions s
           JOIN broker_tokens t ON t.token_id=s.token_id
           JOIN principal_login_methods l ON l.login_method_id=s.login_method_id
           WHERE s.token_id=$1 AND s.principal_id=$2 AND t.principal_id=$2
             AND t.token_class IN ('user_manage','admin')
             AND t.revoked_at IS NULL AND t.paused_at IS NULL
             AND (t.expires_at IS NULL OR t.expires_at>$3)
             AND l.status='active' AND s.password_change_required=0
         )",
            bind![session, owner, normalized_now_string()],
            |r| r.get(0),
        )
        .await?;
    if !allowed {
        return Err(OAuthError::InvalidFlow);
    }
    Ok(())
}

/// Called only with the slot transaction held. The caller loads the currently
/// published runtime here, never a runtime retained when consent started.
///
/// Consent is admitted for the registration: at least one current consumer
/// of a credential connection that selects `binding` for the owner's
/// current kind must admit the owner, under current runtime policy and the
/// transaction's grants and group membership. A native consumer admits
/// through an active `per_user` grant. An imported consumer counts only at
/// the version recorded when the flow started (its fence), with an allowed
/// destination, and admits through a grant or its service-keyed
/// administrator-discovery admission. A connection rebound to another
/// registration or profile, or a flow naming a service that no longer
/// consumes the registration, is stale.
pub(crate) async fn check_admission(
    conn: &Session,
    owner: &str,
    admission: &OAuthManagementAdmission,
    binding: &OAuthBinding,
    runtime: &crate::BrokerRuntime,
) -> Result<(), OAuthError> {
    let owner_kind = super::principal_kind_at_conn(conn, owner).await?;
    let credentials = runtime.effective_credentials();
    let mut consumers = Vec::new();
    for (id, connection) in &credentials.connections {
        let crate::Selection::OAuth(oauth) = crate::select(connection, owner_kind) else {
            continue;
        };
        if oauth.registration != binding.registration {
            continue;
        }
        if oauth.binding() != *binding {
            return Err(OAuthError::Stale);
        }
        consumers.extend(credentials.connection_consumers(id));
    }
    if consumers.is_empty() {
        return Err(OAuthError::Stale);
    }
    if let Some(imported) = &admission.imported_service
        && !consumers.contains(&imported.as_str())
    {
        return Err(OAuthError::Stale);
    }
    let mut fenced = false;
    for service in consumers {
        if let Some(record) = runtime.imported_catalog().service(service) {
            let current = admission.imported_versions.get(service) == Some(&record.version)
                && runtime
                    .require_import_destination(&record.definition)
                    .is_ok()
                && super::imported_store::oauth_admission_version(conn, service, record.version)
                    .await?;
            if !current {
                fenced = true;
                continue;
            }
            if runtime
                .has_per_user_setup_grant_at_conn(conn, owner, service)
                .await?
                || super::imported_store::admin_oauth_admission(conn, owner, service).await?
            {
                return Ok(());
            }
        } else if runtime
            .has_per_user_setup_grant_at_conn(conn, owner, service)
            .await?
        {
            return Ok(());
        }
    }
    Err(if fenced {
        OAuthError::Stale
    } else {
        OAuthError::SetupDenied
    })
}
/// The external subject of the owner's active login method at the external
/// sign-in `provider`, such as `microsoft`, when they have linked one.
pub(crate) async fn linked_login_subject(
    conn: &Session,
    owner: &str,
    provider: &str,
) -> Result<Option<String>, OAuthError> {
    conn.fetch_optional(
        "SELECT external_subject FROM principal_login_methods
         WHERE principal_id = $1 AND method = 'oidc' AND external_provider = $2
           AND status = 'active'",
        bind![owner, provider],
        |row| row.get(0),
    )
    .await
    .map_err(OAuthError::from)
}
/// Wall time shared by all owners, sampled only after acquiring this transaction's lock.
pub(crate) async fn clock(tx: &Session) -> Result<i64, ManagedStoreError> {
    Ok(tx
        .fetch_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            bind![],
            |r| r.get(0),
        )
        .await?)
}

pub(super) async fn active(conn: &Session, owner: &str) -> Result<(), OAuthError> {
    let p = principal_by_id_without_groups(conn, owner)
        .await
        .map_err(|error| match error {
            ManagedStoreError::PrincipalDisabled | ManagedStoreError::PrincipalNotFound => {
                OAuthError::Principal
            }
            other => other.into(),
        })?;
    if p.status != "active" || p.kind != "user" {
        return Err(OAuthError::Principal);
    }
    Ok(())
}

async fn read_authorized(
    conn: &Session,
    ring: &CredentialKeyRing,
    owner: &str,
    registration: &str,
    configuration: &str,
) -> Result<Option<SlotState>, OAuthError> {
    check_configuration(conn, registration, configuration).await?;
    active(conn, owner).await?;
    Ok(read(conn, ring, owner, registration).await?)
}

/// A domain-level refusal leaves a healthy socket. Explicitly finish the
/// session on those paths too, keeping the original reason on rollback.
pub(super) async fn finish<T>(tx: Session, result: Result<T, OAuthError>) -> Result<T, OAuthError> {
    match result {
        Ok(value) => {
            tx.commit().await?;
            Ok(value)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

impl ManagedStore {
    pub(crate) async fn oauth_clock(&self) -> Result<i64, ManagedStoreError> {
        let tx = self.begin(Class::Read).await?;
        let result = clock(&tx).await;
        tx.finish(result).await
    }

    /// Applies a slot change under its ownership and configuration transaction.
    /// Returning no replacement leaves the persisted slot untouched, including
    /// its absence; any other work in the callback shares this transaction.
    pub(crate) async fn oauth_update<T>(
        &self,
        ring: &CredentialKeyRing,
        owner: &str,
        registration: &str,
        configuration: &str,
        change: impl AsyncFnOnce(
            &Session,
            Option<SlotState>,
        ) -> Result<(Option<SlotState>, T), OAuthError>,
    ) -> Result<T, OAuthError> {
        // This transaction owns a single slot. Its receipt and revocation
        // work does not change any other projected identity or credential.
        let tx = self
            .begin(Class::Exclusive)
            .await?
            .changing(request_snapshot::Change::OAuth(
                owner.into(),
                registration.into(),
            ));
        let result = async {
            check_configuration(&tx, registration, configuration).await?;
            active(&tx, owner).await?;
            let current = read(&tx, ring, owner, registration).await?;
            let (next, result) = change(&tx, current).await?;
            if let Some(next) = next {
                write(&tx, ring, owner, registration, &next).await?;
            }
            Ok(result)
        }
        .await;
        finish(tx, result).await
    }
    pub(crate) async fn oauth_linked_login_subject(
        &self,
        owner: &str,
        provider: &str,
    ) -> Result<Option<String>, OAuthError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = linked_login_subject(&conn, owner, provider).await;
        finish(conn, result).await
    }
    pub(crate) async fn oauth_read(
        &self,
        ring: &CredentialKeyRing,
        owner: &str,
        registration: &str,
        configuration: &str,
    ) -> Result<Option<SlotState>, OAuthError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = read_authorized(&conn, ring, owner, registration, configuration).await;
        finish(conn, result).await
    }

    /// The final send check can miss a projection because a writer has
    /// already invalidated the slot, but has not yet submitted its COMMIT.
    /// Order this fallback behind that writer. A subsequent writer changes
    /// the in-memory version guard the sender took before this read.
    pub(crate) async fn oauth_dispatch_read(
        &self,
        ring: &CredentialKeyRing,
        owner: &str,
        registration: &str,
        configuration: &str,
    ) -> Result<SlotState, OAuthError> {
        let conn = self.begin(Class::Usage).await?;
        let result = read_authorized(&conn, ring, owner, registration, configuration).await;
        let closed = conn.rollback().await;
        let slot = result?.ok_or(OAuthError::ReconnectRequired)?;
        closed.map_err(ManagedStoreError::from)?;
        Ok(slot)
    }
    /// A refusal can occur before reading the slot. Check only the old
    /// generation's existence under the ownership guard, without requiring
    /// an active user or opening a disabled account's credential material.
    pub(crate) async fn oauth_generation_ended(
        &self,
        owner: &str,
        registration: &str,
        generation: &str,
    ) -> Result<bool, ManagedStoreError> {
        let tx = self.begin(Class::Usage).await?;
        let ended = tx
            .fetch_one(
                "SELECT NOT EXISTS(SELECT FROM oauth_slots
                 WHERE owner_principal_id=$1 AND registration_id=$2 AND generation=$3)",
                bind![owner, registration, generation],
                |row| row.get(0),
            )
            .await;
        tx.rollback().await?;
        Ok(ended?)
    }

    pub(crate) async fn oauth_reconcile(
        &self,
        ring: &CredentialKeyRing,
        registrations: &BTreeMap<String, ReconciledRegistration>,
        directory_switch: Option<bool>,
    ) -> Result<(), OAuthError> {
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            tx.execute("DELETE FROM oauth_registrations", bind![])
                .await?;
            for (id, registration) in registrations {
                tx.execute(
                    "INSERT INTO oauth_registrations(registration_id,fingerprint) VALUES($1,$2)",
                    bind![id, registration.fingerprint],
                )
                .await?;
            }
            // A registration retired in this transaction can never regain its
            // old permits, even if the exact configuration is later restored.
            super::oauth_revocation::abandon_retired(&tx, clock(&tx).await?).await?;
            let rows = {
                let statement = &format!("SELECT {COLUMNS} FROM oauth_slots");
                collect_rows(tx.fetch(statement, bind![], from_row).await?)?
            };
            let mut events = Vec::new();
            for row in rows {
                // A changed registration may have no client the provider
                // accepts revocation from, so its slots end without one.
                if registrations
                    .get(&row.registration)
                    .map(|registration| &registration.fingerprint)
                    != Some(&row.fingerprint)
                {
                    events.push((
                        row.owner.clone(),
                        row.registration.clone(),
                        "configuration_invalidated",
                    ));
                    // Deleting the slot also deletes every flow/attempt ID. Late jobs cannot install without a matching ID.
                    tx.execute(
                        "DELETE FROM oauth_slots
                         WHERE owner_principal_id=$1 AND registration_id=$2",
                        bind![row.owner, row.registration],
                    )
                    .await?;
                } else {
                    let mut state = decrypt(ring, &row)?;
                    let revision = &registrations[&row.registration].credential_revision;
                    if state.credential_revision != *revision {
                        events.push((
                            row.owner.clone(),
                            row.registration.clone(),
                            "application_credential_rotated",
                        ));
                        state.reconcile_credential(revision);
                        write(&tx, ring, &row.owner, &row.registration, &state).await?;
                    }
                }
            }
            if let Some(enabled) = directory_switch {
                super::microsoft_directory::apply_switch_tx(&tx, enabled).await?;
            }
            Ok(events)
        }
        .await;
        let events = finish(tx, result).await?;
        self.configure_oauth_revocation(Some(super::oauth_revocation::RevocationCapture {
            ring: ring.clone(),
            registrations: registrations
                .iter()
                .filter(|(_, registration)| registration.revokes)
                .map(|(id, registration)| (id.clone(), registration.fingerprint.clone()))
                .collect(),
        }));
        for (owner, registration, outcome) in events {
            tracing::info!(target:"agent_access_core::oauth",event="activation_reconciliation",owner,registration,outcome);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn test_key_ring(active: &str) -> CredentialKeyRing {
    CredentialKeyRing {
        active_key: active.into(),
        keys: Arc::new(BTreeMap::from([
            ("one".into(), [1u8; 32]),
            ("two".into(), [2u8; 32]),
        ])),
    }
}

#[cfg(test)]
pub(crate) async fn test_fixture() -> (tempfile::TempDir, ManagedStore, CredentialKeyRing) {
    let dir = tempfile::TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let ring = test_key_ring("one");
    {
        test_sql(&store,r#"INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by,role,self_service_enabled) VALUES('user','user','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin','user',1);
            INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by,role,self_service_enabled) VALUES('admin','user','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin','admin',0);
            INSERT INTO principal_login_methods(login_method_id,principal_id,method,status,password_hash_phc,created_at,updated_at,created_by,updated_by) VALUES('login','user','local_password','active','unused-test-password-hash','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin','admin');
            INSERT INTO broker_tokens(token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by) VALUES('session','session-hash','user','browser','user_manage','[]','2026-01-01T00:00:00Z','admin');
            INSERT INTO browser_sessions(token_id,principal_id,login_method,login_method_id,auth_time,created_at) VALUES('session','user','local_password','login','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z');
            INSERT INTO policy_grants(grant_id,grant_order,service,actions_json,resources_json,credential_mode,status,version,created_at,created_by,updated_at,updated_by) VALUES('oauth','0','oauth_stub','["account.view"]','{"resourceIds":[],"resourceGroupIds":[]}','per_user','active',1,'2026-01-01T00:00:00Z','admin','2026-01-01T00:00:00Z','admin');
            INSERT INTO policy_grant_subjects VALUES('oauth','user:user',0);
            INSERT INTO policy_grant_contexts VALUES('oauth','default',0);"#).await;
    }
    (dir, store, ring)
}

#[cfg(test)]
pub(crate) async fn test_sql(store: &ManagedStore, sql: &str) {
    let tx = store.begin(Class::Exclusive).await.unwrap();
    tx.raw().batch_execute(sql).await.unwrap();
    tx.commit().await.unwrap();
}

#[cfg(test)]
pub(crate) async fn test_rows(store: &ManagedStore, sql: &str) -> Vec<tokio_postgres::Row> {
    let tx = store.begin(Class::Read).await.unwrap();
    let rows = tx.raw().query_typed(sql, &[]).await.unwrap();
    tx.commit().await.unwrap();
    rows
}

pub(super) async fn check_ready(
    conn: &Session,
    ring: Option<&CredentialKeyRing>,
) -> Result<(), ManagedStoreError> {
    let stmt = &format!("SELECT {COLUMNS} FROM oauth_slots");
    let rows = conn
        .fetch(stmt, bind![], from_row)
        .await
        .map_err(sql_unavailable)?;
    for row in rows {
        let row = row.map_err(sql_unavailable)?;
        let ring = ring.ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(row.key.clone()))?;
        decrypt(ring, &row)?;
    }
    Ok(())
}
pub(super) async fn rewrap(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    from: &str,
    to: &str,
) -> Result<u64, ManagedStoreError> {
    let statement = format!(
        "SELECT {COLUMNS} FROM oauth_slots
         WHERE key_id=$1 AND ($2 IS NULL OR (owner_principal_id,registration_id)>($2,$3))
         ORDER BY owner_principal_id,registration_id LIMIT $4 FOR UPDATE"
    );
    let mut pages = rewrap::Pages::<(String, String)>::new(
        store,
        from,
        "SELECT count(*) FROM oauth_slots WHERE key_id=$1",
    )
    .await?;
    while let Some((transaction, after, limit)) = pages.next().await? {
        let tx = &transaction;
        let result = async {
            let rows = tx
                .fetch(
                    &statement,
                    bind![from, after.map(|k| &k.0), after.map(|k| &k.1), limit],
                    from_row,
                )
                .await?;
            let mut changes = rewrap::Pairs::default();
            for row in rows {
                let row = row?;
                let state = decrypt(ring, &row)?;
                let encrypted = encrypt(ring, &row.owner, &row.registration, &state, to)?;
                changes.push(
                    row.owner,
                    row.registration,
                    row.generation,
                    row.nonce,
                    encrypted,
                );
            }
            changes
                .apply(
                    tx,
                    from,
                    to,
                    "UPDATE oauth_slots AS m
                 SET key_id=$2, nonce=p.nonce, ciphertext=p.ciphertext
                 FROM unnest($3,$4,$5,$6,$7,$8)
                   AS p(owner,registration,version,previous,nonce,ciphertext)
                 WHERE m.owner_principal_id=p.owner AND m.registration_id=p.registration
                   AND m.generation=p.version AND m.key_id=$1 AND m.nonce=p.previous",
                )
                .await
        }
        .await;
        pages.finish(transaction, result).await?;
    }
    let (written, _) = pages.counts();
    Ok(written)
}

pub(super) async fn check_configuration(
    conn: &Session,
    registration: &str,
    configuration: &str,
) -> Result<(), OAuthError> {
    let current: Option<String> = conn
        .fetch_optional(
            "SELECT fingerprint FROM oauth_registrations WHERE registration_id=$1",
            bind![registration],
            |r| r.get(0),
        )
        .await?;
    if current.as_deref() != Some(configuration) {
        return Err(OAuthError::Stale);
    }
    Ok(())
}
impl ManagedStore {
    pub(crate) async fn oauth_disable_all(
        &self,
        directory_switch: Option<bool>,
    ) -> Result<(), OAuthError> {
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let affected = {
                let statement = "SELECT owner_principal_id,registration_id FROM oauth_slots";
                collect_rows(
                    tx.fetch(statement, bind![], |row| {
                        Ok((row.get::<String>(0)?, row.get::<String>(1)?))
                    })
                    .await?,
                )?
            };
            tx.execute("DELETE FROM oauth_slots", bind![]).await?;
            tx.execute("DELETE FROM oauth_registrations", bind![])
                .await?;
            // Without a registration no client can revoke the kept families.
            let abandoned =
                super::oauth_revocation::abandon_retired(&tx, clock(&tx).await?).await?;
            if let Some(enabled) = directory_switch {
                super::microsoft_directory::apply_switch_tx(&tx, enabled).await?;
            }
            Ok((affected, abandoned))
        }
        .await;
        let (affected, abandoned) = finish(tx, result).await?;
        self.configure_oauth_revocation(None);
        for (owner, registration) in affected {
            tracing::info!(target:"agent_access_core::oauth",event="activation_reconciliation",owner,registration,outcome="oauth_disabled");
        }
        if abandoned > 0 {
            tracing::info!(target:"agent_access_core::oauth",event="remote_revocation_abandoned",count=abandoned,outcome="oauth_disabled");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rewrap_pages_across_both_halves_of_the_slot_key() {
        let (_dir, store, ring) = test_fixture().await;
        let tx = store.test_writer().await;
        for owner in ["admin", "user"] {
            for n in 0..34 {
                let name = format!("slot-{n:02}");
                let state = SlotState {
                    generation: format!("{owner}-{name}"),
                    config_fingerprint: "fingerprint".into(),
                    credential_revision: "credential".into(),
                    flows: BTreeMap::new(),
                    connection: None,
                };
                write(&tx, &ring, owner, &name, &state).await.unwrap();
            }
        }
        tx.commit().await.unwrap();
        for from in ["one", "two"] {
            assert_eq!(rewrap(&store, &ring, from, "two").await.unwrap(), 68);
            let tx = store.begin(Class::Snapshot).await.unwrap();
            for owner in ["admin", "user"] {
                let slots = owner_slots(&tx, &ring, owner).await.unwrap();
                assert_eq!(slots.len(), 34);
                for (name, state) in slots {
                    assert_eq!(state.generation, format!("{owner}-{name}"));
                }
            }
            // The 68 new tuples came from three separate transactions.
            let pages = tx
                .fetch_one(
                    "SELECT count(DISTINCT xmin::text) FROM oauth_slots WHERE key_id='two'",
                    bind![],
                    |r| r.get::<i64>(0),
                )
                .await
                .unwrap();
            assert_eq!(pages, 3);
            tx.commit().await.unwrap();
        }
        assert_eq!(rewrap(&store, &ring, "one", "two").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn snapshot_aad_key_readiness_rewrap_and_principal_disable() {
        let (_dir, store, ring) = test_fixture().await;
        store
            .oauth_reconcile(
                &ring,
                &BTreeMap::from([(
                    "stub".into(),
                    ReconciledRegistration {
                        fingerprint: "fingerprint".into(),
                        credential_revision: "credential".into(),
                        revokes: false,
                    },
                )]),
                None,
            )
            .await
            .unwrap();
        let state = SlotState {
            generation: "generation".into(),
            config_fingerprint: "fingerprint".into(),
            credential_revision: "credential".into(),
            flows: BTreeMap::new(),
            connection: None,
        };
        store
            .oauth_update(&ring, "user", "stub", "fingerprint", async |_, _| {
                Ok((Some(state), ()))
            })
            .await
            .unwrap();
        assert!(store.active_credentials_need_key_ring().await.unwrap());
        assert_eq!(store.active_credential_key_ids().await.unwrap(), ["one"]);
        assert!(store.check_ready(None).await.is_err());
        store.check_ready(Some(&ring)).await.unwrap();
        let revision = async || {
            test_rows(
                &store,
                "SELECT discovery_revision FROM oauth_slots WHERE owner_principal_id='user'",
            )
            .await[0]
                .get::<_, String>(0)
        };
        let original_revision = revision().await;
        assert!(!original_revision.is_empty());
        assert_eq!(
            store
                .rewrap_credentials(&ring, "one", "two", "admin")
                .await
                .unwrap()
                .rewrapped,
            1
        );
        assert_eq!(store.active_credential_key_ids().await.unwrap(), ["two"]);
        assert_eq!(revision().await, original_revision);
        store.check_ready(Some(&ring)).await.unwrap();
        // Altering unencrypted routing metadata must fail authenticated decryption.
        test_sql(&store, "UPDATE oauth_slots SET generation='attacker'").await;
        assert!(store.check_ready(Some(&ring)).await.is_err());
        test_sql(&store, "UPDATE oauth_slots SET generation='generation'").await;
        store.set_principal_enabled("user", false).await.unwrap();
        assert!(store.active_credential_key_ids().await.unwrap().is_empty());
        store.set_principal_enabled("user", true).await.unwrap();
        assert!(
            store
                .oauth_read(&ring, "user", "stub", "fingerprint")
                .await
                .unwrap()
                .is_none()
        );
    }
}
