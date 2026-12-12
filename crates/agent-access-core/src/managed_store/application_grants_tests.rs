use super::*;

fn credential_grants(store: &ManagedStore, token_id: &str, key_id: &str) -> (String, String) {
    store
        .connection
        .lock()
        .unwrap()
        .query_row(
            "SELECT
               (SELECT application_grant_id FROM broker_tokens WHERE token_id = ?1),
               (SELECT application_grant_id FROM access_keys WHERE key_id = ?2)",
            params![token_id, key_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

#[test]
fn migration_042_keeps_refresh_tokens_credentials_settings_and_open_exchanges() {
    const CONNECTED: &str = "00000000-0000-4000-8000-000000000011";
    const RESTRICTED: &str = "00000000-0000-4000-8000-000000000012";
    const FIRST_APPROVAL: &str = "00000000-0000-4000-8000-000000000013";
    const TOKEN_ID: &str = "00000000-0000-4000-8000-000000000014";
    const KEY_ID: &str = "ak_pre_upgrade";
    let temp = temp();
    let path = temp.path().join("store.sqlite");
    let old = store_at(&path, Some(MANAGED_STORE_APPLICATION_ACCESS_KEYS_VERSION));
    for id in ["alice", "bob", "casey"] {
        historical_user(&old, id);
    }
    let username = old
        .set_account_username("alice", "alice", "admin")
        .unwrap()
        .unwrap()
        .after
        .unwrap();
    old.set_principal_access_key_types_for_test("alice", &["inference", "packages"], &[], &types());

    let refresh_token = generate_application_secret(REFRESH_TOKEN_PREFIX);
    let refresh_hash = hasher().hash(&refresh_token).unwrap();
    let broker_token = generate_broker_token(&BrokerTokenClass::AgentInvoke);
    let access_key = generate_application_secret("aab_ak_");
    let code = generate_application_secret(AUTHORIZATION_CODE_PREFIX);
    let request_id = generate_application_secret("");
    let request_hash = request_hash(&request_id);
    let parameters = parameters();
    let registration = key_registration();
    let scopes = token_scopes(registration.terms.as_ref().unwrap(), false);
    let now = Utc::now();
    let created = normalized_timestamp(now - Duration::minutes(2));
    let last_used = normalized_timestamp(now - Duration::minutes(1));
    let approved_at = normalized_timestamp(now);
    let expires = normalized_timestamp(now + Duration::minutes(5));
    {
        let conn = old.connection.lock().unwrap();
        // Seed the 041 row shapes before running the newer migrations.
        conn.execute(
            "INSERT INTO application_access
             (access_id, principal_id, application_id, enabled, read_only, version,
              refresh_token_hash, created_at, connected_at, updated_at, updated_by, last_used_at)
             VALUES (?1, 'alice', ?4, 1, 0, 1, ?5, ?6, ?6, ?6, 'alice', ?7),
                    (?2, 'bob', ?4, 0, 1, 4, NULL, ?6, ?6, ?7, 'admin', ?7),
                    (?3, 'casey', ?4, 1, 0, 1, NULL, ?7, ?7, ?7, 'casey', NULL)",
            params![
                CONNECTED,
                RESTRICTED,
                FIRST_APPROVAL,
                APP,
                refresh_hash,
                created,
                last_used
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO broker_tokens
             (token_id, token_hash, principal_id, name, token_class, scopes_json,
              created_at, expires_at, created_by, application_access_id)
             VALUES (?1, ?2, 'alice', ?3, 'agent_invoke', ?4, ?5, ?6, 'alice', ?7)",
            params![
                TOKEN_ID,
                hasher().hash(&broker_token).unwrap(),
                format!("Application {APP}"),
                scopes.to_string(),
                created,
                expires,
                CONNECTED,
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO access_keys
             (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at,
              created_by, expires_at, application_access_id)
             VALUES (?1, ?2, 'alice', ?3, 'application', ?4, ?5, 'alice', ?6, ?7)",
            params![
                KEY_ID,
                hasher().hash(&access_key).unwrap(),
                APP,
                username.incarnation,
                last_used,
                expires,
                CONNECTED,
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO application_authorization_codes
             (code_hash, access_id, application_id, redirect_uri, code_challenge, created_at,
              expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                hasher().hash(&code).unwrap(),
                FIRST_APPROVAL,
                APP,
                parameters.redirect_uri,
                parameters.code_challenge,
                approved_at,
                normalized_timestamp(
                    now + Duration::seconds(APPLICATION_AUTHORIZATION_CODE_TTL_SECONDS)
                ),
            ],
        )
        .unwrap();
        let nonce = [7_u8; 12];
        let ciphertext = request_payload_cipher(&hasher(), &request_id)
            .unwrap()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &serde_json::to_vec(&parameters).unwrap(),
                    aad: &request_hash,
                },
            )
            .unwrap();
        conn.execute(
            "INSERT INTO application_authorization_requests
             (request_sequence, request_hash, application_id, encrypted_payload, encryption_nonce,
              created_at, expires_at)
             VALUES (7, ?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                request_hash,
                APP,
                ciphertext,
                nonce.as_slice(),
                approved_at,
                normalized_timestamp(
                    now + Duration::seconds(APPLICATION_AUTHORIZATION_REQUEST_TTL_SECONDS)
                ),
            ],
        )
        .unwrap();
        // A request issued after the one above was already purged.
        conn.execute(
            "UPDATE sqlite_sequence SET seq = 11 WHERE name = 'application_authorization_requests'",
            [],
        )
        .unwrap();
    }
    let old_token = old.broker_token(TOKEN_ID).unwrap();
    let old_key = access_keys::token_by(&old.connection.lock().unwrap(), "key_id", KEY_ID)
        .unwrap()
        .unwrap();
    drop(old);

    let mut config = config_at(&path);
    config.auto_migrate = false;
    assert!(matches!(
        ManagedStore::open(
            &config,
            &test_execution_contexts(),
            ManagedStoreOpenMode::Startup
        ),
        Err(ManagedStoreError::MigrationRequired)
    ));
    let store = store_at(&path, None);
    assert!(store.migration_applied_this_open(MANAGED_STORE_APPLICATION_GRANTS_VERSION));
    let grant = confidential_grant_by_hash(&store.connection.lock().unwrap(), &refresh_hash)
        .unwrap()
        .unwrap();
    assert_eq!(grant.access_id, CONNECTED);
    assert_eq!(grant.last_used_at, last_used);
    let uuid = Uuid::parse_str(&grant.grant_id).unwrap();
    assert_eq!(uuid.get_version(), Some(uuid::Version::Random));
    assert_eq!(uuid.get_variant(), uuid::Variant::RFC4122);
    assert_ne!(grant.grant_id, CONNECTED);
    {
        let conn = store.connection.lock().unwrap();
        assert_eq!(count_table(&conn, "application_grants").unwrap(), 1);
        let grant_created: String = conn
            .query_row("SELECT created_at FROM application_grants", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(grant_created, created);
        for table in [
            "application_authorization_requests",
            "application_authorization_codes",
        ] {
            let client: (String, String) = conn
                .query_row(
                    &format!("SELECT client_id, client_type FROM {table}"),
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(client, (APP.to_string(), "confidential".to_string()));
        }
        let sequence: i64 = conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'application_authorization_requests'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(sequence, 11);
        assert_eq!(
            access_keys::token_by(&conn, "key_id", KEY_ID).unwrap(),
            Some(old_key)
        );
    }
    assert_eq!(store.broker_token(TOKEN_ID).unwrap(), old_token);
    assert_eq!(
        credential_grants(&store, TOKEN_ID, KEY_ID),
        (grant.grant_id.clone(), grant.grant_id.clone())
    );
    assert_eq!(only_access(&store, "alice").live_token_count, 2);
    assert!(resolves(&store, &broker_token).is_ok());
    for (token, token_use) in [
        (&broker_token, ApplicationTokenUse::Broker),
        (&access_key, ApplicationTokenUse::AccessKey),
    ] {
        assert!(matches!(
            status(&store, Some(&registration), token),
            ApplicationTokenStatus::Active { token_use: actual, .. } if actual == token_use
        ));
    }
    assert!(
        resolution(
            &store,
            Some(registration.clone()),
            &types(),
            &access_key,
            now
        )
        .is_active()
    );
    let refreshed = refresh(&store, Some(&registration), &refresh_token).unwrap();
    assert_eq!(refreshed.refresh_token, None);
    assert_eq!(refreshed.access.access_id, CONNECTED);
    let refreshed_key = mint_key(&store, Some(&registration), &refresh_token, false).unwrap();
    assert_eq!(
        credential_grants(
            &store,
            &refreshed.record.token_id,
            &refreshed_key.issued.record.key_id
        ),
        (grant.grant_id.clone(), grant.grant_id)
    );

    let restricted = only_access(&store, "bob");
    assert_eq!(restricted.access_id, RESTRICTED);
    assert_eq!(
        (
            restricted.enabled,
            restricted.read_only,
            restricted.connected
        ),
        (false, true, false)
    );
    assert_eq!(restricted.version, 4);
    assert_eq!(restricted.updated_at, last_used);
    assert_eq!(restricted.updated_by, "admin");
    assert_eq!(restricted.last_used_at.as_deref(), Some(last_used.as_str()));
    let pending = store
        .application_authorization_request(&hasher(), &request_id)
        .unwrap();
    assert_eq!(pending.parameters, parameters);
    let placeholder = only_access(&store, "casey");
    assert_eq!(placeholder.access_id, FIRST_APPROVAL);
    assert!(!placeholder.connected);
    let exchanged = mint(&store, Some(&registration), code_grant(&code)).unwrap();
    assert!(exchanged.access.connected);
    assert_eq!(exchanged.access.access_id, FIRST_APPROVAL);
    assert_eq!(exchanged.access.version, placeholder.version);
}

#[test]
fn migration_043_keeps_listed_client_grants_and_open_exchanges() {
    const ACCESS_ID: &str = "00000000-0000-4000-8000-000000000021";
    const GRANT_ID: &str = "00000000-0000-4000-8000-000000000022";
    const TOKEN_ID: &str = "00000000-0000-4000-8000-000000000023";
    const CLIENT_ID: &str = "https://editor.example/oauth/client.json";
    const RESOURCE: &str = "https://broker.example.test/mcp";
    let temp = temp();
    let path = temp.path().join("store.sqlite");
    let old = store_at(&path, Some(MANAGED_STORE_APPLICATION_GRANTS_VERSION));
    historical_user(&old, "alice");
    let public = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        client_id: Some(CLIENT_ID.into()),
        ..registration(false)
    };
    let parameters = ApplicationAuthorizationParameters {
        resource: Some(RESOURCE.into()),
        ..parameters()
    };
    let hasher = hasher();
    let (refresh_token, handle_hash) = application_refresh::issue_refresh_token(&hasher).unwrap();
    let broker_token = generate_broker_token(&BrokerTokenClass::AgentInvoke);
    let code = generate_application_secret(AUTHORIZATION_CODE_PREFIX);
    let request = generate_application_secret("");
    let request_hash = request_hash(&request);
    let nonce = [8_u8; 12];
    let ciphertext = request_payload_cipher(&hasher, &request)
        .unwrap()
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &serde_json::to_vec(&parameters).unwrap(),
                aad: &request_hash,
            },
        )
        .unwrap();
    let now = Utc::now();
    let created = normalized_timestamp(now - Duration::minutes(1));
    let expires = normalized_timestamp(now + Duration::minutes(5));
    let ledger = |conn: &Connection| -> Vec<(String, String, String)> {
        let mut statement = conn
            .prepare("SELECT version, checksum, applied_at FROM schema_migrations ORDER BY version")
            .unwrap();
        collect_rows(
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap(),
        )
        .unwrap()
    };
    let before = {
        let conn = old.connection.lock().unwrap();
        // Write the 042 shapes directly before opening with the new catalog.
        conn.execute(
            "INSERT INTO application_access
             (access_id, principal_id, application_id, enabled, read_only, version,
              created_at, connected_at, updated_at, updated_by, last_used_at)
             VALUES (?1, 'alice', ?2, 1, 0, 1, ?3, ?3, ?3, 'alice', ?3)",
            params![ACCESS_ID, APP, created],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO application_grants
             (grant_id, access_id, rotates, client_id_url, resource, created_at, last_used_at,
              refresh_token_hash, refresh_handle_hash)
             VALUES (?1, ?2, 1, ?3, ?4, ?5, ?5, ?6, ?7)",
            params![
                GRANT_ID,
                ACCESS_ID,
                CLIENT_ID,
                RESOURCE,
                created,
                hasher.hash(&refresh_token).unwrap(),
                handle_hash
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO broker_tokens
             (token_id, token_hash, principal_id, name, token_class, scopes_json,
              created_at, expires_at, created_by, application_access_id, application_grant_id)
             VALUES (?1, ?2, 'alice', 'Example Editor', 'agent_invoke', ?3, ?4, ?5, 'alice', ?6, ?7)",
            params![TOKEN_ID, hasher.hash(&broker_token).unwrap(), token_scopes(public.terms.as_ref().unwrap(), false).to_string(), created, expires, ACCESS_ID, GRANT_ID],
        ).unwrap();
        conn.execute(
            "INSERT INTO application_authorization_codes
             (code_hash, access_id, application_id, client_id, client_type, resource,
              redirect_uri, code_challenge, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, 'public', ?5, ?6, ?7, ?8, ?9)",
            params![
                hasher.hash(&code).unwrap(),
                ACCESS_ID,
                APP,
                CLIENT_ID,
                RESOURCE,
                parameters.redirect_uri,
                parameters.code_challenge,
                created,
                expires
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO application_authorization_requests
             (request_sequence, request_hash, application_id, client_id, client_type,
              encrypted_payload, encryption_nonce, created_at, expires_at)
             VALUES (7, ?1, ?2, ?3, 'public', ?4, ?5, ?6, ?7)",
            params![
                request_hash,
                APP,
                CLIENT_ID,
                ciphertext,
                nonce.as_slice(),
                created,
                expires
            ],
        )
        .unwrap();
        ledger(&conn)
    };
    drop(old);

    let store = store_at(&path, Some(MANAGED_STORE_APPLICATION_CLIENT_IDS_VERSION));
    assert!(store.migration_applied_this_open(MANAGED_STORE_APPLICATION_CLIENT_IDS_VERSION));
    {
        let conn = store.connection.lock().unwrap();
        let after = ledger(&conn);
        let (unchanged, additions) = after.split_at(before.len());
        assert_eq!(unchanged, before.as_slice());
        let new = &additions[0];
        assert_eq!(new.0, MANAGED_STORE_APPLICATION_CLIENT_IDS_VERSION);
        assert_eq!(
            new.1,
            sha256_hex(include_str!("application_client_ids.sql").as_bytes())
        );
        for (table, column) in [
            ("application_grants", "client_id_url"),
            ("application_grants", "client_name"),
            ("application_authorization_codes", "client_name"),
            ("application_authorization_requests", "description_name"),
            ("application_authorization_requests", "description_attempts"),
        ] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
                    params![table, column],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(!exists, "{table}.{column} should be absent");
        }
    }
    let access = only_access(&store, "alice");
    let [grant] = access.grants.as_slice() else {
        panic!("expected one preserved grant");
    };
    assert_eq!(grant.grant_id, GRANT_ID);
    assert_eq!(grant.client_id.as_deref(), Some(CLIENT_ID));
    assert_eq!(grant.resource.as_deref(), Some(RESOURCE));
    assert_eq!(grant.live_token_count, 1);
    assert_eq!(
        store.broker_token_application(TOKEN_ID).unwrap().as_deref(),
        Some(APP)
    );
    // Current resolution reads membership columns introduced after 043.
    drop(store);
    let store = store_at(&path, None);
    assert!(resolves(&store, &broker_token).is_ok());
    let pending = store
        .application_authorization_request(&hasher, &request)
        .unwrap();
    assert!(pending.matches_registration(&public));
    assert_eq!(pending.parameters, parameters);
    let exchanged = mint(&store, Some(&public), code_grant(&code)).unwrap();
    assert_eq!(exchanged.client_id.as_deref(), Some(CLIENT_ID));
    let renewed = mint(
        &store,
        Some(&public),
        ApplicationGrant::RotatingRefreshToken {
            refresh_token: &refresh_token,
            resource_valid: true,
        },
    )
    .unwrap();
    assert_eq!(renewed.grant_id, GRANT_ID);
    assert_eq!(renewed.client_id.as_deref(), Some(CLIENT_ID));
}

#[test]
fn reapproval_replaces_the_grant_without_changing_its_credential_links() {
    let (_temp, store, first) = key_fixture();
    let first_key = key(&store, &first);
    let (old_grant, key_grant) = credential_grants(
        &store,
        &first.record.token_id,
        &first_key.issued.record.key_id,
    );
    assert_eq!(old_grant, key_grant);
    {
        let conn = store.connection.lock().unwrap();
        for (table, id_column, id) in [
            ("broker_tokens", "token_id", &first.record.token_id),
            ("access_keys", "key_id", &first_key.issued.record.key_id),
        ] {
            for changed in [None, Some(Uuid::new_v4().to_string())] {
                let error = conn
                    .execute(
                        &format!(
                            "UPDATE {table} SET application_grant_id = ?2 WHERE {id_column} = ?1"
                        ),
                        params![id, changed],
                    )
                    .unwrap_err();
                assert_eq!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::ConstraintViolation)
                );
            }
        }
    }
    let replacement = connect(&store, "alice");
    assert_eq!(replacement.access.access_id, first.access.access_id);
    assert_eq!(replacement.access.version, first.access.version);
    assert_eq!(replacement.replaced_tokens, 2);
    let replacement_key = key(&store, &replacement);
    let (new_grant, new_key_grant) = credential_grants(
        &store,
        &replacement.record.token_id,
        &replacement_key.issued.record.key_id,
    );
    assert_eq!(new_grant, new_key_grant);
    assert_ne!(new_grant, old_grant);
    assert_eq!(
        credential_grants(
            &store,
            &first.record.token_id,
            &first_key.issued.record.key_id
        ),
        (old_grant.clone(), old_grant)
    );
    let old_refresh = first.refresh_token.as_deref().unwrap();
    assert_eq!(
        refusal(refresh(&store, Some(&key_registration()), old_refresh)),
        ApplicationGrantRefusal::GrantInvalid
    );
    assert!(matches!(
        resolves(&store, &first.token),
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(stored_key(&store, &first_key).revoked_at.is_some());
    let registration = key_registration();
    for token in [&first.token, &first_key.issued.key] {
        assert_eq!(
            status(&store, Some(&registration), token),
            ApplicationTokenStatus::Inactive
        );
    }
    for token in [&replacement.token, &replacement_key.issued.key] {
        assert!(matches!(
            status(&store, Some(&registration), token),
            ApplicationTokenStatus::Active { .. }
        ));
    }
    assert_eq!(
        count_table(&store.connection.lock().unwrap(), "application_grants").unwrap(),
        1
    );
}

#[test]
fn status_and_key_resolution_require_the_credentials_own_grant() {
    let (_temp, store, first) = key_fixture();
    let first_key = identity::tools_key(&store, &first);
    let registration = key_registration();
    for token in [&first.token, &first_key.issued.key] {
        assert!(matches!(
            status(&store, Some(&registration), token),
            ApplicationTokenStatus::Active { .. }
        ));
    }
    let resolve_key = || {
        resolution(
            &store,
            Some(registration.clone()),
            &types(),
            &first_key.issued.key,
            Utc::now(),
        )
    };
    assert!(resolve_key().is_active());
    assert!(identity::lookup(&store, &first_key).is_ok());
    {
        // Simulate retained credential rows without revocation to exercise the
        // grant check separately from the normal transactional revocations.
        let conn = store.connection.lock().unwrap();
        conn.execute(
            "DELETE FROM application_grants WHERE access_id = ?1",
            [&first.access.access_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO application_grants
             (grant_id, access_id, rotates, created_at, last_used_at, refresh_token_hash)
             VALUES (?1, ?2, 0, ?3, ?3, ?4)",
            params![
                Uuid::new_v4().to_string(),
                first.access.access_id,
                first.access.connected_at,
                hasher()
                    .hash(&generate_application_secret(REFRESH_TOKEN_PREFIX))
                    .unwrap(),
            ],
        )
        .unwrap();
    }
    assert!(only_access(&store, "alice").connected);
    assert!(
        resolves(&store, &first.token).is_ok(),
        "ordinary admission only checks the token"
    );
    assert_eq!(
        status(&store, Some(&registration), &first.token),
        ApplicationTokenStatus::Inactive
    );
    assert_eq!(reason(resolve_key()), AccessKeyInactiveReason::Revoked);
    assert_eq!(
        status(&store, Some(&registration), &first_key.issued.key),
        ApplicationTokenStatus::Inactive
    );
    assert!(matches!(
        identity::lookup(&store, &first_key),
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
}
