use super::*;
use crate::ApplicationAccessTerms;
use serde_json::json;
use tempfile::TempDir;

#[path = "application_access_key_tests.rs"]
mod keys;

const APP: &str = "example-runner";
const REDIRECT: &str = "https://runner.example.test/auth/broker/callback";
const VERIFIER: &str = "verifier-verifier-verifier-verifier-verifier-0123";

fn hasher() -> BrokerTokenHasher {
    BrokerTokenHasher {
        key: Arc::new([9; 32]),
    }
}

fn config_at(path: &Path) -> ManagedStoreConfig {
    ManagedStoreConfig {
        kind: "sqlite".into(),
        path: path.display().to_string(),
        auto_migrate: true,
        require_registered_principal_for_invocation: false,
    }
}

fn temp() -> TempDir {
    let temp = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    temp
}

fn store_at(path: &Path, through: Option<&str>) -> ManagedStore {
    let catalog = match through {
        Some(version) => {
            let end = MANAGED_STORE_MIGRATIONS
                .iter()
                .position(|migration| migration.version == version)
                .unwrap();
            ManagedStoreMigrationCatalog {
                migrations: &MANAGED_STORE_MIGRATIONS[..=end],
            }
        }
        None => production_migration_catalog(),
    };
    ManagedStore::open_with_catalog(
        &config_at(path),
        &test_execution_contexts(),
        ManagedStoreOpenMode::Startup,
        catalog,
    )
    .unwrap()
}

fn principal(store: &ManagedStore, id: &str, kind: &str) {
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: id.into(),
                kind: kind.into(),
                display_name: (id == "alice").then(|| "Alex Example".into()),
                email: None,
                external_subject: None,
                created_by: "admin".into(),
                role: crate::PrincipalRole::User,
                self_service_enabled: Some(false),
                agent_token_issuance: test_principal_issuance(
                    PrincipalAgentTokenIssuance::Disabled,
                ),
            },
            &test_execution_contexts(),
        )
        .unwrap();
}

fn historical_user(store: &ManagedStore, id: &str) {
    // Current principal creation reads membership columns introduced in 045.
    store
        .connection
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO principals
             (principal_id, kind, display_name, status, created_at, updated_at, created_by, role,
              self_service_enabled, agent_token_issuance)
             VALUES (?1, 'user', ?2, 'active', ?3, ?3, 'admin', 'user', 0, 'disabled')",
            params![id, (id == "alice").then_some("Alex Example"), now_string()],
        )
        .unwrap();
}

fn fixture() -> (TempDir, ManagedStore) {
    let temp = temp();
    let store = store_at(&temp.path().join("store.sqlite"), None);
    principal(&store, "alice", "user");
    principal(&store, "bob", "user");
    (temp, store)
}

fn terms(read_only: bool) -> ApplicationAccessTerms {
    ApplicationAccessTerms {
        application_id: APP.into(),
        read_only,
        allowed_execution_contexts: vec!["default".into()],
        allowed_services: Some(vec!["jira".into()]),
        access_token_ttl_seconds: 8 * 60 * 60,
        refresh_idle_ttl_seconds: 90 * 24 * 60 * 60,
        access_key_types: Vec::new(),
    }
}

fn registration(read_only: bool) -> ApplicationRegistration {
    ApplicationRegistration {
        application_id: APP.into(),
        client_type: ApplicationClientType::Confidential,
        client_id: None,
        redirect_uris: Some(vec![REDIRECT.into()]),
        terms: Some(terms(read_only)),
    }
}

/// The lookup of a broker whose only registration is `registration`.
fn registered(
    registration: Option<ApplicationRegistration>,
) -> impl Fn(&str) -> Option<ApplicationRegistration> {
    move |id| {
        registration
            .clone()
            .filter(|registration| registration.application_id == id)
    }
}

fn parameters() -> ApplicationAuthorizationParameters {
    ApplicationAuthorizationParameters {
        redirect_uri: REDIRECT.into(),
        state: Some("client-state".into()),
        code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes())),
        resource: None,
    }
}

fn request(store: &ManagedStore) -> String {
    store
        .create_application_authorization_request(&hasher(), &registration(false), &parameters())
        .unwrap()
}

fn approve(store: &ManagedStore, who: &str) -> ApplicationAuthorizationDecision {
    approve_as(store, who, &registration(false), &parameters())
}

fn approve_as(
    store: &ManagedStore,
    who: &str,
    registration: &ApplicationRegistration,
    parameters: &ApplicationAuthorizationParameters,
) -> ApplicationAuthorizationDecision {
    let request = store
        .create_application_authorization_request(&hasher(), registration, parameters)
        .unwrap();
    store
        .decide_application_authorization(
            &hasher(),
            &request,
            who,
            &|client_id| (client_id == registration.client_id()).then(|| registration.clone()),
            true,
        )
        .unwrap()
}

fn code_grant(code: &str) -> ApplicationGrant<'_> {
    ApplicationGrant::AuthorizationCode {
        code,
        redirect_uri: Some(REDIRECT),
        code_verifier: VERIFIER,
    }
}

#[test]
fn public_exchanges_keep_each_grant_and_store_only_keyed_rotation_material() {
    const CLIENT_ADDRESS: &str = "https://assistant.example/oauth/client.json";
    const RESOURCE: &str = "https://broker.example.test/mcp";
    let (_temp, store) = fixture();
    let public = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        client_id: Some(CLIENT_ADDRESS.into()),
        ..registration(false)
    };
    let codes = [(); 2].map(|()| {
        approve_as(
            &store,
            "alice",
            &public,
            &ApplicationAuthorizationParameters {
                state: None,
                resource: Some(RESOURCE.into()),
                ..parameters()
            },
        )
        .code
        .unwrap()
    });
    let tokens = codes.map(|code| {
        mint(
            &store,
            Some(&public),
            ApplicationGrant::AuthorizationCode {
                code: &code,
                redirect_uri: None,
                code_verifier: VERIFIER,
            },
        )
        .unwrap()
    });
    assert_ne!(tokens[0].grant_id, tokens[1].grant_id);
    assert_eq!(tokens[0].access.access_id, tokens[1].access.access_id);
    assert_eq!(tokens[1].access.live_token_count, 2);
    for token in &tokens {
        assert!(resolves(&store, &token.token).is_ok());
        assert_eq!(token.replaced_tokens, 0);
        assert!(token.evicted_grant.is_none());
        let refresh = token.refresh_token.as_deref().unwrap();
        let encoded = refresh.strip_prefix(REFRESH_TOKEN_PREFIX).unwrap();
        assert_eq!(encoded.len(), 64);
        let bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
        assert_eq!(bytes.len(), 48);
        let conn = store.connection.lock().unwrap();
        let matches: bool = conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM application_grants
                   WHERE grant_id = ?1 AND access_id = ?2 AND rotates = 1
                     AND client_id = ?3 AND resource = ?4 AND last_used_at = created_at
                     AND refresh_token_hash = ?5 AND refresh_handle_hash = ?6)",
                params![
                    token.grant_id,
                    token.access.access_id,
                    CLIENT_ADDRESS,
                    RESOURCE,
                    hasher().hash(refresh).unwrap(),
                    hasher()
                        .hmac_base64url(REFRESH_HANDLE_KEY_CONTEXT, &bytes[..REFRESH_HANDLE_BYTES])
                        .unwrap(),
                ],
                |row| row.get(0),
            )
            .unwrap();
        assert!(matches);
        assert!(!format!("{token:?}").contains(refresh));
    }
}

#[test]
fn changing_client_type_counts_old_grants_at_the_cap_and_replaces_them_on_confidential_exchange() {
    let (_temp, store) = fixture();
    let initial = connect(&store, "alice");
    sql(
        &store,
        "UPDATE application_grants
         SET created_at = '2000-01-01T00:00:00Z', last_used_at = '2000-01-01T00:00:00Z'",
    );
    let installed = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        ..registration(false)
    };
    let changes = store
        .reconcile_application_tokens(&registered(Some(installed.clone())), &|_| false)
        .unwrap();
    assert_eq!(
        changes[0].reason,
        ApplicationTokenReconciliationReason::ClientChanged
    );
    assert_eq!(changes[0].revoked_tokens, 1);

    let grant_count = || {
        store
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM application_grants WHERE access_id = ?1",
                [&initial.access.access_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(grant_count(), 1);
    let sign_in = || {
        let decision = approve_as(&store, "alice", &installed, &parameters());
        mint(
            &store,
            Some(&installed),
            code_grant(decision.code.as_deref().unwrap()),
        )
        .unwrap()
    };
    let earliest_public = sign_in();
    for _ in 2..APPLICATION_ACCESS_MAX_GRANTS {
        assert!(sign_in().evicted_grant.is_none());
    }
    assert_eq!(grant_count(), APPLICATION_ACCESS_MAX_GRANTS);
    let latest_public = sign_in();
    assert_eq!(
        latest_public.evicted_grant.unwrap().grant_id,
        initial.grant_id
    );
    assert_eq!(grant_count(), APPLICATION_ACCESS_MAX_GRANTS);
    assert!(resolves(&store, &earliest_public.token).is_ok());

    // The exchange itself revokes live credentials even if reconciliation
    // has yet to run after the registration changes.
    let replacement = connect(&store, "alice");
    assert_eq!(replacement.access.access_id, initial.access.access_id);
    assert_eq!(
        replacement.replaced_tokens,
        APPLICATION_ACCESS_MAX_GRANTS as u64
    );
    assert_eq!(replacement.access.live_token_count, 1);
    assert_eq!(grant_count(), 1);
    for token in [earliest_public.token, latest_public.token] {
        assert!(matches!(
            resolves(&store, &token),
            Err(ManagedStoreError::BrokerTokenRevoked)
        ));
    }
}

fn mint(
    store: &ManagedStore,
    registration: Option<&ApplicationRegistration>,
    grant: ApplicationGrant<'_>,
) -> Result<ApplicationTokenMint, ApplicationGrantRefused> {
    store
        .mint_application_token(
            &hasher(),
            APP,
            registration,
            &AccessKeyTypes::default(),
            grant,
        )
        .unwrap()
        .map(|minted| match minted {
            ApplicationMint::Broker(minted) => minted,
            ApplicationMint::AccessKey(_) => panic!("expected a Broker token"),
        })
}

/// Connects `who` and returns the first mint, which carries the refresh token.
fn connect(store: &ManagedStore, who: &str) -> ApplicationTokenMint {
    let decision = approve(store, who);
    mint(
        store,
        Some(&registration(false)),
        code_grant(decision.code.as_deref().unwrap()),
    )
    .unwrap()
}

fn refresh(
    store: &ManagedStore,
    registration: Option<&ApplicationRegistration>,
    refresh_token: &str,
) -> Result<ApplicationTokenMint, ApplicationGrantRefused> {
    mint(
        store,
        registration,
        ApplicationGrant::RefreshToken {
            refresh_token,
            target: ApplicationTokenTarget::Broker,
        },
    )
}

fn assert_retry_seal_uses_broker_key(
    store: &ManagedStore,
    grant_id: &str,
    previous: &[u8],
    current: &str,
) {
    const RETRY_CONTEXT: &[u8] = b"agent-access/application-refresh/retry/v1";
    let (nonce, ciphertext, current_hash): (Vec<u8>, Vec<u8>, String) = store
        .connection
        .lock()
        .unwrap()
        .query_row(
            "SELECT r.retry_secret_nonce, r.retry_secret_ciphertext, g.refresh_token_hash
             FROM application_grant_retired_tokens r JOIN application_grants g USING (grant_id)
             WHERE r.grant_id = ?1",
            [grant_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let open = |key: &[u8]| {
        Aes256Gcm::new_from_slice(key).unwrap().decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: current_hash.as_bytes(),
            },
        )
    };

    let derive = |hasher: &BrokerTokenHasher| {
        URL_SAFE_NO_PAD
            .decode(hasher.hmac_base64url(RETRY_CONTEXT, previous).unwrap())
            .unwrap()
    };
    let wrong_hasher = BrokerTokenHasher {
        key: Arc::new([7; 32]),
    };
    assert!(open(&derive(&wrong_hasher)).is_err());
    let secret = open(&derive(&hasher())).unwrap();
    let current = URL_SAFE_NO_PAD
        .decode(current.strip_prefix(REFRESH_TOKEN_PREFIX).unwrap())
        .unwrap();
    assert!(secret.as_slice() == &current[REFRESH_HANDLE_BYTES..]);
}

#[test]
fn installed_refresh_retry_window_is_inclusive_and_does_not_move() {
    let (_temp, store) = fixture();
    let public = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        ..registration(false)
    };
    let approval = approve_as(&store, "alice", &public, &parameters());
    let first = mint(
        &store,
        Some(&public),
        code_grant(approval.code.as_deref().unwrap()),
    )
    .unwrap();
    let previous = first.refresh_token.as_deref().unwrap();
    let usernames = store.account_username_policy();
    let renew_at = |now, refresh_token| {
        let mut conn = store.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let outcome = mint_tx(
            false,
            &tx,
            &hasher(),
            APP,
            MintConfig {
                registration: Some(&public),
                access_key_types: &AccessKeyTypes::default(),
                usernames: &usernames,
                installed_idle_ttl: store.installed_idle_ttl(&public),
                idle_ttls: &store.application_idle_ttls,
            },
            ApplicationGrant::RotatingRefreshToken {
                refresh_token,
                resource_valid: true,
            },
            now,
        )
        .unwrap();
        tx.commit().unwrap();
        outcome
    };

    let rotation_time = Utc::now();
    let ApplicationMint::Broker(current) = renew_at(rotation_time, previous).unwrap() else {
        panic!("expected a Broker token");
    };
    let previous_bytes = URL_SAFE_NO_PAD
        .decode(previous.strip_prefix(REFRESH_TOKEN_PREFIX).unwrap())
        .unwrap();
    assert_retry_seal_uses_broker_key(
        &store,
        &first.grant_id,
        &previous_bytes,
        current.refresh_token.as_deref().unwrap(),
    );

    let deadline = rotation_time + Duration::seconds(60);
    let ApplicationMint::Broker(retry) = renew_at(deadline, previous).unwrap() else {
        panic!("expected a Broker token");
    };
    assert_ne!(current.record.token_id, retry.record.token_id);
    assert!(current.refresh_token == retry.refresh_token);

    let debug = format!("{retry:?}");
    let handle = URL_SAFE_NO_PAD.encode(&previous_bytes[..REFRESH_HANDLE_BYTES]);
    assert!(!debug.contains(&handle));
    assert!(!debug.contains(previous));
    assert!(!debug.contains(retry.refresh_token.as_deref().unwrap()));
    assert!(!debug.contains(&retry.token));

    let refused = renew_at(deadline + Duration::nanoseconds(1), previous).unwrap_err();
    assert_eq!(refused.refusal, ApplicationGrantRefusal::RefreshTokenReuse);
    let ended = refused.ended_grant.unwrap();
    assert_eq!(ended.grant_id, first.grant_id);
    assert_eq!(ended.revoked_tokens, 3);
}

fn refusal<T: std::fmt::Debug>(
    result: Result<T, ApplicationGrantRefused>,
) -> ApplicationGrantRefusal {
    result.unwrap_err().refusal
}

fn sql(store: &ManagedStore, statement: &str) {
    store
        .connection
        .lock()
        .unwrap()
        .execute_batch(statement)
        .unwrap();
}

fn resolves(store: &ManagedStore, token: &str) -> Result<BrokerTokenIdentity, ManagedStoreError> {
    store.resolve_broker_token(&hasher(), token)
}

#[test]
fn application_key_migration_preserves_keys_and_enforces_immutable_private_links() {
    let temp = temp();
    let path = temp.path().join("store.sqlite");
    let old = store_at(&path, Some(MANAGED_STORE_ACCESS_KEYS_VERSION));
    historical_user(&old, "alice");
    sql(
        &old,
        "INSERT INTO access_keys
        (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at, created_by)
        VALUES ('ak_portal', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'alice', 'Personal',
          'portal', 'incarnation', '2026-01-01T00:00:00Z', 'alice');
        INSERT INTO access_key_type_links VALUES ('ak_portal', 'inference', 0);",
    );
    let before = old.access_key("ak_portal").unwrap().unwrap();
    drop(old);
    let store = store_at(&path, Some(MANAGED_STORE_APPLICATION_ACCESS_KEYS_VERSION));
    assert!(store.migration_applied_this_open(MANAGED_STORE_APPLICATION_ACCESS_KEYS_VERSION));
    assert_eq!(store.access_key("ak_portal").unwrap().unwrap(), before);
    let fingerprint = format!("sha256:{}", "a".repeat(64));
    {
        let conn = store.connection.lock().unwrap();
        conn.execute(
            "INSERT INTO access_keys
            (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at,
             created_by, application_access_id, broker_tools_fingerprint)
            VALUES ('ak_application', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'alice',
              'example-runner', 'application', 'incarnation', '2026-01-01T00:00:00Z',
              'alice', 'removed-access', ?1)",
            [&fingerprint],
        )
        .unwrap();
        // No foreign key, and application keys carry no stored types.
        super::super::access_keys::check_rows(&conn).unwrap();
        for statement in [
            "UPDATE access_keys SET application_access_id = NULL WHERE key_id = 'ak_application'",
            "UPDATE access_keys SET application_access_id = 'replacement' WHERE key_id = 'ak_application'",
            "UPDATE access_keys SET broker_tools_fingerprint = NULL WHERE key_id = 'ak_application'",
            "UPDATE access_keys SET broker_tools_fingerprint = 'changed' WHERE key_id = 'ak_application'",
        ] {
            assert!(conn.execute(statement, []).is_err(), "{statement}");
        }
        assert!(
            conn.execute(
                "INSERT INTO access_keys
            (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at,
             created_by, broker_tools_fingerprint)
            SELECT 'ak_duplicate', 'ccccccccccccccccccccccccccccccccccccccccccc', principal_id,
              name, origin, username_incarnation, created_at, created_by, broker_tools_fingerprint
            FROM access_keys WHERE key_id = 'ak_application'",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO access_keys
            (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at,
             created_by, broker_tools_fingerprint)
            SELECT 'ak_forbidden', 'ddddddddddddddddddddddddddddddddddddddddddd', principal_id,
              name, 'administrator', username_incarnation, created_at, created_by, 'fingerprint'
            FROM access_keys WHERE key_id = 'ak_application'",
                []
            )
            .is_err()
        );
    }
    drop(store);
    let reopened = store_at(&path, Some(MANAGED_STORE_APPLICATION_ACCESS_KEYS_VERSION));
    assert!(!reopened.migration_applied_this_open(MANAGED_STORE_APPLICATION_ACCESS_KEYS_VERSION));
}

#[test]
fn code_exchange_and_refresh_mint_independent_agent_tokens_hidden_from_token_lists() {
    let (_temp, store) = fixture();
    let request_id = request(&store);
    let pending = store
        .application_authorization_request(&hasher(), &request_id)
        .unwrap();
    assert_eq!(pending.application_id, APP);
    assert_eq!(pending.parameters, parameters());
    assert_eq!(
        store
            .application_connect_denial("alice", APP, true)
            .unwrap(),
        None
    );
    let decision = store
        .decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &registered(Some(registration(false))),
            true,
        )
        .unwrap();
    let code = decision.code.clone().unwrap();
    assert!(code.starts_with("aac_") && !code.starts_with("aab_"));
    let access = decision.access.clone().unwrap();
    assert!(access.enabled && !access.read_only && !access.connected);
    assert_eq!((access.version, access.live_token_count), (1, 0));
    // The request is one use.
    assert!(matches!(
        store.application_authorization_request(&hasher(), &request_id),
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));

    let first = mint(&store, Some(&registration(false)), code_grant(&code)).unwrap();
    let refresh_token = first.refresh_token.clone().unwrap();
    assert!(refresh_token.starts_with("aar_"));
    assert!(first.token.starts_with("aab_ai_"));
    assert_eq!(first.principal_name, "Alex Example");
    assert_eq!(first.expires_in_seconds, 8 * 60 * 60);
    assert!(!first.read_only && first.access.connected);
    assert_eq!(first.record.token_class, BrokerTokenClass::AgentInvoke);
    assert_eq!(first.record.principal_id, "alice");
    assert_eq!(
        first.record.scopes,
        json!({"readOnly": false, "allowedExecutionContexts": ["default"], "allowedServices": ["jira"]})
    );
    let identity = resolves(&store, &first.token).unwrap();
    assert_eq!(identity.principal_id, "alice");
    assert_eq!(identity.token_class, BrokerTokenClass::AgentInvoke);

    let second = refresh(&store, Some(&registration(false)), &refresh_token).unwrap();
    assert!(
        second.refresh_token.is_none(),
        "the refresh token does not rotate"
    );
    assert_ne!(second.token, first.token);
    assert!(resolves(&store, &first.token).is_ok());
    assert!(resolves(&store, &second.token).is_ok());
    assert_eq!(second.access.live_token_count, 2);
    assert!(second.access.last_used_at.is_some());

    // Neither a code nor a refresh token is a caller token.
    for secret in [code.as_str(), refresh_token.as_str()] {
        assert!(matches!(
            resolves(&store, secret),
            Err(ManagedStoreError::BrokerTokenNotFound)
        ));
    }
    // The tokens stay out of every individual token list.
    assert!(
        store
            .list_self_agent_tokens("alice", true, true)
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .list_broker_tokens_for_principal("alice")
            .unwrap()
            .is_empty()
    );
    assert!(store.list_broker_tokens().unwrap().is_empty());
    let listed = store.list_application_access("alice").unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].live_token_count, 2);
    assert!(store.list_application_access("bob").unwrap().is_empty());
}

#[test]
fn a_code_is_consumed_by_its_owning_clients_first_presentation() {
    let (_temp, store) = fixture();
    for (redirect_uri, code_verifier) in [
        (REDIRECT, "wrong-verifier-wrong-verifier-wrong-verifier-01"),
        ("https://runner.example.test/other", VERIFIER),
    ] {
        let decision = approve(&store, "alice");
        let code = decision.code.unwrap();
        let wrong = mint(
            &store,
            Some(&registration(false)),
            ApplicationGrant::AuthorizationCode {
                code: &code,
                redirect_uri: Some(redirect_uri),
                code_verifier,
            },
        );
        assert_eq!(refusal(wrong), ApplicationGrantRefusal::GrantInvalid);
        // The correct presentation no longer works either.
        assert_eq!(
            refusal(mint(&store, Some(&registration(false)), code_grant(&code))),
            ApplicationGrantRefusal::GrantInvalid
        );
    }
    let decision = approve(&store, "alice");
    let code = decision.code.unwrap();
    assert!(mint(&store, Some(&registration(false)), code_grant(&code)).is_ok());
    assert_eq!(
        refusal(mint(&store, Some(&registration(false)), code_grant(&code))),
        ApplicationGrantRefusal::GrantInvalid,
        "a replayed code mints nothing"
    );
    for malformed in ["", "aac_short", "aab_ai_notacode", &"x".repeat(47)] {
        assert_eq!(
            refusal(mint(
                &store,
                Some(&registration(false)),
                code_grant(malformed)
            )),
            ApplicationGrantRefusal::GrantInvalid
        );
    }
}

#[test]
fn another_client_cannot_spend_a_code_or_reveal_its_owner() {
    let (_temp, store) = fixture();
    let confidential = registration(false);
    let installed = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        ..confidential.clone()
    };
    let other_installed = ApplicationRegistration {
        application_id: "example-editor".into(),
        ..installed.clone()
    };
    let with_address = ApplicationRegistration {
        client_id: Some("https://assistant.example/oauth/client.json".into()),
        ..installed.clone()
    };
    for (owner, other) in [
        (&confidential, &other_installed),
        (&installed, &other_installed),
        (&confidential, &installed),
        (&with_address, &installed),
    ] {
        let decision = approve_as(&store, "alice", owner, &parameters());
        let code = code_grant(decision.code.as_deref().unwrap());
        let refused = store
            .mint_application_token(
                &hasher(),
                &other.application_id,
                Some(other),
                &AccessKeyTypes::default(),
                code,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refused,
            ApplicationGrantRefused {
                refusal: ApplicationGrantRefusal::GrantInvalid,
                principal_id: None,
                access_id: None,
                ended_grant: None,
            }
        );
        assert!(mint(&store, Some(owner), code).is_ok());
    }
}

#[test]
fn expired_requests_and_codes_are_refused() {
    let (_temp, store) = fixture();
    let request_id = request(&store);
    sql(
        &store,
        "UPDATE application_authorization_requests SET created_at = '2000-01-01T00:00:00Z',
         expires_at = '2000-01-01T00:10:00Z'",
    );
    assert!(matches!(
        store.application_authorization_request(&hasher(), &request_id),
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    assert!(matches!(
        store.decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &registered(Some(registration(false))),
            true
        ),
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    assert!(matches!(
        store.application_authorization_request(&hasher(), "not-a-request"),
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));

    let code = approve(&store, "alice").code.unwrap();
    sql(
        &store,
        "UPDATE application_authorization_codes SET created_at = '2000-01-01T00:00:00Z',
         expires_at = '2000-01-01T00:01:00Z'",
    );
    assert_eq!(
        refusal(mint(&store, Some(&registration(false)), code_grant(&code))),
        ApplicationGrantRefusal::GrantInvalid
    );
}

#[test]
fn a_person_who_may_not_connect_is_refused_and_can_still_return() {
    let (_temp, store) = fixture();
    principal(&store, "robot", "service_account");
    let request_id = request(&store);
    // Level `none`: there are no terms.
    assert_eq!(
        store
            .application_connect_denial("alice", APP, false)
            .unwrap(),
        Some(ApplicationConnectDenial::ConnectingDisabled)
    );
    assert!(matches!(
        store.decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &registered(Some(ApplicationRegistration {
                terms: None,
                ..registration(false)
            })),
            true
        ),
        Err(ManagedStoreError::ApplicationAccessDenied(
            ApplicationConnectDenial::ConnectingDisabled
        ))
    ));
    assert!(matches!(
        store.decide_application_authorization(
            &hasher(),
            &request_id,
            "robot",
            &registered(Some(registration(false))),
            true
        ),
        Err(ManagedStoreError::ApplicationAccessDenied(
            ApplicationConnectDenial::NotHuman
        ))
    ));
    // Another application's registration never decides this request.
    let other = ApplicationRegistration {
        application_id: "another-application".into(),
        ..registration(false)
    };
    assert!(matches!(
        store.decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &|_| Some(other.clone()),
            true
        ),
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    assert!(store.list_application_access("alice").unwrap().is_empty());
    // A refused approval leaves the request for the return to the application.
    let cancelled = store
        .decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &registered(Some(ApplicationRegistration {
                terms: None,
                ..registration(false)
            })),
            false,
        )
        .unwrap();
    assert!(cancelled.code.is_none() && cancelled.access.is_none());
    assert_eq!(cancelled.parameters, parameters());
    assert!(matches!(
        store.decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &registered(Some(registration(false))),
            false
        ),
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));

    // An access an administrator disabled cannot be reconnected.
    let minted = connect(&store, "alice");
    store
        .update_application_access(
            "alice",
            &minted.access.access_id,
            ApplicationAccessUpdate {
                enabled: Some(false),
                read_only: None,
            },
            1,
            "admin",
        )
        .unwrap();
    assert_eq!(
        store
            .application_connect_denial("alice", APP, true)
            .unwrap(),
        Some(ApplicationConnectDenial::AccessDisabled)
    );
    assert!(matches!(
        store.decide_application_authorization(
            &hasher(),
            &request(&store),
            "alice",
            &registered(Some(registration(false))),
            true
        ),
        Err(ManagedStoreError::ApplicationAccessDenied(
            ApplicationConnectDenial::AccessDisabled
        ))
    ));
}

#[test]
fn settings_changes_advance_the_version_once_and_end_live_tokens() {
    let (_temp, store) = fixture();
    let minted = connect(&store, "alice");
    let refresh_token = minted.refresh_token.clone().unwrap();
    let access_id = minted.access.access_id.clone();
    let update = |enabled, read_only, version| {
        store.update_application_access(
            "alice",
            &access_id,
            ApplicationAccessUpdate { enabled, read_only },
            version,
            "admin",
        )
    };
    // A no-op writes nothing and ends nothing.
    let (before, after) = update(Some(true), Some(false), 1).unwrap();
    assert_eq!(before, after);
    assert!(resolves(&store, &minted.token).is_ok());
    assert!(matches!(
        update(Some(false), None, 2),
        Err(ManagedStoreError::VersionConflict)
    ));
    assert!(matches!(
        store.update_application_access(
            "bob",
            &access_id,
            ApplicationAccessUpdate {
                enabled: Some(false),
                read_only: None
            },
            1,
            "admin"
        ),
        Err(ManagedStoreError::ApplicationAccessNotFound)
    ));

    // Read-only: the live token ends, and the next one carries the ceiling
    // although the application's level is read and write.
    let (_, after) = update(None, Some(true), 1).unwrap();
    assert_eq!(
        (after.version, after.read_only, after.live_token_count),
        (2, true, 0)
    );
    assert_eq!(after.updated_by, "admin");
    assert!(matches!(
        resolves(&store, &minted.token),
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    let narrowed = refresh(&store, Some(&registration(false)), &refresh_token).unwrap();
    assert!(narrowed.read_only);
    assert_eq!(narrowed.record.scopes["readOnly"], true);

    // Disabled: the token ends and the same refresh token mints nothing
    // until an administrator enables the access again.
    let (_, after) = update(Some(false), None, 2).unwrap();
    assert_eq!((after.version, after.enabled), (3, false));
    assert!(resolves(&store, &narrowed.token).is_err());
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &refresh_token)),
        ApplicationGrantRefusal::AccessDisabled
    );
    update(Some(true), Some(false), 3).unwrap();
    let restored = refresh(&store, Some(&registration(false)), &refresh_token).unwrap();
    assert!(!restored.read_only);
    // The application's own level also narrows.
    assert!(
        refresh(&store, Some(&registration(true)), &refresh_token)
            .unwrap()
            .read_only
    );
}

#[test]
fn removal_reconnect_and_revocation_end_the_access_tokens() {
    let (_temp, store) = fixture();
    let first = connect(&store, "alice");
    let old_refresh = first.refresh_token.clone().unwrap();

    // Approving again changes nothing until its code is redeemed: an
    // approval the application never exchanges leaves the consent working.
    let unredeemed = approve(&store, "alice");
    let decision = approve(&store, "alice");
    assert_eq!(
        decision.access.as_ref().unwrap().access_id,
        first.access.access_id
    );
    assert!(decision.access.as_ref().unwrap().connected);
    assert_eq!(decision.access.as_ref().unwrap().live_token_count, 1);
    assert!(resolves(&store, &first.token).is_ok());
    let still = refresh(&store, Some(&registration(false)), &old_refresh).unwrap();
    // A failed exchange consumes its code and still changes nothing.
    let failed = approve(&store, "alice");
    assert_eq!(
        refusal(mint(
            &store,
            Some(&registration(false)),
            ApplicationGrant::AuthorizationCode {
                code: failed.code.as_deref().unwrap(),
                redirect_uri: Some(REDIRECT),
                code_verifier: "wrong-verifier-wrong-verifier-wrong-verifier-01",
            }
        )),
        ApplicationGrantRefusal::GrantInvalid
    );
    assert!(resolves(&store, &first.token).is_ok() && resolves(&store, &still.token).is_ok());
    assert!(refresh(&store, Some(&registration(false)), &old_refresh).is_ok());

    // The exchange installs the new grant and, in the same transaction, ends
    // the previous refresh token, its tokens and every other pending code.
    let second = mint(
        &store,
        Some(&registration(false)),
        code_grant(decision.code.as_deref().unwrap()),
    )
    .unwrap();
    assert_eq!(second.replaced_tokens, 3);
    assert_eq!(second.access.access_id, first.access.access_id);
    assert_eq!(second.access.live_token_count, 1);
    assert!(resolves(&store, &first.token).is_err() && resolves(&store, &still.token).is_err());
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &old_refresh)),
        ApplicationGrantRefusal::GrantInvalid
    );
    assert_eq!(
        refusal(mint(
            &store,
            Some(&registration(false)),
            code_grant(unredeemed.code.as_deref().unwrap())
        )),
        ApplicationGrantRefusal::GrantInvalid,
        "an older approval's code ended with the exchange"
    );
    let refresh_token = second.refresh_token.clone().unwrap();

    // Another application cannot revoke these.
    for token in [second.token.as_str(), refresh_token.as_str()] {
        assert_eq!(
            store
                .revoke_application_token(&hasher(), "another-application", token)
                .unwrap(),
            ApplicationRevocation::Unknown
        );
    }
    assert_eq!(
        store
            .revoke_application_token(&hasher(), APP, "unknown-token")
            .unwrap(),
        ApplicationRevocation::Unknown
    );
    // An access token: only that token ends.
    let third = refresh(&store, Some(&registration(false)), &refresh_token).unwrap();
    assert!(matches!(
        store
            .revoke_application_token(&hasher(), APP, &second.token)
            .unwrap(),
        ApplicationRevocation::AccessToken { .. }
    ));
    assert_eq!(
        store
            .revoke_application_token(&hasher(), APP, &second.token)
            .unwrap(),
        ApplicationRevocation::Unknown
    );
    assert!(matches!(
        resolves(&store, &second.token),
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(resolves(&store, &third.token).is_ok());
    // The refresh token: the access goes with every live token.
    let ApplicationRevocation::Access { revoked_tokens, .. } = store
        .revoke_application_token(&hasher(), APP, &refresh_token)
        .unwrap()
    else {
        panic!("the refresh token names the access");
    };
    assert_eq!(revoked_tokens, 1);
    assert!(resolves(&store, &third.token).is_err());
    assert!(store.list_application_access("alice").unwrap().is_empty());
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &refresh_token)),
        ApplicationGrantRefusal::GrantInvalid
    );
    // Ended tokens of a removed access stay out of token lists.
    assert!(
        store
            .list_self_agent_tokens("alice", true, true)
            .unwrap()
            .is_empty()
    );

    // Removal by the person or a version-checked administrator.
    let again = connect(&store, "alice");
    assert!(matches!(
        store.remove_application_access("alice", &again.access.access_id, 7, "admin"),
        Err(ManagedStoreError::VersionConflict)
    ));
    assert!(matches!(
        store.disconnect_application_access("bob", &again.access.access_id, "bob"),
        Err(ManagedStoreError::ApplicationAccessNotFound)
    ));
    let (_, row_removed) = store
        .disconnect_application_access("alice", &again.access.access_id, "alice")
        .unwrap();
    assert!(row_removed, "an unrestricted access leaves no row");
    assert!(resolves(&store, &again.token).is_err());
    assert!(store.list_application_access("alice").unwrap().is_empty());
}

#[test]
fn mint_rechecks_the_application_the_person_idleness_and_the_live_bound() {
    let (_temp, store) = fixture();
    let minted = connect(&store, "alice");
    let refresh_token = minted.refresh_token.clone().unwrap();
    // The application was removed, or its level became `none`.
    assert_eq!(
        refusal(refresh(&store, None, &refresh_token)),
        ApplicationGrantRefusal::ApplicationUnavailable
    );
    // The same refresh token works again once the application returns.
    assert!(refresh(&store, Some(&registration(false)), &refresh_token).is_ok());

    // Disabling the person ends the tokens at once; re-enabling does not
    // restore them, and the refresh token works again.
    store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "alice".into(),
            display_name: None,
            email: None,
            status: Some("disabled".into()),
        })
        .unwrap();
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &refresh_token)),
        ApplicationGrantRefusal::PrincipalUnavailable
    );
    store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "alice".into(),
            display_name: None,
            email: None,
            status: Some("active".into()),
        })
        .unwrap();
    assert!(matches!(
        resolves(&store, &minted.token),
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert_eq!(
        store.list_application_access("alice").unwrap()[0].live_token_count,
        0
    );
    assert!(refresh(&store, Some(&registration(false)), &refresh_token).is_ok());

    // Idle expiry counts from the last use.
    sql(
        &store,
        "UPDATE application_grants SET last_used_at = '2000-01-01T00:00:00Z'",
    );
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &refresh_token)),
        ApplicationGrantRefusal::RefreshTokenIdle
    );
    sql(
        &store,
        "UPDATE application_grants SET last_used_at = created_at",
    );
    assert!(refresh(&store, Some(&registration(false)), &refresh_token).is_ok());

    // The live-token bound.
    let live = store.list_application_access("alice").unwrap()[0].live_token_count;
    for _ in live..APPLICATION_ACCESS_MAX_LIVE_TOKENS {
        assert!(refresh(&store, Some(&registration(false)), &refresh_token).is_ok());
    }
    let limited = refresh(&store, Some(&registration(false)), &refresh_token).unwrap_err();
    assert_eq!(limited.refusal, ApplicationGrantRefusal::TokenLimit);
    assert_eq!(limited.principal_id.as_deref(), Some("alice"));
}

#[test]
fn ended_tokens_are_deleted_after_the_retention_time() {
    let (_temp, store) = fixture();
    let minted = connect(&store, "alice");
    let refresh_token = minted.refresh_token.clone().unwrap();
    let kept = refresh(&store, Some(&registration(false)), &refresh_token).unwrap();
    let recent = refresh(&store, Some(&registration(false)), &refresh_token).unwrap();
    let count = |store: &ManagedStore| -> i64 {
        store
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(1) FROM broker_tokens WHERE application_access_id IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    sql(
        &store,
        &format!(
            "UPDATE broker_tokens SET expires_at = '2000-01-01T00:00:00Z' WHERE token_id = '{}';
             UPDATE broker_tokens SET revoked_at = '2000-01-01T00:00:00+00:00', revoked_by = 'alice'
               WHERE token_id = '{}';
             UPDATE broker_tokens SET revoked_at = '{}', revoked_by = 'alice' WHERE token_id = '{}';",
            minted.record.token_id,
            kept.record.token_id,
            now_string(),
            recent.record.token_id
        ),
    );
    assert_eq!(count(&store), 3);
    // The next token request runs retention; a recently ended token stays.
    assert!(refresh(&store, Some(&registration(false)), &refresh_token).is_ok());
    assert_eq!(count(&store), 2);
    assert!(store.broker_token(&recent.record.token_id).is_ok());
    assert!(matches!(
        store.broker_token(&minted.record.token_id),
        Err(ManagedStoreError::BrokerTokenNotFound)
    ));
}

#[test]
fn the_principal_name_is_never_empty_and_is_bounded() {
    assert_eq!(
        application_principal_name(Some(" Alex Example "), "alice"),
        "Alex Example"
    );
    for absent in [None, Some(""), Some("   ")] {
        assert_eq!(application_principal_name(absent, "alice"), "alice");
    }
    let long = "é".repeat(300);
    assert_eq!(
        application_principal_name(Some(&long), "alice")
            .chars()
            .count(),
        256
    );
    // A person without a display name is named by their principal ID.
    let (_temp, store) = fixture();
    let minted = connect(&store, "bob");
    assert_eq!(minted.principal_name, "bob");
    let refreshed = refresh(
        &store,
        Some(&registration(false)),
        minted.refresh_token.as_deref().unwrap(),
    )
    .unwrap();
    assert_eq!(refreshed.principal_name, "bob");
}

fn set_settings(
    store: &ManagedStore,
    access: &ApplicationAccessRecord,
    enabled: Option<bool>,
    read_only: Option<bool>,
) -> ApplicationAccessRecord {
    store
        .update_application_access(
            &access.principal_id,
            &access.access_id,
            ApplicationAccessUpdate { enabled, read_only },
            access.version,
            "admin",
        )
        .unwrap()
        .1
}

fn only_access(store: &ManagedStore, who: &str) -> ApplicationAccessRecord {
    let mut listed = store.list_application_access(who).unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    listed.remove(0)
}

#[test]
fn removing_the_last_counting_grant_also_ends_hidden_grants_and_pending_codes() {
    let (_temp, store) = fixture();
    let store = store.with_application_idle_ttls(BTreeMap::from([(APP.into(), 3600)]));
    let public = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        ..registration(false)
    };
    let sign_in = || {
        let approved = approve_as(&store, "alice", &public, &parameters());
        mint(
            &store,
            Some(&public),
            code_grant(approved.code.as_deref().unwrap()),
        )
        .unwrap()
    };
    let hidden = sign_in();
    let current = sign_in();
    let restricted = set_settings(&store, &current.access, None, Some(true));
    let outstanding = approve_as(&store, "alice", &public, &parameters());
    let current = mint(
        &store,
        Some(&public),
        ApplicationGrant::RotatingRefreshToken {
            refresh_token: current.refresh_token.as_deref().unwrap(),
            resource_valid: true,
        },
    )
    .unwrap();
    store
        .connection
        .lock()
        .unwrap()
        .execute(
            "UPDATE application_grants SET created_at = '2000-01-01T00:00:00Z',
         last_used_at = '2000-01-01T00:00:00Z' WHERE grant_id = ?1",
            [&hidden.grant_id],
        )
        .unwrap();

    let before = only_access(&store, "alice");
    let [visible] = before.grants.as_slice() else {
        panic!("expected only the counting grant");
    };
    assert_eq!(visible.grant_id, current.grant_id);
    let removed = store
        .remove_application_grant("alice", &before.access_id, &current.grant_id, "alice")
        .unwrap();
    assert_eq!(removed.access, before);
    assert!(removed.disconnected && !removed.row_removed);
    assert_eq!(removed.revoked_tokens, 1);
    assert!(matches!(
        resolves(&store, &current.token),
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));

    let remaining = only_access(&store, "alice");
    assert_eq!(remaining.access_id, restricted.access_id);
    assert_eq!(remaining.version, restricted.version);
    assert!(remaining.read_only && !remaining.connected && remaining.grants.is_empty());
    let pending_rows = {
        let conn = store.connection.lock().unwrap();
        ["application_grants", "application_authorization_codes"]
            .map(|table| count_table(&conn, table).unwrap())
    };
    assert_eq!(pending_rows, [0, 0]);
    assert_eq!(
        refusal(mint(
            &store,
            Some(&public),
            code_grant(outstanding.code.as_deref().unwrap()),
        )),
        ApplicationGrantRefusal::GrantInvalid
    );
}

#[test]
fn disconnecting_never_lifts_an_administrator_restriction() {
    let (_temp, store) = fixture();
    // Read-only: the person removes their access and approves again.
    let minted = connect(&store, "alice");
    let restricted = set_settings(&store, &minted.access, None, Some(true));
    assert_eq!((restricted.version, restricted.read_only), (2, true));
    let token = refresh(
        &store,
        Some(&registration(false)),
        minted.refresh_token.as_deref().unwrap(),
    )
    .unwrap();
    let (before, row_removed) = store
        .disconnect_application_access("alice", &restricted.access_id, "alice")
        .unwrap();
    assert!(before.connected && !row_removed);
    let kept = only_access(&store, "alice");
    assert_eq!(kept.access_id, restricted.access_id);
    assert!(!kept.connected && kept.read_only && kept.enabled);
    assert_eq!(kept.version, 2, "a disconnect is not a settings change");
    assert_eq!(kept.live_token_count, 0);
    assert!(resolves(&store, &token.token).is_err());
    assert_eq!(
        refusal(refresh(
            &store,
            Some(&registration(false)),
            minted.refresh_token.as_deref().unwrap()
        )),
        ApplicationGrantRefusal::GrantInvalid
    );
    // A disconnected access is not the person's to remove again.
    assert!(matches!(
        store.disconnect_application_access("alice", &kept.access_id, "alice"),
        Err(ManagedStoreError::ApplicationAccessNotFound)
    ));
    // Approving again reuses the row and its restriction.
    let again = connect(&store, "alice");
    assert_eq!(again.access.access_id, restricted.access_id);
    assert!(again.read_only && again.access.read_only);
    assert_eq!(again.access.version, 2);
    assert_eq!(again.record.scopes["readOnly"], true);

    // The application revoking its refresh token keeps the restriction too.
    let ApplicationRevocation::Access {
        row_removed,
        revoked_tokens,
        ..
    } = store
        .revoke_application_token(&hasher(), APP, again.refresh_token.as_deref().unwrap())
        .unwrap()
    else {
        panic!("the refresh token names the access");
    };
    assert!(!row_removed);
    assert_eq!(revoked_tokens, 1);
    let kept = only_access(&store, "alice");
    assert!(!kept.connected && kept.read_only);
    assert!(connect(&store, "alice").read_only);

    // Disabled: neither removal nor revocation lets the person back in.
    let disabled = set_settings(
        &store,
        &only_access(&store, "alice"),
        Some(false),
        Some(false),
    );
    assert!(!disabled.enabled && disabled.connected);
    let (_, row_removed) = store
        .disconnect_application_access("alice", &disabled.access_id, "alice")
        .unwrap();
    assert!(!row_removed);
    assert_eq!(
        store
            .application_connect_denial("alice", APP, true)
            .unwrap(),
        Some(ApplicationConnectDenial::AccessDisabled)
    );
    assert!(matches!(
        store.decide_application_authorization(
            &hasher(),
            &request(&store),
            "alice",
            &registered(Some(registration(false))),
            true
        ),
        Err(ManagedStoreError::ApplicationAccessDenied(
            ApplicationConnectDenial::AccessDisabled
        ))
    ));
    // Retention keeps a restricted row and its settings.
    request(&store);
    let kept = only_access(&store, "alice");
    assert_eq!(
        (kept.enabled, kept.connected, kept.version),
        (false, false, 3)
    );

    // An administrator's edit made with the version read before a disconnect
    // still applies, and only an administrator's removal deletes the row.
    let enabled = set_settings(&store, &disabled, Some(true), None);
    assert_eq!(enabled.version, 4);
    let reconnected = connect(&store, "alice");
    let narrowed = set_settings(&store, &reconnected.access, None, Some(true));
    store
        .disconnect_application_access("alice", &narrowed.access_id, "alice")
        .unwrap();
    assert!(matches!(
        store.remove_application_access(
            "alice",
            &narrowed.access_id,
            narrowed.version - 1,
            "admin"
        ),
        Err(ManagedStoreError::VersionConflict)
    ));
    store
        .remove_application_access("alice", &narrowed.access_id, narrowed.version, "admin")
        .unwrap();
    assert!(store.list_application_access("alice").unwrap().is_empty());
    // With the row gone the person connects afresh.
    let fresh = connect(&store, "alice");
    assert!(!fresh.read_only);
    assert_ne!(fresh.access.access_id, narrowed.access_id);
}

#[test]
fn an_abandoned_approval_leaves_no_access() {
    let (_temp, store) = fixture();
    let decision = approve(&store, "alice");
    let pending = only_access(&store, "alice");
    assert!(!pending.connected);
    // The code can still be exchanged while it is valid.
    request(&store);
    assert_eq!(only_access(&store, "alice").access_id, pending.access_id);
    sql(
        &store,
        "UPDATE application_authorization_codes SET created_at = '2000-01-01T00:00:00Z',
         expires_at = '2000-01-01T00:01:00Z'",
    );
    request(&store);
    assert!(store.list_application_access("alice").unwrap().is_empty());
    assert_eq!(
        refusal(mint(
            &store,
            Some(&registration(false)),
            code_grant(decision.code.as_deref().unwrap())
        )),
        ApplicationGrantRefusal::GrantInvalid
    );
}

#[test]
fn a_redirect_uri_removed_from_the_registration_is_never_used() {
    let (_temp, store) = fixture();
    let moved = ApplicationRegistration {
        redirect_uris: Some(vec!["https://runner.example.test/new-callback".into()]),
        ..registration(false)
    };
    // A pending request for the removed address is invalid for either decision.
    let request_id = request(&store);
    for approve in [true, false] {
        for lookup in [registered(Some(moved.clone())), registered(None)] {
            assert!(matches!(
                store.decide_application_authorization(
                    &hasher(),
                    &request_id,
                    "alice",
                    &lookup,
                    approve
                ),
                Err(ManagedStoreError::ApplicationAuthorizationInvalid)
            ));
        }
    }
    assert!(store.list_application_access("alice").unwrap().is_empty());
    // The request itself was not consumed by the refusals.
    let decision = store
        .decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &registered(Some(registration(false))),
            true,
        )
        .unwrap();
    // A code approved before the address was removed is refused at exchange.
    assert_eq!(
        refusal(mint(
            &store,
            Some(&moved),
            code_grant(decision.code.as_deref().unwrap())
        )),
        ApplicationGrantRefusal::GrantInvalid
    );
}

#[test]
fn reconciliation_ends_tokens_the_current_registration_would_not_mint() {
    let (_temp, store) = fixture();
    let alice = connect(&store, "alice");
    let bob = connect(&store, "bob");
    let alice_refresh = alice.refresh_token.clone().unwrap();
    let reconcile = |registration: Option<ApplicationRegistration>| {
        store
            .reconcile_application_tokens(&registered(registration), &|_| false)
            .unwrap()
    };
    let ended = |reason, revoked_tokens| {
        vec![ApplicationTokenReconciliation {
            application_id: APP.into(),
            reason,
            revoked_tokens,
        }]
    };
    // Nothing changes while the registration still mints the same tokens,
    // whatever the order of its lists.
    assert_eq!(reconcile(Some(registration(false))), vec![]);
    let mut wider = registration(false);
    wider.terms.as_mut().unwrap().access_token_ttl_seconds = 60;
    assert_eq!(reconcile(Some(wider)), vec![]);
    assert!(resolves(&store, &alice.token).is_ok());

    // Read-only for everyone: write-capable tokens end, and tokens that were
    // already read-only, here by an administrator's setting, stay.
    let narrowed = set_settings(&store, &bob.access, None, Some(true));
    let bob_read_only = refresh(
        &store,
        Some(&registration(false)),
        bob.refresh_token.as_deref().unwrap(),
    )
    .unwrap();
    assert!(bob_read_only.read_only && narrowed.read_only);
    assert_eq!(
        reconcile(Some(registration(true))),
        ended(
            ApplicationTokenReconciliationReason::RegistrationNarrowed,
            1
        )
    );
    assert!(matches!(
        resolves(&store, &alice.token),
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(resolves(&store, &bob_read_only.token).is_ok());
    assert_eq!(
        reconcile(Some(registration(true))),
        vec![],
        "it is idempotent"
    );
    // The refresh token is unaffected: the next request mints under the new level.
    let alice_read_only = refresh(&store, Some(&registration(true)), &alice_refresh).unwrap();
    assert!(alice_read_only.read_only);
    // Widening again ends nothing.
    assert_eq!(reconcile(Some(registration(false))), vec![]);

    // Changed contexts or services end every token minted with the old ones.
    for change in [
        |terms: &mut ApplicationAccessTerms| {
            terms.allowed_execution_contexts = vec!["other".into()]
        },
        |terms: &mut ApplicationAccessTerms| terms.allowed_services = None,
        |terms: &mut ApplicationAccessTerms| {
            terms.allowed_services = Some(vec!["jira".into(), "gitlab".into()])
        },
    ] {
        let token = refresh(&store, Some(&registration(false)), &alice_refresh).unwrap();
        let mut changed = registration(false);
        change(changed.terms.as_mut().unwrap());
        let report = reconcile(Some(changed));
        assert_eq!(report.len(), 1);
        assert_eq!(
            report[0].reason,
            ApplicationTokenReconciliationReason::RegistrationNarrowed
        );
        assert!(resolves(&store, &token.token).is_err());
    }

    // Level none, then a removed registration: every live token ends.
    let first = refresh(&store, Some(&registration(false)), &alice_refresh).unwrap();
    let second = refresh(&store, Some(&registration(false)), &alice_refresh).unwrap();
    assert_eq!(
        reconcile(Some(ApplicationRegistration {
            terms: None,
            ..registration(false)
        })),
        ended(ApplicationTokenReconciliationReason::ConnectingDisabled, 2)
    );
    assert!(resolves(&store, &first.token).is_err() && resolves(&store, &second.token).is_err());
    let third = refresh(&store, Some(&registration(false)), &alice_refresh).unwrap();
    assert_eq!(
        reconcile(None),
        ended(ApplicationTokenReconciliationReason::RegistrationRemoved, 1)
    );
    assert!(resolves(&store, &third.token).is_err());
    // Ordinary tokens and the access rows are untouched, and registering the
    // application again makes the same refresh token work.
    assert_eq!(store.list_application_access("alice").unwrap().len(), 1);
    assert!(refresh(&store, Some(&registration(false)), &alice_refresh).is_ok());
}

#[test]
fn pending_requests_are_bounded() {
    let (_temp, store) = fixture();
    request(&store);
    {
        let conn = store.connection.lock().unwrap();
        for index in 1..APPLICATION_AUTHORIZATION_MAX_PENDING {
            let mut hash = [0_u8; 32];
            hash[..8].copy_from_slice(&index.to_be_bytes());
            conn.execute(
                "INSERT INTO application_authorization_requests
                 (request_hash, application_id, client_id, client_type, encrypted_payload,
                  encryption_nonce, created_at, expires_at)
                 VALUES (?1, ?2, ?2, 'confidential', x'00', x'000000000000000000000000',
                  '2000-01-01T00:00:00Z', '2999-01-01T00:00:00Z')",
                params![hash.as_slice(), APP],
            )
            .unwrap();
        }
    }
    assert!(matches!(
        store.create_application_authorization_request(
            &hasher(),
            &registration(false),
            &parameters()
        ),
        Err(ManagedStoreError::ApplicationAuthorizationCapacity)
    ));
    // Expired requests make room.
    sql(
        &store,
        "UPDATE application_authorization_requests SET created_at = '2000-01-01T00:00:00Z',
         expires_at = '2000-01-01T00:10:00Z' WHERE encrypted_payload = x'00'",
    );
    request(&store);
}

#[test]
fn secrets_stay_out_of_debug_output_and_the_database() {
    let (temp, store) = fixture();
    let request_id = request(&store);
    let pending = store
        .application_authorization_request(&hasher(), &request_id)
        .unwrap();
    let decision = store
        .decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &registered(Some(registration(false))),
            true,
        )
        .unwrap();
    let code = decision.code.clone().unwrap();
    let minted = mint(&store, Some(&registration(false)), code_grant(&code)).unwrap();
    let refresh_token = minted.refresh_token.clone().unwrap();
    let debug = format!(
        "{pending:?} {decision:?} {minted:?} {:?}",
        pending.parameters
    );
    for secret in [
        request_id.as_str(),
        code.as_str(),
        refresh_token.as_str(),
        minted.token.as_str(),
        "client-state",
        &parameters().code_challenge,
    ] {
        assert!(!debug.contains(secret), "{debug}");
    }
    drop(store);
    let mut stored = fs::read(temp.path().join("store.sqlite")).unwrap();
    if let Ok(bytes) = fs::read(temp.path().join("store.sqlite-wal")) {
        stored.extend(bytes);
    }
    let contains = |needle: &str| stored.windows(needle.len()).any(|w| w == needle.as_bytes());
    for secret in [
        request_id.as_str(),
        code.as_str(),
        refresh_token.as_str(),
        minted.token.as_str(),
        "client-state",
    ] {
        assert!(!contains(secret), "a raw secret reached the database");
    }
}

#[test]
fn migration_037_adds_application_access_and_preserves_existing_tokens() {
    let temp = temp();
    let path = temp.path().join("store.sqlite");
    let old = store_at(&path, Some(MANAGED_STORE_MICROSOFT_ENROLLMENTS_VERSION));
    historical_user(&old, "alice");
    // The historical schema has no resource rows. Supply its empty catalog
    // explicitly so this fixture does not invoke the current resource reader.
    let issued = old
        .issue_broker_token_with_catalog(
            &hasher(),
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "existing".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: json!({"readOnly": true, "allowedExecutionContexts": ["default"]}),
                expires_at: None,
                created_by: "admin".into(),
            },
            Some(&ManagedResourceCatalog::default()),
        )
        .unwrap();
    drop(old);
    // Exercise this migration's own structural contract even after later
    // migrations change shared tables such as the resource selector catalog.
    let store = store_at(&path, Some(MANAGED_STORE_APPLICATION_ACCESS_VERSION));
    assert_eq!(
        store.schema_version,
        MANAGED_STORE_APPLICATION_ACCESS_VERSION
    );
    let kept = store.broker_token(&issued.record.token_id).unwrap();
    assert_eq!(kept, issued.record);
    assert_eq!(
        store
            .list_self_agent_tokens("alice", true, true)
            .unwrap()
            .len(),
        1
    );
    // Keep the original token for a resolution check after the full upgrade.
    sql(&store, "BEGIN");
    // Seed this historical schema directly: current mint/retention operations
    // also require the application-key table introduced by later migrations.
    sql(
        &store,
        "INSERT INTO application_access
        (access_id, principal_id, application_id, enabled, read_only, version,
         created_at, connected_at, updated_at, updated_by)
        VALUES ('00000000-0000-4000-8000-000000000002', 'alice', 'example-runner', 1, 0, 1,
         '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'admin');
        UPDATE broker_tokens SET application_access_id = '00000000-0000-4000-8000-000000000002';
        INSERT INTO application_authorization_codes
        (code_hash, access_id, application_id, redirect_uri, code_challenge, created_at, expires_at)
        VALUES ('code-hash', '00000000-0000-4000-8000-000000000002', 'example-runner',
         'https://runner.example.test/callback', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
         '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z');",
    );
    {
        let conn = store.connection.lock().unwrap();
        validate_structure(&conn).unwrap();
        // Only humans hold application access.
        principal_insert_robot(&conn);
        assert!(
            conn.execute(
                "INSERT INTO application_access (access_id, principal_id, application_id, enabled,
                 read_only, version, created_at, connected_at, updated_at, updated_by)
                 VALUES ('00000000-0000-4000-8000-000000000001', 'robot', 'example-runner', 1, 0, 1,
                 '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'admin')",
                [],
            )
            .is_err()
        );
        assert!(
            conn.execute("UPDATE application_access SET application_id = 'other'", [])
                .is_err()
        );
    }
    // Deleting the person removes the access, its codes and its tokens.
    sql(
        &store,
        "DELETE FROM principals WHERE principal_id = 'alice'",
    );
    let conn = store.connection.lock().unwrap();
    for table in [
        "application_access",
        "application_authorization_codes",
        "broker_tokens",
    ] {
        assert_eq!(count_table(&conn, table).unwrap(), 0, "{table}");
    }
    validate_structure(&conn).unwrap();
    conn.execute_batch("ROLLBACK").unwrap();
    drop(conn);
    drop(store);
    // Resolution reads membership columns that were added after this migration.
    assert!(resolves(&store_at(&path, None), &issued.token).is_ok());
}

fn principal_insert_robot(conn: &Connection) {
    conn.execute(
        "INSERT INTO principals (principal_id, kind, status, created_at, updated_at, created_by,
         role, self_service_enabled, agent_token_issuance)
         VALUES ('robot', 'service_account', 'active', '2026-01-01T00:00:00Z',
         '2026-01-01T00:00:00Z', 'admin', 'user', 0, 'disabled')",
        [],
    )
    .unwrap();
}
