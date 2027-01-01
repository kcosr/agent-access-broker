use super::*;
use crate::ApplicationAccessTerms;
use serde_json::json;

#[path = "application_access_key_tests.rs"]
mod keys;
#[path = "application_snapshot_tests.rs"]
mod snapshots;

const APP: &str = "example-runner";
const REDIRECT: &str = "https://runner.example.test/auth/broker/callback";
const VERIFIER: &str = "verifier-verifier-verifier-verifier-verifier-0123";

fn hasher() -> BrokerTokenHasher {
    BrokerTokenHasher {
        key: Arc::new([9; 32]),
    }
}

async fn principal(store: &ManagedStore, id: &str, kind: &str) {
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
        .await
        .unwrap();
}

async fn fixture() -> ManagedStore {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    principal(&store, "alice", "user").await;
    principal(&store, "bob", "user").await;
    store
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

async fn request(store: &ManagedStore) -> String {
    store
        .create_application_authorization_request(&hasher(), &registration(false), &parameters())
        .await
        .unwrap()
}

async fn approve(store: &ManagedStore, who: &str) -> ApplicationAuthorizationDecision {
    approve_as(store, who, &registration(false), &parameters()).await
}

async fn approve_as(
    store: &ManagedStore,
    who: &str,
    registration: &ApplicationRegistration,
    parameters: &ApplicationAuthorizationParameters,
) -> ApplicationAuthorizationDecision {
    let request = store
        .create_application_authorization_request(&hasher(), registration, parameters)
        .await
        .unwrap();
    store
        .decide_application_authorization(
            &hasher(),
            &request,
            who,
            &|client_id| (client_id == registration.client_id()).then(|| registration.clone()),
            true,
        )
        .await
        .unwrap()
}

fn code_grant(code: &str) -> ApplicationGrant<'_> {
    ApplicationGrant::AuthorizationCode {
        code,
        redirect_uri: Some(REDIRECT),
        code_verifier: VERIFIER,
    }
}

#[tokio::test]
async fn application_sql_orders_the_same_instants_as_chrono() {
    let store = fixture().await;
    let client = store.pg_client().await;
    let samples = [
        "0000-02-29T00:00:00Z",
        "0001-01-01T00:00:00Z",
        "2016-12-31T23:59:59.999999999Z",
        "2016-12-31T23:59:60Z",
        "2017-01-01T05:44:60.999999999+05:45",
        "2017-01-01T00:00:00Z",
        "2017-01-01T00:00:00.000000001Z",
        "2016-12-31T20:30:00.000000001-03:30",
        "2016-12-31T20:30:00.000000001\u{2212}03:30",
        "2017-01-01t00:00:00.1z",
        "2017-01-01T00:00:00.100000000+00:00",
        "2017-01-01 00:00:00.1000000009Z",
        "2017-01-01T23:59:00.100000001+23:59",
    ];
    let instants = samples.map(|s| stored_instant(s).unwrap());
    let sql = format!(
        "WITH times AS (SELECT * FROM unnest($1::text[]) WITH ORDINALITY AS t(stamp, i))
         SELECT a.i, b.i, {} < {} FROM times a CROSS JOIN times b",
        instant_sql("a.stamp"),
        instant_sql("b.stamp")
    );
    let rows = client.query(&sql, &[&samples.as_slice()]).await.unwrap();
    assert_eq!(rows.len(), samples.len() * samples.len());
    for row in rows {
        let a = row.get::<_, i64>(0) as usize - 1;
        let b = row.get::<_, i64>(1) as usize - 1;
        assert_eq!(
            row.get::<_, bool>(2),
            instants[a] < instants[b],
            "{} vs {}",
            samples[a],
            samples[b]
        );
    }
    let sql = format!(
        "SELECT {} > {} FROM (VALUES ($1::text, $2::text)) AS t(a,b)",
        instant_sql("a"),
        instant_sql("b")
    );
    for invalid in [
        "infinity",
        "2045-02-29T12:00:00Z",
        "2017-01-01T24:00:00Z",
        "2017-01-01T00:00:61Z",
        "2017-01-01T00:00:00+01:90",
        "2017-01-01T00:00:00",
    ] {
        assert!(stored_instant(invalid).is_err());
        let error = client
            .query_one(&sql, &[&invalid, &samples[0]])
            .await
            .unwrap_err();
        assert!(error.as_db_error().unwrap().code().code().starts_with("22"));
    }
}

#[tokio::test]
async fn imported_request_and_code_expire_at_the_exact_instant() {
    let store = fixture().await;
    let code = approve(&store, "alice").await.code.unwrap();
    let request_id = request(&store).await;
    let deadline = stored_instant("2050-01-01T00:00:00.123456789Z").unwrap();
    let before = deadline - Duration::nanoseconds(1);
    sql(&store,
        "UPDATE application_authorization_requests SET expires_at = '2049-12-31T20:30:00.123456789-03:30';
         UPDATE application_authorization_codes SET expires_at = '2050-01-01T05:45:00.123456789+05:45'").await;
    let tx = store.test_writer().await;
    purge(&tx, before, &BTreeMap::new()).await.unwrap();
    let request = pending_request(&tx, &hasher(), &request_id, before)
        .await
        .unwrap();
    assert_eq!(request.expires_at, "2049-12-31T20:30:00.123456789-03:30");
    assert!(matches!(
        pending_request(&tx, &hasher(), &request_id, deadline).await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    let hash = hasher().hash(&code).unwrap();
    assert!(
        consume_code(&tx, &hash, &registration(false), deadline)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        consume_code(&tx, &hash, &registration(false), before)
            .await
            .unwrap()
            .is_some()
    );
    purge(&tx, deadline, &BTreeMap::new()).await.unwrap();
    for table in [
        "application_authorization_requests",
        "application_authorization_codes",
    ] {
        assert_eq!(count_table(&tx, table).await.unwrap(), 0);
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn public_exchanges_keep_each_grant_and_store_only_keyed_rotation_material() {
    const CLIENT_ADDRESS: &str = "https://assistant.example/oauth/client.json";
    const RESOURCE: &str = "https://broker.example.test/mcp";
    let store = fixture().await;
    let public = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        client_id: Some(CLIENT_ADDRESS.into()),
        ..registration(false)
    };
    let mut codes = Vec::new();
    for _ in 0..2 {
        codes.push(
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
            .await
            .code
            .unwrap(),
        );
    }
    let mut tokens = Vec::new();
    for code in codes {
        tokens.push(
            mint(
                &store,
                Some(&public),
                ApplicationGrant::AuthorizationCode {
                    code: &code,
                    redirect_uri: None,
                    code_verifier: VERIFIER,
                },
            )
            .await
            .unwrap(),
        );
    }
    assert_ne!(tokens[0].grant_id, tokens[1].grant_id);
    assert_eq!(tokens[0].access.access_id, tokens[1].access.access_id);
    assert_eq!(tokens[1].access.live_token_count, 2);
    store.refresh_request_snapshot().await.unwrap();
    for token in &tokens {
        let live = resolves(&store, &token.token).await.unwrap();
        let (projected, admission) = store
            .resolve_broker_token_for_request(&hasher(), &token.token)
            .await
            .unwrap();
        assert!(admission.is_some());
        assert_eq!(projected, live);
        assert_eq!(token.replaced_tokens, 0);
        assert!(token.evicted_grant.is_none());
        let refresh = token.refresh_token.as_deref().unwrap();
        let encoded = refresh.strip_prefix(REFRESH_TOKEN_PREFIX).unwrap();
        assert_eq!(encoded.len(), 64);
        let bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
        assert_eq!(bytes.len(), 48);
        let conn = store.pg_client().await;
        let matches: bool = {
            let row = conn
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM application_grants
                   WHERE grant_id = $1 AND access_id = $2 AND rotates = 1
                     AND client_id = $3 AND resource = $4 AND last_used_at = created_at
                     AND refresh_token_hash = $5 AND refresh_handle_hash = $6)",
                    &[
                        &token.grant_id,
                        &token.access.access_id,
                        &CLIENT_ADDRESS,
                        &RESOURCE,
                        &hasher().hash(refresh).unwrap(),
                        &hasher()
                            .hmac_base64url(
                                REFRESH_HANDLE_KEY_CONTEXT,
                                &bytes[..REFRESH_HANDLE_BYTES],
                            )
                            .unwrap(),
                    ],
                )
                .await
                .unwrap();
            row.get(0)
        };
        assert!(matches);
        assert!(!format!("{token:?}").contains(refresh));
    }
}

#[tokio::test]
async fn changing_client_type_counts_old_grants_at_the_cap_and_replaces_them_on_confidential_exchange()
 {
    let store = fixture().await;
    let initial = connect(&store, "alice").await;
    sql(
        &store,
        "UPDATE application_grants
         SET created_at = '2000-01-01T00:00:00Z', last_used_at = '2000-01-01T00:00:00Z'",
    )
    .await;
    let installed = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        ..registration(false)
    };
    let changes = store
        .reconcile_application_tokens(&registered(Some(installed.clone())), &|_| false)
        .await
        .unwrap();
    assert_eq!(
        changes[0].reason,
        ApplicationTokenReconciliationReason::ClientChanged
    );
    assert_eq!(changes[0].revoked_tokens, 1);

    let grant_count = async || {
        let row = store
            .pg_client()
            .await
            .query_one(
                "SELECT COUNT(*) FROM application_grants WHERE access_id = $1",
                &[&initial.access.access_id],
            )
            .await
            .unwrap();
        row.get::<_, i64>(0)
    };
    assert_eq!(grant_count().await, 1);
    let sign_in = async || {
        let decision = approve_as(&store, "alice", &installed, &parameters()).await;
        mint(
            &store,
            Some(&installed),
            code_grant(decision.code.as_deref().unwrap()),
        )
        .await
        .unwrap()
    };
    let earliest_public = sign_in().await;
    for _ in 2..APPLICATION_ACCESS_MAX_GRANTS {
        assert!(sign_in().await.evicted_grant.is_none());
    }
    assert_eq!(grant_count().await, APPLICATION_ACCESS_MAX_GRANTS);
    let latest_public = sign_in().await;
    assert_eq!(
        latest_public.evicted_grant.unwrap().grant_id,
        initial.grant_id
    );
    assert_eq!(grant_count().await, APPLICATION_ACCESS_MAX_GRANTS);
    assert!(resolves(&store, &earliest_public.token).await.is_ok());

    // The exchange itself revokes live credentials even if reconciliation
    // has yet to run after the registration changes.
    let replacement = connect(&store, "alice").await;
    assert_eq!(replacement.access.access_id, initial.access.access_id);
    assert_eq!(
        replacement.replaced_tokens,
        APPLICATION_ACCESS_MAX_GRANTS as u64
    );
    assert_eq!(replacement.access.live_token_count, 1);
    assert_eq!(grant_count().await, 1);
    for token in [earliest_public.token, latest_public.token] {
        assert!(matches!(
            resolves(&store, &token).await,
            Err(ManagedStoreError::BrokerTokenRevoked)
        ));
    }
}

async fn mint(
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
        .await
        .unwrap()
        .map(|minted| match minted {
            ApplicationMint::Broker(minted) => minted,
            ApplicationMint::AccessKey(_) => panic!("expected a Broker token"),
        })
}

/// Connects `who` and returns the first mint, which carries the refresh token.
async fn connect(store: &ManagedStore, who: &str) -> ApplicationTokenMint {
    let decision = approve(store, who).await;
    mint(
        store,
        Some(&registration(false)),
        code_grant(decision.code.as_deref().unwrap()),
    )
    .await
    .unwrap()
}

async fn refresh(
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
    .await
}

async fn assert_retry_seal_uses_broker_key(
    store: &ManagedStore,
    grant_id: &str,
    previous: &[u8],
    current: &str,
) {
    const RETRY_CONTEXT: &[u8] = b"agent-access/application-refresh/retry/v1";
    let (nonce, ciphertext, current_hash): (Vec<u8>, Vec<u8>, String) = {
        let row = store
            .pg_client()
            .await
            .query_one(
                "SELECT r.retry_secret_nonce, r.retry_secret_ciphertext, g.refresh_token_hash
             FROM application_grant_retired_tokens r JOIN application_grants g USING (grant_id)
             WHERE r.grant_id = $1",
                &[&grant_id],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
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

#[tokio::test]
async fn installed_refresh_evicts_the_actual_oldest_live_broker_token() {
    let store = fixture().await;
    let public = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        ..registration(false)
    };
    let approval = approve_as(&store, "alice", &public, &parameters()).await;
    let first = mint(
        &store,
        Some(&public),
        code_grant(approval.code.as_deref().unwrap()),
    )
    .await
    .unwrap();
    // The first token plus fifteen additional live tokens fills the cap.
    // Keep an expired token older than every live one. IDs 2 and 3 tie.
    sql(&store,
        "INSERT INTO broker_tokens (token_id, token_hash, principal_id, name, token_class,
                scopes_json,created_at,expires_at,created_by,application_access_id,application_grant_id)
         SELECT 'test-'||i,'hash-'||i,principal_id,name,token_class,scopes_json,
           CASE i WHEN 0 THEN '1990-01-01T00:00:00Z'
                  WHEN 1 THEN '1999-12-31T20:30:00.000000002-03:30'
                  WHEN 2 THEN '2000-01-01T05:45:00.000000001+05:45'
                  WHEN 3 THEN '2000-01-01T00:00:00.000000001Z'
                  ELSE '2000-01-02T00:00:00Z' END,
           CASE WHEN i = 0 THEN '2000-01-01T00:00:00Z' ELSE expires_at END,
           created_by,application_access_id,application_grant_id
         FROM broker_tokens CROSS JOIN generate_series(0,15) AS g(i)
         WHERE application_grant_id IS NOT NULL").await;
    let renewed = mint(
        &store,
        Some(&public),
        ApplicationGrant::RotatingRefreshToken {
            refresh_token: first.refresh_token.as_deref().unwrap(),
            resource_valid: true,
        },
    )
    .await
    .unwrap();
    assert!(renewed.ended_oldest_broker_token);
    assert_eq!(renewed.access.live_token_count, 16);
    let tx = store.begin(Class::Snapshot).await.unwrap();
    let revoked: Vec<String> = tx
        .fetch_one(
            "SELECT ARRAY(SELECT token_id FROM broker_tokens WHERE revoked_at IS NOT NULL)",
            bind![],
            |row| row.get(0),
        )
        .await
        .unwrap();
    assert_eq!(revoked, ["test-2"]);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn installed_refresh_retry_window_is_inclusive_and_does_not_move() {
    let store = fixture().await;
    let public = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        ..registration(false)
    };
    let approval = approve_as(&store, "alice", &public, &parameters()).await;
    let first = mint(
        &store,
        Some(&public),
        code_grant(approval.code.as_deref().unwrap()),
    )
    .await
    .unwrap();
    let previous = first.refresh_token.as_deref().unwrap();
    let usernames = store.account_username_policy();
    let renew_at = async |now, refresh_token| {
        let tx = store.test_writer().await;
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
        .await
        .unwrap();
        tx.commit().await.unwrap();
        outcome
    };

    let rotation_time = Utc::now();
    let ApplicationMint::Broker(current) = renew_at(rotation_time, previous).await.unwrap() else {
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
    )
    .await;

    let deadline = rotation_time + Duration::seconds(60);
    // A previous installation can have written the same instant with
    // another offset. Retention must preserve the inclusive retry.
    let imported = rotation_time
        .with_timezone(&chrono::FixedOffset::west_opt(3 * 3600 + 1800).unwrap())
        .to_rfc3339();
    let tx = store.test_writer().await;
    tx.execute(
        "UPDATE application_grant_retired_tokens SET retired_at = $1",
        bind![imported],
    )
    .await
    .unwrap();
    application_refresh::purge_retired_tokens(&tx, deadline)
        .await
        .unwrap();
    assert_eq!(
        count_table(&tx, "application_grant_retired_tokens")
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    let ApplicationMint::Broker(retry) = renew_at(deadline, previous).await.unwrap() else {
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

    let after = deadline + Duration::nanoseconds(1);
    let tx = store.test_writer().await;
    application_refresh::purge_retired_tokens(&tx, after)
        .await
        .unwrap();
    assert_eq!(
        count_table(&tx, "application_grant_retired_tokens")
            .await
            .unwrap(),
        0
    );
    // Keep the original late-presentation case with the expired row present.
    tx.rollback().await.unwrap();
    let refused = renew_at(after, previous).await.unwrap_err();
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

async fn sql(store: &ManagedStore, statement: &str) {
    store
        .pg_client()
        .await
        .batch_execute(statement)
        .await
        .unwrap();
}

async fn resolves(
    store: &ManagedStore,
    token: &str,
) -> Result<BrokerTokenIdentity, ManagedStoreError> {
    store.resolve_broker_token(&hasher(), token).await
}

#[tokio::test]
async fn code_exchange_and_refresh_mint_independent_agent_tokens_hidden_from_token_lists() {
    let store = fixture().await;
    let request_id = request(&store).await;
    let pending = store
        .application_authorization_request(&hasher(), &request_id)
        .await
        .unwrap();
    assert_eq!(pending.application_id, APP);
    assert_eq!(pending.parameters, parameters());
    assert_eq!(
        store
            .application_connect_denial("alice", APP, true)
            .await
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
        .await
        .unwrap();
    let code = decision.code.clone().unwrap();
    assert!(code.starts_with("aac_") && !code.starts_with("aab_"));
    let access = decision.access.clone().unwrap();
    assert!(access.enabled && !access.read_only && !access.connected);
    assert_eq!((access.version, access.live_token_count), (1, 0));
    // The request is one use.
    assert!(matches!(
        store
            .application_authorization_request(&hasher(), &request_id)
            .await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));

    let first = mint(&store, Some(&registration(false)), code_grant(&code))
        .await
        .unwrap();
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
    let identity = resolves(&store, &first.token).await.unwrap();
    assert_eq!(identity.principal_id, "alice");
    assert_eq!(identity.token_class, BrokerTokenClass::AgentInvoke);

    let second = refresh(&store, Some(&registration(false)), &refresh_token)
        .await
        .unwrap();
    assert!(
        second.refresh_token.is_none(),
        "the refresh token does not rotate"
    );
    assert_ne!(second.token, first.token);
    assert!(resolves(&store, &first.token).await.is_ok());
    assert!(resolves(&store, &second.token).await.is_ok());
    assert_eq!(second.access.live_token_count, 2);
    assert!(second.access.last_used_at.is_some());

    // Neither a code nor a refresh token is a caller token.
    for secret in [code.as_str(), refresh_token.as_str()] {
        assert!(matches!(
            resolves(&store, secret).await,
            Err(ManagedStoreError::BrokerTokenNotFound)
        ));
    }
    // The tokens stay out of every individual token list.
    assert!(
        store
            .list_self_agent_tokens("alice", true, true)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .list_broker_tokens_for_principal("alice")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(store.list_broker_tokens().await.unwrap().is_empty());
    let listed = store.list_application_access("alice").await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].live_token_count, 2);
    assert!(
        store
            .list_application_access("bob")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_code_is_consumed_by_its_owning_clients_first_presentation() {
    let store = fixture().await;
    for (redirect_uri, code_verifier) in [
        (REDIRECT, "wrong-verifier-wrong-verifier-wrong-verifier-01"),
        ("https://runner.example.test/other", VERIFIER),
    ] {
        let decision = approve(&store, "alice").await;
        let code = decision.code.unwrap();
        let wrong = mint(
            &store,
            Some(&registration(false)),
            ApplicationGrant::AuthorizationCode {
                code: &code,
                redirect_uri: Some(redirect_uri),
                code_verifier,
            },
        )
        .await;
        assert_eq!(refusal(wrong), ApplicationGrantRefusal::GrantInvalid);
        // The correct presentation no longer works either.
        assert_eq!(
            refusal(mint(&store, Some(&registration(false)), code_grant(&code)).await),
            ApplicationGrantRefusal::GrantInvalid
        );
    }
    let decision = approve(&store, "alice").await;
    let code = decision.code.unwrap();
    assert!(
        mint(&store, Some(&registration(false)), code_grant(&code))
            .await
            .is_ok()
    );
    assert_eq!(
        refusal(mint(&store, Some(&registration(false)), code_grant(&code)).await),
        ApplicationGrantRefusal::GrantInvalid,
        "a replayed code mints nothing"
    );
    for malformed in ["", "aac_short", "aab_ai_notacode", &"x".repeat(47)] {
        assert_eq!(
            refusal(mint(&store, Some(&registration(false)), code_grant(malformed)).await),
            ApplicationGrantRefusal::GrantInvalid
        );
    }
}

#[tokio::test]
async fn another_client_cannot_spend_a_code_or_reveal_its_owner() {
    let store = fixture().await;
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
        let decision = approve_as(&store, "alice", owner, &parameters()).await;
        let code = code_grant(decision.code.as_deref().unwrap());
        let refused = store
            .mint_application_token(
                &hasher(),
                &other.application_id,
                Some(other),
                &AccessKeyTypes::default(),
                code,
            )
            .await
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
        assert!(mint(&store, Some(owner), code).await.is_ok());
    }
}

#[tokio::test]
async fn expired_requests_and_codes_are_refused() {
    let store = fixture().await;
    let request_id = request(&store).await;
    sql(
        &store,
        "UPDATE application_authorization_requests SET created_at = '2000-01-01T00:00:00Z',
         expires_at = '2000-01-01T00:10:00Z'",
    )
    .await;
    assert!(matches!(
        store
            .application_authorization_request(&hasher(), &request_id)
            .await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    assert!(matches!(
        store
            .decide_application_authorization(
                &hasher(),
                &request_id,
                "alice",
                &registered(Some(registration(false))),
                true
            )
            .await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    assert!(matches!(
        store
            .application_authorization_request(&hasher(), "not-a-request")
            .await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));

    let code = approve(&store, "alice").await.code.unwrap();
    sql(
        &store,
        "UPDATE application_authorization_codes SET created_at = '2000-01-01T00:00:00Z',
         expires_at = '2000-01-01T00:01:00Z'",
    )
    .await;
    assert_eq!(
        refusal(mint(&store, Some(&registration(false)), code_grant(&code)).await),
        ApplicationGrantRefusal::GrantInvalid
    );
}

#[tokio::test]
async fn authorization_refusals_rollback_consumption_and_reuse_the_backend() {
    let store = fixture().await;
    let request_id = request(&store).await;
    let state = async || {
        let tx = store.begin(Class::Read).await.unwrap();
        let row = tx
            .fetch_one(
                "SELECT pg_backend_pid(), consumed_at IS NULL,
                    (SELECT COUNT(*) FROM application_authorization_codes),
                    (SELECT COUNT(*) FROM application_access)
             FROM application_authorization_requests WHERE request_hash=$1",
                bind![request_hash(&request_id)],
                |row| {
                    Ok((
                        row.get::<i32>(0)?,
                        row.get::<bool>(1)?,
                        row.get::<u64>(2)?,
                        row.get::<u64>(3)?,
                    ))
                },
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        row
    };
    let before = state().await;
    assert_eq!(before, (before.0, true, 0, 0));
    let decide = async |id: &str, current: Option<ApplicationRegistration>, approve: bool| {
        store
            .decide_application_authorization(&hasher(), id, "alice", &registered(current), approve)
            .await
    };
    let active = Some(registration(false));
    assert!(matches!(
        decide("invalid", active.clone(), true).await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    assert_eq!(state().await, before);
    assert!(matches!(
        decide(&request_id, None, true).await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    assert_eq!(state().await, before);

    // Exercise a lost conditional update after reading a valid request.
    sql(
        &store,
        "CREATE FUNCTION main.skip_claim() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN RETURN NULL; END; $$;
         CREATE TRIGGER skip_claim BEFORE UPDATE OF consumed_at
           ON main.application_authorization_requests
           FOR EACH ROW EXECUTE FUNCTION main.skip_claim()",
    )
    .await;
    assert!(matches!(
        decide(&request_id, active.clone(), true).await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    sql(
        &store,
        "DROP TRIGGER skip_claim ON main.application_authorization_requests;
         DROP FUNCTION main.skip_claim()",
    )
    .await;
    assert_eq!(state().await, before);

    let disabled = Some(ApplicationRegistration {
        terms: None,
        ..registration(false)
    });
    assert!(matches!(
        decide(&request_id, disabled, true).await,
        Err(ManagedStoreError::ApplicationAccessDenied(
            ApplicationConnectDenial::ConnectingDisabled
        ))
    ));
    assert_eq!(state().await, before);
    let cancelled = decide(&request_id, active.clone(), false).await.unwrap();
    assert!(cancelled.code.is_none());
    assert_eq!(state().await, (before.0, false, 0, 0));
    assert!(matches!(
        decide(&request_id, active, true).await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    assert_eq!(state().await, (before.0, false, 0, 0));
}

#[tokio::test]
async fn a_person_who_may_not_connect_is_refused_and_can_still_return() {
    let store = fixture().await;
    principal(&store, "robot", "service_account").await;
    let request_id = request(&store).await;
    // Level `none`: there are no terms.
    assert_eq!(
        store
            .application_connect_denial("alice", APP, false)
            .await
            .unwrap(),
        Some(ApplicationConnectDenial::ConnectingDisabled)
    );
    assert!(matches!(
        store
            .decide_application_authorization(
                &hasher(),
                &request_id,
                "alice",
                &registered(Some(ApplicationRegistration {
                    terms: None,
                    ..registration(false)
                })),
                true
            )
            .await,
        Err(ManagedStoreError::ApplicationAccessDenied(
            ApplicationConnectDenial::ConnectingDisabled
        ))
    ));
    assert!(matches!(
        store
            .decide_application_authorization(
                &hasher(),
                &request_id,
                "robot",
                &registered(Some(registration(false))),
                true
            )
            .await,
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
        store
            .decide_application_authorization(
                &hasher(),
                &request_id,
                "alice",
                &|_| Some(other.clone()),
                true
            )
            .await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));
    assert!(
        store
            .list_application_access("alice")
            .await
            .unwrap()
            .is_empty()
    );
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
        .await
        .unwrap();
    assert!(cancelled.code.is_none() && cancelled.access.is_none());
    assert_eq!(cancelled.parameters, parameters());
    assert!(matches!(
        store
            .decide_application_authorization(
                &hasher(),
                &request_id,
                "alice",
                &registered(Some(registration(false))),
                false
            )
            .await,
        Err(ManagedStoreError::ApplicationAuthorizationInvalid)
    ));

    // An access an administrator disabled cannot be reconnected.
    let minted = connect(&store, "alice").await;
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
        .await
        .unwrap();
    assert_eq!(
        store
            .application_connect_denial("alice", APP, true)
            .await
            .unwrap(),
        Some(ApplicationConnectDenial::AccessDisabled)
    );
    assert!(matches!(
        store
            .decide_application_authorization(
                &hasher(),
                &request(&store).await,
                "alice",
                &registered(Some(registration(false))),
                true
            )
            .await,
        Err(ManagedStoreError::ApplicationAccessDenied(
            ApplicationConnectDenial::AccessDisabled
        ))
    ));
}

#[tokio::test]
async fn settings_changes_advance_the_version_once_and_end_live_tokens() {
    let store = fixture().await;
    let minted = connect(&store, "alice").await;
    let refresh_token = minted.refresh_token.clone().unwrap();
    let access_id = minted.access.access_id.clone();
    let update = async |enabled, read_only, version| {
        store
            .update_application_access(
                "alice",
                &access_id,
                ApplicationAccessUpdate { enabled, read_only },
                version,
                "admin",
            )
            .await
    };
    // A no-op writes nothing and ends nothing.
    let (before, after) = update(Some(true), Some(false), 1).await.unwrap();
    assert_eq!(before, after);
    assert!(resolves(&store, &minted.token).await.is_ok());
    assert!(matches!(
        update(Some(false), None, 2).await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert!(matches!(
        store
            .update_application_access(
                "bob",
                &access_id,
                ApplicationAccessUpdate {
                    enabled: Some(false),
                    read_only: None
                },
                1,
                "admin"
            )
            .await,
        Err(ManagedStoreError::ApplicationAccessNotFound)
    ));

    // Read-only: the live token ends, and the next one carries the ceiling
    // although the application's level is read and write.
    store.refresh_request_snapshot().await.unwrap();
    let (projected, admission) = store
        .resolve_broker_token_for_request(&hasher(), &minted.token)
        .await
        .unwrap();
    assert!(admission.is_some());
    assert_eq!(projected.scopes, minted.record.scopes);
    let (_, after) = update(None, Some(true), 1).await.unwrap();
    assert_eq!(
        (after.version, after.read_only, after.live_token_count),
        (2, true, 0)
    );
    assert_eq!(after.updated_by, "admin");
    assert!(matches!(
        store
            .resolve_broker_token_for_request(&hasher(), &minted.token)
            .await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(matches!(
        resolves(&store, &minted.token).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    let narrowed = refresh(&store, Some(&registration(false)), &refresh_token)
        .await
        .unwrap();
    assert!(narrowed.read_only);
    assert_eq!(narrowed.record.scopes["readOnly"], true);

    // Disabled: the token ends and the same refresh token mints nothing
    // until an administrator enables the access again.
    let (_, after) = update(Some(false), None, 2).await.unwrap();
    assert_eq!((after.version, after.enabled), (3, false));
    assert!(resolves(&store, &narrowed.token).await.is_err());
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &refresh_token).await),
        ApplicationGrantRefusal::AccessDisabled
    );
    update(Some(true), Some(false), 3).await.unwrap();
    let restored = refresh(&store, Some(&registration(false)), &refresh_token)
        .await
        .unwrap();
    assert!(!restored.read_only);
    // The application's own level also narrows.
    assert!(
        refresh(&store, Some(&registration(true)), &refresh_token)
            .await
            .unwrap()
            .read_only
    );
}

#[tokio::test]
async fn removal_reconnect_and_revocation_end_the_access_tokens() {
    let store = fixture().await;
    let first = connect(&store, "alice").await;
    let old_refresh = first.refresh_token.clone().unwrap();

    // Approving again changes nothing until its code is redeemed: an
    // approval the application never exchanges leaves the consent working.
    let unredeemed = approve(&store, "alice").await;
    let decision = approve(&store, "alice").await;
    assert_eq!(
        decision.access.as_ref().unwrap().access_id,
        first.access.access_id
    );
    assert!(decision.access.as_ref().unwrap().connected);
    assert_eq!(decision.access.as_ref().unwrap().live_token_count, 1);
    assert!(resolves(&store, &first.token).await.is_ok());
    let still = refresh(&store, Some(&registration(false)), &old_refresh)
        .await
        .unwrap();
    // A failed exchange consumes its code and still changes nothing.
    let failed = approve(&store, "alice").await;
    assert_eq!(
        refusal(
            mint(
                &store,
                Some(&registration(false)),
                ApplicationGrant::AuthorizationCode {
                    code: failed.code.as_deref().unwrap(),
                    redirect_uri: Some(REDIRECT),
                    code_verifier: "wrong-verifier-wrong-verifier-wrong-verifier-01",
                }
            )
            .await
        ),
        ApplicationGrantRefusal::GrantInvalid
    );
    assert!(
        resolves(&store, &first.token).await.is_ok()
            && resolves(&store, &still.token).await.is_ok()
    );
    assert!(
        refresh(&store, Some(&registration(false)), &old_refresh)
            .await
            .is_ok()
    );

    // The exchange installs the new grant and, in the same transaction, ends
    // the previous refresh token, its tokens and every other pending code.
    let second = mint(
        &store,
        Some(&registration(false)),
        code_grant(decision.code.as_deref().unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(second.replaced_tokens, 3);
    assert_eq!(second.access.access_id, first.access.access_id);
    assert_eq!(second.access.live_token_count, 1);
    assert!(
        resolves(&store, &first.token).await.is_err()
            && resolves(&store, &still.token).await.is_err()
    );
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &old_refresh).await),
        ApplicationGrantRefusal::GrantInvalid
    );
    assert_eq!(
        refusal(
            mint(
                &store,
                Some(&registration(false)),
                code_grant(unredeemed.code.as_deref().unwrap())
            )
            .await
        ),
        ApplicationGrantRefusal::GrantInvalid,
        "an older approval's code ended with the exchange"
    );
    let refresh_token = second.refresh_token.clone().unwrap();

    // Another application cannot revoke these.
    for token in [second.token.as_str(), refresh_token.as_str()] {
        assert_eq!(
            store
                .revoke_application_token(&hasher(), "another-application", token)
                .await
                .unwrap(),
            ApplicationRevocation::Unknown
        );
    }
    assert_eq!(
        store
            .revoke_application_token(&hasher(), APP, "unknown-token")
            .await
            .unwrap(),
        ApplicationRevocation::Unknown
    );
    // An access token: only that token ends.
    let third = refresh(&store, Some(&registration(false)), &refresh_token)
        .await
        .unwrap();
    assert!(matches!(
        store
            .revoke_application_token(&hasher(), APP, &second.token)
            .await
            .unwrap(),
        ApplicationRevocation::AccessToken { .. }
    ));
    assert_eq!(
        store
            .revoke_application_token(&hasher(), APP, &second.token)
            .await
            .unwrap(),
        ApplicationRevocation::Unknown
    );
    assert!(matches!(
        resolves(&store, &second.token).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(resolves(&store, &third.token).await.is_ok());
    // The refresh token: the access goes with every live token.
    let ApplicationRevocation::Access { revoked_tokens, .. } = store
        .revoke_application_token(&hasher(), APP, &refresh_token)
        .await
        .unwrap()
    else {
        panic!("the refresh token names the access");
    };
    assert_eq!(revoked_tokens, 1);
    assert!(resolves(&store, &third.token).await.is_err());
    assert!(
        store
            .list_application_access("alice")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &refresh_token).await),
        ApplicationGrantRefusal::GrantInvalid
    );
    // Ended tokens of a removed access stay out of token lists.
    assert!(
        store
            .list_self_agent_tokens("alice", true, true)
            .await
            .unwrap()
            .is_empty()
    );

    // Removal by the person or a version-checked administrator.
    let again = connect(&store, "alice").await;
    assert!(matches!(
        store
            .remove_application_access("alice", &again.access.access_id, 7, "admin")
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert!(matches!(
        store
            .disconnect_application_access("bob", &again.access.access_id, "bob")
            .await,
        Err(ManagedStoreError::ApplicationAccessNotFound)
    ));
    let (_, row_removed) = store
        .disconnect_application_access("alice", &again.access.access_id, "alice")
        .await
        .unwrap();
    assert!(row_removed, "an unrestricted access leaves no row");
    assert!(resolves(&store, &again.token).await.is_err());
    assert!(
        store
            .list_application_access("alice")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn mint_rechecks_the_application_the_person_idleness_and_the_live_bound() {
    let store = fixture().await;
    let minted = connect(&store, "alice").await;
    let refresh_token = minted.refresh_token.clone().unwrap();
    // The application was removed, or its level became `none`.
    assert_eq!(
        refusal(refresh(&store, None, &refresh_token).await),
        ApplicationGrantRefusal::ApplicationUnavailable
    );
    // The same refresh token works again once the application returns.
    assert!(
        refresh(&store, Some(&registration(false)), &refresh_token)
            .await
            .is_ok()
    );

    // Disabling the person ends the tokens at once; re-enabling does not
    // restore them, and the refresh token works again.
    store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "alice".into(),
            display_name: None,
            email: None,
            status: Some("disabled".into()),
        })
        .await
        .unwrap();
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &refresh_token).await),
        ApplicationGrantRefusal::PrincipalUnavailable
    );
    store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "alice".into(),
            display_name: None,
            email: None,
            status: Some("active".into()),
        })
        .await
        .unwrap();
    assert!(matches!(
        resolves(&store, &minted.token).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert_eq!(
        store.list_application_access("alice").await.unwrap()[0].live_token_count,
        0
    );
    assert!(
        refresh(&store, Some(&registration(false)), &refresh_token)
            .await
            .is_ok()
    );

    // Idle expiry counts from the last use.
    sql(
        &store,
        "UPDATE application_grants SET last_used_at = '2000-01-01T00:00:00Z'",
    )
    .await;
    assert_eq!(
        refusal(refresh(&store, Some(&registration(false)), &refresh_token).await),
        ApplicationGrantRefusal::RefreshTokenIdle
    );
    sql(
        &store,
        "UPDATE application_grants SET last_used_at = created_at",
    )
    .await;
    assert!(
        refresh(&store, Some(&registration(false)), &refresh_token)
            .await
            .is_ok()
    );

    // The live-token bound.
    let live = store.list_application_access("alice").await.unwrap()[0].live_token_count;
    for _ in live..APPLICATION_ACCESS_MAX_LIVE_TOKENS {
        assert!(
            refresh(&store, Some(&registration(false)), &refresh_token)
                .await
                .is_ok()
        );
    }
    let limited = refresh(&store, Some(&registration(false)), &refresh_token)
        .await
        .unwrap_err();
    assert_eq!(limited.refusal, ApplicationGrantRefusal::TokenLimit);
    assert_eq!(limited.principal_id.as_deref(), Some("alice"));
}

#[tokio::test]
async fn ended_tokens_are_deleted_after_the_retention_time() {
    let store = fixture().await;
    let minted = connect(&store, "alice").await;
    let refresh_token = minted.refresh_token.clone().unwrap();
    let kept = refresh(&store, Some(&registration(false)), &refresh_token)
        .await
        .unwrap();
    let recent = refresh(&store, Some(&registration(false)), &refresh_token)
        .await
        .unwrap();
    let count = async |store: &ManagedStore| -> i64 {
        {
            let row = store
                .pg_client()
                .await
                .query_one(
                    "SELECT COUNT(1) FROM broker_tokens WHERE application_access_id IS NOT NULL",
                    &[],
                )
                .await
                .unwrap();
            row.get(0)
        }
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
    ).await;
    assert_eq!(count(&store).await, 3);
    // The next token request runs retention; a recently ended token stays.
    assert!(
        refresh(&store, Some(&registration(false)), &refresh_token)
            .await
            .is_ok()
    );
    assert_eq!(count(&store).await, 2);
    assert!(store.broker_token(&recent.record.token_id).await.is_ok());
    assert!(matches!(
        store.broker_token(&minted.record.token_id).await,
        Err(ManagedStoreError::BrokerTokenNotFound)
    ));
}

#[tokio::test]
async fn the_principal_name_is_never_empty_and_is_bounded() {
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
    let store = fixture().await;
    let minted = connect(&store, "bob").await;
    assert_eq!(minted.principal_name, "bob");
    let refreshed = refresh(
        &store,
        Some(&registration(false)),
        minted.refresh_token.as_deref().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(refreshed.principal_name, "bob");
}

async fn set_settings(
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
        .await
        .unwrap()
        .1
}

async fn only_access(store: &ManagedStore, who: &str) -> ApplicationAccessRecord {
    let mut listed = store.list_application_access(who).await.unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    listed.remove(0)
}

#[tokio::test]
async fn removing_the_last_counting_grant_also_ends_hidden_grants_and_pending_codes() {
    let store = fixture().await;
    let store = store.with_application_idle_ttls(BTreeMap::from([(APP.into(), 3600)]));
    let public = ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        ..registration(false)
    };
    let sign_in = async || {
        let approved = approve_as(&store, "alice", &public, &parameters()).await;
        mint(
            &store,
            Some(&public),
            code_grant(approved.code.as_deref().unwrap()),
        )
        .await
        .unwrap()
    };
    let hidden = sign_in().await;
    let current = sign_in().await;
    let restricted = set_settings(&store, &current.access, None, Some(true)).await;
    let outstanding = approve_as(&store, "alice", &public, &parameters()).await;
    let current = mint(
        &store,
        Some(&public),
        ApplicationGrant::RotatingRefreshToken {
            refresh_token: current.refresh_token.as_deref().unwrap(),
            resource_valid: true,
        },
    )
    .await
    .unwrap();
    store
        .pg_client()
        .await
        .execute(
            "UPDATE application_grants SET created_at = '2000-01-01T00:00:00Z',
         last_used_at = '2000-01-01T00:00:00Z' WHERE grant_id = $1",
            &[&hidden.grant_id],
        )
        .await
        .unwrap();

    let before = only_access(&store, "alice").await;
    let [visible] = before.grants.as_slice() else {
        panic!("expected only the counting grant");
    };
    assert_eq!(visible.grant_id, current.grant_id);
    let removed = store
        .remove_application_grant("alice", &before.access_id, &current.grant_id, "alice")
        .await
        .unwrap();
    assert_eq!(removed.access, before);
    assert!(removed.disconnected && !removed.row_removed);
    assert_eq!(removed.revoked_tokens, 1);
    assert!(matches!(
        resolves(&store, &current.token).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));

    let remaining = only_access(&store, "alice").await;
    assert_eq!(remaining.access_id, restricted.access_id);
    assert_eq!(remaining.version, restricted.version);
    assert!(remaining.read_only && !remaining.connected && remaining.grants.is_empty());
    let pending_rows = {
        let tx = store.begin(Class::Snapshot).await.unwrap();
        let counts = [
            count_table(&tx, "application_grants").await.unwrap(),
            count_table(&tx, "application_authorization_codes")
                .await
                .unwrap(),
        ];
        tx.commit().await.unwrap();
        counts
    };
    assert_eq!(pending_rows, [0, 0]);
    assert_eq!(
        refusal(
            mint(
                &store,
                Some(&public),
                code_grant(outstanding.code.as_deref().unwrap()),
            )
            .await
        ),
        ApplicationGrantRefusal::GrantInvalid
    );
}

#[tokio::test]
async fn disconnecting_never_lifts_an_administrator_restriction() {
    let store = fixture().await;
    // Read-only: the person removes their access and approves again.
    let minted = connect(&store, "alice").await;
    let restricted = set_settings(&store, &minted.access, None, Some(true)).await;
    assert_eq!((restricted.version, restricted.read_only), (2, true));
    let token = refresh(
        &store,
        Some(&registration(false)),
        minted.refresh_token.as_deref().unwrap(),
    )
    .await
    .unwrap();
    let (before, row_removed) = store
        .disconnect_application_access("alice", &restricted.access_id, "alice")
        .await
        .unwrap();
    assert!(before.connected && !row_removed);
    let kept = only_access(&store, "alice").await;
    assert_eq!(kept.access_id, restricted.access_id);
    assert!(!kept.connected && kept.read_only && kept.enabled);
    assert_eq!(kept.version, 2, "a disconnect is not a settings change");
    assert_eq!(kept.live_token_count, 0);
    assert!(resolves(&store, &token.token).await.is_err());
    assert_eq!(
        refusal(
            refresh(
                &store,
                Some(&registration(false)),
                minted.refresh_token.as_deref().unwrap()
            )
            .await
        ),
        ApplicationGrantRefusal::GrantInvalid
    );
    // A disconnected access is not the person's to remove again.
    assert!(matches!(
        store
            .disconnect_application_access("alice", &kept.access_id, "alice")
            .await,
        Err(ManagedStoreError::ApplicationAccessNotFound)
    ));
    // Approving again reuses the row and its restriction.
    let again = connect(&store, "alice").await;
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
        .await
        .unwrap()
    else {
        panic!("the refresh token names the access");
    };
    assert!(!row_removed);
    assert_eq!(revoked_tokens, 1);
    let kept = only_access(&store, "alice").await;
    assert!(!kept.connected && kept.read_only);
    assert!(connect(&store, "alice").await.read_only);

    // Disabled: neither removal nor revocation lets the person back in.
    let disabled = set_settings(
        &store,
        &only_access(&store, "alice").await,
        Some(false),
        Some(false),
    )
    .await;
    assert!(!disabled.enabled && disabled.connected);
    let (_, row_removed) = store
        .disconnect_application_access("alice", &disabled.access_id, "alice")
        .await
        .unwrap();
    assert!(!row_removed);
    assert_eq!(
        store
            .application_connect_denial("alice", APP, true)
            .await
            .unwrap(),
        Some(ApplicationConnectDenial::AccessDisabled)
    );
    assert!(matches!(
        store
            .decide_application_authorization(
                &hasher(),
                &request(&store).await,
                "alice",
                &registered(Some(registration(false))),
                true
            )
            .await,
        Err(ManagedStoreError::ApplicationAccessDenied(
            ApplicationConnectDenial::AccessDisabled
        ))
    ));
    // Retention keeps a restricted row and its settings.
    request(&store).await;
    let kept = only_access(&store, "alice").await;
    assert_eq!(
        (kept.enabled, kept.connected, kept.version),
        (false, false, 3)
    );

    // An administrator's edit made with the version read before a disconnect
    // still applies, and only an administrator's removal deletes the row.
    let enabled = set_settings(&store, &disabled, Some(true), None).await;
    assert_eq!(enabled.version, 4);
    let reconnected = connect(&store, "alice").await;
    let narrowed = set_settings(&store, &reconnected.access, None, Some(true)).await;
    store
        .disconnect_application_access("alice", &narrowed.access_id, "alice")
        .await
        .unwrap();
    assert!(matches!(
        store
            .remove_application_access("alice", &narrowed.access_id, narrowed.version - 1, "admin")
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    store
        .remove_application_access("alice", &narrowed.access_id, narrowed.version, "admin")
        .await
        .unwrap();
    assert!(
        store
            .list_application_access("alice")
            .await
            .unwrap()
            .is_empty()
    );
    // With the row gone the person connects afresh.
    let fresh = connect(&store, "alice").await;
    assert!(!fresh.read_only);
    assert_ne!(fresh.access.access_id, narrowed.access_id);
}

#[tokio::test]
async fn an_abandoned_approval_leaves_no_access() {
    let store = fixture().await;
    let decision = approve(&store, "alice").await;
    let pending = only_access(&store, "alice").await;
    assert!(!pending.connected);
    // The code can still be exchanged while it is valid.
    request(&store).await;
    assert_eq!(
        only_access(&store, "alice").await.access_id,
        pending.access_id
    );
    sql(
        &store,
        "UPDATE application_authorization_codes SET created_at = '2000-01-01T00:00:00Z',
         expires_at = '2000-01-01T00:01:00Z'",
    )
    .await;
    request(&store).await;
    assert!(
        store
            .list_application_access("alice")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        refusal(
            mint(
                &store,
                Some(&registration(false)),
                code_grant(decision.code.as_deref().unwrap())
            )
            .await
        ),
        ApplicationGrantRefusal::GrantInvalid
    );
}

#[tokio::test]
async fn a_redirect_uri_removed_from_the_registration_is_never_used() {
    let store = fixture().await;
    let moved = ApplicationRegistration {
        redirect_uris: Some(vec!["https://runner.example.test/new-callback".into()]),
        ..registration(false)
    };
    // A pending request for the removed address is invalid for either decision.
    let request_id = request(&store).await;
    for approve in [true, false] {
        for lookup in [registered(Some(moved.clone())), registered(None)] {
            assert!(matches!(
                store
                    .decide_application_authorization(
                        &hasher(),
                        &request_id,
                        "alice",
                        &lookup,
                        approve
                    )
                    .await,
                Err(ManagedStoreError::ApplicationAuthorizationInvalid)
            ));
        }
    }
    assert!(
        store
            .list_application_access("alice")
            .await
            .unwrap()
            .is_empty()
    );
    // The request itself was not consumed by the refusals.
    let decision = store
        .decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &registered(Some(registration(false))),
            true,
        )
        .await
        .unwrap();
    // A code approved before the address was removed is refused at exchange.
    assert_eq!(
        refusal(
            mint(
                &store,
                Some(&moved),
                code_grant(decision.code.as_deref().unwrap())
            )
            .await
        ),
        ApplicationGrantRefusal::GrantInvalid
    );
}

#[tokio::test]
async fn reconciliation_ends_tokens_the_current_registration_would_not_mint() {
    let store = fixture().await;
    let alice = connect(&store, "alice").await;
    let bob = connect(&store, "bob").await;
    let alice_refresh = alice.refresh_token.clone().unwrap();
    let reconcile = async |registration: Option<ApplicationRegistration>| {
        store
            .reconcile_application_tokens(&registered(registration), &|_| false)
            .await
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
    assert_eq!(reconcile(Some(registration(false))).await, vec![]);
    let mut wider = registration(false);
    wider.terms.as_mut().unwrap().access_token_ttl_seconds = 60;
    assert_eq!(reconcile(Some(wider)).await, vec![]);
    assert!(resolves(&store, &alice.token).await.is_ok());

    // Read-only for everyone: write-capable tokens end, and tokens that were
    // already read-only, here by an administrator's setting, stay.
    let narrowed = set_settings(&store, &bob.access, None, Some(true)).await;
    let bob_read_only = refresh(
        &store,
        Some(&registration(false)),
        bob.refresh_token.as_deref().unwrap(),
    )
    .await
    .unwrap();
    assert!(bob_read_only.read_only && narrowed.read_only);
    assert_eq!(
        reconcile(Some(registration(true))).await,
        ended(
            ApplicationTokenReconciliationReason::RegistrationNarrowed,
            1
        )
    );
    assert!(matches!(
        resolves(&store, &alice.token).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(resolves(&store, &bob_read_only.token).await.is_ok());
    assert_eq!(
        reconcile(Some(registration(true))).await,
        vec![],
        "it is idempotent"
    );
    // The refresh token is unaffected: the next request mints under the new level.
    let alice_read_only = refresh(&store, Some(&registration(true)), &alice_refresh)
        .await
        .unwrap();
    assert!(alice_read_only.read_only);
    // Widening again ends nothing.
    assert_eq!(reconcile(Some(registration(false))).await, vec![]);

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
        let token = refresh(&store, Some(&registration(false)), &alice_refresh)
            .await
            .unwrap();
        let mut changed = registration(false);
        change(changed.terms.as_mut().unwrap());
        let report = reconcile(Some(changed)).await;
        assert_eq!(report.len(), 1);
        assert_eq!(
            report[0].reason,
            ApplicationTokenReconciliationReason::RegistrationNarrowed
        );
        assert!(resolves(&store, &token.token).await.is_err());
    }

    // Level none, then a removed registration: every live token ends.
    let first = refresh(&store, Some(&registration(false)), &alice_refresh)
        .await
        .unwrap();
    let second = refresh(&store, Some(&registration(false)), &alice_refresh)
        .await
        .unwrap();
    assert_eq!(
        reconcile(Some(ApplicationRegistration {
            terms: None,
            ..registration(false)
        }))
        .await,
        ended(ApplicationTokenReconciliationReason::ConnectingDisabled, 2)
    );
    assert!(
        resolves(&store, &first.token).await.is_err()
            && resolves(&store, &second.token).await.is_err()
    );
    let third = refresh(&store, Some(&registration(false)), &alice_refresh)
        .await
        .unwrap();
    assert_eq!(
        reconcile(None).await,
        ended(ApplicationTokenReconciliationReason::RegistrationRemoved, 1)
    );
    assert!(resolves(&store, &third.token).await.is_err());
    // Ordinary tokens and the access rows are untouched, and registering the
    // application again makes the same refresh token work.
    assert_eq!(
        store.list_application_access("alice").await.unwrap().len(),
        1
    );
    assert!(
        refresh(&store, Some(&registration(false)), &alice_refresh)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn pending_requests_are_bounded() {
    let store = fixture().await;
    request(&store).await;
    {
        let conn = store.pg_client().await;
        // One extra expired request exercises committed housekeeping on a
        // capacity refusal. The remaining unexpired requests fill the cap.
        let additional = APPLICATION_AUTHORIZATION_MAX_PENDING;
        let inserted = conn
            .execute(
                "INSERT INTO application_authorization_requests
                 (request_hash, application_id, client_id, client_type, encrypted_payload,
                  encryption_nonce, created_at, expires_at)
             SELECT sha256(convert_to(i::text,'UTF8')), $1, $1, 'confidential',
                    decode(repeat('00', 16), 'hex'), decode(repeat('00', 12), 'hex'),
                    '2000-01-01T00:00:00Z',
                    CASE WHEN i = 1 THEN '2000-01-01T00:00:01Z' ELSE '2999-01-01T00:00:00Z' END
             FROM generate_series(1, $2::bigint) AS n(i)",
                &[&APP, &i64::try_from(additional).unwrap()],
            )
            .await
            .unwrap();
        assert_eq!(inserted, additional);
    }
    assert!(matches!(
        store
            .create_application_authorization_request(
                &hasher(),
                &registration(false),
                &parameters()
            )
            .await,
        Err(ManagedStoreError::ApplicationAuthorizationCapacity)
    ));
    let tx = store.begin(Class::Snapshot).await.unwrap();
    assert_eq!(
        count_table(&tx, "application_authorization_requests")
            .await
            .unwrap(),
        APPLICATION_AUTHORIZATION_MAX_PENDING
    );
    tx.commit().await.unwrap();
    // Expired requests make room.
    sql(
        &store,
        "UPDATE application_authorization_requests SET created_at = '2000-01-01T00:00:00Z',
         expires_at = '2000-01-01T00:10:00Z' WHERE encrypted_payload = decode(repeat('00', 16), 'hex')",
    ).await;
    request(&store).await;
}

#[tokio::test]
async fn secrets_stay_out_of_debug_output_and_the_database() {
    let store = fixture().await;
    let request_id = request(&store).await;
    let pending = store
        .application_authorization_request(&hasher(), &request_id)
        .await
        .unwrap();
    let decision = store
        .decide_application_authorization(
            &hasher(),
            &request_id,
            "alice",
            &registered(Some(registration(false))),
            true,
        )
        .await
        .unwrap();
    let code = decision.code.clone().unwrap();
    let minted = mint(&store, Some(&registration(false)), code_grant(&code))
        .await
        .unwrap();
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
        assert!(!debug.contains(secret), "secret in Debug output");
    }
    let secrets = [
        request_id.as_str(),
        code.as_str(),
        refresh_token.as_str(),
        minted.token.as_str(),
        "client-state",
        VERIFIER,
    ];
    let forbidden = regex::bytes::Regex::new(
        &secrets
            .iter()
            .map(|s| regex::escape(s))
            .collect::<Vec<_>>()
            .join("|"),
    )
    .unwrap();
    let client = store.pg_client().await;
    let db = client
        .query_one(
            "SELECT oid::bigint FROM pg_database WHERE datname = current_database()",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    // Check current rows too. Recently committed heap pages can still be dirty.
    for table in [
        "application_authorization_requests",
        "application_authorization_codes",
        "application_access",
        "application_grants",
        "broker_tokens",
    ] {
        for row in client
            .query(
                &format!("SELECT row_to_json(r)::text FROM main.{table} r"),
                &[],
            )
            .await
            .unwrap()
        {
            assert!(!forbidden.is_match(row.get::<_, &str>(0).as_bytes()));
        }
    }
    let root = store.fixture().data_directory();
    let overlap = secrets.iter().map(|s| s.len()).max().unwrap() - 1;
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        // Inspect the private database's files and WAL for consumed values as
        // well as live ones. Include secrets spanning a read boundary.
        let marker = regex::bytes::Regex::new(APP).unwrap();
        let mut seen_marker = false;
        let mut buffer = vec![0; 65536 + overlap];
        for dir in [root.join("base").join(db.to_string()), root.join("pg_wal")] {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                if !entry.file_type().unwrap().is_file() {
                    continue;
                }
                let mut file = std::fs::File::open(entry.path()).unwrap();
                let mut offset = 0;
                loop {
                    let size = file.read(&mut buffer[offset..]).unwrap();
                    if size == 0 {
                        break;
                    }
                    let end = offset + size;
                    let bytes = &buffer[..end];
                    assert!(
                        !forbidden.is_match(bytes),
                        "a raw secret reached the database"
                    );
                    seen_marker |= marker.is_match(bytes);
                    offset = overlap.min(end);
                    buffer.copy_within(end - offset..end, 0);
                }
            }
        }
        assert!(seen_marker, "application rows must be visible to the scan");
    })
    .await
    .unwrap();
}
