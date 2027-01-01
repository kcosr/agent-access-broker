//! Remote revocation through the manager's lifecycle, with a fixture
//! dialect that speaks the `stub` wire and revokes through `/oauth/revoke`
//! as GitLab does: the local fence first, the encrypted pending revocation
//! kept in the same transaction, bounded retries, refreshes racing a fence,
//! uncertain refreshes, crash recovery and the reported states.
use super::*;
use crate::oauth::revocation::RemoteRevocation;
use agent_access_provider::{RevocationOutcome, TokenRevocation};
use std::time::Duration;
use tokio::sync::oneshot;

// Wiremock serializes its synchronous responders. Blocking the token
// responder also blocks the new owner's revocation on the same server.
// Hold the result at the dialect boundary instead, once per fixture URL.
struct RefreshPause {
    ready: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

static REFRESH_PAUSES: Mutex<BTreeMap<String, RefreshPause>> = Mutex::new(BTreeMap::new());

/// The `stub` dialect's wire with GitLab-style revocation: `POST
/// /oauth/revoke` with the token and its type hint; 2xx revokes, an
/// `invalid_token` error reports an already invalid token, 429 (with its
/// `Retry-After`), 5xx and a rejected client authentication are retryable
/// and anything else is final.
struct RevokingDialect;
pub(in crate::oauth::tests) static REVOKING_DIALECT:
    agent_access_provider::OAuthDialectRegistration =
    agent_access_provider::OAuthDialectRegistration::new(
        agent_access_provider::module_metadata!(),
        "revoking_fixture",
        &RevokingDialect,
    )
    .development_only();

fn stub() -> &'static dyn OAuthDialect {
    STUB_OAUTH_DIALECT.dialect()
}

#[async_trait::async_trait]
impl OAuthDialect for RevokingDialect {
    fn supports_revocation(&self) -> bool {
        true
    }
    fn validate_registration(&self, config: &OAuthRegistrationConfig) -> Result<(), String> {
        stub().validate_registration(config)
    }
    fn upstream_allowlist(&self, config: &OAuthRegistrationConfig) -> Vec<String> {
        stub().upstream_allowlist(config)
    }
    fn authorization_url(
        &self,
        client: &OAuthClient<'_>,
        profile: &OAuthPermissionProfile,
        request: AuthorizationRequest<'_>,
    ) -> Result<Url, OAuthDialectError> {
        stub().authorization_url(client, profile, request)
    }
    fn callback_issuer(&self, config: &OAuthRegistrationConfig) -> OAuthCallbackIssuer {
        stub().callback_issuer(config)
    }
    fn refresh_replay(&self, config: &OAuthRegistrationConfig) -> RefreshReplay {
        stub().refresh_replay(config)
    }
    async fn exchange_code(
        &self,
        http: &OAuthHttp,
        client: &OAuthClient<'_>,
        exchange: CodeExchange<'_>,
    ) -> Result<TokenGrant, OAuthDialectError> {
        stub().exchange_code(http, client, exchange).await
    }
    async fn refresh(
        &self,
        http: &OAuthHttp,
        client: &OAuthClient<'_>,
        profile: &OAuthPermissionProfile,
        refresh_token: &str,
        granted_scopes: &BTreeSet<String>,
    ) -> Result<TokenGrant, OAuthDialectError> {
        let result = stub()
            .refresh(http, client, profile, refresh_token, granted_scopes)
            .await;
        let pause = REFRESH_PAUSES
            .lock()
            .unwrap()
            .remove(&client.config.base_url);
        if let Some(pause) = pause {
            pause.ready.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(15), pause.resume)
                .await
                .expect("test did not release the refresh result")
                .unwrap();
        }
        result
    }
    async fn identity(
        &self,
        http: &OAuthHttp,
        client: &OAuthClient<'_>,
        access_token: &str,
    ) -> Result<agent_access_provider::ConnectedIdentity, OAuthDialectError> {
        stub().identity(http, client, access_token).await
    }
    async fn discover_targets(
        &self,
        http: &OAuthHttp,
        client: &OAuthClient<'_>,
        access_token: &str,
        granted_scopes: &BTreeSet<String>,
    ) -> Result<Vec<OAuthTarget>, OAuthDialectError> {
        stub()
            .discover_targets(http, client, access_token, granted_scopes)
            .await
    }
    async fn revoke(
        &self,
        http: &OAuthHttp,
        client: &OAuthClient<'_>,
        revocation: TokenRevocation<'_>,
    ) -> Result<RevocationOutcome, OAuthDialectError> {
        let url = Url::parse(&client.config.base_url)
            .and_then(|base| base.join("oauth/revoke"))
            .map_err(|_| OAuthDialectError::Configuration)?;
        let request = http.request(reqwest::Method::POST, url).form(&[
            ("token", revocation.token),
            ("token_type_hint", revocation.token_type.hint()),
        ]);
        let response = http.send(request, "oauth.revoke").await?;
        match response.status() {
            200..=299 => Ok(RevocationOutcome::Revoked),
            429 => Err(OAuthDialectError::RetryAfter(
                response
                    .header("retry-after")
                    .and_then(agent_access_provider::UpstreamRetryAfter::parse)
                    .map_or(1, |wait| wait.seconds()),
            )),
            status if status >= 500 => Err(OAuthDialectError::Failed),
            _ => match response
                .json()
                .await
                .ok()
                .as_ref()
                .and_then(|body| body["error"].as_str())
            {
                Some("invalid_token") => Ok(RevocationOutcome::AlreadyInvalid),
                Some("invalid_client" | "unauthorized_client") => {
                    Err(OAuthDialectError::ClientRejected)
                }
                _ => Err(OAuthDialectError::RequestRejected),
            },
        }
    }
}

/// The lifecycle tests' `stub` registration, speaking the revoking fixture
/// dialect.
fn revoking_config(server: &MockServer, secret_file: &std::path::Path) -> OAuthConfig {
    let mut config = config(server, secret_file);
    config.registrations.get_mut("stub").unwrap().adapter = OAuthAdapter::new("revoking_fixture");
    config
}

async fn revoking_fixture() -> (
    tempfile::TempDir,
    ManagedStore,
    CredentialKeyRing,
    OAuthManager,
    MockServer,
) {
    let (dir, store, ring) = test_fixture().await;
    let server = MockServer::start().await;
    let secret_file = dir.path().join("client-secret");
    std::fs::write(&secret_file, "application-secret").unwrap();
    let manager = stub_manager(
        store.clone(),
        ring.clone(),
        revoking_config(&server, &secret_file),
    )
    .unwrap();
    manager.activate().await.unwrap();
    (dir, store, ring, manager, server)
}

async fn revoke_responds(server: &MockServer, response: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(response)
        .mount(server)
        .await;
}

/// Each revocation request's token and type hint, in order.
async fn revoked(server: &MockServer) -> Vec<(String, String)> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() == "/oauth/revoke")
        .map(|request| {
            let form: BTreeMap<String, String> = url::form_urlencoded::parse(&request.body)
                .into_owned()
                .collect();
            (form["token"].clone(), form["token_type_hint"].clone())
        })
        .collect()
}

fn family(number: usize) -> BTreeSet<(String, String)> {
    BTreeSet::from([
        (
            format!("protected-refresh-{number}"),
            "refresh_token".to_owned(),
        ),
        (
            format!("protected-access-{number}"),
            "access_token".to_owned(),
        ),
    ])
}

/// The cause, disposition and presence of encrypted material, oldest first.
async fn stored(store: &ManagedStore) -> Vec<(String, String, bool)> {
    test_rows(store,"SELECT cause,state,ciphertext IS NOT NULL FROM oauth_revocations ORDER BY created_at,revocation_id").await
        .into_iter().map(|row|(row.get(0), row.get(1), row.get(2))).collect()
}

async fn revocation_ids(store: &ManagedStore) -> Vec<String> {
    test_rows(
        store,
        "SELECT revocation_id FROM oauth_revocations ORDER BY created_at,revocation_id",
    )
    .await
    .into_iter()
    .map(|row| row.get(0))
    .collect()
}

async fn named_attempts(store: &ManagedStore) -> Vec<Option<String>> {
    test_rows(
        store,
        "SELECT refresh_attempt_id FROM oauth_revocations ORDER BY created_at,revocation_id",
    )
    .await
    .into_iter()
    .map(|row| row.get(0))
    .collect()
}

/// The refresh attempt the stored slot holds in flight.
async fn attempt_id(manager: &OAuthManager) -> String {
    manager
        .read("user", "stub")
        .await
        .unwrap()
        .connection
        .unwrap()
        .family
        .attempt
        .unwrap()
        .id
}

/// Lets the slot's refresh attempt expire, as if it had been in flight for
/// longer than its lifetime.
async fn expire_attempt(manager: &OAuthManager) {
    manager
        .update("user", "stub", |_, current| {
            let mut current = current.unwrap();
            let attempt = current
                .connection
                .as_mut()
                .unwrap()
                .family
                .attempt
                .as_mut()
                .unwrap();
            attempt.expires_at = now() - 1;
            Ok((current, ()))
        })
        .await
        .unwrap();
}

/// Ends the wait of the stored revocation's awaited refresh and makes it
/// due, as if the attempt had expired; its tokens keep their own waits.
async fn expire_awaited_refresh(store: &ManagedStore, ring: &CredentialKeyRing) {
    let id = revocation_ids(store).await.remove(0);
    store
        .oauth_revocation_update(ring, &id, |row| {
            let material = row.material.as_mut().unwrap();
            assert!(material.refresh_awaited_until.is_some());
            material.refresh_awaited_until = Some(now() - 1);
            row.due_at = 0;
        })
        .await
        .unwrap();
}

/// The connection holds no token after its family ended: a late successor
/// was not installed.
async fn holds_no_token(manager: &OAuthManager) {
    if let Some(connection) = manager.read("user", "stub").await.unwrap().connection {
        assert!(connection.family.refresh_token.is_none());
        assert!(connection.family.access.is_empty());
        assert!(connection.family.attempt.is_none());
    }
}

/// A token endpoint answering the next refresh with family `number` after
/// `delay`, so the test can end the family meanwhile.
async fn delayed_refresh(server: &MockServer, number: usize, delay: Duration) {
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(token(number))
                .set_delay(delay),
        )
        .expect(1)
        .mount(server)
        .await;
}

/// How many stored revocations hold an encrypted payload.
async fn revocation_keys(store: &ManagedStore) -> i64 {
    test_rows(
        store,
        "SELECT COUNT(*) FROM oauth_revocations WHERE key_id IS NOT NULL",
    )
    .await[0]
        .get(0)
}

/// Makes every stored revocation and each of its tokens due now, as if
/// every retry wait ended.
async fn make_due(store: &ManagedStore) {
    store.oauth_revocations_due_now().await.unwrap();
}

async fn due_in(store: &ManagedStore) -> i64 {
    let due: i64 = test_rows(store, "SELECT MIN(due_at) FROM oauth_revocations").await[0].get(0);
    due - store.oauth_clock().await.unwrap()
}

/// Waits until the refresh attempt in flight is persisted.
async fn attempt_persisted(manager: &OAuthManager) {
    let started = std::time::Instant::now();
    while manager
        .read("user", "stub")
        .await
        .ok()
        .and_then(|slot| slot.connection)
        .is_none_or(|connection| connection.family.attempt.is_none())
    {
        assert!(started.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn disconnect_fences_first_then_revokes_every_known_family_member() {
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    let lease = manager.acquire("user", &binding()).await.unwrap();
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::NotRequested
    );
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Revoked
    );
    assert_eq!(manager.validate_lease(&lease).await, Err(OAuthError::Stale));
    assert_eq!(
        manager.acquire("user", &binding()).await.unwrap_err(),
        OAuthError::ReconnectRequired
    );
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0)
    );
    // A finished revocation keeps no token, only its answer.
    assert_eq!(
        stored(&store).await,
        [("disconnect".into(), "revoked".into(), false)]
    );
    assert_eq!(revocation_keys(&store).await, 0);
    store.check_ready(Some(&ring)).await.unwrap();
    no_plaintext(&store, &["protected-refresh-0", "protected-access-0"]).await;
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Revoked
    );
    // Disconnecting again requests nothing more and still answers.
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Revoked
    );
    assert_eq!(revoked(&server).await.len(), 2);
    assert!(due_in(&store).await > RETENTION_SECONDS_FOR_TESTS - 60);
}

const RETENTION_SECONDS_FOR_TESTS: i64 = crate::oauth::revocation::RETENTION_SECONDS;

/// Retryable failures are retried on a growing schedule, a bounded number
/// of times, from the stored record; local access never returns.
#[tokio::test]
async fn retryable_failures_are_bounded_and_never_restore_access() {
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    revoke_responds(&server, ResponseTemplate::new(503)).await;
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    assert_eq!(
        manager.acquire("user", &binding()).await.unwrap_err(),
        OAuthError::ReconnectRequired
    );
    // Encrypted while pending: the tokens appear nowhere in the database.
    no_plaintext(&store, &["protected-refresh-0", "protected-access-0"]).await;
    assert_eq!(revocation_keys(&store).await, 1);
    assert_eq!(store.active_credential_key_ids().await.unwrap(), ["one"]);
    test_sql(&store, "DELETE FROM oauth_slots").await;
    assert!(store.check_ready(None).await.is_err());
    store.check_ready(Some(&ring)).await.unwrap();
    // Not due again until the first wait ends.
    assert!((25..=31).contains(&due_in(&store).await));
    assert!((25..=30).contains(&manager.revoke_due().await.unwrap().unwrap().as_secs()));
    assert_eq!(revoked(&server).await.len(), 2);
    for (pass, wait) in [(2, 120), (3, 600), (4, 3600)] {
        make_due(&store).await;
        manager.revoke_due().await.unwrap();
        assert_eq!(revoked(&server).await.len(), 2 * pass);
        assert!(
            (wait - 5..=wait + 1).contains(&due_in(&store).await),
            "{pass}"
        );
        assert_eq!(
            manager.remote_revocation("user", "stub").await.unwrap(),
            RemoteRevocation::Pending
        );
    }
    make_due(&store).await;
    assert_eq!(manager.revoke_due().await.unwrap(), None);
    assert_eq!(revoked(&server).await.len(), 10);
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Failed
    );
    assert_eq!(
        stored(&store).await,
        [("disconnect".into(), "failed".into(), false)]
    );
    assert_eq!(revocation_keys(&store).await, 0);
    assert_eq!(
        manager.acquire("user", &binding()).await.unwrap_err(),
        OAuthError::ReconnectRequired
    );
}

#[tokio::test]
async fn already_invalid_tokens_are_revoked_and_final_rejections_fail_at_once() {
    for (response, expected) in [
        (
            ResponseTemplate::new(400).set_body_json(serde_json::json!({"error":"invalid_token"})),
            RemoteRevocation::Revoked,
        ),
        (
            ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({"error":"unsupported_token_type"})),
            RemoteRevocation::Failed,
        ),
    ] {
        let (_dir, store, _ring, manager, server) = revoking_fixture().await;
        connected(&manager, &server).await;
        revoke_responds(&server, response).await;
        assert_eq!(manager.disconnect("user", "stub").await.unwrap(), expected);
        assert_eq!(revoked(&server).await.len(), 2);
        assert!(!stored(&store).await[0].2);
    }
}

/// A process that dies with revocations pending resumes them from the
/// store: a restarted manager's pass completes them.
#[tokio::test]
async fn restart_resumes_pending_revocations_from_the_store() {
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    let config = manager.config().clone();
    drop(manager);
    let restarted = stub_manager(store.clone(), ring, config).unwrap();
    // A deactivated or unactivated manager makes no pass.
    assert_eq!(restarted.revoke_due().await.unwrap_err(), OAuthError::Stale);
    restarted.activate().await.unwrap();
    make_due(&store).await;
    assert_eq!(restarted.revoke_due().await.unwrap(), None);
    assert_eq!(
        restarted.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Revoked
    );
    assert_eq!(revoked(&server).await.len(), 4);
}

/// A consuming refresh whose response is lost keeps its predecessor for
/// revocation before clearing it; the successor may exist unknown to the
/// Broker, so the family is only ever unconfirmed.
#[tokio::test]
async fn lost_refresh_response_keeps_the_predecessor_and_is_unconfirmed() {
    let (_dir, store, _ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    expire(&manager).await;
    server.reset().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{truncated"))
        .expect(1)
        .mount(&server)
        .await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    assert_eq!(
        manager.acquire("user", &binding()).await.unwrap_err(),
        OAuthError::RefreshUncertain
    );
    assert_eq!(
        stored(&store).await,
        [("refresh_uncertain".into(), "unconfirmed".into(), true)]
    );
    // This process ran the refresh and lost its outcome for good: no later
    // report can name it.
    assert_eq!(named_attempts(&store).await, [None]);
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Unconfirmed
    );
    manager.revoke_due().await.unwrap();
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0)
    );
    // Every known member is revoked, and it stays unconfirmed.
    assert_eq!(
        stored(&store).await,
        [("refresh_uncertain".into(), "unconfirmed".into(), false)]
    );
    // Disconnecting the fenced connection keeps nothing new and reports it.
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Unconfirmed
    );
    assert_eq!(stored(&store).await.len(), 1);
}

/// A refresh in flight when the owner disconnects is recorded with the
/// revocation. Its successful response is never installed: the successor
/// joins the revocation, and the family is revoked once both are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_refresh_success_after_disconnect_is_never_installed_and_is_revoked() {
    let (_dir, _store, _ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    expire(&manager).await;
    server.reset().await;
    identity(&server).await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(token(1))
                .set_delay(Duration::from_millis(1500)),
        )
        .expect(1)
        .mount(&server)
        .await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    let refreshing = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.acquire("user", &binding()).await })
    };
    attempt_persisted(&manager).await;
    // The predecessor is revoked at once; the family waits for the refresh.
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0)
    );
    assert_eq!(refreshing.await.unwrap().unwrap_err(), OAuthError::Stale);
    assert_eq!(
        manager.status("user", "stub").await.unwrap().status,
        OAuthConnectionStatus::Disconnected
    );
    assert_eq!(
        manager.acquire("user", &binding()).await.unwrap_err(),
        OAuthError::ReconnectRequired
    );
    assert_eq!(manager.revoke_due().await.unwrap(), None);
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0).into_iter().chain(family(1)).collect()
    );
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Revoked
    );
}

/// A refresh in flight at the fence whose outcome is lost leaves an
/// unknown successor; one the provider rejects proves nothing was issued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_refresh_failure_after_disconnect_settles_the_family() {
    for (response, expected) in [
        (
            ResponseTemplate::new(200).set_body_string("{truncated"),
            RemoteRevocation::Unconfirmed,
        ),
        (
            ResponseTemplate::new(400).set_body_json(serde_json::json!({"error":"invalid_grant"})),
            RemoteRevocation::Revoked,
        ),
    ] {
        let (_dir, _store, _ring, manager, server) = revoking_fixture().await;
        connected(&manager, &server).await;
        expire(&manager).await;
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(response.set_delay(Duration::from_millis(1500)))
            .expect(1)
            .mount(&server)
            .await;
        revoke_responds(&server, ResponseTemplate::new(200)).await;
        let refreshing = {
            let manager = manager.clone();
            tokio::spawn(async move { manager.acquire("user", &binding()).await })
        };
        attempt_persisted(&manager).await;
        assert_eq!(
            manager.disconnect("user", "stub").await.unwrap(),
            RemoteRevocation::Pending
        );
        assert!(refreshing.await.unwrap().is_err());
        assert_eq!(
            manager.remote_revocation("user", "stub").await.unwrap(),
            expected
        );
        assert_eq!(revoked(&server).await.len(), 2);
    }
}

/// Principal disablement in flight with a refresh: the late successor is
/// kept for revocation although its owner is disabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_refresh_success_after_principal_disable_is_revoked() {
    let (_dir, store, _ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    expire(&manager).await;
    server.reset().await;
    identity(&server).await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(token(1))
                .set_delay(Duration::from_millis(1500)),
        )
        .expect(1)
        .mount(&server)
        .await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    let refreshing = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.acquire("user", &binding()).await })
    };
    attempt_persisted(&manager).await;
    store.set_principal_enabled("user", false).await.unwrap();
    assert_eq!(
        stored(&store).await,
        [("principal_disabled".into(), "pending".into(), true)]
    );
    assert!(refreshing.await.unwrap().is_err());
    assert_eq!(manager.revoke_due().await.unwrap(), None);
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0).into_iter().chain(family(1)).collect()
    );
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Revoked
    );
    // Re-enabling restores nothing.
    store.set_principal_enabled("user", true).await.unwrap();
    assert_eq!(
        manager.status("user", "stub").await.unwrap().status,
        OAuthConnectionStatus::Disconnected
    );
}

/// Another process (here a second manager on the same store) presumes a
/// refresh attempt lost once it expires, keeps the predecessor and revokes
/// it. When the attempt's own process then receives the successor, it is
/// never installed: it joins the finished revocation, which reopens,
/// revokes it and stays unconfirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_successor_after_another_process_presumed_its_refresh_lost_is_revoked() {
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    let other = stub_manager(store.clone(), ring.clone(), manager.config().clone()).unwrap();
    other.activate().await.unwrap();
    expire(&manager).await;
    server.reset().await;
    identity(&server).await;
    delayed_refresh(&server, 1, Duration::from_secs(3)).await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    let refreshing = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.acquire("user", &binding()).await })
    };
    attempt_persisted(&manager).await;
    let attempt = attempt_id(&manager).await;
    expire_attempt(&manager).await;
    // The other process finds the attempt expired and not its own.
    assert_eq!(
        other.acquire("user", &binding()).await.unwrap_err(),
        OAuthError::RefreshUncertain
    );
    assert_eq!(
        stored(&store).await,
        [("refresh_uncertain".into(), "unconfirmed".into(), true)]
    );
    assert_eq!(named_attempts(&store).await, [Some(attempt.clone())]);
    assert_eq!(other.revoke_due().await.unwrap(), None);
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0)
    );
    assert_eq!(
        stored(&store).await,
        [("refresh_uncertain".into(), "unconfirmed".into(), false)]
    );
    assert_eq!(named_attempts(&store).await, [Some(attempt)]);
    // The original process receives the successor after all.
    assert_eq!(refreshing.await.unwrap().unwrap_err(), OAuthError::Stale);
    holds_no_token(&manager).await;
    assert_eq!(
        stored(&store).await,
        [("refresh_uncertain".into(), "unconfirmed".into(), true)]
    );
    assert_eq!(named_attempts(&store).await, [None]);
    assert_eq!(other.revoke_due().await.unwrap(), None);
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0).into_iter().chain(family(1)).collect()
    );
    assert_eq!(revoked(&server).await.len(), 4);
    assert_eq!(
        stored(&store).await,
        [("refresh_uncertain".into(), "unconfirmed".into(), false)]
    );
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Unconfirmed
    );
    assert_eq!(
        manager.status("user", "stub").await.unwrap().status,
        OAuthConnectionStatus::ReconnectRequired
    );
    holds_no_token(&manager).await;
    no_plaintext(&store, &["protected-refresh-1", "protected-access-1"]).await;
}

/// A refresh in flight in one process when another disconnects: the other
/// process's pass presumes it lost once it expires and finishes the
/// revocation unconfirmed. The successor that arrives afterwards is still
/// captured and revoked, and never installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_successor_after_its_revocation_finished_is_still_revoked() {
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    let other = stub_manager(store.clone(), ring.clone(), manager.config().clone()).unwrap();
    other.activate().await.unwrap();
    expire(&manager).await;
    server.reset().await;
    identity(&server).await;
    delayed_refresh(&server, 1, Duration::from_secs(3)).await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    let refreshing = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.acquire("user", &binding()).await })
    };
    attempt_persisted(&manager).await;
    let attempt = attempt_id(&manager).await;
    assert_eq!(
        other.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    assert_eq!(named_attempts(&store).await, [Some(attempt.clone())]);
    expire_awaited_refresh(&store, &ring).await;
    assert_eq!(other.revoke_due().await.unwrap(), None);
    assert_eq!(
        stored(&store).await,
        [("disconnect".into(), "unconfirmed".into(), false)]
    );
    assert_eq!(named_attempts(&store).await, [Some(attempt)]);
    assert_eq!(refreshing.await.unwrap().unwrap_err(), OAuthError::Stale);
    assert_eq!(
        stored(&store).await,
        [("disconnect".into(), "unconfirmed".into(), true)]
    );
    assert_eq!(other.revoke_due().await.unwrap(), None);
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0).into_iter().chain(family(1)).collect()
    );
    assert_eq!(
        stored(&store).await,
        [("disconnect".into(), "unconfirmed".into(), false)]
    );
    assert_eq!(named_attempts(&store).await, [None]);
    assert_eq!(
        manager.status("user", "stub").await.unwrap().status,
        OAuthConnectionStatus::Disconnected
    );
    holds_no_token(&manager).await;
}

/// Each token waits out its own retry: a predecessor GitLab throttles with
/// `Retry-After: 900` is not tried again when the successor of a refresh in
/// flight at the fence arrives, and that successor is revoked at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_throttled_predecessor_keeps_its_deadline_when_a_late_successor_arrives() {
    let (_dir, store, _ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    expire(&manager).await;
    server.reset().await;
    identity(&server).await;
    delayed_refresh(&server, 1, Duration::from_millis(1500)).await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .and(wiremock::matchers::body_string_contains("-0&"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "900"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .and(wiremock::matchers::body_string_contains("-1&"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let refreshing = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.acquire("user", &binding()).await })
    };
    attempt_persisted(&manager).await;
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0)
    );
    assert_eq!(refreshing.await.unwrap().unwrap_err(), OAuthError::Stale);
    // The successor is due at once; the predecessor is not.
    assert!(due_in(&store).await <= 0);
    let wait = manager.revoke_due().await.unwrap().unwrap().as_secs();
    assert!((895..=900).contains(&wait), "{wait}");
    let requests = revoked(&server).await;
    assert_eq!(requests.len(), 4);
    assert_eq!(
        requests[2..].iter().cloned().collect::<BTreeSet<_>>(),
        family(1)
    );
    assert!((895..=901).contains(&due_in(&store).await));
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    // Nothing else is due before the predecessor's wait ends.
    manager.revoke_due().await.unwrap();
    assert_eq!(revoked(&server).await.len(), 4);
}

/// An awaited refresh expiring settles the family without trying a token
/// before its own retry wait ends.
#[tokio::test]
async fn an_awaited_refresh_expiring_tries_no_throttled_token_early() {
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "900"))
        .mount(&server)
        .await;
    manager
        .update("user", "stub", |_, current| {
            let mut current = current.unwrap();
            let family = &mut current.connection.as_mut().unwrap().family;
            family.attempt = Some(RefreshAttempt {
                id: "dead-process-attempt".into(),
                material_version: family.material_version.clone(),
                expires_at: now() + ATTEMPT_TTL,
            });
            Ok((current, ()))
        })
        .await
        .unwrap();
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    assert_eq!(revoked(&server).await.len(), 2);
    // Due when the awaited refresh expires, before the tokens' wait.
    assert!((ATTEMPT_TTL - 5..=ATTEMPT_TTL + 1).contains(&due_in(&store).await));
    expire_awaited_refresh(&store, &ring).await;
    manager.revoke_due().await.unwrap();
    assert_eq!(revoked(&server).await.len(), 2);
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Unconfirmed
    );
    assert!((895..=901).contains(&due_in(&store).await));
    // Their own wait ended: both are tried again.
    make_due(&store).await;
    manager.revoke_due().await.unwrap();
    assert_eq!(revoked(&server).await.len(), 4);
}

/// A rejected client authentication may be the registration's secret,
/// which an operator can correct: each token is retried on the bounded
/// schedule and fails after its fifth try, and a corrected client revokes
/// it on its next try.
#[tokio::test]
async fn rejected_client_authentication_is_retried_on_the_bounded_schedule() {
    for error in ["invalid_client", "unauthorized_client"] {
        let (_dir, store, _ring, manager, server) = revoking_fixture().await;
        connected(&manager, &server).await;
        revoke_responds(
            &server,
            ResponseTemplate::new(401).set_body_json(serde_json::json!({"error": error})),
        )
        .await;
        assert_eq!(
            manager.disconnect("user", "stub").await.unwrap(),
            RemoteRevocation::Pending,
            "{error}"
        );
        assert!((25..=31).contains(&due_in(&store).await), "{error}");
        for (pass, wait) in [(2, 120), (3, 600), (4, 3600)] {
            make_due(&store).await;
            manager.revoke_due().await.unwrap();
            assert_eq!(revoked(&server).await.len(), 2 * pass, "{error}");
            assert!(
                (wait - 5..=wait + 1).contains(&due_in(&store).await),
                "{error}"
            );
            assert_eq!(
                manager.remote_revocation("user", "stub").await.unwrap(),
                RemoteRevocation::Pending
            );
        }
        make_due(&store).await;
        assert_eq!(manager.revoke_due().await.unwrap(), None);
        assert_eq!(revoked(&server).await.len(), 10, "{error}");
        assert_eq!(
            manager.remote_revocation("user", "stub").await.unwrap(),
            RemoteRevocation::Failed,
            "{error}"
        );
        assert_eq!(
            manager.acquire("user", &binding()).await.unwrap_err(),
            OAuthError::ReconnectRequired
        );
    }
    // The operator corrects the client secret between tries.
    let (_dir, store, _ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(serde_json::json!({"error": "invalid_client"})),
        )
        .up_to_n_times(2)
        .mount(&server)
        .await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    make_due(&store).await;
    assert_eq!(manager.revoke_due().await.unwrap(), None);
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Revoked
    );
    assert_eq!(revoked(&server).await.len(), 4);
}

/// A refresh attempt persisted by a process that died, or by another
/// process, is waited for until it expires: then its outcome is unknown.
#[tokio::test]
async fn refresh_attempt_of_a_dead_process_is_unconfirmed_once_it_expires() {
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    manager
        .update("user", "stub", |_, current| {
            let mut current = current.unwrap();
            let family = &mut current.connection.as_mut().unwrap().family;
            family.attempt = Some(RefreshAttempt {
                id: "dead-process-attempt".into(),
                material_version: family.material_version.clone(),
                expires_at: now() + ATTEMPT_TTL,
            });
            Ok((current, ()))
        })
        .await
        .unwrap();
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    assert_eq!(revoked(&server).await.len(), 2);
    // Due again just after the attempt expires.
    assert!((ATTEMPT_TTL - 5..=ATTEMPT_TTL + 1).contains(&due_in(&store).await));
    let id = revocation_ids(&store).await.remove(0);
    store
        .oauth_revocation_update(&ring, &id, |row| {
            row.material.as_mut().unwrap().refresh_awaited_until = Some(now() - 1);
            row.due_at = 0;
        })
        .await
        .unwrap();
    // A restarted process finds it expired and not its own.
    let restarted = stub_manager(store.clone(), ring, manager.config().clone()).unwrap();
    restarted.activate().await.unwrap();
    assert_eq!(restarted.revoke_due().await.unwrap(), None);
    assert_eq!(
        restarted.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Unconfirmed
    );
    assert_eq!(revoked(&server).await.len(), 2);
}

/// A reconnect or an account replacement keeps the superseded family for
/// revocation in the install transaction; the new connection is unaffected.
#[tokio::test]
async fn replacing_consent_revokes_the_superseded_family() {
    for intent in [
        OAuthConnectIntent::Reconnect,
        OAuthConnectIntent::ReplaceAccount,
    ] {
        let (_dir, store, _ring, manager, server) = revoking_fixture().await;
        connected(&manager, &server).await;
        server.reset().await;
        identity(&server).await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token(1)))
            .mount(&server)
            .await;
        revoke_responds(&server, ResponseTemplate::new(200)).await;
        let state = start(&manager, intent).await;
        manager
            .complete(
                "user",
                "session",
                "stub",
                &state,
                "second-code",
                runtime(&manager).await,
            )
            .await
            .unwrap();
        assert_eq!(
            stored(&store).await,
            [("superseded".into(), "pending".into(), true)]
        );
        assert_eq!(manager.revoke_due().await.unwrap(), None);
        assert_eq!(
            revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
            family(0)
        );
        assert_eq!(
            manager.remote_revocation("user", "stub").await.unwrap(),
            RemoteRevocation::Revoked
        );
        assert_eq!(
            manager.acquire("user", &binding()).await.unwrap().token(),
            "protected-access-1"
        );
    }
}

/// Disablement ends the owner's connections and keeps their families in
/// its transaction; re-enabling restores nothing.
#[tokio::test]
async fn principal_disable_keeps_and_revokes_the_family() {
    let (_dir, store, _ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    let lease = manager.acquire("user", &binding()).await.unwrap();
    store
        .patch_principal(crate::PrincipalPatchRequest {
            principal_id: "user".into(),
            display_name: None,
            email: None,
            status: Some("disabled".into()),
        })
        .await
        .unwrap();
    assert!(manager.validate_lease(&lease).await.is_err());
    assert_eq!(
        stored(&store).await,
        [("principal_disabled".into(), "pending".into(), true)]
    );
    assert_eq!(manager.revoke_due().await.unwrap(), None);
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0)
    );
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Revoked
    );
    store.set_principal_enabled("user", true).await.unwrap();
    assert_eq!(
        manager.acquire("user", &binding()).await.unwrap_err(),
        OAuthError::ReconnectRequired
    );
}

/// A dialect that does not revoke keeps nothing: every end reports
/// `not_requested`.
#[tokio::test]
async fn non_revoking_dialects_keep_nothing_and_report_not_requested() {
    let (_dir, store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::NotRequested
    );
    connected(&manager, &server).await;
    expire(&manager).await;
    server.reset().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{truncated"))
        .mount(&server)
        .await;
    assert_eq!(
        manager.acquire("user", &binding()).await.unwrap_err(),
        OAuthError::RefreshUncertain
    );
    store.set_principal_enabled("user", false).await.unwrap();
    assert!(stored(&store).await.is_empty());
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path() == "/oauth/revoke")
    );
    assert_eq!(
        manager.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::NotRequested
    );
}

/// A changed registration may have no client the provider accepts a
/// revocation from: pending revocations fail without a request, and so do
/// they when OAuth is disabled.
#[tokio::test]
async fn changed_or_disabled_registrations_fail_pending_revocations_without_requests() {
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    revoke_responds(&server, ResponseTemplate::new(503)).await;
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    let mut changed = manager.config().clone();
    changed.registrations.get_mut("stub").unwrap().client_id = "other-application".into();
    let changed = stub_manager(store.clone(), ring.clone(), changed).unwrap();
    changed.activate().await.unwrap();
    make_due(&store).await;
    assert_eq!(changed.revoke_due().await.unwrap(), None);
    assert_eq!(revoked(&server).await.len(), 2);
    assert_eq!(
        changed.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Failed
    );
    // Disabling OAuth gives pending revocations a final outcome too.
    let (_dir, store, _ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    revoke_responds(&server, ResponseTemplate::new(503)).await;
    manager.disconnect("user", "stub").await.unwrap();
    OAuthManager::disable_all(&store).await.unwrap();
    assert_eq!(
        stored(&store).await,
        [("disconnect".into(), "failed".into(), false)]
    );
    assert_eq!(revocation_keys(&store).await, 0);
}

/// Fenced records of several ends of one registration report the most
/// severe state.
#[tokio::test]
async fn several_revocations_report_the_most_severe_state() {
    let (_dir, store, _ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    revoke_responds(&server, ResponseTemplate::new(200)).await;
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Revoked
    );
    server.reset().await;
    connected(&manager, &server).await;
    revoke_responds(&server, ResponseTemplate::new(503)).await;
    assert_eq!(
        manager.disconnect("user", "stub").await.unwrap(),
        RemoteRevocation::Pending
    );
    assert_eq!(stored(&store).await.len(), 2);
    // Finished revocations are pruned once their answering period ends.
    test_sql(
        &store,
        "UPDATE oauth_revocations SET due_at=0 WHERE ciphertext IS NULL",
    )
    .await;
    manager.revoke_due().await.unwrap();
    assert_eq!(stored(&store).await.len(), 1);
}

async fn paused_refresh(
    manager: &OAuthManager,
    server: &MockServer,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<OAuthLease, OAuthError>>,
) {
    connected(manager, server).await;
    expire(manager).await;
    server.reset().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(token(1)))
        .expect(1)
        .mount(server)
        .await;
    revoke_responds(server, ResponseTemplate::new(200)).await;
    let (ready, called) = oneshot::channel();
    let (release, resume) = oneshot::channel();
    let prior = REFRESH_PAUSES
        .lock()
        .unwrap()
        .insert(server.uri(), RefreshPause { ready, resume });
    assert!(prior.is_none());
    let old = manager.clone();
    let refreshing = tokio::spawn(async move { old.acquire("user", &binding()).await });
    tokio::time::timeout(Duration::from_secs(5), called)
        .await
        .unwrap()
        .unwrap();
    (release, refreshing)
}

/// Simulate the database timeout while the old sender is still running.
async fn expire_term(store: &ManagedStore) {
    let pg = store.pg_client().await;
    let previous = store.term().id();
    assert_eq!(
        pg.execute(
            "UPDATE main.broker_ownership SET lease_until=clock_timestamp()-interval '1 second'
             WHERE holder_id=$1 AND generation=$2",
            &[&previous.holder_id, &previous.generation],
        )
        .await
        .unwrap(),
        1
    );
}

/// A single dialect operation may perform multiple upstream sends. Holding
/// an earlier admission cannot authorize the next send after lease loss.
#[tokio::test]
async fn oauth_http_rechecks_authority_between_dialect_requests() {
    let (_dir, store, _ring, manager, server) = revoking_fixture().await;
    Mock::given(method("GET"))
        .and(path("/metadata"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let http = &manager.registration("stub").unwrap().http;
    let endpoint = Url::parse(&format!("{}/metadata", server.uri())).unwrap();
    let send = async || {
        http.send(
            http.request(reqwest::Method::GET, endpoint.clone()),
            "oauth.metadata",
        )
        .await
    };
    let permit = store.term().admit().unwrap();
    permit
        .scope(async {
            assert_eq!(send().await.unwrap().status(), 200);
            expire_term(&store).await;
            // Local admission is still open. The next check must reach PostgreSQL.
            assert!(permit.can_dispatch());
            assert!(matches!(send().await, Err(OAuthDialectError::NotSent)));
        })
        .await;
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

/// A has already sent its consuming refresh. Expire only its database lease,
/// while its provider call and local admission are still live. B must claim
/// a new term and serve without waiting for A. A's delayed success may never
/// change a slot. Test both delivery orders relative to ending the family.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn displaced_owner_can_deposit_only_for_cleanup_before_or_after_disable() {
    use crate::{
        StorageScope,
        postgresql::{driver::Driver, ownership::TestOwner},
    };
    for ended_first in [false, true] {
        let (_dir, store, ring, manager, server) = revoking_fixture().await;
        let (release, refreshing) = paused_refresh(&manager, &server).await;
        let id = attempt_id(&manager).await;
        assert!(store.term().outstanding() > 0);
        let previous = store.term().id();
        expire_term(&store).await;
        let driver = Driver::new(&store.fixture().config());
        let owner = TestOwner::start(driver.clone(), store.term().local().as_ref().clone())
            .await
            .unwrap();
        let current = Arc::new(StorageScope::new(driver)).bind(owner.term());
        assert!(current.term().id().generation > previous.generation);
        let next = stub_manager(current.clone(), ring, manager.config().clone()).unwrap();
        next.activate().await.unwrap();
        assert_eq!(
            next.acquire("user", &binding()).await.unwrap_err(),
            OAuthError::RefreshBusy
        );
        assert_eq!(attempt_id(&next).await, id);
        if ended_first {
            current.set_principal_enabled("user", false).await.unwrap();
            assert_eq!(named_attempts(&current).await, [Some(id.clone())]);
        }
        release.send(()).unwrap();
        assert_eq!(refreshing.await.unwrap().unwrap_err(), OAuthError::Storage);
        assert!(manager.disconnect("user", "stub").await.is_err());
        let pending = async || {
            test_rows(
                &current,
                "SELECT attempt_id::text FROM main.oauth_refresh_results",
            )
            .await
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect::<Vec<_>>()
        };
        assert_eq!(pending().await, std::slice::from_ref(&id));
        if !ended_first {
            next.sweep_returns().await.unwrap();
            // A legitimate return alone cannot force disconnection or
            // become an installation. No work is replayed by B.
            assert_eq!(pending().await, std::slice::from_ref(&id));
            assert_eq!(attempt_id(&next).await, id);
            assert!(stored(&current).await.is_empty());
            assert_eq!(
                next.acquire("user", &binding()).await.unwrap_err(),
                OAuthError::RefreshBusy
            );
            current.set_principal_enabled("user", false).await.unwrap();
        }
        assert_eq!(next.revoke_due().await.unwrap(), None);
        assert!(pending().await.is_empty());
        assert!(
            test_rows(&current, "SELECT 1 FROM main.oauth_refresh_permits")
                .await
                .is_empty()
        );
        assert_eq!(named_attempts(&current).await, [None]);
        assert_eq!(
            stored(&current).await,
            [("principal_disabled".into(), "revoked".into(), false)]
        );
        let calls = revoked(&server).await;
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls.into_iter().collect::<BTreeSet<_>>(),
            family(0).into_iter().chain(family(1)).collect()
        );
        current.set_principal_enabled("user", true).await.unwrap();
        assert_eq!(
            next.status("user", "stub").await.unwrap().status,
            OAuthConnectionStatus::Disconnected
        );
        owner.shutdown().await.unwrap();
    }
}

/// A lost sender cannot strand an active grant or pin a key indefinitely.
/// Advance the fixture's persisted clocks, leaving the refresh result suspended
/// until after the new owner has retired the permit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_expires_a_silent_attempt_then_closes_the_return_window() {
    use crate::{
        StorageScope,
        postgresql::{driver::Driver, ownership::TestOwner},
    };

    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    let (release, refreshing) = paused_refresh(&manager, &server).await;
    let id = attempt_id(&manager).await;
    manager
        .update("user", "stub", |_, current| {
            let mut slot = current.unwrap();
            let family = &mut slot.connection.as_mut().unwrap().family;
            family.attempt.as_mut().unwrap().expires_at -= 46;
            Ok((slot, ()))
        })
        .await
        .unwrap();
    test_sql(&store,"UPDATE oauth_refresh_permits SET
        issued_at=issued_at-interval '46 seconds', attempt_until=attempt_until-interval '46 seconds',
        accept_until=accept_until-interval '46 seconds'").await;
    expire_term(&store).await;
    let driver = Driver::new(&store.fixture().config());
    let owner = TestOwner::start(driver.clone(), store.term().local().as_ref().clone())
        .await
        .unwrap();
    let current = Arc::new(StorageScope::new(driver)).bind(owner.term());
    let next = stub_manager(current.clone(), ring, manager.config().clone()).unwrap();
    next.activate().await.unwrap();
    next.revoke_due().await.unwrap();
    holds_no_token(&next).await;
    assert_eq!(
        next.status("user", "stub").await.unwrap().status,
        OAuthConnectionStatus::ReconnectRequired
    );
    assert_eq!(named_attempts(&current).await, [Some(id)]);
    assert_eq!(
        stored(&current).await,
        [("refresh_uncertain".into(), "unconfirmed".into(), false)]
    );
    assert_eq!(
        test_rows(&current, "SELECT 1 FROM oauth_refresh_permits")
            .await
            .len(),
        1
    );
    // Even an overdue history entry must retain this precise correlation
    // until the independent return window has ended.
    assert_eq!(current.oauth_revocations_prune(i64::MAX).await.unwrap(), 0);
    test_sql(&current,"UPDATE oauth_refresh_permits SET
        issued_at=issued_at-interval '260 seconds', attempt_until=attempt_until-interval '260 seconds',
        accept_until=accept_until-interval '260 seconds'").await;
    next.revoke_due().await.unwrap();
    assert_eq!(named_attempts(&current).await, [None]);
    assert!(
        test_rows(&current, "SELECT 1 FROM oauth_refresh_permits")
            .await
            .is_empty()
    );

    release.send(()).unwrap();
    assert!(refreshing.await.unwrap().is_err());
    assert!(
        test_rows(&current, "SELECT 1 FROM oauth_refresh_results")
            .await
            .is_empty()
    );
    assert_eq!(
        next.remote_revocation("user", "stub").await.unwrap(),
        RemoteRevocation::Unconfirmed
    );
    holds_no_token(&next).await;
    assert_eq!(
        revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
        family(0)
    );
    owner.shutdown().await.unwrap();
}

/// Emergency retirement explicitly abandons a return. The result is
/// unconfirmed even if every known member was successfully revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emergency_key_retirement_is_guarded_offline_and_never_uses_a_successor() {
    use crate::{
        StorageScope,
        managed_store::oauth::test_key_ring,
        postgresql::{driver::Driver, ownership::TestOwner},
    };

    for deposited in [false, true] {
        let (_dir, store, ring, manager, server) = revoking_fixture().await;
        let (release, refreshing) = paused_refresh(&manager, &server).await;
        let active = test_key_ring("two");
        let local = store.term().local();
        let driver = Driver::new(&store.fixture().config());
        let abandon =
            async || ManagedStore::abandon_oauth_returns(&driver, &local, &active, "one").await;
        // An explicitly named old key still cannot authorize a live edit.
        assert!(matches!(
            abandon().await,
            Err(ManagedStoreError::StaleOwner)
        ));
        if deposited {
            store.set_principal_enabled("user", false).await.unwrap();
        }
        expire_term(&store).await;
        let pg = store.pg_client().await;
        let finish = async || {
            release.send(()).unwrap();
            assert_eq!(refreshing.await.unwrap().unwrap_err(), OAuthError::Storage);
        };
        let pending = if deposited {
            finish().await;
            assert_eq!(
                pg.execute(
                    "UPDATE main.oauth_refresh_results
                 SET ciphertext=set_byte(ciphertext,0,get_byte(ciphertext,0) # 1)",
                    &[],
                )
                .await
                .unwrap(),
                1
            );
            None
        } else {
            Some(finish)
        };
        // Approval, active key and pending reconciliation are independent
        // guards. An ordinary missing key is never an abandonment signal.
        let mut drift = local.as_ref().clone();
        drift.configuration_revision += 1;
        assert!(matches!(
            ManagedStore::abandon_oauth_returns(&driver, &drift, &active, "one").await,
            Err(ManagedStoreError::StaleOwner)
        ));
        assert!(
            ManagedStore::abandon_oauth_returns(&driver, &local, &ring, "one")
                .await
                .is_err()
        );
        assert!(
            ManagedStore::abandon_oauth_returns(&driver, &local, &active, "absent")
                .await
                .is_err()
        );
        pg.batch_execute("UPDATE main.deployment_approval SET pending=true")
            .await
            .unwrap();
        assert!(matches!(
            abandon().await,
            Err(ManagedStoreError::StaleOwner)
        ));
        pg.batch_execute("UPDATE main.deployment_approval SET pending=false")
            .await
            .unwrap();
        ManagedStore::verify_material(&driver, Some(&active))
            .await
            .unwrap();
        assert_eq!(abandon().await.unwrap(), 1);
        if let Some(finish) = pending {
            finish().await;
        }
        assert_eq!(abandon().await.unwrap(), 0);
        let owner = TestOwner::start(driver.clone(), local.as_ref().clone())
            .await
            .unwrap();
        let current = Arc::new(StorageScope::new(driver.clone())).bind(owner.term());
        let next = stub_manager(current.clone(), active, manager.config().clone()).unwrap();
        next.activate().await.unwrap();
        assert!(
            test_rows(&current, "SELECT 1 FROM main.oauth_refresh_permits")
                .await
                .is_empty()
        );
        assert!(
            test_rows(&current, "SELECT 1 FROM main.oauth_refresh_results")
                .await
                .is_empty()
        );
        assert_eq!(named_attempts(&current).await, [None]);
        assert_eq!(next.revoke_due().await.unwrap(), None);
        assert_eq!(
            next.remote_revocation("user", "stub").await.unwrap(),
            RemoteRevocation::Unconfirmed
        );
        assert_eq!(
            revoked(&server).await.into_iter().collect::<BTreeSet<_>>(),
            family(0)
        );
        if deposited {
            current.set_principal_enabled("user", true).await.unwrap();
            assert_eq!(
                next.status("user", "stub").await.unwrap().status,
                OAuthConnectionStatus::Disconnected
            );
            assert!(matches!(
                next.read("user", "stub").await,
                Err(OAuthError::ReconnectRequired)
            ));
        } else {
            assert_eq!(
                next.status("user", "stub").await.unwrap().status,
                OAuthConnectionStatus::ReconnectRequired
            );
            holds_no_token(&next).await;
        }
        owner.shutdown().await.unwrap();
    }
}

/// A committed installation whose TLS reply disappears is read back by
/// the exact transaction receipt. Its successor is never deposited or
/// sent to the revocation endpoint and the provider sees one redemption.
#[tokio::test]
async fn lost_install_commit_reply_preserves_the_exact_successor_without_replay() {
    use crate::{
        StorageScope, managed_store::commit_fault::lose_commit_reply,
        postgresql::driver::FaultRelay,
    };

    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    expire(&manager).await;
    server.reset().await;
    identity(&server).await;
    delayed_refresh(&server, 1, Duration::ZERO).await;
    let relay = FaultRelay::for_config(&store.fixture().config()).await;
    let routed = Arc::new(StorageScope::new(relay.driver.clone())).bind(store.term().clone());
    let sender = stub_manager(routed, ring, manager.config().clone()).unwrap();
    sender.activate().await.unwrap();
    let lease = lose_commit_reply(&store, &relay, "DELETE", sender.acquire("user", &binding()))
        .await
        .unwrap();
    // These checks run from the observer's independent pool.
    manager.validate_lease(&lease).await.unwrap();
    let saved = manager
        .read("user", "stub")
        .await
        .unwrap()
        .connection
        .unwrap();
    assert!(saved.family.attempt.is_none());
    assert_eq!(
        saved.family.refresh_token.as_deref(),
        Some("protected-refresh-1")
    );
    assert_eq!(saved.family.access["read"].version, lease.access_version());
    assert_eq!(
        manager
            .acquire("user", &binding())
            .await
            .unwrap()
            .access_version(),
        lease.access_version()
    );
    assert!(stored(&store).await.is_empty());
    assert!(
        test_rows(&store, "SELECT 1 FROM main.oauth_refresh_permits")
            .await
            .is_empty()
    );
    assert!(
        test_rows(&store, "SELECT 1 FROM main.oauth_refresh_results")
            .await
            .is_empty()
    );
    assert!(revoked(&server).await.is_empty());
}

/// An unconsumed permit under the original owner proves the install did
/// not commit. Settle all known tokens immediately or, if disabled first,
/// attach only to the principal's historical revocation. Neither branch
/// submits a cleanup deposit or waits for the 45-second attempt expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_install_rollback_settles_without_waiting_for_expiry_or_deposit() {
    for disabled in [false, true] {
        let (_dir, store, _ring, manager, server) = revoking_fixture().await;
        let (release, refreshing) = paused_refresh(&manager, &server).await;
        test_sql(
            &store,
            "CREATE SEQUENCE main.deposit_calls;
             CREATE FUNCTION main.track_deposit() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN PERFORM nextval('main.deposit_calls'); RETURN NEW; END; $$;
             CREATE TRIGGER track_deposit BEFORE INSERT ON main.oauth_refresh_results
                FOR EACH ROW EXECUTE FUNCTION main.track_deposit()",
        )
        .await;
        if disabled {
            store.set_principal_enabled("user", false).await.unwrap();
        } else {
            // Sequences survive rollback. Reject only the first attempted
            // install at COMMIT, then allow the cleanup transaction.
            test_sql(&store,
                "CREATE SEQUENCE main.close_calls;
                 CREATE FUNCTION main.refuse_install() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN
                        IF nextval('main.close_calls')=1 THEN
                            RAISE EXCEPTION 'fixture rejected installation' USING ERRCODE='23514';
                        END IF;
                        RETURN NULL;
                    END; $$;
                 CREATE CONSTRAINT TRIGGER refuse_install AFTER DELETE ON main.oauth_refresh_permits
                    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION main.refuse_install()"
            ).await;
        }
        release.send(()).unwrap();
        assert!(refreshing.await.unwrap().is_err());
        let cause = if disabled {
            assert!(
                test_rows(&store, "SELECT 1 FROM main.oauth_slots")
                    .await
                    .is_empty()
            );
            "principal_disabled"
        } else {
            holds_no_token(&manager).await;
            assert_eq!(
                manager.status("user", "stub").await.unwrap().status,
                OAuthConnectionStatus::ReconnectRequired
            );
            assert_eq!(
                test_rows(&store, "SELECT last_value FROM main.close_calls").await[0]
                    .get::<_, i64>(0),
                2
            );
            "refresh_uncertain"
        };
        assert!(
            !test_rows(&store, "SELECT is_called FROM main.deposit_calls").await[0]
                .get::<_, bool>(0)
        );
        assert!(
            test_rows(&store, "SELECT 1 FROM main.oauth_refresh_permits")
                .await
                .is_empty()
        );
        assert_eq!(named_attempts(&store).await, [None]);
        assert_eq!(
            stored(&store).await,
            [(cause.into(), "pending".into(), true)]
        );
        manager.revoke_due().await.unwrap();
        assert_eq!(
            stored(&store).await,
            [(cause.into(), "revoked".into(), false)]
        );
        let calls = revoked(&server).await;
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls.into_iter().collect::<BTreeSet<_>>(),
            family(0).into_iter().chain(family(1)).collect()
        );
    }
}

/// Install and permit consumption are a joint invariant. Model an
/// immediately superseded install by editing the next access version
/// before the original caller gets a chance to inspect it.
#[tokio::test]
async fn install_readback_requires_consumption_and_preserves_superseding_changes() {
    use crate::{
        oauth::returns::InstallState,
        postgresql::late_return::{Binding, Permit, Successor},
    };
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    connected(&manager, &server).await;
    let permit = manager
        .update_in("user", "stub", async |session, current| {
            let mut slot = current.unwrap();
            let connection = slot.connection.as_mut().unwrap();
            let permit = Permit::issue(
                session.raw(),
                Binding {
                    deployment_id: store.term().local().deployment_id,
                    holder_id: store.term().id().holder_id,
                    generation: store.term().id().generation,
                    owner: "user".into(),
                    registration: "stub".into(),
                    fingerprint: slot.config_fingerprint.clone(),
                    slot_generation: slot.generation.clone(),
                    connection_id: connection.id.clone(),
                    family_id: connection.family.id.clone(),
                    profile: "read".into(),
                    material_version: connection.family.material_version.clone(),
                },
                Uuid::new_v4(),
                &ring,
            )
            .await?;
            connection.family.material_version =
                permit.identity.successor_material_version.to_string();
            connection.family.access.get_mut("read").unwrap().version =
                permit.identity.successor_access_version.to_string();
            Ok((slot, permit))
        })
        .await
        .unwrap();
    let outcome = Successor {
        refresh: Some("protected-refresh-0".into()),
        access: "protected-access-0".into(),
    };
    let resolve = async || {
        store
            .oauth_resolve_install(&ring, &permit, &outcome)
            .await
            .unwrap()
    };
    assert_eq!(resolve().await, InstallState::Inconsistent);
    let tx = store
        .driver()
        .begin(crate::postgresql::driver::Class::Exclusive)
        .await
        .unwrap();
    permit.finish(&tx).await.unwrap();
    tx.commit_if(|| true).await.unwrap();
    assert_eq!(resolve().await, InstallState::Installed);
    manager
        .update("user", "stub", |_, current| {
            let mut slot = current.unwrap();
            let family = &mut slot.connection.as_mut().unwrap().family;
            family.access.get_mut("read").unwrap().version = Uuid::new_v4().to_string();
            Ok((slot, ()))
        })
        .await
        .unwrap();
    assert_eq!(resolve().await, InstallState::Retired);
    assert!(stored(&store).await.is_empty());
    store.set_principal_enabled("user", false).await.unwrap();
    assert_eq!(resolve().await, InstallState::Retired);
    assert!(
        test_rows(&store, "SELECT 1 FROM main.oauth_refresh_results")
            .await
            .is_empty()
    );
    assert!(
        test_rows(&store, "SELECT 1 FROM main.oauth_slots")
            .await
            .is_empty()
    );
}

/// Domain-level refusals should return the physical connection to the
/// pool, including a rejected candidate during a return sweep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_refusals_and_quarantined_returns_reuse_the_backend() {
    let (_dir, store, ring, manager, server) = revoking_fixture().await;
    let (release, refreshing) = paused_refresh(&manager, &server).await;
    let id = Uuid::parse_str(&attempt_id(&manager).await).unwrap();
    let pid = async || test_rows(&store, "SELECT pg_backend_pid()").await[0].get::<_, i32>(0);
    let before = pid().await;
    assert!(matches!(
        store
            .oauth_drain_return(&ring, id, |_| false, |_| false)
            .await,
        Err(OAuthError::Stale)
    ));
    assert_eq!(pid().await, before);
    store
        .oauth_drain_return(&ring, id, |_| true, |_| true)
        .await
        .unwrap();
    assert_eq!(pid().await, before);
    assert!(matches!(
        store
            .oauth_update(&ring, "user", "stub", "stale", async |_, current| Ok((
                current,
                ()
            )))
            .await,
        Err(OAuthError::Stale)
    ));
    assert_eq!(pid().await, before);
    store.set_principal_enabled("user", false).await.unwrap();
    assert!(matches!(
        manager.read("user", "stub").await,
        Err(OAuthError::Principal)
    ));
    assert_eq!(pid().await, before);
    release.send(()).unwrap();
    assert!(refreshing.await.unwrap().is_err());
    assert_eq!(pid().await, before);
}
