use super::*;
use ConfluenceDirectoryOutcome::*;
use agent_access_atlassian::ATLASSIAN_OAUTH_AUDIENCE;
use agent_access_provider::host::{
    HostPort, delegated_credential, port_failure, provider_finalization_context,
    with_provider_finalization,
};
use agent_access_provider::test_support::{
    TestHost, basic_credential, bearer_credential, delegated_binding_id,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CLOUD: &str = "11111111-2222-4333-8444-555555555555";
const SITE: &str = "/wiki/api/v2/users-bulk";

fn backend(origin: &str, limits: ProviderLimits) -> HttpConfluenceBackend {
    let config = serde_json::from_value(json!({
        "tenant_host": "example.atlassian.net",
        "cloud_id": CLOUD,
        "allowed_upstream_hosts": [
            format!("{origin}/**"),
            "https://api.atlassian.com/ex/confluence/**",
        ],
    }))
    .unwrap();
    let host = TestHost::with_limits(limits.clone());
    HttpConfluenceBackend::new_with_api_base(
        config,
        limits,
        Url::parse(&format!("{origin}/wiki/rest/api/")).unwrap(),
    )
    .with_gateway_origin(origin, &host)
    .unwrap()
}

fn site_credential() -> AtlassianCredential {
    AtlassianCredential::from_static(basic_credential("alice@example.com", "token"))
}

#[tokio::test]
async fn uses_one_ordered_batch_on_selected_route_without_paging_or_metadata_charges() {
    let server = MockServer::start().await;
    let backend = backend(&server.uri(), ProviderLimits::default());
    let ids = ["z:3", "a", "A", "missing"].map(str::to_owned);
    let metadata = ConfluenceMetadataBudget::new(&ConfluenceContentAccessConfig {
        max_metadata_requests: 1,
        max_metadata_bytes: 1,
    });
    for (credential, route, auth) in [
        (
            site_credential(),
            SITE.to_owned(),
            "Basic YWxpY2VAZXhhbXBsZS5jb206dG9rZW4=",
        ),
        (
            AtlassianCredential::from_static(bearer_credential("token")),
            format!("/ex/confluence/{CLOUD}{SITE}"),
            "Bearer token",
        ),
    ] {
        Mock::given(method("POST"))
            .and(path(route))
            .and(header("Authorization", auth))
            .and(header("Content-Type", "application/json"))
            .and(body_json(json!({"accountIds": ids})))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Link", "</more>; rel=\"next\"")
                    .set_body_json(json!({
                        "results": [
                            {"accountId":"A", "displayName":"Upper", "email":"private@example.com"},
                            {"accountId":"a", "publicName":"Hidden"},
                            {"accountId":"z:3", "displayName":"Last"},
                        ],
                        "_links":{"next":"/more"},
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let result = metadata
            .scope(backend.resolve_mentions(&credential, &ids, Duration::ZERO))
            .await
            .unwrap();
        let Users(names) = result else {
            panic!("expected usable results")
        };
        assert_eq!(
            names,
            BTreeMap::from([
                ("A".to_owned(), "Upper".to_owned()),
                ("z:3".to_owned(), "Last".to_owned()),
            ])
        );
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.url.query().is_none()));
    assert_eq!(metadata.usage().unwrap(), (0, 0));
}

#[test]
fn only_usable_display_names_survive_and_missing_results_are_allowed() {
    let response = json!({"results":[
        {"accountId":"a", "displayName":"é".repeat(256)},
        {"accountId":"f", "displayName":null, "email":"a@example.com"},
        {"accountId":"g", "publicName":"Public Name", "profilePicture":{}},
    ]});
    let requested = BTreeSet::from(["a", "b", "c", "d", "e", "f", "g", "h"]);
    let names = parse_users(&serde_json::to_vec(&response).unwrap(), requested).unwrap();
    assert_eq!(names, BTreeMap::from([("a".to_owned(), "é".repeat(256))]));
    assert_eq!(
        parse_users(br#"{"results":[]}"#, BTreeSet::from(["a"])),
        Some(BTreeMap::new())
    );
}

#[test]
fn rejects_invalid_batches_atomically_even_when_some_names_look_valid() {
    for bad in [
        "é".repeat(257),
        " \t".into(),
        "a@example.com".into(),
        "A\nB".into(),
    ] {
        let response = json!({"results":[
            {"accountId":"a","displayName":"Good"},
            {"accountId":"b","displayName":bad}
        ]});
        assert!(
            parse_users(
                &serde_json::to_vec(&response).unwrap(),
                BTreeSet::from(["a", "b"])
            )
            .is_none()
        );
    }
    for raw in [
        r#"{"results":null}"#,
        r#"{"results":{}}"#,
        r#"{"results":[],"results":[]}"#,
        r#"{"results":[{"accountId":"a","displayName":"Good"},{}]}"#,
        r#"{"results":[{"accountId":"a","displayName":"Good"},{"accountId":"B"}]}"#,
        r#"{"results":[{"accountId":"a"},{"accountId":"a","displayName":"Other"}]}"#,
        r#"{"results":[{"accountId":"a","accountId":"b"}]}"#,
        r#"{"results":[{"accountId":"a","displayName":"One","displayName":"Two"}]}"#,
        r#"{"results":[{"accountId":"a","displayName":42}]}"#,
        r#"{"results":[{"accountId":"a"},{"accountId":"b"},{"accountId":"c"}]}"#,
        r#"{"results":[["a","Name"]]}"#,
        r#"[[{"accountId":"a","displayName":"Name"}]]"#,
        r#"{"results":[{"accountId":"a"}]"#,
    ] {
        assert!(
            parse_users(raw.as_bytes(), BTreeSet::from(["a", "b"])).is_none(),
            "{raw}"
        );
    }
}

struct Lease {
    scope: &'static str,
    checks: AtomicUsize,
    failure: Option<ProviderError>,
}

impl Lease {
    fn credential(self: &Arc<Self>) -> AtlassianCredential {
        AtlassianCredential::delegated(delegated_credential(self.clone()), Some(Arc::from(CLOUD)))
    }
}

#[async_trait]
impl DelegatedLease for Lease {
    fn access(&self) -> DelegatedAccess {
        DelegatedAccess::new("oauth", CLOUD, ATLASSIAN_OAUTH_AUDIENCE, "v2", i64::MAX)
            .with_verified_scopes([self.scope.to_owned()])
    }

    fn binding_identity(&self) -> DelegatedBindingId {
        delegated_binding_id("alice-atlassian")
    }

    async fn revalidate(&self) -> Result<(), ProviderError> {
        tokio::task::yield_now().await;
        self.checks.fetch_add(1, Ordering::SeqCst);
        self.failure.clone().map_or(Ok(()), Err)
    }

    async fn mark_rejected(&self, _: &str) -> Result<(), ProviderError> {
        panic!("directory access must never reject a page credential")
    }

    async fn recover_after_unauthorized(&self) -> Result<DelegatedAccess, ProviderError> {
        panic!("directory access must never consume the page's recovery")
    }
}

#[tokio::test]
async fn rechecks_the_time_left_after_revalidating_and_honors_host_cancellation() {
    let server = MockServer::start().await;
    let backend = backend(&server.uri(), ProviderLimits::default());
    let lease = Arc::new(Lease {
        scope: DIRECTORY_SCOPE,
        checks: AtomicUsize::new(0),
        failure: None,
    });
    let credential = lease.credential();
    let ids = ["a".to_owned()];
    let lookup = || backend.resolve_mentions(&credential, &ids, Duration::ZERO);

    // Pause at the lease's yield point. Cancelling here must leave no
    // independent lookup behind. On the next call simulate time spent in
    // revalidation by resuming under a tighter host deadline.
    let mut cancelled = lookup();
    assert!(futures_util::poll!(&mut cancelled).is_pending());
    drop(cancelled);
    let mut active = lookup();
    assert!(futures_util::poll!(&mut active).is_pending());
    let deadline = tokio::time::Instant::now() + Duration::from_millis(550);
    let context = provider_finalization_context(Some(deadline));
    let result = with_provider_finalization(context.clone(), active).await;
    assert!(matches!(result, Ok(Timeout)));
    assert_eq!(lease.checks.load(Ordering::SeqCst), 1);
    assert!(!context.is_finalizing());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn scope_is_revalidated_and_a_directory_401_does_not_reject_recover_or_replay() {
    let server = MockServer::start().await;
    let backend = backend(&server.uri(), ProviderLimits::default());
    Mock::given(method("POST"))
        .and(path(format!("/ex/confluence/{CLOUD}{SITE}")))
        .and(header("Authorization", "Bearer oauth"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    for (scope, expected) in [
        ("read:page:confluence", ScopeMissing),
        ("read:user:confluence", Denied),
    ] {
        let lease = Arc::new(Lease {
            scope,
            checks: AtomicUsize::new(0),
            failure: None,
        });
        let result = backend
            .resolve_mentions(&lease.credential(), &["a".to_owned()], Duration::ZERO)
            .await
            .unwrap();
        assert!(result == expected);
        assert_eq!(lease.checks.load(Ordering::SeqCst), 1);
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn lease_and_dispatch_refusals_remain_hard_failures() {
    let server = MockServer::start().await;
    let backend = backend(&server.uri(), ProviderLimits::default());
    let failure = port_failure(
        HostPort::DelegatedLease,
        ProviderError::error(ReasonCode::UpstreamRateLimited, "refresh unavailable"),
    );
    let lease = Arc::new(Lease {
        scope: DIRECTORY_SCOPE,
        checks: AtomicUsize::new(0),
        failure: Some(failure.clone()),
    });
    let result = backend
        .resolve_mentions(&lease.credential(), &["a".to_owned()], Duration::ZERO)
        .await;
    assert!(matches!(result, Err(ConfluenceBackendError::Credential(error)) if error == failure));
    let dispatch = send_failure(UpstreamError::Authorization(Box::new(failure.clone())));
    assert!(matches!(dispatch, Err(ConfluenceBackendError::Credential(error)) if error == failure));
    assert!(send_failure(UpstreamError::NotAllowed).is_err());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn local_limits_skip_the_post_and_bounded_replies_are_all_or_nothing() {
    let server = MockServer::start().await;
    let mut backend = backend(&server.uri(), ProviderLimits::default());
    let credential = site_credential();
    let mut ids = (0..100).map(|i| format!("{i:0128}")).collect::<Vec<_>>();
    let body_len = serde_json::to_vec(&json!({"accountIds":ids}))
        .unwrap()
        .len() as u64;
    assert!(body_len <= MAX_REQUEST_BYTES);
    backend.limits.max_http_body_bytes = body_len - 1;
    assert!(matches!(
        backend
            .resolve_mentions(&credential, &ids, Duration::ZERO)
            .await,
        Ok(Limited)
    ));
    backend.limits.max_http_body_bytes = body_len;
    ids.push("extra".to_string());
    assert!(matches!(
        backend
            .resolve_mentions(&credential, &ids, Duration::ZERO)
            .await,
        Ok(Limited)
    ));
    ids.pop();
    for invalid in [
        vec!["anonymous".to_owned()],
        vec!["a".to_owned(), "a".to_owned()],
        vec!["a/b".to_owned()],
    ] {
        assert!(matches!(
            backend
                .resolve_mentions(&credential, &invalid, Duration::ZERO)
                .await,
            Ok(UpstreamUnavailable)
        ));
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(550);
    let skipped = with_provider_finalization(
        provider_finalization_context(Some(deadline)),
        backend.resolve_mentions(&credential, &ids, Duration::ZERO),
    )
    .await;
    assert!(matches!(skipped, Ok(Timeout)));
    assert!(server.received_requests().await.unwrap().is_empty());

    let body = r#"{"results":[]}"#;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .expect(2)
        .mount(&server)
        .await;
    backend.limits.max_upstream_response_bytes = body.len() as u64;
    assert!(
        matches!(backend.resolve_mentions(&credential, &ids, Duration::ZERO).await, Ok(Users(names)) if names.is_empty())
    );
    backend.limits.max_upstream_response_bytes -= 1;
    assert!(matches!(
        backend
            .resolve_mentions(&credential, &ids, Duration::ZERO)
            .await,
        Ok(Limited)
    ));
}

#[tokio::test]
async fn applies_the_directory_response_cap_even_when_the_operator_allows_more() {
    for (size, expected) in [
        (512 * 1024, Users(BTreeMap::new())),
        (512 * 1024 + 1, Limited),
    ] {
        let server = MockServer::start().await;
        let backend = backend(&server.uri(), ProviderLimits::default());
        let mut body = br#"{"results":[]}"#.to_vec();
        body.resize(size, b' ');
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .expect(1)
            .mount(&server)
            .await;
        let result = backend
            .resolve_mentions(&site_credential(), &["a".to_owned()], Duration::ZERO)
            .await
            .unwrap();
        assert!(result == expected, "response bytes {size}");
    }
}

#[tokio::test]
async fn classifies_only_the_optional_exchange_without_following_links_or_retrying() {
    for (status, expected) in [
        (401, Denied),
        (403, Denied),
        (404, Denied),
        (429, RateLimited),
        (200, UpstreamUnavailable),
        (201, UpstreamUnavailable),
        (302, UpstreamUnavailable),
        (400, UpstreamUnavailable),
        (503, UpstreamUnavailable),
    ] {
        let server = MockServer::start().await;
        let backend = backend(&server.uri(), ProviderLimits::default());
        let body = if status == 200 {
            "malformed private details"
        } else {
            // Even a well-formed result cannot establish success on another status.
            r#"{"results":[{"accountId":"a","displayName":"Private"}]}"#
        };
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("Location", "/more")
                    .insert_header("Retry-After", "60")
                    .set_body_string(body),
            )
            .expect(1)
            .mount(&server)
            .await;
        let result = backend
            .resolve_mentions(&site_credential(), &["a".to_owned()], Duration::ZERO)
            .await
            .unwrap();
        assert!(result == expected, "status {status}");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[test]
fn transport_failures_expose_only_fixed_outcomes() {
    for timed_out in [true, false] {
        let error = UpstreamError::NotSent {
            timed_out,
            detail: "private upstream details".to_owned(),
        };
        let expected = if timed_out {
            Timeout
        } else {
            UpstreamUnavailable
        };
        assert!(send_failure(error).unwrap() == expected);
    }
    assert!(matches!(send_failure(UpstreamError::Timeout), Ok(Timeout)));
    let error = UpstreamError::Transport("private upstream details".to_owned());
    assert!(matches!(send_failure(error), Ok(UpstreamUnavailable)));
}

#[test]
fn timeout_reserves_the_larger_of_half_a_second_and_the_initial_location_proof() {
    let ms = Duration::from_millis;
    for (provider, reserve, left, expected) in [
        (30000, 5000, None, Some(1000)),
        (420, 0, None, Some(420)),
        (99, 0, None, None),
        (30000, 100, Some(599), None),
        (30000, 100, Some(600), Some(100)),
        (30000, 700, Some(800), Some(100)),
        (30000, 900, Some(800), None),
        (30000, 500, Some(2400), Some(600)),
        (30000, 500, Some(8000), Some(1000)),
    ] {
        assert_eq!(
            io_timeout(ms(provider), ms(reserve), left.map(ms)),
            expected.map(ms)
        );
    }
}

#[tokio::test]
async fn transport_timeout_covers_a_body_stalled_after_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(
        &format!("http://{}", listener.local_addr().unwrap()),
        ProviderLimits::default(),
    );
    let credential = site_credential();
    let ids = ["a".to_owned()];
    // The shared client's ordinary 30-second timeout cannot satisfy this.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let (result, _open_socket) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            with_provider_finalization(
                provider_finalization_context(Some(deadline)),
                backend.resolve_mentions(&credential, &ids, Duration::ZERO)
            ),
            async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buffer = [0; 4096];
                assert!(socket.read(&mut buffer).await.unwrap() > 0);
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
                    .await
                    .unwrap();
                socket
            }
        )
    })
    .await
    .unwrap();
    assert!(matches!(result, Ok(Timeout)));
}
