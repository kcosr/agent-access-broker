use super::*;
use agent_access_provider::test_support::{InvocationBuilder, basic_credential};
use std::collections::VecDeque;
use std::sync::Mutex;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn issue() -> JiraIssueMetadata {
    JiraIssueMetadata {
        id: "10042".into(),
        key: "OPS-24".into(),
        project: "OPS".into(),
    }
}

fn input() -> Vec<String> {
    vec!["acct-a".into(), "acct-b".into(), "acct-c".into()]
}

struct Fixture {
    provider: JiraProvider,
    jira: MockServer,
    request: ProviderInvocation,
}

impl Fixture {
    async fn new(
        action: &str,
        checks: Vec<ResponseTemplate>,
        writes: Vec<ResponseTemplate>,
    ) -> Self {
        Self::with_allowed_path(action, checks, writes, "/rest/api/3/**").await
    }

    async fn with_allowed_path(
        action: &str,
        checks: Vec<ResponseTemplate>,
        writes: Vec<ResponseTemplate>,
        allowed_path: &str,
    ) -> Self {
        let jira = MockServer::start().await;
        let check_responses = Mutex::new(VecDeque::from(checks));
        Mock::given(method("GET"))
            .and(path("/rest/api/3/issue/10042"))
            .and(query_param("fields", "project"))
            .respond_with(move |_: &Request| {
                check_responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected issue read")
            })
            .mount(&jira)
            .await;
        let write_responses = Mutex::new(VecDeque::from(writes));
        Mock::given(method(if action == ADD { "POST" } else { "DELETE" }))
            .and(path("/rest/api/3/issue/10042/watchers"))
            .respond_with(move |_: &Request| {
                write_responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected write")
            })
            .mount(&jira)
            .await;
        let mut config = crate::tests::jira_config();
        config.allowed_upstream_hosts = vec![format!("{}{allowed_path}", jira.uri())];
        let limits = ProviderLimits::default();
        let backend = HttpJiraBackend::new_with_api_base(
            config.clone(),
            limits.clone(),
            Url::parse(&format!("{}/rest/api/3/", jira.uri())).unwrap(),
        );
        let provider = JiraProvider::with_backend(config, limits, Arc::new(backend));
        let request = InvocationBuilder::new("jira", action)
            .credential(basic_credential("bot@example.test", "token"))
            .build();
        Self {
            provider,
            jira,
            request,
        }
    }

    async fn run(&self) -> Result<ProviderResult, ProviderError> {
        let credential = self
            .provider
            .execution_credential(self.request.admitted())?;
        execute(
            &self.provider,
            &self.request,
            &issue(),
            &credential,
            &input(),
            u64::MAX,
        )
        .await
    }

    async fn write_count(&self) -> usize {
        self.jira
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|req| req.url.path().ends_with("/watchers"))
            .count()
    }
}

fn visible() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "id":"10042","key":"OPS-24","fields":{"project":{"key":"OPS"}}
    }))
}

fn limited() -> ResponseTemplate {
    ResponseTemplate::new(429).insert_header("Retry-After", "20")
}

fn expected_rows(failed: usize, status: &str, reason: &str) -> Value {
    let rows: Vec<_> = input()
        .iter()
        .enumerate()
        .map(|(index, id)| match index.cmp(&failed) {
            std::cmp::Ordering::Less => json!({"accountId":id,"status":"accepted"}),
            std::cmp::Ordering::Equal => json!({"accountId":id,"status":status,"reason":reason}),
            std::cmp::Ordering::Greater => json!({"accountId":id,"status":"not_attempted"}),
        })
        .collect();
    json!(rows)
}

#[tokio::test]
async fn batch_keeps_order_and_reconfirms_the_issue_before_each_write() {
    for action in [ADD, REMOVE] {
        let fixture = Fixture::new(
            action,
            vec![visible(); 3],
            vec![ResponseTemplate::new(204); 3],
        )
        .await;
        let success = fixture.run().await.unwrap();
        assert_eq!(success.result["status"], "complete");
        assert_eq!(success.upstream_duration_ms, Some(u64::MAX));
        assert_eq!(
            success.presentation_recovery_receipt,
            Some(MutationReceipt::applied())
        );
        assert_eq!(
            success.result["items"].as_array().unwrap(),
            &input()
                .iter()
                .map(|id| json!({"accountId":id,"status":"accepted"}))
                .collect::<Vec<_>>()
        );
        let requests = fixture.jira.received_requests().await.unwrap();
        assert_eq!(requests.len(), 6);
        for ([check, write], id) in requests.as_chunks::<2>().0.iter().zip(input()) {
            assert_eq!(check.method.as_str(), "GET");
            if action == ADD {
                assert_eq!(serde_json::from_slice::<String>(&write.body).unwrap(), id);
            } else {
                assert_eq!(
                    write
                        .url
                        .query_pairs()
                        .find(|(key, _)| key == "accountId")
                        .unwrap()
                        .1,
                    id
                );
            }
        }
        assert!(!success.audit.unwrap().to_string().contains("acct-"));
    }
}

#[tokio::test]
async fn allowlist_can_admit_the_issue_check_and_block_the_write_before_dispatch() {
    for action in [ADD, REMOVE] {
        let issue_path = "/rest/api/3/issue/10042";
        let fixture = Fixture::with_allowed_path(action, vec![visible()], vec![], issue_path).await;
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        let result = error.result.as_deref().unwrap();
        assert_eq!(result["status"], "failed");
        assert_eq!(
            result["items"],
            expected_rows(0, "not_applied", "request_blocked")
        );
        assert!(result.get("mutationStatus").is_none());
        assert!(result.get("retrySafe").is_none());
        let requests = fixture.jira.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method.as_str(), "GET");
        assert_eq!(requests[0].url.path(), issue_path);
    }
}

#[tokio::test]
async fn validation_responses_preserve_status_without_returning_upstream_values() {
    for (action, status) in [(ADD, 400), (REMOVE, 422)] {
        let response = ResponseTemplate::new(status)
            .set_body_json(json!({"errorMessages":["private upstream detail"]}));
        let fixture = Fixture::new(action, vec![visible()], vec![response]).await;
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
        assert_eq!(error.upstream_status, Some(status));
        let result = error.result.as_deref().unwrap();
        assert_eq!(result["status"], "failed");
        assert_eq!(
            result["items"],
            expected_rows(0, "not_applied", "input_rejected")
        );
        assert!(result.get("mutationStatus").is_none());
        assert!(!error.message.contains("private upstream detail"));
        assert!(!result.to_string().contains("private upstream detail"));
        assert_eq!(fixture.write_count().await, 1);
    }
}

#[tokio::test]
async fn first_middle_and_last_refusals_retain_ordered_results() {
    for failed in 0..3 {
        let mut writes = vec![ResponseTemplate::new(204); failed];
        writes.push(ResponseTemplate::new(404).set_body_string("private upstream error"));
        let fixture = Fixture::new(REMOVE, vec![visible(); failed + 1], writes).await;
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamFailed);
        let result = error.result.unwrap();
        assert_eq!(
            result["items"],
            expected_rows(failed, "not_applied", "issue_or_account_unavailable")
        );
        assert_eq!(
            result["status"],
            if failed > 0 { "partial" } else { "failed" }
        );
        if failed > 0 {
            assert_eq!(result["mutationStatus"], "unknown");
            assert_eq!(result["retrySafe"], false);
        } else {
            assert!(result.get("mutationStatus").is_none());
        }
        assert_eq!(fixture.write_count().await, failed + 1);
        assert!(!error.audit.unwrap().to_string().contains("acct-"));
        assert!(!error.message.contains("private"));
    }
}

#[tokio::test]
async fn throttle_on_read_or_write_preserves_precise_partial_and_wait_contract() {
    for check in [false, true] {
        for failed in [0, 1] {
            let mut reads = vec![visible(); failed];
            let mut writes = vec![ResponseTemplate::new(204); failed];
            if check {
                reads.push(limited());
            } else {
                reads.push(visible());
                writes.push(limited());
            }
            let fixture = Fixture::new(ADD, reads, writes).await;
            let error = fixture.run().await.unwrap_err();
            let result = error.result.as_deref().unwrap();
            if check && failed == 0 {
                assert!(result.as_object().unwrap().keys().all(|key| matches!(
                    key.as_str(),
                    "limitScope" | "service" | "retryAfterSeconds" | "retryAt"
                )));
                assert!(error.audit.is_none());
                assert!(error.object_ids.is_none());
            } else {
                assert_eq!(
                    result["items"],
                    expected_rows(
                        failed,
                        if check {
                            "not_attempted"
                        } else {
                            "not_applied"
                        },
                        "rate_limited"
                    )
                );
            }
            assert_eq!(fixture.write_count().await, failed + usize::from(!check));
            if failed == 0 {
                assert_eq!(error.reason_code(), ReasonCode::UpstreamRateLimited);
                assert_eq!(result["retryAfterSeconds"], 20);
            } else {
                assert_eq!(error.reason_code(), ReasonCode::MutationVerificationFailed);
                assert_eq!(result["mutationStatus"], "applied_unverified");
                assert_eq!(result["retrySafe"], false);
                assert!(result.get("retryAfterSeconds").is_none());
                assert_eq!(
                    result["safeLocators"],
                    json!({"issueId":"10042","issueKey":"OPS-24"})
                );
            }
        }
    }
}

#[tokio::test]
async fn failed_visibility_checks_stop_before_the_corresponding_write() {
    let moved = ResponseTemplate::new(200)
        .set_body_json(json!({"id":"10042","key":"NEW-9","fields":{"project":{"key":"NEW"}}}));
    for (response, reason) in [
        (moved, "issue_changed"),
        (ResponseTemplate::new(401), "credential_failed"),
        (ResponseTemplate::new(500), "issue_check_failed"),
    ] {
        let fixture = Fixture::new(
            REMOVE,
            vec![visible(), response],
            vec![ResponseTemplate::new(204)],
        )
        .await;
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamFailed);
        let result = error.result.unwrap();
        assert_eq!(result["items"], expected_rows(1, "not_attempted", reason));
        assert!(!result.to_string().contains("NEW"));
        assert_eq!(fixture.write_count().await, 1);
    }
}

#[tokio::test]
async fn reserve_during_initial_visibility_check_returns_no_batch_metadata() {
    use agent_access_provider::host::{provider_finalization_context, with_provider_finalization};

    let delayed = visible().set_delay(Duration::from_secs(10));
    let fixture = Fixture::new(ADD, vec![delayed], vec![]).await;
    tokio::time::pause();
    let deadline = Deadline::now() + Duration::from_secs(1) + RESERVE;
    let mut running = std::pin::pin!(with_provider_finalization(
        provider_finalization_context(Some(deadline)),
        fixture.run(),
    ));
    // Poll the operation before advancing to the cutoff, leaving the initial
    // GET in flight instead of exercising only the already-expired case.
    tokio::select! {
        biased;
        _ = &mut running => panic!("delayed check finished unexpectedly"),
        _ = std::future::ready(()) => {}
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    let error = running.await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::OperationFailed);
    assert!(error.result.is_none());
    assert!(error.object_ids.is_none());
    assert!(error.audit.is_none());
    assert_eq!(fixture.write_count().await, 0);
}

#[tokio::test]
async fn budget_is_checked_before_writing_even_when_success_would_fit() {
    let mut fixture = Fixture::new(ADD, vec![visible()], vec![]).await;
    let result = batch_result(
        ADD,
        &issue_metadata_result(&issue(), &fixture.provider.config),
        &input(),
        None,
    );
    fixture.provider.limits.max_upstream_response_bytes =
        serde_json::to_vec(&result).unwrap().len() as u64;
    let error = fixture.run().await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert_eq!(fixture.jira.received_requests().await.unwrap().len(), 1);
    assert_eq!(fixture.write_count().await, 0);
}

#[test]
fn write_failure_granularity_and_receipts() {
    use JiraBackendError as E;
    let invalid_success =
        E::AcceptedUnreadable(Box::new(E::Protocol("private upstream detail".into())));
    let credential = || ProviderError::deny(ReasonCode::CredentialInvalid, "reconnect");
    for (error, status, reason, receipt, top) in [
        (
            E::Credential(credential()),
            "not_applied",
            "credential_failed",
            None,
            ReasonCode::CredentialInvalid,
        ),
        (
            E::Unauthorized,
            "not_applied",
            "credential_failed",
            None,
            ReasonCode::UpstreamUnauthorized,
        ),
        (
            E::Forbidden,
            "not_applied",
            "permission_denied",
            None,
            ReasonCode::UpstreamForbidden,
        ),
        (
            E::NotSent { timed_out: false },
            "not_sent",
            "connect_failed",
            Some("not_applied"),
            ReasonCode::UpstreamConnectionFailed,
        ),
        (
            E::NoResponse { timed_out: true },
            "unknown",
            "upstream_timeout",
            Some("unknown"),
            ReasonCode::UpstreamTimeout,
        ),
        (
            E::Redirected,
            "unknown",
            "upstream_uncertain",
            Some("unknown"),
            ReasonCode::UpstreamProtocolFailed,
        ),
        (
            E::HttpStatus(502),
            "unknown",
            "upstream_uncertain",
            Some("unknown"),
            ReasonCode::UpstreamFailed,
        ),
        (
            invalid_success,
            "applied_unverified",
            "invalid_success",
            Some("applied_unverified"),
            ReasonCode::MutationVerificationFailed,
        ),
    ] {
        let stop = Stop::Write(error);
        assert_eq!(stop.row(), (status, reason));
        let err = stop.into_error(0, json!({}), &json!({"issueId":"42"}));
        assert_eq!(err.reason_code(), top);
        let result = err.result.as_deref().unwrap();
        assert_eq!(
            result.get("mutationStatus").and_then(Value::as_str),
            receipt
        );
        assert!(!err.message.contains("private upstream detail"));
    }
}

#[tokio::test(start_paused = true)]
async fn reserve_fences_an_unpolled_request_and_bounds_each_inflight_request() {
    let base = Deadline::now();
    let time = BatchTime {
        cutoff: Some(base + Duration::from_secs(1)),
        request_timeout: Duration::from_secs(30),
    };
    assert!(matches!(
        time.run(std::future::pending::<()>()).await,
        Err(Expiry::Reserve)
    ));
    assert_eq!(Deadline::now(), base + Duration::from_secs(1));
    let expired = time
        .run(async { panic!("expired batch issued a request") })
        .await;
    assert!(matches!(expired, Err(Expiry::BeforeRequest)));
    let request_only = BatchTime {
        cutoff: None,
        request_timeout: Duration::from_secs(5),
    };
    assert!(matches!(
        request_only.run(std::future::pending::<()>()).await,
        Err(Expiry::RequestTimeout)
    ));
}

#[tokio::test(start_paused = true)]
async fn cutoff_during_read_or_before_writing_is_known_unsent_but_inflight_write_is_unknown() {
    async fn guarded_write() -> Result<(), JiraBackendError> {
        panic!("mutation reached dispatch");
    }
    for (operation, request) in [(120, 60), (60, 30)] {
        let deadline = Deadline::now() + Duration::from_secs(operation);
        let time = BatchTime::new(Some(deadline), Duration::from_secs(request));
        tokio::time::advance(Duration::from_secs(operation - 1)).await;
        let stop = time
            .check(std::future::pending::<Result<(), WatcherCheckError>>())
            .await
            .err()
            .unwrap();
        assert_eq!(stop.row(), ("not_attempted", "deadline_reserve"));
        assert_eq!(Deadline::now(), deadline - RESERVE);
        let stop = time.write(guarded_write()).await.err().unwrap();
        assert_eq!(stop.row(), ("not_attempted", "deadline_reserve"));

        let deadline = Deadline::now() + Duration::from_secs(operation);
        let time = BatchTime::new(Some(deadline), Duration::from_secs(request));
        tokio::time::advance(Duration::from_secs(operation - 1)).await;
        let stop = time
            .write(std::future::pending::<Result<(), JiraBackendError>>())
            .await
            .err()
            .unwrap();
        assert_eq!(stop.row(), ("unknown", "upstream_timeout"));
        assert_eq!(Deadline::now(), deadline - RESERVE);

        let deadline = Deadline::now() + Duration::from_secs(operation);
        let time = BatchTime::new(Some(deadline), Duration::from_secs(request));
        tokio::time::advance(Duration::from_secs(operation - 1)).await;
        // An acknowledged prefix followed by a deadline between members.
        assert!(time.check(async { Ok(()) }).await.is_ok());
        assert!(time.write(async { Ok(()) }).await.is_ok());
        tokio::time::advance(Duration::from_millis(750)).await;
        let stop = time.check(async { Ok(()) }).await.err().unwrap();
        assert_eq!(stop.row(), ("not_attempted", "deadline_reserve"));
    }
}

#[test]
fn response_budget_covers_stop_positions_and_shared_receipt_shapes() {
    let locators = json!({"issueId":"1","issueKey":"A-1"});
    let issue = json!({"id":"1","key":"A-1","project":"A"});
    let accounts: Vec<_> = (0..10).map(|i| format!("acc:{i:0124}")).collect();
    let mut largest = 0;
    for position in 0..accounts.len() {
        let rate = Some(UpstreamRetryAfter::after_seconds(
            UPSTREAM_RETRY_AFTER_MAX_SECONDS,
        ));
        for stop in [
            Stop::Reserve,
            Stop::Write(JiraBackendError::NotFound),
            Stop::Write(JiraBackendError::NoResponse { timed_out: true }),
            Stop::Write(JiraBackendError::NotSent { timed_out: true }),
            Stop::Write(JiraBackendError::AcceptedUnreadable(Box::new(
                JiraBackendError::ResponseTooLarge,
            ))),
            Stop::Write(JiraBackendError::RateLimited(rate)),
            Stop::Write(JiraBackendError::Credential(upstream_rate_limited(
                "jira", rate,
            ))),
            Stop::Check(WatcherCheckError::Backend(JiraBackendError::RateLimited(
                rate,
            ))),
            Stop::Check(WatcherCheckError::Backend(JiraBackendError::Credential(
                upstream_rate_limited("jira", rate),
            ))),
        ] {
            if position == 0 && matches!(stop, Stop::Check(_)) {
                continue; // Failure of the initial visibility check has no batch result.
            }
            let result = batch_result(REMOVE, &issue, &accounts, Some((position, stop.row())));
            let err = stop.into_error(position, result, &locators);
            let size = serde_json::to_vec(err.result.as_deref().unwrap())
                .unwrap()
                .len() as u64;
            largest = largest.max(size);
        }
    }
    assert!(check_result_budget(REMOVE, &issue, &accounts, &locators, largest).is_ok());
    assert!(check_result_budget(REMOVE, &issue, &accounts, &locators, largest - 1).is_err());
}
