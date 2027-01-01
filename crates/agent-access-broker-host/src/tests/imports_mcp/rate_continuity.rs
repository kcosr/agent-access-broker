//! REST and scoped MCP share one FIFO through managed service-rate edits.
use super::*;

async fn queued(fixture: &Fixture, expected: u64) -> Value {
    loop {
        let response = authed_context_json_request(
            fixture.app.clone(),
            Method::GET,
            "/v1/services/one",
            "managed-rate-detail",
            &fixture.tokens["alice"],
            "internal",
            None,
        )
        .await;
        let status = response.status();
        let body = response_json(response).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let limit = &body["limits"]["invocations"];
        if limit["queuedRequests"] == expected {
            return limit.clone();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn raise(fixture: &Fixture, token: &str, requests: u32) {
    let current = management(fixture, token, Method::GET, "", None).await;
    let mut body = versions(&current);
    body["definition"] = current["service"]["definition"].clone();
    body["definition"]["invocationLimit"] = json!({"requests":requests, "windowSeconds":20});
    management(fixture, token, Method::PATCH, "", Some(body)).await;
}

fn upstream_calls(fixture: &Fixture) -> Vec<(String, String)> {
    fixture
        .upstream
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, _, request)| request["method"] == "tools/call")
        .map(|(path, _, request)| {
            (
                path.clone(),
                request["params"]["name"].as_str().unwrap().into(),
            )
        })
        .collect()
}

#[tokio::test]
async fn managed_rate_edits_admit_rest_then_mcp_once_each_with_the_original_session() {
    let fixture = fixture_http_with(|config| {
        config.limits.request_body_timeout_ms = 60_000;
        config.mcp.operation_timeout_ms = 60_000;
        config.limits.invocations.default = Some(agent_access_core::InvocationLimitConfig {
            requests: 1,
            window: "20s".into(),
            max_wait: Some("50s".into()),
        });
    })
    .await;
    let token = admin_token(&fixture).await;
    let session = initialize(&fixture, "alice", "one").await;
    let (status, result) = fixture
        .invoke("alice", "one", "inspect", "internal", "managed-rate-seed")
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");

    let rest_done = tokio::sync::Notify::new();
    let rest = async {
        let (status, response) = fixture
            .invoke("alice", "one", "update", "internal", "managed-rate-rest")
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        rest_done.notify_one();
    };
    let scoped = async {
        let limit = queued(&fixture, 1).await;
        assert_eq!(limit["countedRequests"], 1);
        let response = read(&fixture, "alice", "one", &session, 2).await;
        assert_eq!(mcp::structured(&response)["decision"], "allow");
    };
    let edits = async {
        let initial = queued(&fixture, 2).await;
        assert_eq!(initial["requests"], 1);
        let (status, result) = fixture
            .invoke("alice", "two", "inspect", "internal", "managed-rate-other")
            .await;
        assert_eq!(status, StatusCode::OK, "{result}");
        raise(&fixture, &token, 2).await;
        rest_done.notified().await;
        let midway = queued(&fixture, 1).await;
        assert_eq!(midway["requests"], 2);
        assert_eq!(midway["countedRequests"], 2);
        assert_eq!(midway["maxWaitSeconds"], 50);
        assert_eq!(upstream_calls(&fixture).len(), 3);
        raise(&fixture, &token, 3).await;
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(Box::pin(rest), Box::pin(scoped), Box::pin(edits));
        let limit = queued(&fixture, 0).await;
        assert_eq!(limit["requests"], 3);
        assert_eq!(limit["countedRequests"], 3);
    })
    .await
    .expect("both rate edits must wake the queue before the original window expires");
    assert_eq!(
        upstream_calls(&fixture),
        [
            ("/one".into(), "read_item".into()),
            ("/two".into(), "read_item".into()),
            ("/one".into(), "update_item".into()),
            ("/one".into(), "read_item".into()),
        ]
    );
}

async fn set_inspect(fixture: &Fixture, token: &str, status: &str) {
    let current = management(fixture, token, Method::GET, "", None).await;
    let mut body = versions(&current);
    body["status"] = json!(status);
    body["confirm"] = json!(true);
    management(
        fixture,
        token,
        Method::POST,
        "/actions/inspect/status",
        Some(body),
    )
    .await;
}

#[tokio::test]
async fn disabled_actions_take_normal_admission_and_discovery_sees_an_enable_after_waiting() {
    let fixture = fixture_http().await;
    let token = admin_token(&fixture).await;
    let session = initialize(&fixture, "alice", "one").await;
    set_inspect(&fixture, &token, "disabled").await;
    let state = fixture.broker.state();
    let disabled = state.current();
    // The MCP adapter rejects the disabled action's unavailable accepted
    // definition. A completely unknown action has no broker descriptor.
    for (action, expected) in [
        ("inspect", StatusCode::BAD_REQUEST),
        ("unknown_action", StatusCode::FORBIDDEN),
    ] {
        let (status, response) = fixture
            .invoke("alice", "one", action, "internal", action)
            .await;
        assert_eq!(status, expected, "{response}");
    }
    let limit = queued(&fixture, 0).await;
    assert_eq!(limit["countedRequests"], 2);
    let barrier = Arc::new(crate::state::McpAdmissionBarrier {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.mcp_discovery_barrier.lock().unwrap() = Some(barrier.clone());
    let listing = rpc(
        &fixture,
        "alice",
        "one",
        &session,
        2,
        "tools/list",
        json!({}),
    );
    let change = async {
        barrier.reached.notified().await;
        set_inspect(&fixture, &token, "enabled").await;
        barrier.release.add_permits(1);
    };
    let (response, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(Box::pin(listing), Box::pin(change))
    })
    .await
    .unwrap();
    assert!(
        response["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "read_item")
    );
    assert!(upstream_calls(&fixture).is_empty());
    // A call which had already selected an unavailable action cannot bind to
    // the newly enabled one, even though discovery can now advertise it.
    let selected = crate::admission::after_wait(&state, disabled.clone(), Some(("one", "inspect")));
    assert!(Arc::ptr_eq(&selected, &disabled));
    let retained = crate::admission::after_wait(&state, disabled, Some(("one", "update")));
    assert!(Arc::ptr_eq(&retained, &state.current()));
}

struct Release(Arc<crate::state::McpBlockingBarrier>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[tokio::test]
async fn mcp_service_detail_selects_the_runtime_published_after_the_host_rebind() {
    let fixture = fixture_http_with(|config| config.mcp.protocol_timeout_ms = 20_000).await;
    let token = admin_token(&fixture).await;
    let session = initialize(&fixture, "alice", "one").await;
    let current = management(&fixture, &token, Method::GET, "", None).await;
    let mut body = versions(&current);
    body["definition"] = current["service"]["definition"].clone();
    body["definition"]["displayName"] = json!("New service label");
    body["definition"]["invocationLimit"] = json!({"requests":17,"windowSeconds":20});
    let state = fixture.broker.state();
    let barrier = Arc::new(crate::state::McpBlockingBarrier::default());
    let _release = Release(barrier.clone());
    *state.mcp_preprotocol_barrier.lock().unwrap() =
        Some((crate::mcp::PreProtocolPhase::Discovery, barrier.clone()));

    // Hold between the host's after_wait and core's discovery selection.
    // The live observer must use the catalog that supplied this label.
    let pending = rpc(
        &fixture,
        "alice",
        "one",
        &session,
        2,
        "tools/call",
        json!({
            "name":"services_describe","arguments":{"service":"one"}
        }),
    );
    let publish = async {
        barrier.reached.notified().await;
        management(&fixture, &token, Method::PATCH, "", Some(body)).await;
        barrier.release();
    };
    let (response, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(Box::pin(pending), Box::pin(publish))
    })
    .await
    .unwrap();
    let detail = mcp::structured(&response);
    assert_eq!(detail["displayName"], "New service label");
    assert_eq!(detail["limits"]["invocations"]["requests"], 17);
    assert_eq!(detail["limits"]["invocations"]["windowSeconds"], 20);
    assert_eq!(detail["limits"]["invocations"]["countedRequests"], 0);
    assert!(upstream_calls(&fixture).is_empty());
}

#[tokio::test]
async fn mcp_prepared_helper_checks_policy_after_the_identity_wait() {
    let fixture = fixture_http_with(|config| config.mcp.protocol_timeout_ms = 20_000).await;
    let session = initialize(&fixture, "alice", "one").await;
    let barrier = Arc::new(crate::state::McpBlockingBarrier::default());
    let _release = Release(barrier.clone());
    *fixture
        .broker
        .state()
        .mcp_preprotocol_barrier
        .lock()
        .unwrap() = Some((crate::mcp::PreProtocolPhase::Discovery, barrier.clone()));
    let pending = fixture.app.clone().oneshot(wire(
        &fixture,
        "alice",
        "one",
        Some(&session),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
            "name":"services_describe","arguments":{"service":"one"}
        }}),
    ));
    // The admitted proof is still valid, but this fixture now has a
    // confirmed-invalid policy. It must not reveal a prepared descriptor.
    let invalidate = async {
        barrier.reached.notified().await;
        fixture.broker.runtime().block_policy_for_test();
        barrier.release();
    };
    let (response, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(Box::pin(pending), Box::pin(invalidate))
    })
    .await
    .unwrap();
    let response = response.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["retry-after"], "1");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response_json(response).await,
        json!({"error":"Managed policy confirmation is unavailable"})
    );
    assert!(upstream_calls(&fixture).is_empty());
}
