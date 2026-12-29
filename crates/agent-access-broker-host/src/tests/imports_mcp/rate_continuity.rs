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
