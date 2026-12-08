use super::*;
use agent_access_provider::test_support::{basic_credential, bearer_credential};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn fixture(api: &MockServer, limits: ProviderLimits) -> HttpJiraBackend {
    let config = serde_json::from_value(json!({
        "tenant_host": "example.atlassian.net",
        "allowed_upstream_hosts": [format!("{}/**", api.uri())]
    }))
    .unwrap();
    HttpJiraBackend::new_with_api_base(
        config,
        limits,
        Url::parse(&format!("{}/rest/api/3/", api.uri())).unwrap(),
    )
}

fn basic() -> AtlassianCredential {
    AtlassianCredential::from_static(basic_credential("service@example.com", "token"))
}

#[tokio::test]
async fn watchers_use_selected_route_and_send_only_documented_arguments() {
    let api = MockServer::start().await;
    let mut backend = fixture(&api, ProviderLimits::default());
    backend.routes.gateway_mut().unwrap().api_base =
        Url::parse(&format!("{}/ex/jira/site/rest/api/3/", api.uri())).unwrap();
    let account = "acct:a-2";
    let query = "Alex + Smith & Co";
    for (prefix, auth, credential) in [
        (
            "/rest/api/3",
            "Basic c2VydmljZUBleGFtcGxlLmNvbTp0b2tlbg==",
            basic(),
        ),
        (
            "/ex/jira/site/rest/api/3",
            "Bearer selected",
            AtlassianCredential::from_static(bearer_credential("selected")),
        ),
    ] {
        let roster = format!("{prefix}/issue/10001/watchers");
        Mock::given(method("GET"))
            .and(path(format!("{prefix}/user/viewissue/search")))
            .and(header("authorization", auth))
            .and(query_param("query", query))
            .and(query_param("issueKey", "PROJ-1"))
            .and(query_param("startAt", "100"))
            .and(query_param("maxResults", "30"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .expect(1)
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path(&roster))
            .and(header("authorization", auth))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"watchCount":3})))
            .expect(1)
            .mount(&api)
            .await;
        Mock::given(method("POST"))
            .and(path(&roster))
            .and(header("authorization", auth))
            .and(body_json(json!(account)))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&api)
            .await;
        Mock::given(method("DELETE"))
            .and(path(&roster))
            .and(header("authorization", auth))
            .and(query_param("accountId", account))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&api)
            .await;
        backend
            .watcher_candidates("PROJ-1", query, 100, 30, &credential)
            .await
            .unwrap();
        backend.issue_watchers("10001", &credential).await.unwrap();
        backend
            .change_watcher("10001", account, true, &credential)
            .await
            .unwrap();
        backend
            .change_watcher("10001", account, false, &credential)
            .await
            .unwrap();
    }
    let requests = api.received_requests().await.unwrap();
    assert_eq!(requests.len(), 8);
    for [search, list, add, remove] in requests.as_chunks::<4>().0 {
        assert_eq!(search.url.query_pairs().count(), 4);
        assert!(list.url.query().is_none());
        assert!(add.url.query().is_none());
        assert_eq!(remove.url.query_pairs().count(), 1);
        for request in [search, list, remove] {
            assert!(request.body.is_empty());
        }
    }
}

#[tokio::test]
async fn watcher_wire_preserves_ambiguous_acknowledgements_and_definite_refusals() {
    let api = MockServer::start().await;
    let backend = fixture(
        &api,
        ProviderLimits::default().with_max_upstream_response_bytes(64),
    );
    for (status, expected) in [
        (
            200,
            JiraBackendError::AcceptedUnreadable(Box::new(JiraBackendError::Protocol(
                "Jira watcher write requires an empty 204 acknowledgement".into(),
            ))),
        ),
        (400, JiraBackendError::HttpStatus(400)),
        (403, JiraBackendError::Forbidden),
        (404, JiraBackendError::NotFound),
        (302, JiraBackendError::Redirected),
        (503, JiraBackendError::HttpStatus(503)),
    ] {
        api.reset().await;
        Mock::given(method("DELETE"))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(json!({"private":"sentinel"})),
            )
            .expect(1)
            .mount(&api)
            .await;
        assert_eq!(
            backend
                .change_watcher("10001", "a-1", false, &basic())
                .await
                .unwrap_err(),
            expected
        );
    }
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(100)))
        .expect(1)
        .mount(&api)
        .await;
    assert_eq!(
        backend.issue_watchers("10001", &basic()).await.unwrap_err(),
        JiraBackendError::ResponseTooLarge
    );
}

#[tokio::test]
async fn a_204_with_an_observable_nonzero_length_is_unverified() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let write = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        stream
            .write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
            )
            .await
            .unwrap();
    });
    let upstream = reqwest::Client::new()
        .post(format!("http://{addr}"))
        .send()
        .await
        .unwrap();
    assert!(matches!(
        verify_change_response(upstream, 128).await,
        Err(JiraBackendError::AcceptedUnreadable(_))
    ));
    write.await.unwrap();
}
