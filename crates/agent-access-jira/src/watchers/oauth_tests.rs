use super::*;
use wiremock::matchers::body_json;

#[tokio::test]
async fn watcher_add_recovers_a_delegated_401_once_for_the_whole_batch() {
    let api = MockServer::start().await;
    // The lookup and selected execution checks must also use the gateway.
    for auth in ["Bearer oauth-1", "Bearer oauth-2"] {
        for target in ["ENG-1", "10001"] {
            answer(
                &api,
                "GET",
                &format!("{GATEWAY}/issue/{target}"),
                auth,
                200,
                issue("ENG-1"),
            )
            .await;
        }
    }
    for (account, token, status) in [
        ("a-1", "Bearer oauth-1", 401),
        ("a-1", "Bearer oauth-2", 204),
        ("b-2", "Bearer oauth-2", 401),
    ] {
        Mock::given(method("POST"))
            .and(path(format!("{GATEWAY}/issue/10001/watchers")))
            .and(header("authorization", token))
            .and(body_json(json!(account)))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&api)
            .await;
    }
    let lease = Lease::new(CLOUD_ID);
    let credential = delegated_credential(lease.clone());
    let provider = provider(&api);
    let inputs = json!({"issue":"ENG-1","accountIds":["a-1","b-2","c-3"]});
    let scope = resolve(&provider, watchers::ADD, inputs.clone(), &credential)
        .await
        .unwrap();
    let invocation = delegated_invocation_builder("ENG", watchers::ADD, inputs, &credential)
        .state(scope.state().unwrap().clone())
        .build();
    let error = provider.invoke_checked(invocation).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamFailed);
    assert_eq!(lease.rejected(), ["v1", "v2"]);
    assert_eq!(lease.recoveries.load(Ordering::SeqCst), 1);
    let writes = api
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.method.as_str() == "POST")
        .map(|r| serde_json::from_slice::<String>(&r.body).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(writes, ["a-1", "a-1", "b-2"]);
}
