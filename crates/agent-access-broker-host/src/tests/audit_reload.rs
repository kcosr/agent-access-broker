//! A writer can outlive both the generation that opened it and a subsequent
//! generation that used a different path.
use super::*;
use tokio::sync::oneshot;

#[tokio::test]
async fn rejected_reload_preserves_earlier_writer_for_in_flight_request() {
    let config = temp_path("broker.toml");
    let first = temp_path("first.jsonl");
    let second = temp_path("second.jsonl");
    let token = temp_path("token");
    let spool = temp_path("spool");
    std::fs::write(&token, "service-token").unwrap();
    write_reload_config(&config, "TEST", &first, &token, &spool, 1024);
    let broker = reload_test_broker(config.clone(), None).await.unwrap();

    // The handler takes its snapshot before polling the request body.
    let (started, reading) = oneshot::channel();
    let (send, receive) = oneshot::channel();
    let body = Body::from_stream(stream::once(async move {
        started.send(()).unwrap();
        receive.await.unwrap();
        Ok::<_, std::io::Error>(Bytes::from_static(
            br#"{"inputs":{"project":"TEST","message":"after reload"}}"#,
        ))
    }));
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/invoke/fake/echo")
        .extension(ConnectInfo(
            "127.0.0.1:43200".parse::<SocketAddr>().unwrap(),
        ))
        .header(REQUEST_ID_HEADER, "pinned-to-first")
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap();
    let response = tokio::spawn(broker.app().oneshot(request));
    tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .unwrap()
        .unwrap();
    write_reload_config(&config, "NEXT", &second, &token, &spool, 1024);
    let published = broker.running().reload().await.unwrap();
    assert!(published.is_success(), "{published:?}");

    // An unavailable service credential fails readiness after construction
    // has already found the original writer through the shared registry.
    write_reload_config(&config, "BACK", &first, &temp_path("missing"), &spool, 1024);
    let rejected = broker.running().reload().await.unwrap();
    assert_eq!(rejected.reason_code(), Some("config_admission_failed"));
    assert!(
        rejected
            .message()
            .is_some_and(|s| s.contains("credentials.service.fake")),
        "{rejected:?}"
    );
    assert_eq!(broker.state().current().generation, 2);

    send.send(()).unwrap();
    let reply = response.await.unwrap().unwrap();
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(response_json(reply).await["result"]["project"], "TEST");
    broker.stop().await;
    let records = read_audit_records_without_reloads(&first);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["agentRequestId"], "pinned-to-first");
    assert_eq!(records[0]["configGeneration"], 1);
    assert!(read_audit_records_without_reloads(&second).is_empty());
}

#[tokio::test]
async fn returning_to_a_writer_without_its_old_snapshot_reuses_the_audit_lock() {
    let config = temp_path("broker.toml");
    let first = temp_path("first.jsonl");
    let second = temp_path("second.jsonl");
    let token = temp_path("token");
    let spool = temp_path("spool");
    std::fs::write(&token, "service-token").unwrap();
    write_reload_config(&config, "TEST", &first, &token, &spool, 1024);
    let broker = reload_test_broker(config.clone(), None).await.unwrap();
    // Keep the old sender, as an outstanding completion can do, without
    // retaining its RuntimeSnapshot or the snapshot's state lock set.
    let original = broker.runtime();
    let old_locks = Arc::downgrade(&broker.state().current().state_locks);
    write_reload_config(&config, "NEXT", &second, &token, &spool, 1024);
    let published = broker.running().reload().await.unwrap();
    assert!(published.is_success(), "{published:?}");
    tokio::time::timeout(Duration::from_secs(5), async {
        while old_locks.upgrade().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first snapshot retired");

    let conflict =
        StateLockSet::acquire_audit_for_config(original.config(), &config, &TEST_LOCK_HOLDER)
            .unwrap_err();
    assert_eq!(conflict.kind(), StateLockFailureKind::Held);
    write_reload_config(&config, "BACK", &first, &token, &spool, 1024);
    let back = broker.running().reload().await.unwrap();
    assert!(back.is_success(), "{back:?}");
    assert_eq!(broker.state().current().generation, 3);
    assert!(original.shares_audit_writer(&broker.runtime()));
    // A sender retained past a successful drain cannot extend exclusivity.
    broker.stop().await;
    let local = fake_config(first.to_str().unwrap());
    StateLockSet::acquire_audit_for_config(&local, &config, &TEST_LOCK_HOLDER).unwrap();
    drop(original);
}
