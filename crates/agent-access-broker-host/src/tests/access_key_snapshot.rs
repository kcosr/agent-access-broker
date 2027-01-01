//! Exercise authentication, the production route, and the publication boundary.
use super::*;

fn snapshot_request(headers: &[(&str, &str)], body: impl Into<Body>) -> Request<Body> {
    let mut request = resolve_request("snapshot-request", headers, body);
    *request.uri_mut() = crate::handlers::access_keys::SNAPSHOT_PATH.parse().unwrap();
    request
}

fn scope(types: &[&str]) -> String {
    json!({"version":1,"scope":{"types":types,"origins":["portal","administrator"]}}).to_string()
}

async fn exporting_resolver() -> Resolver {
    resolver_configured(test_limits(), |config| {
        // Candidate reload validates the unrelated fake service's credential.
        let service = temp_path("snapshot-fixture-service");
        std::fs::write(&service, "synthetic-upstream-token").unwrap();
        config
            .credentials
            .service
            .get_mut("fake")
            .unwrap()
            .token_ref = Some(format!("file:{}", service.display()));
        config
            .access_key_types
            .insert("batch".into(), config.access_key_types["inference"].clone());
        config
            .identity
            .trusted_callers
            .get_mut("other")
            .unwrap()
            .access_key_snapshot_types = vec!["inference".into(), "batch".into()];
    })
    .await
}

#[tokio::test]
async fn export_scope_is_explicit_and_point_generation_covers_all_outcomes() {
    let resolver = exporting_resolver().await;
    let caller = [(CALLER_HEADER, OTHER_CALLER)];
    let (status, bytes) = resolver
        .send(snapshot_request(
            &caller,
            include_str!("../../../../tests/fixtures/access-key-snapshots/request.json"),
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let empty: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(empty["coveredTypes"], json!(["batch"]));
    assert_eq!(empty["complete"], true);
    assert_eq!(empty["entryCount"], 0);
    assert_eq!(empty["entries"], json!([]));

    let (status, bytes) = resolver
        .send(snapshot_request(&caller, scope(&["preview", "inference"])))
        .await;
    assert_eq!(status, StatusCode::OK);
    let export: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(export["scope"]["types"], json!(["inference", "preview"]));
    assert_eq!(export["coveredTypes"], json!(["inference"]));
    assert_eq!(export["entryCount"], 2);
    assert_eq!(
        export["generation"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap(),
        empty["generation"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            + 1
    );
    assert_eq!(empty["streamId"], export["streamId"]);
    for row in export["entries"].as_array().unwrap() {
        assert_eq!(row["answer"]["types"][0]["name"], "inference");
    }
    assert!(
        !String::from_utf8(bytes)
            .unwrap()
            .contains(&resolver.alice.key)
    );
    assert!(
        resolver
            .store
            .access_key(&resolver.alice.record.key_id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at
            .is_none()
    );
    resolver
        .store
        .revoke_access_key(&resolver.robot.record.key_id, None, "admin")
        .await
        .unwrap();
    for (key, active) in [
        (&resolver.alice.key[..], true),
        (&resolver.robot.key[..], false),
        (UNKNOWN_TOKEN, false),
    ] {
        let response = resolver
            .fixture
            .app
            .clone()
            .oneshot(resolve_request(
                "ordered",
                &[(CALLER_HEADER, RESOLVER), ("Resolution-Ordering", "1")],
                json!({"key":key}).to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["Resolution-Stream"],
            export["streamId"].as_str().unwrap()
        );
        assert_eq!(
            response.headers()["Resolution-Generation"],
            export["generation"].as_str().unwrap()
        );
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["active"],
            active
        );
    }
    assert_eq!(
        resolver
            .send(snapshot_request(&caller, scope(&["preview"])))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        resolver
            .send(resolve_request(
                "export-only",
                &caller,
                json!({"key":UNKNOWN_TOKEN}).to_string()
            ))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        resolver
            .send(snapshot_request(
                &[(CALLER_HEADER, RESOLVER)],
                scope(&["inference"])
            ))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn snapshot_admission_rejects_ungranted_callers_before_body_and_bounds_successful_exports() {
    let resolver = exporting_resolver().await;
    for (headers, status) in [
        (vec![], StatusCode::UNAUTHORIZED),
        (vec![(CALLER_HEADER, RESOLVER)], StatusCode::FORBIDDEN),
    ] {
        let unread = Body::from_stream(futures_util::stream::poll_fn(
            |_| -> std::task::Poll<Option<Result<Bytes, std::io::Error>>> {
                panic!("unauthorized body read")
            },
        ));
        assert_eq!(
            resolver.send(snapshot_request(&headers, unread)).await.0,
            status
        );
    }
    let caller = [(CALLER_HEADER, OTHER_CALLER)];
    let max = resolver
        .fixture
        .state
        .current()
        .runtime
        .limits()
        .access_key_snapshots
        .per_caller_per_minute;
    for _ in 0..max {
        assert_eq!(
            resolver
                .send(snapshot_request(&caller, scope(&["batch"])))
                .await
                .0,
            StatusCode::OK
        );
    }
    assert_eq!(
        resolver
            .send(snapshot_request(&caller, scope(&["batch"])))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        resolver
            .resolve("independent-point", &resolver.alice.key)
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn ordered_lookup_rejects_invalid_negotiation_and_unordered_shape_is_unchanged() {
    let resolver = resolver().await;
    let point = json!({"key":UNKNOWN_TOKEN}).to_string();
    for extra in [
        vec![("resolution-ordering", "")],
        vec![("resolution-ordering", "2")],
        vec![("resolution-ordering", "1,1")],
        vec![("resolution-ordering", "1"), ("resolution-ordering", "1")],
        vec![("connection", "close, RESOLUTION-ordering")],
        vec![("trailer", "Resolution-Ordering")],
    ] {
        let headers = [&[(CALLER_HEADER, RESOLVER)][..], extra.as_slice()].concat();
        assert_eq!(
            resolver
                .send(resolve_request("invalid-ordering", &headers, point.clone()))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        resolver
            .send(resolve_request(
                "identity-ordered",
                &[(CALLER_HEADER, RESOLVER), ("resolution-ordering", "1")],
                r#"{"identityTokenFingerprint":"invalid"}"#
            ))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let response = resolver
        .fixture
        .app
        .clone()
        .oneshot(resolve_request(
            "ordinary",
            &[(CALLER_HEADER, RESOLVER)],
            point,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key("resolution-stream"));
    assert!(!response.headers().contains_key("resolution-generation"));
}

fn delayed_body() -> (
    Body,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<String>,
) {
    let (started, reading) = tokio::sync::oneshot::channel();
    let (send, receive) = tokio::sync::oneshot::channel::<String>();
    let body = Body::from_stream(futures_util::stream::once(async move {
        started.send(()).unwrap();
        Ok::<_, std::io::Error>(Bytes::from(receive.await.unwrap()))
    }));
    (body, reading, send)
}

#[tokio::test]
async fn permissions_are_rechecked_after_slow_request_bodies() {
    let resolver = exporting_resolver().await;
    let app = &resolver.fixture.app;
    let (bulk_body, bulk_reading, bulk_send) = delayed_body();
    let bulk = tokio::spawn(app.clone().oneshot(snapshot_request(
        &[(CALLER_HEADER, OTHER_CALLER)],
        bulk_body,
    )));
    let (point_body, point_reading, point_send) = delayed_body();
    let point = tokio::spawn(app.clone().oneshot(resolve_request(
        "held-ordered",
        &[(CALLER_HEADER, RESOLVER), ("resolution-ordering", "1")],
        point_body,
    )));
    bulk_reading.await.unwrap();
    point_reading.await.unwrap();
    let mut config = resolver.fixture.state.current().runtime.config().clone();
    config
        .identity
        .trusted_callers
        .get_mut("other")
        .unwrap()
        .access_key_snapshot_types
        .retain(|name| name == "batch");
    config
        .identity
        .trusted_callers
        .get_mut("proxy")
        .unwrap()
        .allow_access_key_resolution = false;
    let running = resolver.fixture._broker.running();
    running
        .rewrite_config(ConfigDoc::from_config(&config).render())
        .unwrap();
    let outcome = running.reload().await.unwrap();
    assert!(outcome.is_success(), "{outcome:?}");
    bulk_send.send(scope(&["inference"])).unwrap();
    point_send
        .send(json!({"key":resolver.alice.key}).to_string())
        .unwrap();
    assert_eq!(bulk.await.unwrap().unwrap().status(), StatusCode::FORBIDDEN);
    let denied = point.await.unwrap().unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key("resolution-generation"));
}

#[tokio::test]
async fn snapshot_scope_shape_and_resource_limits_are_enforced_without_partial_results() {
    let limits = test_limits();
    let resolver = resolver_configured(limits, |config| {
        config.limits.access_key_snapshots.per_caller_per_minute = 20;
        config.limits.access_key_snapshots.max_entries = 1;
        config
            .identity
            .trusted_callers
            .get_mut("proxy")
            .unwrap()
            .access_key_snapshot_types = vec!["inference".into()];
    })
    .await;
    let caller = [(CALLER_HEADER, RESOLVER)];
    for invalid in [
        scope(&[]),
        scope(&["inference", "inference"]),
        scope(&["*"]),
        scope(&["inference"]).replace("administrator", "application"),
        scope(&["inference"]).replace(r#""version":1"#, r#""version":2"#),
        r#"[1,{"types":["inference"],"origins":["portal","administrator"]}]"#.into(),
        r#"{"version":1,"scope":[["inference"],["portal","administrator"]]}"#.into(),
    ] {
        assert_eq!(
            resolver.send(snapshot_request(&caller, invalid)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let (status, bytes) = resolver
        .send(snapshot_request(&caller, scope(&["inference"])))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let failure: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(failure["reasonCode"], "snapshot_capacity_exceeded");
    assert!(failure.get("entries").is_none());
}

#[tokio::test]
async fn snapshot_deadline_is_unavailable_while_waiting_for_publication() {
    let resolver = resolver_configured(test_limits(), |config| {
        config.limits.access_key_snapshots.timeout_ms = 25;
        config
            .identity
            .trusted_callers
            .get_mut("proxy")
            .unwrap()
            .access_key_snapshot_types = vec!["inference".into()];
    })
    .await;
    let publication = resolver
        .fixture
        .state
        .caller_security_publication
        .write()
        .await;
    let (status, bytes) = resolver
        .send(snapshot_request(
            &[(CALLER_HEADER, RESOLVER)],
            scope(&["inference"]),
        ))
        .await;
    drop(publication);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let failure: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(failure["reasonCode"], "snapshot_timeout");
    assert!(failure.get("entries").is_none());
}
