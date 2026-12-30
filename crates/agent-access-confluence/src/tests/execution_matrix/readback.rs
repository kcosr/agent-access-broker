//! Drive the HTTP backend through an accepted draft write and its readback.
use super::*;

fn document(id: &str, status: &str) -> Value {
    let mut value = json!({
        "id":id, "status":status, "spaceId":"98765", "title":"Document",
        "version":{"number":1}, "body":{"storage":{"representation":"storage","value":BODY}}
    });
    if id == "400" {
        value["parentId"] = json!("200");
        value["parentType"] = json!("page");
    } else if id == "200" {
        value["parentId"] = Value::Null;
        value["parentType"] = Value::Null;
    }
    value
}

fn response(value: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(value)
}

fn attachment(owner_id: &str, id: &str, status: &str) -> Value {
    let parent = if owner_id == "400" {
        "pageId"
    } else {
        "blogPostId"
    };
    json!({"id":id,parent:owner_id,"status":status,"title":"file.txt","fileSize":1,"mediaType":"text/plain"})
}

fn param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

async fn run(
    action: &str,
    expected_reads: usize,
    readback: impl Fn(&Url) -> ResponseTemplate + Send + Sync + 'static,
) -> Result<ProviderResult, ProviderError> {
    let server = MockServer::start().await;
    reject_retired_reads(&server).await;
    let (resource, id) = if action.starts_with("page.") {
        ("/wiki/api/v2/pages/400", "400")
    } else {
        ("/wiki/api/v2/blogposts/800", "800")
    };
    let collection = format!("{resource}/attachments");
    let written = AtomicBool::new(false);
    Mock::given(wiremock::matchers::any())
        .respond_with(
            move |req: &wiremock::Request| match (req.method.as_str(), req.url.path()) {
                ("GET", _) if written.load(Ordering::SeqCst) => readback(&req.url),
                ("GET", "/wiki/api/v2/spaces/98765") => response(json!({
                    "id":"98765","key":"ENG","status":"current","homepageId":"200"
                })),
                ("GET", "/wiki/api/v2/pages/200") => response(document("200", "current")),
                ("GET", path)
                    if path == resource
                        && param(&req.url, "get-draft").as_deref() == Some("true") =>
                {
                    response(document(id, "draft"))
                }
                ("GET", path) if path == collection && param(&req.url, "status").is_none() => {
                    response(json!({"results":[attachment(id,"9000","draft")]}))
                }
                ("PUT", path) if path == resource => {
                    written.store(true, Ordering::SeqCst);
                    response(document(id, "current"))
                }
                ("DELETE", path)
                    if path == resource && param(&req.url, "draft").as_deref() == Some("true") =>
                {
                    written.store(true, Ordering::SeqCst);
                    ResponseTemplate::new(204)
                }
                _ => ResponseTemplate::new(400),
            },
        )
        .mount(&server)
        .await;
    let provider = ConfluenceProvider::with_backend_and_signing_key(
        confluence_config(),
        ProviderLimits::default(),
        Arc::new(http_confluence_backend_for_server(&server)),
        test_signing_key(97),
    );
    let outcome = provider
        .invoke_fixture(invocation(action, inputs(&provider, action)))
        .await;
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .all(|req| req.url.path().starts_with("/wiki/api/v2/"))
    );
    let write = requests
        .iter()
        .position(|req| req.method != "GET")
        .unwrap_or_else(|| panic!("{action}: {outcome:?}"));
    let checks = &requests[write + 1..];
    assert_eq!(checks.len(), expected_reads, "{action}: {outcome:?}");
    assert!(checks.iter().all(|req| req.method == "GET"));
    assert_eq!(
        requests[write].method,
        if action.ends_with(".publish") {
            "PUT"
        } else {
            "DELETE"
        }
    );
    outcome
}

fn assert_unverified(error: ProviderError, stage: &str, locators: Value) {
    let receipt = error.result.as_deref().unwrap();
    assert_eq!(receipt["mutationStatus"], "applied_unverified");
    assert_eq!(receipt["retrySafe"], false);
    assert_eq!(receipt["verificationStage"], stage);
    assert_eq!(receipt["safeLocators"], locators);
}

#[tokio::test]
async fn published_attachments_are_verified_on_the_second_current_page() {
    const STAGE: &str = "post_publish_attachment_readback";
    for (action, collection, id, locators) in [
        (
            "page.draft.publish",
            "/wiki/api/v2/pages/400/attachments",
            "400",
            json!({"pageId":"400"}),
        ),
        (
            "blog.draft.publish",
            "/wiki/api/v2/blogposts/800/attachments",
            "800",
            json!({"blogId":"800"}),
        ),
    ] {
        let next = format!("{collection}?status=current&cursor=second");
        for (reply, expected_error) in [
            (
                response(json!({"results":[attachment(id,"9000","current")]})),
                None,
            ),
            (
                response(json!({"results":[], "_links":{"next":next}})),
                Some(ReasonCode::UpstreamProtocolFailed),
            ),
            (
                ResponseTemplate::new(429),
                Some(ReasonCode::MutationVerificationFailed),
            ),
            (
                response(json!({"results":[]})),
                Some(ReasonCode::UpstreamProtocolFailed),
            ),
            (
                response(json!({"results":[attachment(id,"9000","archived")]})),
                Some(ReasonCode::UpstreamProtocolFailed),
            ),
        ] {
            let first = response(
                json!({"results":[attachment(id,"9001","current")], "_links":{"next":next}}),
            );
            let outcome = run(action, 2, move |url| {
                if url.path() != collection || param(url, "status").as_deref() != Some("current") {
                    return ResponseTemplate::new(400);
                }
                match param(url, "cursor").as_deref() {
                    None => first.clone(),
                    Some("second") => reply.clone(),
                    _ => ResponseTemplate::new(400),
                }
            })
            .await;
            match expected_error {
                None => assert_eq!(
                    outcome.unwrap().result["publishedAttachmentIds"],
                    json!(["9000"])
                ),
                Some(ReasonCode::MutationVerificationFailed) => assert_unverified_after_throttling(
                    &outcome.unwrap_err(),
                    STAGE,
                    locators.clone(),
                ),
                Some(reason) => {
                    let error = outcome.unwrap_err();
                    assert_eq!(error.reason_code(), reason);
                    assert_unverified(error, STAGE, locators.clone());
                }
            }
        }
    }
}

#[tokio::test]
async fn discard_requires_distinct_draft_and_current_not_found_responses() {
    for (draft, current) in [(404, 404), (404, 410), (404, 403), (403, 404)] {
        let outcome = run(
            "page.draft.discard",
            if draft == 404 { 2 } else { 1 },
            move |url| {
                if url.path() != "/wiki/api/v2/pages/400" {
                    return ResponseTemplate::new(400);
                }
                let status = match (
                    param(url, "get-draft").as_deref(),
                    param(url, "status").as_deref(),
                ) {
                    (Some("true"), None) => draft,
                    (None, Some("current")) => current,
                    _ => 400,
                };
                ResponseTemplate::new(status)
            },
        )
        .await;
        if draft == 404 && current == 404 {
            assert_eq!(outcome.unwrap().result["discarded"], true);
        } else {
            let error = outcome.unwrap_err();
            assert_eq!(
                error.reason_code(),
                if draft == 403 || current == 403 {
                    ReasonCode::UpstreamForbidden
                } else {
                    ReasonCode::UpstreamFailed
                }
            );
            assert_unverified(error, "post_discard_readback", json!({"pageId":"400"}));
        }
    }
}
