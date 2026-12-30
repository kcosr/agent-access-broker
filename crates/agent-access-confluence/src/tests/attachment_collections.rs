//! Wire-level checks for the common attachment collection reader.
use super::*;
use agent_access_provider::test_support::{TestHost, bearer_credential};

const PAGE: &str = "/wiki/api/v2/pages/123456/attachments";
const BLOG: &str = "/wiki/api/v2/blogposts/123456/attachments";

fn attachment(owner: &str) -> Value {
    json!({
        "id": "att123",
        "title": "notes.txt",
        owner: "123456",
        "status": "current",
        "mediaType": "text/plain",
        "fileSize": 4
    })
}

#[test]
fn ownership_is_explicit_and_exclusive_for_each_content_type() {
    for (owner, required, other) in [
        (AttachmentOwner::Page("123456"), "pageId", "blogPostId"),
        (AttachmentOwner::Blog("123456"), "blogPostId", "pageId"),
    ] {
        for status in [
            ConfluenceContentStatus::Current,
            ConfluenceContentStatus::Draft,
        ] {
            let parse = |item: Value| {
                attachment_page_from_value(&json!({"results": [item]}), owner, status, 1)
            };
            parse(attachment(required)).unwrap();
            assert!(parse(attachment(other)).is_err());
            for (key, value) in [
                (required, Value::Null),
                (required, json!("654321")),
                (required, json!(123456)),
                (other, json!("123456")),
                ("customContentId", json!("123456")),
                ("container", json!({"id":"123456"})),
            ] {
                let mut invalid = attachment(required);
                invalid[key] = value;
                assert!(parse(invalid).is_err(), "{key}");
            }
        }
    }
}

#[tokio::test]
async fn download_requires_current_attachment_on_the_authorized_page_before_streaming() {
    let server = MockServer::start().await;
    let provider = ConfluenceProvider::with_backend(
        confluence_config(),
        ProviderLimits::default(),
        Arc::new(http_confluence_backend_for_server(&server)),
    );
    for (owner, status) in [
        ("blogPostId", json!("current")),
        ("pageId", json!("archived")),
        ("pageId", json!("trashed")),
        ("pageId", json!("draft")),
        ("pageId", Value::Null),
    ] {
        server.reset().await;
        reject_retired_reads(&server).await;
        mount_attachment_location(&server).await;
        let mut item = attachment(owner);
        item["status"] = status;
        Mock::given(method("GET"))
            .and(path(PAGE))
            .and(query_param("status", "current"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [item]})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path(
            "/wiki/rest/api/content/123456/child/attachment/att123/download",
        ))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
        let failure = provider
            .invoke_fixture(invocation(
                "attachment.download",
                json!({"pageId":"123456","attachmentId":"att123"}),
            ))
            .await
            .unwrap_err();
        assert_eq!(failure.reason_code(), ReasonCode::UpstreamProtocolFailed);
        server.verify().await;
    }
}

#[tokio::test]
async fn draft_attachments_are_unfiltered_on_pages_and_blogs() {
    let server = MockServer::start().await;
    let backend = http_confluence_backend_for_server(&server);
    let access = AtlassianCredential::from_static(credential());
    for (route, field) in [(PAGE, "pageId"), (BLOG, "blogPostId")] {
        let mut item = attachment(field);
        item["status"] = json!("draft");
        Mock::given(method("GET"))
            .and(path(route))
            .and(query_param_is_missing("status"))
            .and(query_param("limit", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [item]})))
            .expect(1)
            .mount(&server)
            .await;
        let page = if route == PAGE {
            backend
                .page_draft_attachments_page("123456", 1, None, &access)
                .await
        } else {
            backend
                .blog_draft_attachments_page("123456", 1, None, &access)
                .await
        }
        .unwrap();
        assert_eq!(page.value.attachments[0].id, "att123");
    }
}

#[tokio::test]
async fn page_size_is_capped_before_issuing_and_opening_the_continuation() {
    let server = MockServer::start().await;
    reject_retired_reads(&server).await;
    mount_attachment_location(&server).await;
    let mut config = confluence_config();
    config.search.max_results = 500;
    let provider = ConfluenceProvider::with_backend(
        config,
        ProviderLimits::default(),
        Arc::new(http_confluence_backend_for_server(&server)),
    );
    Mock::given(method("GET"))
        .and(path(PAGE))
        .and(query_param_is_missing("cursor"))
        .and(query_param("limit", "250"))
        .and(query_param("status", "current"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "Link",
                    format!("<{PAGE}?cursor=next&limit=250&status=current>; rel=\"next\""),
                )
                .set_body_json(json!({"results": []})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(PAGE))
        .and(query_param("cursor", "next"))
        .and(query_param("limit", "250"))
        .and(query_param("status", "current"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"results":[attachment("pageId")]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let first = provider
        .invoke_fixture(invocation(
            "attachment.list",
            json!({"pageId":"123456","maxResults":500}),
        ))
        .await
        .unwrap();
    let token = first.result["nextPageToken"].as_str().unwrap();
    let second = provider
        .invoke_fixture(invocation(
            "attachment.list",
            json!({"pageId":"123456","maxResults":250,"nextPageToken":token}),
        ))
        .await
        .unwrap();
    assert_eq!(second.result["attachments"][0]["attachmentId"], "att123");
    assert_eq!(second.result["hasMore"], false);
}

#[tokio::test]
async fn blog_membership_follows_gateway_site_links_and_rebuilds_the_query() {
    let server = MockServer::start().await;
    reject_retired_reads(&server).await;
    let mut config = confluence_config();
    let gateway = format!("/ex/confluence/{}", config.cloud_id.as_ref().unwrap());
    config.allowed_upstream_hosts = vec![format!("{}{gateway}/wiki/api/v2/**", server.uri())];
    let backend = HttpConfluenceBackend::new_with_api_base(
        config,
        ProviderLimits::default(),
        Url::parse(&format!("{}/wiki/rest/api/", server.uri())).unwrap(),
    )
    .with_gateway_origin(&server.uri(), &TestHost::default())
    .unwrap();
    let access = AtlassianCredential::from_static(bearer_credential("fixture-token"));
    let route = format!("{gateway}{BLOG}");
    Mock::given(method("GET"))
        .and(path(route.as_str()))
        .and(query_param_is_missing("cursor"))
        .and(query_param("status", "current"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "Link",
                    format!("<{BLOG}?cursor=second%2B%3D&limit=25&status=current>; rel=\"next\""),
                )
                .set_body_json(json!({"results": []})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(route.as_str()))
        .and(query_param("limit", "200"))
        .and(query_param("status", "current"))
        .and(query_param("cursor", "second+="))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"results":[attachment("blogPostId")]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let result = backend.blog_attachments("123456", &access).await.unwrap();
    assert_eq!(result.value[0].id, "att123");
}

#[tokio::test]
async fn invalid_next_links_cannot_terminate_or_redirect_a_membership_scan() {
    let server = MockServer::start().await;
    let backend = http_confluence_backend_for_server(&server);
    let access = AtlassianCredential::from_static(credential());
    for next in [
        json!(123),
        json!(format!("{PAGE}?cursor=conflict")),
        json!(format!("{PAGE}?cursor=next&start=2")),
        json!(format!("/ex/confluence/another-cloud{PAGE}?cursor=next")),
        json!(format!("{BLOG}?cursor=next")),
    ] {
        server.reset().await;
        Mock::given(method("GET"))
            .and(path(PAGE))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Link", format!("<{PAGE}?cursor=next>; rel=\"next\""))
                    .set_body_json(
                        json!({"results":[attachment("pageId")], "_links":{"next":next}}),
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;
        let error = backend
            .page_attachments("123456", &access)
            .await
            .unwrap_err();
        assert!(matches!(error, ConfluenceBackendError::Protocol(_)));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn published_membership_scan_detects_longer_cursor_cycles() {
    let server = MockServer::start().await;
    let backend = http_confluence_backend_for_server(&server);
    for (cursor, next) in [(None, "a"), (Some("a"), "b"), (Some("b"), "a")] {
        let mock = Mock::given(method("GET")).and(path(BLOG));
        let mock = match cursor {
            Some(cursor) => mock.and(query_param("cursor", cursor)),
            None => mock.and(query_param_is_missing("cursor")),
        };
        mock.respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [], "_links":{"next":format!("{BLOG}?cursor={next}")}
        })))
        .expect(1)
        .mount(&server)
        .await;
    }
    let error = backend
        .blog_attachments("123456", &AtlassianCredential::from_static(credential()))
        .await
        .unwrap_err();
    assert!(
        matches!(error, ConfluenceBackendError::Protocol(message) if message.contains("repeated"))
    );
}
