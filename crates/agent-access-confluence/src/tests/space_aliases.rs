//! Spaces whose URL alias differs from their key: Confluence Cloud lets an
//! administrator change a space's URL while the API keeps the key. Here the
//! space `ROCKET` is served under `/spaces/VECTOR`.
use super::*;

const PAGE_ID: &str = "70000000046";
const BLOG_ID: &str = "70000000100";
const SPACE_ID: &str = "98765";
const ALIASED_PAGE_LINK: &str = "/spaces/VECTOR/pages/70000000046/Deployment+Notes";
const ALIASED_BLOG_LINK: &str = "/spaces/VECTOR/blog/2026/10/01/70000000100/Release+notes";
const SITE: &str = "https://example.atlassian.net/wiki";

/// The v1 content shape returned by CQL `content/search`.
fn v1_content(kind: &str, id: &str, title: &str, link: &str, space: (&str, &str)) -> Value {
    json!({
        "id": id,
        "type": kind,
        "status": "current",
        "title": title,
        "space": { "key": space.0, "_links": { "webui": space.1 } },
        "version": { "number": 3 },
        "body": { "storage": { "value": "<p>body</p>" } },
        "_links": { "webui": link }
    })
}

fn rails_page(link: &str) -> Value {
    v1_content(
        "page",
        PAGE_ID,
        "Deployment Notes",
        link,
        ("ROCKET", "/spaces/VECTOR"),
    )
}

fn v2_page(id: &str, version: u64) -> Value {
    json!({"id":id,"type":"page","status":"current","title":"Deployment Notes",
        "spaceId":SPACE_ID,"parentId":null,"parentType":null,"version":{"number":version}})
}
fn v2_space(link: Option<&str>) -> Value {
    let mut space = json!({"id":SPACE_ID,"key":"ROCKET","status":"current","homepageId":"55555","currentActiveAlias":"VECTOR"});
    if let Some(link) = link {
        space["_links"] = json!({"webui":link});
    }
    space
}
async fn mount_page_location(server: &MockServer, id: &str) {
    let mut page = v2_page(id, 3);
    page["_links"] = json!({"webui": ALIASED_PAGE_LINK});
    mount_json(server, format!("/wiki/api/v2/pages/{id}"), page).await;
    mount_json(
        server,
        format!("/wiki/api/v2/spaces/{SPACE_ID}"),
        v2_space(Some("/spaces/VECTOR")),
    )
    .await;
}

fn alias_invocation(action: &str, inputs: Value) -> ProviderInvocation {
    let search = matches!(action, "search" | "blog.search");
    let mut resource_scopes = ResourceScopes::new();
    if !search {
        resource_scopes.insert("space".to_string(), vec!["ROCKET".to_string()]);
    }
    let builder = InvocationBuilder::new("confluence", action)
        .inputs(inputs)
        .resources(resource_scopes)
        .credential(credential())
        .lookup_credential(credential());
    if search {
        builder.search(confluence_search_preflight(["ENG", "ROCKET"]))
    } else {
        builder
    }
    .build()
}

fn alias_provider(server: &MockServer) -> ConfluenceProvider {
    let mut config = confluence_config();
    config.search.max_results = 10;
    ConfluenceProvider::with_backend(
        config,
        ProviderLimits::default(),
        Arc::new(http_confluence_backend_for_server(server)),
    )
}

fn lookup() -> AtlassianCredential {
    AtlassianCredential::from_static(credential())
}

async fn mount_json(server: &MockServer, route: String, body: Value) {
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

#[test]
fn space_url_names_take_the_reported_alias_or_the_space_link() {
    let config = confluence_config();
    let alias = |reported: Option<&str>, link: Option<&str>| {
        ConfluenceSpaceUrlNames::new("ROCKET", reported, link, &config).alias
    };
    for link in [
        "/spaces/VECTOR",
        "/spaces/VECTOR/overview",
        "/wiki/spaces/VECTOR",
        "spaces/VECTOR",
        "https://example.atlassian.net/wiki/spaces/VECTOR",
    ] {
        assert_eq!(alias(None, Some(link)).as_deref(), Some("VECTOR"), "{link}");
    }
    // A lowercase alias is well formed; it stays case-exact.
    assert_eq!(
        alias(None, Some("/spaces/vector")).as_deref(),
        Some("vector")
    );
    for link in [
        "/spaces/ROCKET",
        "/spaces/VECTOR/pages/70000000046/Title",
        "/spaces/VECTOR/home",
        "/spaces/VECTOR?x=1",
        "/spaces/VECTOR#top",
        "/spaces/~VECTOR",
        "/spaces/V%20LABS",
        "https://other.example/wiki/spaces/VECTOR",
        "https://example.atlassian.net:443/wiki/spaces/VECTOR",
        "http://example.atlassian.net/wiki/spaces/VECTOR",
        "/rest/api/space/VECTOR",
    ] {
        assert_eq!(alias(None, Some(link)), None, "{link}");
    }
    assert_eq!(alias(Some("VECTOR"), None).as_deref(), Some("VECTOR"));
    assert_eq!(
        alias(Some("VECTOR"), Some("/spaces/OTHER")).as_deref(),
        Some("VECTOR")
    );
    assert_eq!(
        alias(Some("VEC TOR"), Some("/spaces/VECTOR")).as_deref(),
        Some("VECTOR")
    );
    assert_eq!(alias(Some("ROCKET"), None), None);

    let names = ConfluenceSpaceUrlNames::new("ROCKET", Some("VECTOR"), None, &config);
    assert!(names.names("ROCKET"));
    assert!(names.names("VECTOR"));
    assert!(!names.names("vector"));
    assert!(!names.names("OTHER"));
}

#[test]
fn v2_space_parser_reads_a_well_formed_current_active_alias() {
    let space = |alias: Value| {
        space_from_value(json!({
            "id": SPACE_ID,
            "key": "ROCKET",
            "status": "current",
            "currentActiveAlias": alias,
            "_links": { "webui": "/spaces/VECTOR" }
        }))
        .unwrap()
    };
    let aliased = space(json!("VECTOR"));
    assert_eq!(aliased.key, "ROCKET");
    assert_eq!(aliased.alias.as_deref(), Some("VECTOR"));
    assert_eq!(aliased.web_url.as_deref(), Some("/spaces/VECTOR"));
    for unusable in [
        json!("ROCKET"),
        json!("VEC TOR"),
        json!(""),
        json!(null),
        json!(7),
    ] {
        assert_eq!(space(unusable.clone()).alias, None, "{unusable}");
    }
}

/// The original failure: a text search returned pages from `ROCKET`,
/// linked under `/spaces/VECTOR`, and one rejected link failed the search.
#[tokio::test]
async fn search_returns_aliased_links_and_replaces_a_foreign_one_without_failing() {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "/wiki/rest/api/content/search".to_string(),
        json!({
            "results": [
                { "content": rails_page(ALIASED_PAGE_LINK) },
                { "content": v1_content(
                    "page",
                    "70000000047",
                    "Unrelated Title",
                    "/spaces/OTHER/pages/70000000047/Unrelated+Title",
                    ("ROCKET", "/spaces/VECTOR"),
                ) },
                { "content": v1_content(
                    "page",
                    "123456",
                    "Runbook",
                    "/spaces/ENG/pages/123456/Runbook",
                    ("ENG", "/spaces/ENG"),
                ) },
            ]
        }),
    )
    .await;
    let result = alias_provider(&server)
        .invoke_fixture(alias_invocation(
            "search",
            json!({
                "query": {
                    "type": "cql",
                    "value": r#"text ~ "launch" ORDER BY lastModified DESC"#
                },
                "maxResults": 3
            }),
        ))
        .await
        .unwrap();

    let pages = &result.result["pages"];
    assert_eq!(pages[0]["space"], "ROCKET");
    assert_eq!(pages[0]["webUrl"], format!("{SITE}{ALIASED_PAGE_LINK}"));
    assert_eq!(pages[0]["spaceUrl"], format!("{SITE}/spaces/VECTOR"));
    assert_eq!(pages[1]["space"], "ROCKET");
    assert_eq!(
        pages[1]["webUrl"],
        format!("{SITE}/pages/viewpage.action?pageId=70000000047")
    );
    assert_eq!(pages[1]["spaceUrl"], format!("{SITE}/spaces/VECTOR"));
    assert_eq!(
        pages[2]["webUrl"],
        format!("{SITE}/spaces/ENG/pages/123456/Runbook")
    );
    assert_eq!(pages[2]["spaceUrl"], format!("{SITE}/spaces/ENG"));

    let audit = result.audit.as_ref().unwrap();
    assert_eq!(audit["observedSpaces"], json!(["ENG", "ROCKET"]));
    assert_eq!(
        audit["browserUrlFallbacks"],
        json!({
            "count": 1,
            "entries": [{
                "field": "webUrl",
                "rule": "space_mismatch",
                "linkShape": "/spaces/{s}/pages/{n}/{s}",
            }],
        })
    );
    let audit = audit.to_string();
    for private in ["OTHER", "Unrelated", "70000000047", "VECTOR"] {
        assert!(!audit.contains(private), "{private} in {audit}");
    }
}

#[tokio::test]
async fn blog_search_returns_aliased_links_and_replaces_a_foreign_one_without_failing() {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "/wiki/rest/api/content/search".to_string(),
        json!({
            "results": [
                { "content": v1_content(
                    "blogpost",
                    BLOG_ID,
                    "Release notes",
                    ALIASED_BLOG_LINK,
                    ("ROCKET", "/spaces/VECTOR/overview"),
                ) },
                { "content": v1_content(
                    "blogpost",
                    "70000000101",
                    "Other notes",
                    "/spaces/OTHER/blog/2026/10/02/70000000101/Other+notes",
                    ("ROCKET", "/spaces/VECTOR"),
                ) },
            ]
        }),
    )
    .await;
    let result = alias_provider(&server)
        .invoke_fixture(alias_invocation(
            "blog.search",
            json!({
                "query": { "type": "cql", "value": r#"text ~ "launch""# },
                "maxResults": 2
            }),
        ))
        .await
        .unwrap();

    let blogs = &result.result["blogs"];
    assert_eq!(blogs[0]["space"], "ROCKET");
    assert_eq!(blogs[0]["webUrl"], format!("{SITE}{ALIASED_BLOG_LINK}"));
    assert_eq!(
        blogs[0]["spaceUrl"],
        format!("{SITE}/spaces/VECTOR/overview")
    );
    assert_eq!(
        blogs[1]["webUrl"],
        format!("{SITE}/pages/viewpage.action?pageId=70000000101")
    );
    let fallbacks = &result.audit.as_ref().unwrap()["browserUrlFallbacks"];
    assert_eq!(fallbacks["count"], 1);
    assert_eq!(fallbacks["entries"][0]["rule"], "space_mismatch");
    assert_eq!(
        fallbacks["entries"][0]["linkShape"],
        "/spaces/{s}/blog/{n}/{n}/{n}/{n}/{s}"
    );
}

/// Comment owner discovery runs before admission has supplied a space.
/// Resolving the space does not require a complete parent chain.
#[tokio::test]
async fn page_metadata_before_admission_resolves_the_returned_space_and_alias() {
    let server = MockServer::start().await;
    let mut page = v2_page(PAGE_ID, 3);
    page["parentId"] = json!("42");
    page["parentType"] = json!("unknown");
    Mock::given(method("GET"))
        .and(path(format!("/wiki/api/v2/pages/{PAGE_ID}")))
        .and(query_param("status", "current"))
        .and(query_param_is_missing("body-format"))
        .and(query_param_is_missing("expand"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page))
        .expect(1)
        .mount(&server)
        .await;
    mount_json(
        &server,
        format!("/wiki/api/v2/spaces/{SPACE_ID}"),
        v2_space(Some("/spaces/VECTOR")),
    )
    .await;
    let credential = AtlassianCredential::from_static(credential());
    let page = http_confluence_v2_backend_for_server(&server)
        .page_metadata(PAGE_ID, None, &credential)
        .await
        .unwrap()
        .value;
    assert_eq!(page.space, "ROCKET");
    assert_eq!(page.space_alias.as_deref(), Some("VECTOR"));
    assert_eq!(page.space_web_url.as_deref(), Some("/spaces/VECTOR"));
    assert!(page.bodies.is_empty());
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

/// A page URL naming the space's alias resolves to the page's space key; the
/// alias is never a scope.
#[tokio::test]
async fn page_url_locators_with_an_alias_scope_the_space_key() {
    let server = MockServer::start().await;
    mount_page_location(&server, PAGE_ID).await;
    mount_json(
        &server,
        "/wiki/api/v2/spaces".to_string(),
        json!({
            "results": [{
                "id": SPACE_ID,
                "key": "ROCKET",
                "status": "current",
                "homepageId": "55555",
                "currentActiveAlias": "VECTOR",
                "_links": { "webui": "/spaces/VECTOR" }
            }]
        }),
    )
    .await;
    let provider = alias_provider(&server);
    let aliased_url = format!("{SITE}{ALIASED_PAGE_LINK}");
    let key_url = format!("{SITE}/spaces/ROCKET/pages/{PAGE_ID}/Deployment+Notes");
    for url in [&aliased_url, &key_url] {
        for (action, inputs) in [
            ("page.view", json!({ "url": url })),
            ("attachment.list", json!({ "url": url })),
            (
                "page.create",
                json!({
                    "space": "ROCKET",
                    "title": "Child",
                    "contentFormat": "storage",
                    "content": "<p>child</p>",
                    "parentUrl": url,
                }),
            ),
        ] {
            let scopes = provider
                .fixture_space_lookup(action, &inputs, Some(&lookup()))
                .await
                .unwrap_or_else(|error| panic!("{action} {url}: {error:?}"));
            assert_eq!(scopes["space"], vec!["ROCKET"], "{action} {url}");
        }
    }

    // Neither the key nor the alias: the locator fails closed.
    let foreign_url = format!("{SITE}/spaces/OTHER/pages/{PAGE_ID}/Deployment+Notes");
    let lowercase_url = format!("{SITE}/spaces/vector/pages/{PAGE_ID}/Deployment+Notes");
    for url in [&foreign_url, &lowercase_url] {
        let error = provider
            .fixture_space_lookup("page.view", &json!({ "url": url }), Some(&lookup()))
            .await
            .unwrap_err();
        assert_eq!(error.decision(), Decision::Deny, "{url}");
        assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved, "{url}");
        assert_eq!(
            error.message,
            "Confluence content location could not be confirmed"
        );
    }

    // Without a lookup the URL's space segment is never taken as a scope.
    let error = provider
        .local_scopes("page.view", &json!({ "url": aliased_url }))
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
    assert_eq!(
        error.message,
        format!("Confluence page {PAGE_ID} scope requires lookup confirmation")
    );

    let view = provider
        .invoke_fixture(alias_invocation("page.view", json!({ "url": aliased_url })))
        .await
        .unwrap();
    assert_eq!(view.result["space"], "ROCKET");
    assert_eq!(view.result["webUrl"], format!("{SITE}{ALIASED_PAGE_LINK}"));
    assert_eq!(view.result["spaceUrl"], format!("{SITE}/spaces/VECTOR"));
    assert!(
        view.audit
            .as_ref()
            .unwrap()
            .get("browserUrlFallbacks")
            .is_none()
    );
}

/// Space-only URLs are not page or blog locators: no locator names a space
/// without content, so an alias is never resolved to a space by itself.
#[test]
fn space_only_urls_are_not_content_locators() {
    let config = confluence_config();
    for url in [
        format!("{SITE}/spaces/VECTOR"),
        format!("{SITE}/spaces/VECTOR/overview"),
        format!("{SITE}/spaces/VECTOR/pages"),
    ] {
        let page = page_read::parse("page.view", &json!({ "url": url }), &config).unwrap_err();
        assert_eq!(page.reason_code(), ReasonCode::LocatorInvalid, "{url}");
        let blog = parse_blog_view_inputs(&json!({ "url": url }), &config).unwrap_err();
        assert_eq!(blog.reason_code(), ReasonCode::LocatorInvalid, "{url}");
    }
    let page = page_read::parse(
        "page.view",
        &json!({ "url": format!("{SITE}/spaces/vector/pages/{PAGE_ID}/Title") }),
        &config,
    )
    .unwrap();
    assert_eq!(page.locator.url_space.as_deref(), Some("vector"));
    for segment in ["VEC%20TOR", "%7Evector", "-vector"] {
        let url = format!("{SITE}/spaces/{segment}/pages/{PAGE_ID}/Title");
        let error = page_read::parse("page.view", &json!({ "url": url }), &config).unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid, "{segment}");
    }
}

/// A blog's space comes from its v2 space object, whose `currentActiveAlias`
/// names the alias even when the space carries no browser link.
#[tokio::test]
async fn blog_url_locators_and_reads_use_the_v2_space_alias() {
    for space_link in [Some("/spaces/VECTOR"), None] {
        let server = MockServer::start().await;
        mount_json(
            &server,
            format!("/wiki/api/v2/blogposts/{BLOG_ID}"),
            json!({
                "id": BLOG_ID,
                "type": "blogpost",
                "status": "current",
                "title": "Release notes",
                "spaceId": SPACE_ID,
                "version": { "number": 2 },
                "body": { "storage": { "value": "<p>notes</p>" } },
                "_links": { "webui": ALIASED_BLOG_LINK }
            }),
        )
        .await;
        let mut space = json!({
            "id": SPACE_ID,
            "key": "ROCKET",
            "status": "current",
            "currentActiveAlias": "VECTOR"
        });
        if let Some(link) = space_link {
            space["_links"] = json!({ "webui": link });
        }
        mount_json(&server, format!("/wiki/api/v2/spaces/{SPACE_ID}"), space).await;
        let provider = alias_provider(&server);
        let aliased_url = format!("{SITE}{ALIASED_BLOG_LINK}");
        for action in ["blog.view", "blog.attachment.list"] {
            let scopes = provider
                .fixture_space_lookup(action, &json!({ "url": aliased_url }), Some(&lookup()))
                .await
                .unwrap();
            assert_eq!(scopes["space"], vec!["ROCKET"], "{action} {space_link:?}");
        }
        let foreign_url = format!("{SITE}/spaces/OTHER/blog/2026/10/01/{BLOG_ID}/Release+notes");
        let error = provider
            .fixture_space_lookup("blog.view", &json!({ "url": foreign_url }), Some(&lookup()))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
        assert_eq!(
            error.message,
            "Confluence content location could not be confirmed"
        );

        let view = provider
            .invoke_fixture(alias_invocation("blog.view", json!({ "url": aliased_url })))
            .await
            .unwrap();
        assert_eq!(view.result["space"], "ROCKET");
        assert_eq!(view.result["webUrl"], format!("{SITE}{ALIASED_BLOG_LINK}"));
        let space_url = match space_link {
            Some(_) => format!("{SITE}/spaces/VECTOR"),
            None => format!("{SITE}/spaces/ROCKET"),
        };
        assert_eq!(view.result["spaceUrl"], space_url);
        assert!(
            view.audit
                .as_ref()
                .unwrap()
                .get("browserUrlFallbacks")
                .is_none()
        );
    }
}

#[test]
fn page_blog_and_draft_results_accept_aliased_links() {
    let config = confluence_config();
    let mut fallbacks = BrowserUrlFallbacks::default();
    let page = page_from_value(rails_page(ALIASED_PAGE_LINK)).unwrap();
    let view =
        page_view_result(&page, &config.content.page_formats, &config, &mut fallbacks).unwrap();
    assert_eq!(view["webUrl"], format!("{SITE}{ALIASED_PAGE_LINK}"));

    let mut blog = blog_from_value(json!({
        "id": BLOG_ID,
        "type": "blogpost",
        "status": "current",
        "title": "Release notes",
        "spaceId": SPACE_ID,
        "version": { "number": 2 },
        "_links": { "webui": ALIASED_BLOG_LINK }
    }))
    .unwrap();
    blog.space = "ROCKET".to_string();
    blog.space_alias = Some("VECTOR".to_string());
    blog.space_web_url = Some("/spaces/VECTOR/overview".to_string());
    let view = blog_view_result(&blog, &config, &mut fallbacks).unwrap();
    assert_eq!(view["webUrl"], format!("{SITE}{ALIASED_BLOG_LINK}"));
    assert_eq!(view["spaceUrl"], format!("{SITE}/spaces/VECTOR/overview"));

    for content_type in [
        ConfluenceDraftContentType::Page,
        ConfluenceDraftContentType::Blog,
    ] {
        let mut draft = draft_content(PAGE_ID, content_type);
        draft.space = "ROCKET".to_string();
        draft.space_alias = Some("VECTOR".to_string());
        draft.space_web_url = Some("/spaces/VECTOR".to_string());
        let result = draft_content_result(
            "draft.test",
            &draft,
            content_type,
            None,
            None,
            &config,
            &mut fallbacks,
        )
        .unwrap();
        assert_eq!(result["space"], "ROCKET");
        assert_eq!(result["spaceUrl"], format!("{SITE}/spaces/VECTOR"));
        assert_eq!(
            result["webUrl"],
            format!("{SITE}/pages/viewpage.action?pageId={PAGE_ID}")
        );
    }
    assert_eq!(fallbacks.count, 0);
}

#[test]
fn fallback_audit_keeps_a_bounded_count_and_sample() {
    let config = confluence_config();
    let mut fallbacks = BrowserUrlFallbacks::default();
    for id in 0..(MAX_BROWSER_URL_FALLBACK_ENTRIES + 5) {
        fallbacks.record(
            "webUrl",
            BrowserUrlRule::Space,
            &format!("/spaces/OTHER/pages/{id}/Secret+Title"),
            &config,
        );
    }
    let audit = fallbacks.into_audit(json!({}));
    assert_eq!(
        audit["browserUrlFallbacks"]["count"],
        MAX_BROWSER_URL_FALLBACK_ENTRIES + 5
    );
    assert_eq!(
        audit["browserUrlFallbacks"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        MAX_BROWSER_URL_FALLBACK_ENTRIES
    );
    assert!(!audit.to_string().contains("Secret"));
    let long = format!("/spaces/A/{}", "x/".repeat(40));
    assert!(browser_link_shape(&long, &config).ends_with("/..."));
}

/// `page.create` proves the current v2 space and homepage before creating.
/// The response carries the numeric space ID; browser links retain the
/// confirmed space key and alias, with or without a space browser link.
#[tokio::test]
async fn page_create_keeps_aliased_links_from_the_resolved_space() {
    const CREATED_LINK: &str = "/spaces/VECTOR/pages/900001/Child";
    for space_link in [Some("/spaces/VECTOR"), None] {
        let server = MockServer::start().await;
        let mut space = json!({
            "id": SPACE_ID,
            "key": "ROCKET",
            "status": "current",
            "homepageId": "55555",
            "currentActiveAlias": "VECTOR"
        });
        if let Some(link) = space_link {
            space["_links"] = json!({ "webui": link });
        }
        mount_json(
            &server,
            "/wiki/api/v2/spaces".to_string(),
            json!({ "results": [space] }),
        )
        .await;
        let created = json!({
            "id": "900001",
            "type": "page",
            "status": "current",
            "title": "Child",
            "spaceId": SPACE_ID,
            "parentId": "55555",
            "parentType": "page",
            "version": { "number": 1 },
            "_links": { "webui": CREATED_LINK }
        });
        Mock::given(method("POST"))
            .and(path("/wiki/api/v2/pages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(created.clone()))
            .expect(1)
            .mount(&server)
            .await;
        mount_json(
            &server,
            "/wiki/api/v2/pages/55555".to_string(),
            v2_page("55555", 3),
        )
        .await;

        let result = alias_provider(&server)
            .invoke_fixture(alias_invocation(
                "page.create",
                json!({
                    "space": "ROCKET",
                    "title": "Child",
                    "contentFormat": "storage",
                    "content": "<p>child</p>"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(result.result["space"], "ROCKET", "{space_link:?}");
        assert_eq!(result.result["webUrl"], format!("{SITE}{CREATED_LINK}"));
        let space_url = match space_link {
            Some(_) => format!("{SITE}/spaces/VECTOR"),
            None => format!("{SITE}/spaces/ROCKET"),
        };
        assert_eq!(result.result["spaceUrl"], space_url);
        let audit = result.audit.as_ref().unwrap();
        assert_eq!(audit["space"], "ROCKET");
        assert!(audit.get("browserUrlFallbacks").is_none(), "{audit}");
    }
}

/// An update response whose space carries no browser link keeps its aliased
/// content link through the confirmed page's space object.
#[tokio::test]
async fn page_update_keeps_aliased_links_when_the_response_omits_the_space_link() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/wiki/api/v2/pages"))
        .and(query_param("id", PAGE_ID))
        .and(query_param("status", "current"))
        .and(query_param("subtype", "page"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"results":[v2_page(PAGE_ID,3)]})),
        )
        .expect(2)
        .mount(&server)
        .await;
    mount_json(
        &server,
        format!("/wiki/api/v2/spaces/{SPACE_ID}"),
        v2_space(Some("/spaces/VECTOR")),
    )
    .await;
    let mut updated = v2_page(PAGE_ID, 4);
    updated["_links"] = json!({"webui":ALIASED_PAGE_LINK});
    Mock::given(method("PUT"))
        .and(path(format!("/wiki/api/v2/pages/{PAGE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(updated))
        .expect(1)
        .mount(&server)
        .await;

    let result = alias_provider(&server)
        .invoke_fixture(alias_invocation(
            "page.update",
            json!({
                "pageId": PAGE_ID,
                "baseVersion": 3,
                "contentFormat": "storage",
                "content": "<p>updated</p>"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(result.result["space"], "ROCKET");
    assert_eq!(
        result.result["webUrl"],
        format!("{SITE}{ALIASED_PAGE_LINK}")
    );
    assert_eq!(result.result["spaceUrl"], format!("{SITE}/spaces/VECTOR"));
    assert!(
        result
            .audit
            .as_ref()
            .unwrap()
            .get("browserUrlFallbacks")
            .is_none()
    );
}

/// Searches that name a space by its URL alias, in CQL or `spaces`, against
/// an upstream that resolves the alias to `ROCKET`. Returned content is checked
/// against the authorization boundary, so the alias neither widens nor narrows
/// access, and an exclusion of `ROCKET` holds whichever name the caller used.
#[tokio::test]
async fn searches_naming_an_alias_are_checked_against_the_authorized_boundary() {
    let all_except = |excluded: &[&str]| {
        SearchAuthorizationScope::excluding_exact_values(
            excluded.iter().map(ToString::to_string).collect(),
        )
    };
    let finite = |values: &[&str]| {
        SearchAuthorizationScope::from_exact_values(
            values.iter().map(ToString::to_string).collect(),
        )
    };
    let alias_cql = json!({ "query": { "type": "cql", "value": "space = VECTOR" } });
    let exclusion_cql = json!({ "query": {
        "type": "cql",
        "value": "space != ARCHIVE OR (space = VECTOR AND content.id NOT IN (12345))"
    } });
    let alias_spaces = json!({ "query": { "type": "cql", "value": "" }, "spaces": ["VECTOR"] });
    for (action, scope, inputs, cql, outcome) in [
        (
            "search",
            all_except(&[]),
            &alias_cql,
            Some("type = page AND ((((type = page)))) AND (space = VECTOR)"),
            Ok(true),
        ),
        (
            "blog.search",
            all_except(&[]),
            &alias_cql,
            Some("type = blogpost AND ((((type = blogpost)))) AND (space = VECTOR)"),
            Ok(true),
        ),
        (
            "search",
            all_except(&[]),
            &alias_spaces,
            Some("type = page AND ((((type = page)))) AND (space = \"VECTOR\")"),
            Ok(true),
        ),
        (
            "search",
            finite(&["ENG", "ROCKET"]),
            &alias_cql,
            Some(
                "type = page AND ((((space = \"ENG\" OR space = \"ROCKET\")))) AND (space = VECTOR)",
            ),
            Ok(true),
        ),
        // A finite boundary admits only granted keys in `spaces`.
        (
            "search",
            finite(&["ENG", "ROCKET"]),
            &alias_spaces,
            None,
            Err(ReasonCode::ServiceActionDenied),
        ),
        (
            "search",
            finite(&["ENG"]),
            &alias_cql,
            Some("type = page AND ((((space = \"ENG\")))) AND (space = VECTOR)"),
            Ok(false),
        ),
        (
            "search",
            all_except(&["ROCKET"]),
            &alias_cql,
            Some(
                "type = page AND ((((type = page) AND NOT (space = \"ROCKET\")))) AND (space = VECTOR)",
            ),
            Ok(false),
        ),
        (
            "search",
            all_except(&["ROCKET"]),
            &alias_spaces,
            Some(
                "type = page AND ((((type = page) AND NOT (space = \"ROCKET\")))) AND (space = \"VECTOR\")",
            ),
            Ok(false),
        ),
        (
            "blog.search",
            all_except(&["ROCKET"]),
            &alias_cql,
            Some(
                "type = blogpost AND ((((type = blogpost) AND NOT (space = \"ROCKET\")))) AND (space = VECTOR)",
            ),
            Ok(false),
        ),
        (
            "search",
            finite(&["ENG", "ROCKET"]),
            &exclusion_cql,
            Some(
                "type = page AND ((((space = \"ENG\" OR space = \"ROCKET\")))) AND (space != ARCHIVE OR (space = VECTOR AND id NOT IN (12345)))",
            ),
            Ok(true),
        ),
        (
            "blog.search",
            finite(&["ENG", "ROCKET"]),
            &exclusion_cql,
            Some(
                "type = blogpost AND ((((space = \"ENG\" OR space = \"ROCKET\")))) AND (space != ARCHIVE OR (space = VECTOR AND id NOT IN (12345)))",
            ),
            Ok(true),
        ),
        (
            "search",
            all_except(&["ROCKET"]),
            &exclusion_cql,
            Some(
                "type = page AND ((((type = page) AND NOT (space = \"ROCKET\")))) AND (space != ARCHIVE OR (space = VECTOR AND id NOT IN (12345)))",
            ),
            Ok(false),
        ),
        (
            "blog.search",
            all_except(&["ROCKET"]),
            &exclusion_cql,
            Some(
                "type = blogpost AND ((((type = blogpost) AND NOT (space = \"ROCKET\")))) AND (space != ARCHIVE OR (space = VECTOR AND id NOT IN (12345)))",
            ),
            Ok(false),
        ),
    ] {
        let server = MockServer::start().await;
        let content = if action == "search" {
            rails_page(ALIASED_PAGE_LINK)
        } else {
            v1_content(
                "blogpost",
                BLOG_ID,
                "Release notes",
                ALIASED_BLOG_LINK,
                ("ROCKET", "/spaces/VECTOR"),
            )
        };
        mount_json(
            &server,
            "/wiki/rest/api/content/search".to_string(),
            json!({ "results": [{ "content": content }] }),
        )
        .await;
        let request = InvocationBuilder::new("confluence", action)
            .inputs(inputs.clone())
            .credential(credential())
            .lookup_credential(credential())
            .search(SearchAuthorization::new("space".to_string(), scope.clone()))
            .build();
        let result = alias_provider(&server).invoke_fixture(request).await;
        let case = format!("{action} {scope:?} {inputs}");
        match outcome {
            Ok(allowed) => {
                let result = result.unwrap_or_else(|error| panic!("{case}: {error:?}"));
                let field = if action == "search" { "pages" } else { "blogs" };
                let rows = result.result[field].as_array().unwrap();
                if allowed {
                    assert_eq!(rows.len(), 1, "{case}");
                    assert_eq!(rows[0]["space"], "ROCKET", "{case}");
                    assert_eq!(
                        result.audit.as_ref().unwrap()["observedSpaces"],
                        json!(["ROCKET"]),
                        "{case}"
                    );
                } else {
                    assert!(rows.is_empty(), "{case}");
                    assert_eq!(
                        result.audit.as_ref().unwrap()["observedSpaces"],
                        json!([]),
                        "{case}"
                    );
                    assert_eq!(result.result["scanStatus"], "exhausted", "{case}");
                    assert!(
                        !result.result.to_string().contains("Deployment Notes"),
                        "{case}"
                    );
                    assert!(
                        !result
                            .object_ids
                            .as_ref()
                            .unwrap()
                            .to_string()
                            .contains(PAGE_ID),
                        "{case}"
                    );
                }
            }
            Err(reason) => {
                let error = result.unwrap_err();
                assert_eq!(error.reason_code(), reason, "{case}");
                assert!(error.result.is_none(), "{case}");
            }
        }
        let sent = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| {
                request
                    .url
                    .query_pairs()
                    .find(|(name, _)| name == "cql")
                    .map(|(_, value)| value.into_owned())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(sent, cql.into_iter().collect::<Vec<_>>(), "{case}");
    }
}
