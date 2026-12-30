//! HTTP-backed regressions for response, lifecycle and URL-location review fixes.
use super::*;
use agent_access_provider::test_support::ScopeRequestFixture;

fn space(status: &str) -> Value {
    // Deliberately omit currentActiveAlias: only the trusted space webui names it.
    json!({"id":"10","key":"ENG","status":status,"homepageId":"200",
        "_links":{"webui":"/spaces/ALIAS"}})
}

fn page(id: &str) -> Value {
    json!({"id":id,"type":"page","status":"current","spaceId":"10",
        "title":"Fixture","parentId":null,"parentType":null,
        "version":{"number":7}})
}

fn invocation(action: &str, inputs: Value) -> ProviderInvocation {
    InvocationBuilder::new("confluence", action)
        .inputs(inputs)
        .resources(ResourceScopes::from([("space".into(), vec!["ENG".into()])]))
        .credential(credential())
        .lookup_credential(credential())
        .build()
}

async fn get(server: &MockServer, route: &str, value: Value) {
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_json(value))
        .mount(server)
        .await;
}

async fn fixture(status: &str) -> (MockServer, ConfluenceProvider) {
    let server = MockServer::start().await;
    reject_retired_reads(&server).await;
    get(&server, "/wiki/api/v2/spaces/10", space(status)).await;
    get(
        &server,
        "/wiki/api/v2/spaces",
        json!({"results":[space(status)]}),
    )
    .await;
    for id in ["123", "200", "300"] {
        Mock::given(method("GET"))
            .and(path(format!("/wiki/api/v2/pages/{id}")))
            .and(query_param_is_missing("body-format"))
            .and(query_param_is_missing("expand"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(id)))
            .mount(&server)
            .await;
    }
    get(
        &server,
        "/wiki/api/v2/pages",
        json!({"results":[page("123")]}),
    )
    .await;
    let mut body = page("123");
    body["body"] = json!({"atlas_doc_format":{
        "representation":"atlas_doc_format","value":adf_body("Page content").to_string()
    }});
    body["_links"] = json!({"webui":"/spaces/ALIAS/pages/123/Fixture"});
    Mock::given(method("GET"))
        .and(path("/wiki/api/v2/pages/123"))
        .and(query_param("status", "current"))
        .and(query_param("body-format", "atlas_doc_format"))
        .and(query_param_is_missing("expand"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;
    let mut blog = page("700");
    blog["body"] = json!({"storage":{"representation":"storage","value":"<p>body</p>"}});
    blog["type"] = json!("blogpost");
    blog["_links"] = json!({"webui":"/spaces/ALIAS/blog/700/Fixture"});
    get(&server, "/wiki/api/v2/blogposts/700", blog).await;
    Mock::given(method("GET"))
        .and(path("/wiki/api/v2/pages/123/attachments"))
        .and(query_param("status", "current"))
        .and(query_param_is_missing("expand"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results":[]})))
        .mount(&server)
        .await;
    let provider = ConfluenceProvider::with_backend(
        confluence_config(),
        ProviderLimits::default(),
        Arc::new(http_confluence_backend_for_server(&server)),
    );
    (server, provider)
}

fn update_inputs() -> Value {
    json!({"pageId":"123","baseVersion":7,"contentFormat":"storage","content":"<p>changed</p>"})
}

#[tokio::test]
async fn accepted_update_response_mismatches_are_protocol_errors_with_applied_receipts() {
    for (field, value) in [
        ("/id", json!("999")),
        ("/spaceId", json!("11")),
        ("/status", json!("draft")),
        ("/version/number", json!(9)),
        ("/version/number", Value::Null),
        ("/type", json!("blogpost")),
    ] {
        let (server, provider) = fixture("current").await;
        let mut response = page("123");
        response["version"]["number"] = json!(8);
        *response.pointer_mut(field).unwrap() = value;
        Mock::given(method("PUT"))
            .and(path("/wiki/api/v2/pages/123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .expect(1)
            .mount(&server)
            .await;
        let error = provider
            .invoke_fixture(invocation("page.update", update_inputs()))
            .await
            .unwrap_err();
        assert_eq!(error.decision(), Decision::Error, "{field}: {error:?}");
        assert_eq!(
            error.reason_code(),
            ReasonCode::UpstreamProtocolFailed,
            "{field}: {error:?}"
        );
        let result = error.result.as_deref().unwrap();
        assert_eq!(result["mutationStatus"], "applied_unverified", "{field}");
        assert_eq!(result["retrySafe"], false, "{field}");
        assert!(!result.to_string().contains("changed"));
        assert_eq!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.method == "PUT")
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn current_content_in_archived_spaces_keeps_existing_read_and_update_access() {
    let (server, provider) = fixture("archived").await;
    for (action, inputs) in [
        ("page.view", json!({"pageId":"123"})),
        ("blog.view", json!({"blogId":"700"})),
        ("attachment.list", json!({"pageId":"123"})),
    ] {
        let result = provider
            .invoke_fixture(invocation(action, inputs))
            .await
            .unwrap_or_else(|error| panic!("{action}: {error:?}"));
        let space = if action == "attachment.list" {
            &result.result["page"]["space"]
        } else {
            &result.result["space"]
        };
        assert_eq!(space, "ENG", "{action}");
    }
    let mut response = page("123");
    response["version"]["number"] = json!(8);
    Mock::given(method("PUT"))
        .and(path("/wiki/api/v2/pages/123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .expect(1)
        .mount(&server)
        .await;
    let result = provider
        .invoke_fixture(invocation("page.update", update_inputs()))
        .await
        .unwrap();
    assert_eq!(result.result["version"], 8);
}

/// A comment mutation may succeed before the v2 owner check is throttled.
/// Keep its safe locators and never invite a retry of the applied write.
#[tokio::test]
async fn page_owner_lookup_failure_after_comment_mutation_keeps_receipts() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let root = "/wiki/api/v2/footer-comments/5001";
    let replies = "/wiki/api/v2/footer-comments";
    for (action, verb, route, readback, stage, locators) in [
        (
            "page.footer_comment.update",
            "PUT",
            root,
            root,
            "post_update_readback",
            json!({"commentId":"5001", "version":2}),
        ),
        (
            "page.footer_comment.reply.add",
            "POST",
            replies,
            "/wiki/api/v2/footer-comments/5002",
            "post_create_readback",
            json!({"commentId":"5002", "parentCommentId":"5001"}),
        ),
    ] {
        let (server, provider) = fixture("current").await;
        let mut inputs =
            json!({"commentId":"5001","contentFormat":"storage","content":"<p>new</p>"});
        let mut comment =
            json!({"id":"5001","pageId":"123","status":"current","version":{"number":1}});
        Mock::given(method("GET"))
            .and(path(root))
            .and(query_param_is_missing("body-format"))
            .respond_with(ResponseTemplate::new(200).set_body_json(comment.clone()))
            .mount(&server)
            .await;
        if verb == "PUT" {
            inputs["baseVersion"] = json!(1);
            comment["version"]["number"] = json!(2);
        } else {
            comment["id"] = json!("5002");
            comment["parentCommentId"] = json!("5001");
        }
        comment["body"] = json!({"storage":{"representation":"storage","value":"<p>new</p>"}});
        Mock::given(method("GET"))
            .and(path(readback))
            .and(query_param("body-format", "storage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(comment.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let applied = Arc::new(AtomicBool::new(false));
        let write = applied.clone();
        Mock::given(method(verb))
            .and(path(route))
            .respond_with(move |_: &wiremock::Request| {
                write.store(true, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(&comment)
            })
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/wiki/api/v2/pages/123"))
            .and(query_param("status", "current"))
            .and(query_param_is_missing("body-format"))
            .and(move |_: &wiremock::Request| applied.load(Ordering::SeqCst))
            .respond_with(ResponseTemplate::new(429))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;

        let error = provider
            .invoke_fixture(invocation(action, inputs))
            .await
            .unwrap_err();
        assert_unverified_after_throttling(&error, stage, locators);
    }
}

#[tokio::test]
async fn archived_spaces_still_refuse_all_four_creation_paths_before_mutation() {
    for action in [
        "page.create",
        "page.draft.create",
        "blog.create",
        "blog.draft.create",
    ] {
        let (server, provider) = fixture("archived").await;
        let error = provider
            .invoke_fixture(invocation(
                action,
                json!({
                    "space":"ENG","title":"Created","contentFormat":"storage","content":"<p>new</p>"
                }),
            ))
            .await
            .unwrap_err();
        assert_eq!(
            error.reason_code(),
            ReasonCode::ScopeUnresolved,
            "{action}: {error:?}"
        );
        assert!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|r| r.method == "GET")
        );
    }
}

#[tokio::test]
async fn space_listing_rejects_archived_rows_and_requests_current_spaces() {
    let server = MockServer::start().await;
    let mut row = space("archived");
    row["name"] = json!("Fixture");
    row["type"] = json!("global");
    Mock::given(method("GET"))
        .and(path("/wiki/api/v2/spaces"))
        .and(query_param("status", "current"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results":[row]})))
        .expect(1)
        .mount(&server)
        .await;
    let provider = ConfluenceProvider::with_backend(
        confluence_config(),
        ProviderLimits::default(),
        Arc::new(http_confluence_backend_for_server(&server)),
    );
    let request = InvocationBuilder::from(invocation("space.list", json!({})))
        .search(confluence_search_preflight(["ENG"]))
        .build();
    let error = provider.invoke_fixture(request).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
}

#[tokio::test]
async fn webui_only_space_alias_is_consistent_in_real_locator_resolution_and_reads() {
    let (_server, provider) = fixture("current").await;
    let alias_page = "https://example.atlassian.net/wiki/spaces/ALIAS/pages/123";
    let alias_target = "https://example.atlassian.net/wiki/spaces/ALIAS/pages/300";
    let alias_blog = "https://example.atlassian.net/wiki/spaces/ALIAS/blog/700";
    for (action, inputs) in [
        ("page.view", json!({"url":alias_page})),
        ("attachment.list", json!({"url":alias_page})),
        ("blog.view", json!({"url":alias_blog})),
        (
            "page.create",
            json!({"space":"ENG","title":"Child","parentUrl":alias_page,"contentFormat":"storage","content":"<p>new</p>"}),
        ),
        (
            "page.draft.create",
            json!({"space":"ENG","title":"Child","parentUrl":alias_page,"contentFormat":"storage","content":"<p>new</p>"}),
        ),
        (
            "page.move",
            json!({"url":alias_page,"targetUrl":alias_target,"position":"append"}),
        ),
    ] {
        let scopes = provider
            .fixture_space_lookup(
                action,
                &inputs,
                Some(&AtlassianCredential::from_static(credential())),
            )
            .await
            .unwrap_or_else(|error| panic!("{action}: {error:?}"));
        assert_eq!(scopes["space"], vec!["ENG"]);
        if matches!(action, "page.view" | "blog.view" | "attachment.list") {
            let result = provider
                .invoke_fixture(invocation(action, inputs))
                .await
                .unwrap();
            let space = if action == "attachment.list" {
                &result.result["page"]["space"]
            } else {
                &result.result["space"]
            };
            assert_eq!(space, "ENG");
            if action == "page.view" {
                assert_eq!(result.result["webUrl"], format!("{alias_page}/Fixture"));
                assert_eq!(
                    result.result["spaceUrl"],
                    "https://example.atlassian.net/wiki/spaces/ALIAS"
                );
                assert_eq!(
                    result.result["body"]["atlas_doc_format"]["value"],
                    adf_body("Page content").to_string()
                );
            }
        }
    }
    for alias in ["alias", "OTHER"] {
        let error = provider.fixture_space_lookup("page.view", &json!({"url":format!("https://example.atlassian.net/wiki/spaces/{alias}/pages/123")}), Some(&AtlassianCredential::from_static(credential()))).await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
    }
}

#[tokio::test]
async fn space_only_creation_admission_does_not_read_parent_ancestors() {
    for action in ["page.create", "page.draft.create"] {
        let (server, provider) = fixture("current").await;
        let mut child = page("123");
        child["parentId"] = json!("999");
        child["parentType"] = json!("folder");
        Mock::given(method("GET"))
            .and(path("/wiki/api/v2/pages/123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(child))
            .with_priority(1)
            .mount(&server)
            .await;
        let input = json!({"space":"ENG","title":"Child","parent":{"kind":"page","id":"123"},"contentFormat":"storage","content":"<p>new</p>"});
        let fixture = ScopeRequestFixture::new("confluence", action, input)
            .lookup_credential(credential())
            .containment_evidence_level(ContainmentEvidenceLevel::ContainerOnly);
        provider
            .resolve_scopes(fixture.request())
            .await
            .unwrap_or_else(|error| panic!("{action}: {error:?}"));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|r| matches!(
            r.url.path(),
            "/wiki/api/v2/spaces" | "/wiki/api/v2/pages/123"
        )));
    }
}

#[tokio::test]
async fn move_root_limit_classifies_current_space_before_counting_potential_overlap() {
    for (space_key, count, allowed) in [("OPS", 65, true), ("ENG", 64, true), ("ENG", 65, false)] {
        let (server, provider) = fixture("current").await;
        let foreign = space_key == "OPS";
        if foreign {
            get(
                &server,
                "/wiki/api/v2/spaces/11",
                json!({"id":"11","key":"OPS","status":"current"}),
            )
            .await;
        }
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(
                "^/wiki/api/v2/pages/1[0-9]{3}$",
            ))
            .respond_with(move |request: &wiremock::Request| {
                let id = request.url.path().rsplit('/').next().unwrap();
                let mut value = page(id);
                if foreign {
                    value["spaceId"] = json!("11");
                }
                ResponseTemplate::new(200).set_body_json(value)
            })
            .mount(&server)
            .await;
        let registry =
            ResourceTypeRegistry::new([&CONFLUENCE_SPACE_RESOURCE, &CONFLUENCE_CONTENT_RESOURCE])
                .unwrap();
        let roots = (1000..1000 + count)
            .map(|id| {
                registry
                    .typed_selector(
                        CONFLUENCE_CONTENT_RESOURCE.id(),
                        &ResourceSelector::Subtree {
                            value: format!("https://example.atlassian.net/wiki/content/page/{id}"),
                        },
                    )
                    .unwrap()
            })
            .collect();
        let input = json!({"pageId":"123","targetPageId":"300","position":"append"});
        let fixture = ScopeRequestFixture::new("confluence", "page.move", input)
            .lookup_credential(credential())
            .containment_evidence_level(ContainmentEvidenceLevel::CompleteLineage)
            .containment_roots(roots);
        let result = provider.resolve_scopes(fixture.request()).await;
        if allowed {
            assert!(result.is_ok(), "{space_key}/{count}: {:?}", result.err());
        } else {
            assert_eq!(
                result.err().unwrap().reason_code(),
                ReasonCode::ScopeUnresolved
            );
        }
        let root_reads = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| {
                request
                    .url
                    .path()
                    .rsplit('/')
                    .next()
                    .is_some_and(|id| id.len() == 4)
            })
            .count();
        // Foreign roots still require one observed ID/space proof. Same-space
        // roots upgrade their weak classification to explicit parent metadata;
        // the 65th overlap is refused immediately after classification.
        assert_eq!(
            root_reads,
            if foreign {
                count as usize
            } else {
                128 + usize::from(count > 64)
            }
        );
        assert!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|request| request.method == "GET")
        );
    }
}

#[tokio::test]
async fn draft_stage_classifies_current_draft_and_missing_http_probe_responses() {
    for (action, route, kind, id, id_field) in [
        ("page.draft.stage", "pages", "page", "123", "pageId"),
        ("blog.draft.stage", "blogposts", "blogpost", "700", "blogId"),
    ] {
        for status in ["current", "draft", "missing"] {
            let (server, base_provider) = fixture("current").await;
            let provider = ConfluenceProvider::with_backend_and_signing_key(
                confluence_config(),
                ProviderLimits::default(),
                base_provider.backend.clone(),
                agent_access_provider::test_support::test_signing_key(91),
            );
            let mut probe = page(id);
            probe["type"] = json!(kind);
            probe["status"] = json!(status);
            let response = if status == "missing" {
                ResponseTemplate::new(404)
            } else {
                ResponseTemplate::new(200).set_body_json(probe)
            };
            Mock::given(method("GET"))
                .and(path(format!("/wiki/api/v2/{route}/{id}")))
                .and(query_param("get-draft", "true"))
                .respond_with(response)
                .with_priority(1)
                .expect(1)
                .mount(&server)
                .await;
            let mut staged = page(id);
            staged["type"] = json!(kind);
            staged["status"] = json!("draft");
            staged["version"]["number"] = json!(1);
            Mock::given(method("PUT"))
                .and(path(format!("/wiki/api/v2/{route}/{id}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(staged))
                .expect(if status == "draft" { 0 } else { 1 })
                .mount(&server)
                .await;
            let outcome = provider
                .invoke_fixture(invocation(
                    action,
                    json!({id_field:id,"baseVersion":7,"contentFormat":"storage","content":"<p>Staged body</p>"}),
                ))
                .await;
            if status == "draft" {
                assert_eq!(
                    outcome.unwrap_err().reason_code(),
                    ReasonCode::VersionConflict
                );
            } else {
                let result = outcome
                    .unwrap_or_else(|error| panic!("{action} {status}: {error:?}"))
                    .result;
                assert_eq!(result["operation"], action);
                assert_eq!(result[id_field], id);
                assert_eq!(result["status"], "draft");
                assert_eq!(result["expectedBaseVersion"], 7);
                assert!(result["draftHandle"].as_str().is_some());
            }
            let requests = server.received_requests().await.unwrap();
            let writes = requests
                .iter()
                .filter(|request| request.method == "PUT")
                .collect::<Vec<_>>();
            assert_eq!(
                writes.len(),
                usize::from(status != "draft"),
                "{action} {status}"
            );
            if let Some(write) = writes.first() {
                let body: Value = serde_json::from_slice(&write.body).unwrap();
                assert_eq!(body["id"], id);
                if kind == "blogpost" {
                    assert_eq!(body["spaceId"], "10");
                } else {
                    assert!(body.get("spaceId").is_none());
                }
                assert_eq!(body["status"], "draft");
                assert_eq!(body["version"]["number"], 1);
            }
        }
    }
}
