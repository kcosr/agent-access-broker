use super::*;
use agent_access_provider::presentation::{
    OutputContentFormat, ResponseOptions, present_result, resolve_response_options,
};

const DETAILS: &str = r#"<ac:structured-macro ac:name="details"><ac:parameter ac:name="id">contacts</ac:parameter><ac:rich-text-body><table>
<tr><th>Owner</th><td><ac:link><ri:user ri:account-id="example-1" ri:display-name="Alex"/></ac:link></td></tr>
<tr><th>Backup</th><td><ri:user ri:account-id="example-2"/></td></tr>
</table></ac:rich-text-body></ac:structured-macro>"#;

async fn serve(body: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/wiki/api/v2/spaces/98765"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id":"98765", "key":"ENG", "status":"current"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/wiki/api/v2/pages/123456"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id":"123456", "title":"Page", "spaceId":"98765", "status":"current",
            "version":{"number":3}, "body":body
        })))
        .mount(&server)
        .await;
    server
}

fn provider(server: &MockServer, source: &str, max: u64) -> ConfluenceProvider {
    let mut config = confluence_config();
    config.content.page_formats = if source.is_empty() {
        vec![]
    } else {
        vec![source.to_owned()]
    };
    let mut limits = ProviderLimits::default();
    limits.max_upstream_response_bytes = max;
    ConfluenceProvider::with_backend(
        config,
        limits,
        Arc::new(http_confluence_v2_backend_for_server(server)),
    )
}

fn selected(provider: &ConfluenceProvider, mut raw: Value, format: OutputContentFormat) -> Value {
    let descriptor = confluence_descriptor(&provider.config);
    let action = descriptor.action("page.view").unwrap();
    let options = resolve_response_options(
        action.presentation,
        None,
        ResponseOptions::new(Some(format), None),
    )
    .unwrap();
    present_result(
        &options,
        &mut raw,
        provider.config.content.max_body_bytes,
        provider.limits.max_upstream_response_bytes,
    )
    .unwrap();
    super::output_content::assert_selected_conforms(action, format, &raw);
    raw
}

#[test]
fn property_flag_is_strict_and_reuses_exactly_one_locator() {
    let config = confluence_config();
    for invalid in [
        json!(null),
        json!(0),
        json!("false"),
        json!({}),
        json!(["flag-marker"]),
    ] {
        let error = page_read::parse(
            "page.view",
            &json!({"pageId":"123456","includePageProperties":invalid}),
            &config,
        )
        .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
        assert!(!format!("{error:?}").contains("flag-marker"));
    }
}

#[tokio::test]
async fn current_page_properties_use_one_source_and_keep_complete_macros() {
    let markup = DETAILS.repeat(2);
    let server = serve(json!({"storage":{"representation":"storage","value":markup}})).await;
    let request = |include: bool, format| {
        InvocationBuilder::from(invocation(
            "page.view",
            json!({
                "pageId":"123456","includePageProperties":include
            }),
        ))
        .output_content_format(format)
        .build()
    };
    let reader = provider(&server, "storage", 65536);
    for format in [
        OutputContentFormat::Markdown,
        OutputContentFormat::Text,
        OutputContentFormat::Storage,
    ] {
        let base = reader
            .invoke_fixture(request(false, format))
            .await
            .unwrap()
            .result;
        let raw = reader
            .invoke_fixture(request(true, format))
            .await
            .unwrap()
            .result;
        assert_eq!(base["body"], raw["body"]);
        assert!(base.get("pageProperties").is_none());
        assert_eq!(raw["pagePropertiesStatus"], "complete");
        assert_eq!(raw["hiddenPagePropertiesCount"], 0);
        let block = json!({"id":"contacts","orientation":"vertical","rows":[
            {"key":"Owner","value":"@Alex","mentions":[{"accountId":"example-1","label":"@Alex","displayName":null}]},
            {"key":"Backup","value":"[user]","mentions":[{"accountId":"example-2","label":null,"displayName":null}]}
        ]});
        assert_eq!(raw["pageProperties"], json!([block, block]));
        let final_result = selected(&reader, raw.clone(), format);
        let len = |value: &Value| serde_json::to_vec(value).unwrap().len() as u64;
        let exact = len(&raw).max(len(&final_result));
        for (max, count) in [(exact, Some(2)), (exact - 1, Some(1)), (len(&base), None)] {
            let bounded = provider(&server, "storage", max);
            let limited = bounded
                .invoke_fixture(request(true, format))
                .await
                .unwrap()
                .result;
            assert_eq!(limited["body"], base["body"]);
            assert_eq!(limited["pageProperties"].as_array().map(Vec::len), count);
            if count == Some(1) {
                assert_eq!(limited["pagePropertiesStatus"], "limited");
                assert_eq!(limited["pageProperties"][0], block);
            }
            if count.is_none() {
                assert_eq!(limited, base);
            }
            assert!(len(&limited) <= max);
            assert!(len(&selected(&bounded, limited, format)) <= max);
        }
    }
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| request.method == "GET")
    );
}

#[tokio::test]
async fn missing_source_does_not_imply_a_successful_empty_scan() {
    let server = serve(json!({})).await;
    for source in ["", "storage", "atlas_doc_format"] {
        let outcome = provider(&server, source, 65536)
            .invoke_fixture(invocation(
                "page.view",
                json!({"pageId":"123456","includePageProperties":true}),
            ))
            .await
            .unwrap();
        assert!(outcome.result.get("body").is_none());
        assert_eq!(outcome.result["pageProperties"], json!([]));
        assert_eq!(outcome.result["pagePropertiesStatus"], "unavailable");
        assert_eq!(outcome.result["hiddenPagePropertiesCount"], 0);
    }
}

fn resolve(format: OutputContentFormat, properties: bool) -> ProviderInvocation {
    InvocationBuilder::from(invocation(
        "page.view",
        json!({
            "pageId":"123456","includePageProperties":properties,"resolveMentions":true
        }),
    ))
    .authorize_companion_read("page.mentions.view")
    .output_content_format(format)
    .build()
}

async fn directory(server: &MockServer, users: Value) {
    Mock::given(method("POST"))
        .and(path("/wiki/api/v2/users-bulk"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results":users})))
        .mount(server)
        .await;
}

fn direct() -> ProviderInvocation {
    InvocationBuilder::from(invocation("page.mentions.view", json!({"pageId":"123456"})))
        .authorize_companion_read("page.view")
        .build()
}

#[test]
fn only_view_accepts_options_and_neither_action_accepts_supplied_ids() {
    let config = confluence_config();
    for action in ["page.view", "page.mentions.view"] {
        for extra in [
            json!({"accountIds":["test-user"]}),
            json!({"resolvedUsers":[]}),
            json!({"resolveMentions":null}),
            json!({"resolveMentions":"true"}),
            json!({"resolveMentions":0}),
            json!({"resolveMentions":[]}),
        ] {
            let mut inputs = extra;
            inputs["pageId"] = json!("123456");
            assert_eq!(
                page_read::parse(action, &inputs, &config)
                    .unwrap_err()
                    .reason_code(),
                ReasonCode::InputInvalid
            );
        }
    }
    for flag in ["includePageProperties", "resolveMentions"] {
        assert!(
            page_read::parse(
                "page.mentions.view",
                &json!({"pageId":"123456",flag:false}),
                &config
            )
            .is_err()
        );
    }
}

#[tokio::test]
async fn directory_preserves_candidate_order_and_native_source_and_marks_unresolved_people() {
    let doc = json!({"version":1,"type":"doc","content":[{"type":"paragraph","content":[
        {"type":"mention","attrs":{"id":"z","text":"@Source"}},
        {"type":"mention","attrs":{"id":"z"}},
        {"type":"mention","attrs":{"id":"a"}},
        {"type":"mention","attrs":{"id":"z"}},
        {"type":"mention","attrs":{"id":"b"}}
    ]}]});
    let server = serve(
        json!({"atlas_doc_format":{"representation":"atlas_doc_format","value":doc.to_string()}}),
    )
    .await;
    let first = json!({"accountId":"z","displayName":"Zed Example"});
    let next = json!({"accountId":"a","displayName":"Avery Example"});
    directory(&server, json!([next, first])).await;
    let reader = provider(&server, "atlas_doc_format", 65536);
    let expected = json!({"status":"partial","reason":"unresolved","users":[first,next]});
    for format in [
        OutputContentFormat::Adf,
        OutputContentFormat::Markdown,
        OutputContentFormat::Text,
    ] {
        let raw = reader
            .invoke_fixture(resolve(format, false))
            .await
            .unwrap()
            .result;
        assert_eq!(raw["mentionResolution"], expected);
        assert!(raw.get("pageProperties").is_none());
        assert_eq!(
            raw["body"].get("resolvedUsers").is_some(),
            format != OutputContentFormat::Adf
        );
        let result = selected(&reader, raw, format);
        assert!(result["body"].get("resolvedUsers").is_none());
        if format == OutputContentFormat::Adf {
            assert_eq!(result["body"]["value"], doc);
        } else {
            let value = result["body"]["value"].as_str().unwrap();
            assert!(
                value.contains("@Source")
                    && value.contains("Avery Example")
                    && value.contains("[user]"),
                "{value}"
            );
            assert_eq!(value.matches("Zed Example").count(), 2);
        }
    }
    let result = reader.invoke_fixture(direct()).await.unwrap().result;
    assert_eq!(
        result,
        json!({"id":"123456","version":3,"mentionResolution":expected})
    );
    let requests = server.received_requests().await.unwrap();
    let posts: Vec<_> = requests.iter().filter(|r| r.method == "POST").collect();
    assert_eq!(posts.len(), 4);
    for request in posts {
        assert_eq!(
            request.body_json::<Value>().unwrap(),
            json!({"accountIds":["z","a","b"]})
        );
    }
}

#[tokio::test]
async fn local_properties_survive_both_enrichment_overflow_and_no_status_headroom() {
    let server = serve(json!({"storage":{"representation":"storage","value":DETAILS}})).await;
    let user = json!({"accountId":"example-2","displayName":"Long".repeat(110)});
    directory(&server, json!([user])).await;
    let reader = provider(&server, "storage", 65536);
    let len = |v: &Value| serde_json::to_vec(v).unwrap().len() as u64;
    for format in [
        OutputContentFormat::Markdown,
        OutputContentFormat::Text,
        OutputContentFormat::Storage,
    ] {
        let local = reader
            .invoke_fixture(
                InvocationBuilder::from(invocation(
                    "page.view",
                    json!({
                        "pageId":"123456","includePageProperties":true
                    }),
                ))
                .output_content_format(format)
                .build(),
            )
            .await
            .unwrap()
            .result;
        let bytes = len(&local).max(len(&selected(&reader, local.clone(), format)));
        let exact = provider(&server, "storage", bytes);
        assert_eq!(
            exact
                .invoke_fixture(resolve(format, true))
                .await
                .unwrap()
                .result,
            local
        );
        let narrow = provider(&server, "storage", bytes + 128);
        let mut limited = narrow
            .invoke_fixture(resolve(format, true))
            .await
            .unwrap()
            .result;
        assert_eq!(
            limited
                .as_object_mut()
                .unwrap()
                .remove("mentionResolution")
                .unwrap(),
            json!({"status":"unavailable","reason":"limited","users":[]})
        );
        assert_eq!(limited, local);
        let full = reader
            .invoke_fixture(resolve(format, true))
            .await
            .unwrap()
            .result;
        assert_eq!(
            full["mentionResolution"],
            json!({"status":"complete","users":[user]})
        );
        assert_eq!(
            full["pageProperties"][0]["rows"][1]["mentions"][0]["displayName"],
            user["displayName"]
        );
        let delivered = selected(&reader, full, format);
        if format == OutputContentFormat::Storage {
            assert_eq!(delivered["body"]["value"], DETAILS);
        }
    }
    let direct_result = provider(&server, "storage", 180)
        .invoke_fixture(direct())
        .await
        .unwrap()
        .result;
    assert_eq!(direct_result["mentionResolution"]["reason"], "limited");
    assert!(
        provider(&server, "storage", 50)
            .invoke_fixture(direct())
            .await
            .is_err()
    );
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method == "POST")
            .count(),
        7
    );
}

#[tokio::test]
async fn repeated_name_growth_can_fail_only_the_enriched_presentation() {
    let source = r#"<ri:user ri:account-id="example-2"/>"#.repeat(30);
    let server = serve(json!({"storage":{"representation":"storage","value":source}})).await;
    directory(
        &server,
        json!([{"accountId":"example-2","displayName":"Team".repeat(120)}]),
    )
    .await;
    let mut reader = provider(&server, "storage", 65536);
    reader.config.content.max_body_bytes = source.len() as u64 + 1;
    let format = OutputContentFormat::Text;
    let result = reader
        .invoke_fixture(resolve(format, false))
        .await
        .unwrap()
        .result;
    assert_eq!(result["mentionResolution"]["reason"], "limited");
    assert!(result["body"].get("resolvedUsers").is_none());
    assert_eq!(
        selected(&reader, result, format)["body"]["value"]
            .as_str()
            .unwrap()
            .matches("[user]")
            .count(),
        30
    );
}

#[tokio::test]
async fn capped_batch_reports_partial_and_uses_only_the_first_hundred_once() {
    let source = (0..101)
        .map(|index| format!(r#"<ri:user ri:account-id="example-{index}"/>"#))
        .collect::<String>();
    let server = serve(json!({"storage":{"representation":"storage","value":source}})).await;
    directory(
        &server,
        json!([{"accountId":"example-1","displayName":"Alex"}]),
    )
    .await;
    let mut reader = provider(&server, "storage", 65536);
    reader.config.content.max_body_bytes = source.len() as u64;
    let result = reader.invoke_fixture(direct()).await.unwrap().result;
    assert_eq!(result["mentionResolution"]["status"], "partial");
    assert_eq!(result["mentionResolution"]["reason"], "limited");
    let requests = server.received_requests().await.unwrap();
    let posts: Vec<_> = requests.iter().filter(|r| r.method == "POST").collect();
    assert_eq!(posts.len(), 1);
    let body = posts[0].body_json::<Value>().unwrap();
    assert_eq!(
        body["accountIds"],
        json!(
            (0..100)
                .map(|index| format!("example-{index}"))
                .collect::<Vec<_>>()
        )
    );
}

#[tokio::test]
async fn no_body_or_no_missing_labels_never_queries_the_directory() {
    for (body, status) in [
        (
            json!({}),
            json!({"status":"unavailable","reason":"no_body","users":[]}),
        ),
        (
            json!({"storage":{"representation":"storage","value":"<p>Page</p>"}}),
            json!({"status":"not_needed","users":[]}),
        ),
    ] {
        let server = serve(body).await;
        let reader = provider(&server, "storage", 65536);
        for request in [
            direct(),
            invocation(
                "page.view",
                json!({"pageId":"123456","resolveMentions":true}),
            ),
        ] {
            let result = reader.invoke_fixture(request).await.unwrap().result;
            assert_eq!(result["mentionResolution"], status);
        }
        assert!(
            !server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|r| r.method == "POST")
        );
    }
}
