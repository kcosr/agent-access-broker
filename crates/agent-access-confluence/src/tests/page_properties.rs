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
