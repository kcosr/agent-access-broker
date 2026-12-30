//! Compare the prepared HTTP view with the original projection and SDK
//! serializer. The reference builder is used only by these wire fixtures.
use super::*;
use agent_access_core::mcp::{self as projection, McpView, ProjectionMode, ToolRegistry};
use agent_access_provider::presentation::OutputContentFormat;
use rmcp::model::Tool;

#[tokio::test]
async fn mcp_prepared_sdk_wire_matches_the_full_projection_in_both_views() {
    let fixture = Fixture::with_providers(|_| {}, vec![Arc::new(ContentProvider::default())]).await;
    let snapshot = fixture.state.current();
    let runtime = &snapshot.runtime;
    for (base, view) in [
        ("/mcp", McpView::Aggregate),
        ("/mcp/fake", McpView::Service("fake".into())),
    ] {
        let session = scoped::initialize(&fixture, base, TOKEN_A).await;
        let mut id = 30;
        for mode in [OutputSchemas::Off, OutputSchemas::On] {
            for preference in [
                None,
                Some(OutputContentFormat::Text),
                Some(OutputContentFormat::Markdown),
                Some(OutputContentFormat::Adf),
            ] {
                let mut uri = endpoint(base, Some(mode));
                if let Some(format) = preference {
                    uri.push_str("&preferredOutputContentFormat=");
                    uri.push_str(format.as_str());
                }
                let mut catalog = agent_access_core::empty_catalog(json!({}));
                catalog.services = runtime.api_services_all();
                projection::apply_output_content_preference(&mut catalog, preference);
                let registry = ToolRegistry::build(
                    &catalog,
                    &view,
                    ProjectionMode::Http,
                    mode,
                    runtime.config().mcp.max_catalog_bytes,
                )
                .unwrap();
                let mut expected = registry
                    .definitions()
                    .into_iter()
                    .map(|value| serde_json::from_value::<Tool>(value).unwrap())
                    .collect::<Vec<_>>();
                expected.sort_by(|left, right| left.name.cmp(&right.name));
                let listing =
                    content_formats::rpc(&fixture, &uri, &session, id, "tools/list", json!({}))
                        .await;
                id += 1;
                let actual: Vec<Tool> =
                    serde_json::from_value(listing["result"]["tools"].clone()).unwrap();
                assert_eq!(
                    serde_json::to_vec(&actual).unwrap(),
                    serde_json::to_vec(&expected).unwrap(),
                    "{uri}"
                );
            }
        }
    }
}

#[tokio::test]
async fn mcp_concurrent_oversized_details_refuse_in_both_copy_modes() {
    let fixture = Fixture::with_providers(
        |config| config.mcp.max_response_bytes = 64 * 1024,
        vec![Arc::new(CatalogProvider)],
    )
    .await;
    let aggregate = fixture.initialize().await;
    let scoped = scoped::initialize(&fixture, "/mcp/fake", TOKEN_A).await;
    for (name, arguments) in [
        ("services_describe", json!({"service":"fake"})),
        (
            "actions_describe",
            json!({"service":"fake","action":"echo"}),
        ),
    ] {
        let params = json!({"name":name,"arguments":arguments});
        let (plain, copied) = tokio::join!(
            content_formats::rpc(
                &fixture,
                "/mcp?outputSchemas=off&includeTextCopy=false",
                &aggregate,
                20,
                "tools/call",
                params.clone()
            ),
            content_formats::rpc(
                &fixture,
                "/mcp/fake?outputSchemas=on&includeTextCopy=true",
                &scoped,
                21,
                "tools/call",
                params
            ),
        );
        for (reply, text) in [(plain, false), (copied, true)] {
            let result = &reply["result"];
            assert_eq!(result["isError"], true);
            assert_eq!(
                result["structuredContent"]["error"]["message"],
                "Discovery result exceeds MCP response limit; use narrower discovery"
            );
            assert_eq!(result["content"].as_array().unwrap().is_empty(), !text);
            assert!(!reply.to_string().contains("PAGINATED_DOC_SENTINEL"));
        }
    }
    let summary = fixture
        .call(&aggregate, 22, "services_list", json!({}))
        .await;
    assert_eq!(
        structured(&summary)["services"][0]["actions"],
        json!(["echo"])
    );
}

#[tokio::test]
async fn mcp_cursor_tracks_live_credentials_policy_and_view_on_existing_sessions() {
    let fixture = Fixture::with_providers(
        |config| config.mcp.max_response_bytes = 64 * 1024,
        vec![Arc::new(CatalogProvider)],
    )
    .await;
    let aggregate = fixture.initialize().await;
    let scoped = fixture
        .initialize_at("/mcp/fake", fixture.selection, TOKEN_A, VERSION)
        .await;
    let first = fixture.rpc(&aggregate, 31, "tools/list", json!({})).await;
    let cursor = first["result"]["nextCursor"].as_str().unwrap();
    let request = json!({"cursor":cursor});
    let other_view = fixture
        .rpc_at(
            "/mcp/fake",
            fixture.selection,
            &scoped,
            32,
            "tools/list",
            request.clone(),
        )
        .await;
    assert_eq!(other_view["error"]["code"], -32602);
    let credential = fixture._directory.path().join("provider-token");
    let held = fixture._directory.path().join("held");
    std::fs::rename(&credential, &held).unwrap();
    let stale = fixture
        .rpc(&aggregate, 33, "tools/list", request.clone())
        .await;
    assert_eq!(stale["error"]["code"], -32602);
    let setup = fixture
        .rpc_at(
            "/mcp/fake",
            fixture.selection,
            &scoped,
            34,
            "tools/list",
            json!({}),
        )
        .await;
    let tools = setup["result"]["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    assert!(
        tools
            .iter()
            .all(|tool| projection::is_helper(tool["name"].as_str().unwrap()))
    );
    std::fs::rename(held, credential).unwrap();
    let restored = fixture
        .rpc(&aggregate, 35, "tools/list", request.clone())
        .await;
    assert!(restored["result"]["tools"].is_array());

    publish_reload(&fixture, |config| config.policy.grants.clear()).await;
    let stale = fixture.rpc(&aggregate, 36, "tools/list", request).await;
    assert_eq!(stale["error"]["code"], -32602);
    let current = fixture.rpc(&aggregate, 37, "tools/list", json!({})).await;
    assert!(
        current["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|tool| projection::is_helper(tool["name"].as_str().unwrap()))
    );
}
