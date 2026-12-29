//! Compare prepared stdio detail to the full caller catalog projection at
//! the HTTP boundary, including callers that cannot see a catalog action.
use super::*;
use crate::tests::mcp::{ContentProvider, Fixture, TOKEN_A, names};
use agent_access_core::mcp::{
    self as projection, McpView, OutputSchemas, ProjectionMode, ToolRegistry,
};
use agent_access_provider::presentation::OutputContentFormat;

const DESCRIBE: &str = "/v1/spec/catalog?format=stdio-v1&op=describe";

async fn detail(fixture: &Fixture, action: &str, options: &str) -> Value {
    let uri = format!("{DESCRIBE}&targetService=fake&action={action}&{options}");
    let response = spec_get(fixture.app.clone(), &uri, "stdio-detail", Some(TOKEN_A)).await;
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let length = response.headers()["content-length"]
        .to_str()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), length)
        .await
        .unwrap();
    assert_eq!(bytes.len(), length);
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn describe_matches_the_caller_projection_without_http_mcp() {
    let fixture = Fixture::with_providers(
        |config| config.mcp = Default::default(),
        [Arc::new(ContentProvider::default())],
    )
    .await;
    let raw = response_json(
        spec_get(
            fixture.app.clone(),
            "/v1/spec/catalog",
            "canonical",
            Some(TOKEN_A),
        )
        .await,
    )
    .await;
    let canonical = catalog_action(&raw, "fake", "echo");
    assert_eq!(canonical["defaultOutputContentFormat"], "text");
    for (view, schemas, preference, expected) in [
        (McpView::Aggregate, OutputSchemas::On, None, "text"),
        (
            McpView::Service("fake".into()),
            OutputSchemas::Off,
            Some(OutputContentFormat::Markdown),
            "markdown",
        ),
        (
            McpView::Aggregate,
            OutputSchemas::On,
            Some(OutputContentFormat::Storage),
            "markdown",
        ),
    ] {
        let mut options = format!("outputSchemas={}", schemas.as_str());
        if let Some(service) = view.service() {
            options.push_str(&format!("&service={service}"));
        }
        if let Some(format) = preference {
            options.push_str(&format!(
                "&preferredOutputContentFormat={}",
                format.as_str()
            ));
        }
        let reply = detail(&fixture, "echo", &options).await;
        let mut catalog: agent_access_core::ApiCatalog =
            serde_json::from_value(raw.clone()).unwrap();
        projection::apply_output_content_preference(&mut catalog, preference);
        let registry = ToolRegistry::build(
            &catalog,
            &view,
            ProjectionMode::Stdio,
            schemas,
            projection::STDIO_MAX_CATALOG_BYTES,
        )
        .unwrap();
        let spec = &catalog.services[0].actions[0];
        let mut action = canonical.clone();
        projection::merge_action_content_detail(&mut action, spec);
        let expected_detail = registry.describe_action("fake", spec, action);
        assert_eq!(
            reply["result"]["detail"]["defaultOutputContentFormat"],
            expected
        );
        assert_eq!(
            reply,
            json!({
                "format":"stdio-v1","service":view.service(),
                "result":{"op":"describe","targetService":"fake","action":"echo","detail":expected_detail}
            })
        );
    }
}

#[tokio::test]
async fn describe_retains_naming_diagnostics_only_for_visible_conflicts() {
    let fixture = Fixture::new(|config| names::configure(config, true)).await;
    for mode in ["on", "off"] {
        let reply = detail(&fixture, "item.read", &format!("outputSchemas={mode}")).await;
        let action = &reply["result"]["detail"];
        assert_eq!(action["mcpToolUnavailable"], "name_conflict");
        assert!(action.get("mcpTool").is_none());
        assert!(!reply.to_string().contains("item_read"));
        assert_eq!(action.get("resultSchemas").is_some(), mode == "on");
    }
    let scoped = detail(&fixture, "item.read", "outputSchemas=on&service=fake").await;
    let action = &scoped["result"]["detail"];
    assert_eq!(action["mcpTool"]["name"], "item.read");
    assert!(action.get("mcpToolUnavailable").is_none());
    assert!(action.get("scopedMcpName").is_none());
    let long = detail(&fixture, &"a".repeat(124), "outputSchemas=off").await;
    assert_eq!(
        long["result"]["detail"]["mcpToolUnavailable"],
        "name_too_long"
    );

    let restricted = Fixture::new(|config| {
        names::configure(config, true);
        config.policy.grants[0]
            .actions
            .retain(|name| name != "item_read");
    })
    .await;
    let reply = detail(&restricted, "item.read", "outputSchemas=on").await;
    assert_eq!(
        reply["result"]["detail"]["mcpTool"]["name"],
        "fake_item_read"
    );
}

#[tokio::test]
async fn describe_requires_both_service_and_caller_catalog_visibility() {
    let fixture = spec_agent_fixture(&["gitlab_git"], true).await;
    for (service, action) in [
        ("fake", "echo"),
        ("gitlab_git", "repo.fetch"),
        ("missing", "echo"),
    ] {
        let uri = format!("{DESCRIBE}&outputSchemas=off&targetService={service}&action={action}");
        let response = spec_get(
            fixture.app.clone(),
            &uri,
            "hidden-detail",
            Some(&fixture.agent_token),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = response_json(response).await;
        assert_eq!(body["reasonCode"], "service_action_denied");
        assert_eq!(
            body["error"]["message"],
            "service is not visible for this identity"
        );
        assert!(body["result"].is_null());
    }

    let visible = spec_agent_fixture(&["fake"], false).await;
    let missing = format!("{DESCRIBE}&outputSchemas=off&targetService=fake&action=missing");
    let response = spec_get(
        visible.app,
        &missing,
        "missing-action",
        Some(&visible.agent_token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_json(response).await;
    assert_eq!(body["reasonCode"], "input_invalid");
    assert_eq!(
        body["error"]["message"],
        "action is not visible or does not exist"
    );

    let uri = format!("{DESCRIBE}&outputSchemas=on&targetService=fake&action=echo");
    let unauthorized = spec_get(fixture.app, &uri, "no-identity", None).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    let manage = spec_token_fixture(
        &[],
        false,
        agent_access_core::BrokerTokenClass::UserManage,
        false,
    )
    .await;
    let denied = spec_get(manage.app, &uri, "no-catalog", Some(&manage.agent_token)).await;
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
    let body = response_json(denied).await;
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("caller-visible catalog")
    );
    assert!(body["result"].is_null());
}
