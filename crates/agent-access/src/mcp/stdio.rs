//! The Broker selects and prepares tools. Local inputs are never part of discovery.
use super::tools;
use crate::discovery::{BrokerFailure, InputError};
use agent_access_core::mcp::{
    self, McpView, OutputSchemas, STDIO_CURSOR_ERROR, STDIO_FORMAT, STDIO_PAGE_SIZE,
    STDIO_VIEW_ERROR, StdioFormat, StdioReply, StdioResult, StdioTarget,
};
use anyhow::{Result, bail, ensure};
use rmcp::{
    ErrorData,
    model::{CacheScope, ListToolsResult, Tool},
};
use serde_json::Value;

const UNSUPPORTED: &str =
    "Broker does not support stdio-v1; upgrade the Broker before using this CLI";
const INVALID: &str = "invalid broker stdio-v1 response";

async fn request(
    settings: &crate::ResolvedCliSettings,
    view: &McpView,
    output_schemas: OutputSchemas,
    op: &str,
    parameters: &[(&str, &str)],
) -> Result<StdioResult<Tool>> {
    let client = tools::mcp_http_client(settings, false)?;
    let mut query = vec![
        ("format", STDIO_FORMAT),
        ("op", op),
        ("outputSchemas", output_schemas.as_str()),
    ];
    if let Some(service) = view.service() {
        query.push(("service", service));
    }
    if let Some(preference) = settings.preferred_output_content_format {
        query.push(("preferredOutputContentFormat", preference.as_str()));
    }
    query.extend_from_slice(parameters);
    let response = crate::request_builder(
        client
            .get(crate::endpoint(&settings.url, "/v1/spec/catalog")?)
            .query(&query),
        settings,
    )
    .send()
    .await
    .map_err(|_| anyhow::anyhow!("broker catalog request failed"))?;

    if response.status().is_client_error() || response.status().is_server_error() {
        let (status, body) = tools::decode_json(response, crate::ResponseShape::Object).await?;
        if status == 400 && body["reasonCode"] == "input_invalid" {
            let message = body["error"]["message"].as_str().unwrap_or_default();
            match message {
                "format must be json" => bail!(UNSUPPORTED),
                STDIO_VIEW_ERROR | mcp::STDIO_RESPONSE_LIMIT | mcp::CATALOG_WORK_LIMIT => {
                    bail!("{message}")
                }
                STDIO_CURSOR_ERROR if op == "list" => return Err(InputError(message.into()).into()),
                mcp::STDIO_ACTION_ERROR | mcp::STDIO_DETAIL_ERROR | mcp::STDIO_SELECTION_ERROR
                    if op == "describe" =>
                {
                    return Err(InputError(message.into()).into());
                }
                mcp::STDIO_SELECTION_ERROR => bail!("{message}"),
                _ => {}
            }
        }
        if op == "describe" {
            return Err(BrokerFailure { status, body }.into());
        }
        match (status, body["reasonCode"].as_str()) {
            (503, Some("managed_store_unavailable")) => {
                bail!("broker catalog unavailable (HTTP 503, managed_store_unavailable)")
            }
            (409, Some("version_conflict")) => {
                bail!("broker catalog changed (HTTP 409, version_conflict). Restart discovery")
            }
            _ => bail!("broker catalog request rejected (HTTP {status})"),
        }
    }

    // Decode the single bounded page directly into SDK tools. Never retry as
    // an ordinary catalog, even if an old Broker ignores the new parameters.
    let (status, bytes) = tools::read_json_bytes(response, "broker response stalled").await?;
    ensure!(status == 200, INVALID);
    let reply: StdioReply<Tool> = serde_json::from_slice(&bytes).map_err(|error| {
        #[derive(serde::Deserialize)]
        struct Version {
            format: Option<String>,
        }
        if error.is_syntax() || error.is_eof() {
            anyhow::anyhow!("broker response is not valid JSON")
        } else if serde_json::from_slice::<Version>(&bytes)
            .is_ok_and(|value| value.format.as_deref() != Some(STDIO_FORMAT))
        {
            anyhow::anyhow!(UNSUPPORTED)
        } else {
            anyhow::anyhow!(INVALID)
        }
    })?;
    ensure!(matches!(reply.format, StdioFormat::V1), UNSUPPORTED);
    ensure!(reply.service.as_deref() == view.service(), INVALID);
    Ok(reply.result)
}

pub(super) async fn list(
    settings: &crate::ResolvedCliSettings,
    view: &McpView,
    output_schemas: OutputSchemas,
    cursor: Option<&str>,
) -> Result<ListToolsResult, ErrorData> {
    if cursor.is_some_and(|value| value.is_empty() || value.len() > 64) {
        return Err(ErrorData::invalid_params(STDIO_CURSOR_ERROR, None));
    }
    let params = cursor.map(|value| ("cursor", value));
    let reply = request(settings, view, output_schemas, "list", params.as_slice())
        .await
        .map_err(|error| {
            if error.is::<InputError>() {
                ErrorData::invalid_params(STDIO_CURSOR_ERROR, None)
            } else {
                ErrorData::internal_error(error.to_string(), None)
            }
        })?;
    let StdioResult::List { tools, next_cursor } = reply else {
        return Err(ErrorData::internal_error(INVALID, None));
    };
    if tools.len() > STDIO_PAGE_SIZE
        || next_cursor.as_deref().is_some_and(|next| {
            next.is_empty() || next.len() > 64 || Some(next) == cursor || tools.is_empty()
        })
        || !tools.is_sorted_by(|a, b| a.name < b.name)
        || tools
            .iter()
            .any(|tool| !valid_tool(tool, view, output_schemas))
    {
        return Err(ErrorData::internal_error(INVALID, None));
    }
    let mut result = ListToolsResult::with_all_items(tools)
        .with_ttl_ms(0)
        .with_cache_scope(CacheScope::Private);
    result.next_cursor = next_cursor;
    Ok(result)
}

fn valid_tool(tool: &Tool, view: &McpView, output_schemas: OutputSchemas) -> bool {
    if !mcp::valid_scoped_name(&tool.name)
        || (output_schemas == OutputSchemas::Off && tool.output_schema.is_some())
    {
        return false;
    }
    let field = |key: &str| tool.meta.as_ref()?.get(key)?.as_str();
    let service = field("agent-access/service");
    let action = field("agent-access/action");
    if mcp::is_helper(&tool.name) {
        return service.is_none() && action.is_none();
    }
    let (Some(service), Some(action)) = (service, action) else {
        return false;
    };
    agent_access_provider::is_service_name(service)
        && agent_access_provider::is_action_name(action)
        && match view {
            McpView::Service(selected) => service == selected,
            McpView::Aggregate => tool.name == mcp::tool_name(service, action),
        }
}

pub(super) async fn resolve(
    settings: &crate::ResolvedCliSettings,
    view: &McpView,
    output_schemas: OutputSchemas,
    name: &str,
) -> Result<StdioTarget> {
    let StdioResult::Resolve {
        name: echoed,
        target,
    } = request(settings, view, output_schemas, "resolve", &[("name", name)]).await?
    else {
        bail!(INVALID);
    };
    ensure!(echoed == name, INVALID);
    match &target {
        StdioTarget::Unavailable => {}
        StdioTarget::Helper(helper) => ensure!(helper == name && mcp::is_helper(name), INVALID),
        StdioTarget::Action(action) => ensure!(action.validate(view, name).is_ok(), INVALID),
    }
    Ok(target)
}

pub(crate) async fn describe(
    settings: &crate::ResolvedCliSettings,
    view: &McpView,
    output_schemas: OutputSchemas,
    service: &str,
    action: &str,
) -> Result<Value> {
    let StdioResult::Describe {
        target_service,
        action: echoed,
        detail,
    } = request(
        settings,
        view,
        output_schemas,
        "describe",
        &[("targetService", service), ("action", action)],
    )
    .await?
    else {
        bail!(INVALID);
    };
    ensure!(
        target_service == service
            && echoed == action
            && view.service().is_none_or(|s| s == service)
            && detail["action"] == action
            && detail["service"] == service
            && (output_schemas == OutputSchemas::On
                || (detail.get("resultSchemas").is_none()
                    && detail["mcpTool"].get("outputSchema").is_none())),
        INVALID
    );
    Ok(detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tests::settings;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param, query_param_is_missing},
    };

    fn page(name: &str, cursor: Option<&str>) -> Value {
        json!({"format":"stdio-v1","service":null,"result":{
            "op":"list","nextCursor":cursor,
            "tools":[{"name":name, "inputSchema":{"type":"object"}}]
        }})
    }

    fn denial(message: &str) -> Value {
        json!({"agentRequestId":"a","brokerRequestId":"b","decision":"deny",
            "reasonCode":"input_invalid","error":{"message":message}})
    }

    #[tokio::test]
    async fn short_pages_pass_opaque_cursors_unchanged_and_reauthenticate() {
        let server = MockServer::start().await;
        let mut settings = settings(&server);
        settings.preferred_output_content_format =
            Some(agent_access_provider::presentation::OutputContentFormat::Markdown);
        let cursor = "opaque:1+3/==";
        for (name, token, first) in [
            ("actions_list", "broker-secret", true),
            ("services_list", "new-token", false),
        ] {
            let mock = Mock::given(method("GET"))
                .and(path("/v1/spec/catalog"))
                .and(header("X-Agent-Access-Identity-Token", token))
                .and(query_param("format", "stdio-v1"))
                .and(query_param("op", "list"))
                .and(query_param("outputSchemas", "off"))
                .and(query_param("preferredOutputContentFormat", "markdown"))
                .and(query_param_is_missing("service"));
            let mock = if first {
                mock.and(query_param_is_missing("cursor"))
            } else {
                mock.and(query_param("cursor", cursor))
            };
            mock.respond_with(
                ResponseTemplate::new(200).set_body_json(page(name, first.then_some(cursor))),
            )
            .expect(1)
            .mount(&server)
            .await;
        }
        let first = list(&settings, &McpView::Aggregate, OutputSchemas::Off, None)
            .await
            .unwrap();
        assert_eq!(first.tools.len(), 1);
        assert_eq!(first.tools[0].name, "actions_list");
        assert_eq!(first.ttl_ms, Some(0));
        assert_eq!(first.cache_scope, Some(CacheScope::Private));
        assert_eq!(first.next_cursor.as_deref(), Some(cursor));
        settings.token = Some("new-token".into());
        let second = list(
            &settings,
            &McpView::Aggregate,
            OutputSchemas::Off,
            first.next_cursor.as_deref(),
        )
        .await
        .unwrap();
        assert_eq!(second.tools[0].name, "services_list");
        assert!(second.next_cursor.is_none());
        server.verify().await;
    }

    #[tokio::test]
    async fn stale_page_requires_a_client_restart_without_retry() {
        let server = MockServer::start().await;
        for cursor in ["", &"x".repeat(65)] {
            let error = list(
                &settings(&server),
                &McpView::Aggregate,
                OutputSchemas::On,
                Some(cursor),
            )
            .await
            .unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        }
        Mock::given(method("GET"))
            .and(query_param("cursor", "stale"))
            .respond_with(ResponseTemplate::new(400).set_body_json(denial(STDIO_CURSOR_ERROR)))
            .expect(1)
            .mount(&server)
            .await;
        let error = list(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            Some("stale"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(error.message, STDIO_CURSOR_ERROR);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn public_refusals_are_distinct_without_echoing_arbitrary_broker_text() {
        for (message, expected) in [
            (mcp::STDIO_RESPONSE_LIMIT, mcp::STDIO_RESPONSE_LIMIT),
            (mcp::CATALOG_WORK_LIMIT, mcp::CATALOG_WORK_LIMIT),
            (mcp::STDIO_SELECTION_ERROR, mcp::STDIO_SELECTION_ERROR),
            (
                "internal details",
                "broker catalog request rejected (HTTP 400)",
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(400).set_body_json(denial(message)))
                .expect(2)
                .mount(&server)
                .await;
            let settings = settings(&server);
            let view = McpView::Aggregate;
            let list_error = list(&settings, &view, OutputSchemas::Off, None)
                .await
                .unwrap_err();
            assert_eq!(list_error.message, expected);
            let error = resolve(&settings, &view, OutputSchemas::Off, "fake_echo")
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
    }

    #[tokio::test]
    async fn stale_policy_refusal_reaches_the_client_without_retry_or_private_details() {
        let server = MockServer::start().await;
        let mut body = denial("internal details");
        body["reasonCode"] = json!("managed_store_unavailable");
        body["decision"] = json!("error");
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
        let error = list(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::Off,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.message,
            "broker catalog unavailable (HTTP 503, managed_store_unavailable)"
        );
    }

    #[tokio::test]
    async fn reject_old_brokers_and_mismatched_resolutions_without_replaying() {
        let valid = json!({"format":"stdio-v1", "service":"jira-team","result":{
            "op":"resolve","name":"actions_list","target":{"helper":"actions_list"}
        }});
        let mut wrong_view = valid.clone();
        wrong_view["service"] = json!(null);
        let mut wrong_name = valid.clone();
        wrong_name["result"]["name"] = json!("other");
        let mut wrong_helper = valid.clone();
        wrong_helper["result"]["target"]["helper"] = json!("actions_describe");
        let mut future = valid;
        future["format"] = json!("stdio-v2");
        for (status, body, expected) in [
            (400, denial("format must be json"), UNSUPPORTED),
            (
                200,
                json!({"version":agent_access_core::API_CATALOG_VERSION,"services":[]}),
                UNSUPPORTED,
            ),
            (200, future, UNSUPPORTED),
            (200, wrong_view, INVALID),
            (200, wrong_name, INVALID),
            (200, wrong_helper, INVALID),
            (
                200,
                json!({"format":"stdio-v1","service":"jira-team","result":{"op":"list","tools":[]}}),
                INVALID,
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(query_param("op", "resolve"))
                .and(query_param("service", "jira-team"))
                .respond_with(ResponseTemplate::new(status).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
            let error = resolve(
                &settings(&server),
                &McpView::Service("jira-team".into()),
                OutputSchemas::On,
                "actions_list",
            )
            .await
            .unwrap_err();
            assert_eq!(error.to_string(), expected);
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn reject_foreign_malformed_or_overlong_pages_as_a_whole() {
        let mut oversized = page("actions_list", None);
        oversized["result"]["tools"] = Value::Array((0..=STDIO_PAGE_SIZE).map(|i| json!({
            "name":format!("team_read_{i:03}"), "inputSchema":{"type":"object"},
            "_meta":{"agent-access/service":"team", "agent-access/action":format!("read_{i:03}")}
        })).collect());
        let mut foreign = page("issue.view", None);
        foreign["service"] = json!("jira-team");
        foreign["result"]["tools"][0]["_meta"] = json!({
            "agent-access/service":"other", "agent-access/action":"issue.view"
        });
        let mut missing = page("actions_list", None);
        missing.as_object_mut().unwrap().remove("service");
        for (body, view) in [
            (oversized, McpView::Aggregate),
            (foreign, McpView::Service("jira-team".into())),
            (missing, McpView::Aggregate),
            (page("actions_list", Some("")), McpView::Aggregate),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
            let error = list(&settings(&server), &view, OutputSchemas::On, None)
                .await
                .unwrap_err();
            assert_eq!(error.message, INVALID);
        }
    }
}
