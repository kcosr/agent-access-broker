//! Synthetic HTTP replies for tests that need to control the upstream result.
//! Only the operation requested by the subprocess crosses the wire. The test
//! fixture uses the reference registry to supply real schemas and name rules.
use agent_access_core::{
    ApiCatalog,
    mcp::{
        self, McpView, OutputSchemas, ProjectionMode, StdioAction, StdioFormat, StdioReply,
        StdioResult, StdioTarget, ToolRegistry, ToolTarget,
    },
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{method, path, query_param},
};

pub async fn mount(server: &MockServer, source: Value) -> Arc<Mutex<Value>> {
    let current = Arc::new(Mutex::new(source));
    let source = current.clone();
    Mock::given(method("GET"))
        .and(path("/v1/spec/catalog"))
        .and(query_param("format", "stdio-v1"))
        .respond_with(move |request: &Request| {
            let source = source.lock().unwrap().clone();
            reply(request, serde_json::from_value(source).unwrap())
        })
        .mount(server)
        .await;
    current
}

fn reply(request: &Request, mut catalog: ApiCatalog) -> ResponseTemplate {
    let query = request.url.query_pairs().collect::<BTreeMap<_, _>>();
    let schemas = OutputSchemas::parse(&query["outputSchemas"]).unwrap();
    let preference = query
        .get("preferredOutputContentFormat")
        .map(|value| serde_json::from_value(json!(value)).unwrap());
    mcp::apply_output_content_preference(&mut catalog, preference);
    let service = query.get("service").map(ToString::to_string);
    let view = service.clone().map_or(McpView::Aggregate, McpView::Service);
    let registry = ToolRegistry::build(
        &catalog,
        &view,
        ProjectionMode::Stdio,
        schemas,
        mcp::STDIO_MAX_CATALOG_BYTES,
    )
    .unwrap();
    let spec = |service: &str, action: &str| {
        catalog
            .services
            .iter()
            .find(|s| s.service == service)
            .unwrap()
            .actions
            .iter()
            .find(|a| a.action == action)
            .unwrap()
    };
    let result = match query["op"].as_ref() {
        "list" => {
            // Simulate a byte-bound page ending before the 100-tool ceiling.
            // Only the fixture understands the continuation.
            const PAGE: usize = 97;
            let cursor = format!(
                "fixture.{}.{}",
                view.service().unwrap_or("all"),
                schemas.as_str()
            );
            let mut tools = registry.definitions();
            tools.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            let next_cursor = match query.get("cursor") {
                None if tools.len() > PAGE => {
                    tools.truncate(PAGE);
                    Some(cursor)
                }
                None => None,
                Some(received) if received.as_ref() == cursor.as_str() && tools.len() > PAGE => {
                    tools = tools.split_off(PAGE);
                    None
                }
                Some(_) => {
                    return ResponseTemplate::new(400).set_body_json(json!({
                        "agentRequestId":"a","brokerRequestId":"b","decision":"deny",
                        "reasonCode":"input_invalid","error":{"message":mcp::STDIO_CURSOR_ERROR}
                    }));
                }
            };
            StdioResult::List { tools, next_cursor }
        }
        "resolve" => {
            let name = query["name"].to_string();
            let target = match registry.resolve(&name) {
                Some(ToolTarget::Action { service, action }) => {
                    StdioTarget::Action(Box::new(StdioAction::new(service, spec(service, action))))
                }
                Some(ToolTarget::Helper(kind)) => StdioTarget::Helper(kind.as_str().into()),
                None => StdioTarget::Unavailable,
            };
            StdioResult::Resolve { name, target }
        }
        "describe" => {
            let target_service = query["targetService"].to_string();
            let action = query["action"].to_string();
            let selected = spec(&target_service, &action);
            let detail = registry.describe_action(&target_service, selected, json!(selected));
            StdioResult::Describe {
                target_service,
                action,
                detail,
            }
        }
        other => panic!("Unexpected stdio operation {other}"),
    };
    ResponseTemplate::new(200).set_body_json(StdioReply {
        format: StdioFormat::V1,
        service,
        result,
    })
}
