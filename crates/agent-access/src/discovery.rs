//! Shared caller discovery for CLI and MCP. All resource policy is evaluated by the broker.
use agent_access_core::{ActionList, ResourceAccessDescription};
use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug)]
pub(crate) struct BrokerFailure {
    pub status: u16,
    pub body: Value,
}

#[derive(Debug)]
pub(crate) struct InputError(pub String);

impl std::fmt::Display for BrokerFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "broker discovery rejected (HTTP {})", self.status)
    }
}
impl std::error::Error for BrokerFailure {}
impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for InputError {}

fn input(result: Result<()>) -> Result<()> {
    result.map_err(|error| InputError(error.to_string()).into())
}

fn nonempty(name: &str, value: Option<&str>) -> Result<()> {
    if value == Some("") {
        return Err(InputError(format!("{name} must not be empty")).into());
    }
    Ok(())
}

async fn get(
    settings: &crate::ResolvedCliSettings,
    path: &str,
    query: &[(&str, String)],
    shape: crate::ResponseShape,
) -> Result<Value> {
    let client = crate::mcp::tools::mcp_http_client(settings, false)?;
    let response = crate::request_builder(
        client
            .get(crate::endpoint(&settings.url, path)?)
            .query(query),
        settings,
    )
    .send()
    .await
    .map_err(|_| anyhow::anyhow!("broker discovery request failed"))?;
    let (status, value) = crate::mcp::tools::decode_json(response, shape).await?;
    if status >= 400 {
        return Err(BrokerFailure {
            status,
            body: value,
        }
        .into());
    }
    Ok(value)
}

/// One bounded read for both auth status --access and stdio. Never forward
/// the surrounding account, groups or unscoped service limits to the client.
pub(crate) async fn caller_access(
    settings: &crate::ResolvedCliSettings,
    service: Option<&str>,
) -> Result<Value> {
    let mut query = vec![("include", "access".to_owned())];
    if let Some(service) = service {
        input(crate::validate_service_argument(service))?;
        query.push(("service", service.to_owned()));
    }
    let response = get(settings, "/v1/me", &query, crate::ResponseShape::Object)
        .await
        .map_err(|mut error| {
            // Preserve the HTTP status, but do not let an error envelope
            // smuggle the surrounding profile into either output path.
            if let Some(failure) = error.downcast_mut::<BrokerFailure>() {
                failure.body = serde_json::json!({"error":{"message":failure.to_string()}});
            }
            error
        })?;
    let Some(value) = response.get("access") else {
        bail!("Upgrade the Broker to read the caller's access summary.");
    };
    let invalid = || anyhow::anyhow!("invalid Broker caller access response");
    let principal = response["principal"].as_str().ok_or_else(invalid)?;
    if response["authenticated"] != true
        || value.get("service").is_some() != service.is_some()
        || value["profile"]
            .get("refreshIdleDeadline")
            .is_some_and(Value::is_null)
    {
        return Err(invalid());
    }
    let access =
        agent_access_core::access::AccessSummary::deserialize(value).map_err(|_| invalid())?;
    agent_access_core::mcp::validate_caller_access(&access, principal, service)?;
    serde_json::to_value(access).map_err(|_| invalid())
}

pub(crate) async fn services_list(
    settings: &crate::ResolvedCliSettings,
    prefix: Option<&str>,
    verbose: bool,
) -> Result<Value> {
    if !verbose {
        return services_summary(settings, None, prefix).await;
    }
    input(crate::validate_discovery_prefix(prefix))?;
    let value = get(settings, "/v1/services", &[], crate::ResponseShape::Array).await?;
    crate::project_service_list(
        value,
        &crate::DiscoveryListArgs {
            prefix: prefix.map(str::to_owned),
            verbose,
        },
    )
}

pub(crate) async fn services_summary(
    settings: &crate::ResolvedCliSettings,
    service: Option<&str>,
    prefix: Option<&str>,
) -> Result<Value> {
    input(crate::validate_discovery_prefix(prefix))?;
    let mut query = vec![("summary", "true".to_owned())];
    if let Some(service) = service {
        input(crate::validate_service_argument(service))?;
        query.push(("service", service.to_owned()));
    }
    if let Some(prefix) = prefix {
        query.push(("prefix", prefix.to_owned()));
    }
    let value = get(settings, "/v1/services", &query, crate::ResponseShape::Json).await?;
    if value.is_array() {
        bail!(
            "Broker does not support service summaries. Upgrade the Broker before using this CLI."
        );
    }
    validate_summary(&value, service, prefix)?;
    Ok(value)
}

// Validate the compact contract before returning the broker's original JSON,
// including for scoped stdio helpers that write their result to a file.
fn validate_summary(value: &Value, service: Option<&str>, prefix: Option<&str>) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Summary<'a> {
        #[serde(borrow)]
        services: Vec<Entry<'a>>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Entry<'a> {
        service: &'a str,
        #[serde(rename = "displayName")]
        _display_name: &'a str,
        surface: &'a str,
        actions: Vec<&'a str>,
        #[serde(rename = "availability")]
        _availability: agent_access_core::ServiceAvailability,
        #[serde(
            default,
            rename = "personalCredential",
            deserialize_with = "agent_access_core::mcp::deserialize_personal_credential"
        )]
        _personal_credential: Option<agent_access_core::access::PersonalCredential>,
    }
    let summary = Summary::deserialize(value)
        .map_err(|_| anyhow::anyhow!("invalid broker service summary"))?;
    if !summary.services.is_sorted_by(|a, b| a.service < b.service)
        || summary.services.iter().any(|entry| {
            entry.surface != "invoke"
                || !agent_access_provider::is_service_name(entry.service)
                || service.is_some_and(|name| name != entry.service)
                || prefix.is_some_and(|p| !entry.service.starts_with(p))
                || !entry.actions.is_sorted_by(|a, b| a < b)
                || entry
                    .actions
                    .iter()
                    .any(|name| !agent_access_provider::is_action_name(name))
        })
    {
        bail!("invalid broker service summary");
    }
    Ok(())
}

pub(crate) async fn service_describe(
    settings: &crate::ResolvedCliSettings,
    service: &str,
) -> Result<Value> {
    input(crate::validate_service_argument(service))?;
    let value = get(
        settings,
        &format!("/v1/services/{service}"),
        &[],
        crate::ResponseShape::Object,
    )
    .await?;
    let parsed = crate::parse_discovery_service(value)?;
    if parsed.capabilities.service != service {
        bail!("broker returned a different service");
    }
    Ok(parsed.raw)
}

pub(crate) async fn resource_access_describe(
    settings: &crate::ResolvedCliSettings,
    service: &str,
    action: Option<&str>,
    resource_type: Option<&str>,
    prefix: Option<&str>,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> Result<Value> {
    input(crate::validate_service_argument(service))?;
    input(crate::validate_discovery_prefix(prefix))?;
    nonempty("action", action)?;
    nonempty("cursor", cursor)?;
    nonempty("resource type", resource_type)?;
    if limit.is_some_and(|limit| !(1..=100).contains(&limit)) {
        return Err(InputError("limit must be between 1 and 100".into()).into());
    }
    let mut query = Vec::new();
    if let Some(action) = action {
        query.push(("action", action.to_owned()));
    }
    if let Some(resource_type) = resource_type {
        query.push(("resourceType", resource_type.to_owned()));
    }
    if let Some(prefix) = prefix {
        query.push(("prefix", prefix.to_owned()));
    }
    if let Some(limit) = limit {
        query.push(("limit", limit.to_string()));
    }
    if let Some(cursor) = cursor {
        query.push(("cursor", cursor.to_owned()));
    }
    let value = get(
        settings,
        &format!("/v1/services/{service}/resource-access"),
        &query,
        crate::ResponseShape::Object,
    )
    .await?;
    let page: ResourceAccessDescription = serde_json::from_value(value.clone()).map_err(|_| {
        anyhow::anyhow!(
            "this agent-access version does not support the Broker's resource-access response; upgrade agent-access to match the Broker"
        )
    })?;
    if page.service != service {
        bail!("broker returned a different service");
    }
    if page
        .live_listings
        .iter()
        .any(|listing| listing.service != page.service)
    {
        bail!("broker returned a live listing for a different service");
    }
    Ok(value)
}

pub(crate) async fn actions_list(
    settings: &crate::ResolvedCliSettings,
    service: &str,
    resource: Option<&str>,
    resource_type: Option<&str>,
    prefix: Option<&str>,
    verbose: bool,
) -> Result<Value> {
    input(crate::validate_service_argument(service))?;
    input(crate::validate_discovery_prefix(prefix))?;
    nonempty("resource", resource)?;
    nonempty("resource type", resource_type)?;
    if resource_type.is_some() && resource.is_none() {
        return Err(InputError("resource type requires a resource".into()).into());
    }
    let mut query = Vec::new();
    if let Some(resource_type) = resource_type {
        query.push(("resourceType", resource_type.to_owned()));
    }
    if let Some(prefix) = prefix {
        query.push(("prefix", prefix.to_owned()));
    }
    if let Some(resource) = resource {
        query.push(("resource", resource.to_owned()));
    }
    let value = get(
        settings,
        &format!("/v1/services/{service}/actions"),
        &query,
        crate::ResponseShape::Object,
    )
    .await?;
    let selected: ActionList = serde_json::from_value(value.clone())
        .map_err(|_| anyhow::anyhow!("invalid broker action list"))?;
    if selected.service != service || selected.resource.as_deref() != resource {
        bail!("broker returned a different discovery query");
    }
    if selected
        .actions
        .iter()
        .any(|action| !agent_access_provider::is_action_name(action))
    {
        bail!("broker returned an invalid action name");
    }
    if !verbose {
        return Ok(value);
    }
    // The selected names are authoritative: a second snapshot may only drop names.
    let raw = service_describe(settings, service).await?;
    let mut definitions = crate::discovery_actions(crate::parse_discovery_service(raw)?)?;
    definitions.retain(|(action, _)| selected.actions.contains(&action.action));
    definitions.sort_by(|(left, _), (right, _)| left.action.cmp(&right.action));
    Ok(Value::Array(
        definitions.into_iter().map(|(_, raw)| raw).collect(),
    ))
}

pub(crate) async fn action_describe(
    settings: &crate::ResolvedCliSettings,
    view: &agent_access_core::mcp::McpView,
    output_schemas: agent_access_core::mcp::OutputSchemas,
    service: &str,
    action: &str,
) -> Result<Value> {
    input(crate::validate_service_argument(service))?;
    if view.service().is_some_and(|selected| selected != service) {
        bail!("service is outside this MCP view");
    }
    input(crate::validate_action_argument(action))?;
    crate::mcp::stdio::describe(settings, view, output_schemas, service, action).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param},
    };

    fn settings(server: &MockServer) -> crate::ResolvedCliSettings {
        crate::ResolvedCliSettings {
            url: server.uri(),
            request_timeout_ms: 30_000,
            tls: Default::default(),
            token: Some("discovery-token".into()),
            token_from_literal_arg: false,
            identity_header: "X-Agent-Access-Identity-Token".into(),
            identity_scheme: "raw".into(),
            allow_insecure_broker_http: false,
            preferred_output_content_format: None,
        }
    }
    fn service(surface: &str) -> Value {
        json!({"service":"gitlab","displayName":"GitLab","surface":surface,"credentialVerificationSupported":true,"availability":{"state":"available","requirements":[],"message":"Locally available"},"scopeTypes":["repository"],"actions":[{
            "action":"repo.fetch","readOnly":true,"description":"Fetch repository","requiredScopeTypes":["repository"],"credentialModes":["service"],"lookupRequired":false,
            "documentation":{"examples":["extended usage detail"]},
            "inputSchema":{"type":"object","properties":{"project":{"type":"string"}},"additionalProperties":false},"futureField":"preserved"
        }]})
    }
    fn summary() -> Value {
        agent_access_core::mcp::project_service_list(json!([service("invoke")]), None, false)
            .unwrap()
    }
    async fn mount(server: &MockServer, route: &str, status: u16, body: Value) {
        Mock::given(method("GET"))
            .and(path(route))
            .and(header("X-Agent-Access-Identity-Token", "discovery-token"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(server)
            .await;
    }
    fn denial() -> Value {
        json!({"agentRequestId":"a","brokerRequestId":"b","decision":"deny","reasonCode":"service_action_denied"})
    }

    #[tokio::test]
    async fn nonverbose_services_request_compact_results_and_send_all_filters() {
        let server = MockServer::start().await;
        let client = settings(&server);
        mount(&server, "/v1/services", 200, summary()).await;
        assert_eq!(
            services_list(&client, None, false).await.unwrap(),
            summary()
        );
        assert_eq!(
            services_list(&client, Some("git"), false).await.unwrap(),
            summary()
        );
        assert_eq!(
            services_summary(&client, Some("gitlab"), Some("git"))
                .await
                .unwrap(),
            summary()
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].url.query(), Some("summary=true"));
        assert_eq!(requests[1].url.query(), Some("summary=true&prefix=git"));
        assert_eq!(
            requests[2].url.query(),
            Some("summary=true&service=gitlab&prefix=git")
        );

        server.reset().await;
        mount(&server, "/v1/services", 200, json!({"services":[]})).await;
        assert_eq!(
            services_summary(&client, Some("gitlab"), Some("+&x=1"))
                .await
                .unwrap(),
            json!({"services":[]})
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            requests[0].url.query(),
            Some("summary=true&service=gitlab&prefix=%2B%26x%3D1")
        );
    }

    #[tokio::test]
    async fn verbose_services_keep_full_array_and_compact_mode_never_falls_back() {
        let server = MockServer::start().await;
        let client = settings(&server);
        let full = json!([service("invoke")]);
        mount(&server, "/v1/services", 200, full.clone()).await;
        assert_eq!(
            services_list(&client, Some("git"), true).await.unwrap(),
            full
        );
        let error = services_list(&client, None, false).await.unwrap_err();
        assert!(error.to_string().contains("Upgrade the Broker"));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].url.query().is_none());
        assert_eq!(requests[1].url.query(), Some("summary=true"));

        server.reset().await;
        mount(&server, "/v1/services", 403, denial()).await;
        let error = services_list(&client, None, false).await.unwrap_err();
        assert_eq!(
            error.downcast_ref::<BrokerFailure>().unwrap().body,
            denial()
        );
    }

    #[test]
    fn compact_and_detailed_services_share_the_personal_credential_contract() {
        for credential in [
            json!({"kind":"token","state":"available","expiration":"never","expiresAt":null}),
            json!({"kind":"token","state":"available","expiration":"unknown","expiresAt":null}),
            json!({"kind":"token","state":"unavailable","expiration":"expired","expiresAt":"2027-01-06T01:30:00Z"}),
            json!({"kind":"oauth","state":"setup_required","expiration":"not_applicable","expiresAt":null}),
            json!({"kind":"oauth","state":"unavailable","expiration":"managed","expiresAt":null}),
        ] {
            let mut full = service("invoke");
            full["availability"]["state"] = json!("partial");
            full["personalCredential"] = credential.clone();
            let rows =
                agent_access_core::mcp::project_service_list(json!([full]), None, false).unwrap();
            validate_summary(&rows, None, None).unwrap();
            assert_eq!(rows["services"][0]["personalCredential"], credential);
            assert_eq!(rows["services"][0]["availability"]["state"], "partial");
            assert_eq!(
                crate::parse_discovery_service(full.clone()).unwrap().raw,
                full
            );
        }
        for malformed in [
            Value::Null,
            json!({"kind":"token","state":"available","expiration":"never"}),
            json!({"kind":"token","state":"available","expiration":"never","expiresAt":"2027-01-01T00:00:00Z"}),
            json!({"kind":"token","state":"available","expiration":"expired","expiresAt":"2027-01-01T00:00:00Z"}),
            json!({"kind":"token","state":"available","expiration":"scheduled","expiresAt":"invalid"}),
            json!({"kind":"token","state":"available","expiration":"managed","expiresAt":null}),
            json!({"kind":"oauth","state":"available","expiration":"never","expiresAt":null}),
            json!({"kind":"token","state":"available","expiration":"unknown","expiresAt":null,"services":["other"]}),
        ] {
            let mut compact = summary();
            compact["services"][0]["personalCredential"] = malformed.clone();
            let mut full = service("invoke");
            full["personalCredential"] = malformed;
            assert!(validate_summary(&compact, None, None).is_err());
            assert!(crate::parse_discovery_service(full).is_err());
        }
    }

    #[test]
    fn summary_rejects_out_of_view_or_malformed_rows_instead_of_filtering() {
        assert!(validate_summary(&summary(), Some("jira"), None).is_err());
        assert!(validate_summary(&summary(), None, Some("jira")).is_err());
        for (field, bad) in [
            ("availability", Value::Null),
            ("surface", json!("gateway")),
            ("service", json!("../gitlab")),
            ("actions", json!(["repo.fetch", "repo.fetch"])),
            ("actions", json!(["push", "fetch"])),
            ("actions", json!(["bad/name"])),
            ("actions", json!([{"action":"repo.fetch"}])),
            ("inputSchema", json!({})),
        ] {
            let mut value = summary();
            value["services"][0][field] = bad;
            assert!(validate_summary(&value, None, None).is_err(), "{field}");
        }
        let mut unavailable = summary();
        unavailable["services"][0]["actions"] = json!([]);
        unavailable["services"][0]["availability"]["state"] = json!("unknown");
        validate_summary(&unavailable, Some("gitlab"), None).unwrap();
    }

    #[tokio::test]
    async fn describe_requests_the_matching_view_and_returns_the_selected_detail_once() {
        use agent_access_core::mcp::{McpView, OutputSchemas};
        use agent_access_provider::presentation::OutputContentFormat;
        let server = MockServer::start().await;
        for (view, schemas) in [
            (McpView::Aggregate, OutputSchemas::On),
            (McpView::Service("gitlab".into()), OutputSchemas::Off),
        ] {
            server.reset().await;
            let mut client = settings(&server);
            client.preferred_output_content_format = Some(OutputContentFormat::Text);
            let mut detail = service("invoke")["actions"][0].clone();
            detail["service"] = json!("gitlab");
            detail["io"] = json!({"type":"json"});
            detail["sensitiveOutputPointers"] = json!(["/result/token"]);
            detail["mcpTool"] = json!({"name": if view.service().is_some() {"OriginalToolName"} else {"gitlab_repo_fetch"},
                "inputSchema": {"type":"object","description":"prepared by broker"}});
            if schemas == OutputSchemas::On {
                detail["mcpTool"]["outputSchema"] = json!({"type":"object"});
            }
            mount(&server, "/v1/spec/catalog", 200, json!({
                "format":"stdio-v1","service":view.service(),
                "result":{"op":"describe","targetService":"gitlab","action":"repo.fetch","detail":detail}
            })).await;
            let response = action_describe(&client, &view, schemas, "gitlab", "repo.fetch")
                .await
                .unwrap();
            assert_eq!(response, detail);
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            let mut fields = vec![
                ("format", "stdio-v1"),
                ("op", "describe"),
                ("outputSchemas", schemas.as_str()),
                ("preferredOutputContentFormat", "text"),
                ("targetService", "gitlab"),
                ("action", "repo.fetch"),
            ];
            if let Some(name) = view.service() {
                fields.push(("service", name));
            }
            let query = requests[0].url.query_pairs().collect::<Vec<_>>();
            assert_eq!(query.len(), fields.len());
            for (key, value) in fields {
                assert!(query.iter().any(|(k, v)| k == key && v == value), "{key}");
            }
        }
    }

    #[tokio::test]
    async fn describe_checks_inputs_before_discovery_and_preserves_broker_failures() {
        use agent_access_core::mcp::{McpView, OutputSchemas};
        let server = MockServer::start().await;
        let client = settings(&server);
        let view = McpView::Aggregate;
        let describe =
            |service, action| action_describe(&client, &view, OutputSchemas::On, service, action);
        assert!(
            describe("../gitlab", "repo.fetch")
                .await
                .unwrap_err()
                .is::<InputError>()
        );
        assert!(
            describe("gitlab", "repo/fetch")
                .await
                .unwrap_err()
                .is::<InputError>()
        );
        assert!(
            action_describe(
                &client,
                &McpView::Service("jira".into()),
                OutputSchemas::On,
                "gitlab",
                "repo.fetch"
            )
            .await
            .is_err()
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        mount(&server, "/v1/spec/catalog", 403, denial()).await;
        let error = describe("gitlab", "repo.fetch").await.unwrap_err();
        assert_eq!(
            error.downcast_ref::<BrokerFailure>().unwrap().body,
            denial()
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);

        server.reset().await;
        let mut absent = denial();
        absent["reasonCode"] = json!("input_invalid");
        absent["error"] = json!({"message":"action is not visible or does not exist"});
        mount(&server, "/v1/spec/catalog", 400, absent).await;
        let error = describe("gitlab", "repo.fetch").await.unwrap_err();
        assert!(error.is::<InputError>());
        assert_eq!(error.to_string(), "action is not visible or does not exist");

        server.reset().await;
        mount(
            &server,
            "/v1/spec/catalog",
            200,
            json!({
                "format":"stdio-v1","service":null,
                "result":{"op":"describe","targetService":"gitlab","action":"repo.fetch",
                    "detail":{"service":"gitlab","action":"other"}}
            }),
        )
        .await;
        assert!(describe("gitlab", "repo.fetch").await.is_err());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn verbose_intersection_cannot_restore_unselected_actions_and_propagates_second_failure()
    {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/services/gitlab/actions"))
            .and(query_param("resource", "team/repo"))
            .and(query_param("prefix", "repo."))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"service":"gitlab","resource":"team/repo","actions":["repo.missing"]}),
            ))
            .mount(&server)
            .await;
        mount(&server, "/v1/services/gitlab", 200, service("invoke")).await;
        assert_eq!(
            actions_list(
                &settings(&server),
                "gitlab",
                Some("team/repo"),
                None,
                Some("repo."),
                true
            )
            .await
            .unwrap(),
            json!([])
        );
        server.reset().await;
        mount(
            &server,
            "/v1/services/gitlab/actions",
            200,
            json!({"service":"gitlab","actions":["repo.fetch"]}),
        )
        .await;
        mount(&server, "/v1/services/gitlab", 403, denial()).await;
        let error = actions_list(&settings(&server), "gitlab", None, None, None, true)
            .await
            .unwrap_err();
        assert_eq!(error.downcast_ref::<BrokerFailure>().unwrap().status, 403);
    }

    #[tokio::test]
    async fn resource_page_is_returned_once_with_encoded_filters_and_cursor() {
        let server = MockServer::start().await;
        let page = json!({"service":"gitlab","executionContext":"default","availability":{"state":"available","requirements":[],"message":"Locally available"},"coverageSemantics":"single_target","access":[{"action":"project.view","scope":"resource","resourceType":"git_repository","enforcement":"request","coverage":[{"selector":{"kind":"all"},"restricted":false}]}],"registeredResources":{"source":"broker_configuration","items":[{"id":"r","type":"git_repository","value":"team/repo","displayName":"Repository"}],"nextCursor":"opaque:+/="},"liveListings":[{"service":"gitlab","action":"project.list","resourceType":"git_repository"}]});
        Mock::given(method("GET"))
            .and(path("/v1/services/gitlab/resource-access"))
            .and(query_param("action", "project.view"))
            .and(query_param("resourceType", "git_repository"))
            .and(query_param("prefix", "team/"))
            .and(query_param("limit", "1"))
            .and(query_param("cursor", "opaque:+/="))
            .respond_with(ResponseTemplate::new(200).set_body_json(page.clone()))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            resource_access_describe(
                &settings(&server),
                "gitlab",
                Some("project.view"),
                Some("git_repository"),
                Some("team/"),
                Some(1),
                Some("opaque:+/=")
            )
            .await
            .unwrap(),
            page
        );
    }

    #[tokio::test]
    async fn resource_access_preserves_conditional_location_coverage_without_scalar_aliases() {
        let server = MockServer::start().await;
        let page = json!({
            "service":"confluence", "executionContext":"default",
            "availability":{"state":"available","requirements":[],"message":"Locally available"},
            "coverageSemantics":"single_target",
            "access":[{"action":"page.view","scope":"location","resourceTypes":["confluence_space","confluence_content"],
                "domain":"page","enforcement":"request","containmentVerification":"at_invocation",
                "coverage":[{"resourceType":"confluence_content","selector":{"kind":"subtree","value":"https://example.atlassian.net/wiki/content/folder/12"},"restricted":true,"conditional":true}]}],
            "registeredResources":{"source":"broker_configuration","items":[],"nextCursor":null},"liveListings":[]
        });
        Mock::given(method("GET"))
            .and(path("/v1/services/confluence/resource-access"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&page))
            .expect(1)
            .mount(&server)
            .await;
        let actual = resource_access_describe(
            &settings(&server),
            "confluence",
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(actual, page);
        assert!(actual["access"][0].get("resourceType").is_none());
        assert!(actual["access"][0].get("boundaries").is_none());
        assert!(actual["access"][0].get("clauses").is_none());
        server.verify().await;
    }

    #[tokio::test]
    async fn resource_access_preserves_compound_scalar_complete_and_unknown_coverage() {
        for projection in [
            json!({"projectionStatus":"complete","coverage":[{"selector":{"kind":"exact","value":"team/a"},"restricted":false}]}),
            json!({"projectionStatus":"too_complex","reasonCode":"resource_access_too_complex"}),
        ] {
            let server = MockServer::start().await;
            let mut action = json!({
                "action":"repo.tag.create", "supplementalTo":"repo.push", "scope":"resource",
                "resourceType":"git_repository", "enforcement":"request"
            });
            action
                .as_object_mut()
                .unwrap()
                .extend(projection.as_object().unwrap().clone());
            let page = json!({
                "service":"git", "executionContext":"default",
                "availability":{"state":"available","requirements":[],"message":"Locally available"},
                "coverageSemantics":"single_target", "access":[action],
                "registeredResources":{"source":"broker_configuration","items":[],"nextCursor":null}, "liveListings":[]
            });
            Mock::given(method("GET"))
                .and(path("/v1/services/git/resource-access"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&page))
                .expect(1)
                .mount(&server)
                .await;
            let actual =
                resource_access_describe(&settings(&server), "git", None, None, None, None, None)
                    .await
                    .unwrap();
            assert_eq!(actual, page);
            if projection["projectionStatus"] == "too_complex" {
                assert!(actual["access"][0].get("coverage").is_none());
            }
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn resource_access_rejects_live_listing_links_to_another_service() {
        let server = MockServer::start().await;
        mount(
            &server,
            "/v1/services/gitlab/resource-access",
            200,
            json!({
                "service":"gitlab", "executionContext":"default",
                "availability":{"state":"available","requirements":[],"message":"Locally available"},
                "coverageSemantics":"single_target", "access":[],
                "registeredResources":{"source":"broker_configuration","items":[],"nextCursor":null},
                "liveListings":[{"service":"different","action":"project.list","resourceType":"git_repository"}]
            }),
        ).await;
        let error =
            resource_access_describe(&settings(&server), "gitlab", None, None, None, None, None)
                .await
                .unwrap_err();
        assert_eq!(
            error.to_string(),
            "broker returned a live listing for a different service"
        );
    }

    #[tokio::test]
    async fn resource_access_unknown_contract_reports_how_to_upgrade() {
        let server = MockServer::start().await;
        mount(
            &server,
            "/v1/services/gitlab/resource-access",
            200,
            json!({
                "service":"gitlab", "executionContext":"default",
                "availability":{"state":"available","requirements":[],"message":"Locally available"},
                "coverageSemantics":"single_target",
                "access":[{"action":"project.view","scope":"resource","resourceType":"git_repository",
                    "enforcement":"future_mode","coverage":[]}],
                "registeredResources":{"source":"broker_configuration","items":[],"nextCursor":null}
            }),
        ).await;
        let error =
            resource_access_describe(&settings(&server), "gitlab", None, None, None, None, None)
                .await
                .unwrap_err();
        assert_eq!(
            error.to_string(),
            "this agent-access version does not support the Broker's resource-access response; upgrade agent-access to match the Broker"
        );
    }
}
