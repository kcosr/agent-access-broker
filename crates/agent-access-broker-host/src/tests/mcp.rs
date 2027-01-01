//! Real router + SDK wire tests. No external services or caller configuration.
use super::*;
use agent_access_core::mcp::OutputSchemas;
use agent_access_provider::{ScopeRequest, ScopeResolution};
use axum::http::HeaderValue;

pub(super) mod advertisement;
mod content_formats;
mod defaults;
pub(super) mod names;
mod nonconforming;
pub(super) mod output_schemas;
mod prepared;
mod rate_wait;
mod trusted_user;
pub(super) use content_formats::ContentProvider;

const HOST: &str = "broker.example.test";
pub(super) const TOKEN_A: &str = "mcp-test-token-alpha";
const TOKEN_B: &str = "mcp-test-token-bravo";
const VERSION: &str = "2025-11-25";

/// The `outputSchemas` query a test's MCP request carries; `None` omits it.
pub(super) type Selection = Option<OutputSchemas>;

/// `path` with the `outputSchemas` query of `selection`.
pub(super) fn endpoint(path: &str, selection: Selection) -> String {
    match selection {
        Some(mode) => format!("{path}?outputSchemas={}", mode.as_str()),
        None => path.to_owned(),
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ToolListingKey {
    session: String,
    path: String,
    output_schemas: OutputSchemas,
    preference: Option<agent_access_provider::presentation::OutputContentFormat>,
    name: String,
}

pub(super) struct Fixture {
    broker: TestBroker,
    pub(super) app: Router,
    token_path: PathBuf,
    state: Arc<ReloadableState>,
    pub(super) audit_path: PathBuf,
    /// The selection of this fixture's own `initialize`, `rpc` and `call`
    /// requests: explicitly `on`, so their delivery checks validate every
    /// result, unless a test chooses another.
    selection: Selection,
    /// Tool definitions from this fixture's `tools/list` responses, by
    /// endpoint path, effective selection and name.
    listed_tools: std::sync::Mutex<BTreeMap<ToolListingKey, Value>>,
    _directory: tempfile::TempDir,
}

/// Include the personal account read alongside a product's scoped grants
/// in the full schema projections. Each fixture owns its synthetic store.
pub(super) fn grant_account_view(
    config: &mut BrokerConfig,
    service: &str,
    credential: &CredentialConfig,
) {
    let store = Path::new(&config.audit.as_ref().unwrap().path)
        .with_file_name(format!("{service}-user.json"));
    std::fs::write(
        &store,
        json!({"credentials":[{
            "principal":"mcp-user", "type":credential.kind,
            "username_ref":credential.username_ref, "token_ref":credential.token_ref
        }]})
        .to_string(),
    )
    .unwrap();
    config.credentials.per_user.insert(
        service.into(),
        serde_json::from_value(json!({"type":"secret_store","provider":"local_file","path":store}))
            .unwrap(),
    );
    config.policy.grants.push(PolicyGrantConfig {
        subjects: vec!["user:mcp-user".into()],
        execution_contexts: None,
        service: service.into(),
        actions: vec!["account.view".into()],
        resources: ResourceSelection::default(),
        credential_mode: "per_user".into(),
        priority: None,
    });
}

impl Fixture {
    pub(super) async fn new(configure: impl FnOnce(&mut BrokerConfig)) -> Self {
        Self::start(configure, |application| application).await
    }

    /// [`Self::new`] with each provider serving, through the fixture
    /// control, the configured service its descriptor names.
    pub(super) async fn with_providers(
        configure: impl FnOnce(&mut BrokerConfig),
        providers: impl IntoIterator<Item = impl TestProvider>,
    ) -> Self {
        Self::start(configure, |application| {
            with_provider_instances(application, providers)
        })
        .await
    }

    /// [`Self::new`] with additions to the isolated broker application,
    /// such as provider fixtures.
    pub(super) async fn start(
        configure: impl FnOnce(&mut BrokerConfig),
        customize: impl FnOnce(IsolatedBroker) -> IsolatedBroker,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        create_private_dir(directory.path());
        let token_path = directory.path().join("token-a");
        let token_b_path = directory.path().join("token-b");
        let provider_path = directory.path().join("provider-token");
        let audit_path = directory.path().join("audit.jsonl");
        std::fs::write(&token_path, TOKEN_A).unwrap();
        std::fs::write(&token_b_path, TOKEN_B).unwrap();
        std::fs::write(&provider_path, "synthetic-upstream-token").unwrap();
        let mut config = fake_config(audit_path.to_str().unwrap());
        config.limits.upload_spool_dir = directory.path().join("spool").display().to_string();
        config.identity = IdentityConfig {
            trusted_callers: Default::default(),
            mode: "required".into(),
            authority: "toml".into(),
            sources: vec![IdentitySourceConfig {
                name: "mcp-test".into(),
                kind: "static_principals".into(),
                header: "Authorization".into(),
                scheme: "Bearer".into(),
                principals: vec![StaticPrincipalConfig {
                    principal: "mcp-user".into(),
                    token_refs: vec![
                        format!("file:{}", token_path.display()),
                        format!("file:{}", token_b_path.display()),
                    ],
                }],
            }],
            groups: vec![],
        };
        config.policy.grants[0].subjects = vec!["user:mcp-user".into()];
        config
            .credentials
            .service
            .get_mut("fake")
            .unwrap()
            .token_ref = Some(format!("file:{}", provider_path.display()));
        config.mcp.enabled = true;
        config.mcp.public_url = Some(format!("https://{HOST}/mcp"));
        configure(&mut config);
        let broker = TestBroker::start_with(customize(
            TestBroker::config_builder(&config)
                .reload_timeout(TestBroker::RELOAD_TIMEOUT)
                .shutdown_timeout(Duration::from_secs(5)),
        ))
        .await;
        let state = broker.state();
        Self {
            app: broker.app(),
            broker,
            state,
            token_path,
            audit_path,
            selection: Some(OutputSchemas::On),
            listed_tools: Default::default(),
            _directory: directory,
        }
    }

    async fn send(&self, request: Request<Body>) -> axum::response::Response {
        tokio::time::timeout(Duration::from_secs(10), self.app.clone().oneshot(request))
            .await
            .expect("MCP HTTP response timed out")
            .unwrap()
    }

    async fn initialize_version(&self, token: &str, version: &str) -> String {
        self.initialize_at("/mcp", self.selection, token, version)
            .await
    }

    pub(super) async fn initialize_at(
        &self,
        path: &str,
        selection: Selection,
        token: &str,
        version: &str,
    ) -> String {
        let uri = endpoint(path, selection);
        let response = self
            .send(at_uri(
                &uri,
                request(
                    Method::POST,
                    Some(token),
                    None,
                    Some(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                        "protocolVersion":version,"capabilities":{},"clientInfo":{"name":"broker-wire-tests","version":"1"}
                    }})),
                ),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let session = response.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_string();
        assert!(!session.is_empty());
        let body = rpc_body(response).await;
        assert_eq!(body["result"]["protocolVersion"], VERSION);
        assert_http_instructions(&body["result"]["instructions"]);
        assert!(body["result"]["capabilities"]["tools"].is_object());
        assert_ne!(body["result"]["capabilities"]["tools"]["listChanged"], true);
        for capability in ["resources", "prompts", "tasks"] {
            assert!(body["result"]["capabilities"].get(capability).is_none());
        }
        let notification = self
            .send(at_uri(
                &uri,
                request(
                    Method::POST,
                    Some(token),
                    Some(&session),
                    Some(json!({"jsonrpc":"2.0","method":"notifications/initialized"})),
                ),
            ))
            .await;
        assert_eq!(notification.status(), StatusCode::ACCEPTED);
        assert!(
            axum::body::to_bytes(notification.into_body(), 1024)
                .await
                .unwrap()
                .is_empty()
        );
        session
    }

    pub(super) async fn initialize(&self) -> String {
        self.initialize_version(TOKEN_A, VERSION).await
    }

    pub(super) async fn rpc(&self, session: &str, id: u64, method: &str, params: Value) -> Value {
        self.rpc_at("/mcp", self.selection, session, id, method, params)
            .await
    }

    /// One request on `path` with `selection`, checked against what that
    /// connection advertised in that mode.
    pub(super) async fn rpc_at(
        &self,
        path: &str,
        selection: Selection,
        session: &str,
        id: u64,
        method: &str,
        params: Value,
    ) -> Value {
        self.prepare_tool_check(&endpoint(path, selection), session, method, &params);
        let response = self
            .send(at_uri(
                &endpoint(path, selection),
                request(
                    Method::POST,
                    Some(TOKEN_A),
                    Some(session),
                    Some(json!({"jsonrpc":"2.0","id":id,"method":method,"params":&params})),
                ),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK, "method {method}");
        let body = rpc_body(response).await;
        assert_eq!(body["id"], id);
        self.observe_response(&endpoint(path, selection), session, method, &params, &body);
        body
    }

    fn capture_connection<'a>(
        &self,
        uri: &'a str,
        session: &'a str,
    ) -> output_schemas::Connection<'a> {
        use agent_access_provider::presentation::OutputContentFormat;
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        let snapshot = self.state.current();
        let defaults = &snapshot.runtime.config().mcp;
        let mut output_schemas = defaults.output_schemas;
        let mut include_text_copy = defaults.include_text_copy;
        let mut preference = None;
        for (key, value) in query.split('&').filter_map(|field| field.split_once('=')) {
            match key {
                "outputSchemas" => output_schemas = OutputSchemas::parse(value).unwrap(),
                "includeTextCopy" => include_text_copy = value.parse().unwrap(),
                "preferredOutputContentFormat" => {
                    preference = Some(match value {
                        "markdown" => OutputContentFormat::Markdown,
                        "text" => OutputContentFormat::Text,
                        "adf" => OutputContentFormat::Adf,
                        "storage" => OutputContentFormat::Storage,
                        _ => panic!("invalid fixture content preference"),
                    })
                }
                _ => panic!("invalid fixture query"),
            }
        }
        output_schemas::Connection {
            id: session,
            path,
            output_schemas,
            include_text_copy,
            preferred_output_content_format: preference,
        }
    }

    /// Pin a missing test definition before dispatch, without an extra request.
    /// Wire-listed definitions remain authoritative until the next listing.
    fn prepare_tool_check(&self, uri: &str, session: &str, method: &str, params: &Value) {
        if method != "tools/call" {
            return;
        }
        let connection = self.capture_connection(uri, session);
        let key = ToolListingKey {
            session: session.to_owned(),
            path: connection.path.to_owned(),
            output_schemas: connection.output_schemas,
            preference: connection.preferred_output_content_format,
            name: params["name"].as_str().unwrap_or_default().to_owned(),
        };
        if self.listed_tools.lock().unwrap().contains_key(&key) {
            return;
        }
        if let Some(tool) = self.project_tool(&key) {
            output_schemas::capture_projected_tool(&connection, &tool);
            self.listed_tools.lock().unwrap().insert(key, tool);
        }
    }

    fn observe_response(
        &self,
        uri: &str,
        session: &str,
        method: &str,
        params: &Value,
        body: &Value,
    ) {
        let connection = self.capture_connection(uri, session);
        let path = connection.path;
        let output_schemas = connection.output_schemas;
        let preference = connection.preferred_output_content_format;
        let key = |name: &str| ToolListingKey {
            session: session.to_owned(),
            path: path.to_owned(),
            output_schemas,
            preference,
            name: name.to_owned(),
        };
        match method {
            "tools/list" => {
                let tools = body["result"]["tools"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                output_schemas::capture_tools(&connection, &tools);
                let mut listed = self.listed_tools.lock().unwrap();
                for tool in tools {
                    if let Some(name) = tool["name"].as_str() {
                        listed.insert(key(name), tool);
                    }
                }
            }
            "tools/call" => {
                let name = params["name"].as_str().unwrap_or_default();
                let key = key(name);
                let tool = self.listed_tools.lock().unwrap().get(&key).cloned();
                output_schemas::check_call(&connection, name, tool.as_ref(), body);
            }
            _ => {}
        }
    }

    /// The current projection for tests that invoke without a prior listing.
    fn project_tool(&self, key: &ToolListingKey) -> Option<Value> {
        let view = match key.path.strip_prefix("/mcp/") {
            Some(service) => agent_access_core::mcp::McpView::Service(service.to_owned()),
            None => agent_access_core::mcp::McpView::Aggregate,
        };
        let mut catalog = agent_access_core::empty_catalog(json!({}));
        catalog.services = self.state.current().runtime.api_services_all();
        agent_access_core::mcp::apply_output_content_preference(&mut catalog, key.preference);
        agent_access_core::mcp::ToolRegistry::build(
            &catalog,
            &view,
            agent_access_core::mcp::ProjectionMode::Http,
            key.output_schemas,
            agent_access_core::mcp::STDIO_MAX_CATALOG_BYTES,
        )
        .ok()?
        .definitions()
        .into_iter()
        .find(|tool| tool["name"] == key.name)
    }

    pub(super) async fn call(&self, session: &str, id: u64, name: &str, arguments: Value) -> Value {
        self.rpc(
            session,
            id,
            "tools/call",
            json!({"name":name,"arguments":arguments}),
        )
        .await
    }

    pub(super) async fn call_at(
        &self,
        path: &str,
        selection: Selection,
        session: &str,
        id: u64,
        name: &str,
        arguments: Value,
    ) -> Value {
        self.rpc_at(
            path,
            selection,
            session,
            id,
            "tools/call",
            json!({"name":name,"arguments":arguments}),
        )
        .await
    }
}

/// `request` addressed to `uri`, a path with an optional query.
pub(super) fn at_uri(uri: &str, mut request: Request<Body>) -> Request<Body> {
    *request.uri_mut() = uri.parse().unwrap();
    request
}

pub(super) fn assert_http_instructions(value: &Value) {
    let instructions = value.as_str().unwrap();
    assert_eq!(
        instructions.lines().next(),
        Some(
            "For provider actions, put action fields in inputs and supported options beside it; discovery helpers take their declared top-level arguments."
        )
    );
    assert!(instructions.contains("call each by its exact exposed name"));
    assert!(instructions.contains("canonical service/action IDs"));
    assert!(!instructions.lines().next().unwrap().contains("requestFile"));
}

pub(super) fn request(
    method: Method,
    token: Option<&str>,
    session: Option<&str>,
    message: Option<Value>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri("/mcp")
        .extension(ConnectInfo(
            "127.0.0.1:45000".parse::<SocketAddr>().unwrap(),
        ))
        .header("host", HOST)
        .header(ACCEPT, "application/json, text/event-stream")
        .header(CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(session) = session {
        builder = builder
            .header("mcp-session-id", session)
            .header("mcp-protocol-version", VERSION);
    }
    builder
        .body(message.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap()
}

pub(super) async fn rpc_body(response: axum::response::Response) -> Value {
    let content_type = response.headers()[CONTENT_TYPE]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024),
    )
    .await
    .expect("MCP response body did not terminate")
    .unwrap();
    if content_type.starts_with("application/json") {
        return serde_json::from_slice(&bytes).unwrap();
    }
    assert!(
        content_type.starts_with("text/event-stream"),
        "{content_type}"
    );
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    let messages: Vec<Value> = text
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("SSE data contains JSON-RPC"))
        .filter(|value: &Value| value.get("id").is_some())
        .collect();
    assert_eq!(messages.len(), 1, "{text}");
    messages.into_iter().next().unwrap()
}

pub(super) fn structured(result: &Value) -> &Value {
    assert!(result.get("error").is_none(), "{result}");
    let value = &result["result"]["structuredContent"];
    assert!(value.is_object(), "{result}");
    let text: Value =
        serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(&text, value, "text and structured tool outcomes differ");
    value
}

#[tokio::test]
async fn mcp_discovery_and_native_calls_use_real_policy_and_shared_definitions() {
    let fixture = Fixture::new(|_| {}).await;
    let session = fixture.initialize().await;
    let listing = fixture.rpc(&session, 2, "tools/list", json!({})).await;
    let tools = listing["result"]["tools"].as_array().unwrap();
    assert!(!tools.iter().any(|tool| tool["name"] == "resources_list"));
    for name in [
        "services_list",
        "resource_access_describe",
        "actions_list",
        "actions_describe",
        "services_describe",
        "broker_whoami",
    ] {
        assert!(
            tools.iter().any(|tool| tool["name"] == name),
            "missing {name}"
        );
    }
    let native = tools
        .iter()
        .find(|tool| tool["_meta"]["agent-access/action"] == "echo")
        .unwrap();
    let native_name = native["name"].as_str().unwrap();
    assert_eq!(native_name, "fake_echo");
    assert_eq!(native["inputSchema"]["required"], json!(["inputs"]));
    assert!(
        native["inputSchema"]["properties"]
            .get("requestFile")
            .is_none()
    );
    let services = fixture.call(&session, 3, "services_list", json!({})).await;
    assert!(
        structured(&services)["services"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["service"] == "fake" && s["actions"] == json!(["echo"]))
    );
    let resources = fixture
        .call(
            &session,
            4,
            "resource_access_describe",
            json!({"service":"fake","limit":1}),
        )
        .await;
    assert_eq!(
        structured(&resources)["registeredResources"]["items"][0]["value"],
        "TEST"
    );
    let actions = fixture
        .call(
            &session,
            5,
            "actions_list",
            json!({"service":"fake","resource":"TEST"}),
        )
        .await;
    assert_eq!(structured(&actions)["actions"], json!(["echo"]));
    let denied_actions = fixture
        .call(
            &session,
            6,
            "actions_list",
            json!({"service":"fake","resource":"OTHER"}),
        )
        .await;
    assert_eq!(structured(&denied_actions)["actions"], json!([]));
    let detail = fixture
        .call(
            &session,
            7,
            "actions_describe",
            json!({"service":"fake","action":"echo"}),
        )
        .await;
    assert_eq!(structured(&detail)["mcpTool"]["name"], native_name);
    assert_eq!(
        structured(&detail)["mcpTool"]["inputSchema"],
        native["inputSchema"]
    );
    let service = fixture
        .call(&session, 8, "services_describe", json!({"service":"fake"}))
        .await;
    assert_eq!(structured(&service)["service"], "fake");
    let allowed = fixture
        .call(
            &session,
            9,
            native_name,
            json!({"inputs":{"project":"TEST","message":"wire-test"}}),
        )
        .await;
    assert_eq!(structured(&allowed)["decision"], "allow");
    assert_eq!(structured(&allowed)["result"]["message"], "wire-test");
    assert_ne!(allowed["result"]["isError"], true);
    let denied = fixture
        .call(
            &session,
            10,
            native_name,
            json!({"inputs":{"project":"OTHER","message":"must-not-run"}}),
        )
        .await;
    assert_eq!(denied["result"]["isError"], true);
    assert_eq!(structured(&denied)["decision"], "deny");
    let audit = read_audit_records(&fixture.audit_path);
    assert!(audit.iter().any(|entry| entry["service"] == "fake"
        && entry["action"] == "echo"
        && entry["decision"] == "allow"));
}

#[tokio::test]
async fn mcp_gateway_discovery_is_hidden_but_known_resource_access_remains_available() {
    let fixture = Fixture::new(|config| {
        config
            .gateways
            .insert("gitlab_git".into(), test_git_gateway_config());
        config.credentials.service.insert(
            "gitlab_git".into(),
            config.credentials.service["fake"].clone(),
        );
        config.policy.grants.push(PolicyGrantConfig {
            subjects: vec!["user:mcp-user".into()],
            execution_contexts: None,
            service: "gitlab_git".into(),
            actions: vec!["repo.fetch".into()],
            resources: selected_resources(&[("repository", &["sip/service"])]),
            credential_mode: "service".into(),
            priority: None,
        });
    })
    .await;
    let session = fixture.initialize().await;
    let tools = fixture.rpc(&session, 2, "tools/list", json!({})).await;
    assert!(
        tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|tool| tool["_meta"]["agent-access/service"] != "gitlab_git")
    );
    let services = fixture.call(&session, 3, "services_list", json!({})).await;
    assert!(
        structured(&services)["services"]
            .as_array()
            .unwrap()
            .iter()
            .all(|service| service["service"] != "gitlab_git")
    );
    let filtered = fixture
        .call(&session, 4, "services_list", json!({"prefix":"gitlab_git"}))
        .await;
    assert_eq!(structured(&filtered)["services"], json!([]));
    let mut id = 5;
    for service in ["gitlab_git", "missing"] {
        for (helper, mut args) in [
            ("services_describe", json!({})),
            ("actions_list", json!({"resource":"sip/service"})),
            ("actions_describe", json!({"action":"repo.fetch"})),
        ] {
            args["service"] = json!(service);
            let response = fixture.call(&session, id, helper, args).await;
            id += 1;
            assert_eq!(response["result"]["isError"], true, "{helper}: {response}");
            assert_eq!(
                structured(&response),
                &json!({"error":{"code":"mcp_tool_error","message":"Service is not visible or does not exist"}}),
                "{response}"
            );
            let text: Value =
                serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(&text, structured(&response));
        }
    }
    let access = fixture
        .call(
            &session,
            id,
            "resource_access_describe",
            json!({"service":"gitlab_git","action":"repo.fetch"}),
        )
        .await;
    assert_eq!(access["result"]["isError"], false, "{access}");
    assert_eq!(
        structured(&access)["access"][0]["resourceType"],
        "git_repository"
    );
    assert_eq!(structured(&access)["access"][0]["action"], "repo.fetch");
    let denied = fixture
        .call(
            &session,
            id + 1,
            "resource_access_describe",
            json!({"service":"gitlab_git","action":"repo.push"}),
        )
        .await;
    assert_eq!(denied["result"]["isError"], true, "{denied}");
}

#[tokio::test]
async fn mcp_file_fields_and_helper_errors_are_rejected_without_poisoning_session() {
    let fixture = Fixture::new(|_| {}).await;
    let session = fixture.initialize().await;
    let name = agent_access_core::mcp::tool_name("fake", "echo");
    let local = "; local file and secret-source arguments require stdio MCP";
    let secret = "synthetic-secret-value";
    for (index, (arguments, message)) in [
        (
            json!({"requestFile":"/etc/passwd"}),
            format!("unsupported argument `requestFile`; this tool accepts: inputs{local}"),
        ),
        (
            json!({"inputs":{"project":"TEST","message":"x"},"files":[]}),
            format!("unsupported argument `files`; this tool accepts: inputs{local}"),
        ),
        (
            json!({"inputs":{"project":"TEST","message":"x"},"outputPath":"/tmp/never-create"}),
            format!("unsupported argument `outputPath`; this tool accepts: inputs{local}"),
        ),
        (
            json!({"inputs":{"project":"TEST","message":"x"},"secretSources":[]}),
            format!("unsupported argument `secretSources`; this tool accepts: inputs{local}"),
        ),
        (
            json!({"message":"x","project":"TEST"}),
            "unsupported arguments `message`, `project`; this tool accepts: inputs".into(),
        ),
        (
            json!({"inputs":{"project":"TEST","message":"x"},"not an identifier":secret}),
            "unsupported argument; this tool accepts: inputs".into(),
        ),
        (
            json!({"inputs":"TEST"}),
            "inputs is required and must be a JSON object".into(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let result = fixture
            .call(&session, index as u64 + 20, &name, arguments)
            .await;
        assert_eq!(result["result"]["isError"], true, "{result}");
        assert_eq!(structured(&result)["error"]["message"], message);
        assert!(!result.to_string().contains(secret), "{result}");
    }
    let malformed_helper = fixture
        .call(
            &session,
            10,
            "resource_access_describe",
            json!({"service":"fake","limit":101}),
        )
        .await;
    assert_eq!(malformed_helper["result"]["isError"], true);
    assert_eq!(
        structured(&malformed_helper)["error"]["message"],
        "limit must be between 1 and 100"
    );
    let unsupported_helper = fixture
        .call(
            &session,
            15,
            "actions_list",
            json!({"service":"fake","query":secret}),
        )
        .await;
    assert_eq!(unsupported_helper["result"]["isError"], true);
    assert_eq!(
        structured(&unsupported_helper)["error"]["message"],
        "unsupported argument `query`; this tool accepts: prefix, resource, resourceType, service"
    );
    let unknown = fixture.call(&session, 11, "unknown_tool", json!({})).await;
    assert!(unknown.get("error").is_some(), "{unknown}");
    let retired = fixture
        .call(&session, 14, "resources_list", json!({"service":"fake"}))
        .await;
    assert_eq!(retired["error"]["code"], -32602, "{retired}");
    let legacy = fixture
        .call(&session, 13, "fake_echo_245a0744f1fbd877", json!({}))
        .await;
    assert_eq!(legacy["error"]["code"], -32602, "{legacy}");
    let recovery = fixture.call(&session, 12, "services_list", json!({})).await;
    assert!(structured(&recovery)["services"].is_array());
    assert!(
        !fixture.audit_path.exists()
            || !read_audit_records(&fixture.audit_path)
                .iter()
                .any(|entry| entry["service"] == "fake"
                    && entry["action"] == "echo"
                    && entry["decision"] == "allow")
    );
}

#[tokio::test]
async fn mcp_auth_host_origin_and_duplicate_security_headers_fail_closed() {
    let fixture = Fixture::new(|config| {
        config.mcp.allowed_origins = vec!["https://client.example.test".into()]
    })
    .await;
    for token in [None, Some("not-a-valid-token")] {
        let response = fixture
            .send(request(Method::POST, token, None, Some(json!({}))))
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().contains_key(WWW_AUTHENTICATE));
    }
    let mut cookie = request(Method::POST, None, None, Some(json!({})));
    cookie.headers_mut().insert(
        "cookie",
        HeaderValue::from_static("agent-access-session=synthetic"),
    );
    assert_eq!(
        fixture.send(cookie).await.status(),
        StatusCode::UNAUTHORIZED
    );
    for (header, value) in [
        ("origin", "https://attacker.example.test"),
        ("host", "attacker.example.test"),
    ] {
        let mut invalid = request(Method::POST, Some(TOKEN_A), None, Some(json!({})));
        invalid
            .headers_mut()
            .insert(header, HeaderValue::from_static(value));
        assert_eq!(fixture.send(invalid).await.status(), StatusCode::FORBIDDEN);
    }
    for header in ["authorization", "host", "origin", "mcp-protocol-version"] {
        let mut invalid = request(Method::POST, Some(TOKEN_A), None, Some(json!({})));
        if !invalid.headers().contains_key(header) {
            invalid
                .headers_mut()
                .insert(header, HeaderValue::from_static("one"));
        }
        invalid
            .headers_mut()
            .append(header, HeaderValue::from_static("duplicate"));
        assert_eq!(
            fixture.send(invalid).await.status(),
            StatusCode::BAD_REQUEST,
            "{header}"
        );
    }
    let session = fixture.initialize().await; // Native requests without Origin work.
    let mut allowed = request(
        Method::POST,
        Some(TOKEN_A),
        Some(&session),
        Some(json!({"jsonrpc":"2.0","id":2,"method":"ping"})),
    );
    allowed.headers_mut().insert(
        "origin",
        HeaderValue::from_static("https://client.example.test"),
    );
    assert_eq!(fixture.send(allowed).await.status(), StatusCode::OK);
    let mut lowercase = request(
        Method::POST,
        Some(TOKEN_A),
        Some(&session),
        Some(json!({"jsonrpc":"2.0","id":3,"method":"ping"})),
    );
    lowercase.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("bearer {TOKEN_A}")).unwrap(),
    );
    assert_eq!(fixture.send(lowercase).await.status(), StatusCode::OK);
    let mut conflicting = request(
        Method::POST,
        Some(TOKEN_A),
        Some(&session),
        Some(json!({"jsonrpc":"2.0","id":4,"method":"ping"})),
    );
    *conflicting.uri_mut() = "https://attacker.example.test/mcp".parse().unwrap();
    assert_eq!(
        fixture.send(conflicting).await.status(),
        StatusCode::BAD_REQUEST
    );
    let mut http2 = request(
        Method::POST,
        Some(TOKEN_A),
        Some(&session),
        Some(json!({"jsonrpc":"2.0","id":5,"method":"ping"})),
    );
    *http2.uri_mut() = "https://broker.example.test/mcp".parse().unwrap();
    *http2.version_mut() = axum::http::Version::HTTP_2;
    http2.headers_mut().remove("host");
    assert_eq!(fixture.send(http2).await.status(), StatusCode::OK);
    let mut query = request(Method::POST, Some(TOKEN_A), Some(&session), Some(json!({})));
    *query.uri_mut() = "/mcp?token=must-not-be-used".parse().unwrap();
    assert_eq!(fixture.send(query).await.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mcp_sessions_are_token_bound_and_get_delete_follow_the_selected_profile() {
    let fixture = Fixture::new(|_| {}).await;
    let session = fixture.initialize().await;
    let mut origin = request(Method::GET, Some(TOKEN_A), Some(&session), None);
    origin.headers_mut().insert(
        "origin",
        HeaderValue::from_static("https://broker.example.test"),
    );
    assert_eq!(
        fixture.send(origin).await.status(),
        StatusCode::FORBIDDEN,
        "empty origin allowlist rejects every present Origin"
    );
    let get = fixture
        .send(request(Method::GET, Some(TOKEN_A), Some(&session), None))
        .await;
    assert_eq!(get.status(), StatusCode::METHOD_NOT_ALLOWED);
    for method in [Method::POST, Method::DELETE] {
        let message =
            (method == Method::POST).then(|| json!({"jsonrpc":"2.0","id":2,"method":"ping"}));
        let cross = fixture
            .send(request(method, Some(TOKEN_B), Some(&session), message))
            .await;
        assert_eq!(cross.status(), StatusCode::NOT_FOUND);
    }
    let ping = fixture.rpc(&session, 3, "ping", json!({})).await;
    assert!(ping.get("error").is_none());
    let closed = fixture
        .send(request(Method::DELETE, Some(TOKEN_A), Some(&session), None))
        .await;
    assert_eq!(closed.status(), StatusCode::ACCEPTED);
    let stale = fixture
        .send(request(
            Method::POST,
            Some(TOKEN_A),
            Some(&session),
            Some(json!({"jsonrpc":"2.0","id":4,"method":"ping"})),
        ))
        .await;
    assert_eq!(stale.status(), StatusCode::NOT_FOUND);
    fixture.initialize().await;
}

#[tokio::test]
async fn mcp_protocol_negotiation_and_unknown_method_errors_preserve_session() {
    let fixture = Fixture::new(|_| {}).await;
    let session = fixture.initialize_version(TOKEN_A, "2099-01-01").await;
    let mut invalid = request(
        Method::POST,
        Some(TOKEN_A),
        Some(&session),
        Some(json!({"jsonrpc":"2.0","id":2,"method":"ping"})),
    );
    invalid.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static("2026-07-28"),
    );
    assert_eq!(
        fixture.send(invalid).await.status(),
        StatusCode::BAD_REQUEST
    );
    let response=fixture.send(request(Method::POST,Some(TOKEN_A),Some(&session),Some(json!({"jsonrpc":"2.0","id":3,"method":"unsupported-method","params":{"secret":"must-not-echo-this"}})))).await;
    let body = rpc_body(response).await;
    assert_eq!(body["error"]["code"], -32601);
    assert_eq!(body["id"], 3);
    assert!(!body.to_string().contains("must-not-echo-this"));
    let recovery = fixture.rpc(&session, 4, "ping", json!({})).await;
    assert!(recovery.get("error").is_none());
}

#[tokio::test]
async fn mcp_static_token_reload_and_idle_expiry_do_not_keep_stale_authority() {
    let fixture = Fixture::new(|config| config.mcp.session_idle_timeout_ms = 1000).await;
    let session = fixture.initialize().await;
    std::fs::write(&fixture.token_path, "replacement-token-after-rotation").unwrap();
    // Static token references load with the runtime, so reload the unchanged
    // configuration. Managed tokens instead validate their current store state
    // on each request.
    publish_reload(&fixture, |_| {}).await;
    assert_eq!(fixture.state.current().generation, 2);
    let revoked = fixture
        .send(request(
            Method::POST,
            Some(TOKEN_A),
            Some(&session),
            Some(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})),
        ))
        .await;
    assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    let other = fixture.initialize_version(TOKEN_B, VERSION).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let expired = fixture
        .send(request(
            Method::POST,
            Some(TOKEN_B),
            Some(&other),
            Some(json!({"jsonrpc":"2.0","id":3,"method":"ping"})),
        ))
        .await;
    assert_eq!(expired.status(), StatusCode::NOT_FOUND);
    fixture.initialize_version(TOKEN_B, VERSION).await;
}

#[tokio::test]
async fn resource_access_size_failure_returns_complexity_error_without_truncating_coverage() {
    let fixture = Fixture::new(|config| {
        config.mcp.max_response_bytes = 64 * 1024;
        for index in 0..500 {
            let id = format!("project-{index:04}");
            let mut resource = config.policy.resources[0].clone();
            resource.id = id.clone();
            resource.selector = ResourceSelector::Exact {
                value: format!("PROJECT{index:04}"),
            };
            config.policy.resources.push(resource);
            config.policy.grants[0].resources.resource_ids.push(id);
        }
    })
    .await;
    let session = fixture.initialize().await;
    let result = fixture
        .call(
            &session,
            2,
            "resource_access_describe",
            json!({"service":"fake", "limit":1}),
        )
        .await;
    assert_eq!(result["result"]["isError"], true, "{result}");
    assert_eq!(structured(&result)["decision"], "error");
    assert_eq!(
        structured(&result)["reasonCode"],
        "resource_access_too_complex"
    );
    assert!(structured(&result)["result"].is_null());
    assert_eq!(
        structured(&result)["error"]["message"],
        "Resource access response exceeds the result size limit."
    );
    assert!(structured(&result).get("access").is_none());
    assert!(structured(&result).get("registeredResources").is_none());
    assert!(result.to_string().len() < 64 * 1024);
    assert!(!fixture.audit_path.exists() || read_audit_records(&fixture.audit_path).is_empty());
}

#[tokio::test]
async fn mcp_request_and_result_budgets_are_enforced_without_replaying_provider_work() {
    let tiny = Fixture::new(|config| config.mcp.max_request_bytes = 1024).await;
    let session = tiny.initialize().await;
    let too_large=tiny.send(request(Method::POST,Some(TOKEN_A),Some(&session),Some(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":agent_access_core::mcp::tool_name("fake","echo"),"arguments":{"inputs":{"project":"TEST","message":"x".repeat(2048)}}}})))).await;
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        tiny.rpc(&session, 3, "ping", json!({}))
            .await
            .get("error")
            .is_none()
    );

    let bounded = Fixture::new(|config| config.mcp.max_response_bytes = 64 * 1024).await;
    let session = bounded.initialize().await;
    let result = bounded
        .call(
            &session,
            2,
            &agent_access_core::mcp::tool_name("fake", "echo"),
            json!({"inputs":{"project":"TEST","message":"x".repeat(40*1024)}}),
        )
        .await;
    assert_eq!(result["result"]["isError"], true, "{result}");
    let value = structured(&result);
    assert!(value.to_string().contains("mcp_response_too_large"));
    assert_eq!(value["resultAvailable"], false);
    assert_eq!(value["retrySafe"], false);
    assert!(result.to_string().len() < 64 * 1024);
    let executions = read_audit_records(&bounded.audit_path)
        .into_iter()
        .filter(|entry| {
            entry["service"] == "fake" && entry["action"] == "echo" && entry["decision"] == "allow"
        })
        .count();
    assert_eq!(
        executions, 1,
        "overflow must not cause re-execution or duplicate execution audits"
    );
    assert!(
        bounded
            .rpc(&session, 3, "ping", json!({}))
            .await
            .get("error")
            .is_none()
    );
}

#[tokio::test]
async fn mcp_session_quota_is_shared_by_tokens_for_one_principal_and_released_on_delete() {
    let fixture = Fixture::new(|config| {
        config.mcp.max_sessions = 1;
        config.mcp.max_sessions_per_principal = 1;
    })
    .await;
    let session = fixture.initialize().await;
    let second=fixture.send(request(Method::POST,Some(TOKEN_B),None,Some(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":VERSION,"capabilities":{},"clientInfo":{"name":"second-token","version":"1"}}})))).await;
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        fixture
            .send(request(Method::DELETE, Some(TOKEN_A), Some(&session), None))
            .await
            .status()
            .is_success()
    );
    fixture.initialize_version(TOKEN_B, VERSION).await;
}

#[tokio::test]
async fn mcp_disabled_route_is_reserved_and_exposes_no_tools() {
    let fixture = Fixture::new(|config| config.mcp.enabled = false).await;
    for path in ["/mcp", "/mcp/fake"] {
        let mut request = request(
            Method::POST,
            Some(TOKEN_A),
            None,
            Some(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
        );
        *request.uri_mut() = path.parse().unwrap();
        let response = fixture.send(request).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(response.headers().get("mcp-session-id").is_none());
        assert_eq!(
            response_json(response).await,
            json!({"error":"MCP endpoint is disabled"})
        );
    }
}

fn fake_invocation_limit(config: &mut BrokerConfig, requests: u64) {
    config.limits.invocations.services.insert(
        "fake".into(),
        agent_access_core::InvocationLimitConfig {
            max_wait: None,
            requests,
            window: "1m".into(),
        },
    );
}

#[tokio::test]
async fn mcp_tool_calls_are_counted_once_and_protocol_messages_are_not_counted() {
    let fixture = Fixture::new(|config| fake_invocation_limit(config, 2)).await;
    let session = fixture.initialize().await;
    let native = agent_access_core::mcp::tool_name("fake", "echo");
    let arguments = json!({"inputs":{"project":"TEST","message":"counted"}});
    for id in 2..6 {
        assert!(
            fixture
                .rpc(&session, id, "ping", json!({}))
                .await
                .get("error")
                .is_none()
        );
        assert!(
            fixture
                .rpc(&session, id + 10, "tools/list", json!({}))
                .await["result"]["tools"]
                .is_array()
        );
        let helper = fixture
            .call(&session, id + 20, "services_list", json!({}))
            .await;
        assert_ne!(helper["result"]["isError"], true, "{helper}");
    }
    // Two action calls fit a budget of two only if each is charged once.
    for id in [30, 31] {
        let call = fixture.call(&session, id, &native, arguments.clone()).await;
        assert_eq!(structured(&call)["decision"], "allow", "{call}");
    }
    let limited = fixture.call(&session, 32, &native, arguments.clone()).await;
    assert_eq!(limited["result"]["isError"], true, "{limited}");
    let envelope = &limited["result"]["structuredContent"];
    assert_eq!(envelope["reasonCode"], "rate_limited");
    let message = envelope["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with(
            "Rate limit reached for service \"fake\": 2 requests per 1m for this principal. This request was not queued or executed. "
        ),
        "{message}"
    );
    assert!(
        message.contains("Configured maximum wait: 0s;"),
        "{message}"
    );
    assert!(
        message.contains("Do not resubmit requests that are already pending."),
        "{message}"
    );
    assert!(message.contains("Retry after "), "{message}");
    assert_eq!(limited["result"]["content"][0]["text"], message);
    assert_eq!(envelope["service"], "broker");
    assert_eq!(envelope["action"], "request.admit");
    assert_eq!(envelope["decision"], "error");
    assert_eq!(envelope["resourceScopes"], json!({}));
    assert!(envelope.get("result").is_none_or(Value::is_null));
    // Protocol traffic keeps working after the invocation budget is spent.
    assert_eq!(
        fixture.rpc(&session, 40, "ping", json!({})).await["result"],
        json!({})
    );
    let records = read_audit_records(&fixture.audit_path);
    assert_eq!(
        records
            .iter()
            .filter(|record| record["reasonCode"] == "rate_limited")
            .count(),
        1
    );
    assert_eq!(
        records
            .iter()
            .filter(|record| record["decision"] == "allow")
            .count(),
        2
    );
    assert!(
        fixture
            .send(request(Method::DELETE, Some(TOKEN_A), Some(&session), None))
            .await
            .status()
            .is_success()
    );
}

struct ControlledProvider {
    entered: tokio::sync::Semaphore,
    release: tokio::sync::Semaphore,
    executions: AtomicUsize,
    pause_before_dispatch: bool,
}
impl ControlledProvider {
    fn new(pause_before_dispatch: bool) -> Arc<Self> {
        Arc::new(Self {
            entered: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
            executions: AtomicUsize::new(0),
            pause_before_dispatch,
        })
    }
    async fn pause(&self) {
        self.entered.add_permits(1);
        self.release.acquire().await.unwrap().forget();
    }
    async fn wait_entered(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.entered.acquire())
            .await
            .expect("controlled provider did not enter")
            .unwrap()
            .forget();
    }
}
impl agent_access_provider::test_support::DescribedProvider for ControlledProvider {
    fn descriptor(&self) -> ServiceDescriptor {
        agent_access_fake::fake_descriptor()
    }
}

#[async_trait::async_trait]
impl Provider for ControlledProvider {
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        if self.pause_before_dispatch {
            self.pause().await;
        }
        agent_access_fake::FakeProvider
            .echo_scopes(request.action(), request.inputs())
            .map(ScopeResolution::resources)
    }
    async fn invoke(&self, request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        if !self.pause_before_dispatch {
            self.pause().await;
        }
        agent_access_fake::FakeProvider.invoke(request).await
    }
}
async fn controlled_fixture(provider: Arc<ControlledProvider>) -> Fixture {
    controlled_fixture_with(provider, |_| {}).await
}
async fn controlled_fixture_with(
    provider: Arc<ControlledProvider>,
    configure: impl FnOnce(&mut BrokerConfig),
) -> Fixture {
    Fixture::with_providers(
        |config| {
            config.limits.max_concurrent_requests = 1;
            config.limits.max_concurrent_requests_per_principal = 1;
            configure(config);
        },
        vec![provider],
    )
    .await
}
async fn start_controlled_call(
    fixture: &Fixture,
    session: &str,
    id: u64,
) -> axum::response::Response {
    let response = fixture.send(request(Method::POST, Some(TOKEN_A), Some(session), Some(json!({
        "jsonrpc":"2.0","id":id,"method":"tools/call","params":{
            "name":agent_access_core::mcp::tool_name("fake", "echo"),"arguments":{"inputs":{"project":"TEST","message":"controlled"}}
        }
    })))).await;
    assert_eq!(response.status(), StatusCode::OK);
    response
}
async fn cancel_controlled_call(fixture: &Fixture, session: &str, id: u64) {
    let response = fixture.send(request(Method::POST, Some(TOKEN_A), Some(session), Some(json!({
        "jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id,"reason":"test cancellation"}
    })))).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
}
#[tokio::test]
async fn mcp_disconnect_preserves_dispatched_work_permit_and_one_terminal_audit() {
    let provider = ControlledProvider::new(false);
    let fixture = controlled_fixture(provider.clone()).await;
    let session = fixture.initialize().await;
    let response = start_controlled_call(&fixture, &session, 20).await;
    provider.wait_entered().await;
    drop(response);
    assert!(
        fixture
            .state
            .shared_ingress
            .try_global_concurrency(1)
            .is_err()
    );
    // Control-plane ping still succeeds while the provider slot is occupied.
    assert_eq!(
        fixture.rpc(&session, 21, "ping", json!({})).await["result"],
        json!({})
    );
    provider.release.add_permits(1);
    assert_eq!(
        fixture
            .state
            .operations
            .shutdown(Duration::from_secs(5))
            .await,
        0
    );
    assert_eq!(provider.executions.load(Ordering::SeqCst), 1);
    let records = read_audit_records(&fixture.audit_path);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["decision"], "allow");
    assert!(
        fixture
            .state
            .shared_ingress
            .try_global_concurrency(1)
            .is_ok()
    );
}
#[tokio::test]
async fn mcp_cancellation_after_dispatch_is_advisory_and_does_not_repeat_work() {
    let provider = ControlledProvider::new(false);
    let fixture = controlled_fixture(provider.clone()).await;
    let session = fixture.initialize().await;
    let response = start_controlled_call(&fixture, &session, 30).await;
    provider.wait_entered().await;
    cancel_controlled_call(&fixture, &session, 30).await;
    drop(response);
    assert!(
        fixture
            .state
            .shared_ingress
            .try_global_concurrency(1)
            .is_err()
    );
    provider.release.add_permits(1);
    assert_eq!(
        fixture
            .state
            .operations
            .shutdown(Duration::from_secs(5))
            .await,
        0
    );
    assert_eq!(provider.executions.load(Ordering::SeqCst), 1);
    let records = read_audit_records(&fixture.audit_path);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["decision"], "allow");
}
#[tokio::test]
async fn mcp_cancellation_before_dispatch_skips_provider_and_finalizes_audit() {
    let provider = ControlledProvider::new(true);
    let fixture = controlled_fixture(provider.clone()).await;
    let session = fixture.initialize().await;
    let response = start_controlled_call(&fixture, &session, 40).await;
    provider.wait_entered().await;
    cancel_controlled_call(&fixture, &session, 40).await;
    drop(response);
    // Cancellation can finish the owned preparation without releasing the provider barrier.
    assert_eq!(
        fixture
            .state
            .operations
            .shutdown(Duration::from_secs(5))
            .await,
        0
    );
    assert_eq!(provider.executions.load(Ordering::SeqCst), 0);
    let records = read_audit_records(&fixture.audit_path);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["reasonCode"], "operation_cancelled");
}

struct CatalogProvider;
impl agent_access_provider::test_support::DescribedProvider for CatalogProvider {
    fn descriptor(&self) -> ServiceDescriptor {
        // Calibrated to the page budget without an output schema.
        let mut descriptor = super::untyped_fake_descriptor();
        // A valid action whose large description forces response-byte pagination
        // without inventing actions outside the Broker's canonical catalog.
        descriptor.actions[0].description = "x".repeat(55_600);
        descriptor.actions[0].documentation =
            Some(json!({"usage":"PAGINATED_DOC_SENTINEL".repeat(5_000)}));
        descriptor.actions[0].input_schema = json!({"type":"object"});
        // The replaced schema no longer has the declared audit input.
        descriptor.actions[0].audit_inputs.clear();
        descriptor.credentials = CredentialDescriptor::default();
        descriptor
    }
}

#[async_trait::async_trait]
impl Provider for CatalogProvider {
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        agent_access_fake::FakeProvider
            .echo_scopes("echo", request.inputs())
            .map(ScopeResolution::resources)
    }
    async fn invoke(&self, _request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        panic!("catalog-only provider must not be invoked")
    }
}
#[tokio::test]
async fn mcp_tools_pagination_is_complete_and_cursor_is_credential_bound_and_authenticated() {
    let fixture = Fixture::with_providers(
        |config| config.mcp.max_response_bytes = 64 * 1024,
        vec![Arc::new(CatalogProvider)],
    )
    .await;
    let session = fixture.initialize().await;
    let first = fixture.rpc(&session, 50, "tools/list", json!({})).await;
    assert!(!first.to_string().contains("PAGINATED_DOC_SENTINEL"));
    assert!(serde_json::to_vec(&first).unwrap().len() < 64 * 1024);
    let first_tools = first["result"]["tools"].as_array().unwrap();
    assert!(!first_tools.is_empty() && first_tools.len() < 7);
    let cursor = first["result"]["nextCursor"].as_str().unwrap();
    let mut names: BTreeSet<String> = first_tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect();
    let mut next_cursor = Some(cursor.to_owned());
    for id in 51..57 {
        let Some(page_cursor) = next_cursor.take() else {
            break;
        };
        let page = fixture
            .rpc(&session, id, "tools/list", json!({"cursor":page_cursor}))
            .await;
        assert!(!page.to_string().contains("PAGINATED_DOC_SENTINEL"));
        assert!(serde_json::to_vec(&page).unwrap().len() < 64 * 1024);
        for tool in page["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("{page}"))
        {
            assert!(names.insert(tool["name"].as_str().unwrap().to_owned()));
        }
        next_cursor = page["result"]["nextCursor"].as_str().map(str::to_owned);
    }
    assert!(next_cursor.is_none());
    assert_eq!(names.len(), 7);
    assert!(names.contains("broker_whoami"));

    let other_session = fixture.initialize_version(TOKEN_B, VERSION).await;
    let other_response = fixture
        .send(request(
            Method::POST,
            Some(TOKEN_B),
            Some(&other_session),
            Some(json!({
                "jsonrpc":"2.0","id":52,"method":"tools/list","params":{"cursor":cursor}
            })),
        ))
        .await;
    assert_eq!(rpc_body(other_response).await["error"]["code"], -32602);
    let mut forged = cursor.to_owned();
    let replacement = if forged.ends_with('0') { '1' } else { '0' };
    forged.pop();
    forged.push(replacement);
    assert_eq!(
        fixture
            .rpc(&session, 53, "tools/list", json!({"cursor":forged}))
            .await["error"]["code"],
        -32602
    );
    assert_eq!(
        fixture.rpc(&session, 54, "ping", json!({})).await["result"],
        json!({})
    );
}

#[tokio::test]
async fn mcp_intake_deadline_cannot_be_extended_by_trickling_body_bytes() {
    let fixture = Fixture::new(|config| {
        config.mcp.protocol_timeout_ms = 200;
        config.limits.streaming_idle_timeout_ms = 1000;
    })
    .await;
    let session = fixture.initialize().await;
    let mut slow = request(Method::POST, Some(TOKEN_A), Some(&session), None);
    *slow.body_mut() = Body::from_stream(stream::unfold(0, |sent| async move {
        if sent >= 100 {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        Some((Ok::<_, std::io::Error>(Bytes::from_static(b" ")), sent + 1))
    }));
    let response = fixture.send(slow).await;
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    let bytes = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert!(std::str::from_utf8(&bytes).unwrap().contains("deadline"));
    assert_eq!(
        fixture.rpc(&session, 60, "ping", json!({})).await["result"],
        json!({})
    );
}
#[tokio::test]
async fn mcp_stalled_intake_is_bounded_per_principal_and_drop_releases_capacity() {
    let fixture = Fixture::new(|config| {
        config.mcp.max_control_requests = 1;
        config.mcp.max_control_requests_per_principal = 1;
    })
    .await;
    let session = fixture.initialize().await;
    let entered = Arc::new(tokio::sync::Semaphore::new(0));
    let mut stalled = request(Method::POST, Some(TOKEN_A), Some(&session), None);
    let entered_body = entered.clone();
    *stalled.body_mut() = Body::from_stream(stream::once(async move {
        entered_body.add_permits(1);
        std::future::pending::<Result<Bytes, std::io::Error>>().await
    }));
    let app = fixture.app.clone();
    let pending = tokio::spawn(async move { app.oneshot(stalled).await });
    tokio::time::timeout(Duration::from_secs(2), entered.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    let response = fixture
        .send(request(
            Method::POST,
            Some(TOKEN_B),
            Some(&session),
            Some(json!({"jsonrpc":"2.0","id":61,"method":"ping"})),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    assert_eq!(
        fixture.rpc(&session, 62, "ping", json!({})).await["result"],
        json!({})
    );
}

struct FileCatalogProvider;
fn fixture_documentation() -> Value {
    json!({
        "usage":"DOC_SENTINEL: complete extended fixture usage",
        "inputExamples":[{"label":"Quoted nested inputs", "inputs":{
            "project":"TEST", "message":"A \"quote\", C:\\notes\\file and a newline\nsecond line",
            "nested":{"items":[{"value":"é"}]}
        }}]
    })
}
impl agent_access_provider::test_support::DescribedProvider for FileCatalogProvider {
    fn descriptor(&self) -> ServiceDescriptor {
        let mut descriptor = agent_access_fake::fake_descriptor();
        descriptor.service = "jira".into();
        descriptor.display_name = "Jira file boundary fixture".into();
        descriptor.credentials = CredentialDescriptor::default();
        let echo = descriptor.actions[0].clone();
        let action = |name: &str| {
            let mut action = echo.clone();
            action.action = name.into();
            action.documentation = Some(fixture_documentation());
            if name == "issue.view" {
                action.input_schema["properties"]["message"]["x-agent-access-sensitive"] =
                    json!(true);
            }
            action.read_only = matches!(name, "issue.view" | "attachment.download");
            action
        };
        descriptor.actions = vec![
            action("issue.view"),
            action("attachment.add").multipart_upload(attachment_upload_plan(&["project"], None)),
            action("attachment.download").raw_download(),
        ];
        descriptor
    }
}

#[async_trait::async_trait]
impl Provider for FileCatalogProvider {
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        agent_access_fake::FakeProvider
            .echo_scopes("echo", request.inputs())
            .map(ScopeResolution::resources)
    }
    async fn invoke(&self, _request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        panic!("file actions must never reach this HTTP MCP provider")
    }
}
#[tokio::test]
async fn mcp_file_actions_remain_describable_but_are_not_native_http_tools() {
    let fixture = Fixture::with_providers(
        |config| {
            config.mcp.max_response_bytes = 64 * 1024;
            config.policy.grants[0].service = "jira".into();
            config.policy.grants[0].actions = vec![
                "issue.view".into(),
                "attachment.add".into(),
                "attachment.download".into(),
            ];
            let mut credential = config.credentials.service["fake"].clone();
            credential.kind = "basic_api_token".into();
            credential.username_ref = credential.token_ref.clone();
            config
                .credentials
                .service
                .insert("jira".into(), credential.clone());
            credential.read_only = Some(true);
            config.credentials.lookup.insert("jira".into(), credential);
            config
                .providers
                .insert(agent_access_jira::JiraProviderConfig {
                    tenant_host: "example.atlassian.net".into(),
                    cloud_id: None,
                    egress_proxy: None,
                    allowed_upstream_hosts: vec![
                        "https://example.atlassian.net/rest/api/3/**".into(),
                    ],
                    attachments: Default::default(),
                    content: Default::default(),
                    search: Default::default(),
                    listing: Default::default(),
                    comments: Default::default(),
                    issue_links: Default::default(),
                    custom_fields: Default::default(),
                });
        },
        vec![Arc::new(FileCatalogProvider)],
    )
    .await;
    let mut specifications = Vec::new();
    for (id, path) in [
        "/v1/spec/catalog",
        "/v1/spec/openapi.json",
        "/v1/spec/send-schema.json",
        "/v1/services/jira",
    ]
    .into_iter()
    .enumerate()
    {
        let response = spec_get(
            fixture.app.clone(),
            path,
            &format!("docs-{id}"),
            Some(TOKEN_A),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        specifications.push(response_json(response).await);
    }
    let catalog = &specifications[0];
    let openapi = &specifications[1];
    let send = &specifications[2];
    let raw = &specifications[3];
    let jira = catalog["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|service| service["service"] == "jira")
        .unwrap();
    for action in ["issue.view", "attachment.add", "attachment.download"] {
        for service in [jira, raw] {
            let definition = service["actions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|candidate| candidate["action"] == action)
                .unwrap();
            assert_eq!(definition["documentation"], fixture_documentation());
        }
        assert_eq!(
            openapi["paths"][format!("/v1/invoke/jira/{action}")]["post"]["x-agent-access-documentation"],
            fixture_documentation()
        );
        assert_eq!(
            send_action_variant(send, "jira", action)["x-agent-access-documentation"],
            fixture_documentation()
        );
    }
    let session = fixture.initialize().await;
    let listing = fixture.rpc(&session, 70, "tools/list", json!({})).await;
    let tools = listing["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);
    assert!(
        !serde_json::to_string(tools)
            .unwrap()
            .contains("extended fixture usage")
    );
    let described = fixture
        .call(
            &session,
            69,
            "actions_describe",
            json!({"service":"jira","action":"issue.view"}),
        )
        .await;
    assert_eq!(
        structured(&described)["documentation"],
        fixture_documentation()
    );
    assert!(
        structured(&described)["mcpTool"]
            .get("documentation")
            .is_none()
    );
    assert!(
        !structured(&described)["mcpTool"]
            .to_string()
            .contains("DOC_SENTINEL")
    );
    assert_eq!(
        serde_json::from_str::<Value>(described["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap(),
        *structured(&described)
    );
    assert!(serde_json::to_vec(&described).unwrap().len() < 64 * 1024);
    for (index, action) in ["attachment.add", "attachment.download"]
        .into_iter()
        .enumerate()
    {
        let name = agent_access_core::mcp::tool_name("jira", action);
        assert!(!tools.iter().any(|tool| tool["name"] == name));
        let described = fixture
            .call(
                &session,
                71 + index as u64,
                "actions_describe",
                json!({"service":"jira","action":action}),
            )
            .await;
        assert_eq!(structured(&described)["action"], action);
        assert_eq!(
            structured(&described)["documentation"],
            fixture_documentation()
        );
        assert!(structured(&described).get("mcpTool").is_none());
        assert!(structured(&described).get("mcpToolUnavailable").is_none());
        let direct = fixture
            .call(
                &session,
                73 + index as u64,
                &name,
                json!({"inputs":{"project":"TEST"}}),
            )
            .await;
        assert_eq!(direct["error"]["code"], -32602);
    }
    // Startup's readiness probe creates the store; nothing is recorded.
    assert!(read_audit_records(&fixture.audit_path).is_empty());
}

/// Reloads the fixture's configuration, changed by `configure`, as SIGUSR2
/// does.
async fn publish_reload(fixture: &Fixture, configure: impl FnOnce(&mut BrokerConfig)) {
    let mut config = fixture.state.current().runtime.config().clone();
    configure(&mut config);
    fixture.broker.reload_config(&config).await;
}
#[tokio::test]
async fn mcp_ordinary_reload_preserves_session_and_admitted_preparation_delivery() {
    let provider = ControlledProvider::new(true);
    let fixture = controlled_fixture(provider.clone()).await;
    let session = fixture.initialize().await;
    let response = start_controlled_call(&fixture, &session, 80).await;
    provider.wait_entered().await;
    publish_reload(&fixture, |_| {}).await;
    assert_eq!(
        fixture.rpc(&session, 81, "ping", json!({})).await["result"],
        json!({})
    );
    provider.release.add_permits(1);
    assert_eq!(structured(&rpc_body(response).await)["decision"], "allow");
    assert_eq!(provider.executions.load(Ordering::SeqCst), 1);
    assert_eq!(
        read_audit_records_without_reloads(&fixture.audit_path).len(),
        1
    );
}
#[tokio::test]
async fn mcp_policy_reload_preserves_session_and_refreshes_discovery() {
    let fixture = Fixture::new(|_| {}).await;
    let session = fixture.initialize().await;
    publish_reload(&fixture, |config| config.policy.grants.clear()).await;
    let listing = fixture.rpc(&session, 82, "tools/list", json!({})).await;
    assert_eq!(listing["result"]["tools"].as_array().unwrap().len(), 6);
    let resources = fixture.call(&session, 83, "services_list", json!({})).await;
    assert_eq!(structured(&resources)["services"], json!([]));
}
#[tokio::test]
async fn mcp_security_reload_expires_session_but_drains_admitted_preparation() {
    let provider = ControlledProvider::new(true);
    let fixture = controlled_fixture(provider.clone()).await;
    let session = fixture.initialize().await;
    let response = start_controlled_call(&fixture, &session, 84).await;
    provider.wait_entered().await;
    publish_reload(&fixture, |config| {
        config.mcp.allowed_origins = vec!["https://allowed.example.test".into()]
    })
    .await;
    let stale = fixture
        .send(request(
            Method::POST,
            Some(TOKEN_A),
            Some(&session),
            Some(json!({"jsonrpc":"2.0","id":85,"method":"ping"})),
        ))
        .await;
    assert_eq!(stale.status(), StatusCode::NOT_FOUND);
    drop(response);
    provider.release.add_permits(1);
    assert_eq!(
        fixture
            .state
            .operations
            .shutdown(Duration::from_secs(5))
            .await,
        0
    );
    assert_eq!(provider.executions.load(Ordering::SeqCst), 1);
    let records = read_audit_records_without_reloads(&fixture.audit_path);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["decision"], "allow");
}
#[tokio::test]
async fn mcp_auth_failure_budget_does_not_charge_or_block_successful_requests() {
    let fixture =
        Fixture::new(|config| config.limits.auth_requests_per_source_per_minute = 1).await;
    let session = fixture.initialize().await;
    for id in 90..94 {
        assert_eq!(
            fixture.rpc(&session, id, "ping", json!({})).await["result"],
            json!({})
        );
    }
    let first = fixture
        .send(request(
            Method::POST,
            Some("invalid-mcp-token"),
            None,
            Some(json!({})),
        ))
        .await;
    assert_eq!(first.status(), StatusCode::UNAUTHORIZED);
    let second = fixture
        .send(request(
            Method::POST,
            Some("invalid-mcp-token"),
            None,
            Some(json!({})),
        ))
        .await;
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        fixture.rpc(&session, 94, "ping", json!({})).await["result"],
        json!({})
    );
}
#[tokio::test]
async fn mcp_cancellation_and_delete_survive_invocation_exhaustion_and_keep_explicit_cancel() {
    let provider = ControlledProvider::new(true);
    // A one-call invocation budget before any session exists.
    let fixture =
        controlled_fixture_with(provider.clone(), |config| fake_invocation_limit(config, 1)).await;
    let session = fixture.initialize().await; // Protocol messages are not counted.
    let response = start_controlled_call(&fixture, &session, 95).await; // Spends the budget.
    provider.wait_entered().await;
    assert_eq!(
        fixture.rpc(&session, 96, "ping", json!({})).await["result"],
        json!({})
    );
    cancel_controlled_call(&fixture, &session, 95).await;
    assert_eq!(
        fixture
            .send(request(Method::DELETE, Some(TOKEN_A), Some(&session), None))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    drop(response);
    assert_eq!(
        fixture
            .state
            .operations
            .shutdown(Duration::from_secs(5))
            .await,
        0
    );
    assert_eq!(provider.executions.load(Ordering::SeqCst), 0);
    let records = read_audit_records(&fixture.audit_path);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["reasonCode"], "operation_cancelled");
    // The cancelled call was admitted, so it spent the one-call budget.
    assert!(
        fixture
            .state
            .shared_invocations
            .try_admit(
                "mcp-user",
                "fake",
                agent_access_core::InvocationLimit::new(1, 60).unwrap()
            )
            .is_err()
    );
}
#[tokio::test]
async fn mcp_sse_keepalives_preserve_long_calls_with_short_transport_idle_timeout() {
    let provider = ControlledProvider::new(false);
    let fixture = controlled_fixture_with(provider.clone(), |config| {
        config.limits.streaming_idle_timeout_ms = 200;
    })
    .await;
    let session = fixture.initialize().await;
    let response = start_controlled_call(&fixture, &session, 97).await;
    provider.wait_entered().await;
    let reading = tokio::spawn(rpc_body(response));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        !reading.is_finished(),
        "SSE closed before the provider finished"
    );
    provider.release.add_permits(1);
    assert_eq!(structured(&reading.await.unwrap())["decision"], "allow");
    assert_eq!(provider.executions.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn mcp_unread_responses_do_not_keep_the_runtime_snapshot_through_shutdown() {
    let fixture = Fixture::new(|_| {}).await;
    let session = fixture.initialize().await;
    let closing = fixture.initialize().await;
    // A native call's result, an accepted notification and a session DELETE,
    // none of whose bodies are read before the broker stops.
    let call = fixture
        .send(request(
            Method::POST,
            Some(TOKEN_A),
            Some(&session),
            Some(
                json!({"jsonrpc":"2.0","id":110,"method":"tools/call","params":{
                    "name":agent_access_core::mcp::tool_name("fake", "echo"),
                    "arguments":{"inputs":{"project":"TEST","message":"unread"}}
                }}),
            ),
        ))
        .await;
    assert_eq!(call.status(), StatusCode::OK);
    let notification = fixture
        .send(request(
            Method::POST,
            Some(TOKEN_A),
            Some(&session),
            Some(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":111}})),
        ))
        .await;
    assert_eq!(notification.status(), StatusCode::ACCEPTED);
    let deleted = fixture
        .send(request(Method::DELETE, Some(TOKEN_A), Some(&closing), None))
        .await;
    assert_eq!(deleted.status(), StatusCode::ACCEPTED);
    // The call executes and is audited although its result is never read.
    tokio::time::timeout(Duration::from_secs(10), async {
        while read_audit_records(&fixture.audit_path).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the unread call was not audited");
    let Fixture {
        broker,
        app,
        state,
        audit_path,
        _directory,
        ..
    } = fixture;
    drop((app, state));
    // Stopping fails while any state lock is still held.
    let report = broker.stop().await;
    assert!(report.is_clean(), "{report:?}");
    let records = read_audit_records(&audit_path);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["decision"], "allow");
    drop(call);
    // The released responses still deliver their bodies.
    for response in [notification, deleted] {
        let body = tokio::time::timeout(
            Duration::from_secs(10),
            axum::body::to_bytes(response.into_body(), 1024),
        )
        .await
        .expect("an accepted MCP response body did not terminate")
        .unwrap();
        assert!(body.is_empty());
    }
}

#[path = "mcp/scoped.rs"]
pub(super) mod scoped;

#[tokio::test]
async fn mcp_sessions_bind_trusted_caller_and_loaded_secret_revision() {
    use agent_access_core::{
        CALLER_AUTHORIZATION_HEADER, TrustedCallerConfig, TrustedCallerContextMode,
    };
    let directory = tempfile::tempdir().unwrap();
    let caller_path = directory.path().join("caller");
    let other_path = directory.path().join("other");
    let secret = "caller-mcp-secret-0123456789";
    let other = "other-mcp-secret-0123456789";
    let rotated = "rotated-mcp-secret-0123456789";
    std::fs::write(&caller_path, secret).unwrap();
    std::fs::write(&other_path, other).unwrap();
    let fixture = Fixture::new(|config| {
        for (name, path) in [("dispatch", &caller_path), ("other", &other_path)] {
            config.identity.trusted_callers.insert(
                name.into(),
                TrustedCallerConfig {
                    credential_transport: Default::default(),
                    username_namespace: None,
                    credential_ref: format!("file:{}", path.display()),
                    context_mode: TrustedCallerContextMode::Fixed,
                    execution_context: Some("default".into()),
                    allowed_execution_contexts: None,
                    allow_forwarded_identity: false,
                    allow_access_key_resolution: false,
                    access_key_snapshot_types: Vec::new(),
                    allow_identity_token_resolution: false,
                },
            );
        }
    })
    .await;
    let send = |secret: &str, session: Option<&str>, initialize: bool| {
        let mut request = request(
            Method::POST,
            Some(TOKEN_A),
            session,
            Some(if initialize {
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":VERSION,"capabilities":{},"clientInfo":{"name":"caller-binding","version":"1"}}})
            } else {
                json!({"jsonrpc":"2.0","id":2,"method":"ping"})
            }),
        );
        request.headers_mut().insert(
            CALLER_AUTHORIZATION_HEADER,
            HeaderValue::from_str(&format!("Bearer {secret}")).unwrap(),
        );
        request
    };
    let response = fixture.send(send(secret, None, true)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let session = response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let _ = rpc_body(response).await;
    let mut notification = request(
        Method::POST,
        Some(TOKEN_A),
        Some(&session),
        Some(json!({"jsonrpc":"2.0","method":"notifications/initialized"})),
    );
    notification.headers_mut().insert(
        CALLER_AUTHORIZATION_HEADER,
        HeaderValue::from_str(&format!("Bearer {secret}")).unwrap(),
    );
    assert_eq!(
        fixture.send(notification).await.status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        fixture
            .send(send(other, Some(&session), false))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fixture
            .send(send(secret, Some(&session), false))
            .await
            .status(),
        StatusCode::OK
    );
    // The reference and all capabilities stay unchanged. Only loaded secret
    // material changes, so config-profile hashing alone cannot invalidate it.
    std::fs::write(&caller_path, rotated).unwrap();
    publish_reload(&fixture, |_| {}).await;
    assert_eq!(
        fixture
            .send(send(secret, Some(&session), false))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fixture
            .send(send(rotated, Some(&session), false))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fixture.send(send(rotated, None, true)).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn http_caller_admission_envelopes_prove_zero_provider_invocations() {
    use agent_access_core::{
        CALLER_AUTHORIZATION_HEADER, TrustedCallerConfig, TrustedCallerContextMode,
    };
    let directory = tempfile::tempdir().unwrap();
    let caller_path = directory.path().join("caller");
    std::fs::write(&caller_path, "caller-test-secret-0123456789").unwrap();
    let provider = ControlledProvider::new(false);
    let fixture = Fixture::with_providers(
        |config| {
            config.execution_context = Some(ExecutionContextConfig {
                allowed_values: vec!["default".into(), "internal".into()],
                default_context: Some("default".into()),
            });
            config.policy.grants[0].execution_contexts = Some(vec!["default".into()]);
            config.identity.trusted_callers.insert(
                "dispatch".into(),
                TrustedCallerConfig {
                    credential_transport: Default::default(),
                    username_namespace: None,
                    credential_ref: format!("file:{}", caller_path.display()),
                    context_mode: TrustedCallerContextMode::Asserted,
                    execution_context: None,
                    allowed_execution_contexts: Some(vec!["default".into()]),
                    allow_forwarded_identity: false,
                    allow_access_key_resolution: false,
                    access_key_snapshot_types: Vec::new(),
                    allow_identity_token_resolution: false,
                },
            );
        },
        vec![provider.clone()],
    )
    .await;
    let caller = (
        CALLER_AUTHORIZATION_HEADER,
        "Bearer caller-test-secret-0123456789",
    );
    let auth = ("authorization", "Bearer mcp-test-token-alpha");
    let context = (EXECUTION_CONTEXT_HEADER, "default");
    for (headers, action, reason, status) in [
        (
            vec![auth, context],
            "caller.authenticate",
            "caller_authentication_required",
            StatusCode::UNAUTHORIZED,
        ),
        (
            vec![auth, context, (CALLER_AUTHORIZATION_HEADER, "Bearer bad")],
            "caller.authenticate",
            "caller_authentication_invalid",
            StatusCode::UNAUTHORIZED,
        ),
        (
            vec![auth, caller],
            "caller.authenticate",
            "execution_context_required",
            StatusCode::FORBIDDEN,
        ),
        (
            vec![auth, caller, (EXECUTION_CONTEXT_HEADER, "INTERNAL")],
            "caller.authenticate",
            "execution_context_invalid",
            StatusCode::FORBIDDEN,
        ),
        (
            vec![auth, caller, (EXECUTION_CONTEXT_HEADER, "internal")],
            "caller.authenticate",
            "execution_context_denied",
            StatusCode::FORBIDDEN,
        ),
        (
            vec![
                auth,
                caller,
                context,
                ("x-aw-identity-token-sha256", "sha256:forbidden"),
            ],
            "caller.authenticate",
            "caller_identity_forwarding_denied",
            StatusCode::FORBIDDEN,
        ),
        (
            vec![caller, context],
            "identity.authenticate",
            "identity_required",
            StatusCode::UNAUTHORIZED,
        ),
        (
            vec![caller, context, ("authorization", "Bearer invalid")],
            "identity.authenticate",
            "identity_invalid",
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/v1/invoke/fake/echo")
            .extension(ConnectInfo("127.0.0.1:5555".parse::<SocketAddr>().unwrap()))
            .header(REQUEST_ID_HEADER, "zero-provider-proof")
            .header(CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = fixture
            .send(
                request
                    .body(Body::from(json!({"inputs":{"project":"TEST"}}).to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status(), status, "{reason}");
        let body = response_json(response).await;
        assert_eq!(body["service"], "broker");
        assert_eq!(body["action"], action);
        assert_eq!(body["reasonCode"], reason);
        assert_eq!(body["decision"], "deny");
        assert_eq!(body["resourceScopes"], json!({}));
        assert_eq!(body["agentRequestId"], "zero-provider-proof");
        assert!(body.get("result").is_none_or(Value::is_null));
        assert_eq!(provider.executions.load(Ordering::SeqCst), 0);
    }
}

/// A provider reporting ingress admission's host-only reason codes after work
/// was dispatched never produces an admission proof: the Broker reports its
/// provider contract failure, attributed to the provider operation.
struct PostDispatchReasonProvider {
    reason: ReasonCode,
    raw_download: bool,
    executions: AtomicUsize,
}

impl agent_access_provider::test_support::DescribedProvider for PostDispatchReasonProvider {
    fn descriptor(&self) -> ServiceDescriptor {
        let mut descriptor = agent_access_fake::fake_descriptor();
        if self.raw_download {
            descriptor.actions[0] = descriptor.actions[0].clone().raw_download();
        }
        descriptor
    }
}

#[async_trait::async_trait]
impl Provider for PostDispatchReasonProvider {
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        agent_access_fake::FakeProvider
            .echo_scopes("echo", request.inputs())
            .map(ScopeResolution::resources)
    }

    async fn invoke(&self, _request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        let error = match self.reason {
            ReasonCode::RateLimited | ReasonCode::ConcurrencyLimited => {
                ProviderError::error(self.reason, "provider failed after dispatch")
            }
            _ => ProviderError::deny(self.reason, "provider failed after dispatch"),
        };
        Err(error.with_result(json!({
            "executionState": "unknown",
            "retrySafe": false,
            "providerReceipt": "invoked"
        })))
    }
}

#[tokio::test]
async fn post_dispatch_reasons_never_become_admission_proofs_on_http_or_mcp() {
    for reason in [
        ReasonCode::RateLimited,
        ReasonCode::ConcurrencyLimited,
        ReasonCode::IdentityInvalid,
        ReasonCode::ExecutionContextDenied,
    ] {
        // Keep the canonical fake.echo action so configuration validation uses
        // its real policy contract; vary only the injected transport descriptor.
        for raw_download in [false, true] {
            let provider = Arc::new(PostDispatchReasonProvider {
                reason,
                raw_download,
                executions: AtomicUsize::new(0),
            });
            let fixture = Fixture::with_providers(|_| {}, vec![provider.clone()]).await;
            // A provider cannot report these host-only reasons: the Broker
            // replaces them with its provider contract failure, still
            // attributed to the provider operation and with an unknown,
            // not retry-safe execution state, never the provider's receipt.
            let assert_provider_error = |envelope: &Value| {
                assert_eq!(envelope["service"], "fake", "{envelope}");
                assert_eq!(envelope["action"], "echo", "{envelope}");
                assert_eq!(envelope["decision"], "error", "{envelope}");
                assert_eq!(
                    envelope["reasonCode"], "broker_provider_contract_failed",
                    "{envelope}"
                );
                assert_eq!(envelope["resourceScopes"], json!({"project":["TEST"]}));
                assert_eq!(
                    envelope["result"],
                    json!({
                        "executionState": "unknown",
                        "retrySafe": false
                    })
                );
                assert!(
                    !envelope
                        .to_string()
                        .contains("provider failed after dispatch"),
                    "{envelope}"
                );
            };
            // JSON goes through owned operation dispatch; raw download uses the
            // nonowned invocation path and must retain the same failure contract.
            let accept = if raw_download {
                "application/octet-stream"
            } else {
                "application/json"
            };
            let request = Request::builder()
                .method(Method::POST)
                .uri("/v1/invoke/fake/echo")
                .extension(ConnectInfo("127.0.0.1:5555".parse::<SocketAddr>().unwrap()))
                .header(REQUEST_ID_HEADER, "post-dispatch-proof")
                .header(AUTHORIZATION, format!("Bearer {TOKEN_A}"))
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, accept)
                .body(Body::from(
                    json!({"inputs":{"project":"TEST","message":"fail after dispatch"}})
                        .to_string(),
                ))
                .unwrap();
            let response = fixture.send(request).await;
            assert_eq!(
                response.status().as_u16(),
                ReasonCode::BrokerProviderContractFailed.http_status()
            );
            let envelope = response_json(response).await;
            assert_eq!(envelope["agentRequestId"], "post-dispatch-proof");
            assert_provider_error(&envelope);
            if !raw_download {
                let session = fixture.initialize().await;
                let response = fixture
                    .call(
                        &session,
                        51,
                        &agent_access_core::mcp::tool_name("fake", "echo"),
                        json!({"inputs":{"project":"TEST","message":"fail after dispatch"}}),
                    )
                    .await;
                assert_eq!(response["result"]["isError"], true, "{response}");
                assert_provider_error(&response["result"]["structuredContent"]);
            }
            let expected_calls = if raw_download { 1 } else { 2 };
            assert_eq!(provider.executions.load(Ordering::SeqCst), expected_calls);
            let records = read_audit_records(&fixture.audit_path);
            assert_eq!(records.len(), expected_calls);
            assert!(records.iter().all(|record| record["service"] == "fake"
                && record["reasonCode"] == "broker_provider_contract_failed"));
        }
    }
}
