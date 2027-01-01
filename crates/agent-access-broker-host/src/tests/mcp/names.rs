//! Naming omissions leave the real HTTP MCP session and unaffected tools usable.
use super::*;
use agent_access_provider::{
    BackendConfig, BackendRegistration, BuildContext, EgressProxyConfig, ProviderBuildError,
    ScopeRequest, ScopeResolution, ValidationContext, parse_backend_config,
};

/// A test backend selected as `fake`: the fake service with extra actions
/// whose MCP names are too long or collide when `collision` is set.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NamingBackend {
    pub(crate) collision: bool,
}

static NAMING_BACKEND: BackendRegistration = BackendRegistration::new(
    agent_access_fake::FAKE_BACKEND.module(),
    "fake",
    parse_backend_config::<NamingBackend>,
)
.with_resource_types(agent_access_fake::FAKE_BACKEND.resource_types())
.development_only();

impl BackendConfig for NamingBackend {
    fn deployment_settings(&self) -> serde_json::Value {
        let Self { collision } = self;
        serde_json::json!({"collision": collision})
    }

    fn kind(&self) -> &'static str {
        "fake"
    }

    fn validate(&self, _context: &ValidationContext<'_>, _errors: &mut Vec<String>) {}

    fn descriptor(&self) -> ServiceDescriptor {
        let mut descriptor = agent_access_fake::fake_descriptor();
        let echo = descriptor.actions[0].clone();
        for name in [
            "item.read".into(),
            "file.read".into(),
            "file_read".into(),
            "a".repeat(124),
        ] {
            let mut action = echo.clone();
            action.action = name;
            if action.action == "file_read" {
                action = action.raw_download();
            }
            descriptor.actions.push(action);
        }
        if self.collision {
            let mut action = echo;
            action.action = "item_read".into();
            descriptor.actions.push(action);
        }
        descriptor
    }

    fn egress_proxies(&self) -> Vec<(String, &EgressProxyConfig)> {
        Vec::new()
    }

    fn build(&self, _host: &BuildContext<'_>) -> Result<Arc<dyn Provider>, ProviderBuildError> {
        Ok(Arc::new(self.clone()))
    }
}

#[async_trait::async_trait]
impl Provider for NamingBackend {
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        agent_access_fake::FakeProvider
            .echo_scopes("echo", request.inputs())
            .map(ScopeResolution::resources)
    }

    async fn invoke(&self, request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        agent_access_fake::FakeProvider.invoke(request).await
    }
}

pub(in crate::tests) fn configure(config: &mut BrokerConfig, collision: bool) {
    let backend = NamingBackend { collision };
    config.policy.grants[0].actions = backend
        .descriptor()
        .actions
        .into_iter()
        .map(|action| action.action)
        .collect();
    config.providers = agent_access_core::ProvidersConfig::new(Arc::new(
        crate::test_composition::backend_registry_replacing(&NAMING_BACKEND),
    ))
    .with(backend);
}

#[tokio::test]
async fn aggregate_omissions_describe_safely_and_refresh_after_a_conflict_is_removed() {
    let fixture = Fixture::new(|config| configure(config, true)).await;
    let session = fixture.initialize().await;
    let listed = fixture.rpc(&session, 2, "tools/list", json!({})).await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7, "{listed}");
    assert!(tools.iter().any(|tool| tool["name"] == "fake_echo"));
    for name in [
        "fake_item_read".to_owned(),
        "fake_file_read".to_owned(),
        format!("fake_{}", "a".repeat(124)),
    ] {
        assert!(!tools.iter().any(|tool| tool["name"] == name));
        let rejected = fixture
            .call(
                &session,
                3,
                &name,
                json!({"inputs":{"project":"TEST","message":"must not run"}}),
            )
            .await;
        assert_eq!(rejected["error"]["code"], -32602, "{rejected}");
    }
    for (action, code) in [
        ("item.read".to_owned(), "name_conflict"),
        ("item_read".to_owned(), "name_conflict"),
        ("file.read".to_owned(), "name_conflict"),
        ("a".repeat(124), "name_too_long"),
    ] {
        let described = fixture
            .call(
                &session,
                4,
                "actions_describe",
                json!({"service":"fake","action":action}),
            )
            .await;
        let detail = structured(&described);
        assert_eq!(detail["action"], action);
        assert!(detail.get("mcpTool").is_none(), "{described}");
        assert_eq!(detail["mcpToolUnavailable"], code, "{described}");
        assert!(detail["mcpToolUnavailable"].is_string());
    }
    let file = fixture
        .call(
            &session,
            5,
            "actions_describe",
            json!({"service":"fake","action":"file_read"}),
        )
        .await;
    assert!(structured(&file).get("mcpTool").is_none());
    assert!(structured(&file).get("mcpToolUnavailable").is_none());
    let allowed = fixture
        .call(
            &session,
            6,
            "fake_echo",
            json!({"inputs":{"project":"TEST","message":"still usable"}}),
        )
        .await;
    assert_eq!(structured(&allowed)["decision"], "allow");

    publish_reload(&fixture, |config| configure(config, false)).await;
    let refreshed = fixture.rpc(&session, 7, "tools/list", json!({})).await;
    assert!(
        refreshed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "fake_item_read")
    );
    let detail = fixture
        .call(
            &session,
            8,
            "actions_describe",
            json!({"service":"fake","action":"item.read"}),
        )
        .await;
    assert_eq!(structured(&detail)["mcpTool"]["name"], "fake_item_read");
    assert!(structured(&detail).get("mcpToolUnavailable").is_none());
    let allowed = fixture
        .call(
            &session,
            9,
            "fake_item_read",
            json!({"inputs":{"project":"TEST","message":"newly available"}}),
        )
        .await;
    assert_eq!(structured(&allowed)["decision"], "allow");
    assert_eq!(
        read_audit_records_without_reloads(&fixture.audit_path)
            .iter()
            .filter(|record| record["decision"] == "allow")
            .count(),
        2
    );
}
