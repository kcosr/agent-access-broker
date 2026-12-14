//! Run the production Jira HTTP adapter against an isolated Atlassian gateway.
use super::*;
use serde_json::Value;
use wiremock::MockServer;

const CLOUD: &str = "11111111-2222-4333-8444-555555555555";
pub(super) const API: &str = "/ex/jira/11111111-2222-4333-8444-555555555555/rest/api/3";

pub(super) async fn start(
    server: &MockServer,
    actions: &[&str],
    personal_actions: Option<&[&str]>,
) -> RunningBroker {
    start_with(server, actions, personal_actions, async |_, _| (None, ()))
        .await
        .0
}

pub(super) async fn start_with<T>(
    server: &MockServer,
    actions: &[&str],
    personal_actions: Option<&[&str]>,
    configure: impl AsyncFnOnce(&IsolatedBroker, &mut toml::Value) -> (Option<ManagedFixture>, T),
) -> (RunningBroker, T) {
    let application = IsolatedBroker::new(
        agent_access_broker::composition().unwrap(),
        agent_access_broker::build_identity(),
    )
    .unwrap();
    let access = if personal_actions.is_some() {
        JiraAccess::AgentPerUser
    } else {
        JiraAccess::AgentService
    };
    let mut document: toml::Value =
        toml::from_str(&jira_document(application.directory(), access)).unwrap();
    provider_actions::configure_bearer_mcp(&application, &mut document);
    document["providers"]["jira"]["allowed_upstream_hosts"] = toml::Value::try_from(vec![
        "https://api.atlassian.com/ex/jira/**",
        "https://example.atlassian.net/rest/api/3/**",
    ])
    .unwrap();
    document["providers"]["jira"]
        .as_table_mut()
        .unwrap()
        .insert("cloud_id".into(), CLOUD.into());
    for kind in ["service", "lookup"] {
        document["credentials"][kind]["jira"]
            .as_table_mut()
            .unwrap()
            .insert("profile".into(), "atlassian-scoped-api-token".into());
    }
    for grant in document["policy"]["grants"].as_array_mut().unwrap() {
        let selected = if grant["credential_mode"].as_str() == Some("per_user") {
            personal_actions.unwrap()
        } else {
            actions
        };
        grant["actions"] = toml::Value::try_from(selected).unwrap();
        grant["resources"] =
            toml::Value::try_from(BTreeMap::from([("resource_ids", vec!["project-proj"])]))
                .unwrap();
    }
    if personal_actions.is_some() {
        let file = application.directory().join("jira-per-user-store.json");
        let mut store: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        store["credentials"][0]["type"] = json!("bearer_token");
        store["credentials"][0]
            .as_object_mut()
            .unwrap()
            .remove("username_ref");
        std::fs::write(file, serde_json::to_vec(&store).unwrap()).unwrap();
    }
    let (pg, extra) = configure(&application, &mut document).await;
    let mut config: JiraProviderConfig = document["providers"]["jira"].clone().try_into().unwrap();
    config
        .allowed_upstream_hosts
        .push(format!("{}/**", server.uri()));
    let gateway = server.uri();
    let broker = application
        .managed_document(pg.as_ref(), toml::to_string(&document).unwrap())
        .provider_fixture(
            "jira",
            ProviderFixture::factory(move |context| {
                agent_access_jira::test_support::provider_with_gateway(
                    config.clone(),
                    context.build_context(),
                    &gateway,
                )
                .unwrap()
            }),
        )
        .start()
        .await
        .unwrap();
    (broker, extra)
}
