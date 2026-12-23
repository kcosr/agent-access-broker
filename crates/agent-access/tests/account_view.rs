//! Personal account reads through the real Broker, CLI and native HTTP adapters.
#[path = "common/list_mcp.rs"]
mod list_mcp;
#[path = "common/provider_actions.rs"]
mod provider_actions;

use agent_access_broker_host::test_support::{IsolatedBroker, ProviderFixture};
use agent_access_provider::REQUEST_ID_HEADER;
use provider_actions::{HttpMcp, assert_projections, command, configure_bearer_mcp, run, send};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, method, path},
};

const CLOUD: &str = "11111111-2222-4333-8444-555555555555";
const READ: &str = "account.view";
const SERVICES: [&str; 3] = ["jira", "confluence", "gitlab"];

fn fixture(server: &MockServer, mode: &str) -> IsolatedBroker {
    let application = IsolatedBroker::new(
        agent_access_broker::composition().unwrap(),
        agent_access_broker::build_identity(),
    )
    .unwrap();
    let directory = application.directory();
    let token = directory.secret_file("caller", "agent-token").unwrap();
    let atlassian = json!({
        "tenant_host":"example.atlassian.net", "cloud_id":CLOUD,
        "allowed_upstream_hosts":["https://example.atlassian.net/**","https://api.atlassian.com/ex/**"]
    });
    let mut config = json!({
        "identity":{"mode":"required","authority":"toml","sources":[{
            "type":"static_principals","name":"local","header":"Authorization","scheme":"Bearer",
            "principals":[{"principal":"alice","token_refs":[format!("file:{}",token.display())]}]
        }]},
        "providers":{"jira":atlassian,"confluence":atlassian,"gitlab":{
            "api_base_url":format!("{}/api/v4",server.uri()),"web_base_url":server.uri(),
            "allowed_upstream_hosts":[format!("{}/api/v4/**",server.uri())]
        }},
        "policy":{"authority":"toml","default_decision":"deny","grants":[]},
        "limits":{"upload_spool_dir":directory.join("spool")},
        "audit":{"type":"jsonl","path":directory.join("audit.jsonl")}
    });
    for service in SERVICES {
        let secret = directory
            .secret_file(format!("{service}.token"), format!("personal-{service}"))
            .unwrap();
        let credential = json!({
            "type":"bearer_token","token_ref":format!("file:{}",secret.display())
        });
        config["credentials"][mode][service] = if mode == "per_user" {
            let mut entry = credential;
            entry["principal"] = json!("alice");
            let file = directory
                .secret_file(
                    format!("{service}.json"),
                    json!({"credentials":[entry]}).to_string(),
                )
                .unwrap();
            json!({"type":"secret_store","provider":"local_file","path":file})
        } else {
            credential
        };
        config["policy"]["grants"].as_array_mut().unwrap().push(json!({
            "subjects":["user:alice"], "service":service, "actions":[READ], "credential_mode":mode
        }));
    }
    let mut document = toml::Value::try_from(config).unwrap();
    configure_bearer_mcp(&application, &mut document);
    let mut jira: agent_access_jira::JiraProviderConfig =
        document["providers"]["jira"].clone().try_into().unwrap();
    let mut confluence: agent_access_confluence::ConfluenceProviderConfig =
        document["providers"]["confluence"]
            .clone()
            .try_into()
            .unwrap();
    let jira_gateway = server.uri();
    let confluence_gateway = server.uri();
    jira.allowed_upstream_hosts
        .push(format!("{jira_gateway}/**"));
    confluence
        .allowed_upstream_hosts
        .push(format!("{confluence_gateway}/**"));
    application
        .config_document(toml::to_string(&document).unwrap())
        .provider_fixture(
            "jira",
            ProviderFixture::factory(move |context| {
                agent_access_jira::test_support::provider_with_gateway(
                    jira.clone(),
                    context.build_context(),
                    &jira_gateway,
                )
                .unwrap()
            }),
        )
        .provider_fixture(
            "confluence",
            ProviderFixture::factory(move |context| {
                agent_access_confluence::test_support::provider_with_gateway(
                    confluence.clone(),
                    context.build_context(),
                    &confluence_gateway,
                )
                .unwrap()
            }),
        )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_view_rejects_shared_grants_at_startup() {
    let upstream = MockServer::start().await;
    let error = fixture(&upstream, "service")
        .start()
        .await
        .expect_err("shared account grant");
    let errors = error
        .downcast_ref::<agent_access_core::ConfigError>()
        .unwrap()
        .errors();
    for service in SERVICES {
        let expected = format!("credential mode service is unsupported for {service}.{READ}");
        assert!(
            errors.iter().any(|error| error.contains(&expected)),
            "{errors:?}"
        );
    }
    assert!(upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_view_uses_each_personal_credential_without_resource_lookups() {
    let upstream = MockServer::start().await;
    let broker = fixture(&upstream, "per_user").start().await.unwrap();
    let mut stdio = list_mcp::StdioMcp::start(command(&broker));
    stdio
        .request(
            "initialize",
            json!({
                "protocolVersion":"2025-11-25","capabilities":{},
                "clientInfo":{"name":"account-smoke","version":"1"}
            }),
        )
        .await;
    stdio.notify("notifications/initialized", json!({}));
    let listed = stdio.request("tools/list", json!({})).await;
    assert!(upstream.received_requests().await.unwrap().is_empty());
    let client = reqwest::Client::new();
    for (service, route, expected) in [
        (
            "jira",
            format!("/ex/jira/{CLOUD}/rest/api/3/myself"),
            json!({"accountId":"jira:123","displayName":"Jira Reader"}),
        ),
        (
            "confluence",
            format!("/ex/confluence/{CLOUD}/wiki/rest/api/user/current"),
            json!({"accountId":"confluence:456","displayName":"Confluence Reader"}),
        ),
        (
            "gitlab",
            "/api/v4/user".into(),
            json!({"id":987654321,"username":"git-reader","name":"GitLab Reader"}),
        ),
    ] {
        let mut profile = expected.clone();
        profile["email"] = json!("private@example.com");
        profile["emailAddress"] = json!("private@example.com");
        profile["groups"] = json!(["private-group"]);
        Mock::given(method("GET"))
            .and(path(route))
            .and(header(
                "authorization",
                format!("Bearer personal-{service}"),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(profile))
            .expect(5)
            .mount(&upstream)
            .await;
        let sensitive: &[&str] = if service == "gitlab" {
            &["/result/id", "/result/username", "/result/name"]
        } else {
            &["/result/accountId", "/result/displayName"]
        };
        let spec = assert_projections(&broker, service, READ, true, sensitive);
        assert_eq!(spec["credentialModes"], json!(["per_user"]));
        assert_eq!(spec["lookupRequired"], false);
        assert_eq!(spec["requiredScopeTypes"], json!([]));
        assert_eq!(spec["inputSchema"]["properties"], json!({}));
        assert_eq!(spec["inputSchema"]["additionalProperties"], false);

        assert_eq!(run(&broker, &[service, "account"])["result"], expected);
        assert_eq!(send(&broker, service, READ, &json!({}))["result"], expected);
        let http = client
            .post(format!(
                "{}/v1/invoke/{service}/{READ}",
                broker.public_url()
            ))
            .bearer_auth("agent-token")
            .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
            .json(&json!({"inputs":{}}))
            .send()
            .await
            .unwrap();
        assert_eq!(http.status(), reqwest::StatusCode::OK);
        assert_eq!(http.headers()["cache-control"], "no-store");
        assert_eq!(http.json::<Value>().await.unwrap()["result"], expected);

        let mcp = HttpMcp::start(&broker, service, "agent-token", false).await;
        let scoped = mcp.list().await;
        let find = |list: &Value, name: &str| {
            list["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap()
                .clone()
        };
        let remote = find(&scoped, READ);
        let local = find(&listed, &format!("{service}_account_view"));
        for tool in [&remote, &local] {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(
                tool["_meta"]["agent-access/sensitive-output-pointers"],
                json!(sensitive)
            );
        }
        let response = mcp.call(&remote, json!({"inputs":{}})).await;
        assert_eq!(response["structuredContent"]["result"], expected);
        mcp.close().await;
        let response = stdio
            .request(
                "tools/call",
                json!({
                    "name":local["name"],"arguments":{"inputs":{}}
                }),
            )
            .await;
        assert_eq!(response["result"]["structuredContent"]["result"], expected);
    }
    stdio.finish().await;
    assert_eq!(upstream.received_requests().await.unwrap().len(), 15);
    let audit = broker.audit().unwrap().text();
    assert!(audit.contains(READ));
    for private in [
        "private@example.com",
        "private-group",
        "jira:123",
        "confluence:456",
        "Jira Reader",
        "Confluence Reader",
        "987654321",
        "git-reader",
        "GitLab Reader",
    ] {
        assert!(!audit.contains(private));
    }
    broker.shutdown();
    broker.join().await.unwrap();
}
