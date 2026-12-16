//! Teams has no execution credential. Its signed destination is an
//! encrypted attribute of a managed resource.
use super::*;
use crate::{BackendRegistry, ProvidersConfig};
use agent_access_teams::{TEAMS_BACKEND, TEAMS_DESTINATION_RESOURCE, TeamsConfig};

const ORIGIN: &str = "https://example.environment.api.powerplatform.com";

pub(super) fn respond(request: &str, stream: &mut impl Read, calls: &Calls) -> String {
    assert!(request.starts_with("POST /workflow?sig=original HTTP/1.1\r\n"));
    assert!(!request.to_ascii_lowercase().contains("authorization:"));
    let length = request
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            name.eq_ignore_ascii_case("content-length").then_some(value)
        })
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert!(length < 2048);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    let card: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        card["attachments"][0]["content"]["body"][0]["text"],
        "release complete"
    );
    calls.lock().unwrap().push(("/workflow".into(), "original"));
    String::new()
}

fn attributes(signature: &str) -> ResourceAttributes {
    ResourceAttributes::from(BTreeMap::from([(
        "webhookUrl".into(),
        format!("{ORIGIN}/workflow?sig={signature}"),
    )]))
}

async fn fixture() -> (BrokerRuntime, HeaderMap, Tenant) {
    let mut config = base_fake_config();
    crate::postgresql::test_support::ManagedFixture::new()
        .await
        .configure(&mut config, true);
    config.deployment.enable_fake_service = false;
    config.credentials = Default::default();
    config.providers = ProvidersConfig::new(Arc::new(
        BackendRegistry::new([&TEAMS_BACKEND]).unwrap(),
    ))
    .with(TeamsConfig {
        allowed_upstream_hosts: vec![format!("{ORIGIN}/**")],
        egress_proxy: None,
    });
    config.policy.authority = "managed".into();
    config.policy.resources.clear();
    config.policy.grants.clear();
    let (runtime, tenant) = start(config).await;
    runtime
        .create_managed_resource(crate::CreateResourceRequest {
            id: Some("release".into()),
            browser_url: None,
            display_name: Some("Release alerts".into()),
            resource_type: TEAMS_DESTINATION_RESOURCE.id().clone(),
            selector: ResourceSelector::Exact {
                value: "release-alerts".into(),
            },
            allowed_execution_contexts: vec!["default".into()],
            enabled: true,
            attributes: attributes("original"),
            created_by: "admin".into(),
        })
        .await
        .unwrap();
    runtime
        .create_managed_policy_grant(ManagedPolicyGrantCreateRequest {
            grant_id: Some("teams-send".into()),
            subjects: vec!["group:engineers".into()],
            execution_contexts: vec!["default".into()],
            service: "teams".into(),
            actions: vec!["notification.send".into()],
            resources: resource_selection(&["release"]),
            credential_mode: "service".into(),
            priority: None,
            status: None,
            description: None,
            created_by: "admin".into(),
        })
        .await
        .unwrap();
    let headers = publish(&runtime).await;
    (runtime, headers, tenant)
}

async fn notification(runtime: &BrokerRuntime, headers: &HeaderMap) -> PreparedInvocation {
    let identity = runtime.resolve_identity(headers).await.unwrap();
    prepare(runtime,identity,"teams","notification.send", json!({
        "destination":"release-alerts","contentFormat":"simple","content":{"text":"release complete"}
    })).await
}

#[tokio::test]
async fn first_send_uses_the_selected_private_destination_during_a_database_cut() {
    let (runtime, headers, tenant) = fixture().await;
    let store = runtime.managed_store().unwrap();
    let _observer = store.disconnect_for_test().await;
    assert!(store.check_schema_ready().await.is_err());
    tenant
        .run(store.term().admit().unwrap().scope(async {
            let prepared = notification(&runtime, &headers).await;
            let reply = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
            assert_eq!(reply.status, 200, "{:?}", reply.envelope.reason_code);
            assert_eq!(
                reply.envelope.result,
                Some(json!({"accepted":true,"destination":"release-alerts"}))
            );
        }))
        .await;
    tenant.assert_calls(&[("/workflow", "original")]);
}

#[tokio::test]
async fn changing_the_signed_destination_blocks_a_prepared_send() {
    let (runtime, headers, tenant) = fixture().await;
    let store = runtime.managed_store().unwrap();
    tenant
        .run(store.term().admit().unwrap().scope(async {
            let prepared = notification(&runtime, &headers).await;
            runtime
                .patch_managed_resource(crate::PatchResourceRequest {
                    id: "release".into(),
                    expected_version: 1,
                    display_name: None,
                    browser_url: None,
                    resource_type: None,
                    selector: None,
                    allowed_execution_contexts: None,
                    enabled: None,
                    attributes: attributes("replacement"),
                    updated_by: "admin".into(),
                })
                .await
                .unwrap();
            store.activate_request_snapshot().await;
            let reply = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
            assert_eq!(
                reply.envelope.reason_code,
                Some(ReasonCode::ScopeUnresolved.into())
            );
        }))
        .await;
    tenant.assert_calls(&[]);
}
