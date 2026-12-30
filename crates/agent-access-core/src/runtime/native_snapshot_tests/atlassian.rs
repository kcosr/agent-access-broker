use super::*;

const JIRA: &str = "/rest/api/3/issue/ENG-1";
const LOCATION: &str = "/wiki/api/v2/pages/123456";
const PAGE: &str = "/wiki/api/v2/pages/123456?body-format=storage&status=current";
const SPACE: &str = "/wiki/api/v2/spaces/7";
const ACTIONS: [(&str, &str, &str); 2] = [
    ("jira", "issue.view", "project-ENG"),
    ("confluence", "page.view", "space-ENG"),
];

fn response(path: &str) -> Value {
    match path {
        JIRA => json!({"id":"10001","key":"ENG-1","fields":{
            "project":{"key":"ENG"},"summary":"Broken build",
            "status":{"name":"Open"},"issuetype":{"name":"Task"},"description":null
        }}),
        LOCATION | PAGE => {
            let mut page = json!({"id":"123456","spaceId":"7","status":"current","parentId":null,
                                  "version":{"number":7},"title":"Notes"});
            if path == PAGE {
                page["body"] =
                    json!({"storage":{"representation":"storage","value":"<p>notes</p>"}});
            }
            page
        }
        SPACE => json!({"id":"7","key":"ENG","status":"current","homepageId":"123456"}),
        _ => panic!("unexpected provider path {path}"),
    }
}

fn credential(request: &str) -> &'static str {
    let auth = request
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            name.eq_ignore_ascii_case("authorization").then_some(value)
        })
        .unwrap();
    for (label, basic) in [
        ("personal", "synthetic-user:personal"),
        ("lookup", "trace@example.com:shared-lookup"),
        ("service", "trace@example.com:shared-exec"),
    ] {
        if auth
            == format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(basic)
            )
        {
            return label;
        }
    }
    panic!("unexpected credential")
}

pub(super) fn respond(request: &str, calls: &Calls) -> String {
    let target = request
        .strip_prefix("GET ")
        .unwrap()
        .split_once(' ')
        .unwrap()
        .0;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    // Distinguish the v2 body request from location checks on the same path.
    let path = if path == LOCATION && !query.is_empty() {
        let mut params = query.split('&').collect::<Vec<_>>();
        params.sort_unstable();
        format!("{path}?{}", params.join("&"))
    } else {
        path.to_owned()
    };
    let body = response(&path);
    calls.lock().unwrap().push((path, credential(request)));
    body.to_string()
}

#[derive(Clone, Copy, PartialEq)]
enum Source {
    Shared,
    Connection,
    File,
}

fn personal_file() -> CredentialConfig {
    let username = write_temp_secret("synthetic-user");
    let token = write_temp_secret("personal");
    let body = json!({"credentials":[{
        "principal":"agent-one","type":"basic_api_token",
        "username_ref":format!("file:{}",username.display()),
        "token_ref":format!("file:{}",token.display()),
    }]});
    let file = write_temp_secret(&body.to_string());
    fake_per_user_credential(file.to_str().unwrap())
}

async fn fixture(source: Source) -> (BrokerRuntime, HeaderMap, Tenant) {
    let mut config = connection_config("tracker").await;
    let mode = if source == Source::Shared {
        "service"
    } else {
        "per_user"
    };
    let personal = match source {
        Source::File => Some(personal_file()),
        Source::Connection => Some(config.credentials.per_user["jira"].clone()),
        Source::Shared => None,
    };
    if source != Source::Connection {
        config.credentials.connections.clear();
    }
    configure_lookup_trace_confluence(&mut config);
    let jira = config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap();
    jira.tenant_host = "localhost".into();
    jira.allowed_upstream_hosts = vec!["https://localhost/rest/api/3/**".into()];
    let wiki = config
        .providers
        .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
        .unwrap();
    wiki.tenant_host = "localhost".into();
    wiki.allowed_upstream_hosts = vec![
        "https://localhost/wiki/rest/api/**".into(),
        "https://localhost/wiki/api/v2/**".into(),
    ];
    // With both sources enabled, a lost admission choice would request ADF.
    wiki.content.page_formats = vec!["storage".into(), "atlas_doc_format".into()];
    wiki.content.preferred_output_format = Some(OutputContentFormat::Storage);
    config.policy.grants.clear();
    for (service, action, resource) in ACTIONS {
        config.policy.grants.push(PolicyGrantConfig {
            subjects: vec!["group:engineers".into()],
            ..lookup_trace_grant_for_service(service, action, mode, None, &[resource])
        });
        if let Some(personal) = &personal {
            config
                .credentials
                .per_user
                .insert(service.into(), personal.clone());
        } else {
            configure_lookup_trace_service_for_service(&mut config, service, "shared-exec");
            configure_lookup_trace_lookup_for_service(&mut config, service, "shared-lookup");
        }
    }
    let (runtime, tenant) = start(config).await;
    if source == Source::Connection {
        store_token(&runtime, "tracker", "personal").await;
    }
    let headers = publish(&runtime).await;
    (runtime, headers, tenant)
}

async fn prepare(
    runtime: &BrokerRuntime,
    identity: IdentityContext,
    service: &str,
    action: &str,
) -> PreparedInvocation {
    let inputs = match service {
        "jira" => json!({"issue":"ENG-1"}),
        "confluence" => json!({"pageId":"123456"}),
        _ => unreachable!(),
    };
    super::prepare(runtime, identity, service, action, inputs).await
}

enum Membership {
    SignIn,
    Directory,
}

async fn disconnected(source: Source, membership: Membership) {
    let (original, headers, tenant) = fixture(source).await;
    let runtime = match membership {
        Membership::SignIn => original.clone(),
        Membership::Directory => {
            // Replace the sign-in evidence with a membership confirmed by
            // Graph. Only the directory-enabled runtime can see the grant.
            // Existing HTTPS clients still hold the original store handle.
            let directory = original.clone().with_microsoft_directory_fixture();
            let store = directory.managed_store().unwrap();
            store
                .pg_client()
                .await
                .batch_execute(
                    "UPDATE main.oidc_provider_state SET directory_applied=1;
                 UPDATE main.external_principal_groups SET directory_confirmed=1,
                    valid_until=NULL, transition_until=NULL WHERE login_method_id='login';
                 DELETE FROM main.oidc_membership_refresh_state WHERE login_method_id='login'",
                )
                .await
                .unwrap();
            store.activate_request_snapshot().await;
            directory
        }
    };
    let store = runtime.managed_store().unwrap();
    let _observer = store.disconnect_for_test().await;
    assert!(store.check_schema_ready().await.is_err());
    tenant
        .run(store.term().admit().unwrap().scope(async {
            if matches!(membership, Membership::Directory) {
                let off = original.resolve_identity(&headers).await.unwrap();
                assert!(off.policy_groups.is_empty());
            }
            let identity = runtime.resolve_identity(&headers).await.unwrap();
            assert!(store.snapshot_principal("agent-one"));
            let context = default_execution_context();
            let catalog = runtime.api_services_for_identity(&identity, &context).await;
            for (service, action, _) in ACTIONS {
                let spec = catalog.iter().find(|s| s.service == service).unwrap();
                assert!(spec.actions.iter().any(|a| a.action == action));
                let identity = runtime.resolve_identity(&headers).await.unwrap();
                runtime
                    .effective_invocation_limit("agent-one", service)
                    .await
                    .unwrap();
                let caps = runtime
                    .service_capabilities(&identity, &context, service)
                    .await
                    .unwrap();
                assert_eq!(caps.availability.state, AvailabilityState::Available);
                let prepared = prepare(&runtime, identity, service, action).await;
                let reply = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
                assert_eq!(
                    reply.status, 200,
                    "{service}: {:?}",
                    reply.envelope.reason_code
                );
                let result = reply.envelope.result.unwrap();
                match service {
                    "jira" => assert_eq!(result["key"], "ENG-1"),
                    "confluence" => {
                        assert_eq!(result["space"], "ENG");
                        assert_eq!(
                            result["body"],
                            json!({"format":"storage","value":"<p>notes</p>"})
                        );
                    }
                    _ => unreachable!(),
                }
            }
        }))
        .await;
    let (lookup, exec) = if source == Source::Shared {
        ("lookup", "service")
    } else {
        ("personal", "personal")
    };
    tenant.assert_calls(&[
        (JIRA, lookup),
        (JIRA, lookup),
        (JIRA, exec),
        (LOCATION, lookup),
        (SPACE, lookup),
        (PAGE, exec),
        (LOCATION, exec),
        (SPACE, exec),
    ]);
}

#[tokio::test]
async fn personal_jira_and_confluence_work_on_first_use_after_database_cut() {
    Box::pin(disconnected(Source::Connection, Membership::SignIn)).await;
}

#[tokio::test]
async fn graph_confirmed_jira_and_confluence_use_the_admission_store_for_each_send() {
    Box::pin(disconnected(Source::Connection, Membership::Directory)).await;
}

#[tokio::test]
async fn file_backed_jira_and_confluence_work_on_first_use_after_database_cut() {
    Box::pin(disconnected(Source::File, Membership::SignIn)).await;
}

#[tokio::test]
async fn service_jira_and_confluence_work_on_first_use_after_database_cut() {
    Box::pin(disconnected(Source::Shared, Membership::SignIn)).await;
}

#[tokio::test]
async fn previously_prepared_jira_cannot_borrow_a_rotated_personal_token() {
    let (runtime, headers, tenant) = fixture(Source::Connection).await;
    let store = runtime.managed_store().unwrap();
    tenant
        .run(store.term().admit().unwrap().scope(async {
            let identity = runtime.resolve_identity(&headers).await.unwrap();
            let prepared = prepare(&runtime, identity, "jira", "issue.view").await;
            tenant.assert_calls(&[(JIRA, "personal")]);
            store_token(&runtime, "tracker", "replacement").await;
            store.activate_request_snapshot().await;
            let reply = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
            assert_eq!(
                reply.envelope.reason_code,
                Some(ReasonCode::CredentialInvalid.into())
            );
        }))
        .await;
    tenant.assert_calls(&[(JIRA, "personal")]);
}

#[tokio::test]
async fn previously_prepared_confluence_rechecks_paused_caller_before_service_read() {
    let (runtime, headers, tenant) = fixture(Source::Shared).await;
    let store = runtime.managed_store().unwrap();
    tenant
        .run(store.term().admit().unwrap().scope(async {
            let identity = runtime.resolve_identity(&headers).await.unwrap();
            let id = identity.source.as_ref().unwrap().token_id.clone().unwrap();
            let prepared = prepare(&runtime, identity, "confluence", "page.view").await;
            tenant.assert_calls(&[(LOCATION, "lookup"), (SPACE, "lookup")]);
            store.pause_broker_token(&id, "admin").await.unwrap();
            store.activate_request_snapshot().await;
            let reply = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
            assert_eq!(
                reply.envelope.reason_code,
                Some(ReasonCode::BrokerTokenPaused.into())
            );
        }))
        .await;
    tenant.assert_calls(&[(LOCATION, "lookup"), (SPACE, "lookup")]);
}

#[tokio::test]
async fn removing_the_entra_group_mapping_blocks_a_prepared_jira_read() {
    let (runtime, headers, tenant) = fixture(Source::Connection).await;
    let store = runtime.managed_store().unwrap();
    tenant
        .run(store.term().admit().unwrap().scope(async {
            let identity = runtime.resolve_identity(&headers).await.unwrap();
            let prepared = prepare(&runtime, identity, "jira", "issue.view").await;
            tenant.assert_calls(&[(JIRA, "personal")]);
            store
                .set_external_group_binding_enabled(BINDING_ID, false, "admin")
                .await
                .unwrap();
            store.activate_request_snapshot().await;
            let reply = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
            assert_eq!(
                reply.envelope.reason_code,
                Some(ReasonCode::IdentityInvalid.into())
            );
        }))
        .await;
    tenant.assert_calls(&[(JIRA, "personal")]);
}
