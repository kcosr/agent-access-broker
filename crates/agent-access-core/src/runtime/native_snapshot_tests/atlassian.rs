use super::*;

const JIRA: &str = "/rest/api/3/issue/ENG-1";
const LOCATION: &str = "/wiki/api/v2/pages/123456";
const PAGE: &str = "/wiki/api/v2/pages/123456?body-format=storage&status=current";
const CONTACTS_LOCATION: &str = "/wiki/api/v2/pages/123457";
const CONTACTS_PAGE: &str = "/wiki/api/v2/pages/123457?body-format=storage&status=current";
const CONTACTS_ADF: &str = "/wiki/api/v2/pages/123457?body-format=atlas_doc_format&status=current";
const DIRECTORY: &str = "/wiki/api/v2/users-bulk";
const CONTACTS: &str = r#"<p><ri:user ri:account-id="owner-2"/>
<ri:user ri:account-id="backup-1"/><ri:user ri:account-id="owner-2"/>
<ri:user ri:account-id="local" ri:display-name="Local"/></p>"#;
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
        LOCATION | PAGE | CONTACTS_LOCATION | CONTACTS_PAGE | CONTACTS_ADF => {
            let (id, body) = if matches!(path, CONTACTS_LOCATION | CONTACTS_PAGE | CONTACTS_ADF) {
                ("123457", CONTACTS)
            } else {
                ("123456", "<p>notes</p>")
            };
            let mut page = json!({"id":id,"spaceId":"7","status":"current","parentId":null,
                                  "version":{"number":7},"title":"Notes"});
            if matches!(path, PAGE | CONTACTS_PAGE) {
                page["body"] = json!({"storage":{"representation":"storage","value":body}});
            } else if path == CONTACTS_ADF {
                let doc = json!({"type":"doc","version":1,"content":[
                    {"type":"paragraph","content":[
                        {"type":"mention","attrs":{"id":"owner-2"}},
                        {"type":"mention","attrs":{"id":"backup-1"}},
                        {"type":"mention","attrs":{"id":"local","text":"@Local"}}
                    ]}
                ]});
                page["body"] = json!({"atlas_doc_format":{
                    "representation":"atlas_doc_format", "value":doc.to_string()
                }});
            }
            page
        }
        SPACE => json!({"id":"7","key":"ENG","status":"current","homepageId":"123456"}),
        _ => panic!("unexpected provider path {path}"),
    }
}

fn header<'a>(request: &'a str, key: &str) -> Option<&'a str> {
    let mut values = request.lines().filter_map(|line| {
        let (name, value) = line.split_once(": ")?;
        name.eq_ignore_ascii_case(key).then_some(value)
    });
    let first = values.next();
    assert!(values.next().is_none());
    first
}

fn credential(request: &str) -> &'static str {
    let auth = header(request, "authorization").unwrap();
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

pub(super) fn respond(request: &str, stream: &mut impl Read, calls: &Calls) -> String {
    if request.starts_with("POST ") {
        assert!(request.starts_with("POST /wiki/api/v2/users-bulk HTTP/1.1\r\n"));
        assert_eq!(header(request, "content-type"), Some("application/json"));
        assert!(header(request, "transfer-encoding").is_none());
        let length: usize = header(request, "content-length").unwrap().parse().unwrap();
        assert!((1..=16 * 1024).contains(&length));
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"accountIds":["owner-2", "backup-1"]})
        );
        calls
            .lock()
            .unwrap()
            .push((DIRECTORY.into(), credential(request)));
        return json!({"results":[
            {"accountId":"backup-1","displayName":"Backup Example"},
            {"accountId":"owner-2","displayName":"Owner Example"},
        ]})
        .to_string();
    }
    let target = request
        .strip_prefix("GET ")
        .unwrap()
        .split_once(' ')
        .unwrap()
        .0;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    // Distinguish the v2 body request from location checks on the same path.
    let path = if matches!(path, LOCATION | CONTACTS_LOCATION) && !query.is_empty() {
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
    // Keep both native sources available for the same authorized read.
    wiki.content.page_formats = vec!["storage".into(), "atlas_doc_format".into()];
    wiki.content.preferred_output_format = Some(OutputContentFormat::Storage);
    config.policy.grants.clear();
    for (service, action, resource) in ACTIONS {
        let mut grant = PolicyGrantConfig {
            subjects: vec!["group:engineers".into()],
            ..lookup_trace_grant_for_service(service, action, mode, None, &[resource])
        };
        if service == "confluence" {
            grant.actions.push("mentions.resolve".into());
        }
        config.policy.grants.push(grant);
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

async fn prepare_contacts(
    runtime: &BrokerRuntime,
    headers: &HeaderMap,
    format: OutputContentFormat,
) -> PreparedInvocation {
    let identity = runtime.resolve_identity(headers).await.unwrap();
    let mut request = InvokeRequest::new(json!({"pageId":"123457"}));
    request.output_content_format = Some(format);
    Box::pin(runtime.begin_invoke(
        governed(OperationContext {
            agent_request_id: "contacts".into(),
            broker_request_id: "contacts-broker".into(),
            service: "confluence".into(),
            action: "page.view".into(),
            identity,
            source: SourceContext::unknown(),
        }),
        request,
    ))
    .await
    .unwrap()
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
                        assert!(!spec.actions.iter().any(|a| matches!(
                            a.action.as_str(),
                            "mentions.resolve" | "page.mentions.view"
                        )));
                        assert_eq!(
                            result["mentionResolution"],
                            json!({"status":"not_needed","users":[]})
                        );
                        assert_eq!(result["space"], "ENG");
                        assert_eq!(
                            result["body"],
                            json!({"format":"storage","value":"<p>notes</p>"})
                        );
                    }
                    _ => unreachable!(),
                }
            }
            for format in [OutputContentFormat::Storage, OutputContentFormat::Adf] {
                let prepared = Box::pin(prepare_contacts(&runtime, &headers, format)).await;
                let reply = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
                assert_eq!(
                    reply.status, 200,
                    "{format:?}: {:?}",
                    reply.envelope.reason_code
                );
                let result = reply.envelope.result.unwrap();
                assert_eq!(result["id"], "123457");
                assert_eq!(result["version"], 7);
                assert_eq!(
                    result["mentionResolution"],
                    json!({"status":"complete","users":[
                        {"accountId":"owner-2","displayName":"Owner Example"},
                        {"accountId":"backup-1","displayName":"Backup Example"}
                    ]})
                );
                let expected_body = if format == OutputContentFormat::Storage {
                    json!(CONTACTS)
                } else {
                    serde_json::from_str::<Value>(
                        response(CONTACTS_ADF)["body"]["atlas_doc_format"]["value"]
                            .as_str()
                            .unwrap(),
                    )
                    .unwrap()
                };
                assert_eq!(
                    result["body"],
                    json!({"format":format.as_str(),"value":expected_body})
                );
                assert!(!result.to_string().contains("resolvedUsers"));
            }
        }))
        .await;
    let (lookup, exec) = if source == Source::Shared {
        ("lookup", "service")
    } else {
        ("personal", "personal")
    };
    let mut expected = vec![
        (JIRA, lookup),
        (JIRA, lookup),
        (JIRA, exec),
        (LOCATION, lookup),
        (SPACE, lookup),
        (PAGE, exec),
        (LOCATION, exec),
        (SPACE, exec),
    ];
    for body in [CONTACTS_PAGE, CONTACTS_ADF] {
        expected.extend([
            (CONTACTS_LOCATION, lookup),
            (SPACE, lookup),
            (body, exec),
            (DIRECTORY, exec),
            (CONTACTS_LOCATION, exec),
            (SPACE, exec),
        ]);
    }
    tenant.assert_calls(&expected);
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
async fn confluence_directory_dispatch_rechecks_the_material_used_for_the_page() {
    let (runtime, headers, tenant) = fixture(Source::Connection).await;
    let store = runtime.managed_store().unwrap();
    let operation = store.term().admit().unwrap().scope(async {
        let prepared = prepare_contacts(&runtime, &headers, OutputContentFormat::Storage).await;
        let reply = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
        assert_eq!(
            reply.envelope.reason_code,
            Some(ReasonCode::CredentialInvalid.into())
        );
        assert!(reply.envelope.result.is_none());
    });
    let runtime = &runtime;
    Box::pin(tenant.run_with_hook(operation, |path| {
        let rotate = path == CONTACTS_PAGE;
        async move {
            if rotate {
                // Already sent the page GET. The optional POST cannot use
                // either the stale personal token or its replacement.
                store_token(runtime, "tracker", "replacement").await;
                store.activate_request_snapshot().await;
            }
        }
    }))
    .await;
    tenant.assert_calls(&[
        (CONTACTS_LOCATION, "personal"),
        (SPACE, "personal"),
        (CONTACTS_PAGE, "personal"),
    ]);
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
