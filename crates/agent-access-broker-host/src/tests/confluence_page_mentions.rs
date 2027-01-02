//! The host must prove both the read and the supplemental permission at admission.
//! Use the real Confluence transport so even a discarded POST is observable.
use super::mcp::{Fixture, TOKEN_A, structured};
use super::*;
use agent_access_confluence::{CONFLUENCE_CONTENT_RESOURCE, ConfluenceProviderConfig};
use agent_access_core::mcp::tool_name;
use agent_access_provider::test_support::TestHost;
use wiremock::matchers::{body_json, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

mod discussions;

const PAGE: &str = "page.view";
const MENTIONS: &str = "mentions.resolve";
const CLOUD: &str = "11111111-2222-4333-8444-555555555555";
const V2: &str = "/ex/confluence/11111111-2222-4333-8444-555555555555/wiki/api/v2";
const SERVICE: &str = "Bearer synthetic-upstream-token";
const SECRET: &str = "private-directory-sentinel";

const CONTACTS: &str = r#"
<ac:structured-macro ac:name="details">
  <ac:parameter ac:name="id">contacts</ac:parameter>
  <ac:rich-text-body><table>
    <tr><th>Owner</th><td><ac:link><ri:user ri:account-id="local-77" ri:display-name="Local Example"/></ac:link></td></tr>
    <tr><th>Backup</th><td><ac:link><ri:user ri:account-id="backup-88"/></ac:link></td></tr>
  </table></ac:rich-text-body>
</ac:structured-macro>
<p>Also <ri:user ri:account-id="backup-88"/></p>
<ac:structured-macro ac:name="details">
  <ac:parameter ac:name="hidden">true</ac:parameter>
  <ac:rich-text-body><table><tr><th>Hidden role</th><td><ri:user ri:account-id="hidden-99"/></td></tr></table></ac:rich-text-body>
</ac:structured-macro>"#;

enum Permission {
    Missing,
    Personal,
    Subtree,
    SpaceAndSubtree,
    MixedExact,
    PageOnly,
    Editor,
    Matching,
}

fn config(gateway: Option<&str>, formats: &[&str]) -> ConfluenceProviderConfig {
    let mut hosts = vec![
        "https://example.atlassian.net/wiki/**".to_string(),
        "https://api.atlassian.com/ex/confluence/**".to_string(),
    ];
    hosts.extend(gateway.map(|origin| format!("{origin}/ex/confluence/**")));
    serde_json::from_value(json!({
        "tenant_host": "example.atlassian.net",
        "cloud_id": CLOUD,
        "allowed_upstream_hosts": hosts,
        "content": {
            "page_formats": formats,
            "blog_formats": [],
            "comment_formats": if formats.is_empty() { vec![] } else { vec!["storage"] }
        }
    }))
    .unwrap()
}

async fn fixture(server: &MockServer, primary: &str, permission: Permission) -> Fixture {
    fixture_with_formats(server, primary, permission, &["storage"]).await
}

async fn fixture_with_formats(
    server: &MockServer,
    primary: &str,
    permission: Permission,
    formats: &[&str],
) -> Fixture {
    let gateway = server.uri();
    let provider = agent_access_confluence::test_support::provider_with_gateway(
        config(Some(&gateway), formats),
        &TestHost::default().context(),
        &gateway,
    )
    .unwrap();
    Fixture::with_providers(
        |broker| {
            broker.providers.insert(config(None, formats));
            let credential = broker.credentials.service["fake"].clone();
            let mut lookup = credential.clone();
            lookup.read_only = Some(true);
            let path = Path::new(&broker.audit.as_ref().unwrap().path).with_file_name("lookup");
            std::fs::write(&path, "lookup-only").unwrap();
            lookup.token_ref = Some(format!("file:{}", path.display()));
            broker
                .credentials
                .service
                .insert("confluence".into(), credential.clone());
            broker
                .credentials
                .lookup
                .insert("confluence".into(), lookup);
            let grant = |action: &str| PolicyGrantConfig {
                subjects: vec!["user:mcp-user".into()],
                execution_contexts: None,
                service: "confluence".into(),
                actions: vec![action.into()],
                resources: selected_resources(&[("space", &["ENG"])]),
                credential_mode: "service".into(),
                priority: None,
            };
            broker.policy.grants = vec![grant(primary)];
            let mut other = grant(MENTIONS);
            let content = |id: &str, selector| ResourceDefinition {
                id: id.into(),
                browser_url: None,
                display_name: None,
                resource_type: CONFLUENCE_CONTENT_RESOURCE.id().clone(),
                selector,
                allowed_execution_contexts: vec!["default".into()],
                enabled: true,
            };
            match permission {
                Permission::Missing => return,
                Permission::Personal => {
                    super::mcp::grant_account_view(broker, "confluence", &credential);
                    other.credential_mode = "per_user".into();
                }
                Permission::Subtree | Permission::SpaceAndSubtree => {
                    // A space-wide reader has no lineage, even at the root.
                    if matches!(permission, Permission::SpaceAndSubtree) {
                        broker.policy.grants.push(grant(MENTIONS));
                    }
                    broker.policy.resources.push(content(
                        "subtree",
                        ResourceSelector::Subtree {
                            value: "https://example.atlassian.net/wiki/content/page/123456".into(),
                        },
                    ));
                    other.resources.resource_ids = vec!["subtree".into()];
                }
                Permission::MixedExact | Permission::PageOnly => {
                    other.resources.resource_ids.clear();
                    for (kind, id) in [("page", "123456"), ("blog", "700")] {
                        if kind == "blog" && matches!(permission, Permission::PageOnly) {
                            continue;
                        }
                        broker.policy.resources.push(content(
                            kind,
                            ResourceSelector::Exact {
                                value: format!(
                                    "https://example.atlassian.net/wiki/content/{kind}/{id}"
                                ),
                            },
                        ));
                        other.resources.resource_ids.push(kind.into());
                    }
                }
                Permission::Editor => broker.policy.grants.push(grant("page.update")),
                Permission::Matching => {}
            }
            broker.policy.grants.push(other);
        },
        [provider],
    )
    .await
}

fn metadata() -> Value {
    json!({
        "id":"123456", "spaceId":"7", "status":"current", "parentId":null,
        "title":"Roster", "authorId":"creator-1", "version":{"number":7,"authorId":"editor-1"}
    })
}

pub(super) async fn mount_page(
    server: &MockServer,
    space: &str,
    bearer: &str,
    directory_status: u16,
    release_error: Option<u16>,
) {
    let page = format!("{V2}/pages/123456");
    let mut data = metadata();
    let metadata = || {
        Mock::given(method("GET"))
            .and(path(&page))
            .and(query_param_is_missing("body-format"))
    };
    if let Some(status) = release_error {
        metadata()
            .respond_with(ResponseTemplate::new(200).set_body_json(&data))
            .with_priority(1)
            .up_to_n_times(1)
            .mount(server)
            .await;
        metadata()
            .respond_with(ResponseTemplate::new(status))
            .mount(server)
            .await;
    } else {
        metadata()
            .respond_with(ResponseTemplate::new(200).set_body_json(&data))
            .mount(server)
            .await;
    }
    data["body"] = json!({"storage":{"representation":"storage","value":CONTACTS}});
    Mock::given(method("GET"))
        .and(path(&page))
        .and(query_param("status", "current"))
        .and(query_param("body-format", "storage"))
        .and(header("authorization", bearer))
        .respond_with(ResponseTemplate::new(200).set_body_json(data))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{V2}/spaces/7")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id":"7", "key":space, "status":"current", "homepageId":"123456"
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{V2}/users-bulk")))
        .and(header("authorization", bearer))
        .and(body_json(json!({"accountIds":["backup-88"]})))
        .respond_with(
            ResponseTemplate::new(directory_status).set_body_json(json!({
                "message": SECRET,
                "results":[{"accountId":"backup-88","displayName":"Backup Example","email":SECRET}]
            })),
        )
        .mount(server)
        .await;
}

// Assert order including unmatched requests, which would silently get a mock 404.
pub(super) async fn calls(server: &MockServer, bearer: &str) -> Vec<&'static str> {
    let mut calls = Vec::new();
    for request in server.received_requests().await.unwrap() {
        let Some(path) = request.url.path().strip_prefix(V2) else {
            assert!(!request.url.path().starts_with("/ex/"));
            continue;
        };
        let body = request
            .url
            .query_pairs()
            .any(|(key, _)| key == "body-format");
        calls.push(match (request.method.as_str(), path, body) {
            ("GET", "/pages/123456", false) => "page",
            ("GET", "/pages/123456", true) => "body",
            ("GET", "/spaces/7", false) => "space",
            ("POST", "/users-bulk", false) => {
                assert_eq!(request.headers["authorization"], bearer);
                assert_eq!(
                    serde_json::from_slice::<Value>(&request.body).unwrap(),
                    json!({"accountIds":["backup-88"]})
                );
                "directory"
            }
            other => panic!("unexpected gateway request {other:?}"),
        });
    }
    calls
}

async fn invoke(fixture: &Fixture, action: &str, inputs: Value, status: StatusCode) -> Value {
    let response = authed_json_request(
        fixture.app.clone(),
        Method::POST,
        format!("/v1/invoke/confluence/{action}"),
        "contacts",
        "Authorization",
        format!("Bearer {TOKEN_A}"),
        Some(&json!({"inputs":inputs}).to_string()),
    )
    .await;
    let actual = response.status();
    let cache_control = response.headers().get(CACHE_CONTROL).cloned();
    let envelope = response_json(response).await;
    assert_eq!(actual, status, "{envelope}");
    if status == StatusCode::OK {
        assert_eq!(cache_control.unwrap(), "no-store", "{action}");
    }
    envelope
}

pub(super) fn assert_audit(path: &Path, envelope: &Value, action: &str, outcome: &str) {
    let records = require_audit_request(
        path,
        envelope["agentRequestId"].as_str().unwrap(),
        "confluence",
        action,
    );
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record["decision"], envelope["decision"]);
    assert_eq!(record["upstreamStatus"], 200);
    assert_eq!(
        record["providerAudit"]["locationProof"]["finalCheck"],
        "matched"
    );
    assert_eq!(
        record["providerAudit"]["credentialMode"],
        record["credentialMode"]
    );
    if action == PAGE {
        let inputs = record["auditInputs"].as_array().unwrap();
        assert!(inputs.iter().all(|item| item["input"] != "resolveMentions"));
        let properties = inputs
            .iter()
            .find(|item| item["input"] == "includePageProperties");
        assert_eq!(
            properties.map(|item| item["value"].clone()),
            envelope["result"]
                .get("pageProperties")
                .map(|_| Value::Bool(true))
        );
    }
    assert_eq!(
        record["providerAudit"]["mentionResolution"], outcome,
        "{record}"
    );
    assert_private_data_absent(&read_audit_text(path));
}

fn assert_private_data_absent(text: &str) {
    for private in [
        "Local Example",
        "Backup Example",
        "local-77",
        "backup-88",
        "hidden-99",
        SECRET,
    ] {
        assert!(
            !text.contains(private),
            "sensitive field in denial or audit"
        );
    }
}

pub(super) fn complete() -> Value {
    json!({"status":"complete","users":[{"accountId":"backup-88","displayName":"Backup Example"}]})
}

pub(super) fn assert_contacts(result: &Value, resolved: bool) {
    assert_eq!(result["id"], "123456");
    assert_eq!(result["version"], 7);
    assert_eq!(
        result["createdBy"],
        json!({"accountId":"creator-1","displayName":null})
    );
    assert_eq!(
        result["updatedBy"],
        json!({"accountId":"editor-1","displayName":null})
    );
    assert_eq!(result["pagePropertiesStatus"], "complete");
    assert_eq!(result["hiddenPagePropertiesCount"], 1);
    let name = resolved.then_some("Backup Example");
    let value = if resolved {
        "@Backup Example"
    } else {
        "[user]"
    };
    assert_eq!(
        result["pageProperties"],
        json!([{
            "id":"contacts","orientation":"vertical","rows":[
                {"key":"Owner","value":"@Local Example","mentions":[{"accountId":"local-77","label":"@Local Example","displayName":null}]},
                {"key":"Backup","value":value,"mentions":[{"accountId":"backup-88","label":null,"displayName":name}]}
            ]
        }])
    );
    assert_visible_body(result, resolved);
}

fn assert_visible_body(result: &Value, resolved: bool) {
    let body = result["body"]["value"].as_str().unwrap();
    assert!(body.contains("Local Example"), "{body}");
    assert_eq!(body.contains("Backup Example"), resolved, "{body}");
    assert!(!body.contains("Hidden role"), "{body}");
    assert!(!result.to_string().contains("resolvedUsers"));
    assert!(!result.to_string().contains("hidden-99"));
    assert!(!result.to_string().contains(SECRET));
}

pub(super) fn assert_unavailable(result: &Value) {
    assert_contacts(result, false);
    assert_eq!(
        result["mentionResolution"],
        json!({"status":"unavailable","reason":"insufficient_permissions","users":[]})
    );
}

#[tokio::test]
async fn migrated_adf_contacts_keep_the_page_label_without_directory_authority() {
    let server = MockServer::start().await;
    let fixture = fixture_with_formats(
        &server,
        PAGE,
        Permission::Missing,
        &["storage", "atlas_doc_format"],
    )
    .await;
    mount_page(&server, "ENG", SERVICE, 200, None).await;
    let cell = |kind, value: Value| json!({"type":kind,"content":[{"type":"paragraph","content":[value]}]});
    let table = json!({"type":"table","content":[{"type":"tableRow","content":[
        cell("tableHeader",json!({"type":"text","text":"Owner"})),
        cell("tableCell",json!({"type":"mention","attrs":{"id":"local-77","text":"@Local Example"}}))
    ]}]});
    let nested = json!({"type":"doc","version":1,"content":[{
        "type":"bodiedExtension","attrs":{"extensionType":"com.atlassian.confluence.macro.core","extensionKey":"details"},
        "content":[table]
    }]});
    let doc = json!({"type":"doc","version":1,"content":[{
        "type":"extension","content":[],"attrs":{
            "extensionType":"com.atlassian.confluence.migration","extensionKey":"legacy-content",
            "parameters":{"nestedContent":nested,"cxhtml":SECRET}
        }
    }]});
    let mut data = metadata();
    data["body"] =
        json!({"atlas_doc_format":{"representation":"atlas_doc_format","value":doc.to_string()}});
    Mock::given(method("GET"))
        .and(path(format!("{V2}/pages/123456")))
        .and(query_param("body-format", "atlas_doc_format"))
        .respond_with(ResponseTemplate::new(200).set_body_json(data))
        .expect(1)
        .mount(&server)
        .await;
    let envelope = invoke(
        &fixture,
        PAGE,
        json!({"pageId":"123456","includePageProperties":true}),
        StatusCode::OK,
    )
    .await;
    let result = &envelope["result"];
    assert_visible_body(result, false);
    let row = &result["pageProperties"][0]["rows"][0];
    assert_eq!(row["key"], "Owner");
    assert_eq!(row["value"], "@Local Example");
    assert_eq!(row["mentions"][0]["label"], "@Local Example");
    assert!(result.get("mentionResolution").is_none());
    assert_eq!(
        calls(&server, SERVICE).await,
        ["page", "space", "body", "page", "space"]
    );
    assert_audit(&fixture.audit_path, &envelope, PAGE, "unproved");
}

#[tokio::test]
async fn directory_permission_and_property_selection_are_independent() {
    for permission in [
        Permission::Missing,
        Permission::Matching,
        Permission::SpaceAndSubtree,
        Permission::MixedExact,
    ] {
        let resolve = !matches!(permission, Permission::Missing);
        let server = MockServer::start().await;
        let fixture = fixture(&server, PAGE, permission).await;
        mount_page(&server, "ENG", SERVICE, 200, None).await;
        let envelope = invoke(&fixture, PAGE, json!({"pageId":"123456"}), StatusCode::OK).await;
        let result = &envelope["result"];
        assert_visible_body(result, resolve);
        for field in [
            "pageProperties",
            "pagePropertiesStatus",
            "hiddenPagePropertiesCount",
        ] {
            assert!(result.get(field).is_none());
        }
        assert_eq!(
            result.get("mentionResolution"),
            resolve.then(complete).as_ref()
        );
        let mut expected = vec!["page", "space", "body"];
        if resolve {
            expected.push("directory");
        }
        expected.extend(["page", "space"]);
        assert_eq!(calls(&server, SERVICE).await, expected);
        assert_audit(
            &fixture.audit_path,
            &envelope,
            PAGE,
            if resolve { "complete" } else { "unproved" },
        );
    }
}

#[tokio::test]
async fn mcp_and_http_automatically_resolve_missing_names_on_page_view() {
    let server = MockServer::start().await;
    let fixture = fixture(&server, PAGE, Permission::Matching).await;
    mount_page(&server, "ENG", SERVICE, 200, None).await;
    let session = fixture.initialize().await;
    let response = fixture
        .call(
            &session,
            10,
            &tool_name("confluence", PAGE),
            json!({"inputs":{"pageId":"123456","includePageProperties":true}}),
        )
        .await;
    assert_eq!(response["result"]["isError"], false, "{response}");
    let envelope = structured(&response);
    assert_contacts(&envelope["result"], true);
    assert_eq!(envelope["result"]["mentionResolution"], complete());
    assert_audit(&fixture.audit_path, envelope, PAGE, "complete");
    let expected = ["page", "space", "body", "directory", "page", "space"];
    assert_eq!(calls(&server, SERVICE).await, expected);

    let direct = invoke(
        &fixture,
        PAGE,
        json!({"url":"https://example.atlassian.net/wiki/spaces/ENG/pages/123456/Roster"}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(direct["result"]["mentionResolution"], complete());
    assert_visible_body(&direct["result"], true);
    assert_eq!(calls(&server, SERVICE).await, expected.repeat(2));
    assert_audit(&fixture.audit_path, &direct, PAGE, "complete");

    let no_copy = fixture
        .call_at(
            "/mcp?outputSchemas=off&includeTextCopy=false",
            None,
            &session,
            11,
            &tool_name("confluence", PAGE),
            json!({"inputs":{"pageId":"123456"}}),
        )
        .await;
    assert_eq!(no_copy["result"]["content"], json!([]));
    assert_eq!(
        no_copy["result"]["structuredContent"]["result"],
        direct["result"]
    );
    assert_eq!(calls(&server, SERVICE).await, expected.repeat(3));
}

#[tokio::test]
async fn enriched_native_bodies_round_trip_through_edits_without_directory_fields() {
    for (format, representation) in [("adf", "atlas_doc_format"), ("storage", "storage")] {
        let server = MockServer::start().await;
        let fixture =
            fixture_with_formats(&server, PAGE, Permission::Editor, &[representation]).await;
        mount_page(&server, "ENG", SERVICE, 200, None).await;
        let page = format!("{V2}/pages/123456");
        let original = if format == "adf" {
            let adf = json!({"type":"doc", "version":1, "content":[
                {"type":"paragraph", "content":[{"type":"mention","attrs":{"id":"backup-88"}}]}
            ]});
            let mut data = metadata();
            data["body"] = json!({"atlas_doc_format":{"representation":representation,"value":adf.to_string()}});
            Mock::given(method("GET"))
                .and(path(&page))
                .and(query_param("body-format", representation))
                .respond_with(ResponseTemplate::new(200).set_body_json(data))
                .expect(1)
                .mount(&server)
                .await;
            adf
        } else {
            json!(CONTACTS)
        };
        let session = fixture.initialize().await;
        let response = fixture
            .call(
                &session,
                10,
                &tool_name("confluence", PAGE),
                json!({"inputs":{"pageId":"123456"},"outputContentFormat":format}),
            )
            .await;
        assert_eq!(response["result"]["isError"], false, "{response}");
        let result = &structured(&response)["result"];
        assert_eq!(result["mentionResolution"], complete());
        assert_eq!(result["body"]["value"], original);
        let mut edited = result["body"]["value"].clone();
        let upstream = if format == "adf" {
            edited["content"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type":"paragraph","content":[{"type":"text","text":"Edit"}]}));
            edited.to_string()
        } else {
            edited = json!(format!("{}<p>Edit</p>", edited.as_str().unwrap()));
            edited.as_str().unwrap().to_owned()
        };
        // Updates verify the subtype using the regular-page collection.
        Mock::given(method("GET"))
            .and(path(format!("{V2}/pages")))
            .and(query_param("id", "123456"))
            .and(query_param("status", "current"))
            .and(query_param("subtype", "page"))
            .and(query_param_is_missing("body-format"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results":[metadata()]})))
            .mount(&server)
            .await;
        let mut updated = metadata();
        updated["version"]["number"] = json!(8);
        Mock::given(method("PUT"))
            .and(path(&page))
            .and(header("authorization", SERVICE))
            .and(body_json(json!({
                "id":"123456","title":"Roster","status":"current","version":{"number":8},
                "body":{"representation":representation,"value":upstream}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(updated))
            .expect(1)
            .mount(&server)
            .await;
        let response = fixture
            .call(
                &session,
                11,
                &tool_name("confluence", "page.update"),
                json!({"inputs":{
                    "pageId":"123456","baseVersion":result["version"],
                    "contentFormat":representation,"content":edited
                }}),
            )
            .await;
        assert_eq!(response["result"]["isError"], false, "{response}");
        let update = structured(&response);
        assert_eq!(update["result"]["version"], 8);
        assert!(update["result"].get("mentionResolution").is_none());
        assert_eq!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.method.as_str() == "POST")
                .count(),
            1
        );
        assert_private_data_absent(&read_audit_text(&fixture.audit_path));
    }
}

#[tokio::test]
async fn missing_mismatched_or_unproved_permissions_preserve_only_the_authorized_page() {
    for permission in [
        Permission::Missing,
        Permission::Personal,
        Permission::Subtree,
    ] {
        let server = MockServer::start().await;
        let fixture = fixture(&server, PAGE, permission).await;
        mount_page(&server, "ENG", SERVICE, 200, None).await;
        let envelope = invoke(
            &fixture,
            PAGE,
            json!({"pageId":"123456","includePageProperties":true}),
            StatusCode::OK,
        )
        .await;
        assert_contacts(&envelope["result"], false);
        assert!(envelope["result"].get("mentionResolution").is_none());
        assert_eq!(
            calls(&server, SERVICE).await,
            ["page", "space", "body", "page", "space"]
        );
        assert_audit(&fixture.audit_path, &envelope, PAGE, "unproved");
    }
}

#[tokio::test]
async fn granted_permission_and_retired_tool_are_uncallable_on_all_http_paths() {
    let server = MockServer::start().await;
    let fixture = fixture(&server, PAGE, Permission::Matching).await;
    let aggregate = fixture.initialize().await;
    let path = "/mcp/confluence";
    let scoped = super::mcp::scoped::initialize(&fixture, path, TOKEN_A).await;
    for (id, helper, args) in [
        (2, "services_list", json!({})),
        (3, "services_describe", json!({"service":"confluence"})),
        (4, "actions_list", json!({"service":"confluence"})),
        (
            5,
            "resource_access_describe",
            json!({"service":"confluence"}),
        ),
    ] {
        let response = fixture.call(&aggregate, id, helper, args).await;
        assert_eq!(response["result"]["isError"], false, "{response}");
        let catalog = structured(&response).to_string();
        assert!(catalog.contains(PAGE), "{helper}: {catalog}");
        for private in [MENTIONS, "page.mentions.view", "supplementalPermissions"] {
            assert!(!catalog.contains(private), "{helper}: {private}");
        }
    }
    for (index, action) in [MENTIONS, "page.mentions.view"].into_iter().enumerate() {
        let inputs = json!({"pageId":"123456"});
        let denied = invoke(&fixture, action, inputs.clone(), StatusCode::FORBIDDEN).await;
        assert_eq!(denied["reasonCode"], "service_action_denied");
        assert!(denied.get("result").is_none());

        let description = fixture
            .call(
                &aggregate,
                10 + index as u64,
                "actions_describe",
                json!({"service":"confluence","action":action}),
            )
            .await;
        assert_eq!(description["result"]["isError"], true, "{description}");

        let args = json!({"inputs":inputs});
        let id = 20 + index as u64;
        let response = fixture
            .call(
                &aggregate,
                id,
                &tool_name("confluence", action),
                args.clone(),
            )
            .await;
        assert_eq!(response["error"]["code"], -32602, "{response}");
        let response = super::mcp::scoped::call(&fixture, path, &scoped, id, action, args).await;
        assert_eq!(response["error"]["code"], -32602, "{response}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn permission_alone_cannot_read_the_page() {
    let server = MockServer::start().await;
    let fixture = fixture(&server, MENTIONS, Permission::Missing).await;
    let session = fixture.initialize().await;
    let services = fixture.call(&session, 2, "services_list", json!({})).await;
    assert!(
        structured(&services)["services"]
            .as_array()
            .unwrap()
            .iter()
            .all(|service| service["service"] != "confluence")
    );
    mount_page(&server, "ENG", SERVICE, 200, None).await;
    let denied = invoke(
        &fixture,
        PAGE,
        json!({"pageId":"123456"}),
        StatusCode::FORBIDDEN,
    )
    .await;
    assert!(denied.get("result").is_none());
    let calls = calls(&server, SERVICE).await;
    assert!(
        !calls.contains(&"body") && !calls.contains(&"directory"),
        "{calls:?}"
    );
}

#[tokio::test]
async fn page_is_withheld_on_lost_access_after_success_or_failure_of_lookup() {
    for directory_status in [200, 403] {
        let server = MockServer::start().await;
        let fixture = fixture(&server, PAGE, Permission::Matching).await;
        mount_page(&server, "ENG", SERVICE, directory_status, Some(404)).await;
        let envelope = invoke(
            &fixture,
            PAGE,
            json!({"pageId":"123456","includePageProperties":true}),
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(envelope["reasonCode"], "scope_unresolved");
        assert!(envelope.get("result").is_none());
        assert_private_data_absent(&envelope.to_string());
        let audit = require_audit_request(&fixture.audit_path, "contacts", "confluence", PAGE);
        assert_eq!(
            audit[0]["providerAudit"]["locationProof"]["finalCheck"],
            "unresolved"
        );
        assert_private_data_absent(&read_audit_text(&fixture.audit_path));
        assert_eq!(
            calls(&server, SERVICE).await,
            ["page", "space", "body", "directory", "page"]
        );
    }
}
