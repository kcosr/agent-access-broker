//! The two grants must be proved by the host against the same admission.
//! Use the real Confluence transport so even a discarded POST is observable.
use super::mcp::{Fixture, TOKEN_A, structured};
use super::*;
use agent_access_confluence::{CONFLUENCE_CONTENT_RESOURCE, ConfluenceProviderConfig};
use agent_access_core::mcp::tool_name;
use agent_access_provider::test_support::TestHost;
use wiremock::matchers::{body_json, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PAGE: &str = "page.view";
const MENTIONS: &str = "page.mentions.view";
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

enum Companion {
    Missing,
    Personal,
    Subtree,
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
        "content": {"page_formats": formats}
    }))
    .unwrap()
}

async fn fixture(server: &MockServer, primary: &str, companion: Companion) -> Fixture {
    fixture_with_formats(server, primary, companion, &["storage"]).await
}

async fn fixture_with_formats(
    server: &MockServer,
    primary: &str,
    companion: Companion,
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
            let mut other = grant(if primary == PAGE { MENTIONS } else { PAGE });
            match companion {
                Companion::Missing => return,
                Companion::Personal => {
                    super::mcp::grant_account_view(broker, "confluence", &credential);
                    other.credential_mode = "per_user".into();
                }
                Companion::Subtree => {
                    // The same page is covered, but the space proof has no lineage.
                    broker.policy.resources.push(ResourceDefinition {
                        id: "subtree".into(),
                        browser_url: None,
                        display_name: None,
                        resource_type: CONFLUENCE_CONTENT_RESOURCE.id().clone(),
                        selector: ResourceSelector::Subtree {
                            value: "https://example.atlassian.net/wiki/content/page/123456".into(),
                        },
                        allowed_execution_contexts: vec!["default".into()],
                        enabled: true,
                    });
                    other.resources.resource_ids = vec!["subtree".into()];
                }
                Companion::Matching => {}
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
    if status == StatusCode::OK {
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }
    let actual = response.status();
    let envelope = response_json(response).await;
    assert_eq!(actual, status, "{envelope}");
    envelope
}

pub(super) fn assert_audit(path: &Path, envelope: &Value, action: &str, outcome: Option<&str>) {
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
        for (input, field) in [
            ("includePageProperties", "pageProperties"),
            ("resolveMentions", "mentionResolution"),
        ] {
            let captured = record["auditInputs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["input"] == input);
            assert_eq!(
                captured.map(|item| item["value"].clone()),
                envelope["result"].get(field).map(|_| Value::Bool(true))
            );
        }
    }
    assert_eq!(
        record["providerAudit"].get("mentionResolution"),
        outcome.map(Value::from).as_ref(),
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
        Companion::Missing,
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
        json!({"pageId":"123456","includePageProperties":true,"resolveMentions":true}),
        StatusCode::OK,
    )
    .await;
    let result = &envelope["result"];
    assert_visible_body(result, false);
    let row = &result["pageProperties"][0]["rows"][0];
    assert_eq!(row["key"], "Owner");
    assert_eq!(row["value"], "@Local Example");
    assert_eq!(row["mentions"][0]["label"], "@Local Example");
    assert_eq!(
        result["mentionResolution"],
        json!({"status":"not_needed","users":[]})
    );
    assert_eq!(
        calls(&server, SERVICE).await,
        ["page", "space", "body", "page", "space"]
    );
    assert_audit(&fixture.audit_path, &envelope, PAGE, Some("not_needed"));
}

#[tokio::test]
async fn directory_and_properties_are_independent_opt_ins() {
    for resolve in [false, true] {
        let server = MockServer::start().await;
        let fixture = fixture(&server, PAGE, Companion::Matching).await;
        mount_page(&server, "ENG", SERVICE, 200, None).await;
        let mut inputs = json!({"pageId":"123456"});
        if resolve {
            inputs["resolveMentions"] = json!(true);
        }
        let envelope = invoke(&fixture, PAGE, inputs, StatusCode::OK).await;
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
            resolve.then_some("complete"),
        );
    }
}

#[tokio::test]
async fn page_properties_are_local_even_when_the_directory_is_granted() {
    let server = MockServer::start().await;
    let fixture = fixture(&server, PAGE, Companion::Matching).await;
    mount_page(&server, "ENG", SERVICE, 200, None).await;
    let envelope = invoke(
        &fixture,
        PAGE,
        json!({"pageId":"123456","includePageProperties":true}),
        StatusCode::OK,
    )
    .await;
    let result = &envelope["result"];
    assert_contacts(result, false);
    assert!(result.get("mentionResolution").is_none());
    assert_eq!(
        calls(&server, SERVICE).await,
        ["page", "space", "body", "page", "space"]
    );
    assert_audit(&fixture.audit_path, &envelope, PAGE, None);
}

#[tokio::test]
async fn mcp_page_and_direct_http_share_the_same_bounded_lookup_behavior() {
    let server = MockServer::start().await;
    let fixture = fixture(&server, PAGE, Companion::Matching).await;
    mount_page(&server, "ENG", SERVICE, 200, None).await;
    let session = fixture.initialize().await;
    let response = fixture.call(
        &session, 10, &tool_name("confluence", PAGE),
        json!({"inputs":{"pageId":"123456","includePageProperties":true,"resolveMentions":true}}),
    ).await;
    assert_eq!(response["result"]["isError"], false, "{response}");
    let envelope = structured(&response);
    assert_contacts(&envelope["result"], true);
    assert_eq!(envelope["result"]["mentionResolution"], complete());
    assert_audit(&fixture.audit_path, envelope, PAGE, Some("complete"));
    let expected = ["page", "space", "body", "directory", "page", "space"];
    assert_eq!(calls(&server, SERVICE).await, expected);

    let direct = invoke(
        &fixture,
        MENTIONS,
        json!({"url":"https://example.atlassian.net/wiki/spaces/ENG/pages/123456/Roster"}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        direct["result"],
        json!({"id":"123456","version":7,"mentionResolution":complete()})
    );
    assert_eq!(calls(&server, SERVICE).await, expected.repeat(2));
    assert_audit(&fixture.audit_path, &direct, MENTIONS, Some("complete"));

    let no_copy = fixture
        .call_at(
            "/mcp?outputSchemas=off&includeTextCopy=false",
            None,
            &session,
            11,
            &tool_name("confluence", MENTIONS),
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
async fn missing_mismatched_or_unproved_companions_preserve_only_the_authorized_page() {
    for companion in [Companion::Missing, Companion::Personal, Companion::Subtree] {
        let server = MockServer::start().await;
        let fixture = fixture(&server, PAGE, companion).await;
        mount_page(&server, "ENG", SERVICE, 200, None).await;
        let envelope = invoke(
            &fixture,
            PAGE,
            json!({"pageId":"123456","includePageProperties":true,"resolveMentions":true}),
            StatusCode::OK,
        )
        .await;
        assert_unavailable(&envelope["result"]);
        assert_eq!(
            calls(&server, SERVICE).await,
            ["page", "space", "body", "page", "space"]
        );
        assert_audit(
            &fixture.audit_path,
            &envelope,
            PAGE,
            Some("companion_unproved"),
        );
    }
}

#[tokio::test]
async fn direct_read_requires_matching_page_view_proof_before_the_body() {
    for companion in [Companion::Missing, Companion::Personal, Companion::Subtree] {
        let server = MockServer::start().await;
        let fixture = fixture(&server, MENTIONS, companion).await;
        mount_page(&server, "ENG", SERVICE, 200, None).await;
        let envelope = invoke(
            &fixture,
            MENTIONS,
            json!({"pageId":"123456"}),
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(envelope["reasonCode"], "service_action_denied");
        assert!(envelope.get("result").is_none());
        assert_eq!(calls(&server, SERVICE).await, ["page", "space"]);
    }
}

#[tokio::test]
async fn both_reads_withhold_all_results_on_lost_access_after_the_directory_attempt() {
    for (action, inputs, directory_status) in [
        (
            PAGE,
            json!({"pageId":"123456","includePageProperties":true,"resolveMentions":true}),
            200,
        ),
        (MENTIONS, json!({"pageId":"123456"}), 403),
    ] {
        let server = MockServer::start().await;
        let fixture = fixture(&server, action, Companion::Matching).await;
        mount_page(&server, "ENG", SERVICE, directory_status, Some(404)).await;
        let envelope = invoke(&fixture, action, inputs, StatusCode::FORBIDDEN).await;
        assert_eq!(envelope["reasonCode"], "scope_unresolved");
        assert!(envelope.get("result").is_none());
        assert_private_data_absent(&envelope.to_string());
        let audit = require_audit_request(&fixture.audit_path, "contacts", "confluence", action);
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
