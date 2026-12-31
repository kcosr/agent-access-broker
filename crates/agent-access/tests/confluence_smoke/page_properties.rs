//! Typed CLI page reads through the real broker, including the selected native source.
use super::*;
use serde_json::{Value, json};

const PAGE_URL: &str = "https://example.atlassian.net/wiki/pages/viewpage.action?pageId=123456";
const STORAGE: &str = concat!(
    r#"<ac:structured-macro ac:name="details"><ac:rich-text-body>"#,
    "<table><tbody><tr><th>Owner</th><td>",
    r#"<ac:link><ri:user ri:account-id="account-2" /></ac:link>"#,
    "</td></tr></tbody></table></ac:rich-text-body></ac:structured-macro>",
);

fn backend() -> Arc<StubConfluenceBackend> {
    let adf = json!({"type":"doc","version":1,"content":[{
        "type":"bodiedExtension",
        "attrs":{"extensionType":"com.atlassian.confluence.macro.core","extensionKey":"details"},
        "content":[{"type":"table","content":[{"type":"tableRow","content":[
            {"type":"tableHeader","content":[{"type":"paragraph","content":[
                {"type":"text","text":"Owner"}
            ]}]},
            {"type":"tableCell","content":[{"type":"paragraph","content":[
                {"type":"mention","attrs":{"id":"account-1","text":"@Alex Example"}}
            ]}]}
        ]}]}]
    }]});
    Arc::new(StubConfluenceBackend {
        page: ConfluencePage {
            id: "123456".into(),
            title: "Contacts".into(),
            space: "ENG".into(),
            web_url: None,
            space_web_url: None,
            space_alias: None,
            status: Some("current".into()),
            version: 7,
            created_at: None,
            updated_at: None,
            created_by: None,
            updated_by: None,
            bodies: BTreeMap::from([
                ("atlas_doc_format".into(), adf.to_string()),
                ("storage".into(), STORAGE.into()),
            ]),
        },
        search_page: Mutex::new(None),
        last_search: Mutex::new(None),
        metadata_calls: Mutex::new(0),
    })
}

fn page(broker: &RunningBroker, args: &[&str]) -> Value {
    let output = confluence_cli()
        .args(["--url", &broker.public_url(), "confluence", "page"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<Value>(&output.stdout).unwrap()["result"].take()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typed_page_properties_follow_the_selected_body() {
    let broker = start_broker(&["page.view"], backend()).await;
    let ordinary = page(&broker, &["view", "123456"]);
    assert!(
        ordinary["body"]["value"]
            .as_str()
            .unwrap()
            .contains("Alex Example")
    );
    assert!(ordinary.get("pageProperties").is_none());

    let properties = page(&broker, &["view", "123456", "--include-page-properties"]);
    assert_eq!(properties["body"], ordinary["body"]);
    assert_eq!(properties["pagePropertiesStatus"], "complete");
    assert_eq!(properties["hiddenPagePropertiesCount"], 0);
    assert_eq!(
        properties["pageProperties"],
        json!([{
            "id": null, "orientation":"vertical",
            "rows":[{"key":"Owner","value":"@Alex Example","mentions":[
                {"accountId":"account-1","label":"@Alex Example","displayName":null}
            ]}]
        }])
    );

    let native = page(
        &broker,
        &[
            "view",
            "--page-url",
            PAGE_URL,
            "--include-page-properties",
            "--output-content-format",
            "storage",
        ],
    );
    assert_eq!(native["body"], json!({"format":"storage","value":STORAGE}));
    assert_eq!(
        native["pageProperties"][0]["rows"][0],
        json!({
            "key":"Owner","value":"[user]","mentions":[
                {"accountId":"account-2","label":null,"displayName":null}
            ]
        })
    );
    let destination = broker.directory().join("properties.json");
    let output = confluence_cli()
        .args([
            "--url",
            &broker.public_url(),
            "invoke",
            "confluence.page.view",
            "--input-json",
            r#"{"pageId":"123456","includePageProperties":true}"#,
            "--output",
        ])
        .arg(&destination)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["output"]["sensitive"], true);
    assert!(receipt.get("result").is_none());
    let saved: Value = serde_json::from_slice(&std::fs::read(destination).unwrap()).unwrap();
    assert_eq!(saved["result"], properties);

    let audit = broker.audit().unwrap().text();
    for secret in ["Alex Example", "account-1", "account-2"] {
        assert!(!audit.contains(secret));
        assert!(!receipt.to_string().contains(secret));
    }
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optional_lookup_keeps_the_page_without_a_companion_grant() {
    let broker = start_broker(&["page.view"], backend()).await;
    let local = page(
        &broker,
        &[
            "view",
            "123456",
            "--include-page-properties",
            "--output-content-format",
            "storage",
        ],
    );
    assert!(local.get("mentionResolution").is_none());
    let mut enriched = page(
        &broker,
        &[
            "view",
            "123456",
            "--include-page-properties",
            "--resolve-mentions",
            "--output-content-format",
            "storage",
        ],
    );
    assert_eq!(
        enriched
            .as_object_mut()
            .unwrap()
            .remove("mentionResolution"),
        Some(json!({
            "status":"unavailable","reason":"insufficient_permissions","users":[]
        }))
    );
    assert_eq!(enriched, local);

    let labeled = page(
        &broker,
        &["view", "--page-url", PAGE_URL, "--resolve-mentions"],
    );
    assert_eq!(
        labeled["mentionResolution"],
        json!({"status":"not_needed","users":[]})
    );
    assert!(labeled.get("pageProperties").is_none());
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_mentions_requires_both_grants_and_returns_only_missing_name_results() {
    let broker = start_broker(&["page.mentions.view"], backend()).await;
    let denied = confluence_cli()
        .args([
            "--url",
            &broker.public_url(),
            "confluence",
            "page",
            "mentions",
            "view",
            "123456",
        ])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let denied: Value = serde_json::from_slice(&denied.stdout).unwrap();
    assert_eq!(denied["reasonCode"], "service_action_denied");
    assert!(denied.get("result").is_none());
    stop(broker).await;

    let broker = start_broker(&["page.view", "page.mentions.view"], backend()).await;
    let direct = page(&broker, &["mentions", "view", "--page-url", PAGE_URL]);
    assert_eq!(
        direct,
        json!({
            "id":"123456","version":7,"mentionResolution":{"status":"not_needed","users":[]}
        })
    );
    let sent = confluence_cli()
        .args([
            "--url",
            &broker.public_url(),
            "send",
            "--request-json",
            &json!({
                "version":"agent-access.send.v2","kind":"invoke","service":"confluence",
                "action":"page.mentions.view","inputs":{"pageId":"123456"}
            })
            .to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        sent.status.success(),
        "{}",
        String::from_utf8_lossy(&sent.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&sent.stdout).unwrap()["result"],
        direct
    );
    stop(broker).await;
}
