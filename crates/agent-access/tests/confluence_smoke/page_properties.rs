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
async fn permission_automatically_resolves_names_without_rewriting_native_output() {
    let args = [
        "view",
        "123456",
        "--include-page-properties",
        "--output-content-format",
        "storage",
    ];
    let broker = start_broker(&["page.view"], backend()).await;
    let local = page(&broker, &args);
    assert!(local.get("mentionResolution").is_none());
    stop(broker).await;

    let broker = start_broker(&["page.view", "mentions.resolve"], backend()).await;
    let destination = broker.directory().join("contacts.json");
    let output = confluence_cli()
        .args(["--url", &broker.public_url(), "confluence", "page"])
        .args(args)
        .arg("--output")
        .arg(&destination)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["output"]["sensitive"], true);
    assert!(receipt.get("result").is_none());
    let saved: Value = serde_json::from_slice(&std::fs::read(destination).unwrap()).unwrap();
    let enriched = &saved["result"];
    assert_eq!(enriched["body"], local["body"]);
    assert_eq!(enriched["body"]["value"], STORAGE);
    assert_eq!(
        enriched["mentionResolution"],
        json!({"status":"complete","users":[{"accountId":"account-2","displayName":"Taylor Example"}]})
    );
    assert_eq!(
        enriched["pageProperties"][0]["rows"][0]["mentions"][0],
        json!({"accountId":"account-2","label":null,"displayName":"Taylor Example"})
    );
    let labeled = page(&broker, &["view", "--page-url", PAGE_URL]);
    assert_eq!(
        labeled["mentionResolution"],
        json!({"status":"not_needed","users":[]})
    );
    assert!(labeled.get("pageProperties").is_none());
    for private in ["Taylor Example", "account-2"] {
        assert!(!broker.audit().unwrap().text().contains(private));
        assert!(!receipt.to_string().contains(private));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(private));
    }
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mention_permissions_are_never_callable() {
    let backend = backend();
    let broker = start_broker(&["page.view", "mentions.resolve"], backend.clone()).await;
    for action in ["page.mentions.view", "mentions.resolve"] {
        let send_request = json!({
            "version":"agent-access.send.v2","kind":"invoke","service":"confluence",
            "action":action,"inputs":{"pageId":"123456"}
        })
        .to_string();
        let target = format!("confluence.{action}");
        for command in [
            &["send", "--request-json", &send_request][..],
            &["invoke", &target, "--input-json", r#"{"pageId":"123456"}"#][..],
        ] {
            let output = confluence_cli()
                .args(["--url", &broker.public_url()])
                .args(command)
                .output()
                .unwrap();
            assert!(!output.status.success(), "{command:?}");
            assert!(!String::from_utf8_lossy(&output.stdout).contains("Taylor Example"));
        }
    }
    assert_eq!(*backend.metadata_calls.lock().unwrap(), 0);
    stop(broker).await;
}
