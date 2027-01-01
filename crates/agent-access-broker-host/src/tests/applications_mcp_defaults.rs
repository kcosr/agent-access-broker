use super::*;
use agent_access_core::{ApplicationMcpConfig, mcp::OutputSchemas};
use agent_access_provider::presentation::OutputContentFormat;

const SHARED_CLIENT: &str = "example-mcp-client";
const MCP_VERSION: &str = "2025-11-25";

fn app_defaults(
    output_schemas: OutputSchemas,
    include_text_copy: bool,
    preferred_output_content_format: OutputContentFormat,
) -> ApplicationMcpConfig {
    ApplicationMcpConfig {
        output_schemas: Some(output_schemas),
        include_text_copy: Some(include_text_copy),
        preferred_output_content_format: Some(preferred_output_content_format),
    }
}

async fn send(
    broker: &TestBroker,
    uri: &str,
    token: &str,
    session: Option<&str>,
    message: Value,
) -> axum::response::Response {
    broker
        .app()
        .oneshot(mcp::at_uri(
            uri,
            mcp::request(Method::POST, Some(token), session, Some(message)),
        ))
        .await
        .unwrap()
}

async fn initialize(broker: &TestBroker, token: &str, uri: &str) -> axum::response::Response {
    send(
        broker,
        uri,
        token,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "presentation-test", "version": "1"},
            },
        }),
    )
    .await
}

async fn assert_presentation(
    broker: &TestBroker,
    token: &str,
    session: &str,
    query: &str,
    expected: (bool, bool, &str),
) {
    let (schemas, text, format) = expected;
    let uri = format!("/mcp{query}");
    let listed = send(
        broker,
        &uri,
        token,
        Some(session),
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {},
        }),
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed = mcp::rpc_body(listed).await;
    let tool = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "fake_echo")
        .unwrap();
    assert_eq!(tool.get("outputSchema").is_some(), schemas, "{tool}");

    let result = send(
        broker,
        &uri,
        token,
        Some(session),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "fake_echo",
                "arguments": {"inputs": {"project": "TEST", "message": "presentation"}},
            },
        }),
    )
    .await;
    assert_eq!(result.status(), StatusCode::OK);
    let result = mcp::rpc_body(result).await;
    assert_eq!(result["result"]["isError"], false, "{result}");
    assert_eq!(
        result["result"]["content"].as_array().unwrap().is_empty(),
        !text
    );
    assert_eq!(
        result["result"]["structuredContent"]["result"]["body"],
        json!({"format": format, "value": "synthetic rich content"}),
    );
}

async fn session(broker: &TestBroker, token: &str) -> String {
    let response = initialize(broker, token, "/mcp").await;
    assert_eq!(response.status(), StatusCode::OK);
    let session = response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let answer = mcp::rpc_body(response).await;
    assert_eq!(answer["result"]["protocolVersion"], MCP_VERSION);
    let notification = send(
        broker,
        "/mcp",
        token,
        Some(&session),
        json!({
            "jsonrpc": "2.0", "method": "notifications/initialized",
        }),
    )
    .await;
    assert_eq!(notification.status(), StatusCode::ACCEPTED);
    session
}

#[tokio::test]
async fn application_mcp_defaults_use_query_application_and_normal_fallback_per_setting() {
    let apps = installed_apps_with(|config| {
        config.mcp.output_schemas = OutputSchemas::On;
        config.mcp.include_text_copy = true;
        config.applications.get_mut(APP).unwrap().mcp = Some(app_defaults(
            OutputSchemas::Off,
            false,
            OutputContentFormat::Markdown,
        ));
        config.applications.get_mut(EDITOR).unwrap().mcp = Some(app_defaults(
            OutputSchemas::Off,
            false,
            OutputContentFormat::Markdown,
        ));
        config.unlisted_applications = agent_access_core::UnlistedApplicationsConfig {
            enabled: true,
            connect: Some(ApplicationConnectLevel::ReadWrite),
            allowed_execution_contexts: Some(vec!["default".into()]),
            mcp: Some(app_defaults(
                OutputSchemas::Off,
                false,
                OutputContentFormat::Markdown,
            )),
            ..Default::default()
        };
    })
    .await;
    let listed = sign_in(&apps, EDITOR, None).await;
    let other = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let shared = sign_in(&apps, SHARED_CLIENT, None).await;
    let confidential = apps.connect().await;
    let listed_grant = issued_grant(&apps, &listed).await.id;
    let Apps { config, fixture } = apps;
    let BrowserRateFixture {
        _broker,
        app,
        state,
        audit_path,
        database,
        agent_tokens,
        ..
    } = fixture;
    // Start the same managed store with the fixture that renders rich content
    // in two formats, using tokens issued through the normal routes.
    drop(app);
    drop(state);
    _broker.stop().await;
    let broker =
        TestBroker::start_with_providers(&config, [Arc::new(mcp::ContentProvider::default())])
            .await;
    let listed = credential(&listed);
    let listed_session = session(&broker, listed).await;
    for (query, expected) in [
        ("", (false, false, "markdown")),
        ("?outputSchemas=on", (true, false, "markdown")),
        ("?includeTextCopy=true", (false, true, "markdown")),
        ("?preferredOutputContentFormat=text", (false, false, "text")),
        ("", (false, false, "markdown")),
    ] {
        assert_presentation(&broker, listed, &listed_session, query, expected).await;
    }
    let confidential = credential(&confidential);
    let confidential_session = session(&broker, confidential).await;
    assert_presentation(
        &broker,
        confidential,
        &confidential_session,
        "",
        (false, false, "markdown"),
    )
    .await;

    for token in [credential(&other), agent_tokens[0].as_str()] {
        let session = session(&broker, token).await;
        assert_presentation(&broker, token, &session, "", (true, true, "text")).await;
        assert_presentation(
            &broker,
            token,
            &session,
            "?outputSchemas=off&includeTextCopy=false&preferredOutputContentFormat=markdown",
            (false, false, "markdown"),
        )
        .await;
    }
    let shared = credential(&shared);
    let shared_session = session(&broker, shared).await;
    assert_presentation(
        &broker,
        shared,
        &shared_session,
        "",
        (false, false, "markdown"),
    )
    .await;
    assert_eq!(
        initialize(
            &broker,
            "synthetic-invalid-bearer",
            "/mcp?outputSchemas=on&includeTextCopy=false",
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED,
    );

    let mut changed = config.clone();
    changed.applications.get_mut(EDITOR).unwrap().mcp = Some(app_defaults(
        OutputSchemas::On,
        true,
        OutputContentFormat::Text,
    ));
    broker.reload_config(&changed).await;
    assert_presentation(&broker, listed, &listed_session, "", (true, true, "text")).await;

    changed.applications.remove(EDITOR).unwrap();
    broker.reload_config(&changed).await;
    assert_eq!(
        initialize(&broker, listed, "/mcp").await.status(),
        StatusCode::UNAUTHORIZED
    );
    // Isolate presentation from the normal reload revocation. A live fixture
    // token with a recorded application that is absent from the runtime
    // gets the ordinary defaults and is still admitted as a Broker token.
    let conn = database.store().pg_client().await;
    assert_eq!(conn.execute("UPDATE broker_tokens SET revoked_at = NULL, revoked_by = NULL WHERE application_grant_id = $1", &[&&listed_grant]).await.unwrap(), 1);
    let session = session(&broker, listed).await;
    assert_presentation(&broker, listed, &session, "", (true, true, "text")).await;
    assert_presentation(
        &broker,
        listed,
        &session,
        "?outputSchemas=off&includeTextCopy=false&preferredOutputContentFormat=markdown",
        (false, false, "markdown"),
    )
    .await;

    let audit = read_audit_records(&audit_path);
    let broker_identities: Vec<_> = audit
        .iter()
        .filter(|record| record["identitySource"]["type"] == "broker_tokens")
        .collect();
    assert!(!broker_identities.is_empty());
    assert!(
        broker_identities
            .iter()
            .all(|record| record["identitySource"].get("applicationId").is_none())
    );
}

#[tokio::test]
async fn snapshot_mcp_defaults_follow_the_issuing_application_during_a_database_cut() {
    let apps = installed_apps_with(|config| {
        config.mcp.output_schemas = OutputSchemas::On;
        config.applications.get_mut(EDITOR).unwrap().mcp = Some(app_defaults(
            OutputSchemas::Off,
            false,
            OutputContentFormat::Markdown,
        ));
    })
    .await;
    let issued = sign_in(&apps, EDITOR, None).await;
    let Apps { config, fixture } = apps;
    let BrowserRateFixture {
        _broker,
        app,
        state,
        agent_tokens,
        ..
    } = fixture;
    drop(app);
    drop(state);
    _broker.stop().await;
    let broker =
        TestBroker::start_with_providers(&config, [Arc::new(mcp::ContentProvider::default())])
            .await;
    let tokens = [credential(&issued), agent_tokens[0].as_str()];
    let sessions = [
        session(&broker, tokens[0]).await,
        session(&broker, tokens[1]).await,
    ];
    let runtime = broker.runtime();
    let store = runtime.managed_store().unwrap();
    store.activate_request_snapshot().await;
    let _control = store.disconnect_for_test().await;
    for (index, query, schemas) in [
        (0, "", false),
        (1, "", true),
        (0, "?outputSchemas=on", true),
    ] {
        let listed = store
            .term()
            .admit()
            .unwrap()
            .scope(send(
                &broker,
                &format!("/mcp{query}"),
                tokens[index],
                Some(&sessions[index]),
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            ))
            .await;
        assert_eq!(listed.status(), StatusCode::OK);
        let listed = mcp::rpc_body(listed).await;
        let echo = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "fake_echo")
            .unwrap();
        assert_eq!(echo.get("outputSchema").is_some(), schemas, "{echo}");
    }
}
