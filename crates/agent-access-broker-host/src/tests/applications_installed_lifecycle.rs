//! Installed-app refresh and revocation through the Broker's production router.
use super::*;

const REVOKE_PATH: &str = "/v1/applications/revoke";
const INTROSPECT_PATH: &str = "/v1/applications/introspect";
const OTHER_RESOURCE: &str = "https://outside.example/mcp";

pub(super) async fn refresh(
    apps: &Apps,
    client_id: &str,
    token: &str,
    additions: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut fields = vec![
        ("client_id", client_id),
        ("grant_type", "refresh_token"),
        ("refresh_token", token),
    ];
    fields.extend_from_slice(additions);
    let (status, headers, answer) = apps.form(TOKEN_PATH, None, &encoded(&fields)).await;
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers[CONTENT_TYPE], "application/json");
    assert!(!headers.contains_key("www-authenticate"));
    (status, answer)
}

pub(super) async fn renew(apps: &Apps, client_id: &str, token: &str) -> Value {
    let (status, answer) = refresh(apps, client_id, token, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["scope"], "broker");
    answer
}

pub(super) fn refresh_token(answer: &Value) -> &str {
    answer["refresh_token"].as_str().unwrap()
}

fn refresh_bytes(token: &str) -> [u8; 48] {
    let encoded = token.strip_prefix("aar_").unwrap();
    assert_eq!(encoded.len(), 64);
    URL_SAFE_NO_PAD.decode(encoded).unwrap().try_into().unwrap()
}

pub(super) fn assert_rotated(before: &str, after: &str) {
    let before = refresh_bytes(before);
    let after = refresh_bytes(after);
    assert!(before[..16] == after[..16], "the grant's handle changed");
    assert!(
        before[16..] != after[16..],
        "the refresh secret stayed the same"
    );
}

fn changed_token(token: &str, byte_index: usize) -> String {
    let mut bytes = refresh_bytes(token);
    bytes[byte_index] ^= 1;
    format!("aar_{}", URL_SAFE_NO_PAD.encode(bytes))
}

#[derive(Debug, PartialEq, Eq)]
struct RetiredToken {
    hash: String,
    retired_at: String,
    retry_nonce: Option<Vec<u8>>,
    retry_ciphertext: Option<Vec<u8>>,
}

async fn retired_tokens(apps: &Apps, grant_id: &str) -> Vec<RetiredToken> {
    let conn = store_connection(apps).await;
    conn.query(
        "SELECT refresh_token_hash, retired_at, retry_secret_nonce, retry_secret_ciphertext
        FROM application_grant_retired_tokens WHERE grant_id = $1 ORDER BY refresh_token_hash",
        &[&grant_id],
    )
    .await
    .unwrap()
    .iter()
    .map(|row| RetiredToken {
        hash: row.get(0),
        retired_at: row.get(1),
        retry_nonce: row.get(2),
        retry_ciphertext: row.get(3),
    })
    .collect()
}

pub(super) async fn age_retired_token(apps: &Apps, grant_id: &str, token: &str, age_seconds: i64) {
    let retired_at = chrono::Utc::now() - chrono::Duration::seconds(age_seconds);
    assert_eq!(
        store_connection(apps)
            .await
            .execute(
                "UPDATE application_grant_retired_tokens SET retired_at = $3
                 WHERE grant_id = $1 AND refresh_token_hash = $2",
                &[
                    &grant_id,
                    &token_hash(apps, token),
                    &retired_at.to_rfc3339_opts(SecondsFormat::Secs, true)
                ]
            )
            .await
            .unwrap(),
        1
    );
}

async fn live_tokens(apps: &Apps, grant_id: &str) -> i64 {
    let now = chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    store_connection(apps)
        .await
        .query_one(
            "SELECT COUNT(*) FROM broker_tokens
             WHERE application_grant_id = $1 AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > $2)",
            &[&grant_id, &now],
        )
        .await
        .unwrap()
        .get(0)
}

fn reuse_records(apps: &Apps) -> Vec<Value> {
    application_audit(apps, "applications.token.refused")
        .into_iter()
        .filter(|event| event["reason"] == "refresh_token_reuse")
        .collect()
}

#[tokio::test]
async fn installed_refresh_distinguishes_unknown_current_retry_superseded_and_reuse() {
    let apps = installed_apps().await;
    let first = sign_in(&apps, CLIENT_ADDRESS, Some(MCP_RESOURCE)).await;
    let sibling = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let original_grant = issued_grant(&apps, &first).await;
    let sibling_grant = issued_grant(&apps, &sibling).await;
    let grant_id = &original_grant.id;
    let original = refresh_token(&first);

    for unknown in ["", "synthetic-invalid-refresh", &changed_token(original, 0)] {
        assert_eq!(
            refresh(
                &apps,
                CLIENT_ADDRESS,
                unknown,
                &[("resource", OTHER_RESOURCE)],
            )
            .await,
            invalid_grant()
        );
    }
    assert_eq!(issued_grant(&apps, &first).await, original_grant);
    assert!(retired_tokens(&apps, grant_id).await.is_empty());
    assert_eq!(live_tokens(&apps, grant_id).await, 1);

    let rotated = renew(&apps, CLIENT_ADDRESS, original).await;
    let current = refresh_token(&rotated);
    assert_rotated(original, current);
    let after_rotation = issued_grant(&apps, &rotated).await;
    assert_eq!(&after_rotation.id, grant_id);
    assert_eq!(
        after_rotation.refresh_handle_hash,
        original_grant.refresh_handle_hash
    );
    assert_eq!(
        after_rotation.refresh_token_hash,
        token_hash(&apps, current)
    );
    let retired = retired_tokens(&apps, grant_id).await;
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].hash, token_hash(&apps, original));
    assert!(retired[0].retry_nonce.is_some());
    let sealed = retired[0].retry_ciphertext.as_deref().unwrap();
    assert!(
        !sealed
            .windows(32)
            .any(|bytes| bytes == &refresh_bytes(current)[16..])
    );
    assert_eq!(live_tokens(&apps, grant_id).await, 2);

    age_retired_token(&apps, grant_id, original, 10).await;
    let before_retry = retired_tokens(&apps, grant_id).await;
    let retry = renew(&apps, CLIENT_ADDRESS, original).await;
    assert!(
        refresh_token(&retry) == current,
        "the retry rotated the token"
    );
    assert!(
        credential(&retry) != credential(&rotated),
        "the retry did not mint a Broker token"
    );
    assert_eq!(retired_tokens(&apps, grant_id).await, before_retry);
    assert_eq!(
        issued_grant(&apps, &retry).await.refresh_token_hash,
        token_hash(&apps, current)
    );
    assert_eq!(live_tokens(&apps, grant_id).await, 3);

    let second_rotation = renew(&apps, CLIENT_ADDRESS, current).await;
    assert_rotated(current, refresh_token(&second_rotation));
    let before_superseded = issued_grant(&apps, &second_rotation).await;
    let retired = retired_tokens(&apps, grant_id).await;
    assert_eq!(retired.len(), 2);
    let original_hash = token_hash(&apps, original);
    let previous_hash = token_hash(&apps, current);
    assert!(retired.iter().any(|row| {
        row.hash == original_hash && row.retry_nonce.is_none() && row.retry_ciphertext.is_none()
    }));
    assert!(retired.iter().any(|row| {
        row.hash == previous_hash && row.retry_nonce.is_some() && row.retry_ciphertext.is_some()
    }));
    assert_eq!(
        refresh(&apps, CLIENT_ADDRESS, original, &[]).await,
        invalid_grant()
    );
    assert_eq!(
        issued_grant(&apps, &second_rotation).await,
        before_superseded
    );
    assert_eq!(retired_tokens(&apps, grant_id).await, retired);
    assert_eq!(live_tokens(&apps, grant_id).await, 4);
    assert!(reuse_records(&apps).is_empty());

    age_retired_token(&apps, grant_id, original, 61).await;
    let third_rotation = renew(&apps, CLIENT_ADDRESS, refresh_token(&second_rotation)).await;
    assert_eq!(live_tokens(&apps, grant_id).await, 5);
    assert!(
        retired_tokens(&apps, grant_id)
            .await
            .iter()
            .all(|row| row.hash != original_hash),
        "the expired hash must leave retirement storage"
    );
    let retry_flags: Vec<_> = application_audit(&apps, "applications.token.issued")
        .into_iter()
        .filter(|event| {
            event["grantId"] == grant_id.as_str() && event["grantType"] == "refresh_token"
        })
        .map(|event| event["refreshRetry"].clone())
        .collect();
    assert_eq!(
        retry_flags,
        [json!(false), json!(true), json!(false), json!(false)]
    );
    assert_eq!(
        refresh(
            &apps,
            CLIENT_ADDRESS,
            original,
            &[("resource", OTHER_RESOURCE)],
        )
        .await,
        invalid_grant()
    );
    assert_eq!(
        application_grant_ids(&apps, ASSISTANT).await,
        BTreeSet::from([sibling_grant.id])
    );
    assert!(retired_tokens(&apps, grant_id).await.is_empty());
    assert_eq!(live_tokens(&apps, grant_id).await, 0);
    let reuse = reuse_records(&apps);
    assert_eq!(reuse.len(), 1);
    assert_eq!(reuse[0]["grantId"], grant_id.as_str());
    assert_eq!(reuse[0]["revokedTokens"], 5);
    for ended in [&first, &rotated, &retry, &second_rotation, &third_rotation] {
        assert_eq!(
            apps.invoke(credential(ended)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(apps.invoke(credential(&sibling)).await, StatusCode::OK);
}

#[tokio::test]
async fn concurrent_installed_refreshes_return_one_current_refresh_token() {
    let apps = installed_apps().await;
    let first = sign_in(&apps, EDITOR, None).await;
    let grant = issued_grant(&apps, &first).await;
    let original = refresh_token(&first);
    let (left, right) = tokio::join!(
        renew(&apps, EDITOR, original),
        renew(&apps, EDITOR, original),
    );
    let current = refresh_token(&left);
    assert_rotated(original, current);
    assert!(
        current == refresh_token(&right),
        "concurrent replies differ"
    );
    assert!(
        credential(&left) != credential(&right),
        "each reply must mint its own Broker token"
    );
    assert_eq!(
        issued_grant(&apps, &left).await,
        issued_grant(&apps, &right).await
    );
    assert_eq!(
        issued_grant(&apps, &left).await.refresh_token_hash,
        token_hash(&apps, current)
    );
    assert_eq!(retired_tokens(&apps, &grant.id).await.len(), 1);
    assert_eq!(live_tokens(&apps, &grant.id).await, 3);
    assert_eq!(
        application_grant_ids(&apps, EDITOR).await,
        BTreeSet::from([grant.id.clone()])
    );
    assert!(reuse_records(&apps).is_empty());
    age_retired_token(&apps, &grant.id, original, 61).await;
    assert_eq!(refresh(&apps, EDITOR, original, &[]).await, invalid_grant());
    assert!(application_grant_ids(&apps, EDITOR).await.is_empty());
    let reuse = reuse_records(&apps);
    assert_eq!(reuse.len(), 1);
    assert_eq!(reuse[0]["grantId"], grant.id);
    assert_eq!(reuse[0]["revokedTokens"], 3);
}

#[tokio::test]
async fn installed_refresh_accepts_scope_and_local_mcp_resources_without_retargeting_the_grant() {
    let apps = installed_apps().await;
    let original_resource = "https://broker.example.test/mcp/fake";
    let first = sign_in(&apps, CLIENT_ADDRESS, Some(original_resource)).await;
    let original = refresh_token(&first);
    let grant = issued_grant(&apps, &first).await;
    let (status, _, body) = apps
        .form(
            TOKEN_PATH,
            None,
            &encoded(&[
                ("client_id", CLIENT_ADDRESS),
                ("grant_type", "refresh_token"),
            ]),
        )
        .await;
    assert_eq!(
        (status, body),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
    assert_eq!(refresh(&apps, EDITOR, original, &[]).await, invalid_grant());
    for resource in [
        "",
        OTHER_RESOURCE,
        "https://broker.example.test/outside",
        "https://broker.example.test/mcp/not/a/service",
        "https://broker.example.test/mcp#fragment",
        agent_access_core::APPLICATION_ACCESS_KEY_RESOURCE,
        agent_access_core::APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE,
    ] {
        assert_eq!(
            refresh(&apps, CLIENT_ADDRESS, original, &[("resource", resource)]).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_target"}))
        );
    }
    assert_eq!(issued_grant(&apps, &first).await, grant);
    assert!(retired_tokens(&apps, &grant.id).await.is_empty());
    assert_eq!(live_tokens(&apps, &grant.id).await, 1);

    let (status, renewed) = refresh(
        &apps,
        CLIENT_ADDRESS,
        original,
        &[
            ("scope", "openid email profile"),
            (
                "resource",
                "HTTPS://BROKER.EXAMPLE.TEST/mcp/next-service/?ignored=1",
            ),
            ("unknown", "synthetic option"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(renewed["scope"], "broker");
    assert_eq!(renewed["token_type"], "Bearer");
    assert_eq!(renewed["expires_in"], 28800);
    assert_rotated(original, refresh_token(&renewed));
    let renewed_grant = issued_grant(&apps, &renewed).await;
    assert_eq!(renewed_grant.id, grant.id);
    assert_eq!(renewed_grant.client_id.as_deref(), Some(CLIENT_ADDRESS));
    assert_eq!(renewed_grant.resource.as_deref(), Some(original_resource));
    assert_eq!(apps.invoke(credential(&renewed)).await, StatusCode::OK);
}

#[tokio::test]
async fn an_installed_refresh_can_retry_an_audit_failure_before_or_after_commit() {
    let apps = installed_apps().await;
    let first = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let original = refresh_token(&first);
    let grant = issued_grant(&apps, &first).await;
    let audit = Connection::open(&apps.fixture.audit_path).unwrap();
    let traces = install_trace_capture().start();

    audit
        .execute_batch(
            "CREATE TRIGGER fail_refresh_attempt BEFORE INSERT ON audit_events
         WHEN NEW.action = 'applications.token.attempted'
         BEGIN SELECT RAISE(ABORT, 'synthetic-refresh-attempt-audit-failure'); END;",
        )
        .unwrap();
    let (status, error) = traces
        .run(refresh(&apps, CLIENT_ADDRESS, original, &[]))
        .await;
    assert_eq!(
        (status, error),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "server_error"})
        )
    );
    assert_eq!(issued_grant(&apps, &first).await, grant);
    assert_eq!(live_tokens(&apps, &grant.id).await, 1);
    assert!(retired_tokens(&apps, &grant.id).await.is_empty());
    audit
        .execute_batch("DROP TRIGGER fail_refresh_attempt")
        .unwrap();

    let rotated = traces.run(renew(&apps, CLIENT_ADDRESS, original)).await;
    let current = refresh_token(&rotated);
    assert_rotated(original, current);
    let before = issued_grant(&apps, &rotated).await;

    audit
        .execute_batch(
            "CREATE TRIGGER fail_refresh_completion BEFORE INSERT ON audit_events
         WHEN NEW.action = 'applications.token.issued'
         BEGIN SELECT RAISE(ABORT, 'synthetic-refresh-completion-audit-failure'); END;",
        )
        .unwrap();
    let (status, error) = traces
        .run(refresh(&apps, CLIENT_ADDRESS, current, &[]))
        .await;
    assert_eq!(
        (status, error),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "server_error"})
        )
    );
    let committed = issued_grant(&apps, &rotated).await;
    assert_ne!(committed.refresh_token_hash, before.refresh_token_hash);
    assert_eq!(live_tokens(&apps, &grant.id).await, 3);
    let retired = retired_tokens(&apps, &grant.id).await;
    assert!(retired.iter().any(|row| {
        row.hash == before.refresh_token_hash
            && row.retry_nonce.is_some()
            && row.retry_ciphertext.is_some()
    }));
    audit
        .execute_batch("DROP TRIGGER fail_refresh_completion")
        .unwrap();

    let retried = traces.run(renew(&apps, CLIENT_ADDRESS, current)).await;
    assert_rotated(current, refresh_token(&retried));
    assert_eq!(
        token_hash(&apps, refresh_token(&retried)),
        committed.refresh_token_hash
    );
    assert_eq!(retired_tokens(&apps, &grant.id).await, retired);
    assert_eq!(live_tokens(&apps, &grant.id).await, 4);
    // Required audit appends can succeed before the writer's health probe
    // clears an earlier failure. Invocation also requires writer health.
    let snapshot = apps.fixture.state.current();
    tokio::time::timeout(Duration::from_secs(5), async {
        while snapshot.runtime.check_audit_writable().await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the audit writer recovered after the trigger was removed");
    assert_eq!(apps.invoke(credential(&retried)).await, StatusCode::OK);
    let attempts = application_audit(&apps, "applications.token.attempted");
    assert_eq!(
        attempts
            .iter()
            .filter(|event| event["grantType"] == "refresh_token")
            .count(),
        3
    );
    let captured = traces.take_events();
    for expected in [
        "application_token_attempt_audit_failed",
        "application_token_audit_append_failed",
    ] {
        assert!(
            captured.iter().any(|event| event["event"] == expected),
            "missing trace event {expected}"
        );
    }
    let logged = serde_json::to_string(&captured).unwrap();
    let persisted = read_audit_text(&apps.fixture.audit_path);
    for secret in [original, current, refresh_token(&retried)] {
        let handle = URL_SAFE_NO_PAD.encode(&refresh_bytes(secret)[..16]);
        for value in [secret, handle.as_str()] {
            assert!(
                !logged.contains(value),
                "the trace contains refresh material"
            );
            assert!(
                !persisted.contains(value),
                "the audit contains refresh material"
            );
        }
    }
}

#[tokio::test]
async fn reuse_commits_grant_revocation_and_logs_an_error_when_its_audit_append_fails() {
    let apps = installed_apps().await;
    let first = sign_in(&apps, EDITOR, None).await;
    let grant = issued_grant(&apps, &first).await;
    let original = refresh_token(&first);
    let renewed = renew(&apps, EDITOR, original).await;
    age_retired_token(&apps, &grant.id, original, 61).await;

    let audit = Connection::open(&apps.fixture.audit_path).unwrap();
    audit.execute_batch(
        "CREATE TRIGGER fail_reuse_refusal_audit BEFORE INSERT ON audit_events
         WHEN NEW.action = 'applications.token.refused'
           AND json_extract(NEW.record_json, '$.providerAudit.application.reason') = 'refresh_token_reuse'
         BEGIN SELECT RAISE(ABORT, 'synthetic-reuse-audit-failure'); END;",
    ).unwrap();
    let traces = install_trace_capture().start();
    assert_eq!(
        traces.run(refresh(&apps, EDITOR, original, &[])).await,
        invalid_grant()
    );
    assert!(application_grant_ids(&apps, EDITOR).await.is_empty());
    assert_eq!(live_tokens(&apps, &grant.id).await, 0);
    assert!(reuse_records(&apps).is_empty());

    let captured = traces.take_events();
    assert!(
        captured.iter().any(|event| {
            event["event"] == "application_refresh_reuse_audit_append_failed"
                && event["level"] == "ERROR"
                && event["reasonCode"] == "audit_unavailable"
                && event["applicationId"] == EDITOR
                && event["grantId"] == grant.id
        }),
        "the committed reuse must produce an audit failure error event"
    );
    let serialized = serde_json::to_string(&captured).unwrap();
    let handle = URL_SAFE_NO_PAD.encode(&refresh_bytes(original)[..16]);
    for secret in [original, refresh_token(&renewed), handle.as_str()] {
        assert!(
            !serialized.contains(secret),
            "the trace contains refresh material"
        );
    }
}

#[tokio::test]
async fn refresh_reuse_ends_a_grant_even_when_its_access_principal_or_registration_blocks_minting()
{
    for disabled in ["access", "principal", "registration"] {
        let apps = installed_apps().await;
        let first = sign_in(&apps, EDITOR, None).await;
        let grant = issued_grant(&apps, &first).await;
        let current = refresh_token(&first);
        match disabled {
            "access" => {
                let (status, _) = apps
                    .bearer(
                        Method::PATCH,
                        &apps.fixture.admin_token,
                        &format!(
                            "/v1/admin/principals/alice/application-access/{}",
                            grant.access_id
                        ),
                        Some(r#"{"enabled":false,"expectedVersion":1}"#),
                    )
                    .await;
                assert_eq!(status, StatusCode::OK);
            }
            "principal" => {
                apps.store()
                    .patch_principal(PrincipalPatchRequest {
                        principal_id: "alice".into(),
                        display_name: None,
                        email: None,
                        status: Some("disabled".into()),
                    })
                    .await
                    .unwrap();
            }
            "registration" => {
                let mut changed = apps.config.clone();
                changed.applications.get_mut(EDITOR).unwrap().connect =
                    ApplicationConnectLevel::None;
                apps.fixture._broker.reload_config(&changed).await;
            }
            _ => unreachable!(),
        }
        assert_eq!(
            refresh(&apps, EDITOR, current, &[]).await,
            invalid_grant(),
            "{disabled}"
        );
        assert_eq!(issued_grant(&apps, &first).await, grant);
        assert!(reuse_records(&apps).is_empty());

        let reused = changed_token(current, 16);
        assert_eq!(
            refresh(&apps, EDITOR, &reused, &[("resource", OTHER_RESOURCE)]).await,
            invalid_grant(),
            "{disabled}"
        );
        assert!(
            application_grant_ids(&apps, EDITOR).await.is_empty(),
            "{disabled}"
        );
        assert_eq!(live_tokens(&apps, &grant.id).await, 0);
        let reuse = reuse_records(&apps);
        assert_eq!(reuse.len(), 1, "{disabled}");
        assert_eq!(reuse[0]["grantId"], grant.id);
        assert_eq!(reuse[0]["revokedTokens"], 0);
    }
}

#[tokio::test]
async fn the_seventeenth_live_broker_token_ends_only_its_grants_oldest_token() {
    let apps = installed_apps().await;
    let sibling = sign_in(&apps, EDITOR, None).await;
    let sibling_grant = issued_grant(&apps, &sibling).await;
    let oldest = sign_in(&apps, EDITOR, None).await;
    let grant = issued_grant(&apps, &oldest).await;
    // Make both ages distinct from any subsequent issue and from each other,
    // even when every real exchange occurs within one clock tick.
    let conn = store_connection(&apps).await;
    for (token, days_ago) in [(&oldest, 1), (&sibling, 2)] {
        assert_eq!(
            conn.execute(
                "UPDATE broker_tokens SET created_at = $2 WHERE token_hash = $1",
                &[
                    &token_hash(&apps, credential(token)),
                    &utc_seconds(days_ago)
                ]
            )
            .await
            .unwrap(),
            1
        );
    }

    let mut current = refresh_token(&oldest).to_owned();
    for _ in 0..15 {
        let minted = renew(&apps, EDITOR, &current).await;
        current = refresh_token(&minted).to_owned();
    }
    assert_eq!(live_tokens(&apps, &grant.id).await, 16);
    assert_eq!(live_tokens(&apps, &sibling_grant.id).await, 1);
    assert_eq!(apps.invoke(credential(&oldest)).await, StatusCode::OK);

    let minted = renew(&apps, EDITOR, &current).await;
    assert_eq!(live_tokens(&apps, &grant.id).await, 16);
    assert_eq!(app_access_live_tokens(&apps, EDITOR).await, 17);
    assert_eq!(
        apps.invoke(credential(&oldest)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(apps.invoke(credential(&sibling)).await, StatusCode::OK);
    assert_eq!(apps.invoke(credential(&minted)).await, StatusCode::OK);
    assert_eq!(
        application_grant_ids(&apps, EDITOR).await,
        BTreeSet::from([grant.id.clone(), sibling_grant.id])
    );
    let issues: Vec<_> = application_audit(&apps, "applications.token.issued")
        .into_iter()
        .filter(|event| event["grantId"] == grant.id)
        .collect();
    assert_eq!(issues.len(), 17);
    assert!(
        issues[..16]
            .iter()
            .all(|event| event["endedOldestBrokerToken"] == false)
    );
    assert_eq!(issues[16]["endedOldestBrokerToken"], true);
}

async fn app_access_live_tokens(apps: &Apps, application_id: &str) -> u64 {
    apps.admin_access()
        .await
        .as_array()
        .unwrap()
        .iter()
        .find(|access| access["applicationId"] == application_id)
        .expect("the access appears in the administrative list")["liveTokenCount"]
        .as_u64()
        .unwrap()
}

async fn revoke(apps: &Apps, client_id: &str, token: &str) {
    let (status, headers, body) = apps
        .form(
            REVOKE_PATH,
            None,
            &encoded(&[("client_id", client_id), ("token", token)]),
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    assert_eq!(headers["cache-control"], "no-store");
    assert!(!headers.contains_key("www-authenticate"));
}

#[tokio::test]
async fn changing_the_registered_client_address_or_type_strands_its_refresh_tokens() {
    let apps = installed_apps().await;
    let addressed = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let addressed_grant = issued_grant(&apps, &addressed).await;
    let by_id = sign_in(&apps, EDITOR, None).await;
    let by_id_grant = issued_grant(&apps, &by_id).await;

    const NEW_ADDRESS: &str = "https://assistant.example/oauth/replacement.json";
    const EDITOR_SECRET: &str = "example-editor-client-secret-0123456789";
    let secret_path = temp_path("editor-client-secret");
    std::fs::write(&secret_path, EDITOR_SECRET).unwrap();
    let mut changed = apps.config.clone();
    changed
        .applications
        .get_mut(ASSISTANT)
        .unwrap()
        .client_id_url = Some(NEW_ADDRESS.into());
    let editor = changed.applications.get_mut(EDITOR).unwrap();
    editor.client_type = ApplicationClientType::Confidential;
    editor.client_secret_ref = Some(format!("file:{}", secret_path.display()));
    editor.redirect_uris = Some(vec![REDIRECT.into()]);
    apps.fixture._broker.reload_config(&changed).await;

    for (old_client_id, old_reply) in [(CLIENT_ADDRESS, &addressed), (EDITOR, &by_id)] {
        assert_eq!(
            refresh(&apps, old_client_id, refresh_token(old_reply), &[]).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_client"}))
        );
        assert_eq!(
            apps.invoke(credential(old_reply)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        refresh(&apps, NEW_ADDRESS, refresh_token(&addressed), &[]).await,
        invalid_grant()
    );
    revoke(&apps, NEW_ADDRESS, refresh_token(&addressed)).await;
    let confidential = basic(EDITOR, EDITOR_SECRET);
    let (status, _, body) = apps
        .form(
            TOKEN_PATH,
            Some(&confidential),
            &encoded(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token(&by_id)),
            ]),
        )
        .await;
    assert_eq!((status, body), invalid_grant());
    assert_eq!(issued_grant(&apps, &addressed).await, addressed_grant);
    assert_eq!(issued_grant(&apps, &by_id).await, by_id_grant);
    assert!(reuse_records(&apps).is_empty());
    assert!(application_audit(&apps, "applications.token.revoked").is_empty());
    let replacement = sign_in(&apps, NEW_ADDRESS, None).await;
    let renewed = renew(&apps, NEW_ADDRESS, refresh_token(&replacement)).await;
    assert_eq!(apps.invoke(credential(&renewed)).await, StatusCode::OK);
}

#[tokio::test]
async fn installed_revocation_ends_only_the_owned_grant_or_broker_token() {
    let apps = installed_apps().await;
    let older = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let older_grant = issued_grant(&apps, &older).await;
    let newer = sign_in(&apps, CLIENT_ADDRESS, Some(MCP_RESOURCE)).await;
    let newer_grant = issued_grant(&apps, &newer).await;
    let refresh_older = refresh_token(&older);
    let refresh_newer = refresh_token(&newer);
    let older_current = renew(&apps, CLIENT_ADDRESS, refresh_older).await;
    let editor = sign_in(&apps, EDITOR, None).await;
    let different_address = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let different_grant = issued_grant(&apps, &different_address).await;
    // Model a grant issued to another address under the same application ID.
    // Leave its credential live so an erroneous revoke would be observable.
    assert_eq!(
        store_connection(&apps)
            .await
            .execute(
                "UPDATE application_grants SET client_id = $2 WHERE grant_id = $1",
                &[
                    &different_grant.id,
                    &"https://former.example/oauth/client.json"
                ]
            )
            .await
            .unwrap(),
        1
    );

    for (requester, protected) in [
        (EDITOR, &older),
        (CLIENT_ADDRESS, &editor),
        (CLIENT_ADDRESS, &different_address),
    ] {
        revoke(&apps, requester, refresh_token(protected)).await;
        revoke(&apps, requester, credential(protected)).await;
        assert_eq!(apps.invoke(credential(protected)).await, StatusCode::OK);
    }
    for unknown in [
        "",
        "synthetic-unknown-revocation",
        &changed_token(refresh_newer, 0),
    ] {
        revoke(&apps, CLIENT_ADDRESS, unknown).await;
    }
    assert!(application_audit(&apps, "applications.token.revoked").is_empty());

    revoke(&apps, CLIENT_ADDRESS, credential(&older)).await;
    assert_eq!(
        apps.invoke(credential(&older)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        apps.invoke(credential(&older_current)).await,
        StatusCode::OK
    );
    assert_eq!(live_tokens(&apps, &older_grant.id).await, 1);
    let renewed = renew(&apps, CLIENT_ADDRESS, refresh_token(&older_current)).await;
    assert_eq!(live_tokens(&apps, &older_grant.id).await, 2);

    // Even after the old hash has left retention, the refresh token's handle
    // lets the owning client revoke its grant.
    assert_eq!(
        store_connection(&apps)
            .await
            .execute(
                "DELETE FROM application_grant_retired_tokens
                 WHERE grant_id = $1 AND refresh_token_hash = $2",
                &[&older_grant.id, &token_hash(&apps, refresh_older)]
            )
            .await
            .unwrap(),
        1
    );
    revoke(&apps, CLIENT_ADDRESS, refresh_older).await;
    revoke(&apps, CLIENT_ADDRESS, refresh_older).await;
    assert_eq!(
        apps.invoke(credential(&older_current)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        apps.invoke(credential(&renewed)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(apps.invoke(credential(&newer)).await, StatusCode::OK);
    assert_eq!(
        refresh(&apps, CLIENT_ADDRESS, refresh_token(&renewed), &[]).await,
        invalid_grant()
    );
    revoke(&apps, CLIENT_ADDRESS, refresh_newer).await;
    assert_eq!(
        apps.invoke(credential(&newer)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(apps.invoke(credential(&editor)).await, StatusCode::OK);
    assert_eq!(
        apps.invoke(credential(&different_address)).await,
        StatusCode::OK
    );
    assert_eq!(
        application_grant_ids(&apps, ASSISTANT).await,
        BTreeSet::from([different_grant.id])
    );

    let records = application_audit(&apps, "applications.token.revoked");
    assert_eq!(records.len(), 3);
    assert_eq!(records[0]["revoked"], "access_token");
    for ((grant, ended_count), record) in [(older_grant, 2), (newer_grant, 1)]
        .into_iter()
        .zip(&records[1..])
    {
        assert_eq!(record["revoked"], "refresh_token");
        assert_eq!(record["grantId"], grant.id);
        assert_eq!(record["clientId"], CLIENT_ADDRESS);
        assert_eq!(record["revokedTokens"], ended_count);
    }
}

#[tokio::test]
async fn installed_revocation_identifies_the_client_first_and_does_not_enable_introspection() {
    let apps = installed_apps().await;
    let first = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let token = refresh_token(&first);
    let valid = encoded(&[("client_id", CLIENT_ADDRESS), ("token", token)]);
    let confidential = basic(APP, SECRET);
    let invalid_basic = basic(ASSISTANT, "synthetic-invalid-client-secret");
    for (authorization, form, expected, error, challenge) in [
        (
            None,
            encoded(&[("token", token)]),
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            true,
        ),
        (
            None,
            encoded(&[("client_id", APP), ("token", token)]),
            StatusCode::BAD_REQUEST,
            "invalid_client",
            false,
        ),
        (
            None,
            encoded(&[("client_id", "example-unregistered"), ("token", token)]),
            StatusCode::BAD_REQUEST,
            "invalid_client",
            false,
        ),
        (
            None,
            encoded(&[("client_id", ASSISTANT), ("token", token)]),
            StatusCode::BAD_REQUEST,
            "invalid_client",
            false,
        ),
        (
            None,
            encoded(&[("client_id", CLIENT_ADDRESS)]),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            None,
            format!("{valid}&client_secret="),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            None,
            format!("{valid}&token=synthetic-duplicate"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            None,
            format!("{valid}&unknown=%GG"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            None,
            format!("{valid}&unknown={}", "x".repeat(16 * 1024)),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            Some("Bearer synthetic-invalid"),
            valid.clone(),
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            true,
        ),
        (
            Some(invalid_basic.as_str()),
            valid.clone(),
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            true,
        ),
        (
            Some(confidential.as_str()),
            valid.clone(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
    ] {
        let (status, headers, body) = apps.form(REVOKE_PATH, authorization, &form).await;
        assert_eq!((status, body), (expected, json!({"error": error})));
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(
            headers
                .get("www-authenticate")
                .is_some_and(|value| value.to_str().unwrap().starts_with("Basic ")),
            challenge
        );
    }
    let wrong_type = apps
        .app()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(REVOKE_PATH)
                .extension(ConnectInfo(
                    "127.0.0.1:43201".parse::<SocketAddr>().unwrap(),
                ))
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(valid.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_type.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response_json(wrong_type).await,
        json!({"error": "invalid_request"})
    );

    let (status, headers, body) = apps.form(INTROSPECT_PATH, None, &valid).await;
    assert_eq!(
        (status, body),
        (StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}))
    );
    assert!(
        headers["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic ")
    );
    assert!(application_audit(&apps, "applications.token.revoked").is_empty());
    assert_eq!(apps.invoke(credential(&first)).await, StatusCode::OK);
    let renewed = renew(&apps, CLIENT_ADDRESS, token).await;
    assert_rotated(token, refresh_token(&renewed));
}
