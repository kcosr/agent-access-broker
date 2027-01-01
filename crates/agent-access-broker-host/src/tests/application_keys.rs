use super::*;
use agent_access_core::{
    APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE, APPLICATION_ACCESS_KEY_RESOURCE,
    AccessKeyTypeConfig, ApplicationGrant, ApplicationTokenTarget,
};

async fn key_apps() -> Apps {
    let apps = apps_fixture_with(
        ApplicationConnectLevel::ReadWrite,
        test_limits(),
        |config| {
            config.identity.sources[0].header = "Authorization".into();
            config.access_key_types.insert(
                "inference".into(),
                AccessKeyTypeConfig {
                    display_name: "Model inference".into(),
                    description: None,
                    lifetime_options: vec!["30m".into(), "2h".into()],
                    default_lifetime: "30m".into(),
                    self_service: false,
                },
            );
            config.applications.get_mut(APP).unwrap().access_key_types =
                Some(vec!["inference".into()]);
        },
    )
    .await;
    let store = apps.store();
    store
        .set_account_username("alice", "alice", "admin")
        .await
        .unwrap()
        .unwrap();
    super::super::access_key_resolve::allow_access_key_types(
        &store,
        &apps.fixture.state.current().runtime,
        "alice",
        &["inference"],
    )
    .await;
    apps
}

async fn mint_key(apps: &Apps, refresh: &str, resource: &str) -> (StatusCode, Value) {
    apps.token(&format!(
        "grant_type=refresh_token&refresh_token={refresh}&resource={resource}"
    ))
    .await
}

#[tokio::test]
async fn consent_lists_current_registered_types_without_gating_on_key_standing() {
    let apps = key_apps().await;
    let request = apps.start().await;
    let (status, body) = apps.inspect(&request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["result"]["accessKeyTypes"],
        json!([
            {"id": "inference", "displayName": "Model inference"}
        ])
    );
    let mut config = apps.config.clone();
    let mut packages = config.access_key_types["inference"].clone();
    packages.display_name = "Package downloads".into();
    config.access_key_types.insert("packages".into(), packages);
    config.applications.get_mut(APP).unwrap().access_key_types =
        Some(vec!["packages".into(), "inference".into()]);
    apps.fixture._broker.reload_config(&config).await;
    apps.store()
        .set_account_username_setting(
            "alice",
            &agent_access_core::AccountUsernameSetting::ManualNone,
            "admin",
        )
        .await
        .unwrap()
        .unwrap();
    let (status, body) = apps.inspect(&request).await;
    assert_eq!(status, StatusCode::OK);
    // Consent describes the registration even though this person currently
    // has no username and is not eligible for its packages type.
    assert_eq!(
        body["result"]["accessKeyTypes"],
        json!([
            {"id": "packages", "displayName": "Package downloads"},
            {"id": "inference", "displayName": "Model inference"}
        ])
    );
    assert_eq!(body["result"]["canConnect"], true);
    assert_eq!(apps.decide(&request, "approve").await.0, StatusCode::OK);
}

#[tokio::test]
async fn resource_refresh_returns_only_the_key_fields_and_never_a_broker_credential() {
    let apps = key_apps().await;
    let connected = apps.connect().await;
    let refresh = connected["refresh_token"].as_str().unwrap();
    for resource in [
        APPLICATION_ACCESS_KEY_RESOURCE,
        APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE,
    ] {
        let (status, body) = mint_key(&apps, refresh, resource).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let key = body["access_token"].as_str().unwrap();
        assert!(agent_access_core::is_access_key(key));
        assert_eq!(
            body,
            json!({"access_token": key, "token_type": "Bearer", "expires_in": 7200})
        );
        assert_eq!(apps.invoke(key).await, StatusCode::UNAUTHORIZED);
        let audit = application_audit(&apps, "applications.token.issued");
        assert_eq!(audit.last().unwrap()["origin"], "application");
        assert!(
            audit.last().unwrap()["keyId"]
                .as_str()
                .unwrap()
                .starts_with("ak_")
        );
        let output = serde_json::to_string(&read_audit_records(&apps.fixture.audit_path)).unwrap();
        assert!(!output.contains(key));
        assert!(!output.contains(&format!("sha256:{:x}", Sha256::digest(key.as_bytes()))));
    }
    let (status, body) = apps.refresh(refresh).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["access_token"]
            .as_str()
            .unwrap()
            .starts_with("aab_ai_")
    );
    assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 4);
}

#[tokio::test]
async fn key_mint_moves_confidential_idle_time_and_the_live_key_keeps_the_lapsed_notice() {
    let apps = key_apps().await;
    let connected = apps.connect().await;
    let snapshot = apps.fixture.state.current();
    let runtime = &snapshot.runtime;
    let now = chrono::Utc::now();
    let read = async || runtime.owner_grant_deadlines("alice", now).await.unwrap();
    let yesterday = (now - chrono::Duration::days(1)).to_rfc3339();
    apps.store()
        .pg_client()
        .await
        .execute(
            "UPDATE application_grants SET last_used_at=$1",
            &[&yesterday],
        )
        .await
        .unwrap();
    let before = read().await[0].deadline;
    let (status, key) = mint_key(
        &apps,
        connected["refresh_token"].as_str().unwrap(),
        APPLICATION_ACCESS_KEY_RESOURCE,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(read().await[0].deadline > before);
    assert!(
        runtime
            .owner_key_deadlines("alice", now)
            .await
            .unwrap()
            .is_empty()
    );
    apps.sql(
        "UPDATE application_grants SET last_used_at='2000-01-01T00:00:00Z';
              UPDATE broker_tokens SET expires_at='2000-01-01T00:00:00Z'
              WHERE application_grant_id IS NOT NULL",
    )
    .await;
    let lapsed = read().await;
    assert_eq!(lapsed.len(), 1);
    assert!(lapsed[0].lapsed);
    assert!(lapsed[0].live_until.is_some_and(|at| at > now));
    assert_eq!(
        apps.revoke(key["access_token"].as_str().unwrap()).await,
        StatusCode::OK
    );
    assert!(read().await.is_empty());
}

#[tokio::test]
async fn personal_and_admin_access_counts_sum_live_broker_tokens_and_application_keys() {
    for resource in [
        APPLICATION_ACCESS_KEY_RESOURCE,
        APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE,
    ] {
        let apps = key_apps().await;
        let connected = apps.connect().await;
        let (status, minted) = mint_key(
            &apps,
            connected["refresh_token"].as_str().unwrap(),
            resource,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{minted}");

        for expected in [2, 1, 0] {
            assert_eq!(apps.admin_access().await[0]["liveTokenCount"], expected);
            let (status, personal) = apps
                .bearer(
                    Method::GET,
                    &apps.fixture.management_token,
                    "/v1/applications/access",
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{personal}");
            assert_eq!(personal["result"]["access"][0]["liveTokenCount"], expected);
            let token = match expected {
                2 => minted["access_token"].as_str().unwrap(),
                1 => connected["access_token"].as_str().unwrap(),
                _ => break,
            };
            assert_eq!(apps.revoke(token).await, StatusCode::OK);
        }
    }
}

#[tokio::test]
async fn removing_a_confidential_sign_in_revokes_its_application_key_as_well() {
    let apps = key_apps().await;
    let connected = apps.connect().await;
    let refresh = connected["refresh_token"].as_str().unwrap();
    let (status, minted) = mint_key(&apps, refresh, APPLICATION_ACCESS_KEY_RESOURCE).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    let key = minted["access_token"].as_str().unwrap();
    assert_eq!(introspect(&apps, key).await["active"], true);

    let admin = apps.admin_access().await;
    let access = &admin[0];
    assert_eq!(access["clientType"], "confidential");
    assert_eq!(access["grants"].as_array().unwrap().len(), 1);
    assert_eq!(access["grants"][0]["liveTokenCount"], 2);
    let access_id = access["accessId"].as_str().unwrap();
    let grant_id = access["grants"][0]["grantId"].as_str().unwrap();
    let response = apps
        .fixture
        .browser_request(
            Method::DELETE,
            &format!("/v1/applications/access/{access_id}/grants/{grant_id}"),
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await["result"],
        json!({"removed": true})
    );

    assert_eq!(introspect(&apps, key).await, json!({"active": false}));
    let key_revoked = apps
        .fixture
        .database
        .store()
        .pg_client()
        .await
        .query_one(
            "SELECT revoked_at IS NOT NULL FROM access_keys WHERE application_grant_id = $1",
            &[&grant_id],
        )
        .await
        .unwrap()
        .get::<_, bool>(0);
    assert!(key_revoked);
    assert_eq!(
        apps.invoke(connected["access_token"].as_str().unwrap())
            .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        apps.refresh(refresh).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_grant"}))
    );
}

#[tokio::test]
async fn resource_form_checks_precede_refresh_validity_and_use_fixed_protocol_errors() {
    let apps = key_apps().await;
    let code = apps.approve().await;
    let request = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={REDIRECT}&code_verifier={VERIFIER}"
    );
    for resource in [APPLICATION_ACCESS_KEY_RESOURCE, "", "unknown"] {
        assert_eq!(
            apps.token(&format!("{request}&resource={resource}")).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
        );
    }
    // The invalid form never consumed the code.
    let (status, connected) = apps.exchange(&code).await;
    assert_eq!(status, StatusCode::OK);
    for resource in ["", "unknown"] {
        assert_eq!(
            mint_key(&apps, "unknown", resource).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_target"}))
        );
    }
    let refresh = connected["refresh_token"].as_str().unwrap();
    assert_eq!(apps.token(&format!("grant_type=refresh_token&refresh_token={refresh}&resource={APPLICATION_ACCESS_KEY_RESOURCE}&resource={APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE}")).await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})));
    assert_eq!(
        mint_key(&apps, "unknown", APPLICATION_ACCESS_KEY_RESOURCE).await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}))
    );
    assert_eq!(
        apps.token(&format!(
            "grant_type=refresh_token&resource={APPLICATION_ACCESS_KEY_RESOURCE}"
        ))
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
}

#[tokio::test]
async fn key_mint_standing_and_type_refusals_are_distinct_from_a_disabled_person() {
    let apps = key_apps().await;
    let connected = apps.connect().await;
    let refresh = connected["refresh_token"].as_str().unwrap();
    let store = apps.store();
    let version = store.identity_access("alice").await.unwrap().version;
    store
        .set_identity_access_paused("alice", true, version, "admin")
        .await
        .unwrap();
    assert_eq!(
        mint_key(&apps, refresh, APPLICATION_ACCESS_KEY_RESOURCE).await,
        (StatusCode::BAD_REQUEST, json!({"error": "access_denied"}))
    );
    assert_eq!(apps.refresh(refresh).await.0, StatusCode::OK);
    store.set_principal_enabled("alice", false).await.unwrap();
    assert_eq!(
        mint_key(&apps, refresh, APPLICATION_ACCESS_KEY_RESOURCE).await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}))
    );
    store.set_principal_enabled("alice", true).await.unwrap();
    let version = store.identity_access("alice").await.unwrap().version;
    store
        .set_identity_access_paused("alice", false, version, "admin")
        .await
        .unwrap();
    super::super::access_key_resolve::allow_access_key_types(
        &store,
        &apps.fixture.state.current().runtime,
        "alice",
        &[],
    )
    .await;
    assert_eq!(
        mint_key(&apps, refresh, APPLICATION_ACCESS_KEY_RESOURCE).await,
        (StatusCode::BAD_REQUEST, json!({"error": "access_denied"}))
    );

    let no_types = apps_fixture(ApplicationConnectLevel::ReadWrite).await;
    let connected = no_types.connect().await;
    assert_eq!(
        mint_key(
            &no_types,
            connected["refresh_token"].as_str().unwrap(),
            APPLICATION_ACCESS_KEY_RESOURCE
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_target"}))
    );
}

#[tokio::test]
async fn every_username_and_group_standing_refusal_leaves_the_connection_usable() {
    for standing in ["no_username", "awaiting_confirmation", "reserved", "groups"] {
        let apps = key_apps().await;
        let connected = apps.connect().await;
        let refresh = connected["refresh_token"].as_str().unwrap();
        let store = apps.store();
        match standing {
            "no_username" => {
                store
                    .set_account_username_setting(
                        "alice",
                        &agent_access_core::AccountUsernameSetting::ManualNone,
                        "admin",
                    )
                    .await
                    .unwrap()
                    .unwrap();
            }
            "awaiting_confirmation" | "reserved" => {
                let mut config = apps.config.clone();
                if standing == "awaiting_confirmation" {
                    config.usernames.existing_usernames = vec!["alice".into()];
                } else {
                    config.usernames.reserved_names = vec!["alice".into()];
                }
                apps.fixture._broker.reload_config(&config).await;
            }
            "groups" => {
                let contexts =
                    agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap();
                for index in 0..257 {
                    let group_id = format!("group-{index}");
                    store
                        .create_group(
                            agent_access_core::GroupWriteRequest {
                                group_id: group_id.clone(),
                                display_name: None,
                                description: None,
                                auto_enroll_new_microsoft_users: false,
                                agent_token_issuance: Default::default(),
                                created_by: "admin".into(),
                            },
                            &contexts,
                        )
                        .await
                        .unwrap();
                    store.add_group("alice", &group_id, "admin").await.unwrap();
                }
            }
            _ => unreachable!(),
        }
        let db = apps.fixture.database.store().pg_client().await;
        for resource in [
            APPLICATION_ACCESS_KEY_RESOURCE,
            APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE,
        ] {
            assert_eq!(
                mint_key(&apps, refresh, resource).await,
                (StatusCode::BAD_REQUEST, json!({"error": "access_denied"})),
                "{standing}"
            );
            let count: i64 = db
                .query_one("SELECT count(*) FROM access_keys", &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(count, 0, "{standing}");
        }
        // Neither refusal consumes the refresh grant or ends its connection.
        assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 1);
        assert_eq!(apps.admin_access().await[0]["connected"], true);
        let (status, body) = apps.refresh(refresh).await;
        assert_eq!(status, StatusCode::OK, "{standing}: {body}");
        assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 2);
        if standing == "groups" {
            store.remove_group("alice", "group-256").await.unwrap();
            assert_eq!(
                mint_key(&apps, refresh, APPLICATION_ACCESS_KEY_RESOURCE)
                    .await
                    .0,
                StatusCode::OK
            );
        }
    }
}

#[tokio::test]
async fn a_failed_key_mint_audit_returns_one_committed_key_without_retry() {
    let apps = key_apps().await;
    let connected = apps.connect().await;
    let refresh = connected["refresh_token"].as_str().unwrap();
    let db = apps.fixture.database.store().pg_client().await;
    let key_ids = async || {
        db.query("SELECT key_id FROM access_keys ORDER BY key_id", &[])
            .await
            .unwrap()
            .iter()
            .map(|row| row.get::<_, String>(0))
            .collect::<Vec<_>>()
    };
    assert!(key_ids().await.is_empty());
    let before = application_audit(&apps, "applications.token.issued");
    assert_eq!(before.len(), 1);
    let audit = rusqlite::Connection::open(&apps.fixture.audit_path).unwrap();
    audit
        .execute_batch(
            "CREATE TRIGGER fail_application_key_audit BEFORE INSERT ON audit_events
             WHEN NEW.action = 'applications.token.issued'
             BEGIN SELECT RAISE(ABORT, 'private-application-key-audit-failure'); END;",
        )
        .unwrap();
    let (status, body) =
        mint_key(&apps, refresh, APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE).await;
    assert_eq!(status, StatusCode::OK);
    let key = body["access_token"].as_str().unwrap();
    assert!(agent_access_core::is_access_key(key));
    assert!(
        !body
            .to_string()
            .contains("private-application-key-audit-failure")
    );
    let committed = key_ids().await;
    assert_eq!(committed.len(), 1);
    assert!(
        apps.fixture
            .state
            .current()
            .runtime
            .resolve_access_key(key)
            .await
            .unwrap()
            .is_active()
    );
    assert_eq!(
        application_audit(&apps, "applications.token.issued"),
        before
    );
    assert!(!read_audit_text(&apps.fixture.audit_path).contains(key));
    audit
        .execute_batch("DROP TRIGGER fail_application_key_audit")
        .unwrap();
    // Only a new explicit mint creates another key.
    let (status, body) =
        mint_key(&apps, refresh, APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(agent_access_core::is_access_key(
        body["access_token"].as_str().unwrap()
    ));
    let current = key_ids().await;
    assert_eq!(current.len(), 2);
    assert!(current.contains(&committed[0]));
    assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 3);
    let issued = application_audit(&apps, "applications.token.issued");
    let key_events: Vec<_> = issued
        .iter()
        .filter(|event| event["origin"] == "application")
        .collect();
    assert_eq!(key_events.len(), 1);
    assert_ne!(key_events[0]["keyId"], committed[0]);
}

#[tokio::test]
async fn full_key_cap_is_429_token_limit_and_broker_refresh_still_works() {
    let apps = key_apps().await;
    let connected = apps.connect().await;
    let refresh = connected["refresh_token"].as_str().unwrap();
    let snapshot = apps.fixture.state.current();
    let store = apps.store();
    let registration = snapshot.runtime.applications().registration(APP);
    for _ in 0..256 {
        store
            .mint_application_token(
                snapshot.runtime.broker_token_hasher().unwrap(),
                APP,
                registration.as_ref(),
                snapshot.runtime.access_key_types(),
                ApplicationGrant::RefreshToken {
                    refresh_token: refresh,
                    target: ApplicationTokenTarget::AccessKey {
                        broker_tools: false,
                    },
                },
            )
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(
        mint_key(&apps, refresh, APPLICATION_ACCESS_KEY_RESOURCE).await,
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "token_limit"})
        )
    );
    assert_eq!(apps.refresh(refresh).await.0, StatusCode::OK);
}

#[tokio::test]
async fn registration_type_validation_rejects_reload_without_changing_live_keys() {
    let apps = key_apps().await;
    let connected = apps.connect().await;
    let (_, minted) = mint_key(
        &apps,
        connected["refresh_token"].as_str().unwrap(),
        APPLICATION_ACCESS_KEY_RESOURCE,
    )
    .await;
    let key = minted["access_token"].as_str().unwrap();
    let mut valid = apps.config.clone();
    let template = valid.access_key_types["inference"].clone();
    for index in 1..=16 {
        valid
            .access_key_types
            .insert(format!("type-{index}"), template.clone());
    }
    valid
        .applications
        .get_mut(APP)
        .unwrap()
        .access_key_types
        .as_mut()
        .unwrap()
        .extend((1..16).map(|index| format!("type-{index}")));
    apps.fixture._broker.reload_config(&valid).await;
    let generation = apps.fixture.state.current().generation;
    for invalid in [
        {
            let mut config = valid.clone();
            config
                .applications
                .get_mut(APP)
                .unwrap()
                .access_key_types
                .as_mut()
                .unwrap()
                .push("type-16".into());
            config
        },
        {
            let mut config = valid.clone();
            config.applications.get_mut(APP).unwrap().access_key_types =
                Some(vec!["inference".into(), "inference".into()]);
            config
        },
        {
            let mut config = valid.clone();
            config.applications.get_mut(APP).unwrap().access_key_types =
                Some(vec!["unknown".into()]);
            config
        },
        {
            let mut config = valid.clone();
            let app = config.applications.remove(APP).unwrap();
            config.applications.insert("aab_reserved".into(), app);
            config
        },
    ] {
        stage_config(&apps, &invalid);
        let outcome = apps.fixture._broker.running().reload().await.unwrap();
        assert!(!outcome.is_success(), "{outcome:?}");
        let snapshot = apps.fixture.state.current();
        assert_eq!(snapshot.generation, generation);
        assert_eq!(
            snapshot
                .runtime
                .applications()
                .registration(APP)
                .unwrap()
                .terms
                .unwrap()
                .access_key_types
                .len(),
            16
        );
        assert!(
            snapshot
                .runtime
                .resolve_access_key(key)
                .await
                .unwrap()
                .is_active()
        );
    }
}

#[tokio::test]
async fn keys_can_only_follow_a_registration_after_reconciliation() {
    for fail in [false, true] {
        for remove in [false, true] {
            let apps = key_apps().await;
            let connected = apps.connect().await;
            let (_, minted) = mint_key(
                &apps,
                connected["refresh_token"].as_str().unwrap(),
                APPLICATION_ACCESS_KEY_RESOURCE,
            )
            .await;
            let key = minted["access_token"].as_str().unwrap();
            let mut config = apps.config.clone();
            if remove {
                config.applications.clear();
            } else {
                config.applications.get_mut(APP).unwrap().connect = ApplicationConnectLevel::None;
            }
            let generation = apps.fixture.state.current().generation;
            stage_config(&apps, &config);
            if fail {
                let barrier = hold_reconciliation(&apps);
                let writer = apps.fixture.database.store().pg_client().await;
                let (outcome, ()) = tokio::join!(apps.fixture._broker.running().reload(), async {
                    barrier.reached.notified().await;
                    writer
                        .batch_execute("BEGIN; SELECT pg_advisory_xact_lock(1094795856, 1)")
                        .await
                        .unwrap();
                    barrier.release();
                });
                writer.batch_execute("ROLLBACK").await.unwrap();
                let outcome = outcome.unwrap();
                assert!(!outcome.is_success(), "{outcome:?}");
                assert_eq!(outcome.reason_code(), Some("config_admission_failed"));
                assert!(
                    outcome
                        .message()
                        .unwrap()
                        .contains("deployment reconciliation pending")
                );
                let snapshot = apps.fixture.state.current();
                assert_eq!(snapshot.generation, generation);
                assert!(apps.fixture.database.store().term().admit().is_err());
                assert!(snapshot.runtime.resolve_access_key(key).await.is_err());
                assert!(!format!("{outcome:?}").contains(key));
                let audit = application_audit(&apps, "applications.tokens.reconciled");
                assert_eq!(audit.last().unwrap()["reason"], "reconciliation_failed");
                // The new approval requires fresh activation. The failed transaction
                // neither published the new registration nor partially revoked keys.
                let revoked: i64 = writer
                    .query_one(
                        "SELECT count(*) FROM access_keys WHERE revoked_at IS NOT NULL",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(revoked, 0);
                continue;
            }
            let outcome = apps.fixture._broker.running().reload().await.unwrap();
            assert!(outcome.is_success(), "{outcome:?}");
            assert_eq!(
                outcome.result()["applicationTokens"]["applications"][0]["revokedTokens"],
                2
            );
            let audit = application_audit(&apps, "applications.tokens.reconciled");
            assert_eq!(audit.last().unwrap()["revokedTokens"], 2);
            assert!(
                !apps
                    .fixture
                    .state
                    .current()
                    .runtime
                    .resolve_access_key(key)
                    .await
                    .unwrap()
                    .is_active()
            );
        }
    }
}

async fn introspect(apps: &Apps, token: &str) -> Value {
    let (status, headers, body) = apps
        .form(
            "/v1/applications/introspect",
            Some(&basic(APP, SECRET)),
            &format!("token={token}&token_type_hint=ignored"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["cache-control"], "no-store");
    assert!(serde_json::to_vec(&body).unwrap().len() <= 1024);
    body
}

#[tokio::test]
async fn introspection_reports_only_current_client_owned_status_and_writes_no_usage_or_audit() {
    let apps = key_apps().await;
    let connected = apps.connect().await;
    let refresh = connected["refresh_token"].as_str().unwrap();
    let (_, minted) = mint_key(&apps, refresh, APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE).await;
    let key = minted["access_token"].as_str().unwrap();
    let broker = connected["access_token"].as_str().unwrap();
    let count_audits = || read_audit_records(&apps.fixture.audit_path).len();
    let before = count_audits();
    let access = apps.store().list_application_access("alice").await.unwrap();
    for (token, token_use) in [(key, "access_key"), (broker, "broker")] {
        let body = introspect(&apps, token).await;
        assert_eq!(body.as_object().unwrap().len(), 3);
        assert_eq!(body["active"], true);
        assert_eq!(body["token_use"], token_use);
        assert!(body["exp"].as_i64().unwrap() > chrono::Utc::now().timestamp());
    }
    for token in ["unknown", refresh, &apps.fixture.management_token] {
        assert_eq!(introspect(&apps, token).await, json!({"active": false}));
    }
    assert_eq!(
        apps.store().list_application_access("alice").await.unwrap(),
        access
    );
    let used: i64 = apps
        .fixture
        .database
        .store()
        .pg_client()
        .await
        .query_one(
            "SELECT count(*) FROM access_keys WHERE last_used_at IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(used, 0);
    assert_eq!(count_audits(), before);
    let version = apps.store().identity_access("alice").await.unwrap().version;
    apps.store()
        .set_identity_access_paused("alice", true, version, "admin")
        .await
        .unwrap();
    assert_eq!(introspect(&apps, key).await, json!({"active": false}));
    assert_eq!(introspect(&apps, broker).await["active"], true);
    let version = apps.store().identity_access("alice").await.unwrap().version;
    apps.store()
        .set_identity_access_paused("alice", false, version, "admin")
        .await
        .unwrap();
    assert_eq!(introspect(&apps, key).await["active"], true);
    for _ in 0..2 {
        assert_eq!(apps.revoke(key).await, StatusCode::OK);
    }
    assert_eq!(introspect(&apps, key).await, json!({"active": false}));
    assert_eq!(introspect(&apps, broker).await["active"], true);
    let revocations = application_audit(&apps, "applications.token.revoked");
    assert_eq!(revocations.len(), 1, "{revocations:?}");
    assert_eq!(revocations[0]["revoked"], "access_key");
}

#[tokio::test]
async fn introspection_requires_confidential_client_authentication_and_a_single_form_token() {
    let apps = key_apps().await;
    for auth in [None, Some(basic(APP, "")), Some(basic("unknown", SECRET))] {
        let (status, headers, body) = apps
            .form(
                "/v1/applications/introspect",
                auth.as_deref(),
                "token=unknown",
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({"error": "invalid_client"}));
        assert!(
            headers["www-authenticate"]
                .to_str()
                .unwrap()
                .starts_with("Basic")
        );
        assert_eq!(headers["cache-control"], "no-store");
    }
    for form in [
        "",
        "token=",
        "token=one&token=two",
        "token=unknown&client_id=example-runner",
        "token=unknown&client_secret=value",
    ] {
        let (status, headers, body) = apps
            .form(
                "/v1/applications/introspect",
                Some(&basic(APP, SECRET)),
                form,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, json!({"error": "invalid_request"}));
        assert_eq!(headers["cache-control"], "no-store");
    }
    let response = apps
        .app()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/applications/introspect")
                .extension(ConnectInfo(
                    "127.0.0.1:43201".parse::<SocketAddr>().unwrap(),
                ))
                .header("Authorization", basic(APP, SECRET))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"token":"unknown"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response_json(response).await,
        json!({"error": "invalid_request"})
    );
    let refusals = application_audit(&apps, "applications.token.refused");
    assert_eq!(refusals.len(), 9);
    assert!(
        refusals
            .iter()
            .all(|record| record["endpoint"] == "applications.introspect")
    );
}

#[tokio::test]
async fn introspection_returns_unavailable_when_the_store_cannot_read_the_token() {
    let apps = key_apps().await;
    let connected = apps.connect().await;
    // A malformed persisted scope makes the ordinary stored-token reader fail.
    let db = apps.fixture.database.store().pg_client().await;
    db.execute(
        "UPDATE broker_tokens SET scopes_json = 'invalid' WHERE application_access_id IS NOT NULL",
        &[],
    )
    .await
    .unwrap();
    let (status, headers, body) = apps
        .form(
            "/v1/applications/introspect",
            Some(&basic(APP, SECRET)),
            &format!("token={}", connected["access_token"].as_str().unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(body, json!({"error": "temporarily_unavailable"}));
}
