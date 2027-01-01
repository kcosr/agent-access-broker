//! Registration precedence, reconciliation and limits of the shared access.
use super::super::lapse::{age_grant, expire_broker_token};
use super::*;

fn table_document(config: &BrokerConfig, table: Option<&str>) -> String {
    let mut root: toml::Table = toml::from_str(&ConfigDoc::from_config(config).render()).unwrap();
    root.remove("unlisted_applications");
    if let Some(table) = table {
        root.insert(
            "unlisted_applications".into(),
            toml::Value::Table(toml::from_str(table).unwrap()),
        );
    }
    toml::to_string(&root).unwrap()
}

async fn reload_document(apps: &Apps, document: &str) -> crate::test_support::ReloadOutcome {
    let running = apps.fixture._broker.running();
    running.rewrite_config(document).unwrap();
    running.reload().await.unwrap()
}

fn shared_access(listing: &Value) -> &Value {
    listing
        .as_array()
        .unwrap()
        .iter()
        .find(|access| access["applicationId"] == UNLISTED_APPLICATION_ID)
        .expect("the shared access must be listed")
}

#[tokio::test]
async fn unlisted_disabled_and_absent_have_the_same_protocol_discovery_and_unknown_audit() {
    let apps = installed_apps_with(|config| config.applications.clear()).await;
    for (disabled_case, table) in [None, Some("enabled = false")].into_iter().enumerate() {
        let document = table_document(&apps.config, table);
        let outcome = reload_document(&apps, &document).await;
        assert!(outcome.is_success(), "{outcome:?}");
        assert_discovery(&apps, false).await;
        let address = refused_authorization(&apps, UNREGISTERED_ADDRESS, PORT_RETURN).await;
        assert!(address.contains(&format!("<code>{UNREGISTERED_ADDRESS}</code>")));
        assert!(!address.contains("href="));
        let typed = refused_authorization(&apps, TYPED, PORT_RETURN).await;
        assert!(!typed.contains(TYPED));
        let malformed = "https://MALFORMED.example/oauth/client.json";
        assert!(
            !refused_authorization(&apps, malformed, PORT_RETURN)
                .await
                .contains(malformed)
        );
        for id in [UNREGISTERED_ADDRESS, TYPED, malformed] {
            assert_eq!(
                exchange(&apps, id, "synthetic-unspent-code", VERIFIER, &[]).await,
                invalid_client()
            );
            assert_eq!(
                revoke(&apps, id, "synthetic-revoke-token").await,
                invalid_client()
            );
        }
        let audits = application_audit(&apps, "applications.authorize.refused");
        assert_eq!(audits.len(), (disabled_case + 1) * 3);
        assert!(
            audits
                .iter()
                .all(|event| event["reason"] == "client_unknown")
        );
        let addresses: Vec<_> = audits
            .iter()
            .filter_map(|event| event.get("clientId"))
            .collect();
        assert_eq!(
            addresses,
            vec![&json!(UNREGISTERED_ADDRESS); disabled_case + 1]
        );
        let records = read_audit_text(&apps.fixture.audit_path);
        assert!(!records.contains(TYPED));
        assert!(!records.contains(malformed));
    }
}

#[tokio::test]
async fn credential_prefixes_are_never_unlisted_or_recorded() {
    let apps = installed_apps_with(|config| config.applications.clear()).await;
    for enabled in [false, true] {
        let mut candidate = apps.config.clone();
        if enabled {
            enable_unlisted(&mut candidate);
        }
        apps.fixture._broker.reload_config(&candidate).await;
        let markers = [
            format!("aac_{}", URL_SAFE_NO_PAD.encode([17_u8; 32])),
            format!("aar_{}", URL_SAFE_NO_PAD.encode([18_u8; 32])),
            format!("aab_ai_{}", URL_SAFE_NO_PAD.encode([19_u8; 32])),
        ];
        for marker in &markers {
            let page = refused_authorization(&apps, marker, PORT_RETURN).await;
            assert!(!page.contains(marker.as_str()));
            assert_eq!(
                exchange(&apps, marker, "synthetic-unspent-code", VERIFIER, &[]).await,
                invalid_client()
            );
            assert_eq!(
                revoke(&apps, marker, "synthetic-revoke-token").await,
                invalid_client()
            );
        }
        for event in application_audit(&apps, "applications.authorize.refused") {
            assert_eq!(event["reason"], "client_unknown");
            assert!(event.get("clientId").is_none());
        }
        let records = read_audit_text(&apps.fixture.audit_path);
        assert!(
            markers
                .iter()
                .all(|marker| !records.contains(marker.as_str()))
        );
        let count: i64 = store_connection(&apps)
            .await
            .query_one("SELECT COUNT(*) FROM application_grants", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 0);
    }
}

#[tokio::test]
async fn unlisted_table_validation_checks_startup_and_candidate_reload() {
    let apps = unlisted_only().await;
    let generation = apps.fixture.state.current().generation;
    let known = "enabled = true\nconnect = 'read_only'\nallowed_execution_contexts = ['default']";
    for (table, field) in [
        (
            "enabled = true\nallowed_execution_contexts = ['default']".into(),
            "connect",
        ),
        (
            "enabled = true\nconnect = 'read_only'".into(),
            "allowed_execution_contexts",
        ),
        ("enabled = false\nconnect = 'none'".into(), "connect"),
        (format!("{known}\nextra_option = true"), "extra_option"),
    ] {
        let document = table_document(&apps.config, Some(&table));
        let outcome = reload_document(&apps, &document).await;
        assert!(!outcome.is_success(), "{outcome:?}");
        assert!(outcome.message().unwrap().contains(field), "{outcome:?}");
        assert_eq!(apps.fixture.state.current().generation, generation);

        let mut candidate = apps.config.clone();
        candidate.limits = test_limits();
        candidate.audit = None;
        let document = table_document(&candidate, Some(&table));
        let startup = TestBroker::try_start_with(
            TestBroker::config_builder(&candidate).config_document(document),
        )
        .await;
        let error = match startup {
            Ok(broker) => {
                broker.stop().await;
                panic!("startup accepted invalid unlisted {field}");
            }
            Err(error) => error,
        };
        let error = error
            .chain()
            .find_map(|error| error.downcast_ref::<ConfigError>())
            .expect("typed configuration failure");
        assert!(
            error.errors().iter().any(|error| error.contains(field))
                || error.to_string().contains(field),
            "{error:?}"
        );
    }
    assert_discovery(&apps, true).await;

    // Use a real Broker without managed identity, store, or browser sign-in.
    let mut anonymous = fake_config("");
    let provider_token = temp_path("disabled-unlisted-provider-token");
    std::fs::write(&provider_token, "synthetic-skip-unlisted-prerequisites").unwrap();
    anonymous
        .credentials
        .service
        .get_mut("fake")
        .unwrap()
        .token_ref = Some(format!("file:{}", provider_token.display()));
    let broker = TestBroker::start_with(
        TestBroker::config_builder(&anonymous)
            .config_document(table_document(&anonymous, Some("enabled = false"))),
    )
    .await;
    let outcome = broker.running().reload().await.unwrap();
    assert!(outcome.is_success(), "{outcome:?}");
    broker.stop().await;
}

#[tokio::test]
async fn confidential_registration_named_unlisted_keeps_its_registration() {
    let apps = unlisted_apps_with(|config| {
        let confidential = config.applications.remove(APP).unwrap();
        config.applications.insert("unlisted".into(), confidential);
    })
    .await;
    let pending = start(&apps, "unlisted", REDIRECT, &[("state", "client-state-1")]).await;
    let (status, pending_info) = apps.inspect(&pending).await;
    assert_eq!(status, StatusCode::OK, "{pending_info}");
    assert_eq!(pending_info["result"]["applicationId"], "unlisted");
    assert_eq!(pending_info["result"]["applicationName"], "Example Runner");
    let (status, approved) = apps.decide(&pending, "approve").await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    let return_values = query_parameters(&decision_redirect(&approved));
    assert_eq!(return_values["state"], "client-state-1");
    assert_eq!(return_values["iss"], ISSUER);
    let code = &return_values["code"];
    assert_eq!(
        exchange(
            &apps,
            "unlisted",
            code,
            VERIFIER,
            &[("redirect_uri", REDIRECT)]
        )
        .await,
        invalid_client()
    );
    let (status, _, issued) = apps
        .form(
            TOKEN_PATH,
            Some(&basic("unlisted", SECRET)),
            &encoded(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("code_verifier", VERIFIER),
                ("redirect_uri", REDIRECT),
            ]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let grant = issued_grant(&apps, &issued).await;
    assert!(!grant.rotates);
    assert!(grant.client_id.is_none());
    assert!(
        application_grant_ids(&apps, UNLISTED_APPLICATION_ID)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn unlisted_off_keeps_grants_and_last_use_through_purge_until_a_new_ttl_applies() {
    for table in [None, Some("enabled = false\nrefresh_idle_ttl = '1h'")] {
        let apps = unlisted_apps_with(|config| {
            config.unlisted_applications.refresh_idle_ttl = Some("1h".into());
            config
                .applications
                .get_mut(EDITOR)
                .unwrap()
                .refresh_idle_ttl = "1h".into();
        })
        .await;
        let restored = sign_in(&apps, TYPED, None).await;
        let lapses = sign_in(&apps, OTHER_TYPED, None).await;
        let control = sign_in(&apps, EDITOR, None).await;
        let pending = start(&apps, TYPED, PORT_RETURN, &[]).await;
        let code = approve(&apps, TYPED, PORT_RETURN, &[]).await;
        let short = apps.config.clone();

        apps.fixture._broker.reload_config(&short).await;
        assert!(application_audit(&apps, "applications.tokens.reconciled").is_empty());
        for minted in [&restored, &lapses] {
            assert_eq!(apps.invoke(credential(minted)).await, StatusCode::OK);
        }

        let outcome = reload_document(&apps, &table_document(&short, table)).await;
        assert!(outcome.is_success(), "{outcome:?}");
        assert_stale_pending(&apps, &pending).await;
        assert_eq!(
            exchange(&apps, TYPED, &code, VERIFIER, &[]).await,
            invalid_client()
        );
        for (id, minted) in [(TYPED, &restored), (OTHER_TYPED, &lapses)] {
            assert_eq!(
                refresh(&apps, id, refresh_token(minted), &[]).await,
                invalid_client()
            );
            assert_eq!(
                apps.invoke(credential(minted)).await,
                StatusCode::UNAUTHORIZED
            );
            age_grant(&apps, &issued_grant(&apps, minted).await.id).await;
        }
        let preserved = issued_grant(&apps, &restored).await;
        let expired_on_restore = issued_grant(&apps, &lapses).await;
        let control_grant = issued_grant(&apps, &control).await;
        age_grant(&apps, &control_grant.id).await;
        expire_broker_token(&apps, &control, 1).await;
        sign_in(&apps, EDITOR, None).await;
        assert!(
            !application_grant_ids(&apps, EDITOR)
                .await
                .contains(&control_grant.id)
        );

        for entries in [personal_access(&apps).await, apps.admin_access().await] {
            let access = shared_access(&entries);
            assert_eq!(access["applicationName"], UNLISTED_NAME);
            assert_eq!(access["clientType"], "public");
            assert_eq!(access["connect"], "none");
            assert_eq!(access["applicationAvailable"], true);
            assert_listed_grant(&apps, access, &preserved, false, 0);
            assert_listed_grant(&apps, access, &expired_on_restore, false, 0);
        }
        assert_eq!(issued_grant(&apps, &restored).await, preserved);
        assert_eq!(issued_grant(&apps, &lapses).await, expired_on_restore);
        assert_eq!(
            application_audit(&apps, "applications.tokens.reconciled"),
            vec![json!({
                "applicationId": UNLISTED_APPLICATION_ID, "trigger": "reload", "reason": "connecting_disabled", "revokedTokens": 2,
            })]
        );

        let mut long = short.clone();
        long.unlisted_applications.refresh_idle_ttl = Some("7d".into());
        apps.fixture._broker.reload_config(&long).await;
        let working = renew(&apps, TYPED, refresh_token(&restored)).await;
        assert_eq!(issued_grant(&apps, &working).await.id, preserved.id);
        assert_eq!(apps.invoke(credential(&working)).await, StatusCode::OK);
        assert_eq!(
            apps.invoke(credential(&restored)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(issued_grant(&apps, &lapses).await, expired_on_restore);

        let outcome = reload_document(&apps, &table_document(&short, table)).await;
        assert!(outcome.is_success(), "{outcome:?}");
        sign_in(&apps, EDITOR, None).await;
        assert_eq!(issued_grant(&apps, &lapses).await, expired_on_restore);
        apps.fixture._broker.reload_config(&short).await;
        assert_eq!(
            refresh(&apps, OTHER_TYPED, refresh_token(&lapses), &[]).await,
            invalid_grant()
        );
        let access = personal_access(&apps).await;
        assert!(
            !shared_access(&access)["grants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|grant| grant["grantId"] == expired_on_restore.id)
        );
        assert!(
            application_grant_ids(&apps, UNLISTED_APPLICATION_ID)
                .await
                .contains(&expired_on_restore.id)
        );
        sign_in(&apps, EDITOR, None).await;
        assert!(
            !application_grant_ids(&apps, UNLISTED_APPLICATION_ID)
                .await
                .contains(&expired_on_restore.id)
        );
    }
}

#[tokio::test]
async fn claiming_an_unlisted_client_id_strands_only_its_own_approvals_and_grants() {
    const CONFIDENTIAL: &str = "example-now-confidential";
    const PUBLIC_ALIAS: &str = "example-now-alias";
    const PUBLIC_TYPED: &str = "example-now-typed";
    const PUBLIC_ADDRESS: &str = "https://listed-later.example/oauth/client.json";
    let apps = unlisted_apps_with(|config| {
        config.applications.remove(EDITOR);
        config.applications.remove(ASSISTANT);
    })
    .await;
    let survivor = sign_in(&apps, TYPED, None).await;
    let mut claimed = Vec::new();
    for (id, still_installed) in [
        (CONFIDENTIAL, false),
        (PUBLIC_ALIAS, false),
        (PUBLIC_TYPED, true),
        (PUBLIC_ADDRESS, true),
    ] {
        let minted = sign_in(&apps, id, None).await;
        let pending = start(&apps, id, PORT_RETURN, &[]).await;
        let code = approve(&apps, id, PORT_RETURN, &[]).await;
        claimed.push((id, still_installed, minted, pending, code));
    }
    let grants = application_grant_ids(&apps, UNLISTED_APPLICATION_ID).await;
    let mut config = apps.config.clone();
    let confidential = config.applications.remove(APP).unwrap();
    config
        .applications
        .insert(CONFIDENTIAL.into(), confidential);
    config.applications.insert(
        PUBLIC_ALIAS.into(),
        installed_application(Some(CLIENT_ADDRESS)),
    );
    config
        .applications
        .insert(PUBLIC_TYPED.into(), installed_application(None));
    config.applications.insert(
        "example-now-addressed".into(),
        installed_application(Some(PUBLIC_ADDRESS)),
    );
    apps.fixture._broker.reload_config(&config).await;

    for (id, still_installed, minted, pending, code) in claimed {
        assert_stale_pending(&apps, &pending).await;
        let error = if still_installed {
            invalid_grant()
        } else {
            invalid_client()
        };
        assert_eq!(exchange(&apps, id, &code, VERIFIER, &[]).await, error);
        assert_eq!(refresh(&apps, id, refresh_token(&minted), &[]).await, error);
        assert_eq!(
            apps.invoke(credential(&minted)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        application_grant_ids(&apps, UNLISTED_APPLICATION_ID).await,
        grants
    );
    assert_eq!(apps.invoke(credential(&survivor)).await, StatusCode::OK);
    let renewed = renew(&apps, TYPED, refresh_token(&survivor)).await;
    assert_eq!(
        issued_grant(&apps, &renewed).await.id,
        issued_grant(&apps, &survivor).await.id
    );
    assert_eq!(
        application_audit(&apps, "applications.tokens.reconciled"),
        vec![json!({
            "applicationId": UNLISTED_APPLICATION_ID, "trigger": "reload", "reason": "client_changed", "revokedTokens": 4,
        })]
    );
}

#[tokio::test]
async fn unlisted_limits_and_person_settings_apply_to_every_client_id() {
    let apps = unlisted_apps_with(|config| {
        config.applications.clear();
        config.execution_context = Some(agent_access_core::ExecutionContextConfig {
            allowed_values: vec!["default".into(), "other".into()],
            default_context: Some("default".into()),
        });
        for grant in &mut config.policy.grants {
            grant.execution_contexts = Some(vec!["default".into(), "other".into()]);
        }
        config.unlisted_applications.allowed_services = Some(vec!["fake".into()]);
        config.unlisted_applications.access_token_ttl = Some("15m".into());
        config.unlisted_applications.refresh_idle_ttl = Some("2h".into());
    })
    .await;
    let left = sign_in(&apps, TYPED, None).await;
    let right = sign_in(&apps, OTHER_TYPED, None).await;
    let stale = sign_in(&apps, TYPED, None).await;
    age_grant(&apps, &issued_grant(&apps, &stale).await.id).await;
    assert_eq!(
        refresh(&apps, TYPED, refresh_token(&stale), &[]).await,
        invalid_grant()
    );
    assert_eq!(apps.invoke(credential(&stale)).await, StatusCode::OK);

    for minted in [&left, &right] {
        assert_eq!(minted["expires_in"], 900);
        assert_eq!(minted["read_only"], false);
        let stored: String = store_connection(&apps)
            .await
            .query_one(
                "SELECT scopes_json FROM broker_tokens WHERE token_hash = $1",
                &[&token_hash(&apps, credential(minted))],
            )
            .await
            .unwrap()
            .get(0);
        let scopes: Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(scopes["allowedServices"], json!(["fake"]));
        assert_eq!(scopes["allowedExecutionContexts"], json!(["default"]));
    }
    let access_id = issued_grant(&apps, &left).await.access_id;
    let route = format!("/v1/admin/principals/alice/application-access/{access_id}");
    let (status, body) = apps
        .bearer(
            Method::PATCH,
            &apps.fixture.admin_token,
            &route,
            Some(r#"{"readOnly":true,"expectedVersion":1}"#),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut read_only = Vec::new();
    for (id, minted) in [(TYPED, &left), (OTHER_TYPED, &right)] {
        assert_eq!(
            apps.invoke(credential(minted)).await,
            StatusCode::UNAUTHORIZED
        );
        let next = renew(&apps, id, refresh_token(minted)).await;
        assert_eq!(next["read_only"], true);
        read_only.push((id, next));
    }
    let (status, body) = apps
        .bearer(
            Method::PATCH,
            &apps.fixture.admin_token,
            &route,
            Some(r#"{"enabled":false,"expectedVersion":2}"#),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (id, minted) in read_only {
        assert_eq!(
            apps.invoke(credential(&minted)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            refresh(&apps, id, refresh_token(&minted), &[]).await,
            invalid_grant()
        );
        let pending = start(&apps, id, PORT_RETURN, &[]).await;
        let (status, consent) = apps.inspect(&pending).await;
        assert_eq!(status, StatusCode::OK, "{consent}");
        assert_eq!(consent["result"]["canConnect"], false);
        assert_eq!(consent["result"]["denialReason"], "access_disabled");
        let (status, denied) = apps.decide(&pending, "approve").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        assert_eq!(denied["reasonCode"], "application_access_denied");
    }
    let decisions = read_audit_records(&apps.fixture.audit_path);
    for id in [TYPED, OTHER_TYPED] {
        assert!(decisions.iter().any(|entry| {
            let target = &entry["providerAudit"]["management"]["target"];
            entry["action"] == "applications.authorizations.decide"
                && entry["decision"] == "deny"
                && target["applicationId"] == UNLISTED_APPLICATION_ID
                && target["clientId"] == id
        }));
    }
}

#[tokio::test]
async fn narrowing_the_unlisted_table_ends_write_tokens_for_each_client_id() {
    let apps = unlisted_only().await;
    let left = sign_in(&apps, TYPED, None).await;
    let right = sign_in(&apps, OTHER_TYPED, None).await;
    let before = application_grant_ids(&apps, UNLISTED_APPLICATION_ID).await;
    let mut narrowed = apps.config.clone();
    narrowed.unlisted_applications.connect = Some(ApplicationConnectLevel::ReadOnly);
    apps.fixture._broker.reload_config(&narrowed).await;
    for (id, minted) in [(TYPED, &left), (OTHER_TYPED, &right)] {
        assert_eq!(
            apps.invoke(credential(minted)).await,
            StatusCode::UNAUTHORIZED
        );
        let renewed = renew(&apps, id, refresh_token(minted)).await;
        assert_eq!(renewed["read_only"], true);
        assert_eq!(apps.invoke(credential(&renewed)).await, StatusCode::OK);
    }
    assert_eq!(
        application_grant_ids(&apps, UNLISTED_APPLICATION_ID).await,
        before
    );
    assert_eq!(
        application_audit(&apps, "applications.tokens.reconciled"),
        vec![json!({
            "applicationId": UNLISTED_APPLICATION_ID, "trigger": "reload", "reason": "registration_narrowed", "revokedTokens": 2,
        })]
    );
}

#[tokio::test]
async fn the_65th_unlisted_sign_in_evicts_the_least_recent_grant_across_client_ids() {
    let apps = unlisted_only().await;
    let oldest = sign_in(&apps, TYPED, None).await;
    let unrelated = sign_in(&apps, OTHER_TYPED, None).await;
    let old_grant = issued_grant(&apps, &oldest).await;
    let unrelated_grant = issued_grant(&apps, &unrelated).await;
    assert_eq!(old_grant.access_id, unrelated_grant.access_id);
    age_grant(&apps, &old_grant.id).await;
    seed_recent_grants(&apps, &old_grant.access_id, 62).await;
    assert_eq!(store_connection(&apps).await.execute("UPDATE application_grants SET client_id = $2 WHERE access_id = $1 AND client_id IS NULL", &[&old_grant.access_id, &OTHER_TYPED]).await.unwrap(), 62);
    let mut expected = application_grant_ids(&apps, UNLISTED_APPLICATION_ID).await;
    assert_eq!(expected.len(), 64);
    let next = sign_in(&apps, OTHER_TYPED, None).await;
    expected.remove(&old_grant.id);
    expected.insert(issued_grant(&apps, &next).await.id);
    assert_eq!(
        application_grant_ids(&apps, UNLISTED_APPLICATION_ID).await,
        expected
    );
    assert_eq!(
        apps.invoke(credential(&oldest)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(&apps, TYPED, refresh_token(&oldest), &[]).await,
        invalid_grant()
    );
    for survivor in [&unrelated, &next] {
        assert_eq!(apps.invoke(credential(survivor)).await, StatusCode::OK);
    }
    assert_eq!(
        application_audit(&apps, "applications.token.revoked"),
        vec![json!({
            "applicationId": UNLISTED_APPLICATION_ID, "clientId": TYPED, "reason": "grant_limit_eviction", "grantId": old_grant.id, "revokedTokens": 1,
        })]
    );
}
