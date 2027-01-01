//! Installed grants that have crossed their refresh idle deadline.
use super::*;

pub(super) async fn age_grant(apps: &Apps, grant_id: &str) {
    assert_eq!(
        store_connection(apps)
            .await
            .execute(
                "UPDATE application_grants SET created_at = $2, last_used_at = $3
                 WHERE grant_id = $1",
                &[&grant_id, &utc_seconds(3), &utc_seconds(2)]
            )
            .await
            .unwrap(),
        1
    );
}

pub(super) async fn expire_broker_token(apps: &Apps, minted: &Value, days_ago: i64) {
    assert_eq!(
        store_connection(apps)
            .await
            .execute(
                "UPDATE broker_tokens SET expires_at = $2 WHERE token_hash = $1",
                &[
                    &token_hash(apps, credential(minted)),
                    &utc_seconds(days_ago)
                ]
            )
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn a_lapsed_grant_counts_until_its_token_ends_and_keeps_pending_codes() {
    for restricted in [false, true] {
        let apps = installed_apps().await;
        let first = sign_in(&apps, EDITOR, None).await;
        let grant = issued_grant(&apps, &first).await;
        let code = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
        age_grant(&apps, &grant.id).await;
        assert_eq!(apps.admin_access().await[0]["connected"], true);
        let mut new_config = apps.config.clone();
        new_config
            .applications
            .get_mut(EDITOR)
            .unwrap()
            .refresh_idle_ttl = "1h".into();
        apps.fixture._broker.reload_config(&new_config).await;

        let refresh_form = encoded(&[
            ("client_id", EDITOR),
            ("grant_type", "refresh_token"),
            ("refresh_token", first["refresh_token"].as_str().unwrap()),
        ]);
        let (status, _, body) = apps.form(TOKEN_PATH, None, &refresh_form).await;
        assert_eq!((status, body), invalid_grant());
        assert_eq!(apps.invoke(credential(&first)).await, StatusCode::OK);
        assert_eq!(apps.admin_access().await[0]["connected"], true);
        assert_eq!(
            issued_grant(&apps, &first).await.refresh_token_hash,
            grant.refresh_token_hash
        );

        if restricted {
            let route = format!(
                "/v1/admin/principals/alice/application-access/{}",
                grant.access_id
            );
            let (status, body) = apps
                .bearer(
                    Method::PATCH,
                    &apps.fixture.admin_token,
                    &route,
                    Some(r#"{"readOnly":true,"expectedVersion":1}"#),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        } else {
            expire_broker_token(&apps, &first, 1).await;
        }

        let access = apps.admin_access().await[0].clone();
        assert_eq!(access["connected"], false);
        assert_eq!(access["liveTokenCount"], 0);
        let (status, personal) = apps
            .bearer(
                Method::GET,
                &apps.fixture.management_token,
                "/v1/applications/access",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{personal}");
        assert_eq!(personal["result"]["access"], json!([]));
        assert_eq!(
            application_grant_ids(&apps, EDITOR).await,
            BTreeSet::from([grant.id.clone()])
        );

        let (status, second) = exchange(&apps, EDITOR, &code, VERIFIER, &[]).await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_eq!(second["read_only"], restricted);
        let replacement = issued_grant(&apps, &second).await;
        assert_eq!(replacement.access_id, grant.access_id);
        assert_eq!(
            application_grant_ids(&apps, EDITOR).await,
            BTreeSet::from([replacement.id])
        );
        let after = apps.admin_access().await[0].clone();
        assert_eq!(after["connected"], true);
        assert_eq!(after["version"], access["version"]);
        assert_eq!(after["readOnly"], access["readOnly"]);
        let old_token_retained: bool = store_connection(&apps)
            .await
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM broker_tokens WHERE token_hash = $1)",
                &[&token_hash(&apps, credential(&first))],
            )
            .await
            .unwrap()
            .get(0);
        assert!(old_token_retained);
        assert!(application_audit(&apps, "applications.token.revoked").is_empty());
    }
}

#[tokio::test]
async fn installed_exchange_purges_a_lapsed_grant_before_counting_capacity() {
    let apps = installed_apps_with(|config| {
        config
            .applications
            .get_mut(EDITOR)
            .unwrap()
            .refresh_idle_ttl = "1h".into();
    })
    .await;
    let expiring = sign_in(&apps, EDITOR, None).await;
    let old = issued_grant(&apps, &expiring).await;
    let survivor = sign_in(&apps, EDITOR, None).await;
    let code = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    seed_recent_grants(&apps, &old.access_id, 62).await;
    let mut expected = application_grant_ids(&apps, EDITOR).await;
    assert_eq!(expected.len(), 64);
    age_grant(&apps, &old.id).await;
    expire_broker_token(&apps, &expiring, 1).await;
    assert!(expected.remove(&old.id));

    let (status, newest) = exchange(&apps, EDITOR, &code, VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK, "{newest}");
    assert!(expected.insert(issued_grant(&apps, &newest).await.id));
    assert_eq!(expected.len(), 64);
    assert_eq!(application_grant_ids(&apps, EDITOR).await, expected);
    assert_eq!(apps.invoke(credential(&survivor)).await, StatusCode::OK);
    assert!(application_audit(&apps, "applications.token.revoked").is_empty());
}

#[tokio::test]
async fn revoking_a_lapsed_grant_stays_effective_after_the_idle_limit_increases() {
    let apps = installed_apps_with(|config| {
        config
            .applications
            .get_mut(EDITOR)
            .unwrap()
            .refresh_idle_ttl = "1h".into();
    })
    .await;
    let ended = sign_in(&apps, EDITOR, None).await;
    let survivor = sign_in(&apps, EDITOR, None).await;
    let ended_grant = issued_grant(&apps, &ended).await;
    let surviving_grant = issued_grant(&apps, &survivor).await;
    for (minted, grant) in [(&ended, &ended_grant), (&survivor, &surviving_grant)] {
        age_grant(&apps, &grant.id).await;
        expire_broker_token(&apps, minted, 1).await;
    }

    let token = ended["refresh_token"].as_str().unwrap();
    let refresh = encoded(&[
        ("client_id", EDITOR),
        ("grant_type", "refresh_token"),
        ("refresh_token", token),
    ]);
    let (status, _, body) = apps.form(TOKEN_PATH, None, &refresh).await;
    assert_eq!((status, body), invalid_grant());
    assert!(
        application_grant_ids(&apps, EDITOR)
            .await
            .contains(&ended_grant.id)
    );

    let (status, _, body) = apps
        .form(
            "/v1/applications/revoke",
            None,
            &encoded(&[("client_id", EDITOR), ("token", token)]),
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));

    let mut new_config = apps.config.clone();
    new_config
        .applications
        .get_mut(EDITOR)
        .unwrap()
        .refresh_idle_ttl = "7d".into();
    apps.fixture._broker.reload_config(&new_config).await;
    let (status, _, body) = apps.form(TOKEN_PATH, None, &refresh).await;
    assert_eq!((status, body), invalid_grant());
    assert_eq!(
        application_grant_ids(&apps, EDITOR).await,
        BTreeSet::from([surviving_grant.id.clone()])
    );
    let renewed =
        installed_lifecycle::renew(&apps, EDITOR, survivor["refresh_token"].as_str().unwrap())
            .await;
    assert_eq!(issued_grant(&apps, &renewed).await.id, surviving_grant.id);
}

#[tokio::test]
async fn successful_renewal_purges_other_lapsed_grants_and_ended_credentials() {
    let apps = installed_apps_with(|config| {
        config
            .applications
            .get_mut(ASSISTANT)
            .unwrap()
            .refresh_idle_ttl = "1h".into();
    })
    .await;
    let ended = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let lapsed = issued_grant(&apps, &ended).await;
    let current = sign_in(&apps, EDITOR, None).await;
    let active = issued_grant(&apps, &current).await;
    age_grant(&apps, &lapsed.id).await;
    expire_broker_token(&apps, &ended, 8).await;

    let stale_token_exists = async || -> bool {
        store_connection(&apps)
            .await
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM broker_tokens WHERE token_hash = $1)",
                &[&token_hash(&apps, credential(&ended))],
            )
            .await
            .unwrap()
            .get(0)
    };
    let (status, _, body) = apps
        .form(
            TOKEN_PATH,
            None,
            &encoded(&[
                ("client_id", EDITOR),
                ("grant_type", "refresh_token"),
                ("refresh_token", "synthetic-unknown-token"),
            ]),
        )
        .await;
    assert_eq!((status, body), invalid_grant());
    assert!(
        application_grant_ids(&apps, ASSISTANT)
            .await
            .contains(&lapsed.id)
    );
    assert!(stale_token_exists().await);

    let refreshed =
        installed_lifecycle::renew(&apps, EDITOR, current["refresh_token"].as_str().unwrap()).await;
    assert_eq!(issued_grant(&apps, &refreshed).await.id, active.id);
    assert!(application_grant_ids(&apps, ASSISTANT).await.is_empty());
    assert!(!stale_token_exists().await);
    assert!(application_audit(&apps, "applications.token.revoked").is_empty());
}
