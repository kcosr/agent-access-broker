//! Unlisted installed applications over the production router and managed store.
use super::grant_management::{assert_listed_grant, personal_access};
use super::installed_lifecycle::{
    age_retired_token, assert_rotated, refresh, refresh_token, renew,
};
use super::lapse::{age_grant, expire_broker_token};
use super::*;
use agent_access_core::{UNLISTED_APPLICATION_ID, UnlistedApplicationsConfig};
use tokio::net::TcpListener;

#[path = "applications_unlisted_configuration.rs"]
mod configuration;

const TYPED: &str = "example-unlisted";
const OTHER_TYPED: &str = "Example-Unlisted";
const UNLISTED_NAME: &str = "Unlisted applications";
const UNREGISTERED_ADDRESS: &str = "https://unlisted.example/oauth/client.json";
const AUTH_METADATA: &str = "/.well-known/oauth-authorization-server";
const PROTECTED_RESOURCE: &str = "/.well-known/oauth-protected-resource/mcp";
const REVOKE_PATH: &str = "/v1/applications/revoke";
const ARBITRARY_RETURN: &str = "http://127.0.0.1:41678/arbitrary/return?mode=full&hint=local";

fn enable_unlisted(config: &mut BrokerConfig) {
    config.unlisted_applications = UnlistedApplicationsConfig {
        enabled: true,
        connect: Some(ApplicationConnectLevel::ReadWrite),
        allowed_execution_contexts: Some(vec!["default".into()]),
        ..UnlistedApplicationsConfig::default()
    };
}

async fn unlisted_apps_with(configure: impl FnOnce(&mut BrokerConfig)) -> Apps {
    installed_apps_with(|config| {
        enable_unlisted(config);
        configure(config);
    })
    .await
}

async fn unlisted_only() -> Apps {
    unlisted_apps_with(|config| config.applications.clear()).await
}

fn invalid_client() -> (StatusCode, Value) {
    (StatusCode::BAD_REQUEST, json!({"error": "invalid_client"}))
}

async fn revoke(apps: &Apps, client_id: &str, token: &str) -> (StatusCode, Value) {
    let (status, headers, answer) = apps
        .form(
            REVOKE_PATH,
            None,
            &encoded(&[("client_id", client_id), ("token", token)]),
        )
        .await;
    assert_eq!(headers["cache-control"], "no-store");
    assert!(!headers.contains_key("www-authenticate"));
    (status, answer)
}

async fn refused_authorization(apps: &Apps, client_id: &str, return_uri: &str) -> String {
    let response = apps.get(&authorize_uri(client_id, return_uri, &[])).await;
    assert_no_redirect(&response);
    String::from_utf8(
        axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

async fn assert_discovery(apps: &Apps, available: bool) {
    let authorization = apps.get(AUTH_METADATA).await;
    let resource = apps.get(PROTECTED_RESOURCE).await;
    let rejection = apps
        .app()
        .oneshot(mcp::at_uri(
            "/mcp",
            mcp::request(Method::POST, None, None, None),
        ))
        .await
        .unwrap();
    assert_eq!(rejection.status(), StatusCode::UNAUTHORIZED);
    let legacy = "Bearer realm=\"agent-access-broker\"";
    if available {
        assert_eq!(authorization.status(), StatusCode::OK);
        let metadata = response_json(authorization).await;
        assert_eq!(metadata["issuer"], ISSUER);
        assert_eq!(metadata["client_id_metadata_document_supported"], true);
        for operation in ["token", "revocation"] {
            let methods = metadata[format!("{operation}_endpoint_auth_methods_supported")]
                .as_array()
                .unwrap();
            assert!(methods.contains(&json!("none")));
        }
        assert_eq!(resource.status(), StatusCode::OK);
        assert_eq!(resource.headers()["cache-control"], "max-age=300");
        let metadata = response_json(resource).await;
        assert_eq!(metadata["resource"], MCP_RESOURCE);
        assert_eq!(metadata["authorization_servers"], json!([ISSUER]));
        assert_eq!(
            rejection.headers()["www-authenticate"],
            format!(
                "{legacy}, resource_metadata=\"https://broker.example.test{PROTECTED_RESOURCE}\""
            )
        );
    } else {
        assert_eq!(authorization.status(), StatusCode::NOT_FOUND);
        assert_eq!(resource.status(), StatusCode::NOT_FOUND);
        assert_eq!(rejection.headers()["www-authenticate"], legacy);
    }
}

async fn assert_unlisted_consent(apps: &Apps, pending: &str, client_id: &str, host: &str) {
    let (status, body) = apps.inspect(pending).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let result = &body["result"];
    assert_eq!(result["applicationId"], UNLISTED_APPLICATION_ID);
    assert_eq!(result["applicationName"], UNLISTED_NAME);
    assert_eq!(result["clientType"], "public");
    assert_eq!(result["clientId"], client_id);
    assert_eq!(result["returnTo"], json!({"kind": "local", "host": host}));
    assert_eq!(result["canConnect"], true);
    for removed in ["clientName", "descriptionChecked", "unlisted"] {
        assert!(result.get(removed).is_none(), "unexpected {removed}");
    }
}

#[tokio::test]
async fn unlisted_sign_in_rotation_reuse_and_revocation_open_no_outbound_connection() {
    // This client address is valid without a server at the HTTPS layer. A
    // connection to either loopback family is enough to fail, even during TLS.
    let ipv4 = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = ipv4.local_addr().unwrap().port();
    let ipv6 = match TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, port)).await {
        Ok(listener) => Some(listener),
        // CI may have no IPv6 support, in which case no IPv6 loopback
        // connection could be attempted successfully.
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
            ) || error.raw_os_error() == Some(libc::EAFNOSUPPORT) =>
        {
            None
        }
        Err(error) => panic!("could not bind the IPv6 connection trap: {error}"),
    };
    let accept_ipv6 = async {
        match ipv6.as_ref() {
            Some(listener) => listener.accept().await,
            None => std::future::pending().await,
        }
    };
    let client_address = format!("https://localhost:{port}/oauth/client.json");
    tokio::select! {
        biased;
        _ = ipv4.accept() => panic!("the Broker opened an outbound IPv4 connection"),
        _ = accept_ipv6 => panic!("the Broker opened an outbound IPv6 connection"),
        () = async {
            // Direct localhost requests and requests through the Broker's
            // configured proxy reach this trap.
            let apps = unlisted_apps_with(|config| {
                config.applications.clear();
                config.network.egress_proxy = Some(agent_access_provider::EgressProxyConfig {
                    url: format!("http://127.0.0.1:{port}"),
                    username_ref: None,
                    password_ref: None,
                });
            }).await;
            assert_discovery(&apps, true).await;
            // A client lookup could discard localhost before trying to dial.
            for client_id in [client_address.as_str(), UNREGISTERED_ADDRESS, TYPED] {
                exercise_unlisted_lifecycle(&apps, client_id).await;
            }
            assert!(application_grant_ids(&apps, UNLISTED_APPLICATION_ID).await.is_empty());
            tokio::task::yield_now().await;
        } => {}
    }
}

async fn exercise_unlisted_lifecycle(apps: &Apps, client_id: &str) {
    let pending = start(
        apps,
        client_id,
        ARBITRARY_RETURN,
        &[("resource", MCP_RESOURCE)],
    )
    .await;
    assert_unlisted_consent(apps, &pending, client_id, "127.0.0.1").await;
    let (status, approved) = apps.decide(&pending, "approve").await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    let redirect = decision_redirect(&approved);
    assert_eq!(
        redirect.origin().ascii_serialization(),
        "http://127.0.0.1:41678"
    );
    assert_eq!(redirect.path(), "/arbitrary/return");
    let fields = query_parameters(&redirect);
    assert_eq!(fields["mode"], "full");
    assert_eq!(fields["hint"], "local");
    assert_eq!(fields["iss"], ISSUER);
    let (status, issued) = exchange(apps, client_id, &fields["code"], VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    assert_eq!(issued["scope"], "broker");
    let grant = issued_grant(apps, &issued).await;
    assert!(grant.rotates);
    assert_eq!(grant.client_id.as_deref(), Some(client_id));
    assert_eq!(grant.resource.as_deref(), Some(MCP_RESOURCE));
    assert_eq!(apps.invoke(credential(&issued)).await, StatusCode::OK);

    let original = refresh_token(&issued);
    let rotated = renew(apps, client_id, original).await;
    let current = refresh_token(&rotated);
    assert_rotated(original, current);
    let retried = renew(apps, client_id, original).await;
    assert!(
        refresh_token(&retried) == current,
        "retry must return the current secret"
    );
    age_retired_token(apps, &grant.id, original, 61).await;
    assert_eq!(
        refresh(apps, client_id, original, &[]).await,
        invalid_grant()
    );
    assert_eq!(
        refresh(apps, client_id, current, &[]).await,
        invalid_grant()
    );
    for minted in [&issued, &rotated, &retried] {
        assert_eq!(
            apps.invoke(credential(minted)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    let revocable = sign_in(apps, client_id, None).await;
    let revocable_grant = issued_grant(apps, &revocable).await;
    let renewed = renew(apps, client_id, refresh_token(&revocable)).await;
    assert_eq!(
        revoke(apps, client_id, credential(&revocable)).await,
        (StatusCode::OK, json!({}))
    );
    assert_eq!(
        apps.invoke(credential(&revocable)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(apps.invoke(credential(&renewed)).await, StatusCode::OK);
    assert_eq!(
        revoke(apps, client_id, refresh_token(&renewed)).await,
        (StatusCode::OK, json!({}))
    );
    assert_eq!(
        apps.invoke(credential(&renewed)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(apps, client_id, refresh_token(&renewed), &[]).await,
        invalid_grant()
    );

    let pending = start(apps, client_id, LOCALHOST_RETURN, &[]).await;
    assert_unlisted_consent(apps, &pending, client_id, "localhost").await;
    let (status, cancelled) = apps.decide(&pending, "cancel").await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    let cancelled = query_parameters(&decision_redirect(&cancelled));
    assert_eq!(cancelled["error"], "access_denied");
    assert!(!cancelled.contains_key("code"));

    assert_lifecycle_audit(apps, client_id, &grant.id, &revocable_grant.id);
    let records = read_audit_text(&apps.fixture.audit_path);
    for secret in [
        fields["code"].as_str(),
        original,
        current,
        credential(&renewed),
        refresh_token(&renewed),
    ] {
        assert!(!records.contains(secret));
    }
}

fn assert_lifecycle_audit(apps: &Apps, client_id: &str, reused_grant: &str, revoked_grant: &str) {
    let issued = application_audit(apps, "applications.token.issued");
    for grant_id in [reused_grant, revoked_grant] {
        assert!(
            issued
                .iter()
                .any(|entry| entry["applicationId"] == UNLISTED_APPLICATION_ID
                    && entry["clientId"] == client_id
                    && entry["grantId"] == grant_id)
        );
    }
    let refused = application_audit(apps, "applications.token.refused");
    assert!(
        refused
            .iter()
            .any(|entry| entry["applicationId"] == UNLISTED_APPLICATION_ID
                && entry["reason"] == "refresh_token_reuse"
                && entry["clientId"] == client_id
                && entry["grantId"] == reused_grant
                && entry["revokedTokens"] == 3)
    );
    let revoked = application_audit(apps, "applications.token.revoked");
    for kind in ["access_token", "refresh_token"] {
        assert!(
            revoked
                .iter()
                .any(|entry| entry["applicationId"] == UNLISTED_APPLICATION_ID
                    && entry["clientId"] == client_id
                    && entry["revoked"] == kind
                    && (kind != "refresh_token" || entry["grantId"] == revoked_grant))
        );
    }
    let decisions = read_audit_records(&apps.fixture.audit_path);
    for decision in ["approve", "cancel"] {
        assert!(decisions.iter().any(|entry| {
            let target = &entry["providerAudit"]["management"]["target"];
            entry["action"] == "applications.authorizations.decide"
                && target["applicationId"] == UNLISTED_APPLICATION_ID
                && target["clientId"] == client_id
                && target["decision"] == decision
        }));
    }
}

#[tokio::test]
async fn another_unlisted_client_cannot_exchange_refresh_or_revoke_the_owners_credentials() {
    let apps = unlisted_apps_with(|config| {
        config.applications.clear();
        config.unlisted_applications.refresh_idle_ttl = Some("1h".into());
    })
    .await;
    let unrelated = sign_in(&apps, "example-lapsed-unlisted", None).await;
    let lapsed_grant_id = issued_grant(&apps, &unrelated).await.id;
    let code = approve(&apps, TYPED, PORT_RETURN, &[]).await;
    age_grant(&apps, &lapsed_grant_id).await;
    expire_broker_token(&apps, &unrelated, 1).await;
    assert!(
        application_grant_ids(&apps, UNLISTED_APPLICATION_ID)
            .await
            .contains(&lapsed_grant_id)
    );
    assert_eq!(
        exchange(&apps, OTHER_TYPED, &code, VERIFIER, &[]).await,
        invalid_grant()
    );
    assert!(
        application_grant_ids(&apps, UNLISTED_APPLICATION_ID)
            .await
            .contains(&lapsed_grant_id)
    );
    let (status, owner) = exchange(&apps, TYPED, &code, VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK, "{owner}");
    assert!(
        !application_grant_ids(&apps, UNLISTED_APPLICATION_ID)
            .await
            .contains(&lapsed_grant_id)
    );
    let other = sign_in(&apps, OTHER_TYPED, None).await;
    let owner_grant = issued_grant(&apps, &owner).await;
    let other_grant = issued_grant(&apps, &other).await;
    assert_eq!(owner_grant.access_id, other_grant.access_id);
    assert_eq!(owner_grant.client_id.as_deref(), Some(TYPED));
    assert_eq!(other_grant.client_id.as_deref(), Some(OTHER_TYPED));

    assert_eq!(
        refresh(&apps, OTHER_TYPED, refresh_token(&owner), &[]).await,
        invalid_grant()
    );
    for token in [credential(&owner), refresh_token(&owner)] {
        assert_eq!(
            revoke(&apps, OTHER_TYPED, token).await,
            (StatusCode::OK, json!({}))
        );
    }
    assert_eq!(issued_grant(&apps, &owner).await, owner_grant);
    assert_eq!(issued_grant(&apps, &other).await, other_grant);
    assert!(application_audit(&apps, "applications.token.revoked").is_empty());
    for minted in [&owner, &other] {
        assert_eq!(apps.invoke(credential(minted)).await, StatusCode::OK);
    }
    for listing in [personal_access(&apps).await, apps.admin_access().await] {
        assert_eq!(listing.as_array().unwrap().len(), 1);
        let access = &listing[0];
        assert_eq!(access["applicationId"], UNLISTED_APPLICATION_ID);
        assert_eq!(access["applicationName"], UNLISTED_NAME);
        assert_eq!(access["clientType"], "public");
        assert_listed_grant(&apps, access, &owner_grant, false, 1);
        assert_listed_grant(&apps, access, &other_grant, false, 1);
    }
    let renewed = renew(&apps, TYPED, refresh_token(&owner)).await;
    assert_rotated(refresh_token(&owner), refresh_token(&renewed));
    assert_eq!(apps.invoke(credential(&renewed)).await, StatusCode::OK);
}

#[tokio::test]
async fn unlisted_rule_preserves_registrations_and_rejects_nonlocal_returns() {
    const BLOCKED: &str = "example-blocked";
    let apps = unlisted_apps_with(|config| {
        let mut blocked = installed_application(None);
        blocked.connect = ApplicationConnectLevel::None;
        config.applications.insert(BLOCKED.into(), blocked);
    })
    .await;

    for (client_id, app_id) in [
        (CLIENT_ADDRESS, ASSISTANT),
        (EDITOR, EDITOR),
        (BLOCKED, BLOCKED),
    ] {
        let pending = start(&apps, client_id, PORT_RETURN, &[]).await;
        let (status, consent) = apps.inspect(&pending).await;
        assert_eq!(status, StatusCode::OK, "{consent}");
        assert_eq!(consent["result"]["applicationId"], app_id);
        assert_eq!(consent["result"]["canConnect"], app_id != BLOCKED);
        if app_id == BLOCKED {
            let (status, denied) = apps.decide(&pending, "approve").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
            assert_eq!(denied["reasonCode"], "application_access_denied");
        } else {
            let minted = sign_in(&apps, client_id, None).await;
            assert!(
                application_grant_ids(&apps, app_id)
                    .await
                    .contains(&issued_grant(&apps, &minted).await.id)
            );
        }
    }

    for unknown in [
        ASSISTANT,
        "https://UPPERCASE.example/oauth/client.json",
        "invalid typed id",
        UNLISTED_APPLICATION_ID,
    ] {
        let html = refused_authorization(&apps, unknown, PORT_RETURN).await;
        assert!(!html.contains(unknown));
        assert_eq!(
            exchange(&apps, unknown, "synthetic-unspent-code", VERIFIER, &[]).await,
            invalid_client()
        );
        assert_eq!(
            revoke(&apps, unknown, "synthetic-revoke-token").await,
            invalid_client()
        );
    }
    assert!(
        application_audit(&apps, "applications.authorize.refused")
            .iter()
            .all(|event| event["reason"] != "client_unknown" || event.get("clientId").is_none())
    );

    for redirect_uri in [
        HTTPS_RETURN,
        "http://outside.example/callback",
        "http://127.0.0.2/callback",
        "http://localhost:41678/callback#fragment",
        "http://synthetic-user@127.0.0.1/callback",
    ] {
        refused_authorization(&apps, TYPED, redirect_uri).await;
    }
    let refusals = application_audit(&apps, "applications.authorize.refused");
    assert_eq!(
        refusals
            .iter()
            .filter(|event| event["reason"] == "redirect_uri_unregistered"
                && event["applicationId"] == UNLISTED_APPLICATION_ID
                && event["clientId"] == TYPED)
            .count(),
        5
    );
    for redirect_uri in [ARBITRARY_RETURN, V6_RETURN, LOCALHOST_RETURN] {
        let code = approve(&apps, TYPED, redirect_uri, &[]).await;
        assert_eq!(
            exchange(&apps, TYPED, &code, VERIFIER, &[]).await.0,
            StatusCode::OK
        );
    }
}
