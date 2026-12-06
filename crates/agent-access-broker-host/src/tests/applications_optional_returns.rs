use super::*;

const DIFFERENT_RETURN: &str = "http://localhost:31810/another/callback?mode=local";

async fn public_app_without_redirects() -> Apps {
    installed_apps_with(|config| {
        config.applications.get_mut(EDITOR).unwrap().redirect_uris = None;
    })
    .await
}

#[tokio::test]
async fn listed_public_without_redirects_accepts_any_local_return() {
    let apps = public_app_without_redirects().await;
    for redirect in [
        "http://127.0.0.1/standalone",
        "http://[::1]:31709/another/callback?mode=local",
        DIFFERENT_RETURN,
    ] {
        let code = approve(&apps, EDITOR, redirect, &[]).await;
        assert_eq!(
            exchange(
                &apps,
                EDITOR,
                &code,
                VERIFIER,
                &[("redirect_uri", redirect)]
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    for redirect in [
        "https://editor.example/callback",
        "http://editor.example/callback",
        "http://127.0.0.1:31710/callback#fragment",
        "http://example@localhost:31710/callback",
    ] {
        let response = apps.get(&authorize_uri(EDITOR, redirect, &[])).await;
        assert_no_redirect(&response);
    }
}

#[tokio::test]
async fn adding_return_addresses_refuses_in_flight_approvals_and_keeps_grants() {
    let apps = public_app_without_redirects().await;
    let existing = sign_in(&apps, EDITOR, None).await;
    let pending = start(&apps, EDITOR, DIFFERENT_RETURN, &[]).await;
    let code = approve(&apps, EDITOR, DIFFERENT_RETURN, &[]).await;

    let mut narrowed = apps.config.clone();
    narrowed.applications.get_mut(EDITOR).unwrap().redirect_uris = Some(vec![PORT_RETURN.into()]);
    apps.fixture._broker.reload_config(&narrowed).await;
    assert_stale_pending(&apps, &pending).await;
    assert_eq!(
        exchange(&apps, EDITOR, &code, VERIFIER, &[]).await,
        invalid_grant()
    );
    assert_eq!(apps.invoke(credential(&existing)).await, StatusCode::OK);
    assert_no_redirect(
        &apps
            .get(&authorize_uri(EDITOR, DIFFERENT_RETURN, &[]))
            .await,
    );

    apps.fixture._broker.reload_config(&apps.config).await;
    let code = approve(&apps, EDITOR, DIFFERENT_RETURN, &[]).await;
    assert_eq!(
        exchange(&apps, EDITOR, &code, VERIFIER, &[]).await.0,
        StatusCode::OK
    );
    assert_eq!(apps.invoke(credential(&existing)).await, StatusCode::OK);
}
