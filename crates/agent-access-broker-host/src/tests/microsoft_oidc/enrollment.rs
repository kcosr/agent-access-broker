//! Full callback validation and transaction outcomes for explicit email enrollment.
use super::*;
use agent_access_core::{
    ConfiguredExecutionContexts, MicrosoftEnrollmentCancelRequest, MicrosoftEnrollmentCreate,
    MicrosoftEnrollmentUpdateRequest, OidcLoginMethodLinkRequest, PrincipalPatchRequest,
    PrincipalRole, PrincipalWriteRequest,
};

async fn fixture_without_jit() -> OidcBrowserFixture {
    oidc_browser_fixture_custom(
        false,
        false,
        temp_path("microsoft-precreation.audit.jsonl"),
        |config| {
            config.browser_auth.oidc.microsoft.jit_provisioning = false;
        },
    )
    .await
}

async fn prepare(
    fixture: &OidcBrowserFixture,
    id: &str,
    enrollment: Option<&str>,
) -> agent_access_core::PrincipalRecord {
    fixture
        .store
        .create_principal_with_microsoft_enrollment(
            PrincipalWriteRequest {
                principal_id: id.into(),
                kind: "user".into(),
                display_name: Some("Prepared display name".into()),
                email: Some("profile@example.test".into()),
                external_subject: None,
                role: PrincipalRole::User,
                self_service_enabled: Some(false),
                agent_token_issuance: Default::default(),
                created_by: "administrator".into(),
            },
            enrollment.map(|email| MicrosoftEnrollmentCreate {
                email: email.into(),
            }),
            if enrollment.is_some() {
                Some(
                    fixture
                        .store
                        .oidc_provider_state()
                        .await
                        .unwrap()
                        .unwrap()
                        .config_generation,
                )
            } else {
                None
            },
            &ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap()
}

async fn default_group(fixture: &OidcBrowserFixture, id: &str) {
    fixture
        .store
        .create_group(
            GroupWriteRequest {
                group_id: id.into(),
                display_name: None,
                description: None,
                auto_enroll_new_microsoft_users: true,
                agent_token_issuance: Default::default(),
                created_by: "administrator".into(),
            },
            &ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
}

async fn status(fixture: &OidcBrowserFixture, principal: &str, value: &str) {
    fixture
        .store
        .patch_principal(PrincipalPatchRequest {
            principal_id: principal.into(),
            display_name: None,
            email: None,
            status: Some(value.into()),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn pending_binding_bypasses_jit_and_group_gate_preserves_account_and_inventory() {
    let fixture = fixture_without_jit().await;
    let principal = prepare(&fixture, "prepared", Some("  ADA@Example.Test  ")).await;
    let enrollment = principal.microsoft_enrollment.unwrap();
    let inventory = fixture
        .store
        .identity_token_metadata("prepared")
        .await
        .unwrap();
    let identity_gate = fixture.store.identity_access("prepared").await.unwrap();
    default_group(&fixture, "prepared-group").await;
    default_group(&fixture, "initial-group").await;
    fixture
        .store
        .add_group("prepared", "prepared-group", "administrator")
        .await
        .unwrap();
    let mut claims = FakeTokenClaims::valid(FIXED_NOW);
    claims.groups = FakeGroupClaims::Empty;
    fixture.provider.set_next_claims(claims);
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-first").await;
    assert!(session_cookie(&response).is_some());
    assert_eq!(fixture.store.list_principals().await.unwrap().len(), 1);
    let principal = fixture.store.principal("prepared").await.unwrap();
    assert_eq!(principal.display_name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(principal.email.as_deref(), Some("ada@example.test"));
    assert!(!principal.self_service_enabled);
    assert_eq!(principal.role, PrincipalRole::User);
    assert!(principal.microsoft_enrollment.is_none());
    assert_eq!(
        fixture
            .store
            .identity_token_metadata("prepared")
            .await
            .unwrap(),
        inventory
    );
    assert_eq!(
        fixture.store.identity_access("prepared").await.unwrap(),
        identity_gate
    );
    let membership = fixture
        .store
        .effective_membership_at("prepared", &fixture.clock.now().to_rfc3339())
        .await
        .unwrap();
    assert_eq!(membership.groups, ["initial-group", "prepared-group"]);
    assert_eq!(
        membership
            .details
            .iter()
            .find(|g| g.group_id == "prepared-group")
            .unwrap()
            .local
            .as_ref()
            .unwrap()
            .added_by,
        "administrator"
    );
    let audit = login_success_audit(&fixture, "precreated-first");
    assert_eq!(audit["jitCreated"], false);
    assert_eq!(audit["enrollmentId"], enrollment.enrollment_id);
    assert_eq!(audit["tenantId"], TENANT_ID);
    assert_eq!(audit["displayNameUpdated"], true);
    assert_eq!(audit["autoEnrolledGroupIds"], json!(["initial-group"]));
    assert!(!audit.to_string().contains("example.test"));
    assert!(!audit.to_string().contains("Ada"));

    // The email is irrelevant after binding, and manually removed defaults stay removed.
    fixture
        .store
        .remove_group("prepared", "initial-group")
        .await
        .unwrap();
    fixture.clock.advance_seconds(1);
    let mut claims = FakeTokenClaims::valid(fixture.clock.now().timestamp());
    claims.email = Some("different@example.test".into());
    claims.groups = FakeGroupClaims::Empty;
    fixture.provider.set_next_claims(claims);
    let flow = start_browser_login(&fixture, Some(&flow.binding_cookie)).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-return").await;
    assert!(session_cookie(&response).is_some());
    let audit = login_success_audit(&fixture, "precreated-return");
    assert!(audit.get("enrollmentId").is_none());
    assert_eq!(audit["displayNameUpdated"], false);
    assert_eq!(audit["autoEnrolledGroupIds"], json!([]));
    assert!(
        fixture
            .store
            .group_members("initial-group")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn sign_in_refreshes_display_name_and_email_from_sanitized_claims() {
    let fixture = fixture_without_jit().await;
    prepare(&fixture, "prepared", Some("ada@example.test")).await;
    let long_name = "a".repeat(257);
    let cases = [
        (
            Some(" First name \n"),
            Some("username@example.test"),
            Some("ada@example.test"),
            "First name",
            true,
        ),
        (
            Some(long_name.as_str()),
            Some(" Fallback username "),
            Some("changed@example.test"),
            "Fallback username",
            true,
        ),
        (
            Some("bad\nname"),
            Some("\t"),
            Some(" Capital@Example.Test "),
            "Capital@Example.Test",
            true,
        ),
        (None, None, None, "Capital@Example.Test", false),
        (
            Some("Capital@Example.Test"),
            None,
            None,
            "Capital@Example.Test",
            false,
        ),
    ];
    let mut cookie = None;
    for (index, (name, username, email, expected, changed)) in cases.into_iter().enumerate() {
        fixture.clock.advance_seconds(1);
        let mut claims = FakeTokenClaims::valid(fixture.clock.now().timestamp());
        claims.name = name.map(str::to_string);
        claims.preferred_username = username.map(str::to_string);
        claims.email = email.map(str::to_string);
        fixture.provider.set_next_claims(claims);
        let flow = start_browser_login(&fixture, cookie.as_deref()).await;
        let request = format!("precreated-name-{index}");
        let response = finish_browser_login(&fixture, &flow, &request).await;
        assert!(session_cookie(&response).is_some(), "{index}");
        let principal = fixture.store.principal("prepared").await.unwrap();
        assert_eq!(principal.display_name.as_deref(), Some(expected));
        let expected_email = email.map(str::trim).unwrap_or("Capital@Example.Test");
        assert_eq!(principal.email.as_deref(), Some(expected_email));
        assert_eq!(
            login_success_audit(&fixture, &request)["emailUpdated"],
            email.is_some()
        );
        assert_eq!(
            login_success_audit(&fixture, &request)["displayNameUpdated"],
            changed
        );
        cookie = Some(flow.binding_cookie);
    }
    fixture
        .store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "prepared".into(),
            display_name: Some(Some("Administrator edit".into())),
            email: None,
            status: None,
        })
        .await
        .unwrap();
    fixture.clock.advance_seconds(1);
    fixture
        .provider
        .set_next_claims(FakeTokenClaims::valid(fixture.clock.now().timestamp()));
    let flow = start_browser_login(&fixture, cookie.as_deref()).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-name-admin-edit").await;
    assert!(session_cookie(&response).is_some());
    assert_eq!(
        fixture
            .store
            .principal("prepared")
            .await
            .unwrap()
            .display_name
            .as_deref(),
        Some("Ada Lovelace")
    );
    assert_eq!(
        login_success_audit(&fixture, "precreated-name-admin-edit")["displayNameUpdated"],
        true
    );
}

#[tokio::test]
async fn unusable_email_has_no_username_fallback_and_profile_email_is_not_enrollment() {
    let fixture = fixture_without_jit().await;
    prepare(&fixture, "prepared", Some("ada@example.test")).await;
    for (index, email) in [
        None,
        Some("different@example.test".to_string()),
        Some("invalid".to_string()),
        Some(format!("{}@example.test", "x".repeat(321))),
    ]
    .into_iter()
    .enumerate()
    {
        let mut claims = FakeTokenClaims::valid(FIXED_NOW);
        claims.email = email;
        claims.preferred_username = Some("ada@example.test".into());
        fixture.provider.set_next_claims(claims);
        let flow = start_browser_login(&fixture, None).await;
        let request = format!("precreated-no-match-{index}");
        let response = finish_browser_login(&fixture, &flow, &request).await;
        assert_callback_error(&response, "oidc_admission_denied", &request);
        assert!(
            fixture
                .store
                .microsoft_enrollment("prepared")
                .await
                .unwrap()
                .is_some()
        );
    }
    let enrollment = fixture
        .store
        .microsoft_enrollment("prepared")
        .await
        .unwrap()
        .unwrap();
    fixture
        .store
        .cancel_microsoft_enrollment(MicrosoftEnrollmentCancelRequest {
            principal_id: "prepared".into(),
            enrollment_id: enrollment.enrollment_id,
            expected_revision: enrollment.revision,
            actor: "administrator".into(),
        })
        .await
        .unwrap();
    let mut claims = FakeTokenClaims::valid(FIXED_NOW);
    claims.email = Some("profile@example.test".into());
    fixture.provider.set_next_claims(claims);
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-profile-is-not-match").await;
    assert_callback_error(
        &response,
        "oidc_admission_denied",
        "precreated-profile-is-not-match",
    );
    assert!(
        fixture
            .store
            .list_login_methods("prepared")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn unmatched_email_follows_ordinary_jit_without_consuming_prepared_account() {
    let fixture = oidc_browser_fixture(false).await;
    prepare(&fixture, "prepared", Some("another@example.test")).await;
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-unmatched-jit").await;
    assert!(session_cookie(&response).is_some());
    assert_eq!(fixture.store.list_principals().await.unwrap().len(), 2);
    assert!(
        fixture
            .store
            .microsoft_enrollment("prepared")
            .await
            .unwrap()
            .is_some()
    );
    let audit = login_success_audit(&fixture, "precreated-unmatched-jit");
    assert_eq!(audit["jitCreated"], true);
    assert_eq!(audit["displayNameUpdated"], false);
    assert!(audit.get("enrollmentId").is_none());
}

#[tokio::test]
async fn disabled_match_and_incomplete_groups_do_not_bind_or_fall_back_to_jit() {
    let fixture = oidc_browser_fixture(false).await;
    prepare(&fixture, "prepared", Some("ada@example.test")).await;
    status(&fixture, "prepared", "disabled").await;
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-disabled").await;
    assert_callback_error(&response, "oidc_admission_denied", "precreated-disabled");
    status(&fixture, "prepared", "active").await;
    let mut malformed = FakeTokenClaims::valid(FIXED_NOW);
    malformed.groups = FakeGroupClaims::Malformed;
    fixture.provider.set_next_claims(malformed);
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "malformed-pending").await;
    assert_callback_error(
        &response,
        "oidc_group_claims_incomplete",
        "malformed-pending",
    );
    assert_eq!(fixture.store.list_principals().await.unwrap().len(), 1);
    assert!(
        fixture
            .store
            .microsoft_enrollment("prepared")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .store
            .list_login_methods("prepared")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fixture
            .store
            .principal("prepared")
            .await
            .unwrap()
            .display_name
            .as_deref(),
        Some("Prepared display name")
    );
    let mut overage = FakeTokenClaims::valid(FIXED_NOW + 1);
    overage.groups = FakeGroupClaims::Overage;
    fixture.provider.set_next_claims(overage);
    let flow = start_browser_login(&fixture, None).await;
    assert_signed_in(&finish_browser_login(&fixture, &flow, "overage-pending").await);
    assert!(
        fixture
            .store
            .microsoft_enrollment("prepared")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fixture
            .store
            .microsoft_membership("prepared")
            .await
            .unwrap()
            .unwrap()
            .groups_received,
        Some(false)
    );
}

#[tokio::test]
async fn immutable_subject_precedes_pending_email_including_disabled_identity_refusal() {
    let fixture = fixture_without_jit().await;
    prepare(&fixture, "prepared", Some("ada@example.test")).await;
    prepare(&fixture, "established", None).await;
    fixture
        .store
        .link_oidc_login_method(OidcLoginMethodLinkRequest {
            principal_id: "established".into(),
            user_object_id: USER_OBJECT_ID.into(),
            actor: "administrator".into(),
        })
        .await
        .unwrap();
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-established").await;
    assert!(session_cookie(&response).is_some());
    assert!(
        fixture
            .store
            .microsoft_enrollment("prepared")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        fixture
            .store
            .principal("established")
            .await
            .unwrap()
            .display_name
            .as_deref(),
        Some("Ada Lovelace")
    );
    status(&fixture, "established", "disabled").await;
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-established-disabled").await;
    assert_callback_error(
        &response,
        "oidc_admission_denied",
        "precreated-established-disabled",
    );
    assert!(
        fixture
            .store
            .microsoft_enrollment("prepared")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .store
            .list_login_methods("prepared")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn concurrent_identities_only_bind_one_prepared_account() {
    let fixture = fixture_without_jit().await;
    prepare(&fixture, "prepared", Some("ada@example.test")).await;
    default_group(&fixture, "initial-group").await;
    let first = start_browser_login(&fixture, None).await;
    let mut claims = FakeTokenClaims::valid(FIXED_NOW);
    claims.user_object_id = "cccccccc-cccc-4ccc-8ccc-ccccccccccc4".into();
    fixture.provider.set_next_claims(claims);
    let second = start_browser_login(&fixture, None).await;
    let (first, second) = tokio::join!(
        finish_browser_login(&fixture, &first, "precreated-race-one"),
        finish_browser_login(&fixture, &second, "precreated-race-two"),
    );
    assert_eq!(
        [&first, &second]
            .iter()
            .filter(|r| session_cookie(r).is_some())
            .count(),
        1
    );
    assert_eq!(
        fixture
            .store
            .list_login_methods("prepared")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(fixture.store.list_principals().await.unwrap().len(), 1);
    assert_eq!(
        fixture
            .store
            .group_members("initial-group")
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        fixture
            .store
            .microsoft_enrollment("prepared")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn concurrent_callbacks_for_one_identity_consume_pending_and_defaults_once() {
    let fixture = fixture_without_jit().await;
    prepare(&fixture, "prepared", Some("ada@example.test")).await;
    default_group(&fixture, "initial-group").await;
    let first = start_browser_login(&fixture, None).await;
    let second = start_browser_login(&fixture, None).await;
    let (first, second) = tokio::join!(
        finish_browser_login(&fixture, &first, "precreated-same-one"),
        finish_browser_login(&fixture, &second, "precreated-same-two"),
    );
    assert!(
        [&first, &second]
            .iter()
            .any(|r| session_cookie(r).is_some())
    );
    let records = super::super::read_audit_records(&fixture.audit_path);
    let successes: Vec<_> = records
        .iter()
        .filter(|r| r["action"] == "oidc.login.succeeded")
        .map(|r| &r["providerAudit"]["oidc"])
        .collect();
    assert_eq!(
        successes
            .iter()
            .filter(|r| r.get("enrollmentId").is_some())
            .count(),
        1
    );
    assert_eq!(
        successes
            .iter()
            .filter(|r| r["autoEnrolledGroupIds"] == json!(["initial-group"]))
            .count(),
        1
    );
    assert_eq!(
        fixture
            .store
            .list_login_methods("prepared")
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn administrator_edit_and_cancel_during_flow_preserve_current_reservation() {
    for cancel in [false, true] {
        let fixture = fixture_without_jit().await;
        let enrollment = prepare(&fixture, "prepared", Some("ada@example.test"))
            .await
            .microsoft_enrollment
            .unwrap();
        let flow = start_browser_login(&fixture, None).await;
        if cancel {
            fixture
                .store
                .cancel_microsoft_enrollment(MicrosoftEnrollmentCancelRequest {
                    principal_id: "prepared".into(),
                    enrollment_id: enrollment.enrollment_id,
                    expected_revision: enrollment.revision,
                    actor: "administrator".into(),
                })
                .await
                .unwrap();
        } else {
            fixture
                .store
                .update_microsoft_enrollment(MicrosoftEnrollmentUpdateRequest {
                    principal_id: "prepared".into(),
                    enrollment_id: enrollment.enrollment_id,
                    expected_revision: enrollment.revision,
                    email: "replacement@example.test".into(),
                    provider_generation: fixture
                        .store
                        .oidc_provider_state()
                        .await
                        .unwrap()
                        .unwrap()
                        .config_generation,
                    actor: "administrator".into(),
                })
                .await
                .unwrap();
        }
        let response = finish_browser_login(&fixture, &flow, "precreated-edited-flow").await;
        assert_callback_error(&response, "oidc_admission_denied", "precreated-edited-flow");
        assert!(
            fixture
                .store
                .list_login_methods("prepared")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fixture
                .store
                .microsoft_enrollment("prepared")
                .await
                .unwrap()
                .is_some(),
            !cancel
        );
    }
}

#[tokio::test]
async fn browser_session_failure_rolls_back_binding_name_and_first_groups() {
    let fixture = fixture_without_jit().await;
    prepare(&fixture, "prepared", Some("ada@example.test")).await;
    default_group(&fixture, "initial-group").await;
    let connection = fixture.store.pg_client().await;
    connection.batch_execute("CREATE FUNCTION main.reject_precreated_session() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
            RAISE EXCEPTION 'injected-session-failure' USING ERRCODE = '58000';
         END $$;
         CREATE TRIGGER reject_precreated_session BEFORE INSERT ON main.browser_sessions
         FOR EACH ROW EXECUTE FUNCTION main.reject_precreated_session();").await.unwrap();
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-session-failure").await;
    assert_callback_error(&response, "oidc_unavailable", "precreated-session-failure");
    assert!(
        fixture
            .store
            .microsoft_enrollment("prepared")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .store
            .list_login_methods("prepared")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        fixture
            .store
            .group_members("initial-group")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fixture
            .store
            .principal("prepared")
            .await
            .unwrap()
            .display_name
            .as_deref(),
        Some("Prepared display name")
    );
    connection.batch_execute("DROP TRIGGER reject_precreated_session ON main.browser_sessions; DROP FUNCTION main.reject_precreated_session();").await
        .unwrap();
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-session-retry").await;
    assert!(session_cookie(&response).is_some());
    assert_eq!(
        login_success_audit(&fixture, "precreated-session-retry")["autoEnrolledGroupIds"],
        json!(["initial-group"])
    );
}

#[tokio::test]
async fn provider_reload_invalidates_pending_flow_without_consuming_enrollment() {
    let fixture = fixture_without_jit().await;
    prepare(&fixture, "prepared", Some("ada@example.test")).await;
    fixture
        .store
        .patch_principal_access(
            agent_access_core::PrincipalAccessPatchRequest {
                principal_id: "prepared".into(),
                role: Some(PrincipalRole::Admin),
                self_service_enabled: None,
                agent_token_issuance: None,
                actor: "administrator".into(),
            },
            &ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let flow = start_browser_login(&fixture, None).await;
    let mut config = fixture.config.clone();
    config.browser_auth.oidc.microsoft.jit_provisioning = true;
    fixture.broker.reload_config(&config).await;
    let response = finish_browser_login(&fixture, &flow, "precreated-reloaded-flow").await;
    assert!(session_cookie(&response).is_none());
    assert!(
        fixture
            .store
            .microsoft_enrollment("prepared")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .store
            .list_login_methods("prepared")
            .await
            .unwrap()
            .is_empty()
    );
}

async fn fixture_deriving_account_usernames() -> OidcBrowserFixture {
    oidc_browser_fixture_custom(
        false,
        false,
        temp_path("microsoft-oidc-account-usernames.audit.jsonl"),
        |config| config.usernames.email_domains = vec!["example.test".to_string()],
    )
    .await
}

#[tokio::test]
async fn first_microsoft_sign_in_records_the_account_username_it_derived() {
    let fixture = fixture_deriving_account_usernames().await;
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "account-username-first-microsoft").await;
    assert!(session_cookie(&response).is_some());
    let principal = fixture.store.list_principals().await.unwrap().remove(0);
    let name = fixture
        .store
        .principal_account_username(&principal.principal_id)
        .await
        .unwrap()
        .name
        .unwrap();
    assert_eq!(name.account_username, "ada");
    let audit = login_success_audit(&fixture, "account-username-first-microsoft");
    assert_eq!(audit["jitCreated"], true);
    assert_eq!(
        audit["derivedAccountUsername"],
        json!({
            "accountUsername": "ada",
            "usernameIncarnation": name.incarnation,
            "origin": "derived",
            "state": "usable",
        })
    );

    // A later sign-in derives nothing and records nothing about a name.
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "account-username-second-microsoft").await;
    assert!(session_cookie(&response).is_some());
    let audit = login_success_audit(&fixture, "account-username-second-microsoft");
    assert!(audit.get("derivedAccountUsername").is_none());
    assert_eq!(audit["emailUpdated"], false);

    let conn = fixture.store.pg_client().await;
    conn.execute("INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by)
                  VALUES ('ak_old',$1,$2,'personal','portal',$3,'2020-01-01T00:00:00Z',$2)", &[&"h".repeat(43), &principal.principal_id, &name.incarnation]).await.unwrap();
    conn.execute(
        "INSERT INTO access_key_type_links VALUES ('ak_old','inference',0)",
        &[],
    )
    .await
    .unwrap();
    let mut claims = FakeTokenClaims::valid(FIXED_NOW + 1);
    claims.email = Some("renamed@example.test".into());
    fixture.provider.set_next_claims(claims);
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "account-profile-update").await;
    let cookie = session_cookie(&response).unwrap();
    let audit = login_success_audit(&fixture, "account-profile-update");
    assert_eq!(audit["emailUpdated"], true);
    assert!(audit.get("accountUsername").is_none());
    assert_eq!(
        fixture
            .store
            .principal(&principal.principal_id)
            .await
            .unwrap()
            .email
            .as_deref(),
        Some("renamed@example.test")
    );
    let view = fixture
        .store
        .principal_account_username(&principal.principal_id)
        .await
        .unwrap();
    assert_eq!(view.name.as_ref(), Some(&name));
    assert_eq!(view.live_keys, 1);
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/me")
                .extension(ConnectInfo(
                    "127.0.0.1:43412".parse::<SocketAddr>().unwrap(),
                ))
                .header(agent_access_provider::REQUEST_ID_HEADER, "username-notice")
                .header("Host", "broker.example.test")
                .header("Cookie", cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await["accountUsernameNotice"],
        Value::Null
    );

    let holder = prepare(&fixture, "other", None).await;
    let held = fixture
        .store
        .set_account_username(&holder.principal_id, "profile", "administrator")
        .await
        .unwrap()
        .unwrap()
        .after
        .unwrap();
    let mut claims = FakeTokenClaims::valid(FIXED_NOW + 2);
    claims.email = holder.email;
    fixture.provider.set_next_claims(claims);
    let flow = start_browser_login(&fixture, None).await;
    let response = finish_browser_login(&fixture, &flow, "account-username-collision").await;
    assert_signed_in(&response);
    let audit = login_success_audit(&fixture, "account-username-collision");
    assert!(audit.get("accountUsername").is_none());
    assert_eq!(
        fixture
            .store
            .principal_account_username(&principal.principal_id)
            .await
            .unwrap()
            .name,
        Some(name)
    );
    assert_eq!(
        fixture
            .store
            .principal_account_username(&holder.principal_id)
            .await
            .unwrap()
            .name,
        Some(held)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn microsoft_sign_in_keeps_a_committed_initial_assignment_when_the_audit_write_fails() {
    let fixture = oidc_browser_fixture_custom(
        false,
        false,
        temp_path("microsoft-assignment-audit-failure.audit.sqlite"),
        |config| config.usernames.email_domains = vec!["listed.test".into()],
    )
    .await;
    let first = start_browser_login(&fixture, None).await;
    assert_signed_in(&finish_browser_login(&fixture, &first, "before-assignment").await);
    let principal = fixture.store.list_principals().await.unwrap().remove(0);
    assert!(
        fixture
            .store
            .principal_account_username(&principal.principal_id)
            .await
            .unwrap()
            .name
            .is_none()
    );
    assert!(
        login_success_audit(&fixture, "before-assignment")
            .get("derivedAccountUsername")
            .is_none()
    );
    let connection = rusqlite::Connection::open(&fixture.audit_path).unwrap();
    connection.execute_batch(&format!(
        "CREATE TRIGGER refuse_login_audit BEFORE INSERT ON audit_events WHEN NEW.action = '{}' BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        crate::handlers::management::audit_actions::OIDC_LOGIN_SUCCEEDED,
    )).unwrap();
    let mut claims = FakeTokenClaims::valid(FIXED_NOW + 1);
    claims.email = Some("new@listed.test".into());
    fixture.provider.set_next_claims(claims);
    let flow = start_browser_login(&fixture, None).await;
    let captured = super::super::install_trace_capture().start();
    let response = captured
        .run(finish_browser_login(
            &fixture,
            &flow,
            "assignment-audit-failure",
        ))
        .await;
    assert_signed_in(&response);
    let username = fixture
        .store
        .principal_account_username(&principal.principal_id)
        .await
        .unwrap()
        .name
        .unwrap();
    assert_eq!(username.account_username, "new");
    let records = super::super::read_audit_records(&fixture.audit_path);
    assert!(!records.iter().any(
        |record| record["agentRequestId"] == "assignment-audit-failure"
            && record["action"] == crate::handlers::management::audit_actions::OIDC_LOGIN_SUCCEEDED
    ));
    let events = captured.take_events();
    let callback = events
        .iter()
        .find(|event| {
            event["event"] == "oidc_claims_observed"
                && event["agentRequestId"] == "assignment-audit-failure"
        })
        .unwrap();
    assert!(
        callback["brokerRequestId"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
    assert_eq!(callback["admissionOutcome"], "succeeded");
    let cookie = session_cookie(&response).unwrap();
    let token = cookie.strip_prefix("aab_session=").unwrap();
    assert!(!serde_json::to_string(&events).unwrap().contains(token));
    assert!(!serde_json::to_string(&records).unwrap().contains(token));
}

#[tokio::test]
async fn a_cancelled_microsoft_sign_in_still_audits_the_name_it_allocated() {
    let fixture = fixture_deriving_account_usernames().await;
    let flow = start_browser_login(&fixture, None).await;
    let state = fixture.broker.state();
    let barrier = Arc::new(crate::state::McpBlockingBarrier::default());
    *state.sign_in_completion_barrier.lock().unwrap() = Some(barrier.clone());
    let callback = Url::parse(&flow.callback_uri).unwrap();
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("{}?{}", callback.path(), callback.query().unwrap()))
        .extension(ConnectInfo(
            "127.0.0.1:43411".parse::<SocketAddr>().unwrap(),
        ))
        .header(
            agent_access_provider::REQUEST_ID_HEADER,
            "account-username-cancelled-microsoft",
        )
        .header("Host", "broker.example.test")
        .header("Cookie", flow.binding_cookie.clone())
        .body(Body::empty())
        .unwrap();
    let app = fixture.app.clone();
    let waiter = tokio::spawn(async move { app.oneshot(request).await });
    // The code exchange and token validation are done; the store completion
    // has not begun.
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        barrier.reached.notified(),
    )
    .await
    .expect("the sign-in owner reaches its store completion");
    assert!(fixture.store.list_principals().await.unwrap().is_empty());
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    barrier.release();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        barrier.completed.notified(),
    )
    .await
    .expect("the sign-in owner finishes without its waiter");
    *state.sign_in_completion_barrier.lock().unwrap() = None;

    let principal = fixture.store.list_principals().await.unwrap().remove(0);
    let name = fixture
        .store
        .principal_account_username(&principal.principal_id)
        .await
        .unwrap()
        .name
        .unwrap();
    assert_eq!(name.account_username, "ada");
    let audit = login_success_audit(&fixture, "account-username-cancelled-microsoft");
    assert_eq!(
        audit["derivedAccountUsername"]["usernameIncarnation"],
        json!(name.incarnation)
    );
}
