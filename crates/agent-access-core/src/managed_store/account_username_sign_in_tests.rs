#[tokio::test]
async fn microsoft_sign_in_names_a_person_at_creation_and_whenever_they_hold_no_name() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    store.configure_account_usernames(crate::AccountUsernamePolicy::for_test(
        &["example.com"],
        &[],
        &[],
    ));
    let provider = enrollment_fixture(&store).await;
    let now = normalized_now_string();
    let hasher = broker_token_hasher_for_test(75);
    let sign_in = async |flow: u64, user: &str, principal: &str, email: &str| {
        let mut request = test_oidc_completion_request(
            flow,
            provider.config_generation,
            user,
            principal,
            &[TEST_EXTERNAL_GROUP_A],
            &now,
        );
        request.email = Some(email.to_string());
        let outcome = store.complete_oidc_login(&hasher, request).await.unwrap();
        let OidcCompletionOutcome::Succeeded { result, .. } = outcome else {
            panic!("expected a successful sign-in")
        };
        *result
    };

    // A person created by their first Microsoft sign-in is named in the
    // transaction that creates them, from the profile email it stores.
    let created = sign_in(1, TEST_OIDC_USER, "usr-dana", "Dana@example.com").await;
    let derived = created.derived_account_username.unwrap();
    assert_eq!(derived.account_username, "dana");
    assert_eq!(derived.assigned_by, "oidc-microsoft");
    assert_eq!(
        store
            .principal_account_username("usr-dana")
            .await
            .unwrap()
            .name,
        Some(derived.clone())
    );
    assert_eq!(
        store
            .principal_account_username("usr-dana")
            .await
            .unwrap()
            .mode,
        Some(AccountUsernameMode::FromEmail)
    );
    // A later sign-in of a person who holds a name derives nothing, and
    // neither does one of a person an administrator left without a name.
    assert!(
        sign_in(2, TEST_OIDC_USER, "unused", "Dana@example.com")
            .await
            .derived_account_username
            .is_none()
    );
    store
        .set_account_username_setting("usr-dana", &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    assert!(
        sign_in(5, TEST_OIDC_USER, "unused", "Dana@example.com")
            .await
            .derived_account_username
            .is_none()
    );
    assert_eq!(
        store
            .principal_account_username("usr-dana")
            .await
            .unwrap()
            .name,
        None
    );

    // An account that follows its email and holds no name, here because it
    // was created before the domain was listed, is named at its Microsoft
    // sign-in, from the email refreshed from the validated token.
    store.configure_account_usernames(crate::AccountUsernamePolicy::default());
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: "usr-erin".into(),
                kind: "user".into(),
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "admin".into(),
                role: crate::PrincipalRole::User,
                self_service_enabled: None,
                agent_token_issuance: test_principal_issuance(
                    PrincipalAgentTokenIssuance::Disabled,
                ),
            },
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    store
        .link_oidc_login_method(OidcLoginMethodLinkRequest {
            principal_id: "usr-erin".into(),
            user_object_id: TEST_OIDC_USER_TWO.into(),
            actor: "admin".into(),
        })
        .await
        .unwrap();
    store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "usr-erin".into(),
            display_name: None,
            email: Some(Some("erin@example.com".into())),
            status: None,
        })
        .await
        .unwrap();
    assert_eq!(
        store
            .principal_account_username("usr-erin")
            .await
            .unwrap()
            .name,
        None
    );
    store.configure_account_usernames(crate::AccountUsernamePolicy::for_test(
        &["example.com"],
        &[],
        &[],
    ));
    let first = sign_in(3, TEST_OIDC_USER_TWO, "unused", "someone.else@example.com").await;
    assert_eq!(first.principal.principal_id, "usr-erin");
    let derived = first.account_username_change.unwrap().after.unwrap();
    assert_eq!(derived.account_username, "someone.else");
    assert_eq!(derived.assigned_by, "oidc-microsoft");
    assert!(
        sign_in(4, TEST_OIDC_USER_TWO, "unused", "someone.else@example.com")
            .await
            .derived_account_username
            .is_none()
    );
    // No sign-in found or merged an account by email.
    assert_eq!(store.principal_count().await.unwrap(), 2);
}

#[tokio::test]
async fn microsoft_email_changes_at_sign_in_respect_username_controls_and_existing_keys() {
    for (case, email, email_updated) in [
        ("held", "claimed@example.test", true),
        ("reserved", "root@example.test", true),
        ("confirmation", "existing@example.test", true),
        ("unlisted", "ada@elsewhere.test", true),
        ("manual", "changed@example.test", true),
        ("unusable", "not-an-email", false),
        ("unchanged", "ada@example.test", false),
        ("delisted", "Ada@Example.Test", false),
    ] {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        store.configure_account_usernames(crate::AccountUsernamePolicy::for_test(
            &["example.test"],
            &["root"],
            &["existing"],
        ));
        let provider = enrollment_fixture(&store).await;
        let hasher = broker_token_hasher_for_test(75);
        let sign_in = async |flow, user, principal, email: &str| {
            let mut request = test_oidc_completion_request(
                flow,
                provider.config_generation,
                user,
                principal,
                &[TEST_EXTERNAL_GROUP_A],
                &normalized_now_string(),
            );
            request.email = Some(email.to_owned());
            let OidcCompletionOutcome::Succeeded { result, .. } =
                store.complete_oidc_login(&hasher, request).await.unwrap()
            else {
                panic!("{case}: sign-in failed")
            };
            result
        };
        let signer = sign_in(1, TEST_OIDC_USER, "signer", "ada@example.test").await;
        let holder = sign_in(2, TEST_OIDC_USER_TWO, "holder", "claimed@example.test").await;
        let before = signer.derived_account_username.unwrap();
        let types = crate::AccessKeyTypes::for_test([crate::AccessKeyType {
            id: "own".into(),
            display_name: "Own".into(),
            description: None,
            lifetime_options: vec!["1h".into()],
            default_lifetime: "1h".into(),
            self_service: true,
        }]);
        store
            .set_principal_access_key_types_for_test("signer", &["own"], &[], &types)
            .await;
        let key = store
            .mint_portal_access_key(
                &hasher,
                &types,
                &PortalAccessKeyRequest {
                    principal_id: "signer".into(),
                    session_token_id: signer.session.record.token_id,
                    name: "personal".into(),
                    access_key_types: vec!["own".into()],
                    lifetime: "1h".into(),
                },
            )
            .await
            .unwrap()
            .unwrap();
        if case == "manual" {
            store
                .set_account_username_setting("signer", &AccountUsernameSetting::Manual, "admin")
                .await
                .unwrap()
                .unwrap();
        } else if case == "delisted" {
            store.configure_account_usernames(crate::AccountUsernamePolicy::default());
        }

        let signed_in = sign_in(3, TEST_OIDC_USER, "unused", email).await;
        assert_eq!(signed_in.email_updated, email_updated, "{case}");
        let expected_email = if email_updated {
            email
        } else {
            "ada@example.test"
        };
        assert_eq!(
            signed_in.principal.email.as_deref(),
            Some(expected_email),
            "{case}"
        );
        assert_eq!(
            store
                .principal_account_username("holder")
                .await
                .unwrap()
                .name,
            holder.derived_account_username,
            "{case}"
        );
        let view = store.principal_account_username("signer").await.unwrap();
        let active = matches!(
            store
                .resolve_access_key(&hasher, &types, &|_| None, &key.key)
                .await
                .unwrap(),
            AccessKeyResolution::Active(_)
        );
        assert!(active, "{case}");
        assert_eq!(view.name.as_ref(), Some(&before), "{case}");
        assert!(
            !signed_in
                .account_username_change
                .is_some_and(|change| change.changed()),
            "{case}"
        );
    }
}

/// A group a person holds only by Microsoft group evidence is not a group of
/// their access keys: it is not returned by a resolution and what the
/// group allows is not allowed to them. The same group held by local
/// membership is returned and counts.
#[tokio::test]
async fn directory_evidence_membership_is_neither_returned_nor_counted_for_access_key_types() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    store.configure_account_usernames(crate::AccountUsernamePolicy::for_test(
        &["example.com"],
        &[],
        &[],
    ));
    // The local group `mapped` is bound to a Microsoft group.
    let provider = enrollment_fixture(&store).await;
    let hasher = broker_token_hasher_for_test(76);
    let mut request = test_oidc_completion_request(
        1,
        provider.config_generation,
        TEST_OIDC_USER,
        "usr-dana",
        &[TEST_EXTERNAL_GROUP_A],
        &normalized_now_string(),
    );
    request.email = Some("dana@example.com".to_string());
    let OidcCompletionOutcome::Succeeded { result, .. } =
        store.complete_oidc_login(&hasher, request).await.unwrap()
    else {
        panic!("expected a successful sign-in")
    };
    // Dana is in `mapped` for the Broker's own policy, by evidence alone.
    assert!(result.membership.groups.contains(&"mapped".to_string()));
    let mapped = result
        .membership
        .details
        .iter()
        .find(|detail| detail.group_id == "mapped")
        .unwrap();
    assert!(mapped.effective && mapped.local.is_none() && !mapped.microsoft.is_empty());

    let access_key_type = |id: &str| crate::AccessKeyType {
        id: id.into(),
        display_name: id.into(),
        description: None,
        lifetime_options: vec!["600s".into(), "1h".into()],
        default_lifetime: "1h".into(),
        self_service: true,
    };
    let access_key_types =
        crate::AccessKeyTypes::for_test([access_key_type("own"), access_key_type("members")]);
    // Dana's account allows `own`; `members` is allowed only by `mapped`.
    store
        .set_principal_access_key_types_for_test("usr-dana", &["own"], &[], &access_key_types)
        .await;
    store
        .set_group_access_key_types_for_test("mapped", &["members"], &access_key_types)
        .await;
    let mint = async |ids: &[&str]| {
        store
            .mint_portal_access_key(
                &hasher,
                &access_key_types,
                &PortalAccessKeyRequest {
                    principal_id: "usr-dana".into(),
                    session_token_id: result.session.record.token_id.clone(),
                    name: "laptop".into(),
                    access_key_types: ids.iter().map(|id| (*id).to_string()).collect(),
                    lifetime: "600s".into(),
                },
            )
            .await
            .unwrap()
    };
    let options = async |store: &ManagedStore| {
        store
            .portal_access_key_options(&access_key_types, "usr-dana")
            .await
            .unwrap()
            .access_key_types
            .into_iter()
            .map(|access_key_type| access_key_type.id)
            .collect::<Vec<_>>()
    };
    let resolve = async |token: &str| match store
        .resolve_access_key(&hasher, &access_key_types, &|_| None, token)
        .await
        .unwrap()
    {
        AccessKeyResolution::Active(facts) => *facts,
        AccessKeyResolution::Inactive(inactive) => panic!("inactive: {:?}", inactive.reason),
    };

    // What the group allows is not allowed to her by evidence.
    let refused = mint(&["members"]).await.unwrap_err();
    assert_eq!(refused.refusal, AccessKeyRefusal::AccessKeyTypeNotEligible);
    assert_eq!(refused.access_key_type.as_deref(), Some("members"));
    assert_eq!(options(&store).await, ["own"]);
    assert_eq!(
        store
            .access_key_type_policy(&access_key_types, "usr-dana")
            .await
            .unwrap()
            .access_key_types
            .iter()
            .map(|decision| (decision.access_key_type.as_str(), decision.source))
            .collect::<Vec<_>>(),
        [
            ("members", crate::AccessKeyTypeSource::None),
            ("own", crate::AccessKeyTypeSource::Account),
        ]
    );
    // Her token carries no group she holds by evidence only.
    let token = mint(&["own"]).await.unwrap();
    let facts = resolve(&token.key).await;
    assert_eq!(facts.subject.id, "dana");
    assert_eq!(facts.groups, Vec::<String>::new());

    // Local membership of the same group is returned and counts.
    store
        .add_group("usr-dana", "mapped", "admin")
        .await
        .unwrap();
    assert_eq!(resolve(&token.key).await.groups, ["mapped"]);
    assert_eq!(options(&store).await, ["members", "own"]);
    let member = mint(&["members"]).await.unwrap();
    assert_eq!(
        resolve(&member.key)
            .await
            .access_key_types
            .iter()
            .map(|access_key_type| access_key_type.name.as_str())
            .collect::<Vec<_>>(),
        ["members"]
    );
    // Without it the access key type is gone again, evidence or not.
    store.remove_group("usr-dana", "mapped").await.unwrap();
    assert!(matches!(
        store
            .resolve_access_key(&hasher, &access_key_types, &|_| None, &member.key).await
            .unwrap(),
        AccessKeyResolution::Inactive(inactive)
            if inactive.reason == AccessKeyInactiveReason::NoAccessKeyType
    ));

    assert_directory_snapshot_membership(
        &store,
        &access_key_types,
        &token,
        &member,
        provider.config_generation,
        &hasher,
    )
    .await;
}

async fn assert_directory_snapshot_membership(
    off: &ManagedStore,
    types: &crate::AccessKeyTypes,
    own: &IssuedAccessKey,
    member: &IssuedAccessKey,
    generation: u64,
    hasher: &BrokerTokenHasher,
) {
    let on = off.clone().with_microsoft_directory(true);
    let cut = async |store: &ManagedStore| {
        store
            .begin_access_key_resolution_snapshot(types)
            .await
            .unwrap()
    };
    let check = async |view: AccessKeySnapshotCut, mapped: bool| {
        let scope = ["members".to_string(), "own".to_string()];
        let (bytes, count) = view
            .export(
                &scope,
                &scope,
                AccessKeySnapshotLimits {
                    max_candidates: 10,
                    max_entries: 10,
                    max_bytes: 16 * 1024,
                    deadline: std::time::Instant::now() + std::time::Duration::from_secs(10),
                },
            )
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let entries = json["entries"].as_array().unwrap();
        assert_eq!(count, if mapped { 2 } else { 1 });
        let own_entry = entries
            .iter()
            .find(|e| e["answer"]["keyId"] == own.record.key_id)
            .unwrap();
        let expected = if mapped { vec!["mapped"] } else { vec![] };
        assert_eq!(own_entry["answer"]["groups"], serde_json::json!(expected));
        assert_eq!(
            entries
                .iter()
                .any(|e| e["answer"]["keyId"] == member.record.key_id),
            mapped
        );
    };
    let check_point = async |store: &ManagedStore, mapped: bool| {
        let (_, answer) = store
            .resolve_access_key_ordered(hasher, types, &|_| None, &own.key)
            .await
            .unwrap();
        let AccessKeyResolution::Active(facts) = answer else {
            panic!("own key should resolve")
        };
        assert_eq!(facts.groups, if mapped { vec!["mapped"] } else { vec![] });
    };
    // Current sign-in evidence exists. The pre-publication handle and an off handle both exclude it.
    check(cut(off).await, false).await;
    check(cut(&on).await, false).await;
    check_point(&on, false).await;
    on.apply_directory_switch().await.unwrap();
    check(cut(&on).await, false).await;
    check_point(&on, false).await;
    let binding = on
        .directory_mappings(Some("mapped"), true)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let stamp = normalized_timestamp(Utc::now() + Duration::seconds(1));
    let refresh = async |sequence, users| {
        let read = MappingRead {
            binding_id: binding.binding_id.clone(),
            sequence,
            started: stamp.clone(),
            result: Ok(("Microsoft group".into(), users)),
        };
        on.apply_mapping_results(generation, &[read], &BTreeMap::new(), &stamp)
            .await
            .unwrap();
    };
    refresh(
        binding.read_seq + 1,
        vec![
            serde_json::from_value(serde_json::json!({"id":TEST_OIDC_USER,"accountEnabled":true}))
                .unwrap(),
        ],
    )
    .await;
    check(cut(&on).await, true).await;
    check_point(&on, true).await;
    check(cut(off).await, false).await;
    check_point(off, false).await;
    let before_removal = cut(&on).await;
    refresh(binding.read_seq + 2, Vec::new()).await;
    check(before_removal, true).await;
    check(cut(&on).await, false).await;
    check_point(&on, false).await;
}
