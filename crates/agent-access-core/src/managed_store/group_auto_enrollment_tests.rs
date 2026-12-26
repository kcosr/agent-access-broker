/// Test databases are isolated. A permanent trigger here applies to all
/// pooled connections, including the connection chosen by the production call.
async fn reject_test_mutations(store: &ManagedStore, triggers: &str) {
    let client = store.pg_client().await;
    client
        .batch_execute(
            "CREATE FUNCTION main.reject_test_mutation() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN RAISE EXCEPTION 'test rejected mutation' USING ERRCODE='23514'; END $$;",
        )
        .await
        .unwrap();
    client.batch_execute(triggers).await.unwrap();
}

fn enrollment_group_request(group_id: &str, enabled: bool) -> GroupWriteRequest {
    GroupWriteRequest {
        agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
        group_id: group_id.into(),
        display_name: None,
        description: None,
        auto_enroll_new_microsoft_users: enabled,
        created_by: "admin".into(),
    }
}

fn enrollment_group_patch(group_id: &str, enabled: Option<bool>) -> GroupPatchRequest {
    GroupPatchRequest {
        agent_token_issuance: None,
        group_id: group_id.into(),
        display_name: None,
        description: None,
        status: None,
        auto_enroll_new_microsoft_users: enabled,
        updated_by: "enrollment-admin".into(),
    }
}

async fn enrollment_fixture(store: &ManagedStore) -> OidcProviderStateRecord {
    let provider = reconcile_test_oidc_provider(store, true, 3_600, "auto-enrollment").await;
    store
        .create_group(
            enrollment_group_request("mapped", false),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    store
        .create_external_group_binding(ExternalGroupBindingCreateRequest {
            external_group_id: TEST_EXTERNAL_GROUP_A.into(),
            group_id: "mapped".into(),
            actor: "admin".into(),
        })
        .await
        .unwrap();
    provider
}

fn enrollment_succeeded(
    outcome: OidcCompletionOutcome,
    expected_jit: bool,
) -> OidcCompleteLoginResult {
    let OidcCompletionOutcome::Succeeded {
        result,
        jit_created,
    } = outcome
    else {
        panic!("expected successful enrollment")
    };
    assert_eq!(jit_created, expected_jit);
    *result
}

#[tokio::test]
async fn group_auto_enrollment_settings_capture_changes_and_noop_writes_nothing() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let off = store
        .create_group_with_effect(
            enrollment_group_request("off", false),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert!(!off.group.auto_enroll_new_microsoft_users);
    assert!(off.auto_enrollment_change.is_none());
    let on = store
        .create_group_with_effect(
            enrollment_group_request("on", true),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert_eq!(
        on.auto_enrollment_change,
        Some(GroupAutoEnrollmentChange {
            previous: false,
            current: true
        })
    );
    assert_eq!(
        serde_json::to_value(&on.group).unwrap()["autoEnrollNewMicrosoftUsers"],
        true
    );
    assert!(
        store
            .list_groups()
            .await
            .unwrap()
            .iter()
            .find(|g| g.group_id == "on")
            .unwrap()
            .auto_enroll_new_microsoft_users
    );

    // An update trigger catches even a same-value UPDATE, independently of
    // filesystem timestamps and the precision of updated_at.
    reject_test_mutations(
        &store,
        "CREATE TRIGGER reject_enrollment_noop BEFORE UPDATE ON groups
         FOR EACH ROW WHEN (OLD.group_id = 'on') EXECUTE FUNCTION main.reject_test_mutation();",
    )
    .await;
    let unchanged = store
        .patch_group_with_effect(
            enrollment_group_patch("on", Some(true)),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert_eq!(unchanged.group, on.group);
    assert!(unchanged.auto_enrollment_change.is_none());
    store
        .pg_client()
        .await
        .batch_execute("DROP TRIGGER reject_enrollment_noop ON groups;")
        .await
        .unwrap();

    let changed = store
        .patch_group_with_effect(
            enrollment_group_patch("on", Some(false)),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert_eq!(
        changed.auto_enrollment_change,
        Some(GroupAutoEnrollmentChange {
            previous: true,
            current: false
        })
    );
    assert_eq!(
        changed.group.updated_by.as_deref(),
        Some("enrollment-admin")
    );
    assert!(!changed.group.auto_enroll_new_microsoft_users);
    assert!(matches!(
        store
            .patch_group(
                enrollment_group_patch("on", None),
                &test_execution_contexts()
            )
            .await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
}

#[tokio::test]
async fn group_auto_enrollment_is_once_only_local_and_resumes_for_future_accounts() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let provider = enrollment_fixture(&store).await;
    for name in ["z-baseline", "a-baseline", "paused"] {
        store
            .create_group(
                enrollment_group_request(name, true),
                &test_execution_contexts(),
            )
            .await
            .unwrap();
    }
    store
        .patch_group(
            enrollment_group_patch("mapped", Some(true)),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    let mut pause = enrollment_group_patch("paused", None);
    pause.status = Some("disabled".into());
    assert!(
        store
            .patch_group(pause, &test_execution_contexts())
            .await
            .unwrap()
            .auto_enroll_new_microsoft_users
    );
    let now = normalized_now_string();
    let hasher = broker_token_hasher_for_test(74);
    let first = enrollment_succeeded(
        store
            .complete_oidc_login(
                &hasher,
                test_oidc_completion_request(
                    1,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "first",
                    &[TEST_EXTERNAL_GROUP_A],
                    &now,
                ),
            )
            .await
            .unwrap(),
        true,
    );
    assert_eq!(
        first.auto_enrolled_group_ids,
        ["a-baseline", "mapped", "z-baseline"]
    );
    assert_eq!(first.membership.groups, first.auto_enrolled_group_ids);
    assert_eq!(first.principal.role, crate::PrincipalRole::User);
    let mapped = first
        .membership
        .details
        .iter()
        .find(|d| d.group_id == "mapped")
        .unwrap();
    assert_eq!(mapped.source, "local_and_microsoft");
    for group in &first.auto_enrolled_group_ids {
        let member = store.group_members(group).await.unwrap().remove(0);
        assert_eq!(member.created_at.as_deref(), Some(now.as_str()));
        assert_eq!(member.created_by.as_deref(), Some("oidc-microsoft"));
    }
    let expired_at = normalized_timestamp(
        DateTime::parse_from_rfc3339(&now)
            .unwrap()
            .with_timezone(&Utc)
            + Duration::seconds(3_601),
    );
    let expired = store
        .effective_membership_at("first", &expired_at)
        .await
        .unwrap();
    assert_eq!(expired.groups, first.auto_enrolled_group_ids);
    assert!(expired.details.iter().all(|d| d.source == "local"));

    store
        .patch_group(
            enrollment_group_patch("a-baseline", Some(false)),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    store.remove_group("first", "z-baseline").await.unwrap();
    let mut resume = enrollment_group_patch("paused", None);
    resume.status = Some("active".into());
    store
        .patch_group(resume, &test_execution_contexts())
        .await
        .unwrap();
    let returning = enrollment_succeeded(
        store
            .complete_oidc_login(
                &hasher,
                test_oidc_completion_request(
                    2,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "unused",
                    &[],
                    &now,
                ),
            )
            .await
            .unwrap(),
        false,
    );
    assert!(returning.auto_enrolled_group_ids.is_empty());
    assert_eq!(returning.membership.groups, ["a-baseline", "mapped"]);
    assert!(
        returning
            .membership
            .details
            .iter()
            .all(|d| d.source == "local")
    );
    let second = enrollment_succeeded(
        store
            .complete_oidc_login(
                &hasher,
                test_oidc_completion_request(
                    3,
                    provider.config_generation,
                    TEST_OIDC_USER_TWO,
                    "second",
                    &[TEST_EXTERNAL_GROUP_A],
                    &now,
                ),
            )
            .await
            .unwrap(),
        true,
    );
    assert_eq!(
        second.auto_enrolled_group_ids,
        ["mapped", "paused", "z-baseline"]
    );
    assert_eq!(
        store.groups("first").await.unwrap(),
        ["a-baseline", "mapped"]
    );
}

#[tokio::test]
async fn group_auto_enrollment_never_bypasses_admission_and_zero_defaults_work() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let provider = enrollment_fixture(&store).await;
    store
        .create_group(
            enrollment_group_request("default", true),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    let hasher = broker_token_hasher_for_test(75);
    let now = normalized_now_string();
    let request = test_oidc_completion_request(
        1,
        provider.config_generation,
        TEST_OIDC_USER,
        "first",
        &[],
        &now,
    );
    assert!(
        matches!(store.complete_oidc_login(&hasher, request).await.unwrap(), OidcCompletionOutcome::Denied { reason } if reason == "no_mapped_group")
    );
    let mut request = test_oidc_completion_request(
        2,
        provider.config_generation,
        TEST_OIDC_USER,
        "first",
        &[TEST_EXTERNAL_GROUP_A],
        &now,
    );
    request.jit_provisioning = false;
    assert!(
        matches!(store.complete_oidc_login(&hasher, request).await.unwrap(), OidcCompletionOutcome::Denied { reason } if reason == "jit_disabled")
    );
    assert!(store.list_principals().await.unwrap().is_empty());
    assert!(store.group_members("default").await.unwrap().is_empty());
    store
        .patch_group(
            enrollment_group_patch("default", Some(false)),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    let created = enrollment_succeeded(
        store
            .complete_oidc_login(
                &hasher,
                test_oidc_completion_request(
                    3,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "first",
                    &[TEST_EXTERNAL_GROUP_A],
                    &now,
                ),
            )
            .await
            .unwrap(),
        true,
    );
    assert!(created.auto_enrolled_group_ids.is_empty());
    assert_eq!(created.membership.groups, ["mapped"]);
    assert_eq!(created.membership.details[0].source, "microsoft");
}

#[tokio::test]
async fn group_auto_enrollment_waits_for_first_microsoft_login_of_admin_linked_accounts() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let provider = enrollment_fixture(&store).await;
    store
        .create_group(
            enrollment_group_request("default", true),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    create_alice(&store).await;
    let passwords = local_password_hasher_for_test(76);
    let hasher = broker_token_hasher_for_test(77);
    store
        .enable_local_password(&passwords, local_write("first-password"))
        .await
        .unwrap();
    store
        .authenticate_local_password_session(
            &passwords,
            &hasher,
            local_change("first-password", false).verification,
            3600,
            None,
        )
        .await
        .unwrap();
    assert!(store.groups("alice").await.unwrap().is_empty());
    store
        .link_oidc_login_method(OidcLoginMethodLinkRequest {
            principal_id: "alice".into(),
            user_object_id: TEST_OIDC_USER.into(),
            actor: "admin".into(),
        })
        .await
        .unwrap();
    let result = enrollment_succeeded(
        store
            .complete_oidc_login(
                &hasher,
                test_oidc_completion_request(
                    1,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "unused",
                    &[TEST_EXTERNAL_GROUP_A],
                    &normalized_now_string(),
                ),
            )
            .await
            .unwrap(),
        false,
    );
    assert_eq!(result.auto_enrolled_group_ids, ["default"]);
    assert_eq!(result.membership.groups, ["default", "mapped"]);
    assert_eq!(store.group_members("default").await.unwrap().len(), 1);
}

#[tokio::test]
async fn group_auto_enrollment_unlinked_profile_match_creates_a_distinct_account() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let provider = enrollment_fixture(&store).await;
    store
        .create_group(
            enrollment_group_request("default", true),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    create_alice(&store).await;
    store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "alice".into(),
            display_name: None,
            email: Some(Some("oidc@example.com".into())),
            status: None,
        })
        .await
        .unwrap();
    let result = enrollment_succeeded(
        store
            .complete_oidc_login(
                &broker_token_hasher_for_test(78),
                test_oidc_completion_request(
                    1,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "new-user",
                    &[TEST_EXTERNAL_GROUP_A],
                    &normalized_now_string(),
                ),
            )
            .await
            .unwrap(),
        true,
    );
    assert_eq!(result.principal.principal_id, "new-user");
    assert_eq!(result.auto_enrolled_group_ids, ["default"]);
    assert!(store.groups("alice").await.unwrap().is_empty());
}

#[tokio::test]
async fn group_auto_enrollment_insert_failure_rolls_back_entire_new_account() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let provider = enrollment_fixture(&store).await;
    for name in ["a-default", "z-default"] {
        store
            .create_group(
                enrollment_group_request(name, true),
                &test_execution_contexts(),
            )
            .await
            .unwrap();
    }
    reject_test_mutations(&store, "CREATE TRIGGER reject_enrollment_insert BEFORE INSERT ON principal_groups
         FOR EACH ROW WHEN (NEW.group_id = 'z-default') EXECUTE FUNCTION main.reject_test_mutation();").await;
    let request = test_oidc_completion_request(
        1,
        provider.config_generation,
        TEST_OIDC_USER,
        "new-user",
        &[TEST_EXTERNAL_GROUP_A],
        &normalized_now_string(),
    );
    let hasher = broker_token_hasher_for_test(79);
    assert!(matches!(
        store.complete_oidc_login(&hasher, request.clone()).await,
        Err(ManagedStoreError::StorageFailure)
    ));
    {
        let conn = store.pg_client().await;
        for table in [
            "principals",
            "principal_identity_access",
            "principal_identity_tokens",
            "principal_login_methods",
            "principal_groups",
            "external_principal_groups",
            "oidc_membership_refresh_state",
            "broker_tokens",
        ] {
            let count: i64 = {
                let row = conn
                    .query_one(&format!("SELECT COUNT(*) FROM {table}"), &[])
                    .await
                    .unwrap();
                row.get(0)
            };
            assert_eq!(count, 0, "{table} must roll back");
        }
        conn.batch_execute("DROP TRIGGER reject_enrollment_insert ON principal_groups;")
            .await
            .unwrap();
    }
    // The flow watermark also rolled back, allowing the same request to commit.
    let created = enrollment_succeeded(
        store.complete_oidc_login(&hasher, request).await.unwrap(),
        true,
    );
    assert_eq!(created.auto_enrolled_group_ids, ["a-default", "z-default"]);
}

#[tokio::test]
async fn group_auto_enrollment_serializes_with_a_pending_admin_setting_change() {
    for enable in [false, true] {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let provider = enrollment_fixture(&store).await;
        store
            .create_group(
                enrollment_group_request("default", !enable),
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let other = store.for_reload();
        let tx = store.test_writer().await;
        assert_eq!(
            tx.execute(
                "UPDATE groups SET auto_enroll_new_microsoft_users = $1 WHERE group_id = 'default'",
                bind![enable]
            )
            .await
            .unwrap(),
            1
        );
        let completion = async {
            other
                .complete_oidc_login(
                    &broker_token_hasher_for_test(80),
                    test_oidc_completion_request(
                        1,
                        provider.config_generation,
                        TEST_OIDC_USER,
                        "new-user",
                        &[TEST_EXTERNAL_GROUP_A],
                        &normalized_now_string(),
                    ),
                )
                .await
                .unwrap()
        };
        let (outcome, ()) = tokio::join!(completion, commit_after_contender(tx));
        let result = enrollment_succeeded(outcome, true);
        let expected: Vec<&str> = if enable { vec!["default"] } else { vec![] };
        assert_eq!(result.auto_enrolled_group_ids, expected);
    }
}

#[tokio::test]
async fn group_auto_enrollment_creation_precedes_a_waiting_admin_setting_change() {
    for initially_enabled in [false, true] {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let provider = enrollment_fixture(&store).await;
        store
            .create_group(
                enrollment_group_request("default", initially_enabled),
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let admin_store = store.for_reload();

        // Pause the real callback on its first provider read, after it has
        // acquired the writer guard. Release it only after the administrator
        // is also blocked, specifically behind that callback.
        let mut observer = store.pg_client().await;
        let gate = observer.transaction().await.unwrap();
        gate.batch_execute("LOCK TABLE oidc_provider_state IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        let completion = async {
            store
                .complete_oidc_login(
                    &broker_token_hasher_for_test(81),
                    test_oidc_completion_request(
                        1,
                        provider.config_generation,
                        TEST_OIDC_USER,
                        "new-user",
                        &[TEST_EXTERNAL_GROUP_A],
                        &normalized_now_string(),
                    ),
                )
                .await
                .unwrap()
        };
        let admin = async {
            let wait = async |gate: &tokio_postgres::Transaction<'_>, with_admin: bool| {
                tokio::time::timeout(StdDuration::from_secs(3), async {
                    loop {
                        let blocked: bool = gate
                            .query_one(
                                "SELECT EXISTS (
                                SELECT FROM pg_locks c
                                 WHERE NOT c.granted AND c.relation='oidc_provider_state'::regclass
                                   AND pg_backend_pid()=ANY(pg_blocking_pids(c.pid))
                                   AND (NOT $1 OR EXISTS (
                                        SELECT FROM pg_locks a
                                         WHERE NOT a.granted AND a.locktype='advisory'
                                           AND c.pid=ANY(pg_blocking_pids(a.pid)))))",
                                &[&with_admin],
                            )
                            .await
                            .unwrap()
                            .get(0);
                        if blocked {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("callback and administrator must queue in order");
            };
            wait(&gate, false).await;
            let patch = async {
                admin_store
                    .patch_group_with_effect(
                        enrollment_group_patch("default", Some(!initially_enabled)),
                        &test_execution_contexts(),
                    )
                    .await
                    .unwrap()
            };
            let release = async {
                wait(&gate, true).await;
                gate.commit().await.unwrap();
            };
            tokio::join!(patch, release).0
        };
        let (outcome, changed) = tokio::join!(completion, admin);
        let result = enrollment_succeeded(outcome, true);

        let expected: Vec<&str> = if initially_enabled {
            vec!["default"]
        } else {
            vec![]
        };
        assert_eq!(result.auto_enrolled_group_ids, expected);
        assert_eq!(
            changed.auto_enrollment_change,
            Some(GroupAutoEnrollmentChange {
                previous: initially_enabled,
                current: !initially_enabled,
            })
        );
        assert_eq!(
            changed.group.auto_enroll_new_microsoft_users,
            !initially_enabled
        );
        assert_eq!(
            store.group_members("default").await.unwrap().len(),
            usize::from(initially_enabled)
        );
        assert!(
            store
                .groups("new-user")
                .await
                .unwrap()
                .contains(&"mapped".to_string())
        );
    }
}

#[tokio::test]
async fn group_auto_enrollment_latest_validation_keeps_prior_identity_and_schema_invariants() {
    for corruption in [
        "ALTER TABLE groups DROP COLUMN auto_enroll_new_microsoft_users;",
        "DELETE FROM principal_identity_tokens WHERE principal_id = 'alice';",
    ] {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        store
            .pg_client()
            .await
            .batch_execute(corruption)
            .await
            .unwrap();
        assert!(
            matches!(
                store.check_ready(None).await,
                Err(ManagedStoreError::SchemaInvalid(_))
            ),
            "{corruption}"
        );
    }
}
