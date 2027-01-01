// Query-shape tests run against a real isolated PostgreSQL deployment.
// The control-plane ownership check is outside BUSINESS_READS.

#[tokio::test]
async fn owner_agent_deadlines_batch_live_personal_metadata_only() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    create_alice(&store).await;
    let now = DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
        .unwrap()
        .to_utc();
    let client = store.pg_client().await;
    client
        .batch_execute(
            "INSERT INTO broker_tokens(token_id, token_hash, principal_id, name, token_class,
                        scopes_json, created_at, expires_at, created_by, revoked_at, revoked_by,
                        paused_at, paused_by, application_access_id)
         SELECT 'example-'||i, 'digest-'||i, 'alice', 'Example '||i,
                CASE WHEN i=5 THEN 'user_manage' ELSE 'agent_invoke' END,
                '{}', '2026-12-30T07:00:00Z',
                CASE WHEN i=1 THEN NULL WHEN i=2 THEN '2027-01-01T19:00:00+07:00'
                     ELSE '2027-01-01T07:00:00.000000001-05:00' END, 'admin',
                CASE WHEN i=3 THEN '2026-12-31T00:00:00Z' END, CASE WHEN i=3 THEN 'admin' END,
                CASE WHEN i=4 THEN '2026-12-31T00:00:00Z' END, CASE WHEN i=4 THEN 'admin' END,
                CASE WHEN i=6 THEN 'unresolved-application' END
         FROM generate_series(1,300) i",
        )
        .await
        .unwrap();
    let facts = query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let facts = store.agent_deadlines("alice", now).await.unwrap();
            query::BUSINESS_READS.with(|reads| {
                let reads = reads.borrow();
                assert_eq!(reads.len(), 2);
                assert!(
                    reads
                        .iter()
                        .all(|sql| !sql.contains("token_hash") && !sql.contains("scopes_json"))
                );
            });
            facts
        })
        .await;
    assert_eq!(facts.len(), 294);
    assert!(facts.iter().all(|item| item.created_at == now - Duration::hours(53)));
    assert!(
        facts
            .iter()
            .all(|item| item.expires_at == now + Duration::nanoseconds(1))
    );
    assert!(
        store
            .agent_deadlines("alice", now + Duration::nanoseconds(1))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn credential_rewrap_commits_whole_pages_and_resumes_by_key() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let ring = key_ring_with_keys("k1", &[("k1", 7), ("k2", 8)]);
    create_alice(&store).await;
    for n in 0..67 {
        store
            .upsert_user_credential(
                &ring,
                CredentialWriteRequest {
                    owner_principal_id: "alice".into(),
                    service: "jira".into(),
                    name: format!("key-{n}"),
                    profile: "jira-cloud-api-token".into(),
                    credential_kind: "basic_api_token".into(),
                    secret: json!({"username":"alice@example.com","token":format!("pat-{n}")}),
                    metadata: json!({"displayName":"Jira"}),
                    actor: "alice".into(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
    }
    let (_, proof) = store
        .resolve_user_credential_with_material_fence(
            &ring,
            "alice",
            "jira",
            "key-0",
            &["jira-cloud-api-token".into()],
            None,
        )
        .await
        .unwrap();

    // A damaged envelope in the second page must undo that entire page.
    let client = store.pg_client().await;
    const FLIP: &str = "UPDATE credential_secret_material
        SET secret_ciphertext = set_byte(secret_ciphertext, 0, get_byte(secret_ciphertext, 0) # 1)
        WHERE credential_id = (SELECT credential_id FROM credential_secret_material
            ORDER BY credential_id OFFSET 52 LIMIT 1)";
    assert_eq!(client.execute(FLIP, &[]).await.unwrap(), 1);
    assert!(matches!(
        store.rewrap_credentials(&ring, "k1", "k2", "admin").await,
        Err(ManagedStoreError::CredentialDecryptFailed)
    ));
    let count = client
        .query_one(
            "SELECT count(*) FROM credential_secret_material WHERE key_id='k2'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(count.get::<_, i64>(0), 32);
    assert_eq!(
        store.active_credential_key_ids().await.unwrap(),
        ["k1", "k2"]
    );

    assert_eq!(client.execute(FLIP, &[]).await.unwrap(), 1);
    store.check_ready(Some(&ring)).await.unwrap();
    for (source, expected) in [("k1", 35), ("k1", 0), ("k2", 67)] {
        let summary = store
            .rewrap_credentials(&ring, source, "k2", "admin")
            .await
            .unwrap();
        assert_eq!((summary.rewrapped, summary.conflicts), (expected, 0));
        proof.validate_current().unwrap();
    }
    assert_eq!(store.active_credential_key_ids().await.unwrap(), ["k2"]);
    let new_keys = key_ring_with_keys("k2", &[("k2", 8)]);
    store.check_ready(Some(&new_keys)).await.unwrap();
    let credential = store
        .resolve_user_credential(
            &new_keys,
            "alice",
            "jira",
            "key-0",
            &["jira-cloud-api-token".into()],
        )
        .await
        .unwrap();
    assert_eq!(credential, jira_cloud_credential("pat-0"));
}

async fn managed_backend_id(store: &ManagedStore, class: Class) -> i32 {
    let tx = store.begin(class).await.unwrap();
    let pid = tx
        .fetch_one("SELECT pg_backend_pid()::bigint", bind![], |row| row.get(0))
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    pid
}

#[tokio::test]
async fn managed_rejections_reuse_the_guarded_backend() {
    let (_temp, store, ring, metadata, _fence) = material_fence_fixture().await;
    let token = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    let client = store.pg_client().await;
    let hasher = broker_token_hasher_for_test(9);
    let backend = managed_backend_id(&store, Class::Usage).await;
    for change in [
        "UPDATE broker_tokens SET revoked_at=created_at",
        "UPDATE broker_tokens SET revoked_at=NULL,expires_at='2000-01-01T00:00:00Z'",
        "UPDATE broker_tokens SET expires_at=NULL,paused_at=created_at,paused_by='admin'",
        "UPDATE broker_tokens SET paused_at=NULL,paused_by=NULL; UPDATE principals SET status='disabled' WHERE principal_id='alice'",
    ] {
        client.batch_execute(change).await.unwrap();
        let result = store.resolve_broker_token(&hasher, &token.token).await;
        assert!(matches!(
            result,
            Err(ManagedStoreError::BrokerTokenRevoked
                | ManagedStoreError::BrokerTokenExpired
                | ManagedStoreError::BrokerTokenPaused
                | ManagedStoreError::PrincipalDisabled)
        ));
        assert_eq!(managed_backend_id(&store, Class::Usage).await, backend);
    }
    client
        .batch_execute("UPDATE principals SET status='active' WHERE principal_id='alice'")
        .await
        .unwrap();
    assert!(
        store
            .delete_user_credential_by_id(
                &Uuid::new_v4().to_string(),
                CredentialManagementPurpose::Administrative,
            )
            .await
            .is_err()
    );
    assert!(
        store
            .mark_user_credential_verified_if_current(
                &CredentialVerificationTarget {
                    credential_id: metadata.credential_id,
                    material_version: Uuid::new_v4().to_string(),
                },
                "local_verified",
                CredentialManagementPurpose::Administrative,
            )
            .await
            .is_err()
    );
    assert_eq!(managed_backend_id(&store, Class::Usage).await, backend);
    let reader = managed_backend_id(&store, Class::Snapshot).await;
    for profiles in [vec!["token".to_string()], vec!["unknown".to_string()]] {
        let result = store
            .resolve_user_credential_for_verification_with_imported_contract(
                &ring,
                "alice",
                "inventory",
                "default",
                &profiles,
                CredentialManagementPurpose::Administrative,
                None,
            )
            .await;
        assert_eq!(result.is_ok(), profiles[0] == "token");
        assert_eq!(managed_backend_id(&store, Class::Snapshot).await, reader);
    }
    store
        .validate_policy_grant_create(
            policy_grant_create_request("candidate".to_string()),
            |_, _, _, _| Ok(()),
        )
        .await
        .unwrap();
    assert_eq!(managed_backend_id(&store, Class::Snapshot).await, reader);
}

#[tokio::test]
async fn browser_session_checks_and_last_used_share_one_transaction() {
    let (_temp, store) = identity_test_store().await;
    create_alice(&store).await;
    let tokens = broker_token_hasher_for_test(71);
    let method = store
        .enable_local_password(
            &local_password_hasher_for_test(27),
            local_write("first-password"),
        )
        .await
        .unwrap()
        .method;
    let issued = store
        .issue_browser_session(
            &tokens,
            BrowserSessionIssueRequest {
                principal_id: "alice".into(),
                login_method: "local_password".into(),
                login_method_id: Some(method.login_method_id),
                ttl_seconds: 3600,
                password_change_required: false,
                created_by: "alice".into(),
            },
        )
        .await
        .unwrap();
    let backend = managed_backend_id(&store, Class::Usage).await;
    let db = store.pg_client().await;
    let used = async || {
        db.query_one(
            "SELECT last_used_at IS NOT NULL FROM broker_tokens WHERE token_id=$1",
            &[&issued.record.token_id],
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    };
    // A password update one nanosecond later wins, even when its RFC3339
    // spelling sorts before the original authentication timestamp.
    db.batch_execute(
        "UPDATE browser_sessions SET auth_time='2026-01-01T00:00:00Z';
         UPDATE principal_login_methods SET password_set_at='2026-01-01T00:00:00.000000001Z'",
    )
    .await
    .unwrap();
    assert!(matches!(
        store.resolve_browser_session(&tokens, &issued.token).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(!used().await);
    assert_eq!(managed_backend_id(&store, Class::Usage).await, backend);
    db.batch_execute(
        "UPDATE principal_login_methods SET password_set_at='2026-01-01T02:00:00+02:00'",
    )
    .await
    .unwrap();
    query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let identity = store
                .resolve_browser_session(&tokens, &issued.token)
                .await
                .unwrap();
            assert_eq!(
                identity.sign_in_methods.local_password,
                SignInMethodStatus::Active
            );
            assert_eq!(
                identity.sign_in_methods.microsoft,
                SignInMethodStatus::Absent
            );
            assert_eq!(query::BUSINESS_READS.with(|reads| reads.borrow().len()), 3);
        })
        .await;
    assert!(used().await);
    assert_eq!(managed_backend_id(&store, Class::Usage).await, backend);
    let agent = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    let all = query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let result = store.admin_broker_tokens(None).await.unwrap();
            assert_eq!(query::BUSINESS_READS.with(|reads| reads.borrow().len()), 1);
            result
        })
        .await;
    assert_eq!(all.len(), 2);
    assert!(
        all.iter()
            .any(|(r, browser)| r.token_id == issued.record.token_id && *browser)
    );
    assert!(
        all.iter()
            .any(|(r, browser)| r.token_id == agent.record.token_id && !browser)
    );
    assert_eq!(store.admin_broker_tokens(Some("alice")).await.unwrap(), all);
}

#[tokio::test]
async fn missing_accounts_and_resource_bindings_return_the_backend_to_the_pool() {
    let (_temp, store, ring, _, _) = material_fence_fixture().await;
    let writer = managed_backend_id(&store, Class::Exclusive).await;
    let reader = managed_backend_id(&store, Class::Snapshot).await;
    let binding = ResourceAttributeBinding {
        resource_id: "missing".into(),
        resource_type: ResourceType::from_static("test_destination"),
        selector_value: "missing".into(),
        resource_version: 1,
        material_versions: Default::default(),
    };
    for _ in 0..2 {
        assert!(matches!(
            store.remove_identity_token("missing").await,
            Err(ManagedStoreError::PrincipalNotFound)
        ));
        assert!(matches!(
            store.add_group("missing", "agents", "admin").await,
            Err(ManagedStoreError::PrincipalNotFound)
        ));
        assert!(matches!(
            store
                .cancel_microsoft_enrollment(MicrosoftEnrollmentCancelRequest {
                    principal_id: "missing".into(),
                    enrollment_id: Uuid::new_v4().to_string(),
                    expected_revision: 1,
                    actor: "admin".into(),
                })
                .await,
            Err(ManagedStoreError::PrincipalNotFound)
        ));
        assert!(matches!(
            store
                .resolve_resource_attributes(&binding, "local", &ring)
                .await,
            Err(ManagedStoreError::ResourceNotFound)
        ));
        assert_eq!(managed_backend_id(&store, Class::Exclusive).await, writer);
        assert_eq!(managed_backend_id(&store, Class::Snapshot).await, reader);
    }
}

#[tokio::test]
async fn policy_grants_fetch_children_in_one_exchange_and_validate_order() {
    let (_temp, store) = identity_test_store().await;
    let client = store.pg_client().await;
    client.batch_execute(r#"
        INSERT INTO policy_grants(grant_id,grant_order,service,actions_json,resources_json,credential_mode,
            status,version,created_at,created_by,updated_at,updated_by)
        SELECT 'g-'||n,n,'fake','["echo"]','{}','service','active',1,'2026-01-01T00:00:00Z','admin',
            '2026-01-01T00:00:00Z','admin' FROM generate_series(1,1024) n;
        INSERT INTO policy_grant_subjects(grant_id,subject,subject_order)
        SELECT grant_id,subject,i FROM policy_grants CROSS JOIN
            (VALUES ('group:second',0),('group:first',1)) s(subject,i);
        INSERT INTO policy_grant_contexts(grant_id,execution_context,context_order)
        SELECT grant_id,context,i FROM policy_grants CROSS JOIN
            (VALUES ('internal',0),('default',1)) c(context,i);
    "#).await.unwrap();
    let records = query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let grants = store.policy_grants().await.unwrap();
            query::BUSINESS_READS.with(|trace| assert_eq!(trace.borrow().len(), 1));
            grants
        })
        .await;
    assert_eq!(records.len(), 1024);
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record.grant_id, format!("g-{}", index + 1));
        assert_eq!(record.subjects, ["group:second", "group:first"]);
        assert_eq!(record.execution_contexts, ["internal", "default"]);
    }
    client.batch_execute("UPDATE policy_grant_contexts SET context_order=3 WHERE grant_id='g-1024' AND context_order=1").await.unwrap();
    assert!(matches!(
        store.policy_grants().await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
    assert!(matches!(
        store.policy_grant("g-1024").await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
}

#[tokio::test]
async fn token_and_right_expiry_compare_imported_instants_instead_of_literal_order() {
    let (_temp, store) = identity_test_store().await;
    create_alice(&store).await;
    let token = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    let client = store.pg_client().await;
    store
        .grant_right(RightGrantRequest {
            principal_id: "alice".into(),
            right: "credentials:self:write".into(),
            service: None,
            credential_name: None,
            resource_scope_json: None,
            created_by: "admin".into(),
            expires_at: None,
            reason: None,
        })
        .await
        .unwrap();
    for (offset, minutes, live) in [(-6, 5, true), (6, -5, false)] {
        let expires = (Utc::now() + Duration::minutes(minutes))
            .with_timezone(&chrono::FixedOffset::east_opt(offset * 3600).unwrap())
            .to_rfc3339_opts(SecondsFormat::Nanos, false);
        client
            .execute("UPDATE broker_tokens SET expires_at=$1", &[&expires])
            .await
            .unwrap();
        client
            .execute("UPDATE rights SET expires_at=$1", &[&expires])
            .await
            .unwrap();
        assert_eq!(
            store
                .list_self_agent_tokens("alice", false, false)
                .await
                .unwrap()
                .len(),
            usize::from(live)
        );
        assert_eq!(
            store
                .has_credential_right("alice", "credentials:self:write", "inventory", "default")
                .await
                .unwrap(),
            live
        );
        assert_eq!(
            store
                .pause_principal_agent_token(
                    "alice",
                    &token.record.token_id,
                    "admin",
                    AgentTokenManagementPurpose::Administrative,
                )
                .await
                .is_ok(),
            live
        );
    }
}

#[tokio::test]
async fn activation_uses_one_snapshot_for_subjects_grants_and_imports() {
    let (_temp, store) = identity_test_store().await;
    let blocker = store.pg_client().await;
    blocker
        .batch_execute("BEGIN; LOCK TABLE policy_grants IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let change = async {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !blocker
                .query_one(
                    "SELECT EXISTS(
                SELECT FROM pg_locks WHERE relation='main.policy_grants'::regclass
                  AND mode='AccessShareLock' AND NOT granted)",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("startup reader reached grants");
        blocker.batch_execute("INSERT INTO groups
            (group_id,status,created_at,created_by,updated_at,updated_by)
            VALUES ('mid-load','active','2026-01-01T00:00:00Z','admin','2026-01-01T00:00:00Z','admin');
            UPDATE imported_catalog_revision SET revision = revision + 1;
            COMMIT").await.unwrap();
    };
    let (pinned, ()) = tokio::join!(store.load_for_activation(true), change);
    let (before, policy) = pinned.unwrap();
    let (_, subjects) = policy.unwrap();
    assert!(!subjects.groups.contains("mid-load"));
    let (after, policy) = store.load_for_activation(true).await.unwrap();
    let (_, later) = policy.unwrap();
    assert_eq!(before.catalog.revision + 1, after.catalog.revision);
    assert!(later.groups.contains("mid-load"));
}

#[tokio::test]
async fn secret_integrity_reads_joined_pages_and_decrypts_the_final_page() {
    let (_temp, store, ring, _, _) = material_fence_fixture().await;
    for n in 0..129 {
        let mut request = material_fence_request("fixture");
        request.name = format!("token-{n}");
        store
            .upsert_user_credential(&ring, request, CredentialManagementPurpose::Administrative)
            .await
            .unwrap();
    }
    let verify = async || {
        let reader = store.begin(Class::Snapshot).await.unwrap();
        let result = check_secret_material_ready(&reader, Some(&ring)).await;
        reader.finish(result).await
    };
    query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            verify().await.unwrap();
            // Two 128-row pages followed by the orphan check.
            query::BUSINESS_READS.with(|trace| assert_eq!(trace.borrow().len(), 3));
        })
        .await;
    let client = store.pg_client().await;
    assert_eq!(client.execute(
        "UPDATE credential_secret_material SET secret_ciphertext=secret_ciphertext||decode('01','hex')
         WHERE credential_id=(SELECT max(credential_id) FROM credentials)", &[]
    ).await.unwrap(), 1);
    assert!(verify().await.is_err());
}

#[tokio::test]
async fn catalog_refresh_loads_transport_versions_and_ciphertext_together() {
    use crate::imports::{
        ImportedCredentialPurpose::Transport, ImportedCredentialRequirement,
        ImportedDiscoveryCredential, ImportedServiceDefinition,
    };
    use crate::runtime::CatalogBuildError;

    let (_temp, store) = identity_test_store().await;
    let mut admin = identity_user_request("admin");
    admin.created_by = "fixture".into();
    admin.role = PrincipalRole::Admin;
    store
        .create_principal(admin, &test_execution_contexts())
        .await
        .unwrap();
    let ring = key_ring_with_keys("k1", &[("k1", 7)]);
    let write = async |service: &str, token: &str| {
        let catalog = store.imported_catalog().await.unwrap();
        let request = ImportedSecretWriteRequest {
            service: service.into(),
            purpose: Transport,
            expected_version: catalog.service(service).unwrap().version,
            expected_catalog_revision: catalog.revision,
            token: token.into(),
            username: None,
            actor: "admin".into(),
        };
        let contract =
            crate::PreparedImportedCredentialContract::for_test(catalog, service, Transport, false)
                .unwrap();
        store
            .write_imported_secret(request, &ring, &contract, |_, _| Ok(()))
            .await
            .unwrap();
    };
    for service in ["first", "second"] {
        store
            .create_imported_service(
                ImportedServiceDefinition {
                    service: service.into(),
                    display_name: service.into(),
                    adapter_kind: "mcp_http".into(),
                    endpoint: "https://tools.example.test/mcp".into(),
                    connection_settings: BTreeMap::new(),
                    execution_bindings: vec![],
                    discovery: ImportedDiscoveryCredential::Anonymous,
                    transport_auth: true,
                    invocation_limit: None,
                },
                "admin",
                |_| Ok(()),
            )
            .await
            .unwrap();
        write(service, "initial").await;
    }
    let pinned = query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let (inputs, _) = store.load_for_activation(true).await.unwrap();
            query::BUSINESS_READS.with(|trace| {
                assert_eq!(
                    trace
                        .borrow()
                        .iter()
                        .filter(|sql| sql.contains("FROM imported_secret_material")
                            && sql.contains("ciphertext"))
                        .count(),
                    1,
                )
            });
            inputs
        })
        .await;
    write("first", "rotated").await;
    let (later, _) = store.load_for_activation(true).await.unwrap();
    let requirement = ImportedCredentialRequirement::token_header();
    let before = &pinned.catalog.service("first").unwrap().slot_versions[&Transport];
    let after = &later.catalog.service("first").unwrap().slot_versions[&Transport];
    assert_ne!(before, after);
    assert!(
        pinned
            .transport("first", before, &ring, &requirement)
            .is_ok()
    );
    assert!(later.transport("first", after, &ring, &requirement).is_ok());
    assert!(matches!(
        pinned.transport("first", after, &ring, &requirement),
        Err(ManagedStoreError::VersionConflict),
    ));
    let missing_key = key_ring_with_keys("other", &[("other", 6)]);
    let missing = later.transport("first", after, &missing_key, &requirement);
    assert!(matches!(
        missing,
        Err(ManagedStoreError::EncryptionKeyMissing(_))
    ));
    assert!(matches!(
        missing.map_err(|error| CatalogBuildError::transport(error).for_service("first")),
        Err(CatalogBuildError::Invalid(info)) if info.reason == "encryption_key_missing"
            && info.service.as_deref() == Some("first")
    ));
    let client = store.pg_client().await;
    client.execute(
        "UPDATE imported_secret_material SET ciphertext=set_byte(ciphertext, 0, get_byte(ciphertext,0) # 1)
         WHERE service='first' AND purpose='transport'", &[],
    ).await.unwrap();
    let (corrupt, _) = store.load_for_activation(true).await.unwrap();
    let failure = corrupt.transport("first", after, &ring, &requirement);
    assert!(matches!(
        failure,
        Err(ManagedStoreError::CredentialDecryptFailed)
    ));
    assert!(matches!(
        failure.map_err(|error| CatalogBuildError::transport(error).for_service("bad\nname")),
        Err(CatalogBuildError::Invalid(info)) if info.reason == "credential_decrypt_failed"
            && info.service.is_none()
    ));
}

#[test]
fn catalog_refresh_never_confirms_invalidity_from_unavailable_inputs() {
    use crate::runtime::CatalogBuildError;
    for error in [
        ManagedStoreError::StorageFailure,
        ManagedStoreError::StaleOwner,
        ManagedStoreError::Unavailable("timeout".into()),
        ManagedStoreError::CredentialEncryptFailed,
    ] {
        assert!(matches!(
            CatalogBuildError::transport(error),
            CatalogBuildError::Failed(_)
        ));
    }
}
