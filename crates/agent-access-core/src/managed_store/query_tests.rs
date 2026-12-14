// Query-shape tests run against a real isolated PostgreSQL deployment.
// The control-plane ownership check is outside BUSINESS_READS.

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
async fn policy_activation_uses_one_snapshot_for_subjects_and_grants() {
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
            COMMIT").await.unwrap();
    };
    let (pinned, ()) = tokio::join!(store.load_policy_for_activation(), change);
    let (_, subjects) = pinned.unwrap();
    assert!(!subjects.groups.contains("mid-load"));
    let (_, later) = store.load_policy_for_activation().await.unwrap();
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
