fn import_writer(store: &ManagedStore, actor: Option<DeferredPolicyActor>) -> ManagedStore {
    let mut writer = store.clone();
    writer.deferred_writer = Some(Arc::new(DeferredPolicyWriter {
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        actor,
    }));
    writer
}

#[tokio::test]
async fn prepared_import_checks_deadline_actor_and_generation_before_effects() {
    let (_temp, _config, store, _ring) = fixture().await;
    let mut expired = import_writer(&store, None);
    Arc::get_mut(expired.deferred_writer.as_mut().unwrap())
        .unwrap()
        .deadline = tokio::time::Instant::now();
    assert!(matches!(
        expired
            .create_imported_service(definition(), "admin", accept)
            .await,
        Err(ManagedStoreError::Unavailable(_))
    ));
    let token = store
        .issue_broker_token(
            &test_token_hasher(),
            BrokerTokenIssueRequest {
                principal_id: "admin".into(),
                name: "prepared import".into(),
                token_class: BrokerTokenClass::Admin,
                scopes: json!({}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    let writer = import_writer(
        &store,
        Some(DeferredPolicyActor {
            principal: "admin".into(),
            token_id: token.record.token_id,
            token_class: BrokerTokenClass::Admin,
            browser_session: false,
            scope: PolicyWriteScope::Global,
        }),
    );
    assert!(matches!(
        writer
            .create_imported_service(definition(), "other", accept)
            .await,
        Err(ManagedStoreError::RightMissing)
    ));
    assert_eq!(
        store.imported_catalog().await.unwrap(),
        ImportedCatalog::default()
    );
    let created = writer
        .create_imported_service(definition(), "admin", accept)
        .await
        .unwrap();
    store.install_test_versions(
        store.policy_revision().await.unwrap().generation + 1,
        created.catalog.revision,
    );
    assert!(matches!(
        writer
            .update_imported_service(update(&created.catalog), accept)
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert_eq!(store.imported_catalog().await.unwrap(), *created.catalog);
}

#[tokio::test]
async fn prepared_import_requires_a_matching_active_session_and_login_method() {
    let (_temp, _config, store, _ring) = fixture().await;
    let tx = store.test_writer().await;
    let method = insert_microsoft_login_method_tx(
        &tx,
        "admin",
        "synthetic-subject",
        &normalized_now_string(),
        "admin",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let issued = store
        .issue_browser_session(
            &test_token_hasher(),
            BrowserSessionIssueRequest {
                principal_id: "admin".into(),
                login_method: "oidc".into(),
                login_method_id: Some(method.login_method_id),
                ttl_seconds: 3600,
                password_change_required: false,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    let writer = |token_class, browser_session| {
        import_writer(
            &store,
            Some(DeferredPolicyActor {
                principal: "admin".into(),
                token_id: issued.record.token_id.clone(),
                token_class,
                browser_session,
                scope: PolicyWriteScope::Global,
            }),
        )
    };
    assert!(matches!(
        writer(BrokerTokenClass::Admin, false)
            .create_imported_service(definition(), "admin", accept)
            .await,
        Err(ManagedStoreError::BrokerTokenNotFound)
    ));
    assert!(matches!(
        writer(BrokerTokenClass::UserManage, false)
            .create_imported_service(definition(), "admin", accept)
            .await,
        Err(ManagedStoreError::BrokerTokenClassDenied)
    ));
    let session = writer(BrokerTokenClass::UserManage, true);
    let db = store.pg_client().await;
    for (refuse, restore) in [
        (
            "UPDATE browser_sessions SET password_change_required=1",
            "UPDATE browser_sessions SET password_change_required=0",
        ),
        (
            "UPDATE principal_login_methods SET status='disabled'",
            "UPDATE principal_login_methods SET status='active'",
        ),
    ] {
        db.batch_execute(refuse).await.unwrap();
        assert!(matches!(
            session
                .create_imported_service(definition(), "admin", accept)
                .await,
            Err(ManagedStoreError::BrokerTokenRevoked)
        ));
        assert_eq!(
            store.imported_catalog().await.unwrap(),
            ImportedCatalog::default()
        );
        db.batch_execute(restore).await.unwrap();
    }
    session
        .create_imported_service(definition(), "admin", accept)
        .await
        .unwrap();
}

/// The confirmation response carries classification details, even when
/// preparation also failed. It must never commit an empty mutation receipt.
#[tokio::test]
async fn prepared_import_confirmation_refusal_rolls_back_without_a_receipt() {
    let (_temp, _config, store, _ring) = fixture().await;
    let created = store
        .create_imported_service(definition(), "admin", accept)
        .await
        .unwrap();
    let mut grant = super::super::tests::policy_grant_create_request("retained".into());
    grant.status = Some("disabled".into());
    grant.service = "observability".into();
    grant.actions = vec!["query".into()];
    store
        .create_policy_grant(grant, |_, _, _, _| Ok(()))
        .await
        .unwrap();
    let before = last_commit(&store).await;
    let refused = store
        .update_prepared_import(
            update(&created.catalog),
            Some(UnconfirmedImportChange::Acceptance(BTreeSet::from([
                "query".into(),
            ]))),
            Err(input_invalid("offline preparation failed")),
            |_, _, ()| Ok(()),
        )
        .await
        .unwrap();
    assert!(
        matches!(refused, PreparedImportOutcome::ConfirmationRequired(message)
        if message.contains("confirmAffectedGrants"))
    );
    assert_eq!(last_commit(&store).await, before);
    assert_eq!(store.imported_catalog().await.unwrap(), *created.catalog);
}

#[tokio::test]
async fn prepared_import_rechecks_type_usage_before_publishing_a_preview() {
    let (_temp, _config, store, ring) = fixture().await;
    let draft = store
        .create_imported_service(definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let draft = store
        .write_imported_secret_for_test(slot(&draft, "synthetic-discovery"), &ring, |catalog, _| {
            accept(catalog)
        })
        .await
        .unwrap()
        .catalog;
    let before = last_commit(&store).await;
    let current = store.imported_type_usage(["inventory"]).await.unwrap();
    let mut stale = current.clone();
    stale
        .get_mut("inventory")
        .unwrap()
        .push(crate::imports::ImportedTypeResource {
            id: "removed".into(),
            selector: ResourceSelector::Exact {
                value: "old".into(),
            },
            attributes: BTreeSet::new(),
            excluded_by: BTreeSet::new(),
        });
    assert!(matches!(
        store
            .write_prepared_imported_preview(pending(&draft), None, Some(&stale), accept)
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert_eq!(last_commit(&store).await, before);
    assert!(
        store
            .imported_preview("observability")
            .await
            .unwrap()
            .is_none()
    );
    let committed = store
        .write_prepared_imported_preview(pending(&draft), None, Some(&current), accept)
        .await
        .unwrap();
    assert_eq!(committed.catalog.revision, draft.revision + 1);
}
