fn prepared_writer(credential: ImportCredential) -> PreparedImportWriter {
    PreparedImportWriter {
        principal: "admin".into(),
        credential,
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        policy_generation: None,
        unconfirmed: None,
        discovery_usage: None,
    }
}

#[test]
fn prepared_import_checks_deadline_actor_and_generation_before_effects() {
    let (_temp, _config, store, _ring) = fixture();
    let commit = |writer| {
        store
            .for_import_writer(writer)
            .create_imported_service(definition(), "admin", accept)
    };
    let mut expired = prepared_writer(ImportCredential::Classless);
    expired.deadline = tokio::time::Instant::now();
    assert!(matches!(
        commit(expired),
        Err(ManagedStoreError::Unavailable(_))
    ));
    let mut stale = prepared_writer(ImportCredential::Classless);
    stale.policy_generation = Some(store.policy_revision().unwrap().generation + 1);
    assert!(matches!(
        commit(stale),
        Err(ManagedStoreError::VersionConflict)
    ));
    let mut wrong_actor = prepared_writer(ImportCredential::Classless);
    wrong_actor.principal = "other".into();
    assert!(matches!(
        commit(wrong_actor),
        Err(ManagedStoreError::RightMissing)
    ));
    assert_eq!(
        store.imported_catalog().unwrap(),
        ImportedCatalog::default()
    );
    commit(prepared_writer(ImportCredential::Classless)).unwrap();
}

#[test]
fn prepared_import_requires_a_matching_active_session_and_login_method() {
    let (_temp, _config, store, _ring) = fixture();
    let method = insert_microsoft_login_method_tx(
        &store.connection.lock().unwrap(),
        "admin",
        "synthetic-subject",
        &normalized_now_string(),
        "admin",
    )
    .unwrap();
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
        .unwrap();
    let commit = |credential| {
        store
            .for_import_writer(prepared_writer(credential))
            .create_imported_service(definition(), "admin", accept)
    };
    let id = issued.record.token_id;
    assert!(matches!(
        commit(ImportCredential::AdminToken(id.clone())),
        Err(ManagedStoreError::BrokerTokenNotFound)
    ));
    let session = || ImportCredential::BrowserSession(id.clone());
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
        store
            .connection
            .lock()
            .unwrap()
            .execute(refuse, [])
            .unwrap();
        assert!(matches!(
            commit(session()),
            Err(ManagedStoreError::BrokerTokenRevoked)
        ));
        assert_eq!(
            store.imported_catalog().unwrap(),
            ImportedCatalog::default()
        );
        store
            .connection
            .lock()
            .unwrap()
            .execute(restore, [])
            .unwrap();
    }
    commit(session()).unwrap();
}
