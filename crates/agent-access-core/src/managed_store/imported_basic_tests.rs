// Legacy/corrupt plaintext must be checked after authenticated decryption and
// before constructing opaque credentials. Keep ciphertext/AAD goldens unchanged.

fn basic_definition() -> ImportedServiceDefinition {
    let mut definition = definition();
    definition.adapter_kind = "openapi_http".into();
    definition.execution_bindings = vec![
        ImportedCredentialBinding::token(
            ImportedCredentialMode::Service,
            ImportedCredentialDelivery::Basic,
        ),
        ImportedCredentialBinding::token(
            ImportedCredentialMode::PerUser,
            ImportedCredentialDelivery::Basic,
        ),
    ];
    definition
}

#[tokio::test]
async fn imported_basic_slots_reject_decryptable_wrong_kind_and_invalid_material() {
    let (_temp, _config, store, ring) = fixture().await;
    let catalog = store
        .create_imported_service(basic_definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let mut write = slot(&catalog, " secret: é ");
    write.username = Some(" Ålice ".into());
    let catalog = store
        .write_imported_secret_for_test(write, &ring, |catalog, _| accept(catalog))
        .await
        .unwrap()
        .catalog;
    let version = &catalog.services[0].slot_versions[&ImportedCredentialPurpose::Execution];
    let requirement = crate::imports::ImportedCredentialRequirement::http_basic();
    let original = store
        .resolve_imported_secret(
            "observability",
            ImportedCredentialPurpose::Execution,
            version,
            &ring,
            &requirement,
        )
        .await
        .unwrap();
    assert_eq!(
        original,
        agent_access_provider::test_support::basic_credential(" Ålice ", " secret: é ")
    );
    for (kind, plaintext) in [
        (
            "basic_api_token",
            json!({"username":"bad:name","token":"token"}).to_string(),
        ),
        (
            "basic_api_token",
            json!({"username":"alice","token":"bad\u{85}token"}).to_string(),
        ),
        (
            "basic_api_token",
            json!({"username":"alice\n","token":"token"}).to_string(),
        ),
        ("bearer_token", "decryptable-wrong-kind".to_string()),
    ] {
        {
            let conn = store.pg_client().await;
            let mut row = secret_row(&store.test_writer().await, "observability", "execution")
                .await
                .unwrap()
                .unwrap();
            row.credential_kind = kind.into();
            let encrypted = encrypt(&ring, &row, &plaintext).unwrap();
            conn.execute("UPDATE imported_secret_material SET credential_kind=$1,nonce=$2,ciphertext=$3 WHERE service='observability' AND purpose='execution'",&[&kind, &encrypted.nonce, &encrypted.ciphertext]).await.unwrap();
            assert_eq!(
                decrypt(
                    &ring,
                    &secret_row(&store.test_writer().await, "observability", "execution")
                        .await
                        .unwrap()
                        .unwrap()
                )
                .unwrap(),
                plaintext
            );
        }
        assert!(matches!(
            store
                .resolve_imported_secret(
                    "observability",
                    ImportedCredentialPurpose::Execution,
                    version,
                    &ring,
                    &requirement
                )
                .await,
            Err(ManagedStoreError::CredentialInvalid(_))
        ));
    }
}

#[tokio::test]
async fn imported_personal_basic_invalid_plaintext_fails_availability_execution_and_verification() {
    let (_temp, _config, store, ring) = fixture().await;
    store
        .create_imported_service(basic_definition(), "admin", accept)
        .await
        .unwrap();
    let request = CredentialWriteRequest {
        owner_principal_id: "admin".into(),
        service: "observability".into(),
        name: "default".into(),
        profile: "username-token".into(),
        credential_kind: "basic_api_token".into(),
        secret: json!({"username":"alice","token":" secret: é "}),
        metadata: json!({}),
        actor: "admin".into(),
    };
    assert!(matches!(
        store
            .upsert_user_credential(
                &ring,
                request.clone(),
                CredentialManagementPurpose::Administrative
            )
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    store
        .upsert_user_credential_for_test(
            &ring,
            request,
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    let requirement = crate::imports::ImportedCredentialRequirement::http_basic();
    let profiles = vec!["username-token".into()];
    store
        .check_user_credential_with_imported_contract(
            &ring,
            "admin",
            "observability",
            "default",
            &profiles,
            Some(&requirement),
        )
        .await
        .unwrap();
    assert!(
        store
            .resolve_user_credential(&ring, "admin", "observability", "default", &profiles)
            .await
            .is_err()
    );
    for secret in [
        json!({"username":"alice:admin","token":"token"}),
        json!({"username":"alice","token":"control\u{85}"}),
    ] {
        {
            let conn = store.pg_client().await;
            let row = encrypted_credential_by_tuple(
                &store.test_writer().await,
                "admin",
                "observability",
                "default",
            )
            .await
            .unwrap();
            let encrypted = ring.encrypt(&secret, &credential_aad(&row)).unwrap();
            conn.execute("UPDATE credential_secret_material SET secret_nonce=$1,secret_ciphertext=$2 WHERE secret_ref=$3",&[&encrypted.nonce, &encrypted.ciphertext, &row.secret_ref]).await.unwrap();
        }
        assert!(matches!(
            store
                .check_user_credential_with_imported_contract(
                    &ring,
                    "admin",
                    "observability",
                    "default",
                    &profiles,
                    Some(&requirement)
                )
                .await,
            Err(ManagedStoreError::CredentialInvalid(_))
        ));
        assert!(matches!(
            store
                .resolve_user_credential_with_imported_contract(
                    &ring,
                    "admin",
                    "observability",
                    "default",
                    &profiles,
                    Some(&requirement)
                )
                .await,
            Err(ManagedStoreError::CredentialInvalid(_))
        ));
        assert!(matches!(
            store
                .resolve_user_credential_for_verification_with_imported_contract(
                    &ring,
                    "admin",
                    "observability",
                    "default",
                    &profiles,
                    CredentialManagementPurpose::Administrative,
                    Some(&requirement)
                )
                .await,
            Err(ManagedStoreError::CredentialInvalid(_))
        ));
        let metadata = credential_metadata_by_tuple(
            &store.test_writer().await,
            "admin",
            "observability",
            "default",
        )
        .await
        .unwrap();
        assert!(metadata.last_used_at.is_none());
        assert!(metadata.last_verified_at.is_none());
    }
}

#[tokio::test]
async fn imported_basic_does_not_narrow_native_or_command_personal_plaintext() {
    let (_temp, _config, store, ring) = fixture().await;
    let username = "  alice:region\u{85} ";
    let token = " opaque\nü ";
    let request = |service: &str| CredentialWriteRequest {
        owner_principal_id: "admin".into(),
        service: service.into(),
        name: "default".into(),
        profile: "username-token".into(),
        credential_kind: "basic_api_token".into(),
        secret: json!({"username":username,"token":token}),
        metadata: json!({}),
        actor: "admin".into(),
    };
    let profiles = vec!["username-token".into()];
    let expected = agent_access_provider::test_support::credential_with_profile(
        agent_access_provider::test_support::basic_credential(username, token),
        "username-token",
    );
    store
        .upsert_user_credential(
            &ring,
            request("jira"),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .resolve_user_credential(&ring, "admin", "jira", "default", &profiles)
            .await
            .unwrap(),
        expected
    );
    store
        .create_imported_service(
            command_definition(&[ImportedCredentialMode::PerUser]),
            "admin",
            accept,
        )
        .await
        .unwrap();
    accept_command(
        &store,
        Some(command_metadata(Some(
            ImportedCredentialKind::UsernameToken,
        ))),
    )
    .await
    .unwrap();
    store
        .upsert_user_credential_for_test(
            &ring,
            request("ticketing"),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    let requirement = crate::imports::ImportedCredentialRequirement::command_stdin(
        ImportedCredentialKind::UsernameToken,
    );
    assert_eq!(
        store
            .resolve_user_credential_with_imported_contract(
                &ring,
                "admin",
                "ticketing",
                "default",
                &profiles,
                Some(&requirement),
            )
            .await
            .unwrap(),
        expected
    );
}

#[tokio::test]
async fn imported_prepared_contract_rejects_changed_definition_metadata_purpose_and_revision() {
    let (_temp, _config, store, ring) = fixture().await;
    let catalog = store
        .create_imported_service(basic_definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let proof = crate::PreparedImportedCredentialContract::for_test(
        (*catalog).clone(),
        "observability",
        ImportedCredentialPurpose::Execution,
        false,
    )
    .unwrap();
    let record = &catalog.services[0];
    assert!(
        proof
            .validate(
                catalog.revision,
                record,
                ImportedCredentialPurpose::Execution,
                false
            )
            .is_ok()
    );
    assert!(matches!(
        proof.validate(
            catalog.revision,
            record,
            ImportedCredentialPurpose::Discovery,
            false
        ),
        Err(ManagedStoreError::VersionConflict)
    ));
    assert!(matches!(
        proof.validate(
            catalog.revision,
            record,
            ImportedCredentialPurpose::Execution,
            true
        ),
        Err(ManagedStoreError::VersionConflict)
    ));
    assert!(matches!(
        proof.validate(
            catalog.revision + 1,
            record,
            ImportedCredentialPurpose::Execution,
            false
        ),
        Err(ManagedStoreError::VersionConflict)
    ));
    let mut altered = ImportedServiceRecord::clone(record);
    altered.definition.execution_bindings[0].delivery = ImportedCredentialDelivery::Bearer;
    assert!(matches!(
        proof.validate(
            catalog.revision,
            &altered,
            ImportedCredentialPurpose::Execution,
            false
        ),
        Err(ManagedStoreError::VersionConflict)
    ));
    altered = ImportedServiceRecord::clone(record);
    altered.accepted_metadata = Some(command_metadata(Some(ImportedCredentialKind::Token)));
    assert!(matches!(
        proof.validate(
            catalog.revision,
            &altered,
            ImportedCredentialPurpose::Execution,
            false
        ),
        Err(ManagedStoreError::VersionConflict)
    ));
    let changed = store
        .update_imported_service(update(&catalog), accept)
        .await
        .unwrap()
        .catalog;
    let mut request = slot(&changed, "token");
    request.username = Some("alice".into());
    assert!(matches!(
        store
            .write_imported_secret(request, &ring, &proof, |catalog, _| accept(catalog))
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert!(store.active_credential_key_ids().await.unwrap().is_empty());
}

#[tokio::test]
async fn missing_imported_credential_preserves_live_error_order_when_disconnected() {
    let (_temp, _config, store, ring) = fixture().await;
    store
        .create_imported_service(basic_definition(), "admin", accept)
        .await
        .unwrap();
    let hasher = BrokerTokenHasher {
        key: Arc::new([7; 32]),
    };
    let token = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "admin".into(),
                name: "snapshot".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: json!({"readOnly":false,"allowedExecutionContexts":["default"]}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();

    let check = || async {
        let profiles = ["username-token".to_owned()];
        // Omit the required contract and leave the active credential absent.
        // Execution locks the row first, discovery checks the contract first.
        assert!(matches!(
            store
                .resolve_user_credential(&ring, "admin", "observability", "default", &profiles)
                .await,
            Err(ManagedStoreError::CredentialNotFound)
        ));
        assert!(matches!(
            store
                .check_user_credential_with_imported_contract(
                    &ring,
                    "admin",
                    "observability",
                    "default",
                    &profiles,
                    None,
                )
                .await,
            Err(ManagedStoreError::CredentialInvalid(_))
        ));
        let requirement = crate::imports::ImportedCredentialRequirement::http_basic();
        assert!(matches!(
            store
                .check_user_credential_with_imported_contract(
                    &ring,
                    "admin",
                    "observability",
                    "default",
                    &profiles,
                    Some(&requirement),
                )
                .await,
            Err(ManagedStoreError::CredentialNotFound)
        ));
    };
    check().await;
    store.activate_request_snapshot().await;
    let _control = store.disconnect_for_test().await;
    store
        .term()
        .admit()
        .unwrap()
        .scope(async {
            let (identity, admission) = store
                .resolve_broker_token_for_request(&hasher, &token.token)
                .await
                .unwrap();
            store
                .test_snapshot_credential_selection(
                    &identity,
                    admission.expect("snapshot admission"),
                    check(),
                )
                .await;
        })
        .await;
}
