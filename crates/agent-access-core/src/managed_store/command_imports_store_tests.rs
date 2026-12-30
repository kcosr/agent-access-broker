// Command import storage: migration `027_command_imports` from a schema-026
// store, accepted metadata, and `basic_api_token` execution slots. Rows that
// existed before the migration must stay byte-for-byte valid; see the golden
// vectors above, which these tests reuse and never change.

fn command_definition(modes: &[ImportedCredentialMode]) -> ImportedServiceDefinition {
    ImportedServiceDefinition {
        service: "ticketing".into(),
        display_name: "Ticketing".into(),
        adapter_kind: "command".into(),
        endpoint: "command:ticketing".into(),
        connection_settings: BTreeMap::new(),
        execution_bindings: modes
            .iter()
            .map(|mode| ImportedCredentialBinding::token(*mode, ImportedCredentialDelivery::Stdin))
            .collect(),
        discovery: ImportedDiscoveryCredential::Anonymous,
        transport_auth: false,
        invocation_limit: None,
    }
}

fn command_metadata(kind: Option<ImportedCredentialKind>) -> ImportedServiceMetadata {
    ImportedServiceMetadata {
        format: "agent-access-command/1".into(),
        version: "1.4.0".into(),
        credential: kind.map(|kind| crate::imports::ImportedCredentialDeclaration {
            kind,
            modes: vec![
                ImportedCredentialMode::Service,
                ImportedCredentialMode::PerUser,
            ],
        }),
        verify: true,
        resource_types: Vec::new(),
    }
}

fn command_action() -> ImportedActionWrite {
    ImportedActionWrite {
        definition: ImportedActionDefinition {
            download: false,
            action: "issue.view".into(),
            source: json!({"name":"issue.view"}),
            label: None,
            description: "Show one issue.".into(),
            input_schema: json!({"type":"object"}),
            output_schema: None,
            annotations: json!({"command":{}}),
            read_only: true,
        },
        status: ImportedActionStatus::Enabled,
    }
}

/// Discovers and accepts `issue.view` with `metadata`, as the host does.
async fn accept_command(
    store: &ManagedStore,
    metadata: Option<ImportedServiceMetadata>,
) -> Result<ImportedCatalog, ManagedStoreError> {
    let catalog = store.imported_catalog().await.unwrap();
    let record = catalog.service("ticketing").unwrap();
    let observed = store
        .write_imported_preview(
            ImportedPreviewWriteRequest {
                gateway_routes: None,
                service: "ticketing".into(),
                expected_version: record.version,
                expected_catalog_revision: catalog.revision,
                config_revision: "config-command".into(),
                credential_versions: BTreeMap::new(),
                manifest: json!({"tools":[]}),
                quarantine_actions: Vec::new(),
                actor: "admin".into(),
            },
            accept,
        )
        .await
        .unwrap()
        .catalog;
    let pending = store.imported_preview("ticketing").await.unwrap().unwrap();
    let record = observed.service("ticketing").unwrap();
    store
        .update_imported_service(
            ImportedServiceUpdateRequest {
                discovery_source: crate::imports::ImportedDiscoverySource::Remote,
                definition: record.definition.clone(),
                status: ImportedServiceStatus::Disabled,
                actions: vec![command_action()],
                expected_version: record.version,
                expected_catalog_revision: observed.revision,
                accepted_preview: Some(ImportedPreviewAcceptance {
                    manifest_hash: pending.manifest_hash,
                    config_revision: pending.config_revision,
                    credential_versions: pending.credential_versions,
                    accepted_metadata: metadata,
                }),
                actor: "admin".into(),
            },
            accept,
        )
        .await
        .map(|mutation| Arc::unwrap_or_clone(mutation.catalog))
}

async fn command_slot(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    token: &str,
    username: Option<&str>,
) -> Result<ImportedCatalog, ManagedStoreError> {
    let catalog = store.imported_catalog().await.unwrap();
    let record = catalog.service("ticketing").unwrap();
    store
        .write_imported_secret_for_test(
            ImportedSecretWriteRequest {
                service: "ticketing".into(),
                purpose: ImportedCredentialPurpose::Execution,
                expected_version: record.version,
                expected_catalog_revision: catalog.revision,
                token: token.into(),
                username: username.map(str::to_owned),
                actor: "admin".into(),
            },
            ring,
            |_, _| Ok(()),
        )
        .await
        .map(|mutation| Arc::unwrap_or_clone(mutation.catalog))
}

/// Every stored column of every slot row, BLOBs as hex with their storage
/// class, so a comparison is byte-for-byte.
#[tokio::test]
async fn username_token_slots_encrypt_the_managed_encoding_and_round_trip() {
    let (_temp, _config, store, ring) = fixture().await;
    store
        .create_imported_service(
            command_definition(&[
                ImportedCredentialMode::Service,
                ImportedCredentialMode::PerUser,
            ]),
            "admin",
            accept,
        )
        .await
        .unwrap();
    // The kind is unknown until the manifest's declaration is accepted.
    assert!(matches!(
        command_slot(&store, &ring, "svc-example", Some("svc-tickets")).await,
        Err(ManagedStoreError::InputInvalid(message)) if message.contains("Accept the command manifest")
    ));
    let metadata = command_metadata(Some(ImportedCredentialKind::UsernameToken));
    let catalog = accept_command(&store, Some(metadata.clone()))
        .await
        .unwrap();
    assert_eq!(
        catalog.service("ticketing").unwrap().accepted_metadata,
        Some(metadata)
    );
    for username in [None, Some(""), Some("bad\nname")] {
        assert!(
            command_slot(&store, &ring, "svc-example", username)
                .await
                .is_err()
        );
    }
    let long = "u".repeat(257);
    assert!(
        command_slot(&store, &ring, "svc-example", Some(&long))
            .await
            .is_err()
    );
    let catalog = command_slot(&store, &ring, "svc-example", Some("svc-tickets"))
        .await
        .unwrap();
    let version = catalog.service("ticketing").unwrap().slot_versions
        [&ImportedCredentialPurpose::Execution]
        .clone();
    {
        let row = secret_row(&store.test_writer().await, "ticketing", "execution")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.credential_kind, "basic_api_token");
        assert_eq!(
            String::from_utf8(aad(&row).unwrap()).unwrap(),
            format!(
                r#"["aab-imported-service-credential:v1","ticketing","execution","basic_api_token","{version}","old"]"#
            )
        );
        // The managed `basic_api_token` secret encoding.
        assert_eq!(
            decrypt(&ring, &row).unwrap(),
            r#"{"token":"svc-example","username":"svc-tickets"}"#
        );
    }
    let resolve = async |ring: &CredentialKeyRing| {
        store
            .resolve_imported_secret_for_test(
                "ticketing",
                ImportedCredentialPurpose::Execution,
                &version,
                ring,
            )
            .await
    };
    let credential = resolve(&ring).await.unwrap();
    assert_eq!(credential.kind().as_str(), "basic_api_token");
    assert_eq!(
        credential,
        agent_access_provider::test_support::basic_credential("svc-tickets", "svc-example")
    );
    store.check_ready(Some(&ring)).await.unwrap();
    // Rewrap preserves the plaintext encoding and the material version.
    let ring = CredentialKeyRing {
        active_key: "new".into(),
        ..ring
    };
    let rewrapped = rewrap(&store, &ring, "old", "new").await.unwrap();
    assert_eq!(rewrapped, 1);
    let row = secret_row(&store.test_writer().await, "ticketing", "execution")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.key_id.as_str(), row.material_version.as_str()),
        ("new", version.as_str())
    );
    assert_eq!(resolve(&ring).await.unwrap(), credential);
}

#[tokio::test]
async fn command_slots_follow_the_accepted_credential_declaration() {
    let (_temp, _config, store, ring) = fixture().await;
    store
        .create_imported_service(
            command_definition(&[ImportedCredentialMode::Service]),
            "admin",
            accept,
        )
        .await
        .unwrap();
    accept_command(
        &store,
        Some(command_metadata(Some(ImportedCredentialKind::Token))),
    )
    .await
    .unwrap();
    assert!(
        command_slot(&store, &ring, "svc-example", Some("svc-tickets"))
            .await
            .is_err()
    );
    let catalog = command_slot(&store, &ring, "svc-example", None)
        .await
        .unwrap();
    let version =
        &catalog.service("ticketing").unwrap().slot_versions[&ImportedCredentialPurpose::Execution];
    let row = secret_row(&store.test_writer().await, "ticketing", "execution")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.credential_kind, "bearer_token");
    assert_eq!(decrypt(&ring, &row).unwrap(), "svc-example");
    assert_eq!(
        store
            .resolve_imported_secret_for_test(
                "ticketing",
                ImportedCredentialPurpose::Execution,
                version,
                &ring
            )
            .await
            .unwrap(),
        bearer_credential("svc-example")
    );

    // A credential-free command has no execution slot at all.
    let (_temp, _config, store, ring) = fixture().await;
    store
        .create_imported_service(command_definition(&[]), "admin", accept)
        .await
        .unwrap();
    accept_command(&store, Some(command_metadata(None)))
        .await
        .unwrap();
    assert!(matches!(
        command_slot(&store, &ring, "svc-example", None).await,
        Err(ManagedStoreError::InputInvalid(message)) if message.contains("slot is not declared")
    ));
}

#[tokio::test]
async fn accepted_metadata_is_written_with_acceptance_and_its_credential_is_fixed() {
    let (_temp, _config, store, _ring) = fixture().await;
    store
        .create_imported_service(
            command_definition(&[ImportedCredentialMode::Service]),
            "admin",
            accept,
        )
        .await
        .unwrap();
    let mut metadata = command_metadata(Some(ImportedCredentialKind::Token));
    let accepted = accept_command(&store, Some(metadata.clone()))
        .await
        .unwrap();
    let first = accepted.service("ticketing").unwrap();
    assert_eq!(first.execution_version, first.version);
    let stored: String = {
        let row = store
            .pg_client()
            .await
            .query_one(
                "SELECT accepted_metadata_json FROM imported_services WHERE service='ticketing'",
                &[],
            )
            .await
            .unwrap();
        row.get(0)
    };
    assert_eq!(
        serde_json::from_str::<Value>(&stored).unwrap(),
        serde_json::to_value(&metadata).unwrap()
    );
    // Later acceptances replace display data, never the credential.
    metadata.version = "1.5.0".into();
    let catalog = accept_command(&store, Some(metadata.clone()))
        .await
        .unwrap();
    assert_eq!(
        catalog.service("ticketing").unwrap().accepted_metadata,
        Some(metadata.clone())
    );
    assert_eq!(
        catalog.service("ticketing").unwrap().execution_version,
        first.execution_version
    );

    // A verification contract can change twice without a selected action.
    for verify in [false, true] {
        metadata.verify = verify;
        let catalog = accept_command(&store, Some(metadata.clone()))
            .await
            .unwrap();
        let record = catalog.service("ticketing").unwrap();
        assert_eq!(record.execution_version, record.version);
        assert_eq!(record.actions, first.actions);
    }
    for credential in [None, Some(ImportedCredentialKind::UsernameToken)] {
        let changed = ImportedServiceMetadata {
            credential: command_metadata(credential).credential,
            ..metadata.clone()
        };
        assert!(matches!(
            accept_command(&store, Some(changed)).await,
            Err(ManagedStoreError::InputInvalid(message)) if message.contains("cannot change")
        ));
    }
    assert!(accept_command(&store, None).await.is_err());
    let mut invalid = metadata;
    invalid.format = String::new();
    assert!(accept_command(&store, Some(invalid)).await.is_err());
    // A corrupted column makes the catalog unreadable rather than silently
    // dropping the declaration.
    store
        .pg_client()
        .await
        .execute(
            "UPDATE imported_services SET accepted_metadata_json='{}' WHERE service='ticketing'",
            &[],
        )
        .await
        .unwrap();
    assert!(matches!(
        store.imported_catalog().await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
}

#[tokio::test]
async fn updates_keep_credential_modes_within_the_accepted_declaration() {
    let update = async |store: &ManagedStore, modes: &[ImportedCredentialMode]| {
        let catalog = store.imported_catalog().await.unwrap();
        let mut request = update(&catalog);
        request.definition = command_definition(modes);
        request.status = catalog.services[0].status;
        store.update_imported_service(request, accept).await
    };
    let mut service_only = command_metadata(Some(ImportedCredentialKind::Token));
    service_only.credential.as_mut().unwrap().modes = vec![ImportedCredentialMode::Service];
    let (_temp, _config, store, _ring) = fixture().await;
    store
        .create_imported_service(
            command_definition(&[ImportedCredentialMode::Service]),
            "admin",
            accept,
        )
        .await
        .unwrap();
    accept_command(&store, Some(service_only)).await.unwrap();
    assert!(matches!(
        update(&store, &[ImportedCredentialMode::Service, ImportedCredentialMode::PerUser]).await,
        Err(ManagedStoreError::InputInvalid(message)) if message.contains("only the credential modes service")
    ));
    update(&store, &[ImportedCredentialMode::Service])
        .await
        .unwrap();

    // A command without a credential takes no credential modes at all.
    let (_temp, _config, store, _ring) = fixture().await;
    store
        .create_imported_service(command_definition(&[]), "admin", accept)
        .await
        .unwrap();
    accept_command(&store, Some(command_metadata(None)))
        .await
        .unwrap();
    assert!(matches!(
        update(&store, &[ImportedCredentialMode::Service]).await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    let (_temp, _config, store, _ring) = fixture().await;
    store
        .create_imported_service(
            command_definition(&[ImportedCredentialMode::Service]),
            "admin",
            accept,
        )
        .await
        .unwrap();
    assert!(matches!(
        accept_command(&store, Some(command_metadata(None))).await,
        Err(ManagedStoreError::InputInvalid(message)) if message.contains("declares no credential")
    ));

    // Acceptance checks the declaration it stores.
    let (_temp, _config, store, _ring) = fixture().await;
    store
        .create_imported_service(command_definition(&[]), "admin", accept)
        .await
        .unwrap();
    assert!(matches!(
        accept_command(&store, Some(command_metadata(Some(ImportedCredentialKind::Token)))).await,
        Err(ManagedStoreError::InputInvalid(message)) if message.contains("declares a credential")
    ));
}
