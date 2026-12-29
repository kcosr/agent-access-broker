// Retained raw source shares the existing preview/version publication boundary.
fn upload_definition() -> ImportedServiceDefinition {
    let mut definition = definition();
    definition.adapter_kind = "openapi_http".into();
    definition.discovery = ImportedDiscoveryCredential::Anonymous;
    definition
        .connection_settings
        .insert("definitionSource".into(), "upload".into());
    definition
}

fn document_preview(catalog: &ImportedCatalog) -> ImportedPreviewWriteRequest {
    ImportedPreviewWriteRequest {
        gateway_routes: None,
        service: "observability".into(),
        expected_version: catalog.services[0].version,
        expected_catalog_revision: catalog.revision,
        config_revision: "config-one".into(),
        credential_versions: BTreeMap::new(),
        manifest: json!({"tools":[]}),
        quarantine_actions: vec![],
        actor: "admin".into(),
    }
}

fn prepared_document(
    catalog: &ImportedCatalog,
    bytes: &[u8],
) -> crate::PreparedImportedDocumentUpload {
    crate::PreparedImportedDocumentUpload::for_test(
        catalog.clone(),
        "observability",
        Some("spec.json".into()),
        bytes.to_vec(),
    )
    .unwrap()
}

#[tokio::test]
async fn uploaded_document_atomic_preview_and_exact_bytes_survive_restart() {
    let (_temp, config, store, _) = fixture().await;
    let draft = store
        .create_imported_service(upload_definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let bytes = b"{ \"marker\": \"source-only-private-content\", \"paths\": {} }\n";
    let prepared = prepared_document(&draft, bytes);
    assert!(!format!("{prepared:?}").contains("source-only-private-content"));
    let saved = prepared_store(&store, &draft)
        .write_imported_document_preview(document_preview(&draft), &prepared, accept)
        .await
        .unwrap()
        .catalog;
    assert_eq!(saved.revision, draft.revision + 1);
    assert_eq!(saved.services[0].version, draft.services[0].version + 1);
    assert_eq!(
        saved.services[0].document.as_ref(),
        Some(prepared.metadata())
    );
    assert_eq!(prepared.metadata().byte_length, bytes.len() as u64);
    assert_eq!(prepared.metadata().sha256, sha256_hex(bytes));
    assert_eq!(
        store.imported_document(&saved.services[0]).await.unwrap(),
        bytes
    );
    assert!(
        !serde_json::to_string(&saved)
            .unwrap()
            .contains("source-only-private-content")
    );
    assert!(!format!("{saved:?}").contains("source-only-private-content"));
    let preview = store
        .imported_preview("observability")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(preview.service_version, saved.services[0].version);
    assert_eq!(preview.catalog_revision, saved.revision);
    drop(store);
    let reopened = config.store();
    assert_eq!(reopened.imported_catalog().await.unwrap(), *saved);
    assert_eq!(
        reopened
            .imported_document(&saved.services[0])
            .await
            .unwrap(),
        bytes
    );
    assert_eq!(
        reopened.imported_preview("observability").await.unwrap(),
        Some(preview)
    );
}

#[tokio::test]
async fn uploaded_document_failed_candidate_and_stale_proof_preserve_source_preview_and_versions() {
    let (_temp, _config, store, _) = fixture().await;
    let draft = store
        .create_imported_service(upload_definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let first = prepared_document(&draft, br#"{"old":true}"#);
    let saved = store
        .write_imported_document_preview(document_preview(&draft), &first, accept)
        .await
        .unwrap()
        .catalog;
    let preview = store.imported_preview("observability").await.unwrap();
    let next = prepared_document(&saved, br#"{"replacement":true}"#);
    assert!(
        store
            .write_imported_document_preview(document_preview(&saved), &next, reject)
            .await
            .is_err()
    );
    assert!(matches!(
        store
            .write_imported_document_preview(document_preview(&saved), &first, accept)
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert_eq!(store.imported_catalog().await.unwrap(), *saved);
    assert_eq!(
        store.imported_preview("observability").await.unwrap(),
        preview
    );
    assert_eq!(
        store.imported_document(&saved.services[0]).await.unwrap(),
        first.bytes()
    );
    assert!(matches!(
        store.imported_document(&draft.services[0]).await,
        Err(ManagedStoreError::VersionConflict)
    ));
    let mut mismatched = saved.services[0].as_ref().clone();
    mismatched.document = None;
    assert!(matches!(
        store.imported_document(&mismatched).await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert!(matches!(
        next.validate(&saved.services[0], saved.revision + 1),
        Err(ManagedStoreError::VersionConflict)
    ));
}

#[tokio::test]
async fn uploaded_document_draft_settings_retain_source_and_remote_switch_deletes_atomically() {
    use crate::imports::ImportedDiscoverySource;
    let (_temp, _config, store, _) = fixture().await;
    let draft = store
        .create_imported_service(upload_definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let source = prepared_document(&draft, b"{}");
    let saved = store
        .write_imported_document_preview(document_preview(&draft), &source, accept)
        .await
        .unwrap()
        .catalog;
    let mut edit = update(&saved);
    edit.status = ImportedServiceStatus::Draft;
    edit.discovery_source = ImportedDiscoverySource::StoredDocument;
    edit.definition
        .connection_settings
        .insert("securityScheme".into(), "basic".into());
    edit.definition.execution_bindings[0].delivery = ImportedCredentialDelivery::Basic;
    let saved = store
        .update_imported_service(edit, accept)
        .await
        .unwrap()
        .catalog;
    assert_eq!(
        store.imported_document(&saved.services[0]).await.unwrap(),
        b"{}"
    );
    let mut remote = update(&saved);
    remote.status = ImportedServiceStatus::Draft;
    remote
        .definition
        .connection_settings
        .remove("definitionSource");
    remote.definition.connection_settings.insert(
        "definitionUrl".into(),
        "https://tools.example/spec.json".into(),
    );
    assert!(
        store
            .update_imported_service(remote.clone(), reject)
            .await
            .is_err()
    );
    assert_eq!(store.imported_catalog().await.unwrap(), *saved);
    assert_eq!(
        store.imported_document(&saved.services[0]).await.unwrap(),
        b"{}"
    );
    let changed = store
        .update_imported_service(remote, accept)
        .await
        .unwrap()
        .catalog;
    assert!(changed.services[0].document.is_none());
    assert_eq!(
        count_table(&store.test_writer().await, "imported_source_documents")
            .await
            .unwrap(),
        0
    );
}

#[test]
fn uploaded_document_bounds_and_filename_validation_do_not_echo_content() {
    use super::super::imported_documents::{validate_document_bytes, validate_document_filename};
    assert!(
        validate_document_bytes(&vec![b' '; crate::imports::IMPORT_MAX_DOCUMENT_BYTES]).is_ok()
    );
    for bytes in [
        vec![],
        vec![0xff],
        vec![b'X'; crate::imports::IMPORT_MAX_DOCUMENT_BYTES + 1],
    ] {
        assert!(validate_document_bytes(&bytes).is_err());
    }
    for filename in [
        "",
        ".",
        "..",
        "...",
        "/tmp/spec.json",
        "x\\spec.json",
        "bad\0name",
        "bad\u{85}name",
    ] {
        let error = validate_document_filename(Some(filename)).unwrap_err();
        assert!(!error.to_string().contains(filename) || filename.is_empty());
    }
    assert!(validate_document_filename(Some(&"é".repeat(128))).is_err());
    assert!(validate_document_filename(Some(&"a".repeat(255))).is_ok());
    assert!(validate_document_filename(Some(".spec é.json")).is_ok());
    assert!(validate_document_filename(None).is_ok());
}

#[tokio::test]
async fn uploaded_document_corrupt_content_is_rejected_on_load_and_reopen() {
    let (_temp, config, store, _) = fixture().await;
    let draft = store
        .create_imported_service(upload_definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let source = prepared_document(&draft, b"{}");
    let saved = store
        .write_imported_document_preview(document_preview(&draft), &source, accept)
        .await
        .unwrap()
        .catalog;
    store
        .pg_client()
        .await
        .execute(
            "UPDATE imported_source_documents SET content=$1 WHERE service='observability'",
            &[&b"[]".as_slice()],
        )
        .await
        .unwrap();
    assert!(store.imported_document(&saved.services[0]).await.is_err());
    drop(store);
    assert!(config.store().check_ready(None).await.is_err());
}
