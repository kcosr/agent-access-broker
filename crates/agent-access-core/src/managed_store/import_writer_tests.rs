fn prepared_writer(credential: ImportCredential) -> PreparedImportWriter {
    PreparedImportWriter {
        principal: "admin".into(),
        credential,
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        unconfirmed: None,
        discovery_usage: None,
    }
}

#[test]
fn prepared_import_checks_deadline_actor_and_generation_before_effects() {
    let (_temp, _config, store, _ring) = fixture();
    let commit = |writer, generation| {
        store
            .for_import_writer(writer, Arc::default(), generation)
            .create_imported_service(definition(), "admin", accept)
    };
    let mut expired = prepared_writer(ImportCredential::Classless);
    expired.deadline = tokio::time::Instant::now();
    assert!(matches!(
        commit(expired, None),
        Err(ManagedStoreError::Unavailable(_))
    ));
    let stale = prepared_writer(ImportCredential::Classless);
    let generation = store.policy_revision().unwrap().generation + 1;
    assert!(matches!(
        commit(stale, Some(generation)),
        Err(ManagedStoreError::VersionConflict)
    ));
    let mut wrong_actor = prepared_writer(ImportCredential::Classless);
    wrong_actor.principal = "other".into();
    assert!(matches!(
        commit(wrong_actor, None),
        Err(ManagedStoreError::RightMissing)
    ));
    assert_eq!(
        store.imported_catalog().unwrap(),
        ImportedCatalog::default()
    );
    commit(prepared_writer(ImportCredential::Classless), None).unwrap();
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
            .for_import_writer(prepared_writer(credential), Arc::default(), None)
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

fn prepared_store(store: &ManagedStore, base: &Arc<ImportedCatalog>) -> ManagedStore {
    store.for_import_writer(
        prepared_writer(ImportCredential::Classless),
        base.clone(),
        None,
    )
}

#[test]
fn prepared_mutations_share_only_unchanged_records_and_match_full_reads() {
    let (_temp, _config, store, ring) = fixture();
    let mut neighbour = definition();
    neighbour.service = "zulu".into();
    let original = store
        .create_imported_service(neighbour, "admin", accept)
        .unwrap()
        .catalog;
    let verify = |before: &Arc<ImportedCatalog>, result: ImportedMutationResult<()>| {
        let after = result.catalog;
        assert_eq!(after.revision, before.revision + 1);
        assert!(Arc::ptr_eq(
            before.services.last().unwrap(),
            &after.services[1]
        ));
        assert!(!Arc::ptr_eq(&before.services[0], &after.services[0]));
        let fresh = store.imported_catalog().unwrap();
        assert_eq!(fresh, *after);
        assert_eq!(
            after.encoded_len().unwrap(),
            serde_json::to_vec(&fresh).unwrap().len()
        );
        assert_eq!(
            serde_json::to_vec(&fresh).unwrap(),
            serde_json::to_vec(&*after).unwrap()
        );
        after
    };
    let mut base = verify(
        &original,
        prepared_store(&store, &original)
            .create_imported_service(definition(), "admin", accept)
            .unwrap(),
    );
    base = verify(
        &base,
        prepared_store(&store, &base)
            .write_imported_secret_for_test(slot(&base, "discovery-token"), &ring, |catalog, _| {
                accept(catalog)
            })
            .unwrap(),
    );
    let mut request = update(&base);
    let mut query = action();
    query.definition.input_schema["example"] = json!(-0.0);
    request.actions.push(query);
    base = verify(
        &base,
        prepared_store(&store, &base)
            .update_imported_service(request, accept)
            .unwrap(),
    );
    let mut discovery = pending(&base);
    discovery.quarantine_actions.push("query".into());
    base = verify(
        &base,
        prepared_store(&store, &base)
            .write_imported_preview(discovery, accept)
            .unwrap(),
    );
    assert_eq!(
        base.services[0].actions[0].status,
        ImportedActionStatus::Quarantined
    );
    let preview = store.imported_preview("observability").unwrap().unwrap();
    assert_eq!(
        store.imported_preview_for(&base, "observability").unwrap(),
        Some(preview.clone())
    );
    let mut request = update(&base);
    request.accepted_preview = Some(ImportedPreviewAcceptance {
        manifest_hash: preview.manifest_hash,
        config_revision: preview.config_revision,
        credential_versions: preview.credential_versions,
        accepted_metadata: None,
    });
    request.actions[0].status = ImportedActionStatus::Enabled;
    base = verify(
        &base,
        prepared_store(&store, &base)
            .update_imported_service(request, accept)
            .unwrap(),
    );
    assert!(store.imported_preview("observability").unwrap().is_none());
    for step in 0..3 {
        let mut request = update(&base);
        match step {
            0 => request.definition.display_name = "Label \"two\" 🎫".into(),
            1 => {
                request.definition.invocation_limit =
                    Some(crate::imports::ImportedInvocationLimit {
                        requests: 2,
                        window_seconds: 10,
                    })
            }
            _ => (), // Even a no-op advances both revisions.
        }
        base = verify(
            &base,
            prepared_store(&store, &base)
                .update_imported_service(request, accept)
                .unwrap(),
        );
    }
    assert_eq!(base.revision, 9);
    let delete = ImportedSecretDeleteRequest {
        service: "observability".into(),
        purpose: ImportedCredentialPurpose::Execution,
        expected_version: base.services[0].version,
        expected_catalog_revision: base.revision,
        actor: "admin".into(),
    };
    let last = verify(
        &base,
        prepared_store(&store, &base)
            .delete_imported_secret(delete, accept)
            .unwrap(),
    );
    assert!(last.services[0].slot_versions.is_empty());
    // A direct store caller has no runtime base.
    let fresh = store
        .update_imported_service(update(&last), accept)
        .unwrap();
    assert!(!Arc::ptr_eq(&last.services[1], &fresh.catalog.services[1]));
}

#[test]
fn prepared_mutations_refuse_stale_catalogs_and_unexpected_service_versions() {
    let (_temp, _config, store, _ring) = fixture();
    let base = store
        .create_imported_service(definition(), "admin", accept)
        .unwrap()
        .catalog;
    let mut neighbour = definition();
    neighbour.service = "zulu".into();
    let current = store
        .create_imported_service(neighbour.clone(), "admin", accept)
        .unwrap()
        .catalog;
    neighbour.service = "alpha".into();
    assert!(matches!(
        prepared_store(&store, &base).create_imported_service(neighbour, "admin", reject),
        Err(ManagedStoreError::VersionConflict)
    ));
    assert_eq!(store.imported_catalog().unwrap(), *current);

    // Simulate a writer that failed to advance the catalog revision. Verify
    // changed, extra, and missing rows independently of the revision check.
    let check = |admitted: &Arc<ImportedCatalog>| {
        let durable = store.imported_catalog().unwrap();
        assert!(matches!(
            prepared_store(&store, admitted).update_imported_service(update(admitted), reject),
            Err(ManagedStoreError::VersionConflict)
        ));
        assert_eq!(store.imported_catalog().unwrap(), durable);
    };
    store
        .connection
        .lock()
        .unwrap()
        .execute(
            "UPDATE imported_services SET version=version+1 WHERE service='zulu'",
            [],
        )
        .unwrap();
    check(&current);
    let mut missing = (*base).clone();
    missing.revision = current.revision;
    check(&Arc::new(missing));
    store
        .connection
        .lock()
        .unwrap()
        .execute("DELETE FROM imported_services WHERE service='zulu'", [])
        .unwrap();
    check(&current);
}

#[test]
fn catalog_lengths_match_serialization_and_round_trip_immutable_records() {
    let (_temp, _config, store, _ring) = fixture();
    let base = store
        .create_imported_service(definition(), "admin", accept)
        .unwrap()
        .catalog;
    let mut record = (**base.services[0]).clone();
    record.status = ImportedServiceStatus::Retired;
    record.definition.display_name = "quoted \"🚀\"\n\\\t".into();
    record.actions.push(ImportedActionRecord {
        definition: action().definition,
        status: ImportedActionStatus::Retired,
        version: 2,
        definition_hash: "test".into(),
    });
    record.actions[0].definition.input_schema["example"] = json!(-0.0);
    let negative = record.clone().stored();
    record.actions[0].definition.input_schema["example"] = json!(0.0);
    let positive = record.stored();
    assert_eq!(negative, positive);
    assert_eq!(negative.encoded_len, positive.encoded_len + 1);

    let mut catalog = ImportedCatalog::default();
    for next in [
        None,
        Some(negative),
        Some(Arc::clone(&base.services[0])),
        Some(positive),
    ] {
        catalog.services.extend(next);
        for revision in [0, 9, 10, 99, 100, u64::MAX] {
            catalog.revision = revision;
            let json = serde_json::to_vec(&catalog).unwrap();
            assert_eq!(catalog.encoded_len().unwrap(), json.len());
            let decoded: ImportedCatalog = serde_json::from_slice(&json).unwrap();
            assert_eq!(decoded.encoded_len().unwrap(), json.len());
            assert_eq!(serde_json::to_vec(&decoded).unwrap(), json);
        }
    }
    let mut forged = serde_json::to_value(&catalog).unwrap();
    forged["services"][0]["encodedLen"] = json!(0);
    assert!(serde_json::from_value::<ImportedCatalog>(forged).is_err());
}

#[test]
fn shared_catalog_size_includes_unedited_records_and_revision_digits() {
    let (_temp, _config, store, _ring) = fixture();
    let mut neighbour = definition();
    neighbour.service = "zulu".into();
    let mut base = store
        .create_imported_service(neighbour, "admin", accept)
        .unwrap()
        .catalog;
    // A synthetic large record isolates the exact envelope limit from the
    // separate per-field limits. The shared record stays immutable on writes.
    let bytes = serde_json::to_vec(&*base).unwrap().len();
    let catalog = Arc::make_mut(&mut base);
    let mut record = (**catalog.services[0]).clone();
    record
        .definition
        .display_name
        .push_str(&"x".repeat(64 * 1024 * 1024 - bytes - 1));
    catalog.services[0] = record.stored();
    let limit = 64 * 1024 * 1024;
    for (revision, expected) in [(9, limit - 1), (10, limit), (100, limit + 1)] {
        let mut candidate = (*base).clone();
        candidate.revision = revision;
        assert_eq!(candidate.encoded_len().unwrap(), expected);
        assert_eq!(candidate.checked().is_ok(), expected <= limit);
    }
    assert!(matches!(
        prepared_store(&store, &base).create_imported_service(definition(), "admin", accept),
        Err(ManagedStoreError::InputInvalid(_))
    ));
    let untouched = store.imported_catalog().unwrap();
    assert_eq!(untouched.revision, 1);
    assert_eq!(untouched.services.len(), 1);
}

#[test]
fn prepared_edit_skips_identical_action_writes_and_preserves_exact_numbers() {
    let (_temp, _config, store, _ring) = fixture();
    let draft = store
        .create_imported_service(definition(), "admin", accept)
        .unwrap()
        .catalog;
    let writer = prepared_store(&store, &draft);
    let mut first = update(&draft);
    first.actions.push(action());
    first.actions[0].definition.input_schema["example"] = json!(-0.0);
    let accepted = writer
        .update_imported_service(first, accept)
        .unwrap()
        .catalog;
    // A current request cannot make a writer bound to an older base reusable.
    assert!(matches!(
        writer.update_imported_service(update(&accepted), reject),
        Err(ManagedStoreError::VersionConflict)
    ));
    store
        .connection
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER reject_rewrite BEFORE UPDATE ON imported_actions
         BEGIN SELECT RAISE(ABORT, 'unchanged action rewritten'); END;",
        )
        .unwrap();
    let mut edit = update(&accepted);
    edit.definition.display_name = "New label".into();
    let renamed = prepared_store(&store, &accepted)
        .update_imported_service(edit, accept)
        .unwrap()
        .catalog;
    assert_eq!(renamed.services[0].actions, accepted.services[0].actions);
    store
        .connection
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_rewrite")
        .unwrap();

    let mut change = update(&renamed);
    change.actions[0].definition.input_schema["example"] = json!(0.0);
    let changed = prepared_store(&store, &renamed)
        .update_imported_service(change, accept)
        .unwrap()
        .catalog;
    let saved = store.imported_catalog().unwrap();
    let updated = &saved.services[0].actions[0];
    assert_eq!(updated, &changed.services[0].actions[0]);
    assert_ne!(
        updated.definition_hash,
        renamed.services[0].actions[0].definition_hash
    );
    assert!(
        updated.definition.input_schema["example"]
            .as_f64()
            .unwrap()
            .is_sign_positive()
    );
}

#[test]
fn intervening_publication_hides_the_preview_without_failing_the_read() {
    let (_temp, _config, store, _ring) = fixture();
    let draft = store
        .create_imported_service(gateway_definition(), "admin", accept)
        .unwrap()
        .catalog;
    let admitted = prepared_store(&store, &draft)
        .write_imported_preview(gateway_pending(&draft), accept)
        .unwrap()
        .catalog;
    let read = |catalog: &ImportedCatalog| {
        store
            .imported_preview_for(catalog, "observability")
            .unwrap()
    };
    assert!(read(&admitted).is_some());
    let mut neighbour = definition();
    neighbour.service = "zulu".into();
    let current = prepared_store(&store, &admitted)
        .create_imported_service(neighbour, "admin", accept)
        .unwrap()
        .catalog;
    assert!(Arc::ptr_eq(&admitted.services[0], &current.services[0]));
    assert!(read(&admitted).is_none());
    assert!(read(&current).is_none());
}
