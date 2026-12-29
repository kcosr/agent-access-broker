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

fn prepared_store(store: &ManagedStore, base: &Arc<ImportedCatalog>) -> ManagedStore {
    let mut writer = store.clone();
    writer.import_base = Some(Arc::clone(base));
    writer
}

#[tokio::test]
async fn prepared_mutations_share_only_unchanged_records_and_match_full_reads() {
    let (_temp, _config, store, ring) = fixture().await;
    let mut neighbour = definition();
    neighbour.service = "zulu".into();
    let original = store
        .create_imported_service(neighbour, "admin", accept)
        .await
        .unwrap()
        .catalog;

    let verify = async |before: &Arc<ImportedCatalog>, result: ImportedMutationResult<()>| {
        let after = result.catalog;
        assert_eq!(after.revision, before.revision + 1);
        assert!(Arc::ptr_eq(
            before.services.last().unwrap(),
            &after.services[1]
        ));
        assert!(!Arc::ptr_eq(&before.services[0], &after.services[0]));
        let fresh = store.imported_catalog().await.unwrap();
        // The execution stamp is checked by equality but omitted from JSON.
        assert_eq!(fresh, *after);
        assert_eq!(
            after.encoded_len().unwrap(),
            serde_json::to_vec(&fresh).unwrap().len()
        );
        assert_eq!(
            serde_json::to_vec(&fresh).unwrap(),
            serde_json::to_vec(&after).unwrap()
        );
        after
    };
    let inserted = prepared_store(&store, &original)
        .create_imported_service(definition(), "admin", accept)
        .await
        .unwrap();
    let mut base = verify(&original, inserted).await;
    let provisioned = prepared_store(&store, &base)
        .write_imported_secret_for_test(slot(&base, "discovery-token"), &ring, |catalog, _| {
            accept(catalog)
        })
        .await
        .unwrap();
    base = verify(&base, provisioned).await;
    let mut request = update(&base);
    request.actions.push(action());
    request.actions[0].definition.input_schema["example"] = json!(-0.0);
    let updated = prepared_store(&store, &base)
        .update_imported_service(request, accept)
        .await
        .unwrap();
    base = verify(&base, updated).await;
    let mut discovery = pending(&base);
    discovery.quarantine_actions.push("query".into());
    let saved = prepared_store(&store, &base)
        .write_imported_preview(discovery, accept)
        .await
        .unwrap();
    base = verify(&base, saved).await;
    assert_eq!(
        base.services[0].actions[0].status,
        ImportedActionStatus::Quarantined
    );
    let preview = store
        .imported_preview_for(&base, "observability")
        .await
        .unwrap()
        .unwrap();
    let mut request = update(&base);
    request.accepted_preview = Some(ImportedPreviewAcceptance {
        manifest_hash: preview.manifest_hash,
        config_revision: preview.config_revision,
        credential_versions: preview.credential_versions,
        accepted_metadata: None,
    });
    request.actions[0].status = ImportedActionStatus::Enabled;
    let accepted = prepared_store(&store, &base)
        .update_imported_service(request, accept)
        .await
        .unwrap();
    base = verify(&base, accepted).await;
    assert!(
        store
            .imported_preview("observability")
            .await
            .unwrap()
            .is_none()
    );

    for step in 0..3 {
        let mut request = update(&base);
        match step {
            0 => request.definition.display_name = "Label \"two\" 🎫".into(),
            1 => {
                request.definition.invocation_limit =
                    Some(crate::imports::ImportedInvocationLimit {
                        requests: 2,
                        window_seconds: 10,
                    });
            }
            _ => (), // Even a no-op advances both revisions.
        }
        let updated = prepared_store(&store, &base)
            .update_imported_service(request, accept)
            .await
            .unwrap();
        assert_eq!(
            updated.catalog.services[0].execution_version,
            base.services[0].execution_version
        );
        base = verify(&base, updated).await;
    }
    assert_eq!(base.revision, 9);
    let delete = ImportedSecretDeleteRequest {
        service: "observability".into(),
        purpose: ImportedCredentialPurpose::Execution,
        expected_version: base.services[0].version,
        expected_catalog_revision: base.revision,
        actor: "admin".into(),
    };
    let deleted = prepared_store(&store, &base)
        .delete_imported_secret(delete, accept)
        .await
        .unwrap();
    let last = verify(&base, deleted).await;
    assert!(last.services[0].slot_versions.is_empty());
    // Direct store calls have no runtime catalog to share.
    let fresh = store
        .update_imported_service(update(&last), accept)
        .await
        .unwrap();
    assert!(!Arc::ptr_eq(&last.services[1], &fresh.catalog.services[1]));
}

#[tokio::test]
async fn prepared_mutations_refuse_stale_catalogs_and_unexpected_service_versions() {
    let (_temp, _config, store, _ring) = fixture().await;
    let base = store
        .create_imported_service(definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let mut neighbour = definition();
    neighbour.service = "zulu".into();
    let current = store
        .create_imported_service(neighbour.clone(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let before = last_commit(&store).await;
    neighbour.service = "alpha".into();
    assert!(matches!(
        prepared_store(&store, &base)
            .create_imported_service(neighbour, "admin", reject)
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert_eq!(store.imported_catalog().await.unwrap(), *current);
    assert_eq!(last_commit(&store).await, before);

    // Simulate drift without advancing the catalog. Each refusal must roll
    // back the target, the revision bump and the publication receipt.
    let check = async |admitted: &Arc<ImportedCatalog>| {
        let durable = store.imported_catalog().await.unwrap();
        assert!(matches!(
            prepared_store(&store, admitted)
                .update_imported_service(update(admitted), reject)
                .await,
            Err(ManagedStoreError::VersionConflict)
        ));
        assert_eq!(store.imported_catalog().await.unwrap(), durable);
        assert_eq!(last_commit(&store).await, before);
    };
    let mut missing = (*base).clone();
    missing.revision = current.revision;
    check(&Arc::new(missing)).await;
    let db = store.pg_client().await;
    db.execute(
        "UPDATE imported_services SET version=version+1 WHERE service='zulu'",
        &[],
    )
    .await
    .unwrap();
    check(&current).await;
    let bumped = Arc::new(store.imported_catalog().await.unwrap());
    db.execute(
        "UPDATE imported_services SET execution_version=version WHERE service='zulu'",
        &[],
    )
    .await
    .unwrap();
    check(&bumped).await;
    db.execute("DELETE FROM imported_services WHERE service='zulu'", &[])
        .await
        .unwrap();
    check(&current).await;
}

#[tokio::test]
async fn catalog_lengths_match_serialization_and_round_trip_immutable_records() {
    let (_temp, _config, store, _ring) = fixture().await;
    let base = store
        .create_imported_service(definition(), "admin", accept)
        .await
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

#[tokio::test]
async fn shared_catalog_size_includes_unedited_records_and_revision_digits() {
    let (_temp, _config, store, _ring) = fixture().await;
    let mut neighbour = definition();
    neighbour.service = "zulu".into();
    let mut base = store
        .create_imported_service(neighbour, "admin", accept)
        .await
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
        prepared_store(&store, &base)
            .create_imported_service(definition(), "admin", accept)
            .await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    let untouched = store.imported_catalog().await.unwrap();
    assert_eq!(untouched.revision, 1);
    assert_eq!(untouched.services.len(), 1);
}

#[tokio::test]
async fn prepared_edit_skips_identical_action_writes_and_preserves_exact_numbers() {
    let (_temp, _config, store, _ring) = fixture().await;
    let draft = store
        .create_imported_service(definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let writer = prepared_store(&store, &draft);
    let mut first = update(&draft);
    first.actions.push(action());
    first.actions[0].definition.input_schema["example"] = json!(-0.0);
    let accepted = writer
        .update_imported_service(first, accept)
        .await
        .unwrap()
        .catalog;
    assert!(matches!(
        writer
            .update_imported_service(update(&accepted), reject)
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));

    // PostgreSQL assigns a new xmin even for an identical UPDATE. The
    // service metadata must still advance the request snapshot revision.
    let db = store.pg_client().await;
    let stamps = async || {
        let row = db.query_one(
            "SELECT a.xmin::text, r.imports_revision FROM imported_actions a
             CROSS JOIN request_snapshot_revision r WHERE a.service='observability' AND a.action='query'",
            &[],
        ).await.unwrap();
        (row.get::<_, String>(0), row.get::<_, i64>(1))
    };
    let (xmin, revision) = stamps().await;
    let mut edit = update(&accepted);
    edit.definition.display_name = "New label".into();
    let renamed = prepared_store(&store, &accepted)
        .update_imported_service(edit, accept)
        .await
        .unwrap()
        .catalog;
    assert_eq!(renamed.services[0].actions, accepted.services[0].actions);
    assert_eq!(stamps().await, (xmin.clone(), revision + 1));

    let unchanged = prepared_store(&store, &renamed)
        .update_imported_service(update(&renamed), accept)
        .await
        .unwrap()
        .catalog;
    assert_eq!(stamps().await, (xmin, revision + 2));

    let mut change = update(&unchanged);
    change.actions[0].definition.input_schema["example"] = json!(0.0);
    let changed = prepared_store(&store, &unchanged)
        .update_imported_service(change, accept)
        .await
        .unwrap()
        .catalog;
    let saved = store.imported_catalog().await.unwrap();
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

#[tokio::test]
async fn intervening_publication_hides_the_preview_without_failing_the_read() {
    let (_temp, _config, store, _ring) = fixture().await;
    let draft = store
        .create_imported_service(gateway_definition(), "admin", accept)
        .await
        .unwrap()
        .catalog;
    let admitted = prepared_store(&store, &draft)
        .write_imported_preview(gateway_pending(&draft), accept)
        .await
        .unwrap()
        .catalog;
    let read = async |catalog: &ImportedCatalog| {
        store
            .imported_preview_for(catalog, "observability")
            .await
            .unwrap()
    };
    assert!(read(&admitted).await.is_some());
    let mut neighbour = definition();
    neighbour.service = "zulu".into();
    let current = prepared_store(&store, &admitted)
        .create_imported_service(neighbour, "admin", accept)
        .await
        .unwrap()
        .catalog;
    assert!(Arc::ptr_eq(&admitted.services[0], &current.services[0]));
    assert!(read(&admitted).await.is_none());
    assert!(read(&current).await.is_none());
}

#[tokio::test]
async fn imported_grant_summary_filters_by_service_and_retains_disabled_in_grant_order() {
    let (_temp, _config, store, _ring) = fixture().await;
    for (id, service, status) in [
        ("zulu", "observability", "disabled"),
        ("removed", "observability", "active"),
        ("other", "telemetry", "active"),
        ("alpha", "observability", "active"),
    ] {
        let mut grant = super::super::tests::policy_grant_create_request(id.into());
        grant.service = service.into();
        grant.status = Some(status.into());
        grant.actions = vec!["query".into()];
        if id == "alpha" {
            grant.actions.push("describe".into());
        }
        store
            .create_policy_grant(grant, |_, _, _, _| Ok(()))
            .await
            .unwrap();
    }
    store
        .delete_policy_grant(
            ManagedPolicyGrantStatusRequest {
                grant_id: "removed".into(),
                expected_version: 1,
                updated_by: "admin".into(),
            },
            |_, _, _, _| Ok(()),
        )
        .await
        .unwrap();
    let summary = store.imported_grant_summary("observability").await.unwrap();
    assert_eq!(summary.all, ["zulu", "alpha"]);
    assert_eq!(summary.by_action.len(), 2);
    assert_eq!(summary.by_action["query"], summary.all);
    assert_eq!(summary.by_action["describe"], ["alpha"]);
}
