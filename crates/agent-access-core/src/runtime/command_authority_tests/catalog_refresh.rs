//! Exercise real catalog writes against an isolated PostgreSQL deployment.
//! Simulate a skipped publication by keeping the old runtime detached.
use super::*;
use crate::{
    ImportedActionWrite, ImportedPreviewAcceptance, ImportedPreviewWriteRequest,
    ImportedServiceUpdateRequest, ImportedTypeEffects, PrincipalRole, PrincipalWriteRequest,
    imports::{ImportedDiscoverySource, ImportedInvocationLimit},
    postgresql::test_support::ManagedFixture,
};

async fn accept(
    store: &ManagedStore,
    definition: &ImportedServiceDefinition,
    actions: &[ImportedActionRecord],
    metadata: ImportedServiceMetadata,
) -> ImportedTypeEffects {
    let service = &definition.service;
    let catalog = store.imported_catalog().await.unwrap();
    let observed = store
        .write_imported_preview(
            ImportedPreviewWriteRequest {
                gateway_routes: None,
                service: service.clone(),
                expected_version: catalog.service(service).unwrap().version,
                expected_catalog_revision: catalog.revision,
                config_revision: "test".into(),
                credential_versions: BTreeMap::new(),
                manifest: json!({"tools":[]}),
                quarantine_actions: Vec::new(),
                actor: "admin".into(),
            },
            |_| Ok(()),
        )
        .await
        .unwrap()
        .catalog;
    let preview = store.imported_preview(service).await.unwrap().unwrap();
    let (_, effects) = store
        .update_imported_service_with_policy(
            ImportedServiceUpdateRequest {
                discovery_source: ImportedDiscoverySource::Remote,
                definition: definition.clone(),
                status: ImportedServiceStatus::Enabled,
                actions: actions
                    .iter()
                    .map(|action| ImportedActionWrite {
                        definition: action.definition.clone(),
                        status: action.status,
                    })
                    .collect(),
                expected_version: observed.service(service).unwrap().version,
                expected_catalog_revision: observed.revision,
                accepted_preview: Some(ImportedPreviewAcceptance {
                    manifest_hash: preview.manifest_hash,
                    config_revision: preview.config_revision,
                    credential_versions: preview.credential_versions,
                    accepted_metadata: Some(metadata),
                }),
                actor: "admin".into(),
            },
            |_, _| Ok(()),
        )
        .await
        .unwrap();
    effects
}

fn assert_same_graph(candidate: &BrokerRuntime, cold: &BrokerRuntime) {
    assert_eq!(candidate.policy_generation(), cold.policy_generation());
    assert_eq!(candidate.imported_catalog, cold.imported_catalog);
    assert_eq!(
        candidate.resource_type_metadata(),
        cold.resource_type_metadata()
    );
    assert_eq!(candidate.services, cold.services);
    for (service, descriptor) in candidate.services.iter() {
        assert_eq!(
            candidate.scoped_mcp_diagnostics(service),
            cold.scoped_mcp_diagnostics(service)
        );
        for action in &descriptor.actions {
            let bytes = |runtime: &BrokerRuntime| {
                runtime
                    .prepared_api_action(service, &action.action)
                    .map(|a| a.catalog_json().text(None).into_owned())
            };
            assert_eq!(bytes(candidate), bytes(cold));
        }
    }
    assert_eq!(candidate.invocation_limits, cold.invocation_limits);
    assert_eq!(
        candidate.imported_credential_contracts,
        cold.imported_credential_contracts
    );
    assert_eq!(
        candidate.effective_credentials.connections,
        cold.effective_credentials.connections,
    );
    assert_eq!(
        candidate.effective_credentials.imported_modes,
        cold.effective_credentials.imported_modes
    );
    assert_eq!(
        candidate.imported_gateway_diagnostics,
        cold.imported_gateway_diagnostics
    );
    assert!(candidate.gateways.keys().eq(cold.gateways.keys()));
    assert!(candidate.providers.keys().eq(cold.providers.keys()));
    assert!(
        candidate
            .command_providers
            .keys()
            .eq(cold.command_providers.keys())
    );
    for record in &candidate.imported_catalog.services {
        let service = &record.definition.service;
        for action in &record.actions {
            let name = &action.definition.action;
            assert_eq!(
                candidate.imported_action_available(service, name),
                cold.imported_action_available(service, name),
                "{service}.{name}",
            );
        }
    }
    for service in candidate.services.keys() {
        assert_eq!(
            candidate.imported_service_dispatchable(service),
            cold.imported_service_dispatchable(service)
        );
    }
}

#[tokio::test]
async fn catalog_refresh_matches_cold_activation_after_skipped_and_mixed_edits() {
    let db = ManagedFixture::new().await;
    let directory = tempfile::tempdir().unwrap();
    let mut config = import_config();
    config.limits.upload_spool_dir = directory.path().join("spool").display().to_string();
    config.policy.resources.clear();
    config.policy.resource_groups.clear();
    config.policy.authority = "managed".into();
    config.identity.authority = "managed".into();
    config.identity.groups.clear();
    config.management.enabled = true;
    db.configure(&mut config, false);
    let store = db.store();
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: "admin".into(),
                kind: "user".into(),
                role: PrincipalRole::Admin,
                self_service_enabled: None,
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "fixture".into(),
                agent_token_issuance: Default::default(),
            },
            &crate::ConfiguredExecutionContexts::from_config(config.execution_context.as_ref())
                .unwrap(),
        )
        .await
        .unwrap();

    let mut ticketing = record(&[], actions());
    let metadata = ticketing.accepted_metadata.take().unwrap();
    let mut original = metadata.clone();
    let mut queue = original.resource_types[0].clone();
    queue.id = "queue".into();
    queue.broker_type = "ticketing_queue".into();
    original.resource_types.push(queue);
    store
        .create_imported_service(ticketing.definition.clone(), "admin", |_| Ok(()))
        .await
        .unwrap();
    accept(&store, &ticketing.definition, &ticketing.actions, original).await;

    let reports_record = record(&[ImportedCredentialMode::PerUser], Vec::new());
    let mut other = reports_record.definition;
    other.service = "reports".into();
    other.endpoint = "command:reports".into();
    config
        .command_imports
        .insert("reports".into(), config.command_imports[SERVICE].clone());
    let mut other_metadata = reports_record.accepted_metadata.unwrap();
    other_metadata.resource_types.clear();
    let mut reports = vec![action("daily", json!({})), action("weekly", json!({}))];
    store
        .create_imported_service(other.clone(), "admin", |_| Ok(()))
        .await
        .unwrap();
    accept(&store, &other, &reports, other_metadata.clone()).await;

    let base = BrokerRuntime::new(config.clone()).await.unwrap();
    let queue_type = ResourceType::new("ticketing_queue").unwrap();
    assert!(base.resource_types.registry().get(&queue_type).is_some());
    assert!(base.command_providers.contains_key(SERVICE));
    assert!(base.command_providers.contains_key("reports"));

    // Removing an unused type advances both P and C in one transaction.
    ticketing.definition.display_name = "New tickets".into();
    let effects = accept(&store, &ticketing.definition, &ticketing.actions, metadata).await;
    assert_eq!(effects.dropped_types, ["ticketing_queue"]);
    let generation = effects.revision.unwrap().generation;
    assert!(generation > base.policy_generation());
    reports[1].status = ImportedActionStatus::Retired;
    other.invocation_limit = Some(ImportedInvocationLimit {
        requests: 3,
        window_seconds: 20,
    });
    accept(&store, &other, &reports, other_metadata.clone()).await;

    let (inputs, policy) = store.load_for_activation(true).await.unwrap();
    let (state, subjects) = policy.unwrap();
    assert!(inputs.catalog.revision > base.import_catalog_revision() + 1);
    let candidate = base
        .prepare_catalog_refresh(inputs, state, subjects, || false)
        .unwrap();
    let cold = BrokerRuntime::new(config.clone()).await.unwrap();
    assert_same_graph(&candidate, &cold);
    assert!(Arc::ptr_eq(&candidate.config, &base.config));
    assert!(Arc::ptr_eq(
        &candidate.providers["fake"],
        &base.providers["fake"]
    ));
    assert!(!Arc::ptr_eq(
        &candidate.policy_snapshot,
        &base.policy_snapshot
    ));
    assert_eq!(candidate.policy_generation(), generation);
    assert!(
        candidate
            .resource_types
            .registry()
            .get(&queue_type)
            .is_none()
    );
    assert!(
        candidate
            .resource_types
            .registry()
            .get(&project_type())
            .is_some()
    );
    assert_eq!(
        candidate
            .invocation_limits
            .service_limit("reports")
            .requests(),
        3
    );
    assert!(candidate.scoped_mcp_ready("reports"));
    assert!(candidate.imported_mode_available("reports", "per_user"));
    assert!(!candidate.imported_mode_available("reports", "service"));
    assert!(
        candidate
            .effective_credentials
            .connections
            .contains_key("reports")
    );
    assert!(candidate.imported_action_available("reports", "daily"));
    assert!(!candidate.imported_action_available("reports", "weekly"));
    assert!(base.imported_action_available("reports", "weekly"));
    assert!(base.resource_types.registry().get(&queue_type).is_some());
    assert!(base.imported_service_dispatchable(SERVICE));

    other.display_name = "Updated reports".into();
    accept(&store, &other, &reports, other_metadata).await;
    let (inputs, policy) = store.load_for_activation(true).await.unwrap();
    let (state, subjects) = policy.unwrap();
    let next = candidate
        .prepare_catalog_refresh(inputs, state, subjects, || false)
        .unwrap();
    assert!(Arc::ptr_eq(
        &candidate.services[SERVICE],
        &next.services[SERVICE]
    ));
    assert!(!Arc::ptr_eq(
        &candidate.services["reports"],
        &next.services["reports"]
    ));
    assert!(std::ptr::eq(
        candidate
            .prepared_api_action(SERVICE, "issue.search")
            .unwrap(),
        next.prepared_api_action(SERVICE, "issue.search").unwrap()
    ));
    assert!(Arc::ptr_eq(
        &candidate.command_providers[SERVICE],
        &next.command_providers[SERVICE]
    ));
    assert_same_graph(&next, &BrokerRuntime::new(config).await.unwrap());
    assert_eq!(
        next.effective_credentials.connections["reports"]
            .display_name
            .as_deref(),
        Some("Updated reports"),
    );

    let (inputs, policy) = store.load_for_activation(true).await.unwrap();
    let (state, subjects) = policy.unwrap();
    let checks = std::cell::Cell::new(0);
    assert!(matches!(
        candidate.prepare_catalog_refresh(inputs, state, subjects, || {
            checks.set(checks.get() + 1);
            checks.get() == 4
        }),
        Err(CatalogBuildError::Failed(ManagedStoreError::StaleOwner))
    ));

    let (mut inputs, policy) = store.load_for_activation(true).await.unwrap();
    let (state, subjects) = policy.unwrap();
    let mut record = (**inputs.catalog.services[0]).clone();
    record.definition.service = "fake".into();
    inputs.catalog.services[0] = record.stored();
    assert!(matches!(
        candidate.prepare_catalog_refresh(inputs, state, subjects, || false),
        Err(CatalogBuildError::Invalid(_))
    ));
    assert!(candidate.imported_service_dispatchable("reports"));
}
