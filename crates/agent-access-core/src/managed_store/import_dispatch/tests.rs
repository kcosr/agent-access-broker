//! Exercise the live (no request view) check on the same PostgreSQL statement
//! as ownership. Keep the old selection across real, unpublished catalog edits.
use super::*;
use crate::imports::{
    ImportedActionDefinition, ImportedCredentialBinding, ImportedCredentialDeclaration,
    ImportedCredentialDelivery, ImportedCredentialKind, ImportedCredentialMode,
    ImportedDiscoveryCredential, ImportedDiscoverySource, ImportedGatewayRouteCandidate,
    ImportedInvocationLimit, ImportedServiceDefinition,
};
use crate::postgresql::test_support::ManagedFixture;
use serde_json::json;

const SERVICE: &str = "reports";

fn action(name: &str) -> ImportedActionWrite {
    ImportedActionWrite {
        definition: ImportedActionDefinition {
            action: name.into(),
            source: json!({"name":name}),
            label: None,
            description: "Read reports".into(),
            input_schema: json!({"type":"object"}),
            output_schema: None,
            annotations: json!({}),
            read_only: true,
            download: false,
        },
        status: ImportedActionStatus::Enabled,
    }
}

fn routes() -> ImportedGatewayRouteCandidate {
    ImportedGatewayRouteCandidate::new(json!({"paths":{"/reports":{}}})).unwrap()
}

async fn fixture(kind: &str) -> ManagedStore {
    let store = ManagedFixture::new().await.store();
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: "admin".into(),
                kind: "user".into(),
                role: crate::PrincipalRole::Admin,
                self_service_enabled: None,
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "fixture".into(),
                agent_token_issuance: Default::default(),
            },
            &ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let command = kind == "command";
    let gateway = kind == "openapi_gateway";
    let delivery = if command {
        ImportedCredentialDelivery::Stdin
    } else {
        ImportedCredentialDelivery::RawHeader {
            name: "X-Fixture-Key".into(),
        }
    };
    store
        .create_imported_service_with_routes(
            ImportedServiceDefinition {
                service: SERVICE.into(),
                display_name: "Reports".into(),
                adapter_kind: kind.into(),
                endpoint: if command {
                    "command:reports"
                } else {
                    "https://reports.example/api"
                }
                .into(),
                execution_bindings: vec![ImportedCredentialBinding::token(
                    ImportedCredentialMode::Service,
                    delivery,
                )],
                connection_settings: BTreeMap::new(),
                transport_auth: !command && !gateway,
                discovery: ImportedDiscoveryCredential::Anonymous,
                invocation_limit: None,
            },
            gateway.then(routes),
            "admin",
            |_| Ok(()),
        )
        .await
        .unwrap();
    store
}

async fn edit(
    store: &ManagedStore,
    change: impl FnOnce(&mut ImportedServiceUpdateRequest),
) -> ImportedServiceRecord {
    let catalog = store.imported_catalog().await.unwrap();
    let record = &catalog.services[0];
    let mut request = ImportedServiceUpdateRequest {
        discovery_source: ImportedDiscoverySource::Remote,
        definition: record.definition.clone(),
        status: ImportedServiceStatus::Enabled,
        actions: vec![action("daily"), action("weekly")],
        expected_version: record.version,
        expected_catalog_revision: catalog.revision,
        accepted_preview: None,
        actor: "admin".into(),
    };
    change(&mut request);
    store
        .update_imported_service(request, |_| Ok(()))
        .await
        .unwrap()
        .catalog
        .service(SERVICE)
        .unwrap()
        .clone()
}

async fn check(
    store: &ManagedStore,
    record: &ImportedServiceRecord,
    action: Option<&str>,
    allowed: bool,
) {
    let result = store.start_selected_transfer(Some((record, action))).await;
    if allowed {
        drop(result.unwrap());
    } else {
        assert!(matches!(result, Err(ManagedStoreError::VersionConflict)));
    }
}

#[tokio::test]
async fn skipped_labels_survive_but_a_skipped_disable_cannot_revive_an_old_selection() {
    let store = fixture("mcp_http").await;
    let original = edit(&store, |_| {}).await;
    edit(&store, |request| {
        request.definition.display_name = "New label".into()
    })
    .await;
    let renamed = edit(&store, |request| {
        request.definition.display_name = original.definition.display_name.clone();
        request.definition.invocation_limit = Some(ImportedInvocationLimit {
            requests: 5,
            window_seconds: 60,
        });
    })
    .await;
    assert!(original.same_service_execution(&renamed));
    assert!(!renamed.same_service_execution(&original));
    check(&store, &original, Some("daily"), true).await;
    edit(&store, |request| {
        request.status = ImportedServiceStatus::Disabled
    })
    .await;
    check(&store, &renamed, Some("daily"), false).await;
    let restored = edit(&store, |_| {}).await;
    assert_eq!(restored.definition, renamed.definition);
    assert_eq!(restored.actions, renamed.actions);
    assert!(!renamed.same_service_execution(&restored));
    check(&store, &renamed, Some("daily"), false).await;
    check(&store, &restored, Some("daily"), true).await;
}

#[tokio::test]
async fn changed_action_only_retires_its_selection_and_a_new_route_retires_both() {
    let store = fixture("openapi_gateway").await;
    let original = edit(&store, |_| {}).await;
    let changed = edit(&store, |request| {
        request.actions[0]
            .definition
            .description
            .push_str(" by date")
    })
    .await;
    check(&store, &original, Some("daily"), false).await;
    check(&store, &original, Some("weekly"), true).await;
    check(&store, &changed, Some("daily"), true).await;
    let next = preview(&store, Some(routes())).await;
    assert_ne!(changed.gateway_routes, next.gateway_routes);
    check(&store, &changed, Some("daily"), false).await;
    check(&store, &original, Some("weekly"), false).await;
    check(&store, &next, Some("daily"), true).await;
}

async fn preview(
    store: &ManagedStore,
    gateway_routes: Option<ImportedGatewayRouteCandidate>,
) -> ImportedServiceRecord {
    let catalog = store.imported_catalog().await.unwrap();
    store
        .write_imported_preview(
            ImportedPreviewWriteRequest {
                service: SERVICE.into(),
                expected_version: catalog.services[0].version,
                expected_catalog_revision: catalog.revision,
                config_revision: "test".into(),
                credential_versions: BTreeMap::new(),
                manifest: json!({"tools":[]}),
                quarantine_actions: Vec::new(),
                gateway_routes,
                actor: "admin".into(),
            },
            |_| Ok(()),
        )
        .await
        .unwrap()
        .catalog
        .service(SERVICE)
        .unwrap()
        .clone()
}

#[tokio::test]
async fn command_verification_is_fenced_without_selecting_an_action() {
    let store = fixture("command").await;
    let accept = async |verify: bool, version: &str| {
        preview(&store, None).await;
        let pending = store.imported_preview(SERVICE).await.unwrap().unwrap();
        edit(&store, |request| {
            request.actions.clear();
            request.accepted_preview = Some(ImportedPreviewAcceptance {
                manifest_hash: pending.manifest_hash,
                config_revision: pending.config_revision,
                credential_versions: pending.credential_versions,
                accepted_metadata: Some(ImportedServiceMetadata {
                    format: "agent-access-command/1".into(),
                    version: version.into(),
                    credential: Some(ImportedCredentialDeclaration {
                        kind: ImportedCredentialKind::Token,
                        modes: vec![ImportedCredentialMode::Service],
                    }),
                    verify,
                    resource_types: Vec::new(),
                }),
            });
        })
        .await
    };
    let prepared = accept(true, "1").await;
    accept(true, "2").await;
    check(&store, &prepared, None, true).await;
    accept(false, "3").await;
    check(&store, &prepared, None, false).await;
    let current = accept(true, "1").await;
    assert_eq!(current.accepted_metadata, prepared.accepted_metadata);
    check(&store, &prepared, None, false).await;
    check(&store, &current, None, true).await;
}

#[tokio::test]
async fn execution_and_transport_rotation_each_reject_the_old_selection() {
    let store = fixture("mcp_http").await;
    let ring = CredentialKeyRing {
        active_key: "test".into(),
        keys: Arc::new(BTreeMap::from([("test".into(), [7; 32])])),
    };
    let write = async |purpose, token: &str| {
        let catalog = store.imported_catalog().await.unwrap();
        let request = ImportedSecretWriteRequest {
            service: SERVICE.into(),
            purpose,
            expected_version: catalog.services[0].version,
            expected_catalog_revision: catalog.revision,
            token: token.into(),
            username: None,
            actor: "admin".into(),
        };
        let contract =
            crate::PreparedImportedCredentialContract::for_test(catalog, SERVICE, purpose, false)
                .unwrap();
        store
            .write_imported_secret(request, &ring, &contract, |_, _| Ok(()))
            .await
            .unwrap()
            .catalog
            .service(SERVICE)
            .unwrap()
            .clone()
    };
    write(Purpose::Execution, "first").await;
    write(Purpose::Transport, "second").await;
    let mut old = edit(&store, |_| {}).await;
    for purpose in [Purpose::Execution, Purpose::Transport] {
        check(&store, &old, Some("daily"), true).await;
        let next = write(purpose, "rotated").await;
        assert_ne!(old.slot_versions[&purpose], next.slot_versions[&purpose]);
        check(&store, &old, Some("daily"), false).await;
        check(&store, &next, Some("daily"), true).await;
        old = next;
    }
}
