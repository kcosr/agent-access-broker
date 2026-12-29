//! Bind a real PostgreSQL import, personal material and physical HTTP client.
//! A registration double keeps protocol implementations out of core.
use super::*;
use crate::imports::{
    AdapterDiscoveryError, ImportedActionDefinition, ImportedAdapter, ImportedAdapterContext,
    ImportedCredentialBinding, ImportedCredentialDelivery, ImportedCredentialMode,
    ImportedCredentialPurpose, ImportedCredentialRequirement, ImportedDiscovery,
    ImportedDiscoveryAuthentication, ImportedDiscoveryCredential, ImportedProvider,
    ImportedServiceDefinition, imported_adapter_registration,
};
use agent_access_provider::{BuildContext, ExecutionCredential, ProviderBuildError};

const SERVICE: &str = "dispatch_probe";
const ACTION: &str = "probe";

#[derive(Debug)]
struct Probe;

#[async_trait::async_trait]
impl ImportedAdapter for Probe {
    fn kind(&self) -> &'static str {
        "probe_http"
    }
    fn development_only(&self) -> bool {
        false
    }
    fn credential_contract(
        &self,
        definition: &ImportedServiceDefinition,
        import: &ImportedAdapterContext<'_>,
    ) -> Result<crate::imports::ImportedCredentialContract, String> {
        crate::imports::test_credential_contract(definition, import)
    }
    fn validate_action(&self, _: &ImportedActionDefinition) -> Result<(), String> {
        Ok(())
    }
    fn scoped_mcp_name(&self, _: &ImportedActionDefinition) -> Result<String, String> {
        Ok(ACTION.into())
    }
    fn result_schemas(
        &self,
        _: &ImportedActionDefinition,
    ) -> Result<agent_access_provider::ActionResultSchemas, String> {
        Ok(crate::imports::test_result_schemas("upstreamMcp"))
    }
    fn build(
        &self,
        _: &ImportedServiceDefinition,
        _: &[ImportedActionDefinition],
        _: Option<ExecutionCredential>,
        _: &ImportedAdapterContext<'_>,
        _: &BuildContext<'_>,
    ) -> Result<ImportedProvider, ProviderBuildError> {
        unreachable!("dispatch starts after adapter construction")
    }
    async fn discover(
        &self,
        _: &ImportedServiceDefinition,
        _: &ImportedDiscoveryAuthentication,
        _: Option<ExecutionCredential>,
        _: &ImportedAdapterContext<'_>,
        _: &BuildContext<'_>,
    ) -> Result<ImportedDiscovery, AdapterDiscoveryError> {
        unreachable!("dispatch does not discover")
    }
}

async fn fixture(server: &MockServer) -> (BrokerRuntime, String) {
    let (mut runtime, token) = managed_runtime(server, "service").await;
    let store = runtime.managed_store().unwrap();
    store
        .create_principal(
            crate::PrincipalWriteRequest {
                principal_id: "admin".into(),
                kind: "user".into(),
                role: crate::PrincipalRole::Admin,
                agent_token_issuance: Default::default(),
                self_service_enabled: None,
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "fixture".into(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    publish_import(
        &mut runtime,
        server,
        ImportedCredentialBinding::token(
            ImportedCredentialMode::PerUser,
            ImportedCredentialDelivery::Bearer,
        ),
    )
    .await;
    let store = runtime.managed_store().unwrap();
    let catalog = runtime.imported_catalog.as_ref();
    let prepared = crate::PreparedImportedCredentialContract::for_test(
        catalog.clone(),
        SERVICE,
        ImportedCredentialPurpose::Execution,
        true,
    )
    .unwrap();
    store
        .upsert_imported_user_credential(
            runtime.credential_key_ring().unwrap(),
            crate::CredentialWriteRequest {
                owner_principal_id: "agent-one".into(),
                service: SERVICE.into(),
                name: "default".into(),
                profile: "token".into(),
                credential_kind: "bearer_token".into(),
                secret: json!({"token":"synthetic-personal"}),
                metadata: json!({}),
                actor: "admin".into(),
            },
            crate::CredentialManagementPurpose::Administrative,
            &prepared,
        )
        .await
        .unwrap();
    (runtime, token)
}

async fn publish_import(
    runtime: &mut BrokerRuntime,
    server: &MockServer,
    binding: ImportedCredentialBinding,
) {
    let store = runtime.managed_store().unwrap();
    let definition = ImportedServiceDefinition {
        service: SERVICE.into(),
        display_name: "Probe".into(),
        adapter_kind: Probe.kind().into(),
        endpoint: format!("{}/probe", server.uri()),
        connection_settings: BTreeMap::new(),
        execution_bindings: vec![binding],
        discovery: ImportedDiscoveryCredential::Anonymous,
        transport_auth: false,
        invocation_limit: None,
    };
    let draft = store
        .create_imported_service(definition.clone(), "admin", |_| Ok(()))
        .await
        .unwrap();
    let catalog = store
        .update_imported_service(
            crate::ImportedServiceUpdateRequest {
                discovery_source: crate::imports::ImportedDiscoverySource::Remote,
                definition,
                status: crate::ImportedServiceStatus::Enabled,
                actions: vec![crate::ImportedActionWrite {
                    definition: ImportedActionDefinition {
                        action: ACTION.into(),
                        source: json!({"toolName": ACTION}),
                        label: None,
                        description: "Dispatch probe".into(),
                        input_schema: json!({"type":"object"}),
                        output_schema: None,
                        annotations: json!({"readOnlyHint":true}),
                        download: false,
                        read_only: true,
                    },
                    status: crate::ImportedActionStatus::Enabled,
                }],
                expected_version: draft.catalog.service(SERVICE).unwrap().version,
                expected_catalog_revision: draft.catalog.revision,
                accepted_preview: None,
                actor: "admin".into(),
            },
            |_| Ok(()),
        )
        .await
        .unwrap()
        .catalog;
    let registry = crate::BackendRegistry::empty()
        .with_imported_adapters([imported_adapter_registration(
            agent_access_provider::module_metadata!(),
            &Probe,
            None,
        )])
        .unwrap();
    Arc::make_mut(&mut runtime.config).providers = crate::ProvidersConfig::new(Arc::new(registry));
    runtime.imported_catalog = Arc::new(catalog);
    // A built provider marks the action executable. send() uses the real
    // host HTTP client and authorization hook, bypassing protocol handling.
    let executable = runtime.providers.values().next().unwrap().clone();
    Arc::make_mut(&mut runtime.providers).insert(SERVICE.into(), executable);
    runtime.initialize_import_dispatch(None);
    Mock::given(method("GET"))
        .and(path("/probe"))
        .respond_with(ResponseTemplate::new(200))
        .mount(server)
        .await;
}

fn peer(store: &crate::ManagedStore) -> crate::ManagedStore {
    Arc::new(crate::StorageScope::new(
        crate::postgresql::driver::Driver::new(&store.fixture().config()),
    ))
    .bind(store.term().clone())
}

async fn rename(runtime: &BrokerRuntime) {
    let store = runtime.managed_store().unwrap();
    let service = runtime.imported_catalog.service(SERVICE).unwrap();
    let mut definition = service.definition.clone();
    definition.display_name.push_str(" renamed");
    peer(store)
        .update_imported_service(
            crate::ImportedServiceUpdateRequest {
                discovery_source: crate::imports::ImportedDiscoverySource::Remote,
                definition,
                status: service.status,
                actions: service
                    .actions
                    .iter()
                    .map(|a| crate::ImportedActionWrite {
                        definition: a.definition.clone(),
                        status: a.status,
                    })
                    .collect(),
                expected_version: service.version,
                expected_catalog_revision: runtime.imported_catalog.revision,
                accepted_preview: None,
                actor: "admin".into(),
            },
            |_| Ok(()),
        )
        .await
        .unwrap();
    store.activate_request_snapshot().await;
    assert_eq!(store.snapshot_import_current(service), Some(false));
}

async fn select(
    runtime: &BrokerRuntime,
    identity: &IdentityContext,
) -> (Arc<dispatch::RequestDispatch>, UpstreamAuthorization) {
    let store = runtime.managed_store().unwrap();
    let (credential, material) = runtime
        .select_request_credential(
            SERVICE,
            identity,
            store.resolve_user_credential_with_material_fence(
                runtime.credential_key_ring().unwrap(),
                &identity.principal,
                SERVICE,
                "default",
                &["token".into()],
                Some(&ImportedCredentialRequirement::token_header()),
            ),
        )
        .await
        .unwrap();
    let proof = runtime
        .selected_dispatch(SERVICE, ACTION, identity, "per_user", Some(material))
        .unwrap();
    (proof, credential.authorization())
}

async fn send(
    runtime: &BrokerRuntime,
    server: &MockServer,
    (proof, auth): (Arc<dispatch::RequestDispatch>, UpstreamAuthorization),
) -> Result<u16, UpstreamError> {
    let caller = ClientCaller::ImportAdapter {
        kind: Probe.kind(),
        service: SERVICE.into(),
    };
    let base = Url::parse(&server.uri()).unwrap();
    let client = UpstreamClient::build(
        UpstreamClientSpec::new(
            "fixture",
            SERVICE,
            &base,
            EgressDeclaration::Ordinary(None),
            &[format!("{}/**", server.uri())],
            ClientProfile::Request,
        ),
        &runtime.network.client_factory(caller.clone()),
    )
    .unwrap();
    dispatch::with_dispatch(Some(proof.clone()), async {
        let selected =
            dispatch::RequestDispatch::for_client(&caller, &runtime.network.generation()).unwrap();
        assert!(Arc::ptr_eq(&proof, &selected));
        client
            .get_following_redirects(
                base.join("probe").unwrap(),
                RedirectRules::new(1, Duration::from_secs(3)).with_authorization(&auth),
                ACTION,
            )
            .await
            .map(|response| response.status().as_u16())
    })
    .await
}

#[tokio::test]
async fn imported_dispatch_warm_hit_uses_no_live_authorization_sql() {
    let server = MockServer::start().await;
    let (runtime, token) = fixture(&server).await;
    let store = runtime.managed_store().unwrap();
    store.activate_request_snapshot().await;
    let permit = store.term().admit().unwrap();
    let db = store.pg_client().await;
    let before = store.request_snapshot_metrics();
    db.batch_execute(
        "BEGIN; LOCK TABLE main.broker_ownership, main.broker_tokens,
        main.principals, main.credentials, main.credential_secret_material, main.imported_services,
        main.imported_actions, main.imported_secret_material IN ACCESS EXCLUSIVE MODE",
    )
    .await
    .unwrap();
    let run = permit.scope(async {
        let identity = admitted(&runtime, &token).await;
        let proof = select(&runtime, &identity).await;
        assert_eq!(send(&runtime, &server, proof).await.unwrap(), 200);
    });
    let result = timeout(Duration::from_secs(2), run).await;
    db.batch_execute("ROLLBACK").await.unwrap();
    result.unwrap();
    let after = store.request_snapshot_metrics();
    assert!(after.import_hits > before.import_hits);
    assert!(after.credential_hits > before.credential_hits);
    assert!(after.identity_recheck_hits > before.identity_recheck_hits);
    assert_eq!(
        after.live_identity_revalidations,
        before.live_identity_revalidations
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn imported_dispatch_without_view_rechecks_selected_material_before_send() {
    let server = MockServer::start().await;
    let (runtime, token) = fixture(&server).await;
    let store = runtime.managed_store().unwrap();
    let permit = store.term().admit().unwrap();
    permit
        .scope(async {
            let mut headers = HeaderMap::new();
            headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
            let identity = runtime.resolve_identity(&headers).await.unwrap();
            assert!(!store.snapshot_principal(&identity.principal));
            assert!(
                store
                    .snapshot_import_current(runtime.imported_catalog.service(SERVICE).unwrap())
                    .is_none()
            );
            let proof = select(&runtime, &identity).await;
            assert_eq!(send(&runtime, &server, proof).await.unwrap(), 200);
            let proof = select(&runtime, &identity).await;
            // A separate binding does not retire the process-local material
            // proof. Only the live metadata check can catch this deletion.
            peer(store)
                .delete_user_credential(
                    "agent-one",
                    SERVICE,
                    "default",
                    crate::CredentialManagementPurpose::Administrative,
                )
                .await
                .unwrap();
            let error = send(&runtime, &server, proof).await.unwrap_err();
            assert_eq!(error.reason_code(), ReasonCode::CredentialInvalid);
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        })
        .await;
}

#[tokio::test]
async fn imported_dispatch_rechecks_snapshot_identity_after_a_live_selection_wait() {
    let server = MockServer::start().await;
    let (runtime, token) = fixture(&server).await;
    let store = runtime.managed_store().unwrap();
    store.activate_request_snapshot().await;
    let permit = store.term().admit().unwrap();
    let db = store.pg_client().await;
    permit
        .scope(async {
            let identity = admitted(&runtime, &token).await;
            let id = identity
                .source
                .as_ref()
                .unwrap()
                .token_id
                .as_deref()
                .unwrap();
            let proof = select(&runtime, &identity).await;
            // The view leads the runtime, forcing a guarded selection read.
            rename(&runtime).await;
            db.batch_execute("BEGIN; LOCK TABLE main.imported_services IN ACCESS EXCLUSIVE MODE")
                .await
                .unwrap();
            let revoke = async {
                wait_for_import_read(&db).await;
                store.revoke_broker_token(id, "admin").await.unwrap();
                db.batch_execute("ROLLBACK").await.unwrap();
            };
            let (result, ()) = timeout(Duration::from_secs(4), async {
                tokio::join!(send(&runtime, &server, proof), revoke)
            })
            .await
            .expect("expected a live import read before the final identity check");
            assert_eq!(
                result.unwrap_err().reason_code(),
                ReasonCode::BrokerTokenRevoked
            );
            assert!(server.received_requests().await.unwrap().is_empty());
        })
        .await;
}

async fn wait_for_import_read(db: &tokio_postgres::Client) {
    loop {
        let waiting: bool = db
            .query_one(
                "SELECT EXISTS(SELECT FROM pg_locks
                 WHERE relation='main.imported_services'::regclass
                   AND mode='AccessShareLock' AND NOT granted)",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        if waiting {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn imported_dispatch_live_oauth_survives_rename_but_not_disconnect() {
    let (_dir, mut runtime, manager, _auth_server) =
        crate::oauth::tests::connected_dispatch_fixture().await;
    let server = MockServer::start().await;
    runtime.oauth = Some(manager.clone());
    publish_import(
        &mut runtime,
        &server,
        ImportedCredentialBinding {
            owner_mode: ImportedCredentialMode::PerUser,
            mechanism: crate::imports::ImportedAuthMechanism::Oauth,
            delivery: ImportedCredentialDelivery::Bearer,
            status: crate::imports::ImportedBindingStatus::Configured,
            adapter_id: Some("stub".into()),
            registration_id: Some("stub".into()),
            profile: Some("read".into()),
        },
    )
    .await;
    let effective = Arc::make_mut(&mut runtime.effective_credentials);
    let connection = effective.per_user["oauth_stub"].clone();
    effective.per_user.insert(SERVICE.into(), connection);
    let store = runtime.managed_store().unwrap();
    let permit = store.term().admit().unwrap();
    permit
        .scope(async {
            let identity = IdentityContext {
                principal: "user".into(),
                principal_kind: Some(crate::PrincipalKind::User),
                ..agent_one_identity()
            };
            let selected = crate::oauth::ManagedOAuthLease::acquire(
                manager.clone(),
                SERVICE.into(),
                identity.principal.clone(),
                crate::oauth::OAuthBinding {
                    registration: "stub".into(),
                    permission_profile: "read".into(),
                },
            )
            .await
            .unwrap();
            let proof = runtime
                .delegated_dispatch(SERVICE, ACTION, &identity, &selected)
                .unwrap();
            let request = || (proof.clone(), selected.access().authorization());
            let service = runtime.imported_catalog.service(SERVICE).unwrap();
            assert_eq!(store.snapshot_import_current(service), None);
            assert_eq!(send(&runtime, &server, request()).await.unwrap(), 200);
            store.activate_request_snapshot().await;
            assert_eq!(store.snapshot_import_current(service), Some(true));
            let access = store
                .oauth_access_version("user", "stub", selected.access().version())
                .unwrap();
            let revision = access.revision_for_test();
            let attempt = proof
                .start(Some(selected.access().version()))
                .await
                .unwrap();
            // The final dispatch fence spans an observed R change. A service
            // rename does not retire an unchanged OAuth version.
            rename(&runtime).await;
            assert_eq!(access.revision_for_test(), revision);
            attempt.check_dispatch().unwrap();
            assert_eq!(send(&runtime, &server, request()).await.unwrap(), 200);
            manager.disconnect("user", "stub").await.unwrap();
            assert!(access.revision_for_test() > revision);
            assert_eq!(
                attempt.check_dispatch().unwrap_err().reason_code(),
                ReasonCode::CredentialInvalid
            );
            let error = send(&runtime, &server, request()).await.unwrap_err();
            assert_eq!(error.reason_code(), ReasonCode::CredentialInvalid);
            assert_eq!(server.received_requests().await.unwrap().len(), 2);
        })
        .await;
}
