fn gateway_definition() -> ImportedServiceDefinition {
    let mut definition = definition();
    definition.adapter_kind = "gateway_fixture".into();
    definition.discovery = crate::imports::ImportedDiscoveryCredential::Anonymous;
    definition.execution_bindings.clear();
    definition
}

fn gateway_pending(catalog: &ImportedCatalog) -> ImportedPreviewWriteRequest {
    ImportedPreviewWriteRequest {
        gateway_routes: None,
        service: "observability".into(),
        expected_version: catalog.services[0].version,
        expected_catalog_revision: catalog.revision,
        config_revision: "config-one".into(),
        credential_versions: BTreeMap::new(),
        manifest: json!({"tools":[]}),
        quarantine_actions: Vec::new(),
        actor: "admin".into(),
    }
}

fn gateway_route_candidate(path: &str) -> crate::imports::ImportedGatewayRouteCandidate {
    crate::imports::ImportedGatewayRouteCandidate::new(
        json!({"version":1,"paths":{path:{"methods":{}}}}),
    )
    .unwrap()
}

#[tokio::test]
async fn gateway_routes_are_durable_beyond_previews_and_private_to_runtime() {
    let (_temp, config, store, _) = fixture().await;
    let initial = gateway_route_candidate("/reserved-initial");
    let created = prepared_store(&store, &Arc::default())
        .create_imported_service_with_routes(
            gateway_definition(),
            Some(initial.clone()),
            "admin",
            accept,
        )
        .await
        .unwrap()
        .catalog;
    let routes = created.services[0].gateway_routes.as_ref().unwrap();
    assert_eq!(routes.generation, 1);
    assert_eq!(routes.content_hash, initial.content_hash().unwrap());
    assert!(
        !serde_json::to_string(&created)
            .unwrap()
            .contains("reserved-initial")
    );
    assert!(!format!("{created:?}").contains("reserved-initial"));
    let mut refresh = gateway_pending(&created);
    refresh.gateway_routes = Some(gateway_route_candidate("/reserved-refresh"));
    let saved = prepared_store(&store, &created)
        .write_imported_preview(refresh, accept)
        .await
        .unwrap()
        .catalog;
    assert_eq!(
        saved.services[0]
            .gateway_routes
            .as_ref()
            .unwrap()
            .generation,
        2
    );
    store
        .pg_client()
        .await
        .execute("DELETE FROM imported_previews", &[])
        .await
        .unwrap();
    assert!(
        store
            .imported_preview("observability")
            .await
            .unwrap()
            .is_none()
    );
    drop(store);
    let reopened = config.store();
    assert_eq!(reopened.imported_catalog().await.unwrap(), *saved);
    assert!(
        reopened
            .imported_preview("observability")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn gateway_routes_failed_publication_preserves_prior_generation_and_preview() {
    let (_temp, _config, store, _) = fixture().await;
    let created = store
        .create_imported_service_with_routes(
            gateway_definition(),
            Some(gateway_route_candidate("/old")),
            "admin",
            accept,
        )
        .await
        .unwrap()
        .catalog;
    let mut refresh = gateway_pending(&created);
    refresh.gateway_routes = Some(gateway_route_candidate("/new"));
    assert!(store.write_imported_preview(refresh, reject).await.is_err());
    assert_eq!(store.imported_catalog().await.unwrap(), *created);
    assert!(
        store
            .imported_preview("observability")
            .await
            .unwrap()
            .is_none()
    );
    let mut refresh = gateway_pending(&created);
    refresh.gateway_routes = Some(gateway_route_candidate("/new"));
    let saved = store
        .write_imported_preview(refresh, accept)
        .await
        .unwrap()
        .catalog;
    let mut stale = gateway_pending(&created);
    stale.gateway_routes = Some(gateway_route_candidate("/stale"));
    assert!(matches!(
        store.write_imported_preview(stale, accept).await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert_eq!(store.imported_catalog().await.unwrap(), *saved);
}

#[tokio::test]
async fn gateway_routes_hash_corruption_is_rejected_and_unknown_envelope_is_retained_unavailable() {
    let (_temp, config, store, _) = fixture().await;
    let mut future = gateway_route_candidate("/future");
    future.version = 2;
    let created = store
        .create_imported_service_with_routes(gateway_definition(), Some(future), "admin", accept)
        .await
        .unwrap()
        .catalog;
    assert!(
        !created.services[0]
            .gateway_routes
            .as_ref()
            .unwrap()
            .manifest
            .is_supported()
    );
    drop(store);
    let reopened = config.store();
    assert_eq!(reopened.imported_catalog().await.unwrap(), *created);
    reopened
        .pg_client()
        .await
        .execute(
            "UPDATE imported_gateway_routes SET content_hash=$1",
            &[&"0".repeat(64)],
        )
        .await
        .unwrap();
    assert!(matches!(
        reopened.imported_catalog().await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
    drop(reopened);
    assert!(matches!(
        config.store().check_ready(None).await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
}

#[tokio::test]
async fn gateway_route_first_release_envelope_and_hash_are_frozen() {
    const ENVELOPE: &str = r#"{"version":1,"data":{"paths":{"/items/admin":{"methods":{"DELETE":{"current":false,"source":{"operationId":"delete_admin"},"supported":true}}}},"version":1}}"#;
    const HASH: &str = "c88e988a7a637f69efe57a9039894ca1cffd9186431f0e9738033f97648ae64f";
    let candidate: crate::imports::ImportedGatewayRouteCandidate =
        serde_json::from_str(ENVELOPE).unwrap();
    assert_eq!(candidate.encoded().unwrap(), ENVELOPE.as_bytes());
    assert_eq!(candidate.content_hash().unwrap(), HASH);
    let (_temp, _config, store, _) = fixture().await;
    let saved = store
        .create_imported_service_with_routes(gateway_definition(), Some(candidate), "admin", accept)
        .await
        .unwrap()
        .catalog;
    assert_eq!(
        saved.services[0]
            .gateway_routes
            .as_ref()
            .unwrap()
            .content_hash,
        HASH
    );
}
