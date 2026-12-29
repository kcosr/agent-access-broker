//! Compare the bytes served by discovery with the SDK's owned wire shape.
use super::*;

fn context() -> ExecutionContext {
    ExecutionContext::new("default").unwrap()
}

fn encoded_service(selected: &SelectedService<'_>) -> Vec<u8> {
    let mut document = crate::JsonDocument::new();
    document.literal("{");
    selected
        .prepared()
        .unwrap()
        .append_fields(&mut document)
        .unwrap();
    document.literal("}");
    let length = document.len().unwrap();
    let body: Vec<u8> = document.into_chunks().flatten().collect();
    assert_eq!(length, body.len());
    body
}

#[tokio::test]
async fn selection_borrows_descriptors_shares_bytes_and_preserves_service_projection() {
    let runtime = BrokerRuntime::new(super::super::tests::base_fake_config())
        .await
        .unwrap();
    let caller = IdentityContext::anonymous();
    let context = context();
    let expected = runtime
        .service_capabilities(&caller, &context, "fake")
        .await
        .unwrap();
    let selection = runtime.discovery_selection().unwrap();
    let service = selection
        .services(&caller, &context, Some("fake"))
        .await
        .pop()
        .unwrap();
    assert_eq!(service.actions.len(), 1);
    let action = service.actions[0];
    assert!(std::ptr::eq(
        action,
        service.descriptor.action(&action.action).unwrap()
    ));
    let prepared = service.prepared().unwrap();
    assert!(Arc::ptr_eq(
        &prepared.actions[0],
        runtime.prepared_capability("fake", &action.action).unwrap()
    ));
    let expected_bytes = serde_json::to_vec(&expected).unwrap();
    assert_eq!(encoded_service(&service), expected_bytes);
    assert_eq!(serde_json::to_vec(&prepared).unwrap(), expected_bytes);
    assert_eq!(
        json!({"services":[service.summary()]}),
        crate::mcp::project_service_list(json!([expected]), None, false).unwrap()
    );
    assert!(
        selection
            .services(&caller, &context, Some("unknown"))
            .await
            .is_empty()
    );

    let admin = runtime.ungoverned_discovery_selection().unwrap();
    assert!(admin.services(&caller, &context, None).await.is_empty());
    let all = admin.all_services();
    assert!(!all.is_empty());
    assert!(all.iter().all(|service| service.availability.is_none()));
}

#[tokio::test]
async fn discovery_after_wait_uses_the_new_catalog_and_its_later_revocation() {
    let config = super::super::tests::base_fake_config();
    let admitted = BrokerRuntime::new(config.clone())
        .await
        .unwrap()
        .with_config_generation(1);
    let active = Arc::new(ArcSwap::from_pointee(admitted.clone()));
    let host = Arc::downgrade(&active);
    admitted.bind_managed_decisions(move || host.upgrade().map(|host| host.load_full()));
    let caller = IdentityContext::anonymous();
    let context = context();

    // A compatible managed edit detaches the old runtime's policy handle.
    let mut replacement = admitted.clone();
    Arc::make_mut(&mut replacement.imported_catalog).revision += 1;
    let service = Arc::make_mut(&mut replacement.services)
        .get_mut("fake")
        .unwrap();
    Arc::make_mut(service).display_name = "New label".into();
    replacement.policy_snapshot = Arc::new(ArcSwap::from(admitted.policy_snapshot()));
    let replacement = Arc::new(replacement);
    active.store(replacement.clone());
    let before = admitted.discovery_selection().unwrap();
    let view = before.services(&caller, &context, None).await;
    assert_eq!(view[0].descriptor.display_name, "New label");
    assert_eq!(view[0].actions[0].action, "echo");

    let mut withdrawn = config.clone();
    withdrawn.policy.grants.clear();
    replacement
        .policy_snapshot
        .store(Arc::new(PolicySnapshot::from_config(&withdrawn, 2)));
    let after = admitted.discovery_selection().unwrap();
    assert!(after.services(&caller, &context, None).await.is_empty());
    assert!(after.policy_service_names(&caller, &context).is_empty());
    assert!(
        after
            .service_discovery(&caller, &context, "fake")
            .await
            .is_none()
    );
    // The initially authorized transfer owns its selected data.
    assert_eq!(
        serde_json::from_slice::<Value>(&encoded_service(&view[0])).unwrap()["displayName"],
        "New label"
    );

    let mut reloaded = BrokerRuntime::new(config)
        .await
        .unwrap()
        .with_config_generation(2);
    reloaded.replace_configured_decisions(&replacement);
    active.store(Arc::new(reloaded));
    // A request still holding the first catalog cannot pair it with the
    // retired policy. The final matching catalog can use that last policy.
    let error = admitted.discovery_selection().err().unwrap();
    assert_eq!(error.reason_code(), ReasonCode::VersionConflict);
    assert!(admitted.ungoverned_discovery_selection().is_err());
    let last = replacement.discovery_selection().unwrap();
    assert!(last.services(&caller, &context, None).await.is_empty());
    assert_eq!(
        last.runtime().import_catalog_revision(),
        replacement.import_catalog_revision()
    );
}
