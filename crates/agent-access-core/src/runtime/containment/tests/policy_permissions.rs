use super::*;

#[tokio::test]
async fn validate_permission_bindings_per_domain_without_lookup_credentials() {
    let (mut config, _) = fixture();
    config.credentials.lookup.clear();
    let mut names = grant("user:person", NAMES, "service", 0, &["document-one"]);
    let journal = grant("user:person", NAMES, "per_user", 0, &["journal-one"]);
    config.policy.grants = vec![names.clone(), journal.clone()];
    // These grants never compete and cannot enable a service on their own.
    let dormant = BrokerRuntime::new(config.clone()).await.unwrap();
    assert!(
        dormant
            .visible_services_for_management(&identity())
            .is_empty()
    );
    names.resources.resource_ids.push("journal-one".into());
    config.policy.grants = vec![names.clone(), journal];
    let Err(error) = BrokerRuntime::new(config.clone()).await else {
        panic!("journal binding should overlap")
    };
    assert!(
        format!("{error:?}").contains("ambiguous credential mode"),
        "{error:?}"
    );
    config.policy.grants = vec![names.clone(), names];
    let Err(error) = BrokerRuntime::new(config).await else {
        panic!("duplicate permission")
    };
    assert!(
        format!("{error:?}").contains("duplicates an existing grant"),
        "{error:?}"
    );
}

#[tokio::test]
async fn permission_selection_requires_a_local_positive_but_respects_disabled_groups() {
    let (mut config, _) = fixture();
    let foreign = ResourceSelector::Exact {
        value: "https://elsewhere.example.test/content/document/2".into(),
    };
    config
        .policy
        .resources
        .push(resource("foreign", content_type(), foreign));
    config.policy.resource_groups.push(ResourceGroupDefinition {
        id: "group".into(),
        name: "Grant fixtures".into(),
        included_resource_ids: vec!["document-one".into()],
        excluded_resource_ids: vec![],
    });
    for refs in [&[][..], &["foreign"][..]] {
        config.policy.grants = vec![grant("user:person", NAMES, "service", 0, refs)];
        let Err(error) = BrokerRuntime::new(config.clone()).await else {
            panic!("unexpected grant for {refs:?}")
        };
        assert!(
            format!("{error:?}").contains("compatible resource selection"),
            "{error:?}"
        );
    }
    let mut permission = grant("user:person", NAMES, "service", 0, &[]);
    permission.resources.resource_group_ids.push("group".into());
    config.policy.grants = vec![
        grant("user:person", "view", "service", 0, &["eng"]),
        permission,
    ];
    let doc = config
        .policy
        .resources
        .iter()
        .position(|entry| entry.id == "document-one")
        .unwrap();
    config.policy.resources[doc].enabled = false;
    let dormant = BrokerRuntime::new(config.clone()).await.unwrap();
    assert!(
        dormant.visible_services_for_management(&identity())[0]
            .supplemental_permissions
            .is_empty()
    );
    config.policy.resources[doc].enabled = true;
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let services = runtime.visible_services_for_management(&identity());
    let permissions = &services[0].supplemental_permissions;
    assert_eq!(permissions.len(), 1);
    assert_eq!(permissions[0].id, NAMES);
    assert_eq!(permissions[0].bindings.len(), 1);
    assert_eq!(permissions[0].bindings[0].actions, ["view"]);
    let options = runtime.agent_token_options_for_identity(&identity());
    let encoded = serde_json::to_value(&options).unwrap();
    assert_eq!(
        encoded["services"][0]["supplementalPermissions"][0]["bindings"][0]["resourceScope"],
        "document_location"
    );
    assert_eq!(options, serde_json::from_value(encoded).unwrap());
    assert!(runtime.action_is_read_only(SERVICE, NAMES));
    assert!(runtime.served_action_descriptor(SERVICE, NAMES).is_none());
    let caller = runtime
        .service_capabilities(&identity(), &context(), SERVICE)
        .await
        .unwrap();
    assert!(caller.supplemental_permissions.is_empty());
    assert!(!caller.actions.iter().any(|a| a.action == NAMES));
}

#[tokio::test]
async fn removing_the_last_group_member_revokes_read_and_permission_together() {
    let (mut config, _) = fixture();
    let mut read = grant("user:person", "view", "service", 0, &[]);
    read.actions.push(NAMES.into());
    read.resources.resource_group_ids.push("live".into());
    config.policy.grants = vec![read];
    config.policy.resource_groups.push(ResourceGroupDefinition {
        id: "live".into(),
        name: "Live group".into(),
        included_resource_ids: Vec::new(),
        excluded_resource_ids: Vec::new(),
    });
    for (member, allowed) in [
        (Some("eng"), true),
        (None, false),
        (Some("journal-one"), false),
        (Some("eng"), true),
    ] {
        config.policy.resource_groups[0].included_resource_ids =
            member.into_iter().map(String::from).collect();
        let runtime = BrokerRuntime::new(config.clone()).await.unwrap();
        let result = runtime
            .invoke(operation("view"), InvokeRequest::new(json!({})))
            .await;
        if allowed {
            assert_eq!(result.envelope.decision, Decision::Allow);
            assert_eq!(result.envelope.result.unwrap()["names"], true);
        } else {
            assert_eq!(result.envelope.decision, Decision::Deny);
            assert!(result.envelope.result.is_none());
        }
    }
}
