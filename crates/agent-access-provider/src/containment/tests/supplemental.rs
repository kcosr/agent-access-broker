use super::*;
use crate::{
    ActionDescriptor, NativeSearchEnforcement, ResourceScopeCapabilities, ScopedMcpNameSource,
    ServiceDescriptor, ServiceSurface, SupplementalPermissionDescriptor, UpstreamAuthority,
};
use serde_json::json;

fn read(name: &str) -> ActionDescriptor {
    ActionDescriptor::new(name, "Read an item", json!({"type":"object"}))
        .scope("documents")
        .credential_modes(["service", "per_user"])
        .read_only()
}

fn service() -> ServiceDescriptor {
    let documents = contract(vec![ContainmentEffect::Content]);
    let mut journals = documents.clone();
    journals.domain = "journals".into();
    journals.target_kinds = vec!["journal".into()];
    journals.ancestor_kinds.clear();
    journals
        .selectors_by_type
        .insert(content_type(), vec!["exact".into()]);
    ServiceDescriptor::new("docs", "Documents")
        .with_upstream_authority(UpstreamAuthority::from_base_url(ORIGIN).unwrap())
        .with_resource_scopes(BTreeMap::from([
            (
                "documents".into(),
                ResourceScopeCapabilities::containment(documents),
            ),
            (
                "journals".into(),
                ResourceScopeCapabilities::containment(journals),
            ),
        ]))
        .with_actions(vec![
            read("document.view"),
            read("document.notes").credential_modes(["per_user", "service"]),
            read("document.private").credential_modes(["per_user"]),
            read("journal.view").scope("journals"),
        ])
        .with_supplemental_permissions(vec![SupplementalPermissionDescriptor::new(
            "names.resolve",
            "Resolve names",
            "Fill in missing display names.",
            [
                "document.view",
                "journal.view",
                "document.notes",
                "document.private",
            ],
        )])
}

#[test]
fn one_permission_has_distinct_typed_bindings_and_no_executable_action() {
    let mut svc = service();
    svc.validate().unwrap();
    assert!(svc.validate_resource_types(&registry()).is_empty());
    assert!(svc.action("names.resolve").is_none());
    assert!(svc.action_resource_scope("names.resolve").is_none());
    assert!(svc.supplemental_permission("document.view").is_none());
    assert_eq!(
        svc.supplemental_permission("names.resolve")
            .unwrap()
            .actions
            .len(),
        4
    );
    let caps = svc.capabilities();
    assert_eq!(caps.actions.len(), 4);
    assert!(
        caps.actions
            .iter()
            .all(|action| action.action != "names.resolve")
    );
    assert_eq!(
        caps.supplemental_permissions,
        svc.supplemental_permission_capabilities()
    );
    let wire = json!(caps);
    assert_eq!(
        wire["supplementalPermissions"],
        json!([{
            "id":"names.resolve", "label":"Resolve names",
            "description":"Fill in missing display names.", "readOnly":true,
            "bindings":[
                {"resourceScope":"documents", "actions":["document.view","document.notes"], "credentialModes":["per_user","service"]},
                {"resourceScope":"journals", "actions":["journal.view"], "credentialModes":["per_user","service"]},
                {"resourceScope":"documents", "actions":["document.private"], "credentialModes":["per_user"]}
            ]
        }])
    );
    assert_eq!(
        serde_json::from_value::<crate::ServiceCapabilities>(wire).unwrap(),
        caps
    );
    svc.supplemental_permissions.clear();
    let ordinary = json!(svc.capabilities());
    assert!(ordinary.get("supplementalPermissions").is_none());
    assert!(
        serde_json::from_value::<crate::ServiceCapabilities>(ordinary)
            .unwrap()
            .supplemental_permissions
            .is_empty()
    );
}

fn reject(change: impl FnOnce(&mut ServiceDescriptor)) {
    let mut svc = service();
    change(&mut svc);
    let errors = svc.validate().unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("supplemental permission")),
        "{errors:?}"
    );
}

#[test]
fn policy_names_labels_and_binding_lists_must_be_valid_and_distinct() {
    reject(|s| {
        s.supplemental_permissions
            .push(s.supplemental_permissions[0].clone())
    });
    for name in [
        "document.view",
        "Bad.id",
        "bad..id",
        "docs.names.resolve",
        "",
    ] {
        reject(|s| s.supplemental_permissions[0].id = name.into());
    }
    reject(|s| s.supplemental_permissions[0].label = "  ".into());
    reject(|s| s.supplemental_permissions[0].description = "hidden\rtitle".into());
    reject(|s| s.supplemental_permissions[0].actions.clear());
    for name in ["document.view", "names.resolve", "missing.read"] {
        reject(|s| s.supplemental_permissions[0].actions.push(name.into()));
    }
    reject(|s| {
        let mut nested = s.supplemental_permissions[0].clone();
        nested.id = "fields.expand".into();
        nested.actions = vec!["names.resolve".into()];
        s.supplemental_permissions.push(nested);
    });
    let mut nested = service();
    nested.actions[0]
        .companion_read_actions
        .push("names.resolve".into());
    assert!(nested.validate().is_err());
}

#[test]
fn only_native_read_only_point_actions_with_supported_modes_can_be_bound() {
    reject(|s| s.actions[0].read_only = false);
    reject(|s| s.actions[0].native_search = Some(NativeSearchEnforcement::ResultFiltered));
    reject(|s| s.actions[0].requires_resource_attributes = true);
    reject(|s| s.actions[0].io = crate::raw_download_io());
    reject(|s| s.actions[0].scoped_mcp_name_source = ScopedMcpNameSource::Imported { name: None });
    reject(|s| s.actions[0].resource_scope = None);
    reject(|s| s.actions[0].resource_scope = Some("missing".into()));
    reject(|s| {
        s.resource_scopes.insert(
            "documents".into(),
            ResourceScopeCapabilities::new(area_type(), vec!["exact".into()]),
        );
    });
    reject(|s| {
        s.resource_scopes.insert(
            "documents".into(),
            ResourceScopeCapabilities::containment(move_contract()),
        );
    });
    reject(|s| {
        s.surface = ServiceSurface::Gateway {
            kind: "test".into(),
            broker_hosts: vec![],
        }
    });
    reject(|s| s.actions[0].credential_modes.clear());
    for mode in ["service", "unknown"] {
        reject(|s| s.actions[0].credential_modes.push(mode.into()));
    }
}
