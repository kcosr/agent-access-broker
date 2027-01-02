//! Supplemental permissions belong only to policy. Each eligible primary
//! supplies the resource scope and credential modes for its own check.

use crate::{
    ContainmentEffect, CredentialMode, ServiceDescriptor, ServiceSurface,
    SupplementalPermissionBinding, SupplementalPermissionCapabilities,
};
use std::collections::BTreeSet;

/// A grantable, read-only enhancement of one or more existing content reads.
/// The host proves the permission on the admitted owner independently of the
/// primary read. Providers consult the proof on the admitted request.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplementalPermissionDescriptor {
    /// Canonical service-local ID used in grants and action restrictions.
    pub id: String,
    pub label: String,
    pub description: String,
    /// Distinct primary action names in this service.
    pub actions: Vec<String>,
}

impl SupplementalPermissionDescriptor {
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        description: impl Into<String>,
        actions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            description: description.into(),
            actions: actions.into_iter().map(Into::into).collect(),
        }
    }
}

impl ServiceDescriptor {
    /// Declare optional, separately granted enhancements of ordinary reads.
    pub fn with_supplemental_permissions(
        mut self,
        permissions: Vec<SupplementalPermissionDescriptor>,
    ) -> Self {
        self.supplemental_permissions = permissions;
        self
    }

    /// Look up a policy ID separately from executable actions.
    pub fn supplemental_permission(&self, id: &str) -> Option<&SupplementalPermissionDescriptor> {
        self.supplemental_permissions
            .iter()
            .find(|permission| permission.id == id)
    }

    /// Derive management bindings from the validated primary descriptors.
    /// Keep declaration order while grouping equivalent sets of modes.
    pub fn supplemental_permission_capabilities(&self) -> Vec<SupplementalPermissionCapabilities> {
        self.supplemental_permissions
            .iter()
            .filter_map(|permission| {
                let mut bindings: Vec<SupplementalPermissionBinding> = Vec::new();
                for name in &permission.actions {
                    let (scope, modes) = self.supplemental_read_binding(name)?;
                    if let Some(binding) = bindings.iter_mut().find(|binding| {
                        binding.resource_scope == scope && binding.credential_modes == modes
                    }) {
                        binding.actions.push(name.clone());
                    } else {
                        bindings.push(SupplementalPermissionBinding {
                            resource_scope: scope.to_owned(),
                            actions: vec![name.clone()],
                            credential_modes: modes,
                        });
                    }
                }
                (!bindings.is_empty()).then(|| SupplementalPermissionCapabilities {
                    id: permission.id.clone(),
                    label: permission.label.clone(),
                    description: permission.description.clone(),
                    read_only: true,
                    bindings,
                })
            })
            .collect()
    }

    fn supplemental_read_binding(&self, name: &str) -> Option<(&str, Vec<String>)> {
        let primary = self.action(name)?;
        let scope = primary.resource_scope.as_deref()?;
        let contract = self.resource_scopes.get(scope)?.as_containment()?;
        if !matches!(self.surface, ServiceSurface::Invoke)
            || !primary.is_native_scoped_json_read()
            || primary.supplemental_to.is_some()
            || contract.effects != [ContainmentEffect::Content]
            || primary.credential_modes.is_empty()
            || primary
                .credential_modes
                .iter()
                .any(|mode| mode.parse::<CredentialMode>().is_err())
        {
            return None;
        }
        let mut modes = primary.credential_modes.clone();
        modes.sort_unstable();
        modes.dedup();
        (modes.len() == primary.credential_modes.len()).then_some((scope, modes))
    }

    pub(super) fn validate_supplemental_permissions(&self, errors: &mut Vec<String>) {
        let mut ids = BTreeSet::new();
        for permission in &self.supplemental_permissions {
            let id = &permission.id;
            let service = &self.service;
            if !crate::is_action_name(id)
                || id.starts_with(&format!("{service}."))
                || !ids.insert(id)
                || self.action(id).is_some()
            {
                errors.push(format!(
                    "{service}.{id} supplemental permission needs a unique canonical ID without the service prefix, distinct from actions"
                ));
            }
            for (field, value) in [
                ("label", &permission.label),
                ("description", &permission.description),
            ] {
                if value.trim().is_empty() || value.chars().any(char::is_control) {
                    errors.push(format!(
                        "{service}.{id} supplemental permission needs a nonempty {field} without control characters"
                    ));
                }
            }
            if permission.actions.is_empty() {
                errors.push(format!(
                    "{service}.{id} supplemental permission needs at least one primary read"
                ));
            }
            let mut names = BTreeSet::new();
            for name in &permission.actions {
                if !names.insert(name) || self.supplemental_read_binding(name).is_none() {
                    errors.push(format!(
                        "{service}.{id} supplemental permission binding {name} must name a distinct native JSON read with a content-only containment scope and supported credential modes"
                    ));
                }
            }
        }
    }
}
