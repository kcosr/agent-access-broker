//! Supplemental read permissions appear only in management projections.
//! Neither a permission nor its presence in a token creates a primary read.
use super::*;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentTokenPermissionOption {
    #[serde(flatten)]
    pub permission: SupplementalPermissionCapabilities,
    pub execution_contexts: Vec<ExecutionContext>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SupplementalAccessState {
    NotUsable,
    AtInvocation,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveSupplementalAccess {
    pub service: String,
    pub permission: String,
    pub action: String,
    pub execution_context: ExecutionContext,
    pub credential_mode: String,
    pub domain: String,
    pub state: SupplementalAccessState,
    /// Withhold private selectors without changing the computed state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<LocationAccess>,
}

impl EffectiveSupplementalAccess {
    fn new(
        read: &EffectiveAccessEntry,
        permission: &str,
        credential_mode: &str,
        coverage: LocationAccess,
    ) -> Self {
        let state = match &coverage.projection {
            LocationProjection::TooComplex { .. } => SupplementalAccessState::Unknown,
            LocationProjection::Complete { clauses, .. } if clauses.is_empty() => {
                SupplementalAccessState::NotUsable
            }
            LocationProjection::Complete { .. } => SupplementalAccessState::AtInvocation,
        };
        Self {
            service: read.service.clone(),
            permission: permission.to_owned(),
            action: read.action.clone(),
            execution_context: read.execution_context.clone(),
            credential_mode: credential_mode.to_owned(),
            domain: coverage.domain.clone(),
            state,
            coverage: Some(coverage),
        }
    }
}

impl BrokerRuntime {
    /// Limit the picker to independently visible reads and authorized
    /// permission bindings. This is a selection, not proof of an intersection
    /// at any particular owner. Preview and admission compute that separately.
    pub(super) fn permission_options(
        &self,
        snapshot: &PolicySnapshot,
        identity: &IdentityContext,
        service: &ServiceDescriptor,
        contexts: &[ExecutionContext],
        token: Option<&ParsedAgentInvokeTokenCaveats<'_>>,
        has_read: impl Fn(&str, &ExecutionContext) -> bool,
    ) -> Vec<AgentTokenPermissionOption> {
        service
            .supplemental_permission_capabilities()
            .into_iter()
            .filter_map(|mut permission| {
                let mut applicable = BTreeSet::new();
                permission.bindings.retain_mut(|binding| {
                    binding.actions.retain(|primary| {
                        let mut available = false;
                        for context in contexts {
                            if token.is_some_and(|token| {
                                !self.agent_invoke_permits_action(
                                    token,
                                    context,
                                    &service.service,
                                    &permission.id,
                                )
                            }) || !has_read(primary, context)
                            {
                                continue;
                            }
                            if !self
                                .policy_candidates_for_binding(
                                    snapshot,
                                    identity,
                                    context,
                                    &service.service,
                                    primary,
                                    &permission.id,
                                )
                                .is_empty()
                            {
                                applicable.insert(context);
                                available = true;
                            }
                        }
                        available
                    });
                    !binding.actions.is_empty()
                });
                (!applicable.is_empty()).then(|| AgentTokenPermissionOption {
                    permission,
                    execution_contexts: contexts
                        .iter()
                        .filter(|c| applicable.contains(*c))
                        .cloned()
                        .collect(),
                })
            })
            .collect()
    }

    /// A grant draft has no subject or other grants. A selected read and
    /// permission in this draft have identical scope, evidence and mode.
    pub(super) fn grant_permission_preview(
        &self,
        service: &str,
        actions: &[String],
        mode: &str,
        access: &[EffectiveAccessEntry],
    ) -> Vec<EffectiveSupplementalAccess> {
        let Some(descriptor) = self.services.get(service) else {
            return Vec::new();
        };
        let mut entries = Vec::new();
        for permission in &descriptor.supplemental_permissions {
            if !actions.contains(&permission.id) {
                continue;
            }
            for read in access {
                if let EffectiveAccessScope::Location(coverage) = &read.scope
                    && permission.actions.contains(&read.action)
                {
                    entries.push(EffectiveSupplementalAccess::new(
                        read,
                        &permission.id,
                        mode,
                        coverage.clone(),
                    ));
                }
            }
        }
        entries
    }

    /// Only project a supplement alongside an independently visible read,
    /// respecting the token's own class, context, actions and resource ceiling.
    pub(super) fn token_permission_preview(
        &self,
        snapshot: &PolicySnapshot,
        identity: &IdentityContext,
        token: &ParsedAgentInvokeTokenCaveats<'_>,
        access: &[EffectiveAccessEntry],
    ) -> Vec<EffectiveSupplementalAccess> {
        let mut entries = Vec::new();
        for read in access {
            let EffectiveAccessScope::Location(location) = &read.scope else {
                continue;
            };
            let service = &self.services[&read.service];
            for permission in &service.supplemental_permissions {
                if !permission.actions.contains(&read.action)
                    || !self.agent_invoke_permits_action(
                        token,
                        &read.execution_context,
                        &read.service,
                        &permission.id,
                    )
                    || self
                        .policy_candidates_for_binding(
                            snapshot,
                            identity,
                            &read.execution_context,
                            &read.service,
                            &read.action,
                            &permission.id,
                        )
                        .is_empty()
                {
                    continue;
                }
                let modes: BTreeSet<_> = match &location.projection {
                    LocationProjection::Complete { clauses, .. } => {
                        clauses.iter().map(|c| c.credential_mode.as_str()).collect()
                    }
                    LocationProjection::TooComplex { .. } => service
                        .action(&read.action)
                        .into_iter()
                        .flat_map(|a| &a.credential_modes)
                        .map(String::as_str)
                        .collect(),
                };
                for mode in modes {
                    let Some(coverage) = self.supplemental_access_projection(
                        snapshot,
                        identity,
                        &read.execution_context,
                        &read.service,
                        &read.action,
                        &permission.id,
                        Some(token),
                        mode,
                    ) else {
                        continue;
                    };
                    // A restricted reader may already see the primary's conditions.
                    // Do not reveal additional private roots via a permission.
                    let visible = self.permission_selectors_visible(
                        snapshot, identity, token, read, location, &coverage,
                    );
                    let mut entry =
                        EffectiveSupplementalAccess::new(read, &permission.id, mode, coverage);
                    if !visible {
                        entry.coverage = None;
                    }
                    entries.push(entry);
                }
            }
        }
        entries
    }

    fn permission_selectors_visible(
        &self,
        snapshot: &PolicySnapshot,
        identity: &IdentityContext,
        token: &ParsedAgentInvokeTokenCaveats<'_>,
        read: &EffectiveAccessEntry,
        primary: &LocationAccess,
        coverage: &LocationAccess,
    ) -> bool {
        fn selectors(
            access: &LocationAccess,
        ) -> impl Iterator<Item = (&ResourceType, &ResourceSelector)> {
            let boundaries = match &access.projection {
                LocationProjection::Complete { boundaries, .. } => boundaries.as_slice(),
                LocationProjection::TooComplex { .. } => &[],
            };
            boundaries
                .iter()
                .flat_map(|boundary| boundary.included.iter().chain(&boundary.excluded))
                .map(|entry| (&entry.resource_type, &entry.selector))
        }
        let known = selectors(primary).collect::<BTreeSet<_>>();
        let mut remaining = 128_usize;
        selectors(coverage).all(|selector| {
            known.contains(&selector) || {
                let Some(next) = remaining.checked_sub(1) else {
                    return false;
                };
                remaining = next;
                self.containment_reference_visible(
                    snapshot,
                    identity,
                    &read.execution_context,
                    &read.service,
                    &read.action,
                    Some(token),
                    selector.0,
                    selector.1,
                    |_| true,
                )
            }
        })
    }
}
