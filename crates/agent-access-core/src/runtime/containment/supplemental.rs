//! Supplemental permissions reuse one point read's admitted owner, proof
//! level and credential. Unknown ancestry is a property of a selector in one
//! grant. It never raises the evidence requirement of the primary operation.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Condition {
    /// A grant in the selected mode must match definitely.
    Grant,
    /// A grant in a different mode can block if it might match.
    Competitor,
    /// An unknown positive of a competitor can only be ruled out by
    /// proving one of its own exclusions.
    RequireExclusion,
}

struct PermissionRule {
    band: (u8, i32),
    condition: Condition,
    boundary: ContainmentBoundary,
}

impl PermissionRule {
    /// Reduce the three-valued match to ordinary point tests on selectors
    /// observable at this level. Do this before the SDK's root equality
    /// shortcut. Both preview and invocation consume these exact tests.
    fn new(
        candidate: PolicyCandidate,
        level: ContainmentEvidenceLevel,
        selected_mode: &str,
    ) -> Option<Self> {
        let mut boundary = candidate.containment.expect("containment candidate");
        let mut condition = if candidate.credential_mode == selected_mode {
            Condition::Grant
        } else {
            Condition::Competitor
        };
        if level != ContainmentEvidenceLevel::CompleteLineage {
            let uncertain_inclusion = boundary.included().iter().any(is_subtree);
            let uncertain_exclusion = boundary.excluded().iter().any(is_subtree);
            let known = |selectors: &[TypedResourceSelector]| {
                selectors
                    .iter()
                    .filter(|s| !is_subtree(s))
                    .cloned()
                    .collect()
            };
            if condition == Condition::Grant && uncertain_exclusion {
                return None;
            }
            if condition == Condition::Competitor && uncertain_inclusion {
                condition = Condition::RequireExclusion;
                boundary = ContainmentBoundary::new(known(boundary.excluded()), Vec::new());
            } else if uncertain_inclusion || uncertain_exclusion {
                boundary = ContainmentBoundary::new(
                    known(boundary.included()),
                    known(boundary.excluded()),
                );
                if boundary.is_empty() {
                    return None;
                }
            }
        }
        Some(Self {
            band: (candidate.subject_rank, candidate.priority),
            condition,
            boundary,
        })
    }
}

/// A definite match must outrank every possible competing mode. No grant ID
/// is inferred from an unknown match, including an unknown same-mode winner.
fn proved(
    rules: &[PermissionRule],
    evidence: &ContainmentEvidence,
) -> Result<bool, ContainmentError> {
    let mut best = None;
    let mut opponent = None;
    for rule in rules {
        let matches = rule.boundary.matches_evidence(evidence)?;
        match rule.condition {
            Condition::Grant if matches => best = best.max(Some(rule.band)),
            Condition::Competitor if matches => opponent = opponent.max(Some(rule.band)),
            Condition::RequireExclusion if !matches => opponent = opponent.max(Some(rule.band)),
            _ => {}
        }
    }
    Ok(best > opponent)
}

impl BrokerRuntime {
    #[allow(clippy::too_many_arguments)]
    fn permission_rules(
        &self,
        snapshot: &PolicySnapshot,
        identity: &IdentityContext,
        context: &ExecutionContext,
        service: &str,
        primary: &str,
        permission: &str,
        token: Option<&ParsedAgentInvokeTokenCaveats<'_>>,
        selected_mode: &str,
        level: ContainmentEvidenceLevel,
    ) -> Vec<PermissionRule> {
        if token.is_some_and(|token| {
            !self.agent_invoke_permits_action(token, context, service, primary)
                || !self.agent_invoke_permits_action(token, context, service, permission)
        }) || !self.containment_mode_available(identity, service, primary, selected_mode)
        {
            return Vec::new();
        }
        self.policy_candidates_for_binding(
            snapshot, identity, context, service, primary, permission,
        )
        .into_iter()
        .filter_map(|candidate| PermissionRule::new(candidate, level, selected_mode))
        .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime) fn admitted_supplemental_permissions(
        &self,
        snapshot: &PolicySnapshot,
        identity: &IdentityContext,
        context: &ExecutionContext,
        service: &str,
        action: &ActionDescriptor,
        source: &ContainmentAuthorization,
        token: Option<&ParsedAgentInvokeTokenCaveats<'_>>,
        selected_mode: &str,
    ) -> BTreeSet<String> {
        let Some(descriptor) = self.services.get(service) else {
            return BTreeSet::new();
        };
        if descriptor.supplemental_permissions.is_empty()
            || !matches!(
                source.evidence().obligations(),
                [ContainmentObligation::Content(_)]
            )
        {
            return BTreeSet::new();
        }
        // Admission has already checked this exact token resource boundary.
        // Its action list is an independent ceiling on the permission.
        descriptor
            .supplemental_permissions
            .iter()
            .filter(|permission| permission.actions.contains(&action.action))
            .filter(|permission| {
                let rules = self.permission_rules(
                    snapshot,
                    identity,
                    context,
                    service,
                    &action.action,
                    &permission.id,
                    token,
                    selected_mode,
                    source.evidence_level(),
                );
                proved(&rules, source.evidence()).unwrap_or(false)
            })
            .map(|permission| permission.id.clone())
            .collect()
    }

    /// Full conditions for authorized management callers only. Ordinary
    /// resource discovery never enumerates a supplemental permission.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime) fn supplemental_access_projection(
        &self,
        snapshot: &PolicySnapshot,
        identity: &IdentityContext,
        context: &ExecutionContext,
        service: &str,
        primary: &str,
        permission: &str,
        token: Option<&ParsedAgentInvokeTokenCaveats<'_>>,
        selected_mode: &str,
    ) -> Option<LocationAccess> {
        let binding = self
            .services
            .get(service)?
            .supplemental_permission(permission)?;
        if !binding.actions.iter().any(|action| action == primary) {
            return None;
        }
        let plan = self.containment_plan(snapshot, identity, context, service, primary, token)?;
        let level = containment_evidence_level(&plan.scope, &plan.candidates, plan.token.as_ref());
        let rules = self.permission_rules(
            snapshot,
            identity,
            context,
            service,
            primary,
            permission,
            token,
            selected_mode,
            level,
        );
        let projection =
            project(&plan, &rules, selected_mode).unwrap_or_else(projection_too_complex);
        Some(bound_location_access(location_access(
            &plan.scope,
            false,
            projection,
            false,
        )))
    }
}

/// Each clause requires both a winning primary and a definite permission
/// grant. Subtract every opposing permission that could tie or outrank it.
/// Condition expansion is budgeted separately from final serialization.
fn project(
    plan: &ContainmentPlan,
    rules: &[PermissionRule],
    selected_mode: &str,
) -> Option<LocationProjection> {
    let mut result = LocationProjectionBuilder::default();
    let mut work = MAX_LOCATION_REFERENCES;
    let scope = &plan.scope;
    let (grants, competitors): (Vec<_>, Vec<_>) = rules
        .iter()
        .partition(|rule| rule.condition == Condition::Grant);
    if grants.is_empty() {
        return Some(LocationProjection::Complete {
            boundaries: Vec::new(),
            clauses: Vec::new(),
        });
    }
    for (index, primary) in plan.candidates.iter().enumerate() {
        if primary.credential_mode != selected_mode || !plan.possible(index) {
            continue;
        }
        // Bound the Cartesian product even for disjoint clauses that will
        // never be inserted into the final expression. Retain one copy of
        // the primary's precedence conditions across all permission grants.
        work = work.checked_sub(grants.len())?;
        let mut excluded = Vec::new();
        for boundary in plan.excluded_requests(index) {
            work = work.checked_sub(1)?;
            excluded.push(boundary);
        }
        let primary_exclusions = excluded.len();
        'grant: for grant in &grants {
            let mut required: Vec<_> = plan.required(index).chain([&grant.boundary]).collect();
            if ContainmentBoundary::prove_conjunction(
                &required,
                &scope.contract,
                &scope.site_origin,
            ) == OfflineContainmentProof::Empty
            {
                continue;
            }
            work = work.checked_sub(competitors.len())?;
            excluded.truncate(primary_exclusions);
            for other in &competitors {
                if other.band < grant.band {
                    continue;
                }
                if other.condition == Condition::RequireExclusion {
                    work = work.checked_sub(required.len())?;
                    if other.boundary.is_empty()
                        || required.iter().any(|positive| {
                            other.boundary.prove_intersection(
                                positive,
                                &scope.contract,
                                &scope.site_origin,
                            ) == OfflineContainmentProof::Empty
                        })
                    {
                        continue 'grant;
                    }
                    required.push(&other.boundary);
                } else {
                    excluded.push(&other.boundary);
                }
            }
            work = work.checked_sub(required.len().checked_mul(excluded.len())?)?;
            if excluded.iter().any(|blocked| {
                required.iter().any(|positive| {
                    blocked.prove_covers(positive, &scope.contract, &scope.site_origin)
                        == OfflineContainmentProof::Covered
                })
            }) {
                continue;
            }
            result.add(selected_mode, required, excluded.iter().copied())?;
        }
    }
    Some(result.finish(plan, crate::RESOURCE_ACCESS_MAX_RESPONSE_BYTES as u64))
}
