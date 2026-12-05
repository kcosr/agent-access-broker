//! Bounded singleton algebra for one-level supplemental gateway permissions.
use super::*;

const MAX_BOUNDARY_PAIRS: usize = 4_096;
const MAX_SELECTOR_WORK: usize = 65_536;
const MAX_BOUNDARIES: usize = 4_096;

#[derive(Clone)]
pub(in crate::runtime) struct CompoundProjectionBudget {
    pairs: usize,
    work: usize,
}

impl Default for CompoundProjectionBudget {
    fn default() -> Self {
        Self {
            pairs: MAX_BOUNDARY_PAIRS,
            work: MAX_SELECTOR_WORK,
        }
    }
}

impl CompoundProjectionBudget {
    fn work(&mut self, count: usize) -> Result<(), ()> {
        self.work = self.work.checked_sub(count).ok_or(())?;
        Ok(())
    }

    fn pair(&mut self) -> Result<(), ()> {
        self.pairs = self.pairs.checked_sub(1).ok_or(())?;
        self.work(1)
    }

    fn normalize(&mut self, boundary: ResourceBoundary) -> Result<ResourceBoundary, ()> {
        let size = boundary
            .included
            .len()
            .checked_add(boundary.excluded.len())
            .ok_or(())?;
        // The shared normalizer compares selectors within and across both lists.
        // Charge its complete quadratic upper bound before entering it.
        self.work(
            size.checked_add(1)
                .and_then(|n| n.checked_mul(n))
                .and_then(|n| n.checked_mul(3))
                .ok_or(())?,
        )?;
        Ok(normalize_boundary(boundary))
    }

    fn retain(
        &mut self,
        result: &mut Vec<ResourceBoundary>,
        boundary: ResourceBoundary,
    ) -> Result<(), ()> {
        self.work(
            boundary
                .included
                .len()
                .saturating_add(boundary.excluded.len())
                .saturating_add(1),
        )?;
        // Every retained boundary has already passed the shared normalizer,
        // which removes each included selector covered by an exclusion.
        if boundary.included.is_empty() {
            return Ok(());
        }
        for existing in result.iter() {
            self.work(
                existing
                    .included
                    .len()
                    .saturating_add(existing.excluded.len())
                    .saturating_add(boundary.included.len())
                    .saturating_add(boundary.excluded.len())
                    .saturating_add(1),
            )?;
            if existing == &boundary {
                return Ok(());
            }
        }
        if result.len() >= MAX_BOUNDARIES {
            return Err(());
        }
        result.push(boundary);
        Ok(())
    }

    fn intersection(
        &mut self,
        left: &ResourceBoundary,
        right: &ResourceBoundary,
    ) -> Result<ResourceBoundary, ()> {
        self.pair()?;
        let mut included = Vec::new();
        for left in &left.included {
            for right in &right.included {
                self.work(1)?;
                if let Some(selector) = left.intersection(right) {
                    self.work(1)?;
                    included.push(selector);
                }
            }
        }
        self.work(
            left.excluded
                .len()
                .checked_add(right.excluded.len())
                .ok_or(())?,
        )?;
        // Normalize after collecting only actual intersections. Charging a
        // hypothetical set insertion for every disjoint pair would exhaust the
        // display budget despite producing almost no selectors.
        self.normalize(ResourceBoundary {
            included,
            excluded: left
                .excluded
                .iter()
                .chain(&right.excluded)
                .cloned()
                .collect(),
        })
    }

    fn subtract(
        &mut self,
        left: &ResourceBoundary,
        right: &ResourceBoundary,
    ) -> Result<Vec<ResourceBoundary>, ()> {
        self.pair()?;
        self.work(
            left.included
                .len()
                .saturating_add(left.excluded.len())
                .saturating_add(right.included.len()),
        )?;
        let outside = self.normalize(ResourceBoundary {
            included: left.included.clone(),
            excluded: left
                .excluded
                .iter()
                .chain(&right.included)
                .cloned()
                .collect(),
        })?;
        let mut parts = Vec::new();
        self.retain(&mut parts, outside)?;
        if !right.excluded.is_empty() {
            self.work(right.excluded.len())?;
            let inside = self.intersection(
                left,
                &ResourceBoundary {
                    included: right.excluded.clone(),
                    excluded: Vec::new(),
                },
            )?;
            self.retain(&mut parts, inside)?;
        }
        Ok(parts)
    }

    fn singleton_reach(
        &mut self,
        clauses: &[EffectiveAccessClause],
    ) -> Result<Vec<ResourceBoundary>, ()> {
        let mut result = Vec::new();
        for clause in clauses {
            self.work(
                clause
                    .included
                    .len()
                    .saturating_add(clause.excluded.len())
                    .saturating_add(clause.excluded_requests.len())
                    .saturating_add(1),
            )?;
            let mut parts = Vec::new();
            // The constituent helper already normalized these selectors.
            self.retain(&mut parts, clause.boundary())?;
            for forbidden in &clause.excluded_requests {
                let mut next = Vec::new();
                for part in &parts {
                    for boundary in self.subtract(part, forbidden)? {
                        self.retain(&mut next, boundary)?;
                    }
                }
                parts = next;
                if parts.is_empty() {
                    break;
                }
            }
            for part in parts {
                self.retain(&mut result, part)?;
            }
        }
        Ok(result)
    }
    /// Derive positive disclosure without exposing exclusions. Share the remaining
    /// entry budget with policy intersection, including complete-coverage proofs.
    pub(in crate::runtime) fn coverage(
        &mut self,
        clauses: &[EffectiveAccessClause],
        kind: &ResourceTypeDescriptor,
    ) -> Result<Vec<ResourceCoverage>, ()> {
        let mut selectors = BTreeSet::new();
        for clause in clauses {
            if !clause.excluded_requests.is_empty() {
                return Err(());
            }
            for selector in &clause.included {
                self.work(selectors.len().saturating_add(1))?;
                if selectors.len() >= MAX_BOUNDARIES {
                    return Err(());
                }
                selectors.insert(selector.clone());
            }
        }
        let mut coverage = Vec::new();
        for selector in selectors {
            let restricted = if matches!(selector, ScalarResourceSelector::Exact { .. }) {
                false
            } else {
                let mut remaining = vec![ResourceBoundary {
                    included: vec![selector.clone()],
                    excluded: Vec::new(),
                }];
                for clause in clauses {
                    let mut next = Vec::new();
                    self.work(
                        clause
                            .included
                            .len()
                            .saturating_add(clause.excluded.len())
                            .saturating_add(1),
                    )?;
                    let boundary = clause.boundary();
                    for part in &remaining {
                        for piece in self.subtract(part, &boundary)? {
                            self.retain(&mut next, piece)?;
                        }
                    }
                    remaining = next;
                    if remaining.is_empty() {
                        break;
                    }
                }
                !remaining.is_empty()
            };
            let selector = ResourceSelector::from(selector);
            coverage.push(ResourceCoverage {
                inputs: kind
                    .action_inputs(&selector)
                    .filter(|inputs| !inputs.is_empty()),
                selector,
                restricted,
            });
        }
        Ok(coverage)
    }
}

impl BrokerRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime) fn compound_resource_clauses(
        &self,
        snapshot: &PolicySnapshot,
        identity: &IdentityContext,
        context: &ExecutionContext,
        service: &str,
        action: &str,
        token: Option<&ParsedAgentInvokeTokenCaveats<'_>>,
        mode_available: impl Fn(&str) -> bool,
    ) -> Result<Vec<EffectiveAccessClause>, ()> {
        self.compound_resource_clauses_with_budget(
            snapshot,
            identity,
            context,
            service,
            action,
            token,
            mode_available,
            &mut CompoundProjectionBudget::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime) fn compound_resource_clauses_with_budget(
        &self,
        snapshot: &PolicySnapshot,
        identity: &IdentityContext,
        context: &ExecutionContext,
        service: &str,
        action: &str,
        token: Option<&ParsedAgentInvokeTokenCaveats<'_>>,
        mode_available: impl Fn(&str) -> bool,
        budget: &mut CompoundProjectionBudget,
    ) -> Result<Vec<EffectiveAccessClause>, ()> {
        let primary = self
            .action_descriptor(service, action)
            .and_then(|descriptor| descriptor.supplemental_to.as_deref())
            .ok_or(())?;
        let mut boundaries = Vec::new();
        for mode in ["service", "per_user"] {
            if !mode_available(mode) {
                continue;
            }
            // Never erase the independently selected modes before intersection.
            // The constituent helper preserves higher bands, ambiguity and all ceilings.
            let primary_clauses = self.effective_resource_clauses_for_modes(
                snapshot,
                identity,
                context,
                service,
                primary,
                token,
                |selected| selected == mode,
            );
            let supplemental_clauses = self.effective_resource_clauses_for_modes(
                snapshot,
                identity,
                context,
                service,
                action,
                token,
                |selected| selected == mode,
            );
            if primary_clauses.is_empty() || supplemental_clauses.is_empty() {
                continue;
            }
            let primary_reach = budget.singleton_reach(&primary_clauses)?;
            let supplemental_reach = budget.singleton_reach(&supplemental_clauses)?;
            for left in &primary_reach {
                for right in &supplemental_reach {
                    let boundary = budget.intersection(left, right)?;
                    budget.retain(&mut boundaries, boundary)?;
                }
            }
        }
        Ok(boundaries
            .into_iter()
            .map(EffectiveAccessClause::from_boundary)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exact(value: &str) -> ScalarResourceSelector {
        ScalarResourceSelector::Exact {
            value: value.into(),
        }
    }

    #[test]
    fn singleton_reach_subtracts_the_entire_blocker_union() {
        let clause = EffectiveAccessClause {
            included: vec![exact("team/a"), exact("team/b")],
            excluded: Vec::new(),
            excluded_requests: vec![
                ResourceBoundary {
                    included: vec![exact("team/a")],
                    excluded: Vec::new(),
                },
                ResourceBoundary {
                    included: vec![exact("team/b")],
                    excluded: Vec::new(),
                },
            ],
        };
        assert!(
            !clause.is_empty(),
            "the full two-target request is a different contract"
        );
        assert!(
            CompoundProjectionBudget::default()
                .singleton_reach(&[clause])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn intersection_and_disclosure_share_one_budget_without_partial_results() {
        let boundary = ResourceBoundary {
            included: vec![ScalarResourceSelector::Namespace {
                value: "team".into(),
            }],
            excluded: vec![exact("team/private")],
        };
        let mut budget = CompoundProjectionBudget::default();
        let projected = budget.intersection(&boundary, &boundary).unwrap();
        let remaining = budget.work;
        let coverage = budget
            .coverage(
                &[EffectiveAccessClause::from_boundary(projected)],
                &agent_access_provider::GIT_REPOSITORY_RESOURCE,
            )
            .unwrap();
        assert_eq!(coverage.len(), 1);
        assert!(coverage[0].restricted);
        assert!(budget.work < remaining);
        let mut exhausted = CompoundProjectionBudget {
            pairs: 0,
            work: MAX_SELECTOR_WORK,
        };
        assert!(exhausted.intersection(&boundary, &boundary).is_err());
        let mut exhausted = CompoundProjectionBudget {
            pairs: MAX_BOUNDARY_PAIRS,
            work: 1,
        };
        assert!(
            exhausted
                .singleton_reach(&[EffectiveAccessClause::from_boundary(boundary)])
                .is_err()
        );
    }
    #[test]
    fn compound_projection_budget_qualifies_finite_and_exhausted_work() {
        for count in [8, 32, 64, 128, 256] {
            let clause = EffectiveAccessClause {
                included: (0..count)
                    .map(|index| exact(&format!("team/project-{index}")))
                    .collect(),
                excluded: Vec::new(),
                excluded_requests: Vec::new(),
            };
            let start = std::time::Instant::now();
            let mut budget = CompoundProjectionBudget::default();
            let result = (|| {
                let left = budget.singleton_reach(std::slice::from_ref(&clause))?;
                let right = budget.singleton_reach(&[clause])?;
                let boundary = budget.intersection(&left[0], &right[0])?;
                budget.coverage(
                    &[EffectiveAccessClause::from_boundary(boundary)],
                    &agent_access_provider::GIT_REPOSITORY_RESOURCE,
                )
            })();
            eprintln!(
                "compound selector count {count}: complete={}, work={}, pairs={}, elapsed={:?}",
                result.is_ok(),
                MAX_SELECTOR_WORK - budget.work,
                MAX_BOUNDARY_PAIRS - budget.pairs,
                start.elapsed()
            );
            if count <= 64 {
                assert_eq!(result.as_ref().unwrap().len(), count);
            }
            if count == 256 {
                assert!(result.is_err());
            }
        }
    }
}
