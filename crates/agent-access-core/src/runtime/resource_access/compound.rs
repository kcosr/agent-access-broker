//! Bounded singleton algebra for one-level supplemental gateway permissions.
use super::*;

const MAX_BOUNDARY_PAIRS: usize = 4_096;
const MAX_SELECTOR_WORK: usize = 1_048_576;
const MAX_BOUNDARIES: usize = 4_096;

pub(in crate::runtime) struct CompoundProjectionBudget {
    pairs: usize,
    work: usize,
    // Disclosure identities come from positive constituent permissions, never
    // the fragments produced by subtracting precedence blockers.
    disclosure_selectors: BTreeSet<ScalarResourceSelector>,
}

pub(in crate::runtime) struct CompoundResourceProjection {
    pub clauses: Vec<EffectiveAccessClause>,
    pub disclosure_selectors: Vec<ScalarResourceSelector>,
}

impl Default for CompoundProjectionBudget {
    fn default() -> Self {
        Self {
            pairs: MAX_BOUNDARY_PAIRS,
            work: MAX_SELECTOR_WORK,
            disclosure_selectors: BTreeSet::new(),
        }
    }
}

impl CompoundProjectionBudget {
    /// Start tentative mode work without copying already accepted disclosure.
    /// At most two modes are evaluated, each within the remaining entry budget.
    pub(in crate::runtime) fn for_mode(&self) -> Self {
        Self {
            pairs: self.pairs,
            work: self.work,
            disclosure_selectors: BTreeSet::new(),
        }
    }

    /// Retain spending and labels only after this mode's credentials are usable.
    pub(in crate::runtime) fn accept_mode(
        &mut self,
        candidate: Self,
        selectors: Vec<ScalarResourceSelector>,
    ) -> Result<(), ()> {
        self.pairs = candidate.pairs;
        self.work = candidate.work;
        self.include_disclosure(selectors)
    }

    fn work(&mut self, count: usize) -> Result<(), ()> {
        self.work = self.work.checked_sub(count).ok_or(())?;
        Ok(())
    }

    fn pair(&mut self) -> Result<(), ()> {
        self.pairs = self.pairs.checked_sub(1).ok_or(())?;
        self.work(1)
    }

    fn insert_selector(
        &mut self,
        selectors: &mut BTreeSet<ScalarResourceSelector>,
        selector: ScalarResourceSelector,
    ) -> Result<(), ()> {
        // An insertion visits at most the existing entries. Charge this safe
        // upper bound before comparison or allocation; duplicate entries do not
        // consume another retained-selector slot.
        if selectors.len() >= MAX_BOUNDARIES {
            self.work(selectors.len().saturating_add(1))?;
            if !selectors.contains(&selector) {
                return Err(());
            }
        }
        self.work(selectors.len().saturating_add(1))?;
        selectors.insert(selector);
        Ok(())
    }

    fn positive_selectors(
        &mut self,
        clauses: &[EffectiveAccessClause],
    ) -> Result<Vec<ScalarResourceSelector>, ()> {
        let mut selectors = BTreeSet::new();
        for clause in clauses {
            self.work(clause.included.len().saturating_add(1))?;
            for selector in &clause.included {
                self.insert_selector(&mut selectors, selector.clone())?;
            }
        }
        self.work(selectors.len())?;
        Ok(selectors.into_iter().collect())
    }

    fn exact_intersection(
        &mut self,
        left: &[ScalarResourceSelector],
        right: &[ScalarResourceSelector],
    ) -> Result<Vec<ScalarResourceSelector>, ()> {
        let (mut left, mut right) = (left.iter().peekable(), right.iter().peekable());
        let mut included = Vec::new();
        while let (Some(a), Some(b)) = (left.peek(), right.peek()) {
            self.work(1)?;
            match a.cmp(b) {
                std::cmp::Ordering::Less => {
                    left.next();
                }
                std::cmp::Ordering::Greater => {
                    right.next();
                }
                std::cmp::Ordering::Equal => {
                    self.work(1)?;
                    included.push((*a).clone());
                    left.next();
                    right.next();
                }
            }
        }
        Ok(included)
    }

    fn exact_selectors(selectors: &[ScalarResourceSelector]) -> bool {
        selectors
            .iter()
            .all(|selector| matches!(selector, ScalarResourceSelector::Exact { .. }))
            && selectors.windows(2).all(|pair| pair[0] < pair[1])
    }

    fn collect_disclosure_selectors(
        &mut self,
        primary: &[EffectiveAccessClause],
        supplemental: &[EffectiveAccessClause],
        reach: &[EffectiveAccessClause],
    ) -> Result<Vec<ScalarResourceSelector>, ()> {
        if reach.is_empty() {
            return Ok(Vec::new());
        }
        let primary = self.positive_selectors(primary)?;
        let supplemental = self.positive_selectors(supplemental)?;
        self.work(
            primary
                .len()
                .saturating_add(supplemental.len())
                .saturating_mul(2),
        )?;
        let mut selectors = BTreeSet::new();
        if Self::exact_selectors(&primary) && Self::exact_selectors(&supplemental) {
            for selector in self.exact_intersection(&primary, &supplemental)? {
                self.insert_selector(&mut selectors, selector)?;
            }
        } else {
            for left in &primary {
                for right in &supplemental {
                    self.work(1)?;
                    if let Some(selector) = left.intersection(right) {
                        self.insert_selector(&mut selectors, selector)?;
                    }
                }
            }
        }
        let mut reached = Vec::new();
        for selector in selectors {
            if self.reaches_selector(reach, &selector)? {
                self.work(1)?;
                reached.push(selector);
            }
        }
        Ok(reached)
    }

    fn include_disclosure(&mut self, selectors: Vec<ScalarResourceSelector>) -> Result<(), ()> {
        let mut included = std::mem::take(&mut self.disclosure_selectors);
        for selector in selectors {
            self.insert_selector(&mut included, selector)?;
        }
        self.disclosure_selectors = included;
        Ok(())
    }

    pub(in crate::runtime) fn for_disclosure(&self) -> Result<Self, ()> {
        let mut budget = Self {
            pairs: self.pairs,
            work: self.work,
            disclosure_selectors: BTreeSet::new(),
        };
        budget.work(self.disclosure_selectors.len())?;
        budget.disclosure_selectors = self.disclosure_selectors.clone();
        Ok(budget)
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
        self.work(
            left.included
                .len()
                .saturating_add(right.included.len())
                .saturating_mul(2),
        )?;
        if left.excluded.is_empty()
            && right.excluded.is_empty()
            && Self::exact_selectors(&left.included)
            && Self::exact_selectors(&right.included)
        {
            // Already normalized exact sets need only a merge; preserve their
            // order and avoid a quadratic generic normalization pass.
            return Ok(ResourceBoundary {
                included: self.exact_intersection(&left.included, &right.included)?,
                excluded: Vec::new(),
            });
        }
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
        self.work(clauses.len())?;
        let mut exact_only = true;
        for clause in clauses {
            self.work(clause.included.len())?;
            if !clause.excluded.is_empty()
                || !clause.excluded_requests.is_empty()
                || clause
                    .included
                    .iter()
                    .any(|selector| !matches!(selector, ScalarResourceSelector::Exact { .. }))
            {
                exact_only = false;
                break;
            }
        }
        if exact_only {
            // Singletons may be unioned across grants after their complete
            // precedence checks. This keeps hundreds of independent exact
            // grants from creating a needless boundary cross product.
            let included = self.positive_selectors(clauses)?;
            return Ok(if included.is_empty() {
                Vec::new()
            } else {
                vec![ResourceBoundary {
                    included,
                    excluded: Vec::new(),
                }]
            });
        }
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
    fn reaches_selector(
        &mut self,
        clauses: &[EffectiveAccessClause],
        selector: &ScalarResourceSelector,
    ) -> Result<bool, ()> {
        for clause in clauses {
            // Reach checks compare selectors but do not construct, intersect or
            // subtract boundaries. Keep them within the selector-work budget.
            self.work(1)?;
            if !clause.excluded_requests.is_empty() {
                return Err(());
            }
            for included in &clause.included {
                self.work(1)?;
                let Some(intersection) = included.intersection(selector) else {
                    continue;
                };
                let mut excluded = false;
                for blocker in &clause.excluded {
                    self.work(1)?;
                    if blocker.contains(&intersection) {
                        excluded = true;
                        break;
                    }
                }
                if !excluded {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Derive positive disclosure without exposing exclusions. Share the remaining
    /// entry budget with policy intersection, including complete-coverage proofs.
    pub(in crate::runtime) fn coverage(
        &mut self,
        clauses: &[EffectiveAccessClause],
        kind: &ResourceTypeDescriptor,
    ) -> Result<Vec<ResourceCoverage>, ()> {
        let selectors = std::mem::take(&mut self.disclosure_selectors);
        let mut reached = Vec::new();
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
            self.work(1)?;
            reached.push((selector, restricted));
        }
        self.work(reached.len())?;
        let unrestricted_broad = reached
            .iter()
            .filter(|(selector, restricted)| {
                !*restricted && !matches!(selector, ScalarResourceSelector::Exact { .. })
            })
            .map(|(selector, _)| selector.clone())
            .collect::<Vec<_>>();
        let mut coverage = Vec::new();
        for (selector, restricted) in reached {
            let mut contained = false;
            for broad in &unrestricted_broad {
                self.work(2)?;
                if broad != &selector && broad.contains(&selector) {
                    contained = true;
                    break;
                }
            }
            if contained {
                continue;
            }
            self.work(1)?;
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
            false,
        )
        .map(|projection| projection.clauses)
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
        collect_disclosure: bool,
    ) -> Result<CompoundResourceProjection, ()> {
        let primary = self
            .action_descriptor(service, action)
            .and_then(|descriptor| descriptor.supplemental_to.as_deref())
            .ok_or(())?;
        let mut boundaries = Vec::new();
        let mut disclosure_selectors = Vec::new();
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
            let mut mode_boundaries = Vec::new();
            for left in &primary_reach {
                for right in &supplemental_reach {
                    let boundary = budget.intersection(left, right)?;
                    budget.retain(&mut mode_boundaries, boundary)?;
                }
            }
            let mode_clauses = mode_boundaries
                .into_iter()
                .map(EffectiveAccessClause::from_boundary)
                .collect::<Vec<_>>();
            if collect_disclosure {
                let selectors = budget.collect_disclosure_selectors(
                    &primary_clauses,
                    &supplemental_clauses,
                    &mode_clauses,
                )?;
                if disclosure_selectors.len().saturating_add(selectors.len()) > MAX_BOUNDARIES {
                    return Err(());
                }
                budget.work(selectors.len())?;
                disclosure_selectors.extend(selectors);
            }
            for clause in mode_clauses {
                budget.work(clause.included.len().saturating_add(clause.excluded.len()))?;
                budget.retain(&mut boundaries, clause.boundary())?;
            }
        }
        Ok(CompoundResourceProjection {
            clauses: boundaries
                .into_iter()
                .map(EffectiveAccessClause::from_boundary)
                .collect(),
            disclosure_selectors,
        })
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
        let clause = EffectiveAccessClause::from_boundary(boundary.clone());
        let projected = budget.intersection(&boundary, &boundary).unwrap();
        let projected = vec![EffectiveAccessClause::from_boundary(projected)];
        let selectors = budget
            .collect_disclosure_selectors(
                std::slice::from_ref(&clause),
                std::slice::from_ref(&clause),
                &projected,
            )
            .unwrap();
        budget.include_disclosure(selectors).unwrap();
        let remaining = budget.work;
        let coverage = budget
            .coverage(&projected, &agent_access_provider::GIT_REPOSITORY_RESOURCE)
            .unwrap();
        assert_eq!(coverage.len(), 1);
        assert!(coverage[0].restricted);
        assert!(budget.work < remaining);
        let mut exhausted = CompoundProjectionBudget {
            pairs: 0,
            work: MAX_SELECTOR_WORK,
            disclosure_selectors: BTreeSet::new(),
        };
        assert!(exhausted.intersection(&boundary, &boundary).is_err());
        let mut exhausted = CompoundProjectionBudget {
            pairs: MAX_BOUNDARY_PAIRS,
            work: 1,
            disclosure_selectors: BTreeSet::new(),
        };
        assert!(
            exhausted
                .singleton_reach(&[EffectiveAccessClause::from_boundary(boundary)])
                .is_err()
        );
    }
    #[test]
    fn compound_projection_budget_qualifies_finite_and_exhausted_work() {
        for split_grants in [false, true] {
            for count in [64, 128, 256, 512, 1_024] {
                let clause = EffectiveAccessClause {
                    included: (0..count)
                        .map(|index| exact(&format!("team/project-{index}")))
                        .collect(),
                    excluded: Vec::new(),
                    excluded_requests: Vec::new(),
                };
                let clauses = if split_grants {
                    clause
                        .included
                        .iter()
                        .map(|selector| EffectiveAccessClause {
                            included: vec![selector.clone()],
                            excluded: Vec::new(),
                            excluded_requests: Vec::new(),
                        })
                        .collect::<Vec<_>>()
                } else {
                    vec![clause]
                };
                let start = std::time::Instant::now();
                let mut budget = CompoundProjectionBudget::default();
                let result = (|| {
                    let left = budget.singleton_reach(&clauses)?;
                    let right = budget.singleton_reach(&clauses)?;
                    let boundary = budget.intersection(&left[0], &right[0])?;
                    let projected = vec![EffectiveAccessClause::from_boundary(boundary)];
                    let selectors =
                        budget.collect_disclosure_selectors(&clauses, &clauses, &projected)?;
                    budget.include_disclosure(selectors)?;
                    budget.coverage(&projected, &agent_access_provider::GIT_REPOSITORY_RESOURCE)
                })();
                eprintln!(
                    "compound selector count {count}, split_grants={split_grants}: complete={}, work={}, pairs={}, elapsed={:?}",
                    result.is_ok(),
                    MAX_SELECTOR_WORK - budget.work,
                    MAX_BOUNDARY_PAIRS - budget.pairs,
                    start.elapsed()
                );
                if count <= 512 {
                    assert_eq!(result.as_ref().unwrap().len(), count);
                }
                if count == 1_024 {
                    assert!(result.is_err());
                }
            }
        }
    }
}
