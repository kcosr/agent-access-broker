//! Only encrypted material is staged. Proofs are registered on publication
//! and pinned per selected operation, including across a routine reload.
use super::*;

impl CredentialMaterialProofs {
    pub(super) fn try_register_view(
        &mut self,
        records: &Records,
    ) -> Option<BTreeMap<String, Arc<AtomicU8>>> {
        if self.preparing_material != 0 {
            return None;
        }
        self.current.retain(|_, proof| proof.strong_count() > 0);
        Some(
            records
                .credentials
                .values()
                .map(|row| {
                    let proof = self.capture_live(&row.credential_id, &row.material_version);
                    (row.credential_id.clone(), proof)
                })
                .collect(),
        )
    }
}

type Selected = (ExecutionCredential, CredentialMaterialFence);
type SnapshotRow = (Arc<EncryptedCredentialRow>, Arc<AtomicU8>, DateTime<Utc>);

impl View {
    fn material_proof(&self, row: &EncryptedCredentialRow) -> Option<&Arc<AtomicU8>> {
        if self.dirty_material.contains(&row.credential_id) {
            return None;
        }
        let proof = self.proofs.get(&row.credential_id)?;
        (proof.load(Ordering::Acquire) == MATERIAL_CURRENT).then_some(proof)
    }
}

fn selectable(
    fence: &CredentialMaterialFence,
    now: DateTime<Utc>,
) -> Result<bool, ManagedStoreError> {
    match fence.validate_current_at(now) {
        Ok(()) => Ok(true),
        Err(ManagedStoreError::CredentialInvalid(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

impl ManagedStore {
    fn snapshot_credential_row(
        &self,
        principal: &str,
        service: &str,
        name: &str,
        lookup: CredentialLookup<'_>,
    ) -> Result<Option<SnapshotRow>, ManagedStoreError> {
        if !self.snapshot_credential_selection(principal) {
            return Ok(None);
        }
        let metrics = &self.binding.requests.metrics;
        let requirement = match lookup {
            CredentialLookup::Discovery(r) | CredentialLookup::Execution(r) => r,
        };
        let key = (principal.to_owned(), service.to_owned(), name.to_owned());
        let Some(selection) = self
            .with_request_view(|view| {
                // Live discovery checks the import contract first. Execution
                // looks up an active row before checking its contract.
                if matches!(lookup, CredentialLookup::Discovery(_))
                    && view.imports.contains(service) != requirement.is_some()
                {
                    metrics.credential_hit();
                    return Some(Err(imported_contract_mismatch()));
                }
                // The complete projection omits disabled credentials, which
                // also resolve as CredentialNotFound live. An inserted row
                // can have an unknown ID until the next refresh, so any
                // pending material edit makes an absence inconclusive.
                let Some(row) = view.credentials.get(&key) else {
                    if !view.dirty_material.is_empty() {
                        metrics.fallback_dirty_material();
                        return None;
                    }
                    return view.identities.is_active(principal).then(|| {
                        metrics.credential_hit();
                        Err(ManagedStoreError::CredentialNotFound)
                    });
                };
                let Some(proof) = view.material_proof(row) else {
                    metrics.fallback_dirty_material();
                    return None;
                };
                if matches!(lookup, CredentialLookup::Execution(_))
                    && view.imports.contains(service) != requirement.is_some()
                {
                    metrics.credential_hit();
                    return Some(Err(imported_contract_mismatch()));
                }
                Some(Ok((row.clone(), proof.clone(), view.now())))
            })
            .flatten()
        else {
            return Ok(None);
        };
        selection.map(Some)
    }

    /// An expired row is still a known credential. Keep its deadline for
    /// discovery even when local execution correctly refuses the material.
    pub(crate) fn snapshot_discovery_token(
        &self,
        ring: &CredentialKeyRing,
        principal: &str,
        service: &str,
        check: &credential_discovery::TokenCheck<'_>,
        as_of: DateTime<Utc>,
    ) -> Option<credential_discovery::TokenResult> {
        let (row, current, observed) = match self.snapshot_credential_row(
            principal,
            service,
            crate::CONNECTION_CREDENTIAL_NAME,
            CredentialLookup::Discovery(check.requirement.as_ref()),
        ) {
            Ok(selected) => selected?,
            Err(error) => return Some(Err(error)),
        };
        let result = check.inspect(ring, &row, as_of.max(observed));
        let metrics = &self.binding.requests.metrics;
        if current.load(Ordering::Acquire) != MATERIAL_CURRENT {
            metrics.fallback_dirty_material();
            return None;
        }
        metrics.credential_hit();
        Some(result)
    }

    pub(in crate::managed_store) fn snapshot_credential(
        &self,
        ring: &CredentialKeyRing,
        accepted_profiles: &[String],
        principal: &str,
        service: &str,
        name: &str,
        lookup: CredentialLookup<'_>,
    ) -> Result<Option<Selected>, ManagedStoreError> {
        let requirement = match lookup {
            CredentialLookup::Discovery(r) | CredentialLookup::Execution(r) => r,
        };
        let Some((row, current, now)) =
            self.snapshot_credential_row(principal, service, name, lookup)?
        else {
            return Ok(None);
        };
        let metrics = &self.binding.requests.metrics;
        let fence = CredentialMaterialFence {
            current,
            expires_at: credential_expiration(&row.metadata)?.deadline(),
            credential_id: row.credential_id.clone(),
            material_version: row.material_version.clone(),
            owner_principal_id: row.owner_principal_id.clone(),
            service: row.service.clone(),
            name: row.name.clone(),
        };
        // Only a new selection can retry a race against rotation. The
        // returned fence pins the operation to exactly this version.
        if !selectable(&fence, now)? {
            metrics.fallback_dirty_material();
            return Ok(None);
        }
        let opened = execution_credential_from_encrypted_row_with_imported_contract(
            ring,
            &row,
            accepted_profiles,
            requirement,
        );
        if !selectable(&fence, now.max(Utc::now()))? {
            metrics.fallback_dirty_material();
            return Ok(None);
        }
        metrics.credential_hit();
        Ok(Some((opened?, fence)))
    }

    /// Check the original selection. An operation must never acquire a new
    /// credential as a side effect of checking a redirect or retry.
    pub(crate) fn snapshot_fence_current(
        &self,
        fence: &CredentialMaterialFence,
    ) -> Result<bool, ManagedStoreError> {
        if !self.snapshot_principal(&fence.owner_principal_id) {
            self.binding.requests.metrics.fallback_not_eligible();
            return Ok(false);
        }
        let metrics = &self.binding.requests.metrics;
        let key = (
            fence.owner_principal_id.clone(),
            fence.service.clone(),
            fence.name.clone(),
        );
        self.with_request_view(|view| {
            let matched = view.credentials.get(&key).filter(|row| {
                row.material_version == fence.material_version
                    && row.credential_id == fence.credential_id
                    && view
                        .material_proof(row)
                        .is_some_and(|proof| Arc::ptr_eq(proof, &fence.current))
            });
            // A valid full save rotates the material version. Refuse any
            // unexplained change to the cutoff on an otherwise matching row.
            if let Some(row) = matched
                && credential_expiration(&row.metadata)?.deadline() != fence.expires_at
            {
                return Err(ManagedStoreError::CredentialInvalid(
                    "selected credential expiration no longer matches".into(),
                ));
            }
            let matches = matched.is_some();
            if matches {
                fence.validate_current_at(view.now())?;
                metrics.credential_hit();
            } else {
                metrics.fallback_dirty_material();
            }
            Ok(matches)
        })
        .unwrap_or(Ok(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_expiry_is_final_but_rotation_before_selection_requests_a_live_read() {
        let now = Utc::now();
        let fence = CredentialMaterialFence {
            credential_id: "credential".into(),
            material_version: "version".into(),
            owner_principal_id: "alice".into(),
            service: "gitlab".into(),
            name: "default".into(),
            current: Arc::new(AtomicU8::new(MATERIAL_CURRENT)),
            expires_at: Some(now + Duration::minutes(1)),
        };
        assert!(selectable(&fence, now).unwrap());
        assert!(matches!(
            selectable(&fence, now + Duration::minutes(1)),
            Err(ManagedStoreError::CredentialExpired)
        ));
        for state in [MATERIAL_COMMITTING, MATERIAL_RETIRED] {
            fence.current.store(state, Ordering::Release);
            assert!(!selectable(&fence, now).unwrap());
            assert!(fence.validate_current_at(now).is_err());
        }
    }
}
