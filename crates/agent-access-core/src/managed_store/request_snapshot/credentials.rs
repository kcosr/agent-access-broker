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
    pub(in crate::managed_store) fn snapshot_credential(
        &self,
        ring: &CredentialKeyRing,
        accepted_profiles: &[String],
        principal: &str,
        service: &str,
        name: &str,
        lookup: CredentialLookup<'_>,
    ) -> Result<Option<Selected>, ManagedStoreError> {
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
                Some(Ok(((row.clone(), proof.clone()), view.now())))
            })
            .flatten()
        else {
            return Ok(None);
        };
        let ((row, current), now) = selection?;
        let fence = CredentialMaterialFence {
            current,
            expires_at: credential_metadata_expires_at(&row.metadata),
            credential_id: row.credential_id.clone(),
            material_version: row.material_version.clone(),
            owner_principal_id: key.0,
            service: key.1,
            name: key.2,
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
            let matches = view.credentials.get(&key).is_some_and(|row| {
                row.material_version == fence.material_version
                    && row.credential_id == fence.credential_id
                    && view
                        .material_proof(row)
                        .is_some_and(|proof| Arc::ptr_eq(proof, &fence.current))
            });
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
