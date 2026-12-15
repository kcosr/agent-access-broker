//! Only the existing authenticated ciphertext enters the shared view. The
//! owner decrypts a selected slot after matching the exact request agent.
use super::{Budget, Transaction};
use crate::CredentialKeyRing;
use crate::managed_store::{ManagedStore, ManagedStoreError, Record, oauth as stored};
use crate::oauth::{AccessVersion, OAuthError, SlotState};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

pub(super) struct Slots {
    registrations: BTreeMap<String, String>,
    encrypted: BTreeMap<(String, String), Arc<stored::Row>>,
}

impl Slots {
    pub(super) async fn load(
        tx: &Transaction,
        budget: &mut Budget,
    ) -> Result<Self, ManagedStoreError> {
        let mut registrations = BTreeMap::new();
        tx.stream::<ManagedStoreError>(
            "SELECT registration_id,fingerprint FROM main.oauth_registrations",
            |row| {
                budget.charge(&row)?;
                let row = Record(row);
                if registrations.insert(row.get(0)?, row.get(1)?).is_some() {
                    return Err(ManagedStoreError::StorageFailure);
                }
                Ok(())
            },
        )
        .await?;
        let mut encrypted = BTreeMap::new();
        let sql = format!(
            "SELECT {} FROM main.oauth_slots s
              WHERE EXISTS(SELECT FROM main.principals p
                 WHERE p.principal_id=s.owner_principal_id AND p.kind='user' AND p.status='active')
                AND EXISTS(SELECT FROM main.oauth_registrations r
                 WHERE r.registration_id=s.registration_id)",
            stored::COLUMNS
        );
        tx.stream::<ManagedStoreError>(&sql, |row| {
            budget.charge(&row)?;
            let slot = stored::from_row(&Record(row))?;
            let key = (slot.owner.clone(), slot.registration.clone());
            if encrypted.insert(key, Arc::new(slot)).is_some() {
                return Err(ManagedStoreError::StorageFailure);
            }
            Ok(())
        })
        .await?;
        Ok(Self {
            registrations,
            encrypted,
        })
    }
}

impl ManagedStore {
    /// Preserve the live read's registration and user predicates. A missing
    /// slot means disconnected only inside this complete, clean projection.
    /// All administrative, consent and mutation paths keep their live reads.
    pub(crate) fn snapshot_oauth(
        &self,
        ring: &CredentialKeyRing,
        owner: &str,
        registration: &str,
        fingerprint: &str,
    ) -> Option<Result<(SlotState, chrono::DateTime<chrono::Utc>), OAuthError>> {
        if !self.snapshot_agent_matches(owner) {
            return None;
        }
        let key = (owner.to_owned(), registration.to_owned());
        let (generation, selected) = self.with_request_view(|view| {
            if view.dirty_oauth.contains(&key) {
                return None;
            }
            let selected = if view
                .oauth
                .registrations
                .get(registration)
                .is_none_or(|current| current != fingerprint)
            {
                Err(OAuthError::Stale)
            } else if !view.identities.is_active_user(owner) {
                Err(OAuthError::Principal)
            } else {
                view.oauth
                    .encrypted
                    .get(&key)
                    .cloned()
                    .ok_or(OAuthError::ReconnectRequired)
            };
            Some((view.generation, selected))
        })??;
        // Never hold the shared publication lock during AES or JSON parsing.
        let opened = selected.and_then(|row| stored::decrypt(ring, &row).map_err(Into::into));
        let observed_at = self.with_request_view(|view| {
            (view.generation == generation && !view.dirty_oauth.contains(&key)).then(|| view.now())
        })??;
        self.snapshot_agent_matches(owner)
            .then(|| opened.map(|slot| (slot, observed_at)))
    }
}

type VersionKey = (String, String, String);

/// Per ownership term. Keep an unconfirmed rejection independent of the
/// request and any snapshot rebuild. Reserve its space when lending the
/// access, so saturation can never evict a known rejection.
const MAX_VERSIONS: usize = 16_384;

#[derive(Default)]
pub(super) struct AccessRegistry(Mutex<BTreeMap<VersionKey, Arc<AccessVersion>>>);

impl AccessRegistry {
    // Only inspect a version for eviction once the last reference has
    // dropped. Arc::get_mut synchronizes with those completed holders.
    fn retain(current: &mut Arc<AccessVersion>, now: i64) -> bool {
        Arc::get_mut(current).is_none_or(|idle| idle.unconfirmed_at(now))
    }

    pub(super) fn changing(&self, change: &super::Change) {
        use super::Change;
        if !matches!(
            change,
            Change::All | Change::Principal(_) | Change::OAuth(..)
        ) {
            return;
        }
        let mut versions = self.0.lock().expect("OAuth versions");
        let now = crate::oauth::now();
        versions.retain(|(owner, registration, _), current| {
            if !Self::retain(current, now) {
                return false;
            }
            let changed = match change {
                Change::Principal(user) => user == owner,
                Change::OAuth(user, id) => user == owner && id == registration,
                _ => true,
            };
            if changed {
                current.changing();
            }
            true
        });
    }

    fn capture(&self, key: VersionKey) -> Result<Arc<AccessVersion>, OAuthError> {
        let mut versions = self.0.lock().expect("OAuth versions");
        if let Some(current) = versions.get(&key) {
            return Ok(current.clone());
        }
        let now = crate::oauth::now();
        versions.retain(|_, current| Self::retain(current, now));
        if versions.len() >= MAX_VERSIONS {
            return Err(OAuthError::Storage);
        }
        let access = Arc::<AccessVersion>::default();
        versions.insert(key, access.clone());
        Ok(access)
    }
}

impl ManagedStore {
    pub(crate) fn oauth_access_version(
        &self,
        owner: &str,
        registration: &str,
        version: &str,
    ) -> Result<Arc<AccessVersion>, OAuthError> {
        self.binding.requests.oauth_dispatch.capture((
            owner.to_owned(),
            registration.to_owned(),
            version.to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_keeps_rejections_and_active_holders_until_expiry_or_drop() {
        let registry = AccessRegistry::default();
        let rejected = ("person".into(), "app".into(), "rejected".into());
        let marker = registry.capture(rejected.clone()).unwrap();
        let expiry = crate::oauth::now() + 600;
        drop(marker.reject(expiry).unwrap());
        drop(marker);
        let mut active = Vec::new();
        {
            let mut versions = registry.0.lock().unwrap();
            for n in 1..MAX_VERSIONS {
                let key = ("person".into(), "app".into(), n.to_string());
                let holder = Arc::<AccessVersion>::default();
                versions.insert(key, holder.clone());
                active.push(holder);
            }
        }
        let next = ("person".into(), "app".into(), "next".into());
        assert!(matches!(
            registry.capture(next.clone()),
            Err(OAuthError::Storage)
        ));
        active.pop();
        registry.capture(next).unwrap();
        let mut versions = registry.0.lock().unwrap();
        let current = versions
            .get_mut(&rejected)
            .expect("never evict a rejection to make room");
        assert!(AccessRegistry::retain(current, expiry - 1));
        assert!(!AccessRegistry::retain(current, expiry));
    }
}
