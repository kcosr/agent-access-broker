//! Only the existing authenticated ciphertext enters the shared view. The
//! owner decrypts a selected slot after matching the exact request agent, and
//! may retain non-secret validation metadata (never bearer or refresh tokens)
//! bound to the active key ring for this immutable snapshot generation.
use super::Budget;
use crate::CredentialKeyRing;
use crate::managed_store::{ManagedStore, ManagedStoreError, Record, oauth as stored};
use crate::oauth::{AccessVersion, OAuthError, SlotMetadata, SlotState};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    collections::BTreeMap,
    ops::Bound,
    sync::{Arc, Mutex, RwLock, Weak},
};

struct CachedSlotMetadata {
    ring_keys: Weak<BTreeMap<String, [u8; 32]>>,
    metadata: Arc<SlotMetadata>,
}

struct SlotEntry {
    row: Arc<stored::Row>,
    metadata: RwLock<Option<CachedSlotMetadata>>,
}

impl SlotEntry {
    fn new(row: stored::Row) -> Self {
        Self {
            row: Arc::new(row),
            metadata: RwLock::new(None),
        }
    }

    fn cached_metadata(&self, ring: &CredentialKeyRing) -> Option<Arc<SlotMetadata>> {
        let guard = self.metadata.read().expect("OAuth slot metadata");
        guard
            .as_ref()
            .filter(|cached| {
                cached
                    .ring_keys
                    .upgrade()
                    .is_some_and(|keys| Arc::ptr_eq(&keys, &ring.keys))
            })
            .map(|cached| Arc::clone(&cached.metadata))
    }

    fn store_metadata(&self, ring: &CredentialKeyRing, metadata: Arc<SlotMetadata>) {
        let mut guard = self.metadata.write().expect("OAuth slot metadata");
        *guard = Some(CachedSlotMetadata {
            ring_keys: Arc::downgrade(&ring.keys),
            metadata,
        });
    }
}

pub(super) struct Slots {
    registrations: BTreeMap<String, String>,
    encrypted: BTreeMap<(String, String), Arc<SlotEntry>>,
    #[cfg(test)]
    decrypts: AtomicU64,
}

pub(super) const REGISTRATIONS_SQL: &str =
    "SELECT registration_id,fingerprint FROM main.oauth_registrations";

pub(super) fn slots_sql() -> String {
    format!(
        "SELECT {} FROM main.oauth_slots s
          WHERE EXISTS(SELECT FROM main.principals p
             WHERE p.principal_id=s.owner_principal_id AND p.kind='user' AND p.status='active')
            AND EXISTS(SELECT FROM main.oauth_registrations r
             WHERE r.registration_id=s.registration_id)",
        stored::COLUMNS
    )
}

#[derive(Default)]
pub(super) struct Builder {
    registrations: BTreeMap<String, String>,
    encrypted: BTreeMap<(String, String), Arc<SlotEntry>>,
}

impl Builder {
    pub(super) fn push_registration(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        if self
            .registrations
            .insert(row.get(0)?, row.get(1)?)
            .is_some()
        {
            return Err(ManagedStoreError::StorageFailure);
        }
        Ok(())
    }

    pub(super) fn push_slot(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let slot = stored::from_row(&Record(row))?;
        let key = (slot.owner.clone(), slot.registration.clone());
        if self
            .encrypted
            .insert(key, Arc::new(SlotEntry::new(slot)))
            .is_some()
        {
            return Err(ManagedStoreError::StorageFailure);
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Slots {
        Slots {
            registrations: self.registrations,
            encrypted: self.encrypted,
            #[cfg(test)]
            decrypts: AtomicU64::new(0),
        }
    }
}

type SelectedOAuthEntry = (u64, Arc<super::Records>, Result<Arc<SlotEntry>, OAuthError>);
pub(crate) type SnapshotOAuthMetadata =
    Result<(Arc<SlotMetadata>, chrono::DateTime<chrono::Utc>), OAuthError>;

impl ManagedStore {
    #[cfg(test)]
    pub(crate) fn snapshot_oauth_decrypt_count(&self) -> u64 {
        self.with_request_view(|view| view.oauth.decrypts.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    fn select_oauth_entry(
        &self,
        owner: &str,
        registration: &str,
        fingerprint: &str,
        key: &(String, String),
    ) -> Option<SelectedOAuthEntry> {
        let metrics = &self.binding.requests.metrics;
        self.with_request_view(|view| {
            if view.dirty_oauth.contains(key) {
                metrics.fallback_dirty_oauth();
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
                    .get(key)
                    .cloned()
                    .ok_or(OAuthError::ReconnectRequired)
            };
            Some((view.generation, view.records.clone(), selected))
        })?
    }

    fn finish_oauth_fence(
        &self,
        generation: u64,
        owner: &str,
        key: &(String, String),
    ) -> Option<chrono::DateTime<chrono::Utc>> {
        let metrics = &self.binding.requests.metrics;
        let observed_at = self.with_request_view(|view| {
            if view.generation != generation {
                metrics.fallback_view_changed();
                return None;
            }
            if view.dirty_oauth.contains(key) {
                metrics.fallback_dirty_oauth();
                return None;
            }
            Some(view.now())
        })??;
        if !self.snapshot_agent_matches(owner) {
            return None;
        }
        metrics.oauth_hit();
        Some(observed_at)
    }

    /// Preserve the live read's registration and user predicates. A missing
    /// slot means disconnected only inside this complete, clean projection.
    /// All administrative, consent and mutation paths keep their live reads.
    /// Decrypts once to obtain the caller's bearer token and caches non-secret
    /// dispatch metadata for subsequent validation/dispatch checks on this view.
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
        let (generation, records, selected) =
            self.select_oauth_entry(owner, registration, fingerprint, &key)?;
        // Never hold the shared publication lock during AES or JSON parsing.
        let opened = selected.and_then(|entry| {
            #[cfg(test)]
            records.oauth.decrypts.fetch_add(1, Ordering::Relaxed);
            #[cfg(not(test))]
            let _ = &records;
            let slot = stored::decrypt(ring, &entry.row).map_err(OAuthError::from)?;
            if entry.cached_metadata(ring).is_none() {
                entry.store_metadata(ring, Arc::new(SlotMetadata::from_slot(&slot)));
            }
            Ok(slot)
        });
        let observed_at = self.finish_oauth_fence(generation, owner, &key)?;
        Some(opened.map(|slot| (slot, observed_at)))
    }

    /// Non-secret validation and dispatch metadata for an OAuth slot. Reuses
    /// cached metadata bound to the caller's key ring on this immutable view
    /// without decrypting ciphertext or parsing JSON on warm checks.
    pub(crate) fn snapshot_oauth_metadata(
        &self,
        ring: &CredentialKeyRing,
        owner: &str,
        registration: &str,
        fingerprint: &str,
    ) -> Option<SnapshotOAuthMetadata> {
        if !self.snapshot_agent_matches(owner) {
            return None;
        }
        let key = (owner.to_owned(), registration.to_owned());
        let (generation, records, selected) =
            self.select_oauth_entry(owner, registration, fingerprint, &key)?;
        // Never hold the shared publication lock while inspecting metadata or decrypting.
        let opened = selected.and_then(|entry| {
            if let Some(cached) = entry.cached_metadata(ring) {
                return Ok(cached);
            }
            #[cfg(test)]
            records.oauth.decrypts.fetch_add(1, Ordering::Relaxed);
            #[cfg(not(test))]
            let _ = &records;
            let slot = stored::decrypt(ring, &entry.row).map_err(OAuthError::from)?;
            let meta = Arc::new(SlotMetadata::from_slot(&slot));
            entry.store_metadata(ring, Arc::clone(&meta));
            Ok(meta)
        });
        let observed_at = self.finish_oauth_fence(generation, owner, &key)?;
        Some(opened.map(|meta| (meta, observed_at)))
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
        match change {
            Change::All => {
                let mut versions = self.0.lock().expect("OAuth versions");
                let now = crate::oauth::now();
                versions.retain(|_, current| {
                    if !Self::retain(current, now) {
                        return false;
                    }
                    current.changing();
                    true
                });
            }
            Change::Principal(user) => {
                let mut versions = self.0.lock().expect("OAuth versions");
                let now = crate::oauth::now();
                let start = (user.clone(), String::new(), String::new());
                let mut expired = Vec::new();
                for (key, current) in versions.range_mut((Bound::Included(start), Bound::Unbounded))
                {
                    if key.0 != *user {
                        break;
                    }
                    if !Self::retain(current, now) {
                        expired.push(key.clone());
                    } else {
                        current.changing();
                    }
                }
                for key in expired {
                    versions.remove(&key);
                }
            }
            Change::OAuth(user, id) => {
                let mut versions = self.0.lock().expect("OAuth versions");
                let now = crate::oauth::now();
                let start = (user.clone(), id.clone(), String::new());
                let mut expired = Vec::new();
                for (key, current) in versions.range_mut((Bound::Included(start), Bound::Unbounded))
                {
                    if key.0 != *user || key.1 != *id {
                        break;
                    }
                    if !Self::retain(current, now) {
                        expired.push(key.clone());
                    } else {
                        current.changing();
                    }
                }
                for key in expired {
                    versions.remove(&key);
                }
            }
            _ => {}
        }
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

    #[test]
    fn narrow_range_scan_invalidates_only_matching_owner_or_registration() {
        let registry = AccessRegistry::default();
        let alice_a = registry
            .capture(("alice".into(), "reg-a".into(), "v1".into()))
            .unwrap();
        let alice_b = registry
            .capture(("alice".into(), "reg-b".into(), "v1".into()))
            .unwrap();
        let bob_a = registry
            .capture(("bob".into(), "reg-a".into(), "v1".into()))
            .unwrap();

        let (aa0, ab0, ba0) = (
            alice_a.revision_for_test(),
            alice_b.revision_for_test(),
            bob_a.revision_for_test(),
        );
        registry.changing(&super::super::Change::OAuth("alice".into(), "reg-a".into()));
        assert_ne!(alice_a.revision_for_test(), aa0);
        assert_eq!(alice_b.revision_for_test(), ab0);
        assert_eq!(bob_a.revision_for_test(), ba0);

        let (aa1, ab1, ba1) = (
            alice_a.revision_for_test(),
            alice_b.revision_for_test(),
            bob_a.revision_for_test(),
        );
        registry.changing(&super::super::Change::Principal("alice".into()));
        assert_ne!(alice_a.revision_for_test(), aa1);
        assert_ne!(alice_b.revision_for_test(), ab1);
        assert_eq!(bob_a.revision_for_test(), ba1);
    }
}
