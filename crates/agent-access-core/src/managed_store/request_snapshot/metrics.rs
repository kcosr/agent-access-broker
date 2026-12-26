//! Non-secret counters for request-snapshot hits, fallback reasons, rebuild
//! progress and live identity-source mix (scoped per ownership term).
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DiscardReason {
    EpochChanged,
    PendingCommit,
    PreparingMaterial,
    NotCommittable,
    DeploymentChanged,
    Expired,
    CatalogStale,
    StaleRevision,
}

impl DiscardReason {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::EpochChanged => "epoch_changed",
            Self::PendingCommit => "pending_commit",
            Self::PreparingMaterial => "preparing_material",
            Self::NotCommittable => "not_committable",
            Self::DeploymentChanged => "deployment_changed",
            Self::Expired => "expired",
            Self::CatalogStale => "catalog_stale",
            Self::StaleRevision => "stale_revision",
        }
    }
}

#[derive(Default)]
pub(super) struct Metrics {
    identity_hits: AtomicU64,
    identity_recheck_hits: AtomicU64,
    credential_hits: AtomicU64,
    oauth_hits: AtomicU64,
    limit_hits: AtomicU64,
    import_hits: AtomicU64,
    resource_hits: AtomicU64,

    fallback_no_view: AtomicU64,
    fallback_unknown_hash: AtomicU64,
    fallback_dirty_token: AtomicU64,
    fallback_dirty_principal: AtomicU64,
    fallback_dirty_oauth: AtomicU64,
    fallback_dirty_material: AtomicU64,
    fallback_dirty_limit: AtomicU64,
    fallback_view_changed: AtomicU64,
    fallback_not_eligible: AtomicU64,
    fallback_missing_resource: AtomicU64,

    live_token_lookups: AtomicU64,
    live_browser_session_lookups: AtomicU64,
    live_forwarded_identity_lookups: AtomicU64,
    live_username_lookups: AtomicU64,
    live_identity_revalidations: AtomicU64,
    live_access_key_resolutions: AtomicU64,

    reload_attempts: AtomicU64,
    reload_published: AtomicU64,
    reload_published_carried: AtomicU64,
    reload_fast_header: AtomicU64,
    reload_incremental: AtomicU64,
    reload_adopted: AtomicU64,
    reload_adopt_discarded: AtomicU64,
    reload_discarded_epoch: AtomicU64,
    reload_discarded_other: AtomicU64,
    reload_failed: AtomicU64,
    reload_cancelled: AtomicU64,

    view_evictions_dirty_cap: AtomicU64,
    view_evictions_change_all: AtomicU64,
    dirty_keys_high_water: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SnapshotMetricsSnapshot {
    pub(crate) identity_hits: u64,
    pub(crate) identity_recheck_hits: u64,
    pub(crate) credential_hits: u64,
    pub(crate) oauth_hits: u64,
    pub(crate) limit_hits: u64,
    pub(crate) import_hits: u64,
    pub(crate) resource_hits: u64,

    pub(crate) fallback_no_view: u64,
    pub(crate) fallback_unknown_hash: u64,
    pub(crate) fallback_dirty_token: u64,
    pub(crate) fallback_dirty_principal: u64,
    pub(crate) fallback_dirty_oauth: u64,
    pub(crate) fallback_dirty_material: u64,
    pub(crate) fallback_dirty_limit: u64,
    pub(crate) fallback_view_changed: u64,
    pub(crate) fallback_not_eligible: u64,
    pub(crate) fallback_missing_resource: u64,

    pub(crate) live_token_lookups: u64,
    pub(crate) live_browser_session_lookups: u64,
    pub(crate) live_forwarded_identity_lookups: u64,
    pub(crate) live_username_lookups: u64,
    pub(crate) live_identity_revalidations: u64,
    pub(crate) live_access_key_resolutions: u64,

    pub(crate) reload_attempts: u64,
    pub(crate) reload_published: u64,
    pub(crate) reload_published_carried: u64,
    pub(crate) reload_fast_header: u64,
    pub(crate) reload_incremental: u64,
    pub(crate) reload_adopted: u64,
    pub(crate) reload_adopt_discarded: u64,
    pub(crate) reload_discarded_epoch: u64,
    pub(crate) reload_discarded_other: u64,
    pub(crate) reload_failed: u64,
    pub(crate) reload_cancelled: u64,

    pub(crate) view_evictions_dirty_cap: u64,
    pub(crate) view_evictions_change_all: u64,
    pub(crate) dirty_keys_high_water: u64,
}

impl SnapshotMetricsSnapshot {
    pub(crate) fn dirty_lookups(&self) -> u64 {
        self.fallback_dirty_token
            + self.fallback_dirty_principal
            + self.fallback_dirty_oauth
            + self.fallback_dirty_material
            + self.fallback_dirty_limit
    }
}

impl Metrics {
    pub(super) fn identity_hit(&self) {
        self.identity_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn identity_recheck_hit(&self) {
        self.identity_recheck_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn credential_hit(&self) {
        self.credential_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn oauth_hit(&self) {
        self.oauth_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn limit_hit(&self) {
        self.limit_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn import_hit(&self) {
        self.import_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn resource_hit(&self) {
        self.resource_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_no_view(&self) {
        self.fallback_no_view.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_unknown_hash(&self) {
        self.fallback_unknown_hash.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_dirty_token(&self) {
        self.fallback_dirty_token.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_dirty_principal(&self) {
        self.fallback_dirty_principal
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_dirty_oauth(&self) {
        self.fallback_dirty_oauth.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_dirty_material(&self) {
        self.fallback_dirty_material.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_dirty_limit(&self) {
        self.fallback_dirty_limit.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_view_changed(&self) {
        self.fallback_view_changed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_not_eligible(&self) {
        self.fallback_not_eligible.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn fallback_missing_resource(&self) {
        self.fallback_missing_resource
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn live_token_lookup(&self) {
        self.live_token_lookups.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn live_browser_session_lookup(&self) {
        self.live_browser_session_lookups
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn live_forwarded_identity_lookup(&self) {
        self.live_forwarded_identity_lookups
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn live_username_lookup(&self) {
        self.live_username_lookups.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn live_identity_revalidation(&self) {
        self.live_identity_revalidations
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn live_access_key_resolution(&self) {
        self.live_access_key_resolutions
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reload_attempt(&self) {
        self.reload_attempts.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reload_published(&self) {
        self.reload_published.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reload_published_carried(&self) {
        self.reload_published_carried
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reload_fast_header(&self) {
        self.reload_fast_header.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reload_incremental(&self) {
        self.reload_incremental.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reload_adopted(&self) {
        self.reload_adopted.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reload_adopt_discarded(&self) {
        self.reload_adopt_discarded.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reload_discarded(&self, reason: DiscardReason) {
        match reason {
            DiscardReason::EpochChanged => {
                self.reload_discarded_epoch.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.reload_discarded_other.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn reload_failed(&self) {
        self.reload_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reload_cancelled(&self) {
        self.reload_cancelled.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn view_evicted_dirty_cap(&self) {
        self.view_evictions_dirty_cap
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn view_evicted_change_all(&self) {
        self.view_evictions_change_all
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn observe_dirty_keys(&self, count: usize) {
        self.dirty_keys_high_water
            .fetch_max(count as u64, Ordering::Relaxed);
    }

    pub(super) fn snapshot(&self) -> SnapshotMetricsSnapshot {
        SnapshotMetricsSnapshot {
            identity_hits: self.identity_hits.load(Ordering::Relaxed),
            identity_recheck_hits: self.identity_recheck_hits.load(Ordering::Relaxed),
            credential_hits: self.credential_hits.load(Ordering::Relaxed),
            oauth_hits: self.oauth_hits.load(Ordering::Relaxed),
            limit_hits: self.limit_hits.load(Ordering::Relaxed),
            import_hits: self.import_hits.load(Ordering::Relaxed),
            resource_hits: self.resource_hits.load(Ordering::Relaxed),
            fallback_no_view: self.fallback_no_view.load(Ordering::Relaxed),
            fallback_unknown_hash: self.fallback_unknown_hash.load(Ordering::Relaxed),
            fallback_dirty_token: self.fallback_dirty_token.load(Ordering::Relaxed),
            fallback_dirty_principal: self.fallback_dirty_principal.load(Ordering::Relaxed),
            fallback_dirty_oauth: self.fallback_dirty_oauth.load(Ordering::Relaxed),
            fallback_dirty_material: self.fallback_dirty_material.load(Ordering::Relaxed),
            fallback_dirty_limit: self.fallback_dirty_limit.load(Ordering::Relaxed),
            fallback_view_changed: self.fallback_view_changed.load(Ordering::Relaxed),
            fallback_not_eligible: self.fallback_not_eligible.load(Ordering::Relaxed),
            fallback_missing_resource: self.fallback_missing_resource.load(Ordering::Relaxed),
            live_token_lookups: self.live_token_lookups.load(Ordering::Relaxed),
            live_browser_session_lookups: self.live_browser_session_lookups.load(Ordering::Relaxed),
            live_forwarded_identity_lookups: self
                .live_forwarded_identity_lookups
                .load(Ordering::Relaxed),
            live_username_lookups: self.live_username_lookups.load(Ordering::Relaxed),
            live_identity_revalidations: self.live_identity_revalidations.load(Ordering::Relaxed),
            live_access_key_resolutions: self.live_access_key_resolutions.load(Ordering::Relaxed),
            reload_attempts: self.reload_attempts.load(Ordering::Relaxed),
            reload_published: self.reload_published.load(Ordering::Relaxed),
            reload_published_carried: self.reload_published_carried.load(Ordering::Relaxed),
            reload_fast_header: self.reload_fast_header.load(Ordering::Relaxed),
            reload_incremental: self.reload_incremental.load(Ordering::Relaxed),
            reload_adopted: self.reload_adopted.load(Ordering::Relaxed),
            reload_adopt_discarded: self.reload_adopt_discarded.load(Ordering::Relaxed),
            reload_discarded_epoch: self.reload_discarded_epoch.load(Ordering::Relaxed),
            reload_discarded_other: self.reload_discarded_other.load(Ordering::Relaxed),
            reload_failed: self.reload_failed.load(Ordering::Relaxed),
            reload_cancelled: self.reload_cancelled.load(Ordering::Relaxed),
            view_evictions_dirty_cap: self.view_evictions_dirty_cap.load(Ordering::Relaxed),
            view_evictions_change_all: self.view_evictions_change_all.load(Ordering::Relaxed),
            dirty_keys_high_water: self.dirty_keys_high_water.load(Ordering::Relaxed),
        }
    }
}

#[derive(Default)]
pub(super) struct StandbyMetrics {
    attempts: AtomicU64,
    succeeded: AtomicU64,
    failed: AtomicU64,
    cancelled: AtomicU64,
    poll_failed: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct StandbyMetricsSnapshot {
    pub(super) attempts: u64,
    pub(super) succeeded: u64,
    pub(super) failed: u64,
    pub(super) cancelled: u64,
    pub(super) poll_failed: u64,
}

impl StandbyMetrics {
    pub(super) fn attempt(&self) {
        self.attempts.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn succeeded(&self) {
        self.succeeded.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn cancelled(&self) {
        self.cancelled.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn poll_failed(&self) {
        self.poll_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn snapshot(&self) -> StandbyMetricsSnapshot {
        StandbyMetricsSnapshot {
            attempts: self.attempts.load(Ordering::Relaxed),
            succeeded: self.succeeded.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            poll_failed: self.poll_failed.load(Ordering::Relaxed),
        }
    }
}
