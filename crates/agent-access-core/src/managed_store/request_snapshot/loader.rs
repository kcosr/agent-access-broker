//! Bounded, all-or-nothing projection from one primary snapshot, with optional
//! domain-scoped incremental reuse across verified owner reloads.
use super::*;
use crate::postgresql::schema::DomainRevisions;
use std::fmt;

type StoreResult<T> = Result<T, ManagedStoreError>;
pub(super) type Key = (String, String, String);

const MAX_ROWS: usize = 250_000;
const MAX_BYTES: usize = 128 * 1024 * 1024;
const MAX_ROW_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::managed_store) struct Budget {
    pub(super) bytes: usize,
    pub(super) rows: usize,
}

impl Budget {
    pub(in crate::managed_store) fn charge(
        &mut self,
        row: &tokio_postgres::Row,
    ) -> StoreResult<()> {
        self.add(row.raw_size_bytes())
    }

    fn add(&mut self, bytes: usize) -> StoreResult<()> {
        // Wire bytes, not an estimate of total heap. Charge each input
        // row including retained index keys and bound record count too.
        self.rows += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        if self.rows > MAX_ROWS || self.bytes > MAX_BYTES || bytes > MAX_ROW_BYTES {
            return Err(ManagedStoreError::Unavailable(
                "request snapshot size limit".into(),
            ));
        }
        Ok(())
    }

    fn merge(&mut self, other: Self) -> StoreResult<()> {
        self.rows = self.rows.saturating_add(other.rows);
        self.bytes = self.bytes.saturating_add(other.bytes);
        if self.rows > MAX_ROWS || self.bytes > MAX_BYTES {
            return Err(ManagedStoreError::Unavailable(
                "request snapshot size limit".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct DomainMask(u8);

impl DomainMask {
    pub(super) const NONE: Self = Self(0);
    pub(super) const IDENTITIES: Self = Self(1 << 0);
    pub(super) const ATTESTED: Self = Self(1 << 1);
    pub(super) const OAUTH: Self = Self(1 << 2);
    pub(super) const IMPORTS: Self = Self(1 << 3);
    pub(super) const RESOURCES: Self = Self(1 << 4);
    pub(super) const CREDENTIALS: Self = Self(1 << 5);
    pub(super) const LIMITS: Self = Self(1 << 6);
    pub(super) const ALL: Self = Self(0b0111_1111);

    fn contains(self, bit: Self) -> bool {
        (self.0 & bit.0) == bit.0
    }

    fn insert(&mut self, bit: Self) {
        self.0 |= bit.0;
    }

    fn diff(base: DomainRevisions, current: DomainRevisions) -> Self {
        let mut mask = Self::NONE;
        if current.identities != base.identities {
            mask.insert(Self::IDENTITIES);
        }
        if current.attested != base.attested {
            mask.insert(Self::ATTESTED);
        }
        if current.oauth != base.oauth {
            mask.insert(Self::OAUTH);
        }
        if current.imports != base.imports {
            mask.insert(Self::IMPORTS);
        }
        if current.resources != base.resources {
            mask.insert(Self::RESOURCES);
        }
        if current.credentials != base.credentials {
            mask.insert(Self::CREDENTIALS);
        }
        if current.limits != base.limits {
            mask.insert(Self::LIMITS);
        }
        mask
    }
}

impl fmt::Display for DomainMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == Self::ALL {
            return f.write_str("all");
        }
        if *self == Self::NONE {
            return f.write_str("none");
        }
        let mut first = true;
        for (bit, name) in [
            (Self::IDENTITIES, "identities"),
            (Self::ATTESTED, "attested"),
            (Self::OAUTH, "oauth"),
            (Self::IMPORTS, "imports"),
            (Self::RESOURCES, "resources"),
            (Self::CREDENTIALS, "credentials"),
            (Self::LIMITS, "limits"),
        ] {
            if self.contains(bit) {
                if !first {
                    f.write_str(",")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct DomainBudgets {
    identities: Budget,
    attested: Budget,
    oauth: Budget,
    imports: Budget,
    resources: Budget,
    credentials: Budget,
    limits: Budget,
}

impl DomainBudgets {
    fn reused_total(&self, reload: DomainMask) -> StoreResult<Budget> {
        let mut total = Budget::default();
        for (bit, budget) in [
            (DomainMask::IDENTITIES, self.identities),
            (DomainMask::ATTESTED, self.attested),
            (DomainMask::OAUTH, self.oauth),
            (DomainMask::IMPORTS, self.imports),
            (DomainMask::RESOURCES, self.resources),
            (DomainMask::CREDENTIALS, self.credentials),
            (DomainMask::LIMITS, self.limits),
        ] {
            if !reload.contains(bit) {
                total.merge(budget)?;
            }
        }
        Ok(total)
    }

    fn slot_mut(&mut self, domain: DomainMask) -> &mut Budget {
        match domain {
            DomainMask::IDENTITIES => &mut self.identities,
            DomainMask::ATTESTED => &mut self.attested,
            DomainMask::OAUTH => &mut self.oauth,
            DomainMask::IMPORTS => &mut self.imports,
            DomainMask::RESOURCES => &mut self.resources,
            DomainMask::CREDENTIALS => &mut self.credentials,
            DomainMask::LIMITS => &mut self.limits,
            _ => unreachable!("single domain budget slot"),
        }
    }
}

#[derive(Clone, Copy)]
enum Wave1Target {
    Principal,
    Membership,
    Token,
    Gate,
    IdentityToken,
    UsernameBinding,
    ApplicationKey,
    OAuthRegistration,
    OAuthSlot,
    Import,
    Resource,
    ResourceAttribute,
    Credential,
    Limit,
}

impl Wave1Target {
    fn domain(self) -> DomainMask {
        match self {
            Self::Principal | Self::Membership | Self::Token => DomainMask::IDENTITIES,
            Self::Gate | Self::IdentityToken | Self::UsernameBinding | Self::ApplicationKey => {
                DomainMask::ATTESTED
            }
            Self::OAuthRegistration | Self::OAuthSlot => DomainMask::OAUTH,
            Self::Import => DomainMask::IMPORTS,
            Self::Resource | Self::ResourceAttribute => DomainMask::RESOURCES,
            Self::Credential => DomainMask::CREDENTIALS,
            Self::Limit => DomainMask::LIMITS,
        }
    }
}

pub(super) struct Header {
    pub(super) revision: Revision,
    pub(super) policy_versions: schema::PolicyVersions,
    pub(super) started: Elapsed,
    pub(super) pool_epoch: u64,
}

pub(in crate::managed_store) struct Records {
    pub(super) deployment: Arc<LocalDeployment>,
    pub(super) revision: Revision,
    pub(super) domains: DomainRevisions,
    pub(super) catalog_verified: bool,
    pub(super) incremental: bool,
    pub(super) reloaded_domains: DomainMask,
    pub(super) pool_epoch: u64,
    pub(super) origin: DateTime<Utc>,
    /// Age and deadlines of the original complete read, including reused data.
    pub(super) age: Elapsed,
    pub(super) refresh_at: Span,
    pub(super) max_age: Span,
    /// Start of this read. Verifying the schema cannot extend the data lifetime.
    pub(super) loaded_at: Elapsed,
    pub(super) catalog_refresh_at: Span,
    pub(super) load_duration: Span,
    pub(super) identities: Arc<identity::Identities>,
    pub(super) attested: Arc<attested::AttestedIdentities>,
    pub(super) oauth: Arc<oauth::Slots>,
    pub(super) imports: Arc<imports::Imports>,
    pub(in crate::managed_store) resources: Arc<resource_attributes::Projection>,
    pub(super) credentials: Arc<BTreeMap<Key, Arc<EncryptedCredentialRow>>>,
    pub(super) limits: Arc<BTreeMap<(String, String), PrincipalServiceLimitRecord>>,
    pub(super) domain_budgets: DomainBudgets,
    pub(super) budget: Budget,
}

const CREDENTIALS: &str =
    "SELECT c.credential_id,c.owner_principal_id,c.owner_kind,c.service,c.name,
            c.profile,c.credential_kind,c.metadata_json,c.secret_backend,c.secret_ref,
            c.material_version,c.status,m.secret_ciphertext,m.secret_nonce,m.key_id
       FROM main.credentials c
       JOIN main.principals p ON p.principal_id=c.owner_principal_id
       JOIN main.credential_secret_material m
         ON m.secret_ref=c.secret_ref AND m.credential_id=c.credential_id
      WHERE c.owner_kind='user' AND c.status='active'";

impl Records {
    pub(super) async fn load(
        driver: &Driver,
        deployment: Arc<LocalDeployment>,
        full_catalog: bool,
        base: Option<Arc<Self>>,
        on_header: impl FnOnce(Header) -> bool,
    ) -> StoreResult<Arc<Self>> {
        let started = Elapsed::now();
        let origin = Utc::now();
        let pool_epoch = driver.pool_epoch();
        let tx = driver.begin(Class::Preload).await?;
        let result = Self::read(
            &tx,
            driver,
            deployment,
            full_catalog,
            base,
            pool_epoch,
            origin,
            started,
            on_header,
        )
        .await;
        // Read-only. Do not expose a partial stream even when a later row
        // or the server's completion message fails.
        let closed = tx.rollback().await;
        let mut complete = result?;
        closed?;
        complete.load_duration = started.elapsed();
        Ok(Arc::new(complete))
    }

    #[allow(clippy::too_many_arguments)]
    async fn read(
        tx: &Transaction,
        driver: &Driver,
        deployment: Arc<LocalDeployment>,
        full_catalog: bool,
        base: Option<Arc<Self>>,
        pool_epoch: u64,
        origin: DateTime<Utc>,
        started: Elapsed,
        on_header: impl FnOnce(Header) -> bool,
    ) -> StoreResult<Self> {
        let (approved, number, tag, domains, policy_versions) =
            schema::admit_snapshot_header(tx, full_catalog)
                .await
                .map_err(storage::map_schema)?;
        if approved.pending || !approved.admits(&deployment) {
            return Err(ManagedStoreError::StaleOwner);
        }
        let revision = Revision {
            number,
            tag,
            imports: domains.imports,
            resources: domains.resources,
            oauth: domains.oauth,
        };
        let allow_incremental = on_header(Header {
            revision,
            policy_versions,
            started,
            pool_epoch,
        });

        let reusable = base.filter(|prev| {
            allow_incremental
                && prev.pool_epoch == pool_epoch
                && prev.deployment == deployment
                && prev.age.elapsed() < prev.refresh_at
                && revision.number >= prev.revision.number
                && (revision.number > prev.revision.number || revision.tag == prev.revision.tag)
                && domains.is_monotonic_from(prev.domains)
                && (revision == prev.revision || domains != prev.domains)
        });
        let (reloaded_domains, incremental) = match reusable.as_ref() {
            Some(prev) => {
                let diff = DomainMask::diff(prev.domains, domains);
                (diff, diff != DomainMask::ALL)
            }
            None => (DomainMask::ALL, false),
        };
        let reuse_base = incremental.then_some(reusable).flatten();

        let reload_identities = reloaded_domains.contains(DomainMask::IDENTITIES);
        let reload_attested = reloaded_domains.contains(DomainMask::ATTESTED);
        let reload_oauth = reloaded_domains.contains(DomainMask::OAUTH);
        let reload_imports = reloaded_domains.contains(DomainMask::IMPORTS);
        let reload_resources = reloaded_domains.contains(DomainMask::RESOURCES);
        let reload_credentials = reloaded_domains.contains(DomainMask::CREDENTIALS);
        let reload_limits = reloaded_domains.contains(DomainMask::LIMITS);

        let mut domain_budgets = reuse_base
            .as_ref()
            .map(|prev| prev.domain_budgets)
            .unwrap_or_default();
        for bit in [
            DomainMask::IDENTITIES,
            DomainMask::ATTESTED,
            DomainMask::OAUTH,
            DomainMask::IMPORTS,
            DomainMask::RESOURCES,
            DomainMask::CREDENTIALS,
            DomainMask::LIMITS,
        ] {
            if reloaded_domains.contains(bit) {
                *domain_budgets.slot_mut(bit) = Budget::default();
            }
        }
        let mut budget = domain_budgets.reused_total(reloaded_domains)?;
        let as_of = Utc::now();

        let principals_sql = reload_identities.then(identity::principals_sql);
        let memberships_sql = reload_identities.then(identity::memberships_sql);
        let tokens_sql = reload_identities.then(identity::tokens_sql);
        let gates_sql = reload_attested.then(attested::gates_sql);
        let username_bindings_sql = reload_attested.then(attested::username_bindings_sql);
        let application_keys_sql = reload_attested.then(attested::application_keys_sql);
        let oauth_slots_sql = reload_oauth.then(oauth::slots_sql);
        let resources_sql =
            reload_resources.then(resource_attributes::ProjectionBuilder::resources_sql);
        let credentials_sql =
            reload_credentials.then(|| format!("{CREDENTIALS} AND {}", identity::ACTIVE));
        let limits_sql = reload_limits.then(|| {
            format!(
                "SELECT l.principal_id,l.service,l.requests,l.window_seconds,l.created_at,l.created_by,
                        l.updated_at,l.updated_by FROM main.principal_service_limits l
                 JOIN main.principals p ON p.principal_id=l.principal_id WHERE {}",
                identity::ACTIVE
            )
        });

        let mut wave1_sql: Vec<&str> = Vec::with_capacity(14);
        let mut wave1_targets: Vec<Wave1Target> = Vec::with_capacity(14);
        if reload_identities {
            wave1_sql.push(principals_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::Principal);
            wave1_sql.push(memberships_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::Membership);
            wave1_sql.push(tokens_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::Token);
        }
        if reload_attested {
            wave1_sql.push(gates_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::Gate);
            wave1_sql.push(attested::IDENTITY_TOKENS_SQL);
            wave1_targets.push(Wave1Target::IdentityToken);
            wave1_sql.push(username_bindings_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::UsernameBinding);
            wave1_sql.push(application_keys_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::ApplicationKey);
        }
        if reload_oauth {
            wave1_sql.push(oauth::REGISTRATIONS_SQL);
            wave1_targets.push(Wave1Target::OAuthRegistration);
            wave1_sql.push(oauth_slots_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::OAuthSlot);
        }
        if reload_imports {
            wave1_sql.push(imports::SQL);
            wave1_targets.push(Wave1Target::Import);
        }
        if reload_resources {
            wave1_sql.push(resources_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::Resource);
            wave1_sql.push(resource_attributes::ProjectionBuilder::attributes_sql());
            wave1_targets.push(Wave1Target::ResourceAttribute);
        }
        if reload_credentials {
            wave1_sql.push(credentials_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::Credential);
        }
        if reload_limits {
            wave1_sql.push(limits_sql.as_deref().unwrap());
            wave1_targets.push(Wave1Target::Limit);
        }

        let mut identities = identity::Builder::default();
        let mut attested = attested::Builder::default();
        let mut oauth = oauth::Builder::default();
        let mut imports = imports::Builder::default();
        let mut resources = resource_attributes::ProjectionBuilder::default();
        let mut credentials = BTreeMap::new();
        let mut limits = BTreeMap::new();

        // Wave 1: pipeline only the projections whose domain counter changed
        // (all 14 on a full load) in canonical order so dependent queries
        // observe complete parent maps without extra round trips.
        if !wave1_sql.is_empty() {
            let prev_identities = reuse_base.as_ref().map(|prev| &prev.identities);
            tx.stream_batch::<ManagedStoreError>(&wave1_sql, |query_index, value| {
                let target = wave1_targets[query_index];
                let prev_rows = budget.rows;
                let prev_bytes = budget.bytes;
                let res = match target {
                    Wave1Target::Principal => identities.push_principal(value, &mut budget),
                    Wave1Target::Membership => identities.push_membership(value, &mut budget),
                    Wave1Target::Token => identities.push_token(value, as_of, &mut budget),
                    Wave1Target::Gate => attested.push_gate(value, &mut budget),
                    Wave1Target::IdentityToken => attested.push_identity_token(value, &mut budget),
                    Wave1Target::UsernameBinding => {
                        attested.push_username_binding(value, &mut budget)
                    }
                    Wave1Target::ApplicationKey => {
                        attested.push_application_key(value, as_of, &mut budget)
                    }
                    Wave1Target::OAuthRegistration => oauth.push_registration(value, &mut budget),
                    Wave1Target::OAuthSlot => oauth.push_slot(value, &mut budget),
                    Wave1Target::Import => imports.push(value, &mut budget),
                    Wave1Target::Resource => resources.push_resource(value, &mut budget),
                    Wave1Target::ResourceAttribute => resources.push_attribute(value, &mut budget),
                    Wave1Target::Credential => {
                        budget.charge(&value)?;
                        let row = encrypted_credential_from_row(&Record(value))?;
                        let active = if reload_identities {
                            identities.is_active(&row.owner_principal_id)
                        } else {
                            prev_identities.is_some_and(|id| id.is_active(&row.owner_principal_id))
                        };
                        if active {
                            let key = (
                                row.owner_principal_id.clone(),
                                row.service.clone(),
                                row.name.clone(),
                            );
                            if credentials.insert(key, Arc::new(row)).is_some() {
                                return Err(ManagedStoreError::StorageFailure);
                            }
                        }
                        Ok(())
                    }
                    Wave1Target::Limit => {
                        budget.charge(&value)?;
                        let record = principal_service_limits::record_from_row(&Record(value))?;
                        let active = if reload_identities {
                            identities.is_active(&record.principal_id)
                        } else {
                            prev_identities.is_some_and(|id| id.is_active(&record.principal_id))
                        };
                        if active {
                            record.limit()?;
                            let key = (record.principal_id.clone(), record.service.clone());
                            if limits.insert(key, record).is_some() {
                                return Err(ManagedStoreError::StorageFailure);
                            }
                        }
                        Ok(())
                    }
                };
                res?;
                let slot = domain_budgets.slot_mut(target.domain());
                slot.rows += budget.rows - prev_rows;
                slot.bytes += budget.bytes - prev_bytes;
                Ok(())
            })
            .await?;
        }

        // Wave 2: only when attested reloaded and active Broker-tools
        // application keys exist, pipeline their supporting tables in one burst.
        if reload_attested && attested.has_application_keys() {
            let account_usernames_sql = attested::account_usernames_sql();
            let principal_key_types_sql = attested::principal_access_key_types_sql();
            let wave2 = [
                account_usernames_sql.as_str(),
                principal_key_types_sql.as_str(),
                attested::GROUP_ACCESS_KEY_TYPES_SQL,
            ];
            tx.stream_batch::<ManagedStoreError>(&wave2, |query_index, value| {
                let prev_rows = budget.rows;
                let prev_bytes = budget.bytes;
                let res = match query_index {
                    0 => attested.push_account_username(value, &mut budget),
                    1 => attested.push_principal_access_key_type(value, &mut budget),
                    2 => attested.push_group_access_key_type(value, &mut budget),
                    _ => unreachable!("unexpected snapshot wave2 query index"),
                };
                res?;
                let slot = domain_budgets.slot_mut(DomainMask::ATTESTED);
                slot.rows += budget.rows - prev_rows;
                slot.bytes += budget.bytes - prev_bytes;
                Ok(())
            })
            .await?;
        }

        let identities = if reload_identities {
            Arc::new(identities.finish())
        } else {
            Arc::clone(&reuse_base.as_ref().unwrap().identities)
        };
        let attested = if reload_attested {
            Arc::new(attested.finish()?)
        } else {
            Arc::clone(&reuse_base.as_ref().unwrap().attested)
        };
        let oauth = if reload_oauth {
            Arc::new(oauth.finish())
        } else {
            Arc::clone(&reuse_base.as_ref().unwrap().oauth)
        };
        let imports = if reload_imports {
            Arc::new(imports.finish())
        } else {
            Arc::clone(&reuse_base.as_ref().unwrap().imports)
        };
        let resources = if reload_resources {
            Arc::new(resources.finish())
        } else {
            Arc::clone(&reuse_base.as_ref().unwrap().resources)
        };
        let credentials = if reload_credentials {
            Arc::new(credentials)
        } else {
            Arc::clone(&reuse_base.as_ref().unwrap().credentials)
        };
        let limits = if reload_limits {
            Arc::new(limits)
        } else {
            Arc::clone(&reuse_base.as_ref().unwrap().limits)
        };

        // Share a draw so a default full read and schema check stay aligned.
        // A schema-only check starts a fresh verification window independently.
        let stagger = rand::random::<u64>();
        let (origin, age, refresh_at, max_age) = match reuse_base.as_ref() {
            Some(prev) => (prev.origin, prev.age, prev.refresh_at, prev.max_age),
            None => {
                let interval = driver.request_snapshot_refresh_interval();
                let max_age = driver.request_snapshot_max_age();
                let jitter = stagger % (refresh_jitter(interval, max_age) + 1);
                (origin, started, interval + Span::from_secs(jitter), max_age)
            }
        };
        Ok(Self {
            deployment,
            revision,
            domains,
            catalog_verified: full_catalog,
            incremental,
            reloaded_domains,
            pool_epoch,
            origin,
            age,
            loaded_at: started,
            catalog_refresh_at: Span::from_secs(240 + stagger % 31),
            load_duration: started.elapsed(),
            refresh_at,
            max_age,
            identities,
            attested,
            oauth,
            imports,
            resources,
            credentials,
            limits,
            domain_budgets,
            budget,
        })
    }
}

pub(super) async fn poll(driver: &Driver) -> StoreResult<Revision> {
    let row = driver.poll_request_snapshot_revision().await?;
    Ok(Revision::decode(&row)?)
}

#[cfg(test)]
mod tests {
    use super::{Budget, DomainMask};
    use crate::postgresql::schema::DomainRevisions;

    #[test]
    fn hard_bounds_cover_large_rows_many_rows_and_total_bytes() {
        let mut budget = Budget::default();
        for _ in 0..128 {
            budget.add(1 << 20).unwrap();
        }
        assert!(budget.add(1).is_err());
        // The largest valid OAuth ciphertext alone can occupy one MiB.
        assert!(Budget::default().add((1 << 20) + 1024).is_ok());
        assert!(Budget::default().add((2 << 20) + 1).is_err());
        let mut many = Budget {
            rows: 249_999,
            bytes: 0,
        };
        many.add(1).unwrap();
        assert!(many.add(1).is_err());
    }

    #[test]
    fn domain_mask_diff_and_display_cover_single_multi_none_and_all() {
        let base = DomainRevisions::default();
        assert_eq!(DomainMask::diff(base, base), DomainMask::NONE);
        assert_eq!(DomainMask::NONE.to_string(), "none");
        assert_eq!(DomainMask::ALL.to_string(), "all");

        let only_id = DomainRevisions {
            identities: 1,
            ..base
        };
        assert_eq!(DomainMask::diff(base, only_id).to_string(), "identities");

        let two = DomainRevisions {
            oauth: 2,
            limits: 1,
            ..base
        };
        assert_eq!(DomainMask::diff(base, two).to_string(), "oauth,limits");
        assert!(two.is_monotonic_from(base));
        assert!(!base.is_monotonic_from(two));
    }
}
