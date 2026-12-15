//! Bounded, all-or-nothing projection from one primary snapshot.
use super::*;

type StoreResult<T> = Result<T, ManagedStoreError>;
pub(super) type Key = (String, String, String);

#[derive(Default)]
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
        if self.rows > 250_000 || self.bytes > 128 * 1024 * 1024 || bytes > 2 * 1024 * 1024 {
            return Err(ManagedStoreError::Unavailable(
                "request snapshot size limit".into(),
            ));
        }
        Ok(())
    }
}

pub(in crate::managed_store) struct Records {
    pub(super) deployment: Arc<LocalDeployment>,
    pub(super) revision: Revision,
    pub(super) origin: DateTime<Utc>,
    pub(super) age: Elapsed,
    pub(super) refresh_at: Span,
    pub(super) identities: identity::Identities,
    pub(super) oauth: oauth::Slots,
    pub(super) imports: imports::Imports,
    pub(in crate::managed_store) resources: resource_attributes::Projection,
    pub(super) credentials: BTreeMap<Key, Arc<EncryptedCredentialRow>>,
    pub(super) limits: BTreeMap<(String, String), PrincipalServiceLimitRecord>,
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
    ) -> StoreResult<Arc<Self>> {
        let age = Elapsed::now();
        let origin = Utc::now();
        let tx = driver.begin(Class::Preload).await?;
        let result = Self::read(&tx, deployment, origin, age).await;
        // Read-only. Do not expose a partial stream even when a later row
        // or the server's completion message fails.
        let closed = tx.rollback().await;
        let complete = result?;
        closed?;
        Ok(Arc::new(complete))
    }

    async fn read(
        tx: &Transaction,
        deployment: Arc<LocalDeployment>,
        origin: DateTime<Utc>,
        age: Elapsed,
    ) -> StoreResult<Self> {
        schema::admit(tx).await.map_err(storage::map_schema)?;
        let approved = DeploymentApproval::read(tx)
            .await
            .map_err(crate::postgresql::ownership::OwnershipError::from)?;
        if approved.pending || !approved.admits(&deployment) {
            return Err(ManagedStoreError::StaleOwner);
        }
        let revision = Revision::read(tx).await?;
        let mut budget = Budget::default();
        let identities = identity::load(tx, &mut budget).await?;
        let oauth = oauth::Slots::load(tx, &mut budget).await?;
        let imports = imports::Imports::load(tx, &mut budget).await?;
        let resources = resource_attributes::Projection::load(tx, &mut budget).await?;
        let mut credentials = BTreeMap::new();
        let selected = format!("{CREDENTIALS} AND {}", identity::ACTIVE);
        tx.stream::<ManagedStoreError>(&selected, |value| {
            budget.charge(&value)?;
            let row = encrypted_credential_from_row(&Record(value))?;
            if identities.is_active(&row.owner_principal_id) {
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
        })
        .await?;
        let mut limits = BTreeMap::new();
        let overrides = format!(
            "SELECT l.principal_id,l.service,l.requests,l.window_seconds,l.created_at,l.created_by,
                    l.updated_at,l.updated_by FROM main.principal_service_limits l
             JOIN main.principals p ON p.principal_id=l.principal_id WHERE {}",
            identity::ACTIVE
        );
        tx.stream::<ManagedStoreError>(&overrides, |value| {
            budget.charge(&value)?;
            let record = principal_service_limits::record_from_row(&Record(value))?;
            if identities.is_active(&record.principal_id) {
                record.limit()?;
                let key = (record.principal_id.clone(), record.service.clone());
                if limits.insert(key, record).is_some() {
                    return Err(ManagedStoreError::StorageFailure);
                }
            }
            Ok(())
        })
        .await?;
        let refresh_at = Span::from_secs(240 + rand::random::<u64>() % 31);
        Ok(Self {
            deployment,
            revision,
            origin,
            age,
            refresh_at,
            identities,
            oauth,
            imports,
            resources,
            credentials,
            limits,
            budget,
        })
    }
}

pub(super) async fn poll(driver: &Driver) -> StoreResult<Revision> {
    let tx = driver.begin(Class::Preload).await?;
    let revision = Revision::read(&tx).await;
    tx.rollback().await?;
    Ok(revision?)
}

#[cfg(test)]
mod tests {
    use super::Budget;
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
}
