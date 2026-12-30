//! Process limits survive a reconnect or reload. Proofs and unsettled
//! outcomes belong to a single ownership generation.
use super::*;
use std::sync::atomic::AtomicU64;

pub struct StorageScope {
    pub(super) driver: Driver,
    pub(super) password_work: Arc<LocalPasswordWork>,
    binding: Mutex<Weak<Binding>>,
    oauth_returns: crate::oauth::returns::ReturnTasks,
    pub(super) standby: request_snapshot::Standby,
}

pub(super) struct Binding {
    pub(super) term: Arc<Term>,
    pub(super) pending: query::PendingMutation,
    pub(super) policy: policy_confirmation::Confirmation,
    pub(super) requests: Arc<request_snapshot::Cache>,
    pub(super) touches: Arc<request_snapshot::touches::Touches>,
    pub(super) proofs: Arc<Mutex<CredentialMaterialProofs>>,
    pub(super) integrity: AtomicU64,
    // True until the last possible rewrap commit is known to be ordered
    // before the next sweep, including after cancellation or a lost reply.
    pub(super) rewrap: tokio::sync::Mutex<bool>,
}

impl StorageScope {
    pub fn new(driver: Driver) -> Self {
        request_snapshot::warn_timing_margins(&driver);
        Self {
            driver,
            password_work: Arc::new(LocalPasswordWork {
                hashes: Arc::new(tokio::sync::Semaphore::new(LOCAL_PASSWORD_MAX_CONCURRENT)),
                admin_hashes: Arc::new(tokio::sync::Semaphore::new(
                    LOCAL_PASSWORD_MAX_ADMIN_CONCURRENT,
                )),
                requests: Arc::new(tokio::sync::Semaphore::new(LOCAL_PASSWORD_MAX_CONCURRENT)),
            }),
            binding: Mutex::default(),
            oauth_returns: Default::default(),
            standby: Default::default(),
        }
    }

    /// Stop accepting cleanup-only returns on final process exit. This
    /// budget does not participate in ownership release or replacement.
    pub async fn drain_oauth_returns(&self, budget: std::time::Duration) -> usize {
        self.oauth_returns.drain(budget).await
    }

    pub fn bind(self: &Arc<Self>, term: Arc<Term>) -> ManagedStore {
        let binding = {
            let mut current = self.binding.lock().expect("managed storage binding");
            if let Some(binding) = current.upgrade().filter(|b| Arc::ptr_eq(&b.term, &term)) {
                binding
            } else {
                let binding = Arc::new(Binding {
                    touches: Arc::new(request_snapshot::touches::Touches::new(&term)),
                    term,
                    pending: query::PendingMutation::default(),
                    policy: Default::default(),
                    requests: Arc::default(),
                    proofs: Arc::default(),
                    integrity: AtomicU64::new(1),
                    rewrap: tokio::sync::Mutex::new(false),
                });
                *current = Arc::downgrade(&binding);
                binding
            }
        };
        ManagedStore {
            scope: self.clone(),
            binding,
            deferred_writer: None,
            import_base: None,
            identity_key_ring: Arc::default(),
            oauth_revocation: Arc::default(),
            account_username_policy: Arc::default(),
            application_idle_ttls: Arc::default(),
            microsoft_directory: false,
            #[cfg(any(test, feature = "test-support"))]
            fixture: None,
        }
    }
}

impl ManagedStore {
    pub(crate) fn oauth_returns(&self) -> &crate::oauth::returns::ReturnTasks {
        &self.scope.oauth_returns
    }

    pub fn term(&self) -> &Arc<Term> {
        &self.binding.term
    }

    pub fn driver(&self) -> &Driver {
        &self.scope.driver
    }

    /// Acquire current ownership for one outbound operation. Hold the transfer through the response.
    pub async fn start_transfer(
        &self,
    ) -> Result<crate::postgresql::ownership::Transfer, ManagedStoreError> {
        self.start_selected_transfer(None).await
    }

    pub(crate) async fn start_selected_transfer(
        &self,
        selection: Option<(&ImportedServiceRecord, Option<&str>)>,
    ) -> Result<crate::postgresql::ownership::Transfer, ManagedStoreError> {
        let permit = self.term().admit()?;
        if !permit.can_dispatch() {
            return Err(ManagedStoreError::StaleOwner);
        }
        // Always sample PostgreSQL for this physical send, including
        // redirects and retries. No database lock spans external I/O.
        if let Some((record, action)) = selection {
            self.check_import_dispatch(&permit, record, action).await?;
        } else {
            permit.authorize_dispatch(self.driver()).await?;
        }
        permit.start_transfer().map_err(Into::into)
    }

    pub fn integrity_generation(&self) -> u64 {
        self.binding.integrity.load(Ordering::Acquire)
    }

    pub(crate) fn invalidate_integrity(&self) {
        self.binding.integrity.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn for_reload(&self) -> Self {
        #[cfg_attr(not(any(test, feature = "test-support")), allow(unused_mut))]
        let mut next = self.scope.bind(self.term().clone());
        #[cfg(any(test, feature = "test-support"))]
        {
            next.fixture = self.fixture.clone();
        }
        next
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn retain_fixture(
        &mut self,
        fixture: crate::postgresql::test_support::ManagedFixture,
    ) {
        self.fixture = Some(fixture);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(&self) -> &crate::postgresql::test_support::ManagedFixture {
        self.fixture
            .as_ref()
            .expect("store belongs to an in-process managed test fixture")
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn pg_client(&self) -> tokio_postgres::Client {
        crate::postgresql::test_support::test_client(&self.fixture().config()).await
    }

    pub fn schema_checksum() -> String {
        schema::checksum().to_owned()
    }

    pub async fn check_schema_ready(&self) -> Result<(), ManagedStoreError> {
        let tx = self.begin(Class::Read).await?;
        let result = schema::check_ledger(tx.raw())
            .await
            .map(drop)
            .map_err(map_schema);
        tx.finish(result).await
    }

    pub async fn check_ready(
        &self,
        keys: Option<&CredentialKeyRing>,
    ) -> Result<(), ManagedStoreError> {
        let mut rewrap = self.binding.rewrap.lock().await;
        if *rewrap {
            // Exact readback under the writer guard orders any orphaned
            // transaction before the repeatable-read snapshot below.
            self.begin(Class::Exclusive).await?.rollback().await?;
            *rewrap = false;
        }
        let result = async {
            let tx = self.begin(Class::Integrity).await?;
            inspect(tx, keys).await
        }
        .await;
        // A timeout or loss of contact is not evidence of corrupt material.
        // The supervisor owns the independent time limit on prior evidence.
        if let Err(error) = &result
            && !matches!(
                error,
                ManagedStoreError::Unavailable(_)
                    | ManagedStoreError::StaleOwner
                    | ManagedStoreError::OutcomeUnknown
            )
        {
            self.invalidate_integrity();
        }
        result
    }

    /// Inspect a provisioned target without claiming ownership or mutating
    /// any rows. Verification uses one read-only, repeatable snapshot.
    pub async fn verify_material(
        driver: &Driver,
        keys: Option<&CredentialKeyRing>,
    ) -> Result<(), ManagedStoreError> {
        let tx = Session::verify(driver).await?;
        inspect(tx, keys).await
    }
}

async fn inspect(tx: Session, keys: Option<&CredentialKeyRing>) -> Result<(), ManagedStoreError> {
    let result = async {
        schema::admit(tx.raw()).await.map_err(map_schema)?;
        verify_material_at(&tx, keys).await
    }
    .await;
    tx.finish(result).await
}

pub(super) fn map_schema(error: schema::SchemaError) -> ManagedStoreError {
    match error {
        schema::SchemaError::Driver(e) => e.into(),
        other => ManagedStoreError::SchemaInvalid(other.to_string()),
    }
}
