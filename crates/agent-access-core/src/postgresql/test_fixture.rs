//! Explicitly owned store for domain and in-process runtime tests. The
//! test instance has no global lookup table, URL override or production
//! configuration spelling. Cloning its settings keeps the fixture alive.

use super::Database;
use crate::{
    BrokerConfig, ManagedStore, ManagedStoreConfig, StorageScope,
    postgresql::{
        deployment::{DeploymentApproval, LocalDeployment},
        driver::Driver,
        ownership::TestOwner,
        schema,
    },
};
use std::sync::Arc;

struct Fixture {
    store: ManagedStore,
    _owner: TestOwner,
    server: Database,
}

#[derive(Clone)]
pub struct ManagedFixture(Arc<Fixture>);

/// The isolated host can attach to a test owner's existing deployment
/// without exposing direct store, configuration or driver access through
/// the host testing API. Only the fixture that set it up can issue a handle.
pub struct FixtureHandle(ManagedFixture);

impl PartialEq for ManagedFixture {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for ManagedFixture {}

impl ManagedFixture {
    pub fn handle(&self) -> FixtureHandle {
        FixtureHandle(self.clone())
    }

    pub fn from_handle(handle: FixtureHandle) -> Self {
        handle.0
    }

    pub async fn new() -> Self {
        let server = Database::new().await;
        let driver = Driver::new(server.config());
        let local = LocalDeployment::fixture();
        schema::initialize(&driver, &DeploymentApproval::initial(&local).unwrap())
            .await
            .expect("initialize test deployment");
        let owner = TestOwner::start(driver.clone(), local)
            .await
            .expect("claim test deployment");
        let scope = Arc::new(StorageScope::new(driver));
        Self(Arc::new(Fixture {
            store: scope.bind(owner.term()),
            _owner: owner,
            server,
        }))
    }

    #[cfg(test)]
    pub(crate) fn data_directory(&self) -> std::path::PathBuf {
        self.0.server.root.path().join("data")
    }

    pub fn config(&self) -> crate::postgresql::config::PostgresqlConfig {
        let mut endpoint = self.0.server.config().clone();
        endpoint.fixture = Some(self.clone());
        endpoint
    }

    pub fn configure(&self, config: &mut BrokerConfig, require_registered: bool) {
        let data = self.0.store.term().local();
        config.postgresql = Some(self.config());
        config.managed_store = Some(ManagedStoreConfig {
            kind: "postgresql".into(),
            deployment_id: Some(data.deployment_id),
            configuration_revision: data.configuration_revision,
            key_set_revision: data.key_set_revision,
            require_registered_principal_for_invocation: require_registered,
        });
    }

    pub fn store(&self) -> ManagedStore {
        let mut store = self.0.store.clone();
        store.retain_fixture(self.clone());
        store
    }
}
