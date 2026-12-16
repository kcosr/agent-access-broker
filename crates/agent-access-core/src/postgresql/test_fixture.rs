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

impl ManagedStore {
    /// Cut only this fixture's database route. Keep one observer connected
    /// so a test can check for unexpected sessions or reopen the database.
    /// The cluster is private to the fixture and dies with it.
    pub async fn disconnect_for_test(&self) -> tokio_postgres::Client {
        let control = self.pg_client().await;
        control
            .batch_execute("ALTER DATABASE broker_test CONNECTION LIMIT 0")
            .await
            .unwrap();
        control
            .batch_execute(
                "SELECT pg_terminate_backend(pid, 5000)
                 FROM pg_stat_activity
                 WHERE datname = current_database() AND usename = current_user
                   AND backend_type = 'client backend' AND pid <> pg_backend_pid()",
            )
            .await
            .unwrap();
        // A socket may have closed while the server was terminating it.
        // Check the actual state in a new statement.
        let connected: i64 = control
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
                 AND backend_type = 'client backend'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(connected, 1, "only the test observer should be connected");
        control
    }
}
