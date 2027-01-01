//! Seed the same private PostgreSQL deployment served by this CLI test.
use agent_access_broker_host::test_support::IsolatedBroker;
pub use agent_access_core::postgresql::test_support::ManagedFixture;
use serde_json::json;

pub trait ManagedBroker {
    fn managed_document<'a>(
        self,
        fixture: impl Into<Option<&'a ManagedFixture>>,
        document: String,
    ) -> Self;
}

impl ManagedBroker for IsolatedBroker {
    fn managed_document<'a>(
        self,
        fixture: impl Into<Option<&'a ManagedFixture>>,
        document: String,
    ) -> Self {
        let Some(fixture) = fixture.into() else {
            return self.config_document(document);
        };
        self.with_managed_fixture(fixture.handle())
            .config_document(document_for(fixture, document))
    }
}

pub fn document_for(fixture: &ManagedFixture, document: String) -> String {
    let endpoint = fixture.config();
    let deployment = fixture.store().term().local().deployment_id;
    let settings = toml::Value::try_from(json!({
        "host": endpoint.host,
        "port": endpoint.port,
        "database": endpoint.database,
        "user": endpoint.user,
        "ca_file": endpoint.ca_file.unwrap(),
        "password_file": endpoint.password_file.unwrap(),
    }))
    .unwrap();
    with_endpoint(document, &deployment.to_string(), &settings)
}

// Preserve the original fixture text. Several reload tests edit an exact
// rule in place and verify the change before signalling the running Broker.
pub fn with_endpoint(document: String, deployment: &str, settings: &toml::Value) -> String {
    const SECTION: &str = "[managed_store]";
    assert_eq!(document.matches(SECTION).count(), 1);
    let configured = document.replacen(
        SECTION,
        &format!("{SECTION}\ndeployment_id = {deployment:?}"),
        1,
    );
    format!(
        "{configured}\n[postgresql]\n{}",
        toml::to_string(settings).unwrap()
    )
}
