//! Render a preclaimed in-process fixture for a real host configuration.
use agent_access_core::postgresql::test_support::ManagedFixture;

pub(super) fn document(database: &ManagedFixture) -> String {
    let endpoint = database.config();
    let local = database.store().term().local();
    format!(
        r#"
[managed_store]
type = "postgresql"
deployment_id = "{id}"
configuration_revision = {revision}
key_set_revision = {keys}

[postgresql]
host = {host}
port = {port}
database = {name}
user = {user}
ca_file = {ca}
password_file = {password}
"#,
        id = local.deployment_id,
        revision = local.configuration_revision,
        keys = local.key_set_revision,
        host = serde_json::to_string(&endpoint.host).unwrap(),
        port = endpoint.port,
        name = serde_json::to_string(&endpoint.database).unwrap(),
        user = serde_json::to_string(&endpoint.user).unwrap(),
        ca = serde_json::to_string(&endpoint.ca_file.unwrap()).unwrap(),
        password = serde_json::to_string(&endpoint.password_file.unwrap()).unwrap(),
    )
}
