//! Detailed action guidance for the catalog and describe surfaces.
use serde_json::Value;
use std::{collections::BTreeMap, sync::LazyLock};

static DETAILS: LazyLock<BTreeMap<String, Value>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("action-documentation.json"))
        .expect("SonarQube action documentation must be valid JSON")
});

pub(super) fn for_action(action: &str) -> Value {
    DETAILS[action].clone()
}
