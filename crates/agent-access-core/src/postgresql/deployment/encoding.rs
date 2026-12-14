//! Domain-separated encoding for typed, non-secret deployment facts.

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::DeploymentError;

pub(super) fn fingerprint(domain: &[u8], value: &Value) -> Result<[u8; 32], DeploymentError> {
    let mut hash = Sha256::new();
    hash.update(domain);
    feed(&mut hash, value)?;
    Ok(hash.finalize().into())
}

fn tag_len(hash: &mut Sha256, tag: u8, n: usize) {
    hash.update([tag]);
    hash.update((n as u64).to_be_bytes());
}

fn string(hash: &mut Sha256, value: &str) {
    tag_len(hash, 5, value.len());
    hash.update(value.as_bytes());
}

fn feed(hash: &mut Sha256, value: &Value) -> Result<(), DeploymentError> {
    match value {
        Value::Null => hash.update([0]),
        Value::Bool(false) => hash.update([1]),
        Value::Bool(true) => hash.update([2]),
        Value::Number(number) => {
            if let Some(n) = number.as_u64() {
                hash.update([3]);
                hash.update(n.to_be_bytes());
            } else if let Some(n) = number.as_i64() {
                hash.update([4]);
                hash.update(n.to_be_bytes());
            } else {
                return Err(DeploymentError::Invalid);
            }
        }
        Value::String(value) => string(hash, value),
        Value::Array(values) => {
            tag_len(hash, 6, values.len());
            for value in values {
                feed(hash, value)?;
            }
        }
        Value::Object(map) => {
            tag_len(hash, 7, map.len());
            // Do not rely on feature unification preserving serde_json's map order.
            let mut entries = map.iter().collect::<Vec<_>>();
            entries.sort_unstable_by_key(|(key, _)| key.as_bytes());
            for (key, value) in entries {
                string(hash, key);
                feed(hash, value)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn utf8_order_types_and_boundaries_are_stable() {
        let hash = |v| fingerprint(b"broker-settings-v1", &v).unwrap();
        let vector = hash(json!({"é": 1, "b": true}));
        assert_eq!(vector, hash(json!({"b": true, "é": 1})));
        let hex = vector.map(|b| format!("{b:02x}")).concat();
        assert_eq!(
            hex,
            "d29a7ff95a969070d30a2fb209071899885883eb5ab2d6bebbce547b00c1a314"
        );
        for (left, right) in [
            (json!(["ab", "c"]), json!(["a", "bc"])),
            (json!(["a", "b"]), json!(["b", "a"])),
            (json!({"key":null}), json!({})),
            (json!(null), json!([])),
            (json!(false), json!(0)),
            (json!(true), json!(1)),
            (json!(-1), json!(u64::MAX)),
            (json!(""), json!({})),
        ] {
            assert_ne!(hash(left), hash(right));
        }
        assert!(fingerprint(b"broker-settings-v1", &json!(1.0)).is_err());
    }
}
