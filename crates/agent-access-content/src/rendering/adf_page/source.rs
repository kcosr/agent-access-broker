//! serde_json::Value normally keeps the last of duplicate members. That would
//! silently turn `"hidden": {"value": "true"}, "hidden": {"value": "false"}`
//! into a visible block. While decoding the bounded page, retain ambiguity as
//! a type error on the affected path only. Ordinary values use serde_json's
//! decoder. The native selector always gets the original document.
use super::*;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

pub(super) fn page_source(
    source: &str,
    max_source_bytes: u64,
) -> Result<Value, ContentRenderError> {
    validate_string_source_size(source, max_source_bytes)?;
    serde_json::from_str::<PageValue>(source)
        .map(|v| v.0)
        .map_err(|_| ContentRenderError::MalformedDocument)
}

struct PageValue(Value);
struct PageVisitor;

impl<'de> Deserialize<'de> for PageValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(PageVisitor)
    }
}

impl<'de> Visitor<'de> for PageVisitor {
    type Value = PageValue;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<PageValue, S::Error> {
        let mut items = Vec::new();
        while let Some(PageValue(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(PageValue(Value::Array(items)))
    }

    fn visit_map<M: MapAccess<'de>>(self, mut input: M) -> Result<PageValue, M::Error> {
        let mut object = Map::new();
        let mut ambiguous_node = false;
        while let Some(key) = input.next_key::<String>()? {
            let mut value = match key.as_str() {
                "content" | "attrs" | "parameters" | "nestedContent" | "macroParams" | "hidden" => {
                    input.next_value::<PageValue>()?.0
                }
                _ => input.next_value::<Value>()?,
            };
            if object.contains_key(&key) {
                match key.as_str() {
                    // Never descend through ambiguous extension or body routing.
                    "type" | "version" | "attrs" | "extensionType" | "extensionKey" | "content" => {
                        ambiguous_node = true
                    }
                    // The extension handlers treat these as uncertain visibility
                    // or an unsupported embedded document, and skip just that branch.
                    "parameters" | "nestedContent" | "macroParams" | "hidden" | "value" => {
                        value = Value::Null
                    }
                    _ => {}
                }
            }
            object.insert(key, value);
        }
        Ok(PageValue(if ambiguous_node {
            Value::Null
        } else {
            Value::Object(object)
        }))
    }

    fn visit_str<E>(self, s: &str) -> Result<PageValue, E> {
        Ok(PageValue(Value::from(s)))
    }
    fn visit_bool<E>(self, b: bool) -> Result<PageValue, E> {
        Ok(PageValue(Value::from(b)))
    }
    fn visit_u64<E>(self, n: u64) -> Result<PageValue, E> {
        Ok(PageValue(Value::from(n)))
    }
    fn visit_i64<E>(self, n: i64) -> Result<PageValue, E> {
        Ok(PageValue(Value::from(n)))
    }
    fn visit_f64<E>(self, n: f64) -> Result<PageValue, E> {
        Ok(PageValue(Value::from(n)))
    }
    fn visit_unit<E>(self) -> Result<PageValue, E> {
        Ok(PageValue(Value::Null))
    }
}
