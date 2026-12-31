//! serde_json::Value normally keeps the last of duplicate members. That would
//! silently turn `"hidden": {"value": "true"}, "hidden": {"value": "false"}`
//! into a visible block. While decoding the bounded page, retain ambiguity as
//! a type error on the affected path only. Ordinary values use serde_json's
//! decoder. The native selector always gets the original document.
use super::*;
use serde::de::{Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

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
enum PageVisitor {
    Ordinary,
    MacroParams,
}

impl<'de> Deserialize<'de> for PageValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(PageVisitor::Ordinary)
    }
}

impl<'de> DeserializeSeed<'de> for PageVisitor {
    type Value = PageValue;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<PageValue, D::Error> {
        deserializer.deserialize_any(self)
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
            // Only the properties ID is a parameter object. An ordinary
            // mention's attrs.id belongs to the generic JSON decoder.
            let parameter_id = matches!(self, Self::MacroParams) && key == "id";
            let mut value = match key.as_str() {
                "macroParams" => input.next_value_seed(Self::MacroParams)?.0,
                _ if parameter_id => input.next_value::<PageValue>()?.0,
                "content" | "attrs" | "parameters" | "nestedContent" | "hidden" => {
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
                    // An array is invalid at all these locations. A genuine
                    // null may mean unset, so it cannot represent ambiguity.
                    _ if parameter_id
                        || matches!(
                            key.as_str(),
                            "parameters" | "nestedContent" | "macroParams" | "hidden" | "value"
                        ) =>
                    {
                        value = Value::Array(Vec::new());
                    }
                    _ => {}
                }
            }
            object.insert(key, value);
        }
        Ok(PageValue(if ambiguous_node {
            Value::Array(Vec::new())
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
