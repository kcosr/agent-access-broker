//! Exact MCP helper charges for a catalog action. Projected schemas already
//! live in the catalog JSON. Only decode the requested, admitted detail.
use super::*;
use std::ops::Range;

pub(super) fn escaped_len(json: &str) -> usize {
    // Compact JSON has no literal control bytes. Encoding the same bytes as
    // the text copy adds one byte per quote and backslash.
    json.len() + json.bytes().filter(|b| matches!(b, b'"' | b'\\')).count()
}

#[derive(Clone, Copy, Default)]
struct Size {
    raw: usize,
    escaped: usize,
}

impl Size {
    fn of(json: &str) -> Self {
        Self {
            raw: json.len(),
            escaped: escaped_len(json),
        }
    }
    fn remove(&mut self, other: Self) {
        self.raw -= other.raw;
        self.escaped -= other.escaped;
    }
}

pub(super) struct Detail {
    matches: bool,
    base: Size,
    results: Option<(Range<usize>, Size)>,
    formats: Vec<OutputContentFormat>,
    native: Option<OutputContentFormat>,
    default: Option<OutputContentFormat>,
}

impl Detail {
    pub(super) fn new(
        json: &str,
        spec: &crate::ApiActionSpec,
        capability: &ActionCapabilities,
    ) -> Self {
        // Check the actual encoded action independently against the provider
        // projection. A request must still have live access to both views.
        let matches =
            serde_json::from_str::<ActionCapabilities>(json).is_ok_and(|v| &v == capability);
        let fields: BTreeMap<&str, &RawValue> =
            serde_json::from_str(json).expect("encoded action object");
        // Sorted action objects always start with "action". A removable
        // member includes its preceding comma. Its value may itself contain
        // arbitrary JSON, including literal lookalikes of these field names.
        let member = |key: &str| {
            let value = fields.get(key)?.get();
            let offset = value.as_ptr() as usize - json.as_ptr() as usize;
            let range = offset - key.len() - 4..offset + value.len();
            debug_assert_eq!(&json[range.start..offset], format!(",\"{key}\":"));
            let size = Size::of(&json[range.clone()]);
            Some((range, size))
        };
        let mut base = Size::of(json);
        base.remove(member("scopedMcpName").expect("required catalog field").1);
        Self {
            matches,
            base,
            results: member("resultSchemas"),
            formats: spec.output_content_formats.clone(),
            native: spec.native_output_content_format,
            default: spec.default_output_content_format,
        }
    }

    pub(super) fn select<'a>(
        &'a self,
        json: &'a str,
        keep_results: bool,
        preference: Option<OutputContentFormat>,
    ) -> PreparedActionDetail<'a> {
        let mut size = self.base;
        let omit = self
            .results
            .as_ref()
            .filter(|_| !keep_results)
            .map(|(range, delta)| {
                size.remove(*delta);
                range.clone()
            });
        let replace = preference
            .filter(|_| !self.formats.is_empty())
            .map(|preference| {
                if self.formats.contains(&preference) {
                    Some(preference)
                } else {
                    self.native
                }
            })
            .filter(|new| *new != self.default);
        if let Some(new) = replace {
            // Only this small presentation field can vary by connection.
            let field = |format: OutputContentFormat| {
                Size::of(&format!(
                    ",\"defaultOutputContentFormat\":\"{}\"",
                    format.as_str()
                ))
            };
            if let Some(old) = self.default {
                size.remove(field(old));
            }
            if let Some(new) = new {
                let value = field(new);
                size.raw += value.raw;
                size.escaped += value.escaped;
            }
        }
        PreparedActionDetail {
            json,
            size,
            omit,
            replace,
            matches: self.matches,
        }
    }
}

/// Selected catalog action before adding the service and MCP tool information.
pub struct PreparedActionDetail<'a> {
    json: &'a str,
    size: Size,
    omit: Option<Range<usize>>,
    replace: Option<Option<OutputContentFormat>>,
    matches: bool,
}

impl PreparedActionDetail<'_> {
    pub fn capability_matches(&self) -> bool {
        self.matches
    }
    pub fn len(&self) -> usize {
        self.size.raw
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Size inside a JSON string, excluding its enclosing quotes.
    pub fn escaped_len(&self) -> usize {
        self.size.escaped
    }

    /// Decode only after the complete helper response passed its byte check.
    pub fn into_value(self) -> Value {
        let mut detail: Value = if let Some(range) = self.omit {
            let mut selected = String::with_capacity(self.json.len() - range.len());
            selected.push_str(&self.json[..range.start]);
            selected.push_str(&self.json[range.end..]);
            serde_json::from_str(&selected)
        } else {
            serde_json::from_str(self.json)
        }
        .expect("prepared catalog action");
        let fields = detail.as_object_mut().expect("action object");
        fields.remove("scopedMcpName");
        if let Some(format) = self.replace {
            if let Some(format) = format {
                fields.insert("defaultOutputContentFormat".into(), json!(format));
            } else {
                fields.remove("defaultOutputContentFormat");
            }
        }
        detail
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detail_lengths_match_the_visible_object_and_escaped_text() {
        let action = ActionDescriptor::new(
            "inspect", "Scan \"quotes\" and 🧭\n", json!({"type":"object","properties":{"résumé":{"type":"string","default":"\\\",\\\"resultSchemas\\\":"}}}),
        ).result_schemas(ActionResultSchemas::new(json!({"type":"object","description":"🧪 \"answer\""})));
        let mut spec = crate::api_action_spec("sample", &action).unwrap();
        spec.output_content_formats =
            vec![OutputContentFormat::Text, OutputContentFormat::Markdown];
        spec.native_output_content_format = Some(OutputContentFormat::Text);
        spec.default_output_content_format = Some(OutputContentFormat::Markdown);
        for scoped in [None, Some("read".to_owned())] {
            spec.scoped_mcp_name = scoped;
            let encoded = PreparedApiAction::new("sample", &spec);
            let prepared = Detail::new(encoded.catalog_json(), &spec, &action.capabilities());
            for keep in [true, false] {
                for preference in [
                    None,
                    Some(OutputContentFormat::Text),
                    Some(OutputContentFormat::Storage),
                    Some(OutputContentFormat::Markdown),
                ] {
                    let mut source = spec.clone();
                    mcp::apply_action_output_content_preference(&mut source, preference);
                    let mut expected = json!(source);
                    let fields = expected.as_object_mut().unwrap();
                    fields.remove("scopedMcpName");
                    if !keep {
                        fields.remove("resultSchemas");
                    }
                    let selected = prepared.select(encoded.catalog_json(), keep, preference);
                    let compact = serde_json::to_string(&expected).unwrap();
                    assert!(selected.capability_matches());
                    assert_eq!(selected.len(), compact.len());
                    assert_eq!(
                        selected.escaped_len(),
                        serde_json::to_vec(&compact).unwrap().len() - 2
                    );
                    assert_eq!(selected.into_value(), expected);
                }
            }
        }
    }
}
