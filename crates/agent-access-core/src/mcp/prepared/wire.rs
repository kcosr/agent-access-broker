//! One encoded input leaf per action. Only the small sibling property
//! describing the effective content preference varies between connections.
use super::*;
use serde::Serializer;
use serde_json::value::{RawValue, to_raw_value};
use sha2::{Digest, Sha256};

pub(super) const OUTPUT_FIELD: &str = ",\"outputSchema\":";
const NULL: usize = "null".len();

pub(super) fn encoded_size(value: &impl Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| std::io::Error::other("MCP length overflow"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).expect("prepared MCP data serializes");
    count.0
}

/// The decoded name and description need no escaped copies. Changing a
/// display name does not rehash or re-encode any of the schema leaves.
#[derive(Debug)]
pub(super) struct Text {
    pub value: String,
    pub charge: usize,
    digest: [u8; 32],
}
impl Text {
    pub fn new(value: String) -> Self {
        let bytes = serde_json::to_vec(&value).expect("text serializes");
        Self {
            value,
            charge: bytes.len() - 2,
            digest: Sha256::digest(bytes).into(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Length {
    bytes: usize,
    escapes: usize,
}
impl Length {
    fn new(json: &str) -> Self {
        // The compact JSON encoder has already escaped all control characters.
        Self {
            bytes: json.len(),
            escapes: json.bytes().filter(|b| matches!(*b, b'"' | b'\\')).count(),
        }
    }
    fn with(self, more: Self) -> Self {
        Self {
            bytes: self.bytes + more.bytes,
            escapes: self.escapes + more.escapes,
        }
    }
    // The enclosing serializer charges a null placeholder for each leaf.
    fn replace_null(self, leaf: Self) -> Self {
        Self {
            bytes: self.bytes - NULL,
            ..self
        }
        .with(leaf)
    }
}

#[derive(Debug)]
pub(super) struct Payload {
    raw: Arc<RawValue>,
    len: Length,
    digest: [u8; 32],
}
impl Payload {
    pub fn new(value: &Value) -> Self {
        let raw = to_raw_value(value).expect("schema serializes");
        Self {
            len: Length::new(raw.get()),
            digest: Sha256::digest(raw.get().as_bytes()).into(),
            raw: raw.into(),
        }
    }
}

#[derive(Debug)]
enum Input {
    Helper(Payload),
    Action {
        inputs: Payload,
        plain: Length,
        formats: Vec<(OutputContentFormat, Payload, Length)>,
    },
}

impl Input {
    fn action(mut schema: Value, spec: &ApiActionSpec) -> Self {
        let inputs = Payload::new(&schema["properties"]["inputs"].take());
        let plain = Length::new(&serde_json::to_string(&http_input(&(), None)).unwrap())
            .replace_null(inputs.len);
        let presentation =
            Length::new(&serde_json::to_string(&http_input(&(), Some(&()))).unwrap())
                .replace_null(inputs.len);
        let formats = spec
            .output_content_formats
            .iter()
            .map(|&format| {
                let property = presentation_property(&spec.output_content_formats, Some(format))
                    .expect("nonempty format list");
                let property = Payload::new(&property);
                let length = presentation.replace_null(property.len);
                (format, property, length)
            })
            .collect();
        Self::Action {
            inputs,
            plain,
            formats,
        }
    }

    fn choose(&self, format: Option<OutputContentFormat>) -> InputRef<'_> {
        match self {
            Self::Helper(payload) => InputRef {
                base: payload,
                property: None,
                len: payload.len,
                helper: true,
            },
            Self::Action {
                inputs,
                plain,
                formats,
            } => {
                let selected = formats
                    .iter()
                    .find(|(candidate, _, _)| Some(*candidate) == format);
                InputRef {
                    base: inputs,
                    property: selected.map(|(_, value, _)| value),
                    len: selected.map_or(*plain, |(_, _, len)| *len),
                    helper: false,
                }
            }
        }
    }
}

struct InputRef<'a> {
    base: &'a Payload,
    property: Option<&'a Payload>,
    len: Length,
    helper: bool,
}
impl Serialize for InputRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.helper {
            self.base.raw.serialize(serializer)
        } else {
            http_input(
                self.base.raw.as_ref(),
                self.property.map(|part| part.raw.as_ref()),
            )
            .serialize(serializer)
        }
    }
}

// The fields emitted by the pinned HTTP SDK for Broker definitions. Compare
// this size independently with the raw-definition charge in parity tests.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Tool<'a, I> {
    name: &'a str,
    description: &'a str,
    input_schema: I,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_schema: Option<&'a RawValue>,
    annotations: &'a RawValue,
    #[serde(rename = "_meta", skip_serializing_if = "Option::is_none")]
    meta: Option<&'a RawValue>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Detail<'a, I> {
    name: &'a str,
    input_schema: I,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_schema: Option<&'a RawValue>,
}

#[derive(Debug)]
pub(super) struct Body {
    pub target: ToolTarget,
    pub arguments: Vec<String>,
    pub required: Vec<String>,
    pub formats: Vec<OutputContentFormat>,
    pub sensitive: Vec<String>,
    native: Option<OutputContentFormat>,
    default: Option<OutputContentFormat>,
    input: Input,
    output: Option<Arc<Payload>>,
    annotations: Box<RawValue>,
    meta: Option<Box<RawValue>>,
    raw_base: usize,
    sdk_base: usize,
    digest: [u8; 32],
}

impl Body {
    pub(super) fn encoded_inputs(&self) -> Option<&Arc<RawValue>> {
        match &self.input {
            Input::Action { inputs, .. } => Some(&inputs.raw),
            Input::Helper(_) => None,
        }
    }

    pub fn action(mut definition: Value, service: &str, spec: &ApiActionSpec) -> Self {
        let target = ToolTarget::Action {
            service: service.to_owned(),
            action: spec.action.clone(),
        };
        let output = definition
            .as_object_mut()
            .unwrap()
            .remove("outputSchema")
            .map(|schema| Arc::new(Payload::new(&schema)));
        Self::new(definition, target, Some(spec), output)
    }

    pub fn helper(mut definition: Value, output: Arc<Payload>) -> (Arc<Self>, Arc<str>, Arc<Text>) {
        let name: Arc<str> = definition["name"].as_str().expect("helper name").into();
        let description = Arc::new(Text::new(
            definition["description"]
                .as_str()
                .expect("helper description")
                .to_owned(),
        ));
        definition["name"] = json!("");
        definition["description"] = json!("");
        let target = ToolTarget::Helper(HelperKind::from_name(&name).expect("helper name"));
        (
            Arc::new(Self::new(definition, target, None, Some(output))),
            name,
            description,
        )
    }

    fn new(
        mut definition: Value,
        target: ToolTarget,
        spec: Option<&ApiActionSpec>,
        output: Option<Arc<Payload>>,
    ) -> Self {
        let schema = definition["inputSchema"].take();
        let arguments = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        let required = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| field.as_str().unwrap().to_owned())
            .collect();
        let input = match spec {
            Some(spec) => Input::action(schema, spec),
            None => Input::Helper(Payload::new(&schema)),
        };
        let raw_base = encoded_size(&definition) - NULL;
        let annotations = to_raw_value(&definition["annotations"]).unwrap();
        let meta = definition
            .get("_meta")
            .map(|meta| to_raw_value(meta).unwrap());
        let scaffold = serde_json::to_vec(&Tool {
            name: "",
            description: "",
            input_schema: (),
            output_schema: None,
            annotations: &annotations,
            meta: meta.as_deref(),
        })
        .expect("SDK scaffold serializes");
        Self {
            target,
            arguments,
            required,
            formats: spec
                .map(|a| a.output_content_formats.clone())
                .unwrap_or_default(),
            sensitive: spec
                .map(|a| a.sensitive_output_pointers.clone())
                .unwrap_or_default(),
            native: spec.and_then(|a| a.native_output_content_format),
            default: spec.and_then(|a| a.default_output_content_format),
            input,
            output,
            annotations,
            meta,
            raw_base,
            sdk_base: scaffold.len() - NULL,
            digest: Sha256::digest(scaffold).into(),
        }
    }

    fn input(&self, preference: Option<OutputContentFormat>) -> InputRef<'_> {
        let format = match preference {
            Some(preferred) => preferred_format(&self.formats, self.native, preferred),
            None => self.default,
        };
        self.input.choose(format)
    }

    fn output(&self, schemas: OutputSchemas) -> Option<&Payload> {
        match schemas {
            OutputSchemas::On => self.output.as_deref(),
            OutputSchemas::Off => None,
        }
    }

    fn schema_bytes(
        &self,
        schemas: OutputSchemas,
        preference: Option<OutputContentFormat>,
    ) -> Length {
        let input = self.input(preference).len;
        if let Some(output) = self.output(schemas) {
            input.with(Length::new(OUTPUT_FIELD)).with(output.len)
        } else {
            input
        }
    }

    pub fn raw_bytes(
        &self,
        schemas: OutputSchemas,
        preference: Option<OutputContentFormat>,
    ) -> usize {
        self.raw_base + self.schema_bytes(schemas, preference).bytes
    }
}

impl SelectedTool {
    /// Canonical SDK length used for the listing work and response budgets.
    pub fn encoded_len(&self) -> usize {
        self.body.sdk_base
            + self.name.len()
            + self.description.charge
            + self.body.schema_bytes(self.schemas, self.preference).bytes
    }

    pub(super) fn raw_bytes(&self) -> usize {
        self.name.len()
            + self.description.charge
            + self.body.raw_bytes(self.schemas, self.preference)
    }

    /// Only call after the page's metadata has passed the response budget.
    pub fn encode(&self) -> Vec<u8> {
        let tool = Tool {
            name: &self.name,
            description: &self.description.value,
            input_schema: self.body.input(self.preference),
            output_schema: self.body.output(self.schemas).map(|p| p.raw.as_ref()),
            annotations: &self.body.annotations,
            meta: self.body.meta.as_deref(),
        };
        let mut encoded = Vec::with_capacity(self.encoded_len());
        serde_json::to_writer(&mut encoded, &tool).expect("validated tool serializes");
        encoded
    }

    /// Length of the mcpTool object and the *additional* bytes needed when
    /// escaping it inside a JSON string. Neither count includes the field key.
    pub fn detail_lengths(&self) -> (usize, usize) {
        let scaffold = Length::new(r#"{"name":"","inputSchema":null}"#);
        let len = scaffold.replace_null(self.body.schema_bytes(self.schemas, self.preference));
        (len.bytes + self.name.len(), len.escapes)
    }

    pub(super) fn detail(&self) -> Value {
        serde_json::to_value(Detail {
            name: &self.name,
            input_schema: self.body.input(self.preference),
            output_schema: self.body.output(self.schemas).map(|p| p.raw.as_ref()),
        })
        .expect("validated action detail serializes")
    }

    /// Fingerprint all emitted leaves without revisiting their schema bytes.
    /// Cursors are bound to the visible sequence by the HTTP endpoint.
    pub fn fingerprint(&self) -> [u8; 32] {
        let input = self.body.input(self.preference);
        let mut hash = Sha256::new();
        hash.update((self.name.len() as u64).to_be_bytes());
        hash.update(self.name.as_bytes());
        hash.update(self.description.digest);
        hash.update(self.body.digest);
        hash.update(input.base.digest);
        for leaf in [input.property, self.body.output(self.schemas)] {
            hash.update([u8::from(leaf.is_some())]);
            if let Some(leaf) = leaf {
                hash.update(leaf.digest);
            }
        }
        hash.finalize().into()
    }
}
