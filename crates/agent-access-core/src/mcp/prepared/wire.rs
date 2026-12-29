//! One encoded input leaf per action. Only the small sibling property
//! describing the effective content preference varies between connections.
use super::*;
use serde::Serializer;
use serde_json::value::{RawValue, to_raw_value};
use sha2::{Digest, Sha256};

mod local;
use local::LocalInput;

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
enum Base {
    Helper(Payload),
    Http(Payload),
    Stdio(Box<LocalInput>),
}

#[derive(Debug)]
struct Input {
    base: Base,
    plain: Length,
    formats: Vec<(OutputContentFormat, Payload, Length)>,
}

impl Input {
    fn action(
        mut schema: Value,
        spec: &ApiActionSpec,
        mode: ProjectionMode,
        shared: &Arc<RawValue>,
    ) -> Self {
        let (base, plain, presentation) = match mode {
            ProjectionMode::Http => {
                let mut inputs = Payload::new(&schema["properties"]["inputs"].take());
                if inputs.raw.get() == shared.get() {
                    inputs.raw = shared.clone();
                }
                let plain = Length::new(&serde_json::to_string(&http_input(&(), None)).unwrap())
                    .replace_null(inputs.len);
                let presentation =
                    Length::new(&serde_json::to_string(&http_input(&(), Some(&()))).unwrap())
                        .replace_null(inputs.len);
                (Base::Http(inputs), plain, presentation)
            }
            ProjectionMode::Stdio => {
                let input = Box::new(LocalInput::new(schema, shared));
                let len = input.length;
                (Base::Stdio(input), len, len)
            }
        };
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
        Self {
            base,
            plain,
            formats,
        }
    }

    fn helper(schema: &Value) -> Self {
        let payload = Payload::new(schema);
        Self {
            plain: payload.len,
            base: Base::Helper(payload),
            formats: vec![],
        }
    }

    fn choose(&self, format: Option<OutputContentFormat>) -> InputRef<'_> {
        let selected = self
            .formats
            .iter()
            .find(|(candidate, _, _)| Some(*candidate) == format);
        InputRef {
            base: &self.base,
            property: selected.map(|(_, value, _)| value),
            len: selected.map_or(self.plain, |(_, _, len)| *len),
        }
    }
}

struct InputRef<'a> {
    base: &'a Base,
    property: Option<&'a Payload>,
    len: Length,
}

impl InputRef<'_> {
    fn digest(&self) -> [u8; 32] {
        match self.base {
            Base::Helper(payload) | Base::Http(payload) => payload.digest,
            Base::Stdio(local) => local.digest,
        }
    }
}

impl Serialize for InputRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.base {
            Base::Helper(payload) => payload.raw.serialize(serializer),
            Base::Http(payload) => http_input(
                payload.raw.as_ref(),
                self.property.map(|part| part.raw.as_ref()),
            )
            .serialize(serializer),
            Base::Stdio(local) => {
                // Only the admitted action detail needs one contiguous input.
                // A listing writes the slices directly into the selected page.
                let mut bytes = Vec::with_capacity(self.len.bytes);
                local.write(&mut bytes, self.property);
                let raw: &RawValue =
                    serde_json::from_slice(&bytes).map_err(serde::ser::Error::custom)?;
                raw.serialize(serializer)
            }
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

impl Tool<'_, InputRef<'_>> {
    // The broker's stdio contract uses compact JSON in catalog key order.
    // The local input is a sequence of prepared slices, never a schema tree.
    fn write_stdio(&self, out: &mut Vec<u8>) {
        out.push(b'{');
        if let Some(meta) = self.meta {
            out.extend_from_slice(br#""_meta":"#);
            out.extend_from_slice(meta.get().as_bytes());
            out.push(b',');
        }
        out.extend_from_slice(br#""annotations":"#);
        out.extend_from_slice(self.annotations.get().as_bytes());
        out.extend_from_slice(br#","description":"#);
        serde_json::to_writer(&mut *out, self.description).expect("tool description");
        out.extend_from_slice(br#","inputSchema":"#);
        if let Base::Stdio(input) = self.input_schema.base {
            input.write(out, self.input_schema.property);
        } else {
            serde_json::to_writer(&mut *out, &self.input_schema).expect("helper input");
        }
        out.extend_from_slice(br#","name":"#);
        serde_json::to_writer(&mut *out, self.name).expect("tool name");
        if let Some(output) = self.output_schema {
            out.extend_from_slice(OUTPUT_FIELD.as_bytes());
            out.extend_from_slice(output.get().as_bytes());
        }
        out.push(b'}');
    }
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
    mode: ProjectionMode,
    pub stdio: Option<Box<StdioAction>>,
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
        match &self.input.base {
            Base::Http(inputs) => Some(&inputs.raw),
            _ => None,
        }
    }

    pub fn action(
        mut definition: Value,
        service: &str,
        spec: &ApiActionSpec,
        mode: ProjectionMode,
        shared: &Arc<RawValue>,
    ) -> Self {
        let target = ToolTarget::Action {
            service: service.to_owned(),
            action: spec.action.clone(),
        };
        let output = definition
            .as_object_mut()
            .unwrap()
            .remove("outputSchema")
            .map(|schema| Arc::new(Payload::new(&schema)));
        Self::new(
            definition,
            target,
            mode,
            Some((service, spec, shared)),
            output,
        )
    }

    pub fn helper(
        mut definition: Value,
        output: Arc<Payload>,
        mode: ProjectionMode,
    ) -> (Arc<Self>, Arc<str>, Arc<Text>) {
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
            Arc::new(Self::new(definition, target, mode, None, Some(output))),
            name,
            description,
        )
    }

    fn new(
        mut definition: Value,
        target: ToolTarget,
        mode: ProjectionMode,
        action: Option<(&str, &ApiActionSpec, &Arc<RawValue>)>,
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
        let input = match action {
            Some((_, spec, shared)) => Input::action(schema, spec, mode, shared),
            None => Input::helper(&schema),
        };
        let spec = action.map(|(_, spec, _)| spec);
        let stdio = action
            .filter(|_| mode == ProjectionMode::Stdio)
            .map(|(service, spec, _)| Box::new(StdioAction::new(service, spec)));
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
            mode,
            stdio,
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
        let mut encoded = Vec::with_capacity(self.encoded_len());
        self.write_encoded(&mut encoded);
        encoded
    }

    /// Append directly into the admitted page, keeping the pinned SDK's
    /// field order for HTTP and the compact, sorted catalog order for stdio.
    pub fn write_encoded(&self, out: &mut Vec<u8>) {
        let start = out.len();
        let tool = Tool {
            name: &self.name,
            description: &self.description.value,
            input_schema: self.body.input(self.preference),
            output_schema: self.body.output(self.schemas).map(|p| p.raw.as_ref()),
            annotations: &self.body.annotations,
            meta: self.body.meta.as_deref(),
        };
        match self.body.mode {
            ProjectionMode::Http => {
                serde_json::to_writer(&mut *out, &tool).expect("validated tool serializes")
            }
            ProjectionMode::Stdio => tool.write_stdio(out),
        }
        debug_assert_eq!(out.len() - start, self.encoded_len());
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
    /// Each endpoint binds cursors to the visible sequence.
    pub fn fingerprint(&self) -> [u8; 32] {
        let input = self.body.input(self.preference);
        let mut hash = Sha256::new();
        hash.update((self.name.len() as u64).to_be_bytes());
        hash.update(self.name.as_bytes());
        hash.update(self.description.digest);
        hash.update(self.body.digest);
        hash.update(input.digest());
        for leaf in [input.property, self.body.output(self.schemas)] {
            hash.update([u8::from(leaf.is_some())]);
            if let Some(leaf) = leaf {
                hash.update(leaf.digest);
            }
        }
        hash.finalize().into()
    }
}
