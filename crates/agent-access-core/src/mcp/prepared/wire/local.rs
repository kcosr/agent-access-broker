//! Stdio uses the same relocated input as HTTP for most actions, with one
//! extra description. Store only the changed middle of a large input. Byte
//! offsets can split UTF-8, so the parts are always written as bytes.
use super::*;

#[derive(Debug)]
pub(super) struct LocalInput {
    before_format: Encoded,
    after_format: Box<[u8]>,
    pub digest: [u8; 32],
    pub length: Length,
}

#[derive(Debug)]
enum Encoded {
    Whole(Box<[u8]>),
    Shared {
        source: Arc<RawValue>,
        prefix: usize,
        suffix: usize,
        before: Box<[u8]>,
        changed: Box<[u8]>,
        after: Box<[u8]>,
    },
}

impl Encoded {
    fn new(schema: &[u8], inputs: &RawValue, source: &Arc<RawValue>) -> Self {
        let bytes = inputs.get().as_bytes();
        let old = source.get().as_bytes();
        let common = bytes.len().min(old.len());
        if common >= 1024 {
            let prefix = bytes.iter().zip(old).take_while(|(a, b)| a == b).count();
            let suffix = bytes[prefix..]
                .iter()
                .rev()
                .zip(old[prefix..].iter().rev())
                .take_while(|(a, b)| a == b)
                .count();
            if prefix + suffix >= 1024 {
                // The input is borrowed from this exact encoded schema.
                let offset = bytes.as_ptr() as usize - schema.as_ptr() as usize;
                return Self::Shared {
                    source: source.clone(),
                    prefix,
                    suffix,
                    before: schema[..offset].into(),
                    changed: bytes[prefix..bytes.len() - suffix].into(),
                    after: schema[offset + bytes.len()..].into(),
                };
            }
        }
        Self::Whole(schema.into())
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Whole(bytes) => out.extend_from_slice(bytes),
            Self::Shared {
                source,
                prefix,
                suffix,
                before,
                changed,
                after,
            } => {
                let source = source.get().as_bytes();
                out.extend_from_slice(before);
                out.extend_from_slice(&source[..*prefix]);
                out.extend_from_slice(changed);
                out.extend_from_slice(&source[source.len() - suffix..]);
                out.extend_from_slice(after);
            }
        }
    }
}

impl LocalInput {
    pub fn new(mut schema: Value, shared: &Arc<RawValue>) -> Self {
        // Only the presentation property varies by connection. Locate its
        // slot and the preceding inputs member by structure, even if an
        // arbitrary user schema contains similarly named nested fields.
        if let Some(format) = schema["properties"].get_mut("outputContentFormat") {
            *format = Value::Null;
        }
        let json = serde_json::to_string(&schema).expect("stdio schema serializes");
        #[derive(Deserialize)]
        struct Envelope<'a> {
            #[serde(borrow)]
            properties: BTreeMap<&'a str, &'a RawValue>,
        }
        let Envelope { properties } = serde_json::from_str(&json).expect("stdio input object");
        let bytes = json.as_bytes();
        let (before, after) = match properties.get("outputContentFormat") {
            Some(format) => {
                let offset = format.get().as_ptr() as usize - bytes.as_ptr() as usize;
                (&bytes[..offset], &bytes[offset + NULL..])
            }
            None => (bytes, &[][..]),
        };
        Self {
            before_format: Encoded::new(before, properties["inputs"], shared),
            after_format: after.into(),
            digest: Sha256::digest(bytes).into(),
            length: Length::new(&json),
        }
    }

    pub fn write(&self, out: &mut Vec<u8>, property: Option<&Payload>) {
        self.before_format.write(out);
        if let Some(property) = property {
            out.extend_from_slice(property.raw.get().as_bytes());
        }
        out.extend_from_slice(&self.after_format);
    }
}
