//! Stdio uses the same relocated input as HTTP for most actions, with one
//! extra description. Without HTTP, references can differ as well. Byte
//! offsets can split UTF-8, so the parts are always written as bytes.
use super::*;

#[derive(Debug)]
pub(super) struct LocalInput {
    before_format: Encoded,
    after_format: Box<[u8]>,
    pub digest: [u8; 32],
    pub length: Length,
}

/// Copy literals up to `at`, then the matching source range. Runs are
/// ordered in both encodings and share a single literal buffer.
#[derive(Debug)]
struct Run {
    at: usize,
    start: usize,
    len: usize,
}

#[derive(Debug)]
enum Encoded {
    Whole(Box<[u8]>),
    Shared {
        source: Arc<RawValue>,
        runs: Box<[Run]>,
        literals: Box<[u8]>,
    },
}

fn suffix(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

impl Encoded {
    fn new(schema: &[u8], inputs: &RawValue, source: &Arc<RawValue>) -> Self {
        // The catalog already owns inputs of at least 1 KiB. Within these
        // schemas even short runs can pay for their three offsets.
        const MIN_RUN: usize = 128;
        let bytes = inputs.get().as_bytes();
        let old = source.get().as_bytes();
        if bytes.len().min(old.len()) < 1024 {
            return Self::Whole(schema.into());
        }
        // The input is borrowed from this exact encoded schema.
        let offset = bytes.as_ptr() as usize - schema.as_ptr() as usize;
        let prefix = bytes.iter().zip(old).take_while(|(a, b)| a == b).count();
        let tail = suffix(&bytes[prefix..], &old[prefix..]);
        let mut literals = Vec::new();
        let mut runs = Vec::new();
        let mut next = 0;
        let mut share = |dest: usize, start: usize, len: usize| {
            if len != 0 {
                literals.extend_from_slice(&schema[next..offset + dest]);
                runs.push(Run {
                    at: literals.len(),
                    start,
                    len,
                });
                next = offset + dest + len;
            }
        };
        if prefix + tail >= MIN_RUN {
            share(0, 0, prefix);
        }
        // Relocation inserts a path after each local reference's '#'.
        // Split only the unmatched middle at those hints. A literal or
        // removed reference can misalign the hints, but only byte-equal
        // stretches are shared. Each byte is examined a bounded number of
        // times, with at most eight interior runs per KiB.
        let end = bytes.len() - tail;
        let old_end = old.len() - tail;
        if end.min(old_end) - prefix >= MIN_RUN {
            fn boundaries(
                s: &str,
                prefix: usize,
                limit: usize,
            ) -> impl Iterator<Item = usize> + '_ {
                s.match_indices(r##""$ref":"#"##)
                    .map(|(i, key)| i + key.len())
                    .skip_while(move |&i| i <= prefix)
                    .take_while(move |&i| i < limit)
                    .chain(std::iter::once(limit))
            }
            let (mut a, mut b) = (prefix, prefix);
            for (i, j) in
                boundaries(inputs.get(), prefix, end).zip(boundaries(source.get(), prefix, old_end))
            {
                if (i - a).min(j - b) >= MIN_RUN {
                    let len = suffix(&bytes[a..i], &old[b..j]);
                    if len >= MIN_RUN {
                        share(i - len, j - len, len);
                    }
                }
                (a, b) = (i, j);
            }
        }
        if prefix + tail >= MIN_RUN {
            share(end, old_end, tail);
        }
        if runs.is_empty() {
            return Self::Whole(schema.into());
        }
        literals.extend_from_slice(&schema[next..]);
        Self::Shared {
            source: source.clone(),
            runs: runs.into(),
            literals: literals.into(),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Whole(bytes) => out.extend_from_slice(bytes),
            Self::Shared {
                source,
                runs,
                literals,
            } => {
                let source = source.get().as_bytes();
                let mut previous = 0;
                for run in runs {
                    out.extend_from_slice(&literals[previous..run.at]);
                    out.extend_from_slice(&source[run.start..run.start + run.len]);
                    previous = run.at;
                }
                out.extend_from_slice(&literals[previous..]);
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

#[test]
fn dense_references_share_most_bytes_and_tolerate_a_removed_reference() {
    let fields = (0..64)
        .map(|i| serde_json::json!({"$ref":"#/$defs/text","description":format!("{i} {}", "🪴".repeat(96))}))
        .collect::<Vec<_>>();
    let schema = serde_json::json!({"$defs":{"text":{"type":"string"}},"allOf":fields});
    let source: Arc<RawValue> = to_raw_value(&schema).unwrap().into();
    for remove in [false, true] {
        let mut value = schema.clone();
        if remove {
            value["allOf"].as_array_mut().unwrap().remove(5);
        }
        let count = crate::api::relocate_local_schema_refs(&mut value, "#/properties/inputs");
        assert_eq!(count, if remove { 63 } else { 64 });
        let inputs = to_raw_value(&value).unwrap();
        let expected = inputs.get().as_bytes();
        let encoded = Encoded::new(expected, &inputs, &source);
        let mut output = Vec::new();
        encoded.write(&mut output);
        assert_eq!(output, expected);
        if !remove {
            let Encoded::Shared { runs, literals, .. } = encoded else {
                panic!("dense input was copied");
            };
            let stored = literals.len() + std::mem::size_of_val(runs.as_ref());
            assert!(stored < expected.len() / 4);
        }
    }
}
