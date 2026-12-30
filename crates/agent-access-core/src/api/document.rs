//! Response-owned JSON pieces. Cloning a byte range never retains a provider,
//! caller, runtime, or the rest of a service.
use bytes::Bytes;
use serde::Serialize;
use serde_json::value::RawValue;
use std::sync::Arc;

const CHUNK: usize = 16 * 1024;

#[derive(Clone)]
pub(super) struct SendVariant {
    pub bytes: Bytes,
    pub offsets: Arc<[usize]>,
}

struct Raw(Arc<RawValue>);

impl AsRef<[u8]> for Raw {
    fn as_ref(&self) -> &[u8] {
        self.0.get().as_bytes()
    }
}

enum Piece {
    Fixed(Bytes),
    Raw(Raw),
    Indexed(SendVariant, usize),
}

/// A selected document. All serialization and length checks finish before the
/// HTTP body is constructed. A failed check leaves `len()` unavailable.
pub struct JsonDocument {
    parts: Vec<Piece>,
    length: Option<usize>,
}

impl Default for JsonDocument {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonDocument {
    pub fn new() -> Self {
        Self {
            parts: Vec::new(),
            length: Some(0),
        }
    }

    pub fn len(&self) -> Option<usize> {
        self.length
    }

    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    pub fn push(&mut self, bytes: Bytes) {
        self.length = self.length.and_then(|n| n.checked_add(bytes.len()));
        self.parts.push(Piece::Fixed(bytes));
    }

    pub fn literal(&mut self, text: &'static str) {
        self.push(Bytes::from_static(text.as_bytes()));
    }

    /// Encode a small request-dependent field, e.g. the caller identity.
    pub fn json<T: Serialize + ?Sized>(&mut self, value: &T) {
        match serde_json::to_vec(value) {
            Ok(bytes) => self.push(bytes.into()),
            Err(_) => self.length = None,
        }
    }

    pub fn raw(&mut self, json: Arc<RawValue>) {
        self.length = self.length.and_then(|n| n.checked_add(json.get().len()));
        self.parts.push(Piece::Raw(Raw(json)));
    }

    pub(super) fn variant(&mut self, variant: &SendVariant, index: usize) {
        if variant.offsets.is_empty() || index == 0 {
            self.push(variant.bytes.clone());
            return;
        }
        self.length = self.length.and_then(|n| {
            let extra = variant.offsets.len().checked_mul(index.ilog10() as usize)?;
            n.checked_add(variant.bytes.len())?.checked_add(extra)
        });
        self.parts.push(Piece::Indexed(variant.clone(), index));
    }

    /// Consume one piece at a time under transport backpressure. Even a schema
    /// with thousands of local references has one shared offset table and
    /// just one decimal replacement per active reader.
    pub fn into_chunks(self) -> impl Iterator<Item = Bytes> + Send + 'static {
        self.parts.into_iter().flat_map(|piece| {
            let (bytes, offsets, replacement) = match piece {
                Piece::Fixed(bytes) => (bytes, None, Bytes::new()),
                Piece::Raw(raw) => (Bytes::from_owner(raw), None, Bytes::new()),
                Piece::Indexed(variant, index) => (
                    variant.bytes,
                    Some(variant.offsets),
                    Bytes::from(index.to_string()),
                ),
            };
            let mut start = 0;
            let mut position = 0;
            std::iter::from_fn(move || {
                if start == bytes.len() {
                    return None;
                }
                let next = offsets
                    .as_ref()
                    .and_then(|offsets| offsets.get(position))
                    .copied()
                    .unwrap_or(bytes.len());
                if start == next {
                    start += 1;
                    position += 1;
                    return Some(replacement.clone());
                }
                let end = start.saturating_add(CHUNK).min(next);
                let chunk = bytes.slice(start..end);
                start = end;
                Some(chunk)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_share_the_selected_bytes_and_release_them_in_order() {
        let raw: Arc<RawValue> = RawValue::from_string(format!("\"{}\"", "x".repeat(CHUNK)))
            .unwrap()
            .into();
        let first = raw.get().as_ptr();
        let mut doc = JsonDocument::new();
        doc.raw(raw.clone());
        doc.literal(" ");
        let mut chunks = doc.into_chunks();
        let first_chunk = chunks.next().unwrap();
        assert_eq!(first_chunk.len(), CHUNK);
        assert_eq!(first_chunk.as_ptr(), first);
        drop(first_chunk);
        assert_eq!(chunks.next().unwrap().len(), 2);
        assert_eq!(chunks.next().unwrap().as_ref(), b" ");
        assert_eq!(Arc::strong_count(&raw), 1);
    }

    #[test]
    fn failed_serialization_or_length_overflow_is_sticky() {
        let mut doc = JsonDocument::new();
        doc.length = Some(usize::MAX);
        doc.literal(",");
        doc.json(&true);
        assert_eq!(doc.len(), None);
        let mut doc = JsonDocument::new();
        doc.json(&std::collections::BTreeMap::from([((true, false), true)]));
        doc.literal("}");
        assert_eq!(doc.len(), None);
    }
}
