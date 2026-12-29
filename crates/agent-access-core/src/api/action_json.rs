//! One encoded action or operation. Large identical input schemas can share
//! storage across capabilities, catalog, HTTP MCP, OpenAPI and JSON send.
//! Sharing is local to one action. The existing serializers are authoritative.
use super::JsonDocument;
use bytes::Bytes;
use serde::{Serialize, Serializer};
use serde_json::value::RawValue;
use std::{borrow::Cow, ops::Range, sync::Arc};

#[derive(Clone)]
pub struct ActionJson {
    value: Arc<RawValue>,
    surround: Option<(Bytes, Bytes)>,
}

impl ActionJson {
    pub(crate) fn whole(value: Box<RawValue>) -> Self {
        Self {
            value: value.into(),
            surround: None,
        }
    }

    /// Split only at an exact match. Relocated references and transformed
    /// uploads can have distinct encodings. A match in an example is fine
    /// too since every byte is re-emitted unchanged. Copy both small pieces
    /// so readers never hold on to the original, unsplit allocation.
    pub(crate) fn share(value: Box<RawValue>, input: &Arc<RawValue>) -> Self {
        // Tiny schemas cost less to keep inline than two allocations and
        // two extra body frames. This cutoff never affects the byte charge.
        if input.get().len() >= 1024
            && let Some((before, after)) = value.get().split_once(input.get())
        {
            return Self {
                value: input.clone(),
                surround: Some((
                    Bytes::copy_from_slice(before.as_bytes()),
                    Bytes::copy_from_slice(after.as_bytes()),
                )),
            };
        }
        Self::whole(value)
    }

    pub fn encoded_len(&self) -> usize {
        self.value.get().len() + self.surround.as_ref().map_or(0, |(a, b)| a.len() + b.len())
    }

    #[cfg(test)]
    pub(crate) fn shares_value_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.value, &other.value)
    }

    pub fn decode(&self) -> serde_json::Result<serde_json::Value> {
        serde_json::from_str(&self.text(None))
    }

    pub(crate) fn append(&self, document: &mut JsonDocument) {
        if let Some((before, after)) = &self.surround {
            document.push(before.clone());
            document.raw(self.value.clone());
            document.push(after.clone());
        } else {
            document.raw(self.value.clone());
        }
    }

    /// Only preparation and size-admitted MCP details need a contiguous
    /// action. Omit an unrequested result schema before allocating its bytes.
    pub(crate) fn text(&self, omit: Option<Range<usize>>) -> Cow<'_, str> {
        let raw = self.value.get();
        if self.surround.is_none() && omit.is_none() {
            return Cow::Borrowed(raw);
        }
        let (before, after) = self
            .surround
            .as_ref()
            .map_or((&[][..], &[][..]), |(a, b)| (&a[..], &b[..]));
        let omit = omit.unwrap_or(0..0);
        let mut bytes = Vec::with_capacity(self.encoded_len() - omit.len());
        let mut pos = 0;
        for part in [before, raw.as_bytes(), after] {
            bytes.extend_from_slice(&part[..omit.start.saturating_sub(pos).min(part.len())]);
            bytes.extend_from_slice(&part[omit.end.saturating_sub(pos).min(part.len())..]);
            pos += part.len();
        }
        Cow::Owned(String::from_utf8(bytes).expect("complete encoded JSON fields"))
    }
}

impl Serialize for ActionJson {
    // The HTTP paths append shared pieces directly. This owned serialization
    // is for small metadata envelopes and parity checks only. MCP takes out
    // the action list before serialization and admits its size separately.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.surround.is_none() {
            return self.value.serialize(serializer);
        }
        let json = self.text(None);
        let raw: &RawValue = serde_json::from_str(&json).map_err(serde::ser::Error::custom)?;
        raw.serialize(serializer)
    }
}
