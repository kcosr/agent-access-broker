//! One-way return of a consuming refresh's successor for revocation.
//!
//! The serving owner creates a permit in the same transaction as the encrypted
//! slot attempt. Installation consumes that permit before committing. If a
//! sender loses authority, the sole operation available through `Deposit`
//! appends sealed bytes to an existing permit. It cannot end an active family,
//! change the grant or send to a provider. A current owner independently
//! closes the family and consumes the result with its revocation update.

mod crypto;
mod storage;

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::driver::{DriverError, Transaction};
use crate::ManagedStoreError;

pub(crate) use crypto::Successor;
pub(crate) use storage::{candidates, lock, rewrap};

pub(crate) const DDL: &str = include_str!("late_return/schema.sql");

/// These errors carry no token, envelope, capability or database fields.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("refresh return storage failure")]
    Driver(#[from] DriverError),
    #[error("invalid refresh return record")]
    Invalid,
    #[error("refresh return is no longer current")]
    Stale,
    #[error("refresh return encryption failed")]
    Crypto(#[source] ManagedStoreError),
}

/// These fields, together with the attempt identity, are authenticated data.
/// Never change their serialization without a new payload version.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Binding {
    pub(crate) deployment_id: Uuid,
    pub(crate) holder_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) owner: String,
    pub(crate) registration: String,
    pub(crate) fingerprint: String,
    pub(crate) slot_generation: String,
    pub(crate) connection_id: String,
    pub(crate) family_id: String,
    pub(crate) profile: String,
    pub(crate) material_version: String,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Identity {
    pub(crate) attempt_id: Uuid,
    pub(crate) binding: Binding,
    pub(crate) successor_material_version: Uuid,
    pub(crate) successor_access_version: Uuid,
    issued_key_id: String,
    capability_hash: [u8; 32],
    issued_at: DateTime<Utc>,
}

impl Identity {
    pub(crate) fn attempt_until(&self) -> i64 {
        self.issued_at.timestamp() + 45
    }
}

/// The original sender alone has the random capability. The database only
/// retains its digest. Do not implement Debug, Clone or Serialize.
pub(crate) struct Permit {
    pub(crate) identity: Identity,
    capability: Zeroizing<[u8; 32]>,
    /// Bound local retries even when PostgreSQL is unreachable. Only the
    /// PostgreSQL clock, sampled under the permit lock, can accept a result.
    retry_until: tokio::time::Instant,
}

/// A lock collision can be retried. A missing, spent, expired or mismatched
/// permit is a definitive refusal, never evidence of installation or rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DepositStatus {
    Accepted,
    Busy,
    Refused,
}

/// This can be handed to a bounded finalizer with no active term.
pub(crate) struct Deposit {
    identity: Identity,
    capability: Zeroizing<[u8; 32]>,
    envelope: Envelope,
    pub(crate) retry_until: tokio::time::Instant,
}

impl Deposit {
    pub(crate) fn attempt_id(&self) -> Uuid {
        self.identity.attempt_id
    }
}

struct Envelope {
    key_id: String,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

/// Created only after locking and reading back in a later statement. A result
/// can outlive its deposit deadline. A missing result at that deadline means
/// the caller must keep the family's remote disposition unconfirmed.
pub(crate) struct Locked<'a> {
    tx: &'a Transaction,
    pub(crate) identity: Identity,
    pub(crate) now: DateTime<Utc>,
    pub(crate) deposit_expired: bool,
    receipt_valid: bool,
    envelope: Option<Envelope>,
}

impl Locked<'_> {
    pub(crate) fn has_result(&self) -> bool {
        self.envelope.is_some()
    }
}

#[cfg(test)]
mod tests;
