use chrono::{DateTime, Utc};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use tokio_postgres::{
    Row,
    types::{FromSqlOwned, Type},
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{Binding, Deposit, DepositStatus, Envelope, Error, Identity, Locked, Permit};
use crate::{
    CredentialKeyRing,
    postgresql::driver::{Class, Driver, Transaction},
};

fn field<T: FromSqlOwned>(row: &Row, name: &str) -> Result<T, Error> {
    row.try_get(name).map_err(|_| Error::Invalid)
}

fn array<const N: usize>(row: &Row, name: &str) -> Result<[u8; N], Error> {
    field::<Vec<u8>>(row, name)?
        .try_into()
        .map_err(|_| Error::Invalid)
}

impl Permit {
    /// Called from the guarded transaction storing the encrypted slot attempt.
    /// The caller has already registered its flight with the supervisor.
    pub(crate) async fn issue(
        tx: &Transaction,
        binding: Binding,
        attempt_id: Uuid,
        ring: &CredentialKeyRing,
    ) -> Result<Self, Error> {
        if tx.class() != Class::Exclusive {
            return Err(Error::Invalid);
        }
        let mut capability = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *capability);
        let capability_hash: [u8; 32] = Sha256::digest(&capability[..]).into();
        let successor_material_version = Uuid::new_v4();
        let successor_access_version = Uuid::new_v4();
        let issued_key_id = ring.active_key_id().to_owned();
        let row = tx
            .query_typed_one(
                "WITH stamp AS MATERIALIZED (
                 SELECT clock_timestamp() AS issued_at
             )
             INSERT INTO main.oauth_refresh_permits (
                 attempt_id, deployment_id, holder_id, generation, owner_principal_id,
                 registration_id, config_fingerprint, slot_generation, connection_id,
                 family_id, permission_profile, material_version,
                 successor_material_version, successor_access_version, issued_key_id,
                 capability_hash, issued_at, attempt_until, accept_until
             )
             SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,
                    issued_at,issued_at+interval '45 seconds',issued_at+interval '5 minutes'
             FROM stamp RETURNING issued_at",
                &[
                    (&attempt_id, Type::UUID),
                    (&binding.deployment_id, Type::UUID),
                    (&binding.holder_id, Type::UUID),
                    (&binding.generation, Type::INT8),
                    (&binding.owner, Type::TEXT),
                    (&binding.registration, Type::TEXT),
                    (&binding.fingerprint, Type::TEXT),
                    (&binding.slot_generation, Type::TEXT),
                    (&binding.connection_id, Type::TEXT),
                    (&binding.family_id, Type::TEXT),
                    (&binding.profile, Type::TEXT),
                    (&binding.material_version, Type::TEXT),
                    (&successor_material_version, Type::UUID),
                    (&successor_access_version, Type::UUID),
                    (&issued_key_id, Type::TEXT),
                    (&&capability_hash[..], Type::BYTEA),
                ],
            )
            .await?;
        Ok(Self {
            identity: Identity {
                attempt_id,
                binding,
                successor_material_version,
                successor_access_version,
                issued_key_id,
                capability_hash,
                issued_at: field(&row, "issued_at")?,
            },
            capability,
            retry_until: Instant::now() + std::time::Duration::from_secs(300),
        })
    }

    /// Pair this with the original owner's proven outcome under the same
    /// transaction. A delivered, expired or superseded permit cannot install.
    pub(crate) async fn finish(&self, tx: &Transaction) -> Result<(), Error> {
        let locked = lock(tx, self.identity.attempt_id)
            .await?
            .ok_or(Error::Stale)?;
        if locked.identity != self.identity || locked.deposit_expired || locked.envelope.is_some() {
            return Err(Error::Stale);
        }
        locked.consume().await
    }
}

impl Deposit {
    /// This is the only statement a displaced sender may submit. Its evidence
    /// cannot authorize a grant. The CTE samples the clock only after locking
    /// the permit, so an on-time insert remains eligible across a delayed commit.
    /// A snapshot match without a lock is a transient collision. Match every
    /// immutable field again when locking. Only the receipt clock sampled
    /// afterwards can authorize a deposit.
    pub(crate) async fn submit(
        &self,
        driver: &Driver,
        deadline: Instant,
    ) -> Result<DepositStatus, Error> {
        let tx = driver.begin_until(Class::Auxiliary, deadline).await?;
        let inserted = self.append(&tx).await?;
        tx.commit().await?;
        Ok(inserted)
    }

    pub(super) async fn append(&self, tx: &Transaction) -> Result<DepositStatus, Error> {
        if tx.class() != Class::Auxiliary {
            return Err(Error::Invalid);
        }
        let id = &self.identity;
        let b = &id.binding;
        let row = tx
            .query_typed_one(
                "WITH candidate AS MATERIALIZED (
                 SELECT *
                 FROM main.oauth_refresh_permits
                 WHERE attempt_id=$1 AND deployment_id=$2 AND holder_id=$3 AND generation=$4
                   AND owner_principal_id=$5 AND registration_id=$6 AND config_fingerprint=$7
                   AND slot_generation=$8 AND connection_id=$9 AND family_id=$10
                   AND permission_profile=$11 AND material_version=$12
                   AND successor_material_version=$13 AND successor_access_version=$14
                   AND issued_key_id=$15 AND capability_hash=sha256($16)
                   AND issued_at=$17 AND octet_length($18)=12
                   AND octet_length($19) BETWEEN 17 AND 135168
             ), allowed AS MATERIALIZED (
                 SELECT p.attempt_id,p.issued_key_id,p.issued_at,p.accept_until
                 FROM main.oauth_refresh_permits p
                 JOIN candidate c ON c.attempt_id=p.attempt_id AND p=c
                 FOR UPDATE OF p SKIP LOCKED
             ), sampled AS MATERIALIZED (
                 SELECT *,clock_timestamp() AS received_at FROM allowed
             ), appended AS (
                 INSERT INTO main.oauth_refresh_results
                     (attempt_id,payload_version,key_id,nonce,ciphertext,received_at)
                 SELECT attempt_id,1,issued_key_id,$18,$19,received_at FROM sampled
                 WHERE received_at>=issued_at AND received_at<accept_until
                 ON CONFLICT (attempt_id) DO NOTHING RETURNING attempt_id
             )
             SELECT CASE WHEN EXISTS (SELECT 1 FROM appended) THEN 'accepted'
                         WHEN EXISTS (
                             SELECT 1 FROM allowed a
                               JOIN main.oauth_refresh_results r USING (attempt_id)
                             WHERE r.payload_version=1 AND r.key_id=a.issued_key_id
                               AND r.nonce=$18 AND r.ciphertext=$19
                               AND r.received_at>=a.issued_at AND r.received_at<a.accept_until
                         ) THEN 'accepted'
                         WHEN EXISTS (SELECT 1 FROM candidate)
                          AND NOT EXISTS (SELECT 1 FROM allowed) THEN 'busy'
                         ELSE 'refused' END AS status",
                &[
                    (&id.attempt_id, Type::UUID),
                    (&b.deployment_id, Type::UUID),
                    (&b.holder_id, Type::UUID),
                    (&b.generation, Type::INT8),
                    (&b.owner, Type::TEXT),
                    (&b.registration, Type::TEXT),
                    (&b.fingerprint, Type::TEXT),
                    (&b.slot_generation, Type::TEXT),
                    (&b.connection_id, Type::TEXT),
                    (&b.family_id, Type::TEXT),
                    (&b.profile, Type::TEXT),
                    (&b.material_version, Type::TEXT),
                    (&id.successor_material_version, Type::UUID),
                    (&id.successor_access_version, Type::UUID),
                    (&self.envelope.key_id, Type::TEXT),
                    (&&self.capability[..], Type::BYTEA),
                    (&id.issued_at, Type::TIMESTAMPTZ),
                    (&&self.envelope.nonce[..], Type::BYTEA),
                    (&self.envelope.ciphertext, Type::BYTEA),
                ],
            )
            .await?;
        match field::<String>(&row, "status")?.as_str() {
            "accepted" => Ok(DepositStatus::Accepted),
            "busy" => Ok(DepositStatus::Busy),
            "refused" => Ok(DepositStatus::Refused),
            _ => Err(Error::Invalid),
        }
    }
}

/// Every caller uses a serving or maintenance writer transaction. Skip a
/// concurrent sender rather than holding the owner lock waiting on it. Read
/// the child row in a subsequent READ COMMITTED statement with a fresh snapshot.
pub(crate) async fn lock(tx: &Transaction, attempt_id: Uuid) -> Result<Option<Locked<'_>>, Error> {
    if !matches!(tx.class(), Class::Exclusive | Class::Offline) {
        return Err(Error::Invalid);
    }
    let params = [(
        &attempt_id as &(dyn tokio_postgres::types::ToSql + Sync),
        Type::UUID,
    )];
    if tx
        .query_typed_opt(
            "SELECT 1 FROM main.oauth_refresh_permits WHERE attempt_id=$1 FOR UPDATE SKIP LOCKED",
            &params,
        )
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let row = tx
        .query_typed_one(
            "SELECT p.*,clock_timestamp() AS db_now,
                r.payload_version,r.key_id,r.nonce,r.ciphertext,r.received_at
         FROM main.oauth_refresh_permits p
         LEFT JOIN main.oauth_refresh_results r USING (attempt_id)
         WHERE p.attempt_id=$1",
            &params,
        )
        .await?;
    let issued_at: DateTime<Utc> = field(&row, "issued_at")?;
    let accept_until: DateTime<Utc> = field(&row, "accept_until")?;
    let now: DateTime<Utc> = field(&row, "db_now")?;
    // Always expose the immutable attempt. A corrupted result may be
    // quarantined or explicitly abandoned, but cannot block expiry of the
    // independently verified active predecessor.
    let mut receipt_valid = true;
    let envelope = if let Some(received) = field::<Option<DateTime<Utc>>>(&row, "received_at")? {
        receipt_valid = received >= issued_at
            && received < accept_until
            && field::<i32>(&row, "payload_version")? == 1;
        Some(Envelope {
            key_id: field(&row, "key_id")?,
            nonce: array(&row, "nonce")?,
            ciphertext: field(&row, "ciphertext")?,
        })
    } else {
        None
    };
    Ok(Some(Locked {
        tx,
        now,
        deposit_expired: now >= accept_until,
        receipt_valid,
        identity: Identity {
            attempt_id,
            binding: Binding {
                deployment_id: field(&row, "deployment_id")?,
                holder_id: field(&row, "holder_id")?,
                generation: field(&row, "generation")?,
                owner: field(&row, "owner_principal_id")?,
                registration: field(&row, "registration_id")?,
                fingerprint: field(&row, "config_fingerprint")?,
                slot_generation: field(&row, "slot_generation")?,
                connection_id: field(&row, "connection_id")?,
                family_id: field(&row, "family_id")?,
                profile: field(&row, "permission_profile")?,
                material_version: field(&row, "material_version")?,
            },
            successor_material_version: field(&row, "successor_material_version")?,
            successor_access_version: field(&row, "successor_access_version")?,
            issued_key_id: field(&row, "issued_key_id")?,
            capability_hash: array(&row, "capability_hash")?,
            issued_at,
        },
        envelope,
    }))
}

impl Locked<'_> {
    /// An unfilled permit still reserves the issuer's key. A received result
    /// reserves only its actual wrapping key, even after changing that key.
    pub(crate) fn required_key(&self) -> &str {
        self.envelope
            .as_ref()
            .map_or(&self.identity.issued_key_id, |e| &e.key_id)
    }

    /// The original authenticated identity and receipt time never change.
    pub(crate) async fn rewrap(&self, ring: &CredentialKeyRing, to: &str) -> Result<bool, Error> {
        let Some(old) = &self.envelope else {
            return Ok(false);
        };
        let new = self.reencrypt(ring, to)?;
        let updated = self
            .tx
            .execute_typed(
                "UPDATE main.oauth_refresh_results SET key_id=$2,nonce=$3,ciphertext=$4
             WHERE attempt_id=$1 AND key_id=$5 AND nonce=$6 AND ciphertext=$7",
                &[
                    (&self.identity.attempt_id, Type::UUID),
                    (&new.key_id, Type::TEXT),
                    (&&new.nonce[..], Type::BYTEA),
                    (&new.ciphertext, Type::BYTEA),
                    (&old.key_id, Type::TEXT),
                    (&&old.nonce[..], Type::BYTEA),
                    (&old.ciphertext, Type::BYTEA),
                ],
            )
            .await?;
        if updated != 1 {
            return Err(Error::Stale);
        }
        Ok(true)
    }

    /// The caller has already proved installation, recorded the historical
    /// disposition, or authorized retirement in this same outer transaction.
    pub(crate) async fn consume(self) -> Result<(), Error> {
        let count = self
            .tx
            .execute_typed(
                "DELETE FROM main.oauth_refresh_permits WHERE attempt_id=$1",
                &[(&self.identity.attempt_id, Type::UUID)],
            )
            .await?;
        if count != 1 {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

/// Candidate enumeration is advisory. Move the cursor past quarantined rows
/// and use lock() to decide each case under a fresh ownership check.
pub(crate) async fn candidates(tx: &Transaction, after: Option<Uuid>) -> Result<Vec<Uuid>, Error> {
    tx.query_typed(
        "SELECT p.attempt_id FROM main.oauth_refresh_permits p
         WHERE ($1 IS NULL OR p.attempt_id>$1)
           AND (p.attempt_until <= statement_timestamp() OR EXISTS
              (SELECT 1 FROM main.oauth_refresh_results r WHERE r.attempt_id=p.attempt_id))
         ORDER BY p.attempt_id LIMIT 32",
        &[(&after, Type::UUID)],
    )
    .await?
    .iter()
    .map(|row| field(row, "attempt_id"))
    .collect()
}

/// Rotation never changes the issuing key on a permit. An unused permit must
/// still count against that key, and a blocked deposit still owns its slot.
/// Advance this page's cursor past locked rows while counting only receipts
/// actually rewritten. Inventory is rechecked before retiring a key.
pub(crate) async fn rewrap(
    tx: &Transaction,
    ring: &CredentialKeyRing,
    from: &str,
    to: &str,
    after: Option<Uuid>,
    limit: usize,
) -> Result<(Option<Uuid>, usize, u64), Error> {
    let limit = i64::try_from(limit).map_err(|_| Error::Invalid)?;
    let rows = tx
        .query_typed(
            "SELECT attempt_id FROM main.oauth_refresh_results
             WHERE key_id=$1 AND ($2 IS NULL OR attempt_id>$2)
             ORDER BY attempt_id LIMIT $3",
            &[
                (&from, Type::TEXT),
                (&after, Type::UUID),
                (&limit, Type::INT8),
            ],
        )
        .await?;
    let visited = rows.len();
    let mut last = None;
    let mut written = 0;
    for row in rows {
        let id = field(&row, "attempt_id")?;
        last = Some(id);
        if let Some(received) = lock(tx, id).await?
            && received.required_key() == from
            && received.rewrap(ring, to).await?
        {
            written += 1;
        }
    }
    Ok((last, visited, written))
}
