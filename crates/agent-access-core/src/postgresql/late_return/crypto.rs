use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Payload},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{Deposit, Envelope, Error, Identity, Locked, Permit};
use crate::{CredentialKeyRing, managed_store::oauth_revocation::cipher};

const AAD_DOMAIN: &str = "broker-oauth-refresh-return";
const MAX_CIPHERTEXT: usize = 132 * 1024;

/// Only token material for an already-ended family. Never an installable
/// grant. Only the serving revocation worker decrypts this payload.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Successor {
    pub(crate) refresh: Option<String>,
    pub(crate) access: String,
}

impl Drop for Successor {
    fn drop(&mut self) {
        self.refresh.zeroize();
        self.access.zeroize();
    }
}

impl Successor {
    fn validate(&self) -> Result<(), Error> {
        let valid = |token: &str| {
            (1..=32_768).contains(&token.len()) && !token.chars().any(char::is_control)
        };
        if valid(&self.access) && self.refresh.as_deref().is_none_or(valid) {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}

impl Identity {
    fn aad(&self, key_id: &str) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&(AAD_DOMAIN, 1, self, key_id)).map_err(|_| Error::Invalid)
    }

    fn encrypt(
        &self,
        ring: &CredentialKeyRing,
        key_id: &str,
        value: &Successor,
    ) -> Result<Envelope, Error> {
        value.validate()?;
        let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::Invalid)?);
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let cipher: Aes256Gcm = cipher(ring, key_id).map_err(Error::Crypto)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &bytes,
                    aad: &self.aad(key_id)?,
                },
            )
            .map_err(|_| Error::Invalid)?;
        if ciphertext.len() > MAX_CIPHERTEXT {
            return Err(Error::Invalid);
        }
        Ok(Envelope {
            key_id: key_id.into(),
            nonce,
            ciphertext,
        })
    }

    fn decrypt(&self, ring: &CredentialKeyRing, sealed: &Envelope) -> Result<Successor, Error> {
        if !(17..=MAX_CIPHERTEXT).contains(&sealed.ciphertext.len()) {
            return Err(Error::Invalid);
        }
        let bytes = Zeroizing::new(
            cipher(ring, &sealed.key_id)
                .map_err(Error::Crypto)?
                .decrypt(
                    Nonce::from_slice(&sealed.nonce),
                    Payload {
                        msg: &sealed.ciphertext,
                        aad: &self.aad(&sealed.key_id)?,
                    },
                )
                .map_err(|_| Error::Invalid)?,
        );
        let crate::ObjectOnly(value): crate::ObjectOnly<Successor> =
            serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        value.validate()?;
        Ok(value)
    }
}

impl Permit {
    /// Seal once. A retry of the deposit sends exactly the same bytes.
    pub(crate) fn seal(
        self,
        ring: &CredentialKeyRing,
        tokens: &Successor,
    ) -> Result<Deposit, Error> {
        let envelope = self
            .identity
            .encrypt(ring, &self.identity.issued_key_id, tokens)?;
        Ok(Deposit {
            identity: self.identity,
            capability: self.capability,
            retry_until: self.retry_until,
            envelope,
        })
    }
}

impl Locked<'_> {
    pub(crate) fn successor(&self, ring: &CredentialKeyRing) -> Result<Option<Successor>, Error> {
        if !self.receipt_valid {
            return Err(Error::Invalid);
        }
        self.envelope
            .as_ref()
            .map(|sealed| self.identity.decrypt(ring, sealed))
            .transpose()
    }

    pub(super) fn reencrypt(&self, ring: &CredentialKeyRing, to: &str) -> Result<Envelope, Error> {
        let value = self.successor(ring)?.ok_or(Error::Stale)?;
        self.identity.encrypt(ring, to, &value)
    }
}
