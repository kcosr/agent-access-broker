//! The final SQLite release's authenticated row inventory. This module lives
//! inside managed_store so it can use the same private AAD codecs as the live
//! PostgreSQL store. None of the live queries, mutations or migrations run here.

use chrono::DateTime;
use rusqlite::{Connection, OptionalExtension, Row};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::{
    CredentialKeyRing, EncryptedCredentialRow, OidcProviderStateRecord,
    canonical_microsoft_enrollment_email, decrypt_execution_credential, has_access_key_prefix,
    identity_tokens, imported_store, oauth, oauth_revocation, oidc_membership_renewal,
    resource_attributes, validate_actor, validate_canonical_uuid, validate_safe_key_id,
    validate_sqlite_secret_ref_for_schema, validate_uuid_for_schema,
};
use crate::postgresql::import::ImportError;

type Result<T> = std::result::Result<T, ImportError>;

fn invalid<E>(_: E) -> ImportError {
    ImportError::Material
}

fn each(conn: &Connection, sql: &str, mut check: impl FnMut(&Row<'_>) -> Result<()>) -> Result<()> {
    let mut statement = conn.prepare(sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check(row)?;
    }
    Ok(())
}

pub(crate) fn verify(conn: &Connection, keys: Option<&CredentialKeyRing>) -> Result<()> {
    // Every required key is actually used. Disabled credentials retain their
    // historical metadata, while disabled resources still require their keys.
    let ring = || keys.ok_or(ImportError::Material);
    each(
        conn,
        "SELECT c.credential_id,c.owner_principal_id,c.owner_kind,c.service,c.name,c.profile,
                c.credential_kind,c.metadata_json,c.secret_backend,c.secret_ref,c.material_version,
                c.status,m.secret_ciphertext,m.secret_nonce,m.key_id
           FROM credentials c JOIN credential_secret_material m
             ON m.credential_id=c.credential_id AND m.secret_ref=c.secret_ref
          WHERE c.status='active'",
        |row| {
            let raw: &str = row.get_ref(7)?.as_str().map_err(invalid)?;
            let item = EncryptedCredentialRow {
                credential_id: row.get(0)?,
                owner_principal_id: row.get(1)?,
                owner_kind: row.get(2)?,
                service: row.get(3)?,
                name: row.get(4)?,
                profile: row.get(5)?,
                credential_kind: row.get(6)?,
                metadata: serde_json::from_str(raw).map_err(invalid)?,
                secret_backend: row.get(8)?,
                secret_ref: row.get(9)?,
                material_version: row.get(10)?,
                status: row.get(11)?,
                secret_ciphertext: row.get(12)?,
                secret_nonce: row.get(13)?,
                key_id: row.get(14)?,
            };
            if !crate::is_safe_identifier(&item.profile)
                || !matches!(
                    item.credential_kind.as_str(),
                    "basic_api_token" | "bearer_token"
                )
                || item.secret_backend != "sqlite_encrypted"
                || item.secret_nonce.len() != 12
                || item.secret_ciphertext.len() < 16
            {
                return Err(ImportError::Material);
            }
            validate_sqlite_secret_ref_for_schema(&item.secret_ref).map_err(invalid)?;
            validate_uuid_for_schema(&item.material_version, "credential material version")
                .map_err(invalid)?;
            validate_safe_key_id(&item.key_id).map_err(invalid)?;
            decrypt_execution_credential(ring()?, &item).map_err(invalid)?;
            Ok(())
        },
    )?;

    each(
        conn,
        "SELECT principal_id,key_id,nonce,ciphertext,fingerprint FROM principal_identity_tokens
         WHERE fingerprint IS NOT NULL",
        |row| {
            let principal: String = row.get(0)?;
            let key: String = row.get(1)?;
            let nonce: Vec<u8> = row.get(2)?;
            let ciphertext: Vec<u8> = row.get(3)?;
            let fingerprint: String = row.get(4)?;
            let token = Zeroizing::new(
                identity_tokens::decrypt(ring()?, &principal, &key, &nonce, &ciphertext)
                    .map_err(invalid)?,
            );
            if format!("sha256:{:x}", Sha256::digest(token.as_bytes())) != fingerprint
                || has_access_key_prefix(&token)
            {
                return Err(ImportError::Material);
            }
            Ok(())
        },
    )?;

    each(
        conn,
        "SELECT owner_principal_id,registration_id,generation,config_fingerprint,
                key_id,nonce,ciphertext
         FROM oauth_slots",
        |r| {
            let item = oauth::Row {
                owner: r.get(0)?,
                registration: r.get(1)?,
                generation: r.get(2)?,
                fingerprint: r.get(3)?,
                key: r.get(4)?,
                nonce: r.get(5)?,
                ciphertext: r.get(6)?,
            };
            oauth::decrypt(ring()?, &item).map_err(invalid)?;
            Ok(())
        },
    )?;
    each(
        conn,
        "SELECT revocation_id,owner_principal_id,registration_id,config_fingerprint,family_id,
                cause,state,refresh_attempt_id,due_at,key_id,nonce,ciphertext
           FROM oauth_revocations WHERE ciphertext IS NOT NULL",
        |r| {
            let item = oauth_revocation::StoredRow {
                id: r.get(0)?,
                owner: r.get(1)?,
                registration: r.get(2)?,
                fingerprint: r.get(3)?,
                family_id: r.get(4)?,
                cause: r.get(5)?,
                state: r.get(6)?,
                refresh_attempt: r.get(7)?,
                due_at: r.get(8)?,
                key: r.get(9)?,
                nonce: r.get(10)?,
                ciphertext: r.get(11)?,
            };
            oauth_revocation::decode(ring()?, item).map_err(invalid)?;
            Ok(())
        },
    )?;
    each(
        conn,
        "SELECT m.resource_id,r.resource_type,m.attribute_name,m.material_version,
                m.key_id,m.nonce,m.ciphertext
         FROM resource_secret_material m JOIN resources r ON r.resource_id=m.resource_id",
        |r| {
            let item = resource_attributes::AttributeRow {
                resource_id: r.get(0)?,
                resource_type: r.get(1)?,
                name: r.get(2)?,
                material_version: r.get(3)?,
                key_id: r.get(4)?,
                nonce: r.get(5)?,
                ciphertext: r.get(6)?,
            };
            resource_attributes::decrypt(ring()?, &item)
                .map_err(invalid)?
                .zeroize();
            Ok(())
        },
    )?;
    each(
        conn,
        "SELECT service,purpose,credential_kind,material_version,key_id,nonce,ciphertext
           FROM imported_secret_material",
        |r| {
            let item = imported_store::SecretRow {
                service: r.get(0)?,
                purpose: r.get(1)?,
                credential_kind: r.get(2)?,
                material_version: r.get(3)?,
                key_id: r.get(4)?,
                nonce: r.get(5)?,
                ciphertext: r.get(6)?,
            };
            imported_store::decrypt(ring()?, &item)
                .map_err(invalid)?
                .zeroize();
            Ok(())
        },
    )?;
    microsoft(conn, keys)
}

fn microsoft(conn: &Connection, keys: Option<&CredentialKeyRing>) -> Result<()> {
    let provider = conn
        .query_row(
            "SELECT provider_id,tenant_id,client_id,enabled,config_generation,config_fingerprint,
                external_membership_ttl_s,updated_at
         FROM oidc_provider_state WHERE provider_id='microsoft'",
            [],
            |r| {
                let generation: i64 = r.get(4)?;
                Ok(OidcProviderStateRecord {
                    provider_id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    client_id: r.get(2)?,
                    enabled: r.get(3)?,
                    config_generation: u64::try_from(generation)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(4, generation))?,
                    config_fingerprint: r.get(5)?,
                    external_membership_ttl_seconds: r.get::<_, Option<u32>>(6)?.map(u64::from),
                    updated_at: r.get(7)?,
                })
            },
        )
        .optional()?;
    each(
        conn,
        "SELECT enrollment_id,tenant_id,match_email,created_at,updated_at,created_by,updated_by
         FROM pending_microsoft_enrollments",
        |r| {
            let id: String = r.get(0)?;
            let tenant: String = r.get(1)?;
            let email: String = r.get(2)?;
            if provider.as_ref().is_none_or(|p| p.tenant_id != tenant)
                || validate_canonical_uuid(&id, "enrollmentId").is_err()
                || validate_canonical_uuid(&tenant, "tenantId").is_err()
                || canonical_microsoft_enrollment_email(&email).as_deref() != Some(&email)
                || DateTime::parse_from_rfc3339(&r.get::<_, String>(3)?).is_err()
                || DateTime::parse_from_rfc3339(&r.get::<_, String>(4)?).is_err()
                || validate_actor(&r.get::<_, String>(5)?).is_err()
                || validate_actor(&r.get::<_, String>(6)?).is_err()
            {
                return Err(ImportError::Integrity);
            }
            Ok(())
        },
    )?;
    each(
        conn,
        "SELECT r.login_method_id,r.token_version,r.state,r.ended_reason,r.payload_version,
                r.key_id,r.nonce,r.ciphertext,r.recorded_at,r.observation_iat,
                r.last_renewed_at,r.last_attempt_at,
                r.failure_count,r.last_failure_code,r.last_failure_at,
                r.next_attempt_after,r.updated_at,
                lm.method,lm.external_provider,lm.external_subject
         FROM oidc_membership_renewals r
         LEFT JOIN principal_login_methods lm USING(login_method_id)",
        |r| {
            let item = oidc_membership_renewal::StoredRow {
                login_method_id: r.get(0)?,
                token_version: r.get(1)?,
                state: r.get(2)?,
                ended_reason: r.get(3)?,
                payload_version: r.get(4)?,
                key_id: r.get(5)?,
                nonce: r.get(6)?,
                ciphertext: r.get(7)?,
                recorded_at: r.get(8)?,
                observation_iat: r.get(9)?,
                last_renewed_at: r.get(10)?,
                last_attempt_at: r.get(11)?,
                failure_count: r.get(12)?,
                last_failure_code: r.get(13)?,
                last_failure_at: r.get(14)?,
                next_attempt_after: r.get(15)?,
                updated_at: r.get(16)?,
                method: r.get(17)?,
                external_provider: r.get(18)?,
                external_subject: r.get(19)?,
            };
            item.record().map_err(invalid)?;
            if item.ciphertext.is_some() {
                item.material(
                    keys.ok_or(ImportError::Material)?,
                    provider.as_ref().ok_or(ImportError::Material)?,
                )
                .map_err(invalid)?;
            }
            Ok(())
        },
    )
}
