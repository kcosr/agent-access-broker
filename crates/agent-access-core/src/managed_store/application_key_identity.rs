//! Application keys identified through the trusted fingerprint forwarding path.
use super::*;

pub(super) async fn resolve(
    directory_on: bool,
    conn: &Session,
    fingerprint: &str,
    policy: &AccountUsernamePolicy,
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
) -> Result<IdentityProofResolution, ManagedStoreError> {
    let record = access_keys::token_by(conn, "broker_tools_fingerprint", fingerprint)
        .await?
        .filter(|record| record.origin == AccessKeyOrigin::Application)
        .ok_or(ManagedStoreError::AttestedIdentityDenied)?;
    let now = Utc::now();
    // Admission and proof comparison both run the complete current active test.
    // This is a read only: unlike the resolution endpoint it records no use.
    if !matches!(
        access_keys::evaluate(
            directory_on,
            conn,
            policy,
            access_key_types,
            registration,
            &record,
            now
        )
        .await?,
        AccessKeyResolution::Active(_)
    ) {
        return Err(ManagedStoreError::AttestedIdentityDenied);
    }
    let access = application_access::key_access(conn, &record.key_id, &normalized_timestamp(now))
        .await?
        .filter(|access| access.enabled)
        .ok_or(ManagedStoreError::AttestedIdentityDenied)?;
    let terms = registration(&access.application_id)
        .filter(|current| current.application_id == access.application_id)
        .and_then(|current| current.terms)
        .ok_or(ManagedStoreError::AttestedIdentityDenied)?;
    let (principal, gate) = eligible_human(conn, &record.principal_id).await?;
    let scopes = application_access::token_scopes(&terms, access.read_only);
    let proof = AttestedIdentityProof {
        principal_id: record.principal_id,
        gate_incarnation: gate.incarnation,
        gate_version: gate.version,
        read_only: terms.read_only || access.read_only,
        kind: AttestedIdentityKind::ApplicationKey {
            fingerprint: fingerprint.into(),
            key_id: record.key_id,
            application_id: access.application_id,
            access_id: access.access_id,
            access_version: access.version,
            limits_digest: sha256_hex(scopes.to_string().as_bytes()),
        },
    };
    Ok((principal, proof, Some(scopes)))
}
