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
    let access = application_access::key_access(conn, &record.key_id)
        .await?
        .filter(|access| access.enabled)
        .ok_or(ManagedStoreError::AttestedIdentityDenied)?;
    let terms = access_keys::confidential_application_terms(registration, &access.application_id)
        .ok_or(ManagedStoreError::AttestedIdentityDenied)?;
    let (principal, gate) = eligible_human(conn, &record.principal_id).await?;
    let (scopes, proof) = access_keys::build_application_key_proof(
        &terms,
        record.principal_id,
        gate.incarnation,
        gate.version,
        fingerprint.into(),
        record.key_id,
        access.access_id,
        access.read_only,
        access.version,
    );
    Ok((principal, proof, Some(scopes)))
}
