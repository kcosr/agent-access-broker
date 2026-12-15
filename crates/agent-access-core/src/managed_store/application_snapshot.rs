//! Narrow application edits only after determining which usable token
//! records changed. See `purge` for why retention cannot change a live grant's
//! mapping from Broker token to application.
use super::*;
use request_snapshot::Change;

/// Management changes can revoke all the access's active tokens or the
/// tokens for one grant, including when an access record is removed.
pub(super) async fn finish_access<T>(
    tx: Session,
    result: Result<T, ManagedStoreError>,
    principal: &str,
    access: &str,
    grant: Option<&str>,
) -> Result<T, ManagedStoreError> {
    if result.is_err() {
        return tx.finish(result).await;
    }
    match linked(&tx, principal, access, grant).await {
        Ok(change) => tx.changing(change).finish(result).await,
        Err(error) => tx.finish(Err(error)).await,
    }
}

/// Access and grant links on Broker tokens and forwarded application access
/// keys survive deletion of the linked records. They have indexes but no
/// owner-enforcing foreign key. Check both links under the writer guard,
/// including any credentials we just revoked, before attributing all edits to
/// the access owner. A mixed legacy link stays broad.
pub(super) async fn linked(
    tx: &Session,
    principal: &str,
    access: &str,
    grant: Option<&str>,
) -> Result<Change, ManagedStoreError> {
    let mixed: bool = tx
        .fetch_one(
            "SELECT EXISTS (SELECT FROM broker_tokens
           WHERE (application_access_id=$2 OR application_grant_id=$3)
             AND principal_id<>$1)
         OR EXISTS (SELECT FROM access_keys
           WHERE origin='application' AND broker_tools_fingerprint IS NOT NULL
             AND (application_access_id=$2 OR application_grant_id=$3)
             AND principal_id<>$1)",
            bind![principal, access, grant],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    Ok(if mixed {
        Change::All
    } else {
        Change::Principal(principal.to_owned())
    })
}

pub(super) async fn mint(
    tx: &Session,
    outcome: &Result<ApplicationMint, ApplicationGrantRefused>,
    confidential_code_exchange: bool,
    broker_tools_key: bool,
) -> Result<Change, ManagedStoreError> {
    match outcome {
        Ok(ApplicationMint::Broker(token)) => {
            let evicted = token
                .evicted_grant
                .as_ref()
                .filter(|g| g.revoked_tokens > 0);
            // The common refresh only inserts its new token. Even another
            // active token of this same person can stay in memory.
            // A confidential code exchange also replaces confidential grants.
            if token.replaced_tokens == 0
                && !token.ended_oldest_broker_token
                && evicted.is_none()
                && !confidential_code_exchange
            {
                return Ok(Change::Token(token.record.token_id.clone()));
            }
            let grant = evicted.map_or(&token.grant_id, |g| &g.grant_id);
            linked(
                tx,
                &token.access.principal_id,
                &token.access.access_id,
                Some(grant),
            )
            .await
        }
        Ok(ApplicationMint::AccessKey(minted)) => {
            // Minting a refresh-derived application key inserts one new key
            // without modifying or revoking any existing token or access key.
            // Plain access keys do not enter the request snapshot; Broker-tools
            // keys scope invalidation to the newly inserted key ID so existing
            // credentials of the same owner remain local.
            if broker_tools_key {
                Ok(Change::ApplicationKey(minted.issued.record.key_id.clone()))
            } else {
                Ok(Change::ApplicationRetention)
            }
        }
        Err(ApplicationGrantRefused {
            principal_id: Some(owner),
            access_id: Some(access),
            ended_grant: Some(grant),
            ..
        }) => linked(tx, owner, access, Some(&grant.grant_id)).await,
        // Request consumption and grant usage do not change the projection.
        // Only an accompanying purge may advance it.
        Err(ApplicationGrantRefused {
            ended_grant: None, ..
        }) => Ok(Change::ApplicationRetention),
        _ => Ok(Change::All),
    }
}

pub(super) async fn revocation(
    tx: &Session,
    outcome: &ApplicationRevocation,
) -> Result<Change, ManagedStoreError> {
    match outcome {
        ApplicationRevocation::AccessToken { token_id, .. } => Ok(Change::Token(token_id.clone())),
        ApplicationRevocation::AccessKey { key_id, .. } => {
            Ok(Change::ApplicationKey(key_id.clone()))
        }
        ApplicationRevocation::Access {
            access, grant_id, ..
        } => linked(tx, &access.principal_id, &access.access_id, Some(grant_id)).await,
        ApplicationRevocation::InstalledGrant {
            principal_id,
            access_id,
            grant_id,
            ..
        } => linked(tx, principal_id, access_id, Some(grant_id)).await,
        _ => Ok(Change::All),
    }
}
