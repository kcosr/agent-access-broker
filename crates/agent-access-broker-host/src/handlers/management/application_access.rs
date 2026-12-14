//! A person's access for registered applications: the consent page's
//! request and decision, the person's own list, and per-principal
//! administration. None of the personal routes is gated by self-service.
use super::admin::deserialize_present;
use super::audit_actions::{ADMIN_APPLICATION_GRANTS_DELETE, APPLICATIONS_GRANTS_REMOVE};
use super::common::*;
use super::identity_access::{
    IdentityMutationOutcome, committed_identity_mutation, invalid_input, parse_body,
};
use super::policy::expected_version_query;
use crate::handlers::applications::{application_redirect, issuer};
use crate::state::AppState;
use agent_access_core::{
    ApplicationAccessRecord, ApplicationAccessUpdate, ApplicationClientType,
    ApplicationConnectLevel, ManagedStoreError, RegisteredApplications,
    is_application_local_redirect_uri,
};
use agent_access_provider::ReasonCode;
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::OnceLock};

/// An access with its application's current registration.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccessResponse {
    #[serde(flatten)]
    access: ApplicationAccessRecord,
    application_name: Option<String>,
    application_available: bool,
    client_type: Option<ApplicationClientType>,
    connect: Option<ApplicationConnectLevel>,
    effective_read_only: bool,
}

fn response(
    access: ApplicationAccessRecord,
    applications: &RegisteredApplications,
) -> AccessResponse {
    let application = applications.get(&access.application_id);
    let connect = application.map(|application| application.connect());
    let client_type = application
        .map(|application| application.client_type())
        .or_else(|| {
            let rotates = access.grants.first()?.rotates;
            access
                .grants
                .iter()
                .all(|grant| grant.rotates == rotates)
                .then_some(if rotates {
                    ApplicationClientType::Public
                } else {
                    ApplicationClientType::Confidential
                })
        });
    AccessResponse {
        application_name: application.map(|application| application.display_name().to_string()),
        application_available: application.is_some(),
        client_type,
        effective_read_only: access.read_only || connect == Some(ApplicationConnectLevel::ReadOnly),
        connect,
        access,
    }
}

/// The audited settings of an access.
fn settings(access: &ApplicationAccessRecord) -> Value {
    json!({"enabled": access.enabled, "readOnly": access.read_only, "version": access.version})
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DecisionBody {
    decision: ConsentDecision,
    /// The account the page showed the request to. The decision is refused
    /// when another account's session sends it.
    principal_id: String,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ConsentDecision {
    Approve,
    Cancel,
}

/// A partial settings change; at least one setting is required.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PatchBody {
    #[serde(default, deserialize_with = "deserialize_present")]
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_present")]
    read_only: Option<bool>,
    expected_version: i64,
}

/// Account actions that require a signed-in browser session.
async fn browser_account_context(
    state: &AppState,
    remote: SocketAddr,
    headers: &HeaderMap,
    operation: &str,
    message: &str,
) -> Result<ManagementContext, Box<Response>> {
    let context =
        management_context(state, remote, headers, operation, ManagementAccess::Account).await?;
    if context.browser_session.is_none() {
        return Err(Box::new(
            management_context_error_response(
                &context,
                StatusCode::FORBIDDEN,
                operation,
                ReasonCode::ManagementDenied,
                message,
                None,
            )
            .await,
        ));
    }
    Ok(context)
}

async fn consent_context(
    state: &AppState,
    remote: SocketAddr,
    headers: &HeaderMap,
    operation: &str,
) -> Result<ManagementContext, Box<Response>> {
    browser_account_context(
        state,
        remote,
        headers,
        operation,
        "application authorization requires a signed-in browser session",
    )
    .await
}

async fn hasher_unavailable(context: &ManagementContext, operation: &str) -> Response {
    management_context_error_response(
        context,
        StatusCode::SERVICE_UNAVAILABLE,
        operation,
        ReasonCode::EncryptionKeyMissing,
        "broker token hash key is not configured",
        None,
    )
    .await
}

pub(crate) async fn authorization_inspect(
    State(state): State<AppState>,
    Path(request): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = "applications.authorizations.inspect";
    let context = match consent_context(&state, remote, &headers, operation).await {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let Some(hasher) = context.snapshot.runtime.broker_token_hasher().cloned() else {
        return hasher_unavailable(&context, operation).await;
    };
    let applications = context.snapshot.runtime.applications().clone();
    let access_key_types = context.snapshot.runtime.access_key_types().clone();
    let principal = context.identity.principal.clone();
    let read = management_store_call(&context, move |store| async move {
        let pending = store
            .application_authorization_request(&hasher, &request)
            .await?;
        // Resolve the original client ID against this generation.
        let application = applications
            .resolve_client_id(&pending.client_id)
            .ok_or(ManagedStoreError::ApplicationAuthorizationInvalid)?;
        let registration = application.registration_for_client(&pending.client_id);
        if !pending.matches_registration(&registration) {
            return Err(ManagedStoreError::ApplicationAuthorizationInvalid);
        }
        let connect = application.connect();
        let denial = store
            .application_connect_denial(
                &principal,
                application.id(),
                connect != ApplicationConnectLevel::None,
            )
            .await?;
        let narrowed = store
            .list_application_access(&principal)
            .await?
            .into_iter()
            .any(|access| access.application_id == pending.application_id && access.read_only);
        let key_types: Vec<_> = application
            .access_key_types()
            .iter()
            .map(|id| {
                let kind = access_key_types
                    .get(id)
                    .expect("validated application access key type");
                json!({"id": kind.id, "displayName": kind.display_name})
            })
            .collect();
        let mut result = json!({
            "applicationId": application.id(),
            "applicationName": application.display_name(),
            "connect": connect,
            "readOnly": narrowed || connect == ApplicationConnectLevel::ReadOnly,
            "accessKeyTypes": key_types,
            "canConnect": denial.is_none(),
            "denialReason": denial,
            "expiresAt": pending.expires_at,
        });
        if application.client_type() == ApplicationClientType::Public {
            let redirect = &pending.parameters.redirect_uri;
            let uri = url::Url::parse(redirect)
                .map_err(|_| ManagedStoreError::ApplicationAuthorizationInvalid)?;
            let kind = if is_application_local_redirect_uri(redirect) {
                "local"
            } else {
                "address"
            };
            result["clientType"] = json!(ApplicationClientType::Public);
            if let Some(client_id) = registration.client_id {
                result["clientId"] = json!(client_id);
            }
            result["returnTo"] = json!({
                "kind": kind,
                "host": uri.host_str().ok_or(ManagedStoreError::ApplicationAuthorizationInvalid)?,
            });
        }
        Ok(result)
    })
    .await;
    match read {
        Ok(result) => {
            let target = Some(json!({"applicationId": result["applicationId"]}));
            management_success_response(&context, operation, target, result).await
        }
        Err(error) => management_store_error_response(&context, operation, None, error).await,
    }
}

pub(crate) async fn authorization_decide(
    State(state): State<AppState>,
    Path(request): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operation = "applications.authorizations.decide";
    let context = match consent_context(&state, remote, &headers, operation).await {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let Some(DecisionBody {
        decision,
        principal_id,
    }) = parse_body(&body)
    else {
        return invalid_input(
            &context,
            operation,
            None,
            "request body requires decision (approve or cancel) and principalId",
        )
        .await;
    };
    // The page decided for the account it displayed. A session that has
    // since become another account's must read the request again.
    if principal_id != context.identity.principal {
        return management_context_error_response(
            &context,
            StatusCode::CONFLICT,
            operation,
            ReasonCode::VersionConflict,
            "the signed-in account is not the one this request was shown to; read the request again",
            Some(json!({"decision": decision})),
        )
        .await;
    }
    let Some(hasher) = context.snapshot.runtime.broker_token_hasher().cloned() else {
        return hasher_unavailable(&context, operation).await;
    };
    let target = Some(json!({"decision": decision}));
    if let Err(response) =
        management_write_audit_preflight(&context, operation, target.clone()).await
    {
        return *response;
    }
    // The reload fence keeps these registrations current for the decision,
    // which the store checks the request's application and redirect URI
    // against before it approves or returns anything.
    let applications = context.snapshot.runtime.applications().clone();
    let issuer = issuer(&context.snapshot);
    let principal = context.identity.principal.clone();
    committed_identity_mutation(state, context, operation, target, move |store| async move {
        let issuer = issuer
            .as_deref()
            .ok_or(ManagedStoreError::ApplicationAuthorizationInvalid)?;
        let identified_client = OnceLock::new();
        let decided = store
            .decide_application_authorization(
                &hasher,
                &request,
                &principal,
                &|client_id| {
                    let application = applications.resolve_client_id(client_id)?;
                    let registration = application.registration_for_client(client_id);
                    if let Some(client_id) = &registration.client_id {
                        identified_client.get_or_init(|| (application.id(), client_id.clone()));
                    }
                    Some(registration)
                },
                decision == ConsentDecision::Approve,
            )
            .await;
        let decided = match decided {
            Err(error @ ManagedStoreError::ApplicationAccessDenied(_)) => {
                let Some((application_id, client_id)) = identified_client.into_inner() else {
                    return Err(error);
                };
                return Ok(IdentityMutationOutcome::Refused {
                    error,
                    audit_target: json!({
                        "applicationId": application_id,
                        "clientId": client_id,
                        "decision": decision,
                    }),
                });
            }
            result => result?,
        };
        let parameters = &decided.parameters;
        let outcome = match &decided.code {
            Some(code) => ("code", code.as_str()),
            None => ("error", "access_denied"),
        };
        let redirect_to = application_redirect(
            &parameters.redirect_uri,
            issuer,
            outcome,
            parameters.state.as_deref(),
        )
        .ok_or(ManagedStoreError::ApplicationAuthorizationInvalid)?;
        let mut completion = json!({
            "principal": principal,
            "applicationId": decided.application_id,
            "decision": decision,
            "accessId": decided.access.as_ref().map(|access| access.access_id.as_str()),
        });
        if let Some(client_id) = decided.client_id.as_deref() {
            completion["clientId"] = json!(client_id);
        }
        Ok(IdentityMutationOutcome::Committed(
            json!({"decision": decision, "redirectTo": redirect_to}),
            completion,
        ))
    })
    .await
}

pub(crate) async fn list_own(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = "applications.access.list";
    let context = match management_context(
        &state,
        remote,
        &headers,
        operation,
        ManagementAccess::Account,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let principal = context.identity.principal.clone();
    list(&context, operation, None, principal, true).await
}

/// A principal's application access. The person's own list holds only what
/// is connected; an administrator also sees an access kept, disconnected,
/// for its restriction.
async fn list(
    context: &ManagementContext,
    operation: &str,
    target: Option<Value>,
    principal: String,
    connected_only: bool,
) -> Response {
    let applications = context.snapshot.runtime.applications().clone();
    match management_store_call(context, move |store| async move {
        store.list_application_access(&principal).await
    })
    .await
    {
        Ok(records) => {
            let access = records
                .into_iter()
                .filter(|access| access.connected || !connected_only)
                .map(|access| response(access, &applications))
                .collect::<Vec<_>>();
            management_success_response(context, operation, target, json!({"access": access})).await
        }
        Err(error) => management_store_error_response(context, operation, target, error).await,
    }
}

pub(crate) async fn remove_own(
    State(state): State<AppState>,
    Path(access): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = "applications.access.remove";
    let context = match management_context(
        &state,
        remote,
        &headers,
        operation,
        ManagementAccess::Account,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let principal = context.identity.principal.clone();
    let target = Some(json!({"principal": principal, "accessId": access}));
    if let Err(response) =
        management_write_audit_preflight(&context, operation, target.clone()).await
    {
        return *response;
    }
    committed_identity_mutation(state, context, operation, target, move |store| async move {
        // The person ends their consent. A row an administrator restricted
        // stays, disconnected, so removing it cannot lift the restriction.
        let (removed, row_removed) = store
            .disconnect_application_access(&principal, &access, &principal)
            .await?;
        let after = (!row_removed).then(|| settings(&removed));
        let completion = json!({"principal": removed.principal_id, "accessId": removed.access_id,
            "applicationId": removed.application_id, "before": settings(&removed), "after": after,
            "connected": false});
        Ok((json!({"removed": true}), completion))
    })
    .await
}

pub(crate) async fn remove_own_grant(
    State(state): State<AppState>,
    Path((access, grant)): Path<(String, String)>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = APPLICATIONS_GRANTS_REMOVE;
    let context = match browser_account_context(
        &state,
        remote,
        &headers,
        operation,
        "removing a sign-in requires a signed-in browser session",
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };
    if let Err(response) = check_ids(
        &context,
        operation,
        &[
            Id::CanonicalUuid("accessId", &access),
            Id::CanonicalUuid("grantId", &grant),
        ],
    )
    .await
    {
        return *response;
    }
    let principal = context.identity.principal.clone();
    remove_grant(state, context, operation, principal, access, grant).await
}

pub(crate) async fn admin_list(
    State(state): State<AppState>,
    Path(principal): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = "admin.principals.application_access.list";
    let context = match management_context(
        &state,
        remote,
        &headers,
        operation,
        ManagementAccess::AdminRead,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };
    if let Err(response) = check_ids(&context, operation, &[Id::Principal(&principal)]).await {
        return *response;
    }
    let target = Some(json!({"principal": principal}));
    list(&context, operation, target, principal, false).await
}

pub(crate) async fn admin_patch(
    State(state): State<AppState>,
    Path((principal, access)): Path<(String, String)>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operation = "admin.principals.application_access.patch";
    let context = match management_context(
        &state,
        remote,
        &headers,
        operation,
        ManagementAccess::AdminWrite,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };
    if let Err(response) = check_ids(&context, operation, &[Id::Principal(&principal)]).await {
        return *response;
    }
    let target = Some(json!({"principal": principal, "accessId": access}));
    let body: PatchBody = match parse_body(&body) {
        Some(body) => body,
        None => {
            return invalid_input(
                &context,
                operation,
                target,
                "request body requires boolean enabled or readOnly and a positive expectedVersion",
            )
            .await;
        }
    };
    if body.enabled.is_none() && body.read_only.is_none() {
        return invalid_input(
            &context,
            operation,
            target,
            "request body requires at least one of enabled or readOnly",
        )
        .await;
    }
    if body.expected_version < 1 {
        return invalid_input(
            &context,
            operation,
            target,
            "expectedVersion must be a positive integer",
        )
        .await;
    }
    if let Err(response) =
        management_write_audit_preflight(&context, operation, target.clone()).await
    {
        return *response;
    }
    let applications = context.snapshot.runtime.applications().clone();
    let actor = context.identity.principal.clone();
    committed_identity_mutation(state, context, operation, target, move |store| async move {
        let update = ApplicationAccessUpdate {
            enabled: body.enabled,
            read_only: body.read_only,
        };
        // The store reads both states in its transaction; a no-op keeps the version.
        let (before, after) = store
            .update_application_access(&principal, &access, update, body.expected_version, &actor)
            .await?;
        let completion = json!({"principal": after.principal_id, "accessId": after.access_id,
            "applicationId": after.application_id, "before": settings(&before),
            "after": settings(&after)});
        Ok((json!(response(after, &applications)), completion))
    })
    .await
}

pub(crate) async fn admin_delete(
    State(state): State<AppState>,
    Path((principal, access)): Path<(String, String)>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let operation = "admin.principals.application_access.delete";
    let context = match management_context(
        &state,
        remote,
        &headers,
        operation,
        ManagementAccess::AdminWrite,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };
    if let Err(response) = check_ids(&context, operation, &[Id::Principal(&principal)]).await {
        return *response;
    }
    let target = Some(json!({"principal": principal, "accessId": access}));
    let Some(expected_version) = expected_version_query(query.as_deref())
        .ok()
        .flatten()
        .filter(|version| *version > 0)
    else {
        return invalid_input(
            &context,
            operation,
            target,
            "query requires exactly one positive expectedVersion",
        )
        .await;
    };
    if let Err(response) =
        management_write_audit_preflight(&context, operation, target.clone()).await
    {
        return *response;
    }
    let actor = context.identity.principal.clone();
    committed_identity_mutation(state, context, operation, target, move |store| async move {
        let removed = store
            .remove_application_access(&principal, &access, expected_version, &actor)
            .await?;
        let completion = json!({"principal": removed.principal_id, "accessId": removed.access_id,
            "applicationId": removed.application_id, "before": settings(&removed), "after": null});
        Ok((json!({"removed": true}), completion))
    })
    .await
}

pub(crate) async fn admin_delete_grant(
    State(state): State<AppState>,
    Path((principal, access, grant)): Path<(String, String, String)>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = ADMIN_APPLICATION_GRANTS_DELETE;
    let context = match management_context(
        &state,
        remote,
        &headers,
        operation,
        ManagementAccess::AdminWrite,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };
    if let Err(response) = check_ids(
        &context,
        operation,
        &[
            Id::Principal(&principal),
            Id::CanonicalUuid("accessId", &access),
            Id::CanonicalUuid("grantId", &grant),
        ],
    )
    .await
    {
        return *response;
    }
    remove_grant(state, context, operation, principal, access, grant).await
}

async fn remove_grant(
    state: AppState,
    context: ManagementContext,
    operation: &'static str,
    principal: String,
    access: String,
    grant: String,
) -> Response {
    let mut target = json!({"accessId": access, "grantId": grant});
    if operation == ADMIN_APPLICATION_GRANTS_DELETE {
        target["principal"] = json!(principal);
    }
    let target = Some(target);
    if let Err(response) =
        management_write_audit_preflight(&context, operation, target.clone()).await
    {
        return *response;
    }
    let actor = context.identity.principal.clone();
    committed_identity_mutation(state, context, operation, target, move |store| async move {
        let removed = store
            .remove_application_grant(&principal, &access, &grant, &actor)
            .await?;
        let mut completion = json!({
            "principal": removed.access.principal_id,
            "applicationId": removed.access.application_id,
            "accessId": removed.access.access_id,
            "grantId": grant,
            "revokedTokens": removed.revoked_tokens,
            "connected": !removed.disconnected,
            "accessRemoved": removed.row_removed,
        });
        if let Some(client_id) = removed
            .access
            .grants
            .iter()
            .find(|record| record.grant_id == grant)
            .and_then(|record| record.client_id.as_deref())
        {
            completion["clientId"] = json!(client_id);
        }
        Ok((json!({"removed": true}), completion))
    })
    .await
}
