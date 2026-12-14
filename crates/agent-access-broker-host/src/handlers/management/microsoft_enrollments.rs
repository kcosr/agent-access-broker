//! Pending Microsoft identity reservations, separate from established login methods.
use super::common::{
    Id, ManagementAccess, ManagementContext, check_ids,
    management_committed_write_audit_completion, management_context,
    management_pre_audited_success_response, management_store_call,
    management_store_error_response, management_success_response, management_write_audit_preflight,
};
use crate::state::AppState;
use agent_access_core::{
    ManagedStoreError, MicrosoftEnrollmentCancelRequest, MicrosoftEnrollmentCreate,
    MicrosoftEnrollmentCreateRequest, MicrosoftEnrollmentRecord, MicrosoftEnrollmentUpdateRequest,
    ObjectOnly,
};
use axum::Json;
use axum::extract::{ConnectInfo, Path, RawQuery, State};
use axum::http::HeaderMap;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::Instrument;
use tracing::instrument::WithSubscriber;
use url::form_urlencoded;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UpdateBody {
    enrollment_id: String,
    expected_revision: u64,
    email: String,
}

struct CancelQuery {
    enrollment_id: String,
    expected_revision: u64,
}

pub(super) fn audit_target(enrollment: &MicrosoftEnrollmentRecord) -> Value {
    json!({
        "principal": enrollment.principal_id,
        "provider": "microsoft",
        "tenantId": enrollment.tenant_id,
        "enrollmentId": enrollment.enrollment_id,
        "revision": enrollment.revision,
    })
}

pub(crate) async fn inspect(
    State(state): State<AppState>,
    Path(principal): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = "admin.principals.login_methods.oidc.microsoft.enrollment.inspect";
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
    let target = Some(json!({"principal": principal, "provider": "microsoft"}));
    match management_store_call(&context, move |store| async move {
        store.microsoft_enrollment(&principal).await
    })
    .await
    {
        Ok(enrollment) => {
            management_success_response(&context, operation, target, json!(enrollment)).await
        }
        Err(error) => management_store_error_response(&context, operation, target, error).await,
    }
}

enum Mutation {
    Create(MicrosoftEnrollmentCreate),
    Update(UpdateBody),
    Cancel(CancelQuery),
}

impl Mutation {
    fn operation(&self) -> &'static str {
        match self {
            Self::Create(_) => "admin.principals.login_methods.oidc.microsoft.enrollment.create",
            Self::Update(_) => "admin.principals.login_methods.oidc.microsoft.enrollment.update",
            Self::Cancel(_) => "admin.principals.login_methods.oidc.microsoft.enrollment.cancel",
        }
    }
}

pub(crate) async fn create(
    State(state): State<AppState>,
    Path(principal): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(ObjectOnly(body)): Json<ObjectOnly<MicrosoftEnrollmentCreate>>,
) -> Response {
    write(state, principal, remote, headers, Mutation::Create(body)).await
}

pub(crate) async fn update(
    State(state): State<AppState>,
    Path(principal): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(ObjectOnly(body)): Json<ObjectOnly<UpdateBody>>,
) -> Response {
    write(state, principal, remote, headers, Mutation::Update(body)).await
}

pub(crate) async fn cancel(
    State(state): State<AppState>,
    Path(principal): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let operation = "admin.principals.login_methods.oidc.microsoft.enrollment.cancel";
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
    let target = Some(json!({"principal": principal, "provider": "microsoft"}));
    if let Err(response) =
        management_write_audit_preflight(&context, operation, target.clone()).await
    {
        return *response;
    }
    let query = match cancel_query(query.as_deref()) {
        Ok(query) => query,
        Err(error) => {
            return management_store_error_response(&context, operation, target, error).await;
        }
    };
    write_admitted(state, context, principal, target, Mutation::Cancel(query)).await
}

fn cancel_query(raw_query: Option<&str>) -> Result<CancelQuery, ManagedStoreError> {
    let invalid = || {
        ManagedStoreError::InputInvalid(
            "query requires exactly one enrollmentId UUID and one positive expectedRevision".into(),
        )
    };
    let mut enrollment_id = None;
    let mut expected_revision = None;
    for (key, value) in form_urlencoded::parse(raw_query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "enrollmentId" if enrollment_id.is_none() => {
                let id = uuid::Uuid::parse_str(&value).map_err(|_| invalid())?;
                if id.to_string() != value.as_ref() {
                    return Err(invalid());
                }
                enrollment_id = Some(value.into_owned());
            }
            "expectedRevision" if expected_revision.is_none() => {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(invalid());
                }
                expected_revision = Some(
                    value
                        .parse::<u64>()
                        .ok()
                        .filter(|revision| *revision > 0)
                        .ok_or_else(invalid)?,
                );
            }
            _ => return Err(invalid()),
        }
    }
    Ok(CancelQuery {
        enrollment_id: enrollment_id.ok_or_else(invalid)?,
        expected_revision: expected_revision.ok_or_else(invalid)?,
    })
}

async fn write(
    state: AppState,
    principal: String,
    remote: SocketAddr,
    headers: HeaderMap,
    mutation: Mutation,
) -> Response {
    let operation = mutation.operation();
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
    // Neither preflight nor completion carries the match email or supplied claims.
    let target = Some(json!({"principal": principal, "provider": "microsoft"}));
    if let Err(response) =
        management_write_audit_preflight(&context, operation, target.clone()).await
    {
        return *response;
    }
    write_admitted(state, context, principal, target, mutation).await
}

async fn write_admitted(
    state: AppState,
    context: ManagementContext,
    principal: String,
    target: Option<Value>,
    mutation: Mutation,
) -> Response {
    let operation = mutation.operation();
    let actor = context.identity.principal.clone();
    let cancelled = matches!(mutation, Mutation::Cancel(_));
    committed_mutation(
        state,
        context,
        operation,
        target,
        cancelled,
        move |runtime| async move {
            perform_mutation(runtime, principal, actor, mutation, cancelled).await
        },
    )
    .await
}

async fn perform_mutation(
    runtime: agent_access_core::BrokerRuntime,
    principal: String,
    actor: String,
    mutation: Mutation,
    cancelled: bool,
) -> Result<MicrosoftEnrollmentRecord, ManagedStoreError> {
    let store = runtime
        .managed_store()
        .ok_or_else(|| ManagedStoreError::Unavailable("managed store is unavailable".into()))?;
    let provider_generation = if cancelled {
        None
    } else {
        if runtime.config().identity.authority != "managed" {
            return Err(ManagedStoreError::InputInvalid(
                "Microsoft enrollment requires identity.authority = managed".into(),
            ));
        }
        Some(
            store
                .oidc_provider_state()
                .await?
                .ok_or(ManagedStoreError::OidcProviderUnavailable)?
                .config_generation,
        )
    };
    match mutation {
        Mutation::Create(body) => {
            store
                .create_microsoft_enrollment(MicrosoftEnrollmentCreateRequest {
                    principal_id: principal,
                    email: body.email,
                    provider_generation: provider_generation.expect("create provider generation"),
                    actor,
                })
                .await
        }
        Mutation::Update(body) => {
            store
                .update_microsoft_enrollment(MicrosoftEnrollmentUpdateRequest {
                    principal_id: principal,
                    enrollment_id: body.enrollment_id,
                    expected_revision: body.expected_revision,
                    email: body.email,
                    provider_generation: provider_generation.expect("update provider generation"),
                    actor,
                })
                .await
        }
        Mutation::Cancel(body) => {
            store
                .cancel_microsoft_enrollment(MicrosoftEnrollmentCancelRequest {
                    principal_id: principal,
                    enrollment_id: body.enrollment_id,
                    expected_revision: body.expected_revision,
                    actor,
                })
                .await
        }
    }
}

pub(crate) async fn committed_mutation<F, Fut>(
    state: AppState,
    context: ManagementContext,
    operation: &'static str,
    target: Option<Value>,
    cancelled: bool,
    mutate: F,
) -> Response
where
    F: FnOnce(agent_access_core::BrokerRuntime) -> Fut + Send + 'static,
    Fut: Future<Output = Result<MicrosoftEnrollmentRecord, ManagedStoreError>> + Send + 'static,
{
    let context = Arc::new(context);
    let owner_context = context.clone();
    let owner_target = target.clone();
    // Keep the write and its transaction-captured completion audit alive after
    // disconnect; serialize the database commit with configuration publication.
    let owner = crate::state::spawn_with_permit(
        async move {
            let context = owner_context;
            let result = state
                .reloadable
                .token_store_call_from_snapshot(context.snapshot.clone(), mutate)
                .await;
            match result {
                Ok(enrollment) => {
                    management_committed_write_audit_completion(
                        &context,
                        operation,
                        Some(audit_target(&enrollment)),
                    )
                    .await;
                    management_pre_audited_success_response(
                        &context,
                        operation,
                        owner_target,
                        if cancelled {
                            json!({"cancelled": true})
                        } else {
                            json!(enrollment)
                        },
                    )
                }
                Err(error) => {
                    management_store_error_response(&context, operation, owner_target, error).await
                }
            }
        }
        .in_current_span()
        .with_current_subscriber(),
    );
    match owner.await {
        Ok(response) => response,
        Err(_) => {
            management_store_error_response(
                &context,
                operation,
                target,
                ManagedStoreError::Unavailable("Microsoft enrollment mutation owner failed".into()),
            )
            .await
        }
    }
}
