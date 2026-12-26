use super::common::{
    ManagementAccess, ManagementContext, management_context, management_context_error_response,
    management_store_call, management_store_error_response, management_success_response,
};
use crate::handlers::spec::route_feature_available;
use crate::state::{AppState, MicrosoftOidcProviderRuntime};
use agent_access_core::{
    RouteFeature,
    microsoft_oidc::directory::{self, Collection, DirectoryError},
};
use agent_access_provider::ReasonCode;
use axum::{
    extract::{ConnectInfo, Path, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc};

async fn admit(
    state: &AppState,
    remote: SocketAddr,
    headers: &HeaderMap,
    operation: &str,
) -> Result<(ManagementContext, Arc<MicrosoftOidcProviderRuntime>), Box<Response>> {
    let context = management_context(
        state,
        remote,
        headers,
        operation,
        ManagementAccess::AdminWrite,
    )
    .await?;
    if !route_feature_available(&context.snapshot, RouteFeature::MicrosoftDirectory) {
        return Err(Box::new(
            management_context_error_response(
                &context,
                StatusCode::NOT_FOUND,
                operation,
                ReasonCode::ManagementDenied,
                "Microsoft directory is not enabled",
                None,
            )
            .await,
        ));
    }
    let Some(provider) = context.snapshot.microsoft_oidc.clone() else {
        return Err(Box::new(
            graph_error(&context, operation, DirectoryError::Unavailable, None).await,
        ));
    };
    Ok((context, provider))
}

pub(super) async fn graph_error(
    context: &ManagementContext,
    operation: &str,
    error: DirectoryError,
    target: Option<Value>,
) -> Response {
    let code = error.reason();
    let status = StatusCode::from_u16(code.http_status()).expect("valid reason status");
    management_context_error_response(
        context,
        status,
        operation,
        code,
        match error {
            DirectoryError::InvalidInput => "Invalid Microsoft directory object ID",
            DirectoryError::Unavailable => "Microsoft directory is unavailable",
            DirectoryError::NotFound => "Microsoft directory object was not found",
            DirectoryError::NotSecurityGroup => "Microsoft group is not a security group",
            DirectoryError::TooLarge => "Microsoft directory list exceeds its limit",
        },
        target,
    )
    .await
}

pub(crate) async fn users(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    search(state, remote, headers, query, Collection::Users).await
}
pub(crate) async fn groups(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    search(state, remote, headers, query, Collection::Groups).await
}

async fn search(
    state: AppState,
    remote: SocketAddr,
    headers: HeaderMap,
    raw: Option<String>,
    kind: Collection,
) -> Response {
    let operation = match kind {
        Collection::Users => "admin.directory.microsoft.users.search",
        Collection::Groups => "admin.directory.microsoft.groups.search",
    };
    let (context, provider) = match admit(&state, remote, &headers, operation).await {
        Ok(pair) => pair,
        Err(response) => return *response,
    };
    let mut params = url::form_urlencoded::parse(raw.as_deref().unwrap_or_default().as_bytes());
    let query = match (params.next(), params.next()) {
        (Some((key, value)), None)
            if key == "q"
                && !value.chars().any(char::is_control)
                && (2..=100).contains(&value.trim().chars().count()) =>
        {
            value.trim().to_owned()
        }
        _ => {
            return management_context_error_response(
                &context,
                StatusCode::BAD_REQUEST,
                operation,
                ReasonCode::InputInvalid,
                "q must be a single query of 2 to 100 characters",
                None,
            )
            .await;
        }
    };
    let results: Vec<Value> = match kind {
        Collection::Users => {
            let rows = match provider.search_users(&query).await {
                Ok(rows) => rows,
                Err(error) => return graph_error(&context, operation, error.kind, None).await,
            };
            let ids = rows
                .iter()
                .map(|user| (user.id.clone(), user.email()))
                .collect::<Vec<_>>();
            let tenant = provider.config().tenant_id().to_owned();
            let owners = match management_store_call(&context, move |store| async move {
                store.directory_owners(&tenant, &ids).await
            })
            .await
            {
                Ok(owners) => owners,
                Err(error) => {
                    return management_store_error_response(&context, operation, None, error).await;
                }
            };
            rows.into_iter()
                .map(|user| {
                    json!({
                        "objectId": user.id,
                        "displayName": user.name(),
                        "mail": user.email(),
                        "userPrincipalName": user.user_principal_name.as_deref().and_then(directory::display_name),
                        "accountEnabled": user.account_enabled,
                        "linkedPrincipalId": owners.get(&user.id),
                    })
                })
                .collect()
        }
        Collection::Groups => {
            let rows = match provider.search_groups(&query).await {
                Ok(rows) => rows,
                Err(error) => return graph_error(&context, operation, error.kind, None).await,
            };
            let ids = rows
                .iter()
                .map(|group| group.id.clone())
                .collect::<Vec<_>>();
            let owners = match management_store_call(&context, move |store| async move {
                store.directory_group_owners(&ids).await
            })
            .await
            {
                Ok(owners) => owners,
                Err(error) => {
                    return management_store_error_response(&context, operation, None, error).await;
                }
            };
            rows.into_iter()
                .map(|group| {
                    json!({
                        "objectId": group.id,
                        "displayName": group.name(),
                        "mappedGroupId": owners.get(&group.id),
                    })
                })
                .collect()
        }
    };
    management_success_response(&context, operation, None, json!({"results":results})).await
}

pub(crate) async fn members(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let operation = "admin.directory.microsoft.groups.members";
    let (context, provider) = match admit(&state, remote, &headers, operation).await {
        Ok(pair) => pair,
        Err(response) => return *response,
    };
    let Ok(id) = directory::object_id(&id) else {
        return management_context_error_response(
            &context,
            StatusCode::BAD_REQUEST,
            operation,
            ReasonCode::InputInvalid,
            "object_id must be a GUID",
            None,
        )
        .await;
    };
    let target = Some(json!({"objectId": id}));
    let (group, rows) = match provider.group_members(&id).await {
        Ok(result) => result,
        Err(error) => return graph_error(&context, operation, error.kind, target).await,
    };
    let ids = rows
        .iter()
        .map(|user| (user.id.clone(), user.email()))
        .collect::<Vec<_>>();
    let tenant = provider.config().tenant_id().to_owned();
    let owners = match management_store_call(&context, move |store| async move {
        store.directory_owners(&tenant, &ids).await
    })
    .await
    {
        Ok(owners) => owners,
        Err(error) => {
            return management_store_error_response(&context, operation, target, error).await;
        }
    };
    let members = rows
        .into_iter()
        .map(|user| {
            json!({
                "objectId": user.id,
                "displayName": user.name(),
                "mail": user.email(),
                "accountEnabled": user.account_enabled,
                "principalId": owners.get(&user.id),
            })
        })
        .collect::<Vec<_>>();
    management_success_response(
        &context,
        operation,
        target,
        json!({
            "group": {"objectId": group.id, "displayName": group.name()},
            "count": members.len(),
            "members": members,
        }),
    )
    .await
}

pub(super) fn person_id(id: &str) -> Result<String, agent_access_core::ManagedStoreError> {
    if id.trim().is_empty() || id.contains('@') {
        return Err(agent_access_core::ManagedStoreError::MicrosoftObjectIdRequired);
    }
    directory::object_id(id).map_err(|_| {
        agent_access_core::ManagedStoreError::InputInvalid(
            "Invalid Microsoft directory object ID".into(),
        )
    })
}

pub(super) async fn verify_person(
    context: &ManagementContext,
    operation: &str,
    id: &str,
    target: &Value,
) -> Result<agent_access_core::DirectoryPerson, Box<Response>> {
    let Some(provider) = &context.snapshot.microsoft_oidc else {
        return Err(Box::new(
            graph_error(
                context,
                operation,
                DirectoryError::Unavailable,
                Some(target.clone()),
            )
            .await,
        ));
    };
    let targets = match management_store_call(context, |store| async move {
        store.directory_mappings(None, true).await
    })
    .await
    {
        Ok(targets) => targets,
        Err(error) => {
            return Err(Box::new(
                management_store_error_response(context, operation, Some(target.clone()), error)
                    .await,
            ));
        }
    };
    match provider.verified_person(id, targets).await {
        Ok(person) => Ok(person),
        Err(failure) => {
            let mut target = target.clone();
            failure.mark_capacity_refusal(&mut target);
            Err(Box::new(
                graph_error(context, operation, failure.kind, Some(target)).await,
            ))
        }
    }
}

pub(super) async fn verify_group(
    context: &ManagementContext,
    operation: &str,
    id: &str,
) -> Result<directory::Group, Box<Response>> {
    let Some(provider) = context.snapshot.microsoft_oidc.as_ref() else {
        return Err(Box::new(
            graph_error(context, operation, DirectoryError::Unavailable, None).await,
        ));
    };
    let id = match directory::object_id(id) {
        Ok(id) => id,
        Err(_) => {
            return Err(Box::new(
                graph_error(context, operation, DirectoryError::InvalidInput, None).await,
            ));
        }
    };
    match provider.directory_group(&id).await {
        Ok(group) => Ok(group),
        Err(error) => Err(Box::new(
            graph_error(context, operation, error.kind, Some(json!({"objectId":id}))).await,
        )),
    }
}

pub(super) async fn refresh_link(
    state: &AppState,
    context: &ManagementContext,
    group: String,
    binding: String,
) {
    let result = async {
        let pass = crate::directory_refresh::read_mappings(
            &state.reloadable,
            &context.snapshot,
            Some(group),
            Some(binding.clone()),
        )
        .await?;
        crate::directory_refresh::apply_mappings(
            &state.reloadable,
            &context.snapshot,
            pass,
            context.identity.principal.clone(),
        )
        .await
    }
    .await;
    if let Err(error) = result {
        tracing::warn!(event="microsoft_directory_refresh_failed",bindingId=%binding,reasonCode=error.reason_code().as_str(),"Could not apply the saved mapping's initial refresh");
    }
}

pub(crate) async fn refresh(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(group): Path<String>,
) -> Response {
    let operation = "admin.groups.directory_refresh";
    let (context, _) = match admit(&state, remote, &headers, operation).await {
        Ok(pair) => pair,
        Err(response) => return *response,
    };
    if let Err(response) =
        super::common::check_ids(&context, operation, &[super::common::Id::Group(&group)]).await
    {
        return *response;
    }
    let target = Some(json!({"group":group}));
    let pass = match crate::directory_refresh::read_mappings(
        &state.reloadable,
        &context.snapshot,
        Some(group.clone()),
        None,
    )
    .await
    {
        Ok(pass) => pass,
        Err(error) => {
            return management_store_error_response(&context, operation, target, error).await;
        }
    };
    if let Err(response) = super::common::management_write_audit_preflight(
        &context,
        operation,
        Some(pass.audit_target(&group)),
    )
    .await
    {
        return *response;
    }
    match crate::directory_refresh::apply_mappings(
        &state.reloadable,
        &context.snapshot,
        pass,
        context.identity.principal.clone(),
    )
    .await
    {
        Ok(_) => match management_store_call(&context, move |store| async move {
            store.directory_mappings(Some(&group), false).await
        })
        .await
        {
            Ok(rows) => super::common::management_pre_audited_success_response(
                &context,
                operation,
                target,
                json!(rows),
            ),
            Err(error) => management_store_error_response(&context, operation, target, error).await,
        },
        Err(error) => management_store_error_response(&context, operation, target, error).await,
    }
}
