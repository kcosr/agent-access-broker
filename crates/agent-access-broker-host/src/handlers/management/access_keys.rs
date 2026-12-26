//! Access keys: a person's own, from a signed-in browser session, and an
//! administrator's, issued for a person or a service account and listed and
//! revoked across all accounts. An access key is for the services that
//! resolve it; nothing here makes the Broker accept one.
//!
//! The personal routes use `ManagementAccess::Account`: they depend on the
//! person's access key type setting, the type's `self_service` and the
//! person's username, not on self-service for the account or on any
//! service grant.
use super::common::*;
use super::identity_access::{committed_identity_mutation, invalid_input, parse_body};
use crate::state::AppState;
use agent_access_core::{
    AccessKeyListFilter, AccessKeyListPosition, AccessKeyRefusal, AccessKeyRefused,
    AdministratorAccessKeyRequest, BrokerRuntime, BrokerTokenHasher, IssuedAccessKey, ManagedStore,
    ManagedStoreError, PortalAccessKeyRequest, has_broker_secret_prefix, is_access_key_id,
    is_valid_access_key_lifetime,
};
use agent_access_provider::ReasonCode;
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::Instrument;
use tracing::instrument::WithSubscriber;
use url::form_urlencoded;

/// A request for a token: its name, the access key types it carries and how
/// long it lasts. A JSON object: an array of the same values in order is
/// not read as one.
#[derive(Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
struct IssueBody {
    name: String,
    access_key_types: Vec<String>,
    lifetime: String,
}
agent_access_core::deserialize_object_only!(IssueBody);

impl IssueBody {
    fn contains_secret(&self) -> bool {
        has_broker_secret_prefix(&self.name)
            || self
                .access_key_types
                .iter()
                .any(|id| has_broker_secret_prefix(id))
    }
}

const ISSUE_BODY_MESSAGE: &str = "request body requires name, accessKeyTypes (a list of access key type IDs) and lifetime (a duration string or never)";

/// A person's own routes require the browser session the store re-checks at
/// a mint: a bearer token, even the person's own, is refused.
async fn personal_context(
    state: &AppState,
    remote: SocketAddr,
    headers: &HeaderMap,
    operation: &str,
) -> Result<(ManagementContext, String), Box<Response>> {
    let context =
        management_context(state, remote, headers, operation, ManagementAccess::Account).await?;
    let Some(session) = context
        .browser_session
        .as_ref()
        .map(|session| session.token_id().to_string())
    else {
        let refused = AccessKeyRefused::new(AccessKeyRefusal::SessionRequired);
        return Err(Box::new(
            management_store_error_response(
                &context,
                operation,
                None,
                ManagedStoreError::AccessKeyRefused(refused),
            )
            .await,
        ));
    };
    Ok((context, session))
}

fn hasher(context: &ManagementContext) -> Option<BrokerTokenHasher> {
    context.snapshot.runtime.broker_token_hasher().cloned()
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

const LIST_DEFAULT_LIMIT: usize = 50;
const LIST_MAX_LIMIT: usize = 200;
const CURSOR_MAX_CHARS: usize = 4096;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListCursor {
    version: u8,
    operation: String,
    caller: String,
    principal: Option<String>,
    include_revoked: bool,
    include_expired: bool,
    #[serde(deserialize_with = "agent_access_core::object_only")]
    after: AccessKeyListPosition,
}

/// Why a list query is refused: a value-free message, or a principal in the
/// Broker secret namespace that is read only once it names an existing
/// principal, and is otherwise refused with the message.
enum ListRefusal {
    Invalid(String),
    Unchecked { principal: String, message: String },
}

impl ListRefusal {
    fn into_message(self) -> String {
        match self {
            Self::Invalid(message) | Self::Unchecked { message, .. } => message,
        }
    }
}

impl From<String> for ListRefusal {
    fn from(message: String) -> Self {
        Self::Invalid(message)
    }
}

impl From<&str> for ListRefusal {
    fn from(message: &str) -> Self {
        Self::Invalid(message.to_string())
    }
}

/// Reads a list query. A principal in the Broker secret namespace, from the
/// query or the cursor, is read only after a lookup finds it.
async fn checked_list_filter(
    context: &ManagementContext,
    raw_query: Option<&str>,
    principal: Option<String>,
    principal_parameter: bool,
    operation: &str,
) -> Result<AccessKeyListFilter, String> {
    let caller = context.identity.principal.as_str();
    let read = |checked: Option<&str>| {
        list_filter(
            raw_query,
            principal.clone(),
            principal_parameter,
            operation,
            caller,
            checked,
        )
    };
    let (id, message) = match read(None) {
        Ok(filter) => return Ok(filter),
        Err(ListRefusal::Invalid(message)) => return Err(message),
        Err(ListRefusal::Unchecked { principal, message }) => (principal, message),
    };
    if !is_identifier(context, IdKind::Principal, &id).await {
        return Err(message);
    }
    read(Some(&id)).map_err(ListRefusal::into_message)
}

/// A continuation carries the original selection, bound to its route and
/// caller. `checked` is a principal in the Broker secret namespace that is
/// known to exist.
fn list_filter(
    raw_query: Option<&str>,
    principal: Option<String>,
    principal_parameter: bool,
    operation: &str,
    caller: &str,
    checked: Option<&str>,
) -> Result<AccessKeyListFilter, ListRefusal> {
    let unchecked = |id: &str| has_broker_secret_prefix(id) && checked != Some(id);
    let mut filter = AccessKeyListFilter {
        principal_id: principal.clone(),
        ..Default::default()
    };
    let mut cursor = None;
    let mut limit = LIST_DEFAULT_LIMIT;
    let mut seen = Vec::new();
    for (key, value) in form_urlencoded::parse(raw_query.unwrap_or_default().as_bytes()) {
        if seen.contains(&key.to_string()) {
            return Err("a query parameter is duplicated".into());
        }
        let flag = |value: &str| -> Result<bool, String> {
            match value {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => Err("query flags must be true or false".into()),
            }
        };
        match key.as_ref() {
            "includeRevoked" => filter.include_revoked = flag(&value)?,
            "includeExpired" => filter.include_expired = flag(&value)?,
            "principal" if principal_parameter => {
                let message = "principal must be an identifier, not a Broker secret";
                if value.is_empty() {
                    return Err(message.into());
                }
                if unchecked(&value) {
                    return Err(ListRefusal::Unchecked {
                        principal: value.into_owned(),
                        message: message.into(),
                    });
                }
                filter.principal_id = Some(value.to_string());
            }
            "limit" => {
                limit = value
                    .parse::<usize>()
                    .ok()
                    .filter(|limit| (1..=LIST_MAX_LIMIT).contains(limit))
                    .ok_or("limit must be an integer from 1 to 200")?;
            }
            "cursor" => cursor = Some(value.into_owned()),
            _ => return Err("query parameter is not supported".into()),
        }
        seen.push(key.to_string());
    }
    if let Some(cursor) = cursor {
        if seen.iter().any(|name| name != "cursor" && name != "limit") {
            return Err("cursor may be combined only with limit".into());
        }
        let invalid = || "invalid access key list cursor".to_string();
        if cursor.len() > CURSOR_MAX_CHARS {
            return Err(invalid().into());
        }
        let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| invalid())?;
        let mut deserializer = serde_json::Deserializer::from_slice(&bytes);
        let body: ListCursor =
            agent_access_core::object_only(&mut deserializer).map_err(|_| invalid())?;
        deserializer.end().map_err(|_| invalid())?;
        if body.version != 1
            || body.operation != operation
            || body.caller != caller
            || (!principal_parameter && body.principal != principal)
            || body
                .principal
                .as_ref()
                .is_some_and(|id| id.is_empty() || id.len() > 256)
            || !is_access_key_id(&body.after.key_id)
            || body.after.created_at.len() > 64
            || chrono::DateTime::parse_from_rfc3339(&body.after.created_at).is_err()
        {
            return Err(invalid().into());
        }
        if let Some(id) = body.principal.as_deref().filter(|id| unchecked(id)) {
            return Err(ListRefusal::Unchecked {
                principal: id.to_string(),
                message: invalid(),
            });
        }
        filter.principal_id = body.principal;
        filter.include_revoked = body.include_revoked;
        filter.include_expired = body.include_expired;
        filter.after = Some(body.after);
    }
    filter.limit = limit;
    Ok(filter)
}

async fn list(
    context: &ManagementContext,
    operation: &str,
    filter: AccessKeyListFilter,
) -> Response {
    let target = (operation == "admin.access_keys.list")
        .then(|| {
            filter
                .principal_id
                .as_ref()
                .map(|principal| json!({"principal": principal}))
        })
        .flatten();
    let runtime = context.snapshot.runtime.clone();
    let query = filter.clone();
    match management_store_call(context, move |store| async move {
        store
            .list_access_key_views(runtime.access_key_types(), &query)
            .await
    })
    .await
    {
        Ok(page) => {
            let next_cursor = page.next.map(|after| {
                let body = ListCursor {
                    version: 1,
                    operation: operation.to_string(),
                    caller: context.identity.principal.clone(),
                    principal: filter.principal_id,
                    include_revoked: filter.include_revoked,
                    include_expired: filter.include_expired,
                    after,
                };
                URL_SAFE_NO_PAD
                    .encode(serde_json::to_vec(&body).expect("access key cursor serializes"))
            });
            management_success_response(
                context,
                operation,
                target,
                json!({"keys": page.keys, "nextCursor": next_cursor}),
            )
            .await
        }
        Err(error) => management_store_error_response(context, operation, target, error).await,
    }
}

pub(crate) async fn list_own(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let operation = "access_keys.list";
    let (context, _session) = match personal_context(&state, remote, &headers, operation).await {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let principal = context.identity.principal.clone();
    match checked_list_filter(
        &context,
        query.as_deref(),
        Some(principal),
        false,
        operation,
    )
    .await
    {
        Ok(filter) => list(&context, operation, filter).await,
        Err(message) => invalid_input(&context, operation, None, &message).await,
    }
}

pub(crate) async fn options_own(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = "access_keys.options";
    let (context, _session) = match personal_context(&state, remote, &headers, operation).await {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let runtime = context.snapshot.runtime.clone();
    let principal = context.identity.principal.clone();
    match management_store_call(&context, move |store| async move {
        store
            .portal_access_key_options(runtime.access_key_types(), &principal)
            .await
    })
    .await
    {
        Ok(options) => {
            let result = json!({
                // The person's own name and where it stands, with the reason
                // when there is none, and what their saved email gives;
                // never who holds a name they lack.
                "accountUsername": options.account_username.as_ref().map(|view| json!({
                    "name": view.name.as_ref().map(|name| name.account_username.as_str()),
                    "state": view.state,
                    "mode": view.mode,
                    "reason": view.reason,
                    "fromEmail": view.from_email.as_ref().map(|from_email| json!({
                        "accountUsername": from_email.account_username,
                        "reason": from_email.reason,
                    })),
                })),
                "refusal": options.refusal,
                // The types the person may hold; `selfService` says which of
                // them the person may create a token of.
                "accessKeyTypes": options.access_key_types,
                // What decides whether there is anything to show a person:
                // a type they may create, a token they own, or a type they
                // may hold and a problem only an administrator can remove.
                "hasSelfServiceType": options
                    .access_key_types
                    .iter()
                    .any(|access_key_type| access_key_type.self_service),
                "hasKeys": options.has_keys,
                "problem": options.problem,
            });
            management_success_response(&context, operation, None, result).await
        }
        Err(error) => management_store_error_response(&context, operation, None, error).await,
    }
}

/// Owns a mint and its success record together, whatever becomes of the
/// request: the secret is given only after the record is written, and a
/// record that cannot be written leaves the committed token without ever
/// revealing it. The mint runs under the reload fence, so the access key types
/// and username settings it applies are those of the generation in force.
/// The success record is the mint's only audit record, so the owner holds a
/// shutdown-drain lease from before it is spawned until that record is
/// written: shutdown waits for it before the audit writers close.
async fn committed_issuance<F, Fut>(
    state: AppState,
    context: ManagementContext,
    operation: &'static str,
    target: Option<Value>,
    mint: F,
) -> Response
where
    F: FnOnce(ManagedStore, BrokerRuntime) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Result<IssuedAccessKey, AccessKeyRefused>, ManagedStoreError>>
        + Send
        + 'static,
{
    let context = Arc::new(context);
    let owner_context = context.clone();
    let owner_target = target.clone();
    #[cfg(test)]
    let barrier = state
        .reloadable
        .access_key_mint_barrier
        .lock()
        .unwrap()
        .clone();
    let lease = state.reloadable.application_owners.register();
    let owner = crate::state::spawn_with_permit(
        async move {
            let _lease = lease;
            let context = owner_context;
            let response = async {
                #[cfg(test)]
                if let Some(barrier) = barrier.clone() {
                    tokio::task::spawn_blocking(move || barrier.wait())
                        .await
                        .expect("access key mint barrier");
                }
                issue_and_audit(&state, &context, operation, owner_target, mint).await
            }
            .await;
            #[cfg(test)]
            if let Some(barrier) = barrier {
                barrier.completed.notify_one();
            }
            response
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
                ManagedStoreError::Unavailable("access key issuance owner failed".into()),
            )
            .await
        }
    }
}

/// The owner's work: the fenced mint, its success record, then the secret.
async fn issue_and_audit<F, Fut>(
    state: &AppState,
    context: &ManagementContext,
    operation: &'static str,
    target: Option<Value>,
    mint: F,
) -> Response
where
    F: FnOnce(ManagedStore, BrokerRuntime) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Result<IssuedAccessKey, AccessKeyRefused>, ManagedStoreError>>
        + Send
        + 'static,
{
    let runtime = context.snapshot.runtime.clone();
    let minted = management_token_store_call(state, context, move |store, _, _| async move {
        mint(store, runtime)
            .await?
            .map_err(ManagedStoreError::AccessKeyRefused)
    })
    .await;
    let issued = match minted {
        Ok(issued) => issued,
        Err(error) => {
            return management_store_error_response(context, operation, target, error).await;
        }
    };
    let mut success_target = issued.record.audit_details();
    success_target["name"] = json!(issued.record.name);
    let success_target = Some(success_target);
    let record =
        management_success_envelope(context, operation, success_target.clone(), Value::Null);
    if let Err(error) = append_management_audit_with_phase(
        &context.snapshot,
        &context.request_id,
        &context.broker_request_id,
        &context.identity,
        &context.source,
        &record,
        ManagementAuditExtra {
            catalog_change: None,
            phase: Some("success"),
            verification: None,
        },
    )
    .await
    {
        return management_audit_unavailable_response(
            &context.request_id,
            &context.broker_request_id,
            operation,
            &context.identity.principal,
            error,
        );
    }
    management_response(
        StatusCode::OK,
        management_success_envelope(
            context,
            operation,
            success_target,
            json!({"key": issued.key, "record": issued.record}),
        ),
    )
}

pub(crate) async fn issue_own(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operation = "access_keys.issue";
    let (context, session) = match personal_context(&state, remote, &headers, operation).await {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let Some(body) = parse_body::<IssueBody>(&body) else {
        return invalid_input(&context, operation, None, ISSUE_BODY_MESSAGE).await;
    };
    if !is_valid_access_key_lifetime(&body.lifetime) {
        return invalid_input(&context, operation, None, ISSUE_BODY_MESSAGE).await;
    }
    if body.contains_secret() {
        return invalid_input(
            &context,
            operation,
            None,
            "name and accessKeyTypes must not contain an access key secret",
        )
        .await;
    }
    let Some(hasher) = hasher(&context) else {
        return hasher_unavailable(&context, operation).await;
    };
    let principal = context.identity.principal.clone();
    let target = Some(json!({"principal": principal}));
    committed_issuance(
        state,
        context,
        operation,
        target,
        move |store, runtime| async move {
            store
                .mint_portal_access_key(
                    &hasher,
                    runtime.access_key_types(),
                    &PortalAccessKeyRequest {
                        principal_id: principal,
                        session_token_id: session,
                        name: body.name,
                        access_key_types: body.access_key_types,
                        lifetime: body.lifetime,
                    },
                )
                .await
        },
    )
    .await
}

pub(crate) async fn revoke_own(
    State(state): State<AppState>,
    Path(token): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = "access_keys.revoke";
    let (context, _session) = match personal_context(&state, remote, &headers, operation).await {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let principal = context.identity.principal.clone();
    revoke(state, context, operation, token, Some(principal)).await
}

/// Revokes a token; `owner`, when given, must own it. Revocation is final,
/// and revoking a revoked token changes nothing.
async fn revoke(
    state: AppState,
    context: ManagementContext,
    operation: &'static str,
    token: String,
    owner: Option<String>,
) -> Response {
    if !is_access_key_id(&token) {
        return management_store_error_response(
            &context,
            operation,
            None,
            ManagedStoreError::AccessKeyNotFound,
        )
        .await;
    }
    let target = Some(json!({"keyId": token}));
    if let Err(response) =
        management_write_audit_preflight(&context, operation, target.clone()).await
    {
        return *response;
    }
    let actor = context.identity.principal.clone();
    committed_identity_mutation(state, context, operation, target, move |store| async move {
        let revocation = store
            .revoke_access_key(&token, owner.as_deref(), &actor)
            .await?
            .ok_or(ManagedStoreError::AccessKeyNotFound)?;
        let mut completion = revocation.record.audit_details();
        completion["newlyRevoked"] = json!(revocation.newly_revoked);
        Ok((
            json!({"revoked": true, "newlyRevoked": revocation.newly_revoked,
                "record": revocation.record}),
            completion,
        ))
    })
    .await
}

pub(crate) async fn admin_list(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let operation = "admin.access_keys.list";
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
    match checked_list_filter(&context, query.as_deref(), None, true, operation).await {
        Ok(filter) => list(&context, operation, filter).await,
        Err(message) => invalid_input(&context, operation, None, &message).await,
    }
}

pub(crate) async fn admin_issue(
    State(state): State<AppState>,
    Path(principal): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operation = "admin.principals.access_keys.issue";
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
    let target = Some(json!({"principal": principal}));
    let Some(body) = parse_body::<IssueBody>(&body) else {
        return invalid_input(&context, operation, target, ISSUE_BODY_MESSAGE).await;
    };
    if !is_valid_access_key_lifetime(&body.lifetime) {
        return invalid_input(&context, operation, target, ISSUE_BODY_MESSAGE).await;
    }
    if body.contains_secret() {
        return invalid_input(
            &context,
            operation,
            None,
            "name and accessKeyTypes must not contain an access key secret",
        )
        .await;
    }
    let Some(hasher) = hasher(&context) else {
        return hasher_unavailable(&context, operation).await;
    };
    let actor = context.identity.principal.clone();
    committed_issuance(
        state,
        context,
        operation,
        target,
        move |store, runtime| async move {
            store
                .mint_administrator_access_key(
                    &hasher,
                    runtime.access_key_types(),
                    &AdministratorAccessKeyRequest {
                        principal_id: principal,
                        name: body.name,
                        access_key_types: body.access_key_types,
                        lifetime: body.lifetime,
                        created_by: actor,
                    },
                )
                .await
        },
    )
    .await
}

pub(crate) async fn admin_revoke(
    State(state): State<AppState>,
    Path(token): Path<String>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = "admin.access_keys.revoke";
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
    revoke(state, context, operation, token, None).await
}

/// The configured access key types, as the current configuration defines them.
pub(crate) async fn admin_access_key_types(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let operation = "admin.access_key_types.list";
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
    let access_key_types = context
        .snapshot
        .runtime
        .access_key_types()
        .iter()
        .collect::<Vec<_>>();
    management_success_response(
        &context,
        operation,
        None,
        json!({"accessKeyTypes": access_key_types}),
    )
    .await
}

#[cfg(test)]
mod paging_tests {
    use super::*;

    #[test]
    fn own_cursor_cannot_select_another_account_and_rejects_positional_objects() {
        let cursor = json!({"version": 1, "operation": "access_keys.list", "caller": "alice", "principal": "bob", "includeRevoked": true, "includeExpired": true, "after": {"createdAt": "2026-01-01T00:00:00Z", "keyId": "ak_test"}});
        let parse = |value: &Value| {
            let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap());
            list_filter(
                Some(&format!("cursor={encoded}")),
                Some("alice".into()),
                false,
                "access_keys.list",
                "alice",
                None,
            )
        };
        assert!(parse(&cursor).is_err());
        let mut valid = cursor.clone();
        valid["principal"] = json!("alice");
        assert!(parse(&valid).is_ok());
        valid["after"] = json!(["2026-01-01T00:00:00Z", "ak_test"]);
        assert!(parse(&valid).is_err());
        assert!(parse(&json!([1, "access_keys.list", "alice", "alice", true, true, {"createdAt": "2026-01-01T00:00:00Z", "keyId": "ak_test"}])).is_err());
    }
}
