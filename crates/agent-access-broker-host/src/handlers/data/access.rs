//! The opt-in account read and MCP caller view share one projection. Only a
//! verified portal session can request account-wide facts.
mod report;

use super::{DiscoveryContext, MeAccount, MeMicrosoftMembership, MeSelection, projection_fields};
use crate::handlers::management;
use agent_access_core::{
    BrokerRuntime, BrokerTokenClass, DiscoverySelection, ExecutionContext, IdentityContext,
    SelectedService, access::*,
};
use agent_access_provider::is_service_name;
use chrono::Utc;
use report::Report;

pub(super) struct View {
    pub(super) service: Option<String>,
}

pub(super) fn requested(query: Option<&str>, owner: bool) -> Result<Option<View>, &'static str> {
    let mut fields = projection_fields(query, &[], &["include", "service"])?;
    if fields.is_empty() {
        return Ok(None);
    }
    if fields.get("include").map(String::as_str) != Some("access") {
        return Err("expected include=access");
    }
    let service = fields.remove("service");
    if service
        .as_deref()
        .is_some_and(|s| owner || !is_service_name(s))
    {
        return Err("service requires a caller access read and a valid service name");
    }
    Ok(Some(View { service }))
}

pub(super) async fn for_me(
    context: &DiscoveryContext,
    account: &MeAccount,
    scope: Option<MeSelection<'_>>,
    view: View,
) -> Result<AccessSummary, ()> {
    let runtime = &context.snapshot.runtime;
    let identity = &context.identity;
    let now = Utc::now();
    if context.browser_session {
        let mut report = Report::new(
            runtime.broker_token_hasher(),
            identity,
            AccessScope::Account,
            None,
            now,
        );
        report.membership(account.microsoft_membership.as_ref());
        collect_owner(&mut report, context).await;
        return Ok(report.finish());
    }
    let service = view.service.as_deref();
    let mut report = Report::new(
        runtime.broker_token_hasher(),
        identity,
        AccessScope::Caller,
        service,
        now,
    );
    if let Some((execution, selection)) = scope
        && DiscoverySelection::allows_api_services(identity)
    {
        if let Some(id) = service
            && (!selection
                .policy_service_names(identity, execution)
                .contains(id)
                || !selection.runtime().service_descriptor(id).is_some_and(|d| {
                    matches!(d.surface, agent_access_provider::ServiceSurface::Invoke)
                })
                || !selection.runtime().scoped_mcp_ready(id))
        {
            return Err(());
        }
        match selection
            .personal_dependencies(identity, execution, service, now)
            .await
        {
            Some(facts) => report.upstream(facts),
            None => report.incomplete(AccessSource::Credentials),
        }
    } else if service.is_some() {
        return Err(());
    } else if scope.is_none() && DiscoverySelection::allows_api_services(identity) {
        report.incomplete(AccessSource::Context);
    }
    report.membership(account.microsoft_membership.as_ref());
    collect_caller(&mut report, runtime, identity).await;
    Ok(report.finish())
}

async fn collect_owner(report: &mut Report<'_>, context: &DiscoveryContext) {
    let snapshot = &context.snapshot;
    let runtime = &snapshot.runtime;
    let identity = &context.identity;
    if !runtime.config().management.enabled
        || identity
            .source
            .as_ref()
            .and_then(|source| source.token_class.as_ref())
            != Some(&BrokerTokenClass::UserManage)
    {
        return;
    }
    let Ok(authority) = management::common::read_management_authority(snapshot, identity).await
    else {
        report.incomplete(AccessSource::Authentication);
        return;
    };
    let principal = &identity.principal;
    let now = report.now;
    if authority.principal.self_service_enabled {
        let (facts, partial) = management::access::owner_upstream(snapshot, identity, now).await;
        report.upstream(facts);
        if partial {
            report.incomplete(AccessSource::Credentials);
        }
        match runtime.owner_agent_deadlines(principal, now).await {
            Ok(tokens) => {
                for token in tokens {
                    report.manual_token(
                        &token.token_id,
                        &token.name,
                        token.created_at,
                        token.expires_at,
                    );
                }
            }
            Err(_) => report.incomplete(AccessSource::AgentTokens),
        }
    }
    // Keys and connected applications use Account permission independently
    // of the user's permission to manage personal service credentials.
    match runtime.owner_key_deadlines(principal, now).await {
        Ok(keys) => {
            for key in keys {
                report.key(key);
            }
        }
        Err(_) => report.incomplete(AccessSource::AccessKeys),
    }
    match runtime.owner_grant_deadlines(principal, now).await {
        Ok(grants) => {
            for grant in grants {
                report.grant(grant);
            }
        }
        Err(_) => report.incomplete(AccessSource::Applications),
    }
}

async fn collect_caller(
    report: &mut Report<'_>,
    runtime: &BrokerRuntime,
    identity: &IdentityContext,
) {
    match runtime.caller_token_deadline(identity, report.now).await {
        Ok(Some(token)) => report.presented_token(
            token,
            identity
                .source
                .as_ref()
                .and_then(|s| s.token_class.as_ref())
                == Some(&BrokerTokenClass::AgentInvoke),
        ),
        Ok(None) => {}
        Err(_) => report.incomplete(AccessSource::Authentication),
    }
}

/// HTTP MCP already selected the visible services for this tool call. Do
/// not walk the catalog again or project the browser account inventories.
pub(crate) async fn caller_access(
    runtime: &BrokerRuntime,
    identity: &IdentityContext,
    _context: &ExecutionContext,
    service: Option<&str>,
    services: &[SelectedService<'_>],
) -> Result<AccessSummary, ()> {
    if !identity.authenticated
        || !DiscoverySelection::allows_api_services(identity)
        || service.is_some_and(|id| {
            !runtime.scoped_mcp_ready(id) || !services.iter().any(|s| s.descriptor.service == id)
        })
    {
        return Err(());
    }
    let mut report = Report::new(
        runtime.broker_token_hasher(),
        identity,
        AccessScope::Caller,
        service,
        Utc::now(),
    );
    let facts = services
        .iter()
        .filter(|s| service.is_none_or(|id| s.descriptor.service == id))
        .filter_map(SelectedService::personal_dependency);
    report.upstream(facts);
    collect_caller(&mut report, runtime, identity).await;
    if let Some(store) = runtime.managed_store() {
        match store.microsoft_membership(&identity.principal).await {
            Ok(Some(record)) => {
                let membership = MeMicrosoftMembership::from_record(
                    record,
                    store.microsoft_directory_enabled(),
                    runtime
                        .microsoft_oidc()
                        .is_some_and(|config| config.membership_renewal()),
                );
                report.membership(Some(&membership));
            }
            Ok(None) => {}
            Err(_) => report.incomplete(AccessSource::Membership),
        }
    }
    Ok(report.finish())
}
