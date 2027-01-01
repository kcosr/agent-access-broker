//! Validate discovery data before either transport can expose a caller result.
use super::ProjectionError;
use crate::access::{
    AccessScope, AccessSource, AccessStatus, AccessSummary, Authentication, CredentialKind,
    CredentialState, Expiration, MAX_ITEMS, MAX_SERVICES, Notification, NotificationCode,
    PersonalCredential,
};
use chrono::DateTime;
use serde::{Deserialize, Deserializer, de::Error};

fn timestamp(value: &str) -> bool {
    DateTime::parse_from_rfc3339(value).is_ok()
}

fn consistent(
    kind: CredentialKind,
    state: CredentialState,
    expiration: Expiration,
    expires_at: Option<&str>,
) -> bool {
    if state == CredentialState::SetupRequired {
        return expiration == Expiration::NotApplicable && expires_at.is_none();
    }
    match (kind, expiration) {
        (CredentialKind::Oauth, Expiration::Managed)
        | (CredentialKind::Token, Expiration::Unknown | Expiration::Never) => expires_at.is_none(),
        (CredentialKind::Token, Expiration::Scheduled | Expiration::ExpiringSoon) => {
            expires_at.is_some_and(timestamp)
        }
        (CredentialKind::Token, Expiration::Expired) => {
            state == CredentialState::Unavailable && expires_at.is_some_and(timestamp)
        }
        _ => false,
    }
}

/// A service may omit the field. If present it must be a complete object, never null.
pub fn deserialize_personal_credential<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PersonalCredential>, D::Error> {
    let value = PersonalCredential::deserialize(deserializer)?;
    if !consistent(
        value.kind,
        value.state,
        value.expiration,
        value.expires_at.as_deref(),
    ) {
        return Err(D::Error::custom("inconsistent personal credential"));
    }
    Ok(Some(value))
}

fn valid_caller_notice(notice: &Notification) -> bool {
    let Some(id) = notice.id.strip_prefix("n_") else {
        return false;
    };
    (12..=96).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && (1..=384).contains(&notice.message.chars().count())
        && !matches!(
            notice.code,
            NotificationCode::AccessKeyExpiring | NotificationCode::KeyTypeExpiring
        )
        && notice.deadline.as_deref().is_none_or(timestamp)
        && notice.action.as_ref().is_none_or(|action| {
            (1..=60).contains(&action.label.chars().count())
                && matches!(
                    action.href.as_str(),
                    "/ui/credentials" | "/ui/account" | "/ui/tokens"
                )
        })
}

/// The selected service is a connection property. Do not accept a broader
/// response and then filter names, since counts and messages would still leak.
pub fn validate_caller_access(
    access: &AccessSummary,
    principal: &str,
    service: Option<&str>,
) -> Result<(), ProjectionError> {
    let profile = &access.profile;
    let services_match = |names: &[String], truncated: bool| {
        names.len() <= MAX_SERVICES
            && (!truncated || service.is_none())
            && names.iter().enumerate().all(|(i, name)| {
                agent_access_provider::is_service_name(name)
                    && service.is_none_or(|selected| name == selected)
                    && !names[..i].contains(name)
            })
    };
    if access.scope != AccessScope::Caller
        || access.service.as_deref() != service
        || !(1..=256).contains(&principal.chars().count())
        || profile.principal != principal
        || profile.authentication == Authentication::BrowserSession
        || (profile.refresh_idle_deadline.is_some()
            && profile.authentication != Authentication::ApplicationToken)
        || !timestamp(&access.as_of)
        || !access.next_change_at.as_deref().is_none_or(timestamp)
        || !profile.expires_at.as_deref().is_none_or(timestamp)
        || !profile
            .refresh_idle_deadline
            .as_deref()
            .is_none_or(timestamp)
        || (access.status == AccessStatus::Complete) != access.incomplete_sources.is_empty()
        || access
            .incomplete_sources
            .iter()
            .enumerate()
            .any(|(i, source)| {
                *source == AccessSource::AccessKeys
                    || access.incomplete_sources[..i].contains(source)
            })
        || access.credentials.len() != MAX_ITEMS.min(access.credential_summary.total)
        || access.notifications.len() != MAX_ITEMS.min(access.notification_count)
        || access.credentials.iter().any(|row| {
            row.services.is_empty()
                || !services_match(&row.services, row.services_truncated)
                || !consistent(
                    row.kind,
                    row.state,
                    row.expiration,
                    row.expires_at.as_deref(),
                )
        })
        || access.notifications.iter().any(|notice| {
            !valid_caller_notice(notice)
                || !services_match(&notice.services, notice.services_truncated)
        })
    {
        return Err(ProjectionError("invalid Broker caller access response"));
    }
    Ok(())
}
