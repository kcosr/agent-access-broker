//! A request-local view. Only already-authorized facts enter this collector.
//! Compute all counts and transitions before limiting either returned list.
use super::MeMicrosoftMembership;
use agent_access_core::{
    BrokerTokenHasher, CallerTokenDeadline, GrantDeadline, IdentityContext, KeyDeadline,
    OidcMembershipRenewalFailureCode, OidcMembershipRenewalStatusState as Renewal, access::*,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeDelta, Utc};
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const NOTICE_CONTEXT: &[u8] = b"agent-access/notification/v1\0";

pub(super) struct Report<'a> {
    hasher: Option<&'a BrokerTokenHasher>,
    pub(super) now: DateTime<Utc>,
    next: Option<DateTime<Utc>>,
    result: AccessSummary,
}

struct Notice<'a> {
    subject: &'a str,
    generation: &'a str,
    code: NotificationCode,
    deadline: Option<DateTime<Utc>>,
    message: String,
    action: Option<AccessAction>,
}

fn action(label: &str, href: &str) -> Option<AccessAction> {
    (href.len() <= 512).then(|| AccessAction {
        label: label.into(),
        href: href.into(),
    })
}

fn label(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(100).collect()
}

fn display(at: DateTime<Utc>) -> String {
    at.format("%b %-d, %Y at %H:%M UTC").to_string()
}

fn instant(raw: &Option<String>) -> Option<DateTime<Utc>> {
    raw.as_ref()?.parse().ok()
}

impl<'a> Report<'a> {
    pub(super) fn new(
        hasher: Option<&'a BrokerTokenHasher>,
        identity: &IdentityContext,
        scope: AccessScope,
        service: Option<&str>,
        now: DateTime<Utc>,
    ) -> Self {
        let read_only = identity
            .read_only_access()
            .or_else(|| identity.summary().broker_token.map(|t| t.read_only));
        let authentication = if scope == AccessScope::Account {
            Authentication::BrowserSession
        } else if identity.read_only_access().is_some() {
            Authentication::Attested
        } else {
            Authentication::Other
        };
        Self {
            hasher,
            now,
            next: None,
            result: AccessSummary {
                as_of: timestamp(now),
                next_change_at: None,
                scope,
                service: service.map(str::to_owned),
                profile: AccessProfile {
                    principal: identity.principal.clone(),
                    authentication,
                    read_only,
                    expires_at: None,
                    refresh_idle_deadline: None,
                },
                status: AccessStatus::Complete,
                incomplete_sources: vec![],
                credential_summary: CredentialSummary::default(),
                notifications: vec![],
                credentials: vec![],
                notification_count: 0,
            },
        }
    }

    pub(super) fn incomplete(&mut self, source: AccessSource) {
        if !self.result.incomplete_sources.contains(&source) {
            self.result.incomplete_sources.push(source);
        }
        self.result.status = AccessStatus::Partial;
    }

    fn owner(&self) -> bool {
        self.result.scope == AccessScope::Account
    }

    fn transition(&mut self, at: DateTime<Utc>) {
        if at > self.now && self.next.is_none_or(|next| at < next) {
            self.next = Some(at);
        }
    }

    fn approaching(&mut self, at: DateTime<Utc>, issued_at: Option<DateTime<Utc>>) -> bool {
        if at <= self.now {
            return false;
        }
        // Only Broker-issued items have a known lifetime. Use the same
        // window for the warning and for the client's next scheduled read.
        let window = issued_at.map_or(REMINDER_WINDOW, |start| {
            ((at - start) / 2).clamp(TimeDelta::zero(), REMINDER_WINDOW)
        });
        self.transition(at);
        if let Some(start) = at.checked_sub_signed(window) {
            self.transition(start);
        }
        at - self.now <= window
    }

    // Include neither service aliases outside the requested view nor volatile
    // text. Reformatting a date must not change the occurrence.
    fn occurrence(&self, notice: &Notice<'_>, deadline: &Option<String>) -> Option<String> {
        let bytes = serde_json::to_vec(&(
            &self.result.profile.principal,
            self.result.scope,
            &self.result.service,
            notice.subject,
            notice.generation,
            notice.code,
            deadline,
        ))
        .ok()?;
        let id = if let Some(key) = self.hasher {
            key.hmac_base64url(NOTICE_CONTEXT, &bytes).ok()?
        } else {
            // A runtime without managed Broker tokens has no persistent key.
            static PROCESS_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
                let mut key = [0; 32];
                OsRng.fill_bytes(&mut key);
                key
            });
            let mut mac = Hmac::<Sha256>::new_from_slice(&*PROCESS_KEY).ok()?;
            mac.update(NOTICE_CONTEXT);
            mac.update(&bytes);
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        };
        Some(format!("n_{id}"))
    }

    fn push(&mut self, notice: Notice<'_>, services: &[String]) {
        use NotificationCode::*;
        let deadline = notice.deadline.map(timestamp);
        let Some(id) = self.occurrence(&notice, &deadline) else {
            self.incomplete(AccessSource::Authentication);
            return;
        };
        let severity = match notice.code {
            CredentialInvalid
            | CredentialExpired
            | ReconnectRequired
            | SignInRequired
            | ApplicationRenewalLapsed => Severity::Error,
            CredentialExpiring
            | AgentTokenExpiring
            | AccessKeyExpiring
            | KeyTypeExpiring
            | ApplicationRenewalDue => Severity::Warning,
        };
        self.result.notifications.push(Notification {
            id,
            code: notice.code,
            severity,
            message: notice.message,
            deadline,
            services: services.iter().take(MAX_SERVICES).cloned().collect(),
            services_truncated: services.len() > MAX_SERVICES,
            action: notice.action,
        });
    }

    pub(super) fn upstream(&mut self, facts: impl IntoIterator<Item = UpstreamFact>) {
        let mut slots = BTreeMap::<_, Vec<UpstreamFact>>::new();
        for fact in facts {
            if self
                .result
                .service
                .as_ref()
                .is_some_and(|s| s != &fact.service)
            {
                continue;
            }
            if fact.credential.state == CredentialState::Unknown || fact.key.starts_with("local:") {
                self.incomplete(AccessSource::Credentials);
            }
            if !fact.key.starts_with("local:") {
                slots
                    .entry((fact.credential.kind, fact.key.clone()))
                    .or_default()
                    .push(fact);
            }
        }
        let mut details = Vec::with_capacity(slots.len());
        for (_, mut bindings) in slots {
            bindings.sort_by(|a, b| a.service.cmp(&b.service));
            let mut services: Vec<_> = bindings.iter().map(|f| f.service.clone()).collect();
            services.dedup();
            // A mixed-scope OAuth connection can work for one consumer and
            // require consent for another. Surface the most actionable state.
            let Some(fact) = bindings.iter().min_by_key(|f| {
                if f.invalid || f.reconnect {
                    return 0;
                }
                match f.credential.state {
                    CredentialState::Unknown => 1,
                    CredentialState::Unavailable => 2,
                    CredentialState::SetupRequired => 3,
                    CredentialState::Available => 4,
                }
            }) else {
                continue;
            };
            let mut credential = fact.credential.clone();
            let at = instant(&credential.expires_at);
            if let Some(deadline) = at {
                self.approaching(deadline, None);
                credential =
                    PersonalCredential::from_deadline(credential.state, at, false, self.now);
            }
            let name = if self.owner() || services.len() == 1 {
                label(&fact.label)
            } else {
                // Only authorized consumer names can reach a caller. The
                // connection label belongs to the owner projection.
                let first = label(&bindings[0].label);
                let last = label(&bindings[bindings.len() - 1].label);
                if services.len() == 2 {
                    format!("{first} and {last}")
                } else {
                    format!("{first} and {} other services", services.len() - 1)
                }
            };
            let cause = if fact.invalid {
                Some((
                    NotificationCode::CredentialInvalid,
                    format!("Replace the {name} credential. Its saved expiration is invalid."),
                ))
            } else if fact.reconnect {
                Some((
                    NotificationCode::ReconnectRequired,
                    format!("Reconnect {name} to restore access."),
                ))
            } else {
                match (credential.expiration, at) {
                    (Expiration::Expired, Some(end)) => Some((
                        NotificationCode::CredentialExpired,
                        format!(
                            "The Broker stopped using the {name} credential on {}.",
                            display(end)
                        ),
                    )),
                    (Expiration::ExpiringSoon, Some(end)) => Some((
                        NotificationCode::CredentialExpiring,
                        format!(
                            "The Broker will stop using the {name} credential on {}.",
                            display(end)
                        ),
                    )),
                    _ => None,
                }
            };
            let rank = match &cause {
                Some((NotificationCode::CredentialExpiring, _)) => 1,
                Some(_) => 0,
                None => 2,
            };
            if let Some((code, message)) = cause {
                let href = if self.owner() {
                    fact.owner_href.as_deref()
                } else {
                    Some("/ui/credentials")
                };
                self.push(
                    Notice {
                        subject: &fact.key,
                        generation: &fact.generation,
                        code,
                        deadline: at,
                        message,
                        action: href.and_then(|path| action("Review credentials", path)),
                    },
                    &services,
                );
            }
            self.count(&credential);
            let detail = CredentialDetail {
                kind: credential.kind,
                state: credential.state,
                expiration: credential.expiration,
                expires_at: credential.expires_at,
                services_truncated: services.len() > MAX_SERVICES,
                services: services.into_iter().take(MAX_SERVICES).collect(),
            };
            details.push(((rank, at.is_none(), at), detail));
        }
        details.sort_by_key(|(key, _)| *key);
        self.result.credentials = details
            .into_iter()
            .take(MAX_ITEMS)
            .map(|(_, d)| d)
            .collect();
    }

    fn count(&mut self, credential: &PersonalCredential) {
        let summary = &mut self.result.credential_summary;
        summary.total += 1;
        let states = &mut summary.availability;
        match credential.state {
            CredentialState::Available => states.available += 1,
            CredentialState::Unavailable => states.unavailable += 1,
            CredentialState::Unknown => states.unknown += 1,
            CredentialState::SetupRequired => states.setup_required += 1,
        }
        let dates = &mut summary.expiration;
        match credential.expiration {
            Expiration::Unknown => dates.unknown += 1,
            Expiration::Never => dates.never += 1,
            Expiration::Scheduled => dates.scheduled += 1,
            Expiration::ExpiringSoon => dates.expiring_soon += 1,
            Expiration::Expired => dates.expired += 1,
            Expiration::Managed => dates.managed += 1,
            Expiration::NotApplicable => dates.not_applicable += 1,
        }
    }

    pub(super) fn presented_token(&mut self, token: CallerTokenDeadline, invocation: bool) {
        self.result.profile.expires_at = token.expires_at.map(timestamp);
        if token.application {
            self.result.profile.authentication = Authentication::ApplicationToken;
            if let Some(end) = token.expires_at {
                self.transition(end);
            }
            if let Some(grant) = token.grant {
                self.result.profile.refresh_idle_deadline = Some(timestamp(grant.deadline));
                self.grant(grant);
            }
        } else if invocation {
            self.result.profile.authentication = Authentication::AgentToken;
            if let Some(end) = token.expires_at {
                self.manual_token(&token.token_id, "Your Broker token", token.created_at, end);
            }
        } else if let Some(end) = token.expires_at {
            self.transition(end);
        }
    }

    pub(super) fn manual_token(
        &mut self,
        id: &str,
        name: &str,
        created_at: DateTime<Utc>,
        end: DateTime<Utc>,
    ) {
        if !self.approaching(end, Some(created_at)) {
            return;
        }
        let mut href = "/ui/tokens".to_owned();
        if self.owner() {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("token", id)
                .finish();
            href = format!("{href}?{query}");
        }
        self.push(
            Notice {
                subject: id,
                generation: "",
                code: NotificationCode::AgentTokenExpiring,
                deadline: Some(end),
                message: format!("{} expires on {}.", label(name), display(end)),
                action: action("Review token", &href),
            },
            &[],
        );
    }

    pub(super) fn key(&mut self, key: KeyDeadline) {
        if !self.approaching(key.expires_at, Some(key.created_at)) {
            return;
        }
        let name = label(&key.name);
        let date = display(key.expires_at);
        let (code, message) = if key.whole_key {
            (
                NotificationCode::AccessKeyExpiring,
                format!("{name} expires on {date}."),
            )
        } else {
            let lost = if key.all_uses_end {
                "all current uses".to_owned()
            } else {
                let mut kinds = key
                    .affected_types
                    .iter()
                    .take(2)
                    .map(|s| label(s))
                    .collect::<Vec<_>>()
                    .join(" and ");
                if key.affected_types.len() > 2 {
                    kinds.push_str(" and more");
                }
                format!("{kinds} access")
            };
            (
                NotificationCode::KeyTypeExpiring,
                format!("{name} loses {lost} on {date}."),
            )
        };
        self.push(
            Notice {
                subject: &key.key_id,
                generation: "",
                code,
                message,
                deadline: Some(key.expires_at),
                action: action("Review keys", "/ui/keys"),
            },
            &[],
        );
    }

    pub(super) fn grant(&mut self, grant: GrantDeadline) {
        let end = grant.deadline;
        let name = if self.owner() {
            label(&grant.name)
        } else {
            "This application".to_owned()
        };
        let (code, message) = if grant.lapsed {
            if self.owner()
                && let Some(last) = grant.live_until
            {
                self.transition(last);
            }
            (
                NotificationCode::ApplicationRenewalLapsed,
                format!(
                    "{name} can no longer renew this sign-in. Sign in again in the application."
                ),
            )
        } else {
            // Installed applications may still renew at the exact idle limit.
            if grant.rotates && end == self.now {
                if let Some(next) = end.checked_add_signed(TimeDelta::milliseconds(1)) {
                    self.transition(next);
                }
            } else if grant.short_idle {
                self.transition(end);
            }
            if grant.short_idle || (end != self.now && !self.approaching(end, None)) {
                return;
            }
            (
                NotificationCode::ApplicationRenewalDue,
                format!("Open {name} to renew its sign-in before {}.", display(end)),
            )
        };
        let href = if self.owner() {
            "/ui/account#applications"
        } else {
            "/ui/account"
        };
        self.push(
            Notice {
                subject: &grant.grant_id,
                generation: &grant.application_id,
                code,
                message,
                deadline: Some(end),
                action: action("Review sign-in", href),
            },
            &[],
        );
    }

    pub(super) fn membership(&mut self, membership: Option<&MeMicrosoftMembership>) {
        let Some(m) = membership.filter(|m| !m.directory) else {
            return;
        };
        let renewal = m.renewal.as_ref().filter(|_| m.renewal_enabled);
        let state = renewal.map(|r| r.state);
        if matches!(
            state,
            Some(Renewal::Active | Renewal::Retrying | Renewal::Blocked)
        ) || renewal
            .and_then(|r| r.last_failure.as_ref())
            .is_some_and(|f| f.code == OidcMembershipRenewalFailureCode::GroupsIncomplete)
        {
            return;
        }
        let deadline = instant(&m.valid_until);
        if m.valid_until.is_some() && deadline.is_none() {
            self.incomplete(AccessSource::Membership);
            return;
        }
        if let Some(at) = deadline {
            self.transition(at);
        }
        if !matches!(
            state,
            Some(Renewal::SignInRequired | Renewal::IdentityMismatch)
        ) && m.groups_received != Some(false)
            && deadline.is_none_or(|end| end > self.now)
        {
            return;
        }
        let href = if self.owner() {
            "/ui/account#profile"
        } else {
            "/ui/account"
        };
        self.push(
            Notice {
                subject: "microsoft-membership",
                generation: "",
                code: NotificationCode::SignInRequired,
                deadline,
                message: "Sign in to the Broker with Microsoft to update your group access.".into(),
                action: action("Review account", href),
            },
            &[],
        );
    }

    pub(super) fn finish(mut self) -> AccessSummary {
        let limit = if self.owner() {
            MAX_OWNER_NOTICES
        } else {
            MAX_ITEMS
        };
        let notices = &mut self.result.notifications;
        notices.sort_by_cached_key(|n| {
            (
                n.severity,
                n.deadline.is_none(),
                instant(&n.deadline),
                n.id.clone(),
            )
        });
        self.result.notification_count = notices.len();
        notices.truncate(limit);
        self.result.next_change_at = self.next.map(timestamp);
        if self
            .result
            .incomplete_sources
            .contains(&AccessSource::Authentication)
            && self.result.credential_summary.total == 0
            && notices.is_empty()
        {
            self.result.status = AccessStatus::Unavailable;
        }
        self.result
    }
}

#[cfg(test)]
mod tests;
