use super::*;
use agent_access_core::OidcMembershipRenewalStatus;

fn at(raw: &str) -> DateTime<Utc> {
    raw.parse().unwrap()
}

fn report(scope: AccessScope, service: Option<&str>) -> Report<'static> {
    report_at(scope, service, at("2027-01-04T12:00:00Z"))
}

fn report_at(scope: AccessScope, service: Option<&str>, now: DateTime<Utc>) -> Report<'static> {
    let mut identity = IdentityContext::anonymous();
    identity.principal = "alice".into();
    identity.authenticated = true;
    Report::new(None, &identity, scope, service, now)
}

fn fact(service: &str, end: &str) -> UpstreamFact {
    UpstreamFact {
        key: "token:atlassian".into(),
        service: service.into(),
        generation: "first-version".into(),
        credential: PersonalCredential::from_deadline(
            CredentialState::Available,
            Some(at(end)),
            false,
            at("2027-01-04T12:00:00Z"),
        ),
        label: service.to_owned(),
        owner_href: Some("/ui/credentials?credential=atlassian".into()),
        reconnect: false,
        invalid: false,
    }
}

#[test]
fn service_scope_precedes_counts_timing_and_opaque_occurrences() {
    let scoped = |end, generation: &str, hidden| {
        let mut r = report(AccessScope::Caller, Some("jira"));
        let mut jira = fact("jira", end);
        jira.generation = generation.into();
        let mut facts = vec![jira];
        if hidden {
            facts.push(fact("confluence", "2027-01-11T12:15:00Z"));
        }
        r.upstream(facts);
        r.presented_token(
            CallerTokenDeadline {
                application: true,
                created_at: at("2027-01-04T12:00:00Z"),
                expires_at: Some(at("2027-01-04T20:00:00Z")),
                token_id: "issued-id".to_owned(),
                grant: None,
            },
            true,
        );
        r.finish()
    };
    let quiet = scoped("2027-01-11T13:00:00Z", "v1", true);
    assert_eq!(quiet.notification_count, 0);
    assert_eq!(
        quiet.next_change_at.as_deref(),
        Some("2027-01-04T13:00:00Z")
    );
    let warn = scoped("2027-01-07T13:00:00Z", "v1", false);
    assert_eq!(warn, scoped("2027-01-07T14:00:00+01:00", "v1", true));
    assert_eq!(warn.notification_count, 1);
    let id = &warn.notifications[0].id;
    assert_ne!(
        id,
        &scoped("2027-01-06T13:00:00Z", "v1", false).notifications[0].id
    );
    assert_ne!(
        id,
        &scoped("2027-01-07T13:00:00Z", "v2", true).notifications[0].id
    );
    let json = serde_json::to_string(&warn).unwrap();
    for private in ["atlassian", "issued-id", "confluence", "first-version"] {
        assert!(!json.contains(private));
    }
    assert_eq!(serde_json::from_str::<AccessSummary>(&json).unwrap(), warn);
}

#[test]
fn issued_token_timing_matches_for_owner_and_caller() {
    let created = at("2027-01-04T12:00:00Z");
    let tick = TimeDelta::nanoseconds(1);
    for (lifetime, warning) in [
        (TimeDelta::hours(2), TimeDelta::hours(1)),
        (TimeDelta::days(7), TimeDelta::hours(84)),
        (TimeDelta::days(14) - tick, TimeDelta::days(7) - tick),
        (TimeDelta::days(14), TimeDelta::days(7)),
        (TimeDelta::days(90), TimeDelta::days(7)),
    ] {
        let end = created + lifetime;
        let start = end - warning;
        for (now, visible, next) in [
            (created, false, Some(start)),
            (start - tick, false, Some(start)),
            (start, true, Some(end)),
            (end - tick, true, Some(end)),
            (end, false, None),
        ] {
            let mut owner = report_at(AccessScope::Account, None, now);
            owner.manual_token("token", "Laptop", created, end);
            let mut caller = report_at(AccessScope::Caller, None, now);
            caller.presented_token(
                CallerTokenDeadline {
                    token_id: "token".into(),
                    created_at: created,
                    expires_at: Some(end),
                    application: false,
                    grant: None,
                },
                true,
            );
            for view in [owner.finish(), caller.finish()] {
                assert_eq!(view.next_change_at, next.map(timestamp));
                assert_eq!(view.notification_count, usize::from(visible));
                if visible {
                    assert_eq!(
                        view.notifications[0].code,
                        NotificationCode::AgentTokenExpiring
                    );
                    assert_eq!(view.notifications[0].deadline, Some(timestamp(end)));
                }
            }
        }
    }
}

#[test]
fn key_uses_original_issuance_for_each_loss_of_access() {
    let created = at("2027-01-04T12:00:00Z");
    let first_loss = created + TimeDelta::hours(2);
    let expiry = created + TimeDelta::hours(8);
    let key_at = |now| {
        let mut owner = report_at(AccessScope::Account, None, now);
        let whole_key = now >= first_loss;
        owner.key(KeyDeadline {
            key_id: "key".into(),
            name: "Laptop".into(),
            created_at: created,
            expires_at: if whole_key { expiry } else { first_loss },
            affected_types: vec!["Inference".into()],
            whole_key,
            all_uses_end: whole_key,
        });
        owner.finish()
    };
    for (now, start, end, code) in [
        (
            created,
            created + TimeDelta::hours(1),
            first_loss,
            NotificationCode::KeyTypeExpiring,
        ),
        (
            first_loss,
            created + TimeDelta::hours(4),
            expiry,
            NotificationCode::AccessKeyExpiring,
        ),
    ] {
        let quiet = key_at(now);
        assert!(quiet.notifications.is_empty());
        assert_eq!(quiet.next_change_at, Some(timestamp(start)));
        let warning = key_at(start);
        assert_eq!(warning.notifications[0].code, code);
        assert_eq!(warning.next_change_at, Some(timestamp(end)));
    }
    assert!(key_at(expiry).notifications.is_empty());
}

#[test]
fn reminders_and_counts_group_before_truncation() {
    let mut r = report(AccessScope::Account, None);
    let end = "2027-01-11T12:00:00Z";
    r.upstream([
        fact("jira", end),
        fact("confluence", end),
        fact("jira", end),
    ]);
    for i in 0..105 {
        r.manual_token(
            &i.to_string(),
            "Laptop",
            at(end) - TimeDelta::days(30),
            at(end),
        );
    }
    let result = r.finish();
    assert_eq!(result.credential_summary.total, 1);
    assert_eq!(result.credential_summary.expiration.expiring_soon, 1);
    assert_eq!(result.credentials[0].services, ["confluence", "jira"]);
    assert_eq!(result.notification_count, 106);
    assert_eq!(result.notifications.len(), 100);

    let mut r = report(AccessScope::Account, None);
    r.upstream([fact("jira", "2027-01-04T12:00:00Z")]);
    r.manual_token("expired", "Old token", r.now - TimeDelta::hours(2), r.now);
    assert_eq!(r.result.notifications.len(), 1);
    assert_eq!(
        r.result.notifications[0].code,
        NotificationCode::CredentialExpired
    );
    assert_eq!(r.result.credentials[0].state, CredentialState::Unavailable);
    assert_eq!(r.finish().next_change_at, None);
}

#[test]
fn group_renewal_only_warns_for_a_definite_sign_in() {
    let mut r = report(AccessScope::Account, None);
    let mut m = MeMicrosoftMembership {
        directory: true,
        renewal_enabled: true,
        groups_received: Some(true),
        valid_until: Some("2027-01-04T15:00:00Z".to_owned()),
        renewal: Some(OidcMembershipRenewalStatus {
            state: Renewal::IdentityMismatch,
            last_renewed_at: None,
            next_attempt_after: None,
            last_failure: None,
        }),
    };
    r.membership(Some(&m));
    assert!(r.result.notifications.is_empty() && r.next.is_none());
    m.directory = false;
    for state in [Renewal::Active, Renewal::Retrying, Renewal::Blocked] {
        m.renewal.as_mut().unwrap().state = state;
        r.membership(Some(&m));
    }
    assert!(r.result.notifications.is_empty() && r.next.is_none());
    m.renewal = None;
    r.membership(Some(&m));
    assert!(r.result.notifications.is_empty());
    assert_eq!(r.next, instant(&m.valid_until));
    m.valid_until = Some(timestamp(r.now));
    r.membership(Some(&m));
    assert_eq!(
        r.finish().notifications[0].code,
        NotificationCode::SignInRequired
    );
}

#[test]
fn renewable_grants_have_distinct_idle_boundaries() {
    let mut r = report(AccessScope::Caller, None);
    let mut grant = GrantDeadline {
        grant_id: "g".into(),
        application_id: "app".into(),
        name: "Personal client".into(),
        deadline: r.now + TimeDelta::hours(1),
        rotates: true,
        lapsed: false,
        short_idle: true,
        live_until: None,
    };
    r.grant(grant.clone());
    assert_eq!(r.next, Some(grant.deadline));
    assert!(r.result.notifications.is_empty());
    grant.short_idle = false;
    grant.deadline = r.now;
    r.grant(grant.clone());
    assert_eq!(r.next, Some(r.now + TimeDelta::milliseconds(1)));
    assert_eq!(
        r.result.notifications[0].code,
        NotificationCode::ApplicationRenewalDue
    );
    let mut r = report(AccessScope::Caller, None);
    grant.rotates = false;
    grant.lapsed = true;
    r.grant(grant);
    assert_eq!(
        r.result.notifications[0].code,
        NotificationCode::ApplicationRenewalLapsed
    );
    assert!(
        !r.result.notifications[0]
            .message
            .contains("Personal client")
    );
}
