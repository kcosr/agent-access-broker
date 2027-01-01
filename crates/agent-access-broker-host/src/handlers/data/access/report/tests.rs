use super::*;
use agent_access_core::OidcMembershipRenewalStatus;

fn at(raw: &str) -> DateTime<Utc> {
    raw.parse().unwrap()
}

fn report(scope: AccessScope, service: Option<&str>) -> Report<'static> {
    let mut identity = IdentityContext::anonymous();
    identity.principal = "alice".into();
    identity.authenticated = true;
    Report::new(None, &identity, scope, service, at("2027-01-04T12:00:00Z"))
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
fn reminders_and_counts_group_before_truncation() {
    let mut r = report(AccessScope::Account, None);
    let end = "2027-01-11T12:00:00Z";
    r.upstream([
        fact("jira", end),
        fact("confluence", end),
        fact("jira", end),
    ]);
    for i in 0..105 {
        r.manual_token(&i.to_string(), "Laptop", at(end));
    }
    let result = r.finish();
    assert_eq!(result.credential_summary.total, 1);
    assert_eq!(result.credential_summary.expiration.expiring_soon, 1);
    assert_eq!(result.credentials[0].services, ["confluence", "jira"]);
    assert_eq!(result.notification_count, 106);
    assert_eq!(result.notifications.len(), 100);

    let mut r = report(AccessScope::Account, None);
    r.upstream([fact("jira", "2027-01-04T12:00:00Z")]);
    r.manual_token("expired", "Old token", r.now);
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
