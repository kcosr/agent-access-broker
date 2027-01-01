use super::*;
use crate::AccessKeyType;
use serde_json::json;

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

fn hasher() -> BrokerTokenHasher {
    test_token_hasher()
}

fn policy() -> AccountUsernamePolicy {
    AccountUsernamePolicy::for_test(&["example.com"], &[], &[])
}

fn access_key_type(id: &str, max: u64) -> AccessKeyType {
    AccessKeyType {
        id: id.into(),
        display_name: id.into(),
        description: None,
        lifetime_options: [60, HOUR, DAY, 7 * DAY, max]
            .into_iter()
            .filter(|value| *value <= max)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|value| format!("{value}s"))
            .collect(),
        default_lifetime: format!("{max}s"),
        self_service: true,
    }
}

/// `inference` (7 days) and `packages` (1 day) are open to self-service and
/// every account of the fixture may hold them; `research` is held through
/// the `research` group, which allows it; `batch` is not self-service.
fn access_key_types() -> AccessKeyTypes {
    AccessKeyTypes::for_test([
        access_key_type("inference", 7 * DAY),
        access_key_type("packages", DAY),
        access_key_type("research", 7 * DAY),
        AccessKeyType {
            self_service: false,
            ..access_key_type("batch", 30 * DAY)
        },
    ])
}

/// What the fixture's accounts may hold by their own setting.
const ACCOUNT_ACCESS_KEY_TYPES: [&str; 3] = ["inference", "packages", "batch"];

async fn principal(store: &ManagedStore, id: &str, kind: &str, email: Option<&str>) {
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: id.into(),
                kind: kind.into(),
                display_name: None,
                email: email.map(str::to_string),
                external_subject: None,
                created_by: "admin".into(),
                role: crate::PrincipalRole::User,
                self_service_enabled: Some(false),
                agent_token_issuance: test_principal_issuance(
                    PrincipalAgentTokenIssuance::Disabled,
                ),
            },
            &test_execution_contexts(),
        )
        .await
        .unwrap();
}

async fn group(store: &ManagedStore, id: &str, members: &[&str]) {
    store
        .create_group(
            GroupWriteRequest {
                group_id: id.into(),
                display_name: None,
                description: None,
                auto_enroll_new_microsoft_users: false,
                agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                created_by: "admin".into(),
            },
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    for member in members {
        store.add_group(member, id, "admin").await.unwrap();
    }
    // A group named after an access key type allows it to its members.
    if access_key_types().get(id).is_some() {
        store
            .set_group_access_key_types_for_test(id, &[id], &access_key_types())
            .await;
    }
}

/// Alice (named `alice`) and Bob (named `bob`), and the service account
/// `robot`. Each may hold `inference`, `packages` and `batch` by its own
/// setting.
async fn fixture() -> ManagedStore {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    store.configure_account_usernames(policy());
    principal(&store, "usr-alice", "user", Some("alice@example.com")).await;
    principal(&store, "usr-bob", "user", Some("bob@example.com")).await;
    principal(&store, "robot", "service_account", None).await;
    for id in ["usr-alice", "usr-bob", "robot"] {
        store
            .set_principal_access_key_types_for_test(
                id,
                &ACCOUNT_ACCESS_KEY_TYPES,
                &[],
                &access_key_types(),
            )
            .await;
    }
    store
}

/// Signs `id` in with a local password and returns the session's token ID.
async fn session(store: &ManagedStore, id: &str) -> String {
    let passwords = LocalPasswordHasher {
        verification_hook: None,
        key: Arc::new([23; 32]),
    };
    if !store
        .list_login_methods(id)
        .await
        .unwrap()
        .iter()
        .any(|method| method.method == "local_password")
    {
        store
            .enable_local_password(
                &passwords,
                LocalPasswordWriteRequest {
                    principal_id: id.into(),
                    password: "first-password".into(),
                    min_password_length: 8,
                    password_change_required: false,
                    actor: "admin".into(),
                },
            )
            .await
            .unwrap();
    }
    store
        .authenticate_local_password_session(
            &passwords,
            &hasher(),
            LocalPasswordVerifyRequest {
                principal_id: id.into(),
                password: "first-password".into(),
                source: "203.0.113.10".into(),
                max_failed_attempts: 3,
                lockout_ttl_seconds: 60,
            },
            3600,
            None,
        )
        .await
        .unwrap()
        .session
        .record
        .token_id
}

fn portal_request(
    principal: &str,
    session: &str,
    access_key_types: &[&str],
    lifetime_seconds: u64,
) -> PortalAccessKeyRequest {
    PortalAccessKeyRequest {
        principal_id: principal.into(),
        session_token_id: session.into(),
        name: "laptop".into(),
        access_key_types: access_key_types.iter().map(|id| (*id).into()).collect(),
        lifetime: format!("{lifetime_seconds}s"),
    }
}

async fn mint_portal(
    store: &ManagedStore,
    principal: &str,
    session: &str,
    access_key_types_requested: &[&str],
    lifetime_seconds: u64,
) -> Result<IssuedAccessKey, AccessKeyRefused> {
    store
        .mint_portal_access_key(
            &hasher(),
            &access_key_types(),
            &portal_request(
                principal,
                session,
                access_key_types_requested,
                lifetime_seconds,
            ),
        )
        .await
        .unwrap()
}

fn admin_request(
    principal: &str,
    access_key_types: &[&str],
    lifetime_seconds: u64,
) -> AdministratorAccessKeyRequest {
    AdministratorAccessKeyRequest {
        principal_id: principal.into(),
        name: "nightly job".into(),
        access_key_types: access_key_types.iter().map(|id| (*id).into()).collect(),
        lifetime: format!("{lifetime_seconds}s"),
        created_by: "admin".into(),
    }
}

async fn mint_admin(
    store: &ManagedStore,
    principal: &str,
    access_key_types_requested: &[&str],
    lifetime_seconds: u64,
) -> Result<IssuedAccessKey, AccessKeyRefused> {
    store
        .mint_administrator_access_key(
            &hasher(),
            &access_key_types(),
            &admin_request(principal, access_key_types_requested, lifetime_seconds),
        )
        .await
        .unwrap()
}

fn refusal(outcome: Result<IssuedAccessKey, AccessKeyRefused>) -> AccessKeyRefusal {
    outcome.unwrap_err().refusal
}

/// The listed tokens of one principal, or of everyone.
async fn views_of(
    store: &ManagedStore,
    principal: Option<&str>,
    include_revoked: bool,
    include_expired: bool,
) -> Vec<AccessKeyView> {
    store
        .list_access_key_views(
            &access_key_types(),
            &AccessKeyListFilter {
                principal_id: principal.map(str::to_string),
                include_revoked,
                include_expired,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .keys
}

async fn resolve_at(
    store: &ManagedStore,
    access_key_types: &AccessKeyTypes,
    token: &str,
    now: DateTime<Utc>,
) -> AccessKeyResolution {
    store
        .resolve_access_key_at(&hasher(), access_key_types, &|_| None, token, now)
        .await
        .unwrap()
}

fn active(resolution: AccessKeyResolution) -> AccessKeyFacts {
    match resolution {
        AccessKeyResolution::Active(facts) => *facts,
        AccessKeyResolution::Inactive(inactive) => panic!("inactive: {:?}", inactive.reason),
    }
}

fn reason(resolution: AccessKeyResolution) -> AccessKeyInactiveReason {
    match resolution {
        AccessKeyResolution::Inactive(inactive) => inactive.reason,
        AccessKeyResolution::Active(facts) => panic!("active: {}", facts.key_id),
    }
}

fn time(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .unwrap()
        .with_timezone(&Utc)
}

/// The fields of the log events emitted while it is the thread's subscriber.
#[derive(Clone, Default)]
struct LoggedEvents(Arc<Mutex<Vec<BTreeMap<String, String>>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LoggedEvents {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        struct Fields(BTreeMap<String, String>);
        impl tracing::field::Visit for Fields {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.insert(field.name().to_string(), value.to_string());
            }

            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0
                    .insert(field.name().to_string(), format!("{value:?}"));
            }
        }
        let mut fields = Fields(BTreeMap::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
}

async fn sql(store: &ManagedStore, statement: &str) {
    store
        .pg_client()
        .await
        .batch_execute(statement)
        .await
        .unwrap();
}

#[tokio::test]
async fn token_has_the_access_key_shape_and_only_its_keyed_hash_is_stored() {
    let store = fixture().await;
    let session = session(&store, "usr-alice").await;
    let issued = mint_portal(
        &store,
        "usr-alice",
        &session,
        &["packages", "inference"],
        HOUR,
    )
    .await
    .unwrap();
    let secret = issued.key.strip_prefix("aab_ak_").unwrap();
    assert_eq!(issued.key.len(), 50);
    assert_eq!(URL_SAFE_NO_PAD.decode(secret).unwrap().len(), 32);
    assert!(is_access_key(&issued.key));
    assert!(!format!("{issued:?}").contains(secret));

    let record = &issued.record;
    let id = record.key_id.strip_prefix("ak_").unwrap();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(record.principal_id, "usr-alice");
    assert_eq!(record.name, "laptop");
    assert_eq!(record.origin, AccessKeyOrigin::Portal);
    assert_eq!(record.access_key_types, ["packages", "inference"]);
    assert_eq!(record.created_by, "usr-alice");
    assert_eq!(
        time(record.expires_at.as_deref().unwrap()) - time(&record.created_at),
        Duration::hours(1)
    );
    assert_eq!((&record.revoked_at, &record.last_used_at), (&None, &None));
    assert_eq!(
        record.username_incarnation,
        store
            .principal_account_username("usr-alice")
            .await
            .unwrap()
            .name
            .unwrap()
            .incarnation
    );
    assert!(!record.audit_details().to_string().contains(secret));

    let conn = store.pg_client().await;
    let stored: String = conn
        .query_one(
            "SELECT key_hash FROM access_keys WHERE key_id = $1",
            &[&record.key_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stored, hasher().hash(&issued.key).unwrap());
    let dump: String = conn
        .query_one(
            "SELECT string_agg(key_id || key_hash || name || created_by, '|') FROM access_keys",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!dump.contains(secret));
    // Nothing reaches the Broker token table.
    let broker_rows: i64 = conn.query_one(
        "SELECT COUNT(1) FROM broker_tokens WHERE token_hash = $1 OR token_class NOT IN ('user_manage')",
        &[&stored],
    ).await.unwrap().get(0);
    assert_eq!(broker_rows, 0);
    drop(conn);

    // The shared grammar: the prefix and 43 characters of [A-Za-z0-9_-].
    assert!(is_access_key(
        "aab_ak_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v"
    ));
    for malformed in [
        "aab_ak_short",
        "aab_ai_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "aab_ak_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "aab_ak_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "aab_ak_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+",
        "aab_ak_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        " aab_ak_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "",
    ] {
        assert!(!is_access_key(malformed), "{malformed}");
        assert_eq!(
            reason(resolve_at(&store, &access_key_types(), malformed, Utc::now()).await),
            AccessKeyInactiveReason::Malformed
        );
    }
}

#[tokio::test]
async fn portal_mint_requires_a_live_session_a_usable_name_and_eligible_self_service_access_key_types()
 {
    let store = fixture().await;
    group(&store, "research", &["usr-bob"]).await;
    principal(&store, "usr-carol", "user", None).await;
    let alice = session(&store, "usr-alice").await;
    let bob = session(&store, "usr-bob").await;
    let carol = session(&store, "usr-carol").await;

    // The session must be the person's own and still live.
    assert_eq!(
        refusal(mint_portal(&store, "usr-alice", &bob, &["inference"], HOUR).await),
        AccessKeyRefusal::SessionRequired
    );
    assert_eq!(
        refusal(
            mint_portal(
                &store,
                "usr-alice",
                &Uuid::new_v4().to_string(),
                &["inference"],
                HOUR
            )
            .await
        ),
        AccessKeyRefusal::SessionRequired
    );
    // An issued agent token of the person is not a browser session.
    let agent = store
        .issue_broker_token(
            &hasher(),
            BrokerTokenIssueRequest {
                principal_id: "usr-alice".into(),
                name: "agent".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: json!({"readOnly": true, "allowedExecutionContexts": ["default"]}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        refusal(
            mint_portal(
                &store,
                "usr-alice",
                &agent.record.token_id,
                &["inference"],
                HOUR
            )
            .await
        ),
        AccessKeyRefusal::SessionRequired
    );
    let ended = session(&store, "usr-alice").await;
    store
        .revoke_browser_session(&ended, "usr-alice")
        .await
        .unwrap();
    assert_eq!(
        refusal(mint_portal(&store, "usr-alice", &ended, &["inference"], HOUR).await),
        AccessKeyRefusal::SessionRequired
    );

    // No name, no token.
    assert_eq!(
        refusal(mint_portal(&store, "usr-carol", &carol, &["inference"], HOUR).await),
        AccessKeyRefusal::NoAccountUsername
    );
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&[], &[], &["alice"]));
    assert_eq!(
        refusal(mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR).await),
        AccessKeyRefusal::AccountUsernameAwaitingConfirmation
    );
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&[], &["alice"], &[]));
    assert_eq!(
        refusal(mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR).await),
        AccessKeyRefusal::AccountUsernameReserved
    );
    store.configure_account_usernames(policy());

    // Every requested access key type must be one the person may hold and
    // self-service; nothing is trimmed. A type that is not configured is
    // refused like one the person may not hold.
    for (who, session, requested, expected, named) in [
        (
            "usr-alice",
            &alice,
            vec!["inference", "missing"],
            AccessKeyRefusal::AccessKeyTypeNotEligible,
            "missing",
        ),
        (
            "usr-alice",
            &alice,
            vec!["batch"],
            AccessKeyRefusal::AccessKeyTypeNotSelfService,
            "batch",
        ),
        (
            "usr-alice",
            &alice,
            vec!["inference", "research"],
            AccessKeyRefusal::AccessKeyTypeNotEligible,
            "research",
        ),
    ] {
        let refused = mint_portal(&store, who, session, &requested, HOUR)
            .await
            .unwrap_err();
        assert_eq!(refused.refusal, expected);
        assert_eq!(refused.access_key_type.as_deref(), Some(named));
        assert_eq!(
            refused.audit_details(),
            json!({"refusal": expected.as_str(), "accessKeyType": named})
        );
    }
    assert_eq!(
        mint_portal(&store, "usr-bob", &bob, &["research"], HOUR)
            .await
            .unwrap()
            .record
            .access_key_types,
        ["research"]
    );

    // An unoffered lifetime is refused by the first type that lacks it.
    let too_long = mint_portal(
        &store,
        "usr-alice",
        &alice,
        &["inference", "packages"],
        DAY + 1,
    )
    .await
    .unwrap_err();
    assert_eq!(too_long.refusal, AccessKeyRefusal::LifetimeNotOffered);
    assert_eq!(too_long.access_key_type.as_deref(), Some("inference"));
    mint_portal(&store, "usr-alice", &alice, &["inference", "packages"], DAY)
        .await
        .unwrap();
    mint_portal(&store, "usr-alice", &alice, &["inference"], 7 * DAY)
        .await
        .unwrap();

    // A person's own request never names a service account or a disabled
    // account.
    assert_eq!(
        refusal(mint_portal(&store, "robot", &alice, &["inference"], HOUR).await),
        AccessKeyRefusal::OwnerKind
    );
    store.set_principal_enabled("usr-bob", false).await.unwrap();
    assert_eq!(
        refusal(mint_portal(&store, "usr-bob", &bob, &["inference"], HOUR).await),
        AccessKeyRefusal::PrincipalDisabled
    );

    for (name, requested, lifetime) in [
        ("", vec!["inference"], HOUR),
        (" padded ", vec!["inference"], HOUR),
        ("laptop", vec![], HOUR),
        ("laptop", vec!["inference", "inference"], HOUR),
        ("laptop", vec!["Inference"], HOUR),
        ("laptop", vec!["inference"], 0),
        ("laptop", vec!["e"; 17], HOUR),
    ] {
        let mut request = portal_request("usr-alice", &alice, &requested, lifetime);
        request.name = name.into();
        assert!(matches!(
            store
                .mint_portal_access_key(&hasher(), &access_key_types(), &request)
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
    }
    assert_eq!(
        views_of(&store, Some("usr-alice"), false, false)
            .await
            .len(),
        2
    );
}

#[tokio::test]
async fn a_person_cannot_tell_a_type_they_may_not_hold_from_one_that_does_not_exist() {
    let store = fixture().await;
    let alice = session(&store, "usr-alice").await;
    // Alice may hold nothing: no type is offered to her.
    store
        .set_principal_access_key_types_for_test("usr-alice", &[], &[], &access_key_types())
        .await;
    assert!(
        store
            .portal_access_key_options(&access_key_types(), "usr-alice")
            .await
            .unwrap()
            .access_key_types
            .is_empty()
    );
    // A guessed ID is refused the same way whether it is not configured,
    // configured for administrators to issue, or configured for people to
    // create: the refusal and its message say nothing of which.
    let refused = async |id: &str| {
        mint_portal(&store, "usr-alice", &alice, &[id], HOUR)
            .await
            .unwrap_err()
    };
    let mut answers = Vec::new();
    for id in ["telemetry", "batch", "research", "inference"] {
        let refused = refused(id).await;
        assert_eq!(refused.access_key_type.as_deref(), Some(id));
        answers.push((refused.refusal, refused.message()));
    }
    assert_eq!(answers[0].0, AccessKeyRefusal::AccessKeyTypeNotEligible);
    assert!(
        answers.iter().all(|answer| *answer == answers[0]),
        "{answers:?}"
    );
    // Beside a type she may hold, the same.
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &["inference", "batch"],
            &[],
            &access_key_types(),
        )
        .await;
    for id in ["telemetry", "research"] {
        let refused = mint_portal(&store, "usr-alice", &alice, &["inference", id], HOUR)
            .await
            .unwrap_err();
        assert_eq!(refused.refusal, AccessKeyRefusal::AccessKeyTypeNotEligible);
        assert_eq!(refused.access_key_type.as_deref(), Some(id));
    }
    // What she is told apart is only what her options already show her: a
    // type she may hold that people do not create themselves.
    assert_eq!(
        refused("batch").await.refusal,
        AccessKeyRefusal::AccessKeyTypeNotSelfService
    );
    // An administrator, who can list the types, is told which it is.
    assert_eq!(
        refusal(mint_admin(&store, "usr-alice", &["telemetry"], HOUR).await),
        AccessKeyRefusal::AccessKeyTypeUnknown
    );
    assert_eq!(
        refusal(mint_admin(&store, "usr-alice", &["research"], HOUR).await),
        AccessKeyRefusal::AccessKeyTypeNotEligible
    );
}

#[tokio::test]
async fn a_portal_mint_refuses_a_session_the_portal_does_not_treat_as_signed_in() {
    let store = fixture().await;
    let minted = async |principal: &str, session: &str| {
        mint_portal(&store, principal, session, &["inference"], HOUR)
            .await
            .map(|issued| issued.record)
    };
    let refused = async |principal: &str, session: &str| {
        assert_eq!(
            minted(principal, session).await.unwrap_err().refusal,
            AccessKeyRefusal::SessionRequired
        );
    };
    // A session that must change its password first is not signed in.
    let passwords = LocalPasswordHasher {
        verification_hook: None,
        key: Arc::new([23; 32]),
    };
    store
        .enable_local_password(
            &passwords,
            LocalPasswordWriteRequest {
                principal_id: "usr-bob".into(),
                password: "first-password".into(),
                min_password_length: 8,
                password_change_required: true,
                actor: "admin".into(),
            },
        )
        .await
        .unwrap();
    let bob = store
        .authenticate_local_password_session(
            &passwords,
            &hasher(),
            LocalPasswordVerifyRequest {
                principal_id: "usr-bob".into(),
                password: "first-password".into(),
                source: "203.0.113.10".into(),
                max_failed_attempts: 3,
                lockout_ttl_seconds: 60,
            },
            3600,
            None,
        )
        .await
        .unwrap()
        .session;
    assert!(bob.record.revoked_at.is_none());
    refused("usr-bob", &bob.record.token_id).await;

    // Each state the session resolver refuses is refused by the mint's own
    // check too, without relying on the session having been revoked.
    let alice = session(&store, "usr-alice").await;
    minted("usr-alice", &alice).await.unwrap();
    for (name, enter, leave) in [
        (
            "the session's token is paused",
            "UPDATE broker_tokens SET paused_at = '2026-01-01T00:00:00Z', paused_by = 'admin'
             WHERE token_id = (SELECT token_id FROM browser_sessions WHERE principal_id = 'usr-alice')",
            "UPDATE broker_tokens SET paused_at = NULL, paused_by = NULL
             WHERE token_id = (SELECT token_id FROM browser_sessions WHERE principal_id = 'usr-alice')",
        ),
        (
            "the session must change its password",
            "UPDATE browser_sessions SET password_change_required = 1 WHERE principal_id = 'usr-alice'",
            "UPDATE browser_sessions SET password_change_required = 0 WHERE principal_id = 'usr-alice'",
        ),
        (
            "the sign-in method must change its password",
            "UPDATE principal_login_methods SET must_change_password = 1 WHERE principal_id = 'usr-alice'",
            "UPDATE principal_login_methods SET must_change_password = 0 WHERE principal_id = 'usr-alice'",
        ),
        (
            "the password was set after the sign-in",
            "UPDATE principal_login_methods SET password_set_at = '9999-01-01T00:00:00Z'
             WHERE principal_id = 'usr-alice'",
            "UPDATE principal_login_methods SET password_set_at = '2000-01-01T00:00:00Z'
             WHERE principal_id = 'usr-alice'",
        ),
        (
            "the sign-in method is disabled",
            "UPDATE principal_login_methods SET status = 'disabled' WHERE principal_id = 'usr-alice'",
            "UPDATE principal_login_methods SET status = 'active' WHERE principal_id = 'usr-alice'",
        ),
    ] {
        sql(&store, enter).await;
        assert_eq!(
            minted("usr-alice", &alice).await.map_err(|refused| refused.refusal),
            Err(AccessKeyRefusal::SessionRequired),
            "{name}"
        );
        sql(&store, leave).await;
        minted("usr-alice", &alice).await.unwrap_or_else(|refused| panic!("{name}: {refused:?}"));
    }
}

#[tokio::test]
async fn administrator_token_for_a_service_account_resolves_as_that_service_account() {
    let store = fixture().await;
    group(&store, "automation", &["robot"]).await;
    // An administrator's token does not need the self-service switch.
    let issued = mint_admin(&store, "robot", &["batch", "inference"], 7 * DAY)
        .await
        .unwrap();
    assert_eq!(issued.record.origin, AccessKeyOrigin::Administrator);
    assert_eq!(issued.record.created_by, "admin");
    let facts = active(resolve_at(&store, &access_key_types(), &issued.key, Utc::now()).await);
    assert_eq!(
        facts.subject,
        AccessKeySubject {
            kind: AccessKeySubjectKind::ServiceAccount,
            id: "robot".into()
        }
    );
    assert_eq!(facts.principal_id, "robot");
    assert_eq!(facts.origin, AccessKeyOrigin::Administrator);
    assert_eq!(facts.application, None);
    assert_eq!(facts.groups, ["automation"]);
    assert_eq!(
        facts
            .access_key_types
            .iter()
            .map(|access_key_type| access_key_type.name.as_str())
            .collect::<Vec<_>>(),
        ["batch", "inference"]
    );

    // Only a person or a service account owns a token.
    principal(&store, "sys", "system", None).await;
    assert_eq!(
        refusal(mint_admin(&store, "sys", &["inference"], HOUR).await),
        AccessKeyRefusal::OwnerKind
    );
    assert_eq!(
        refusal(mint_admin(&store, "robot", &["research"], HOUR).await),
        AccessKeyRefusal::AccessKeyTypeNotEligible
    );
    assert_eq!(
        refusal(mint_admin(&store, "robot", &["inference"], 7 * DAY + 1).await),
        AccessKeyRefusal::LifetimeNotOffered
    );
    assert!(matches!(
        store
            .mint_administrator_access_key(
                &hasher(),
                &access_key_types(),
                &admin_request("missing", &["inference"], HOUR)
            )
            .await,
        Err(ManagedStoreError::PrincipalNotFound)
    ));
    // A reservation the operator adds later applies to the service account:
    // it neither mints nor resolves until the entry is removed.
    for reserving in [
        AccountUsernamePolicy::for_test(&[], &["robot"], &[]),
        AccountUsernamePolicy::for_test(&[], &[], &["robot"]),
    ] {
        store.configure_account_usernames(reserving);
        assert_eq!(
            refusal(mint_admin(&store, "robot", &["inference"], HOUR).await),
            AccessKeyRefusal::AccountUsernameReserved
        );
        assert_eq!(
            reason(resolve_at(&store, &access_key_types(), &issued.key, Utc::now()).await),
            AccessKeyInactiveReason::AccountUsernameReserved
        );
    }
    store.configure_account_usernames(policy());
    assert!(
        resolve_at(&store, &access_key_types(), &issued.key, Utc::now())
            .await
            .is_active()
    );

    // The token ends with the service account's kind and state.
    store.set_principal_enabled("robot", false).await.unwrap();
    assert_eq!(
        refusal(mint_admin(&store, "robot", &["inference"], HOUR).await),
        AccessKeyRefusal::PrincipalDisabled
    );
    assert_eq!(
        reason(resolve_at(&store, &access_key_types(), &issued.key, Utc::now()).await),
        AccessKeyInactiveReason::PrincipalDisabled
    );
    store.set_principal_enabled("robot", true).await.unwrap();
    sql(
        &store,
        "UPDATE principals SET kind = 'system' WHERE principal_id = 'robot';
         UPDATE principals SET kind = 'service_account' WHERE principal_id = 'robot';",
    )
    .await;
    assert_eq!(
        reason(resolve_at(&store, &access_key_types(), &issued.key, Utc::now()).await),
        AccessKeyInactiveReason::UsernameIncarnationChanged
    );
}

#[tokio::test]
async fn an_administrator_issues_a_token_for_a_person_and_it_is_the_person_s_own() {
    let store = fixture().await;
    let owned = async |id: &str| {
        store
            .portal_access_key_options(&access_key_types(), id)
            .await
            .unwrap()
            .has_keys
    };
    assert!(!owned("usr-alice").await);

    // No session of hers is needed, and `batch` is a type people cannot
    // create themselves: only an administrator hands it out.
    let issued = mint_admin(&store, "usr-alice", &["batch", "inference"], HOUR)
        .await
        .unwrap();
    assert_eq!(issued.record.principal_id, "usr-alice");
    assert_eq!(issued.record.origin, AccessKeyOrigin::Administrator);
    assert_eq!(issued.record.created_by, "admin");
    let now = Utc::now();
    let facts = active(resolve_at(&store, &access_key_types(), &issued.key, now).await);
    assert_eq!(
        facts.subject,
        AccessKeySubject {
            kind: AccessKeySubjectKind::User,
            id: "alice".into()
        }
    );
    assert_eq!(facts.origin, AccessKeyOrigin::Administrator);
    assert_eq!(facts.application, None);
    assert_eq!(
        facts
            .access_key_types
            .iter()
            .map(|access_key_type| access_key_type.name.as_str())
            .collect::<Vec<_>>(),
        ["batch", "inference"]
    );
    let alice = session(&store, "usr-alice").await;
    assert_eq!(
        refusal(mint_portal(&store, "usr-alice", &alice, &["batch"], HOUR).await),
        AccessKeyRefusal::AccessKeyTypeNotSelfService
    );

    // The token is hers: it is in her list beside one she created, and she
    // revokes it herself.
    let own = mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    assert!(owned("usr-alice").await && !owned("usr-bob").await);
    let listed = store
        .list_access_key_views(
            &access_key_types(),
            &AccessKeyListFilter {
                principal_id: Some("usr-alice".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .keys;
    let entry = |key_id: &str| {
        let view = listed
            .iter()
            .find(|view| view.record.key_id == key_id)
            .unwrap();
        (
            view.record.origin,
            view.record.created_by.clone(),
            view.status,
        )
    };
    assert_eq!(listed.len(), 2);
    assert_eq!(
        entry(&issued.record.key_id),
        (
            AccessKeyOrigin::Administrator,
            "admin".to_string(),
            AccessKeyStatus::Active
        )
    );
    assert_eq!(
        entry(&own.record.key_id),
        (
            AccessKeyOrigin::Portal,
            "usr-alice".to_string(),
            AccessKeyStatus::Active
        )
    );

    // The same checks as her own mint, apart from the session and the
    // self-service switch, inside the mint's transaction; nothing is
    // trimmed.
    for (requested, lifetime, expected) in [
        (
            &["inference", "research"][..],
            HOUR,
            AccessKeyRefusal::AccessKeyTypeNotEligible,
        ),
        (
            &["inference", "telemetry"][..],
            HOUR,
            AccessKeyRefusal::AccessKeyTypeUnknown,
        ),
        (
            &["batch", "inference"][..],
            7 * DAY + 1,
            AccessKeyRefusal::LifetimeNotOffered,
        ),
    ] {
        assert_eq!(
            refusal(mint_admin(&store, "usr-alice", requested, lifetime).await),
            expected,
            "{requested:?}"
        );
    }
    let version = store.identity_access("usr-alice").await.unwrap().version;
    store
        .set_identity_access_paused("usr-alice", true, version, "admin")
        .await
        .unwrap();
    assert_eq!(
        refusal(mint_admin(&store, "usr-alice", &["inference"], HOUR).await),
        AccessKeyRefusal::IdentityAccessPaused
    );
    let version = store.identity_access("usr-alice").await.unwrap().version;
    store
        .set_identity_access_paused("usr-alice", false, version, "admin")
        .await
        .unwrap();
    store
        .set_principal_enabled("usr-alice", false)
        .await
        .unwrap();
    assert_eq!(
        refusal(mint_admin(&store, "usr-alice", &["inference"], HOUR).await),
        AccessKeyRefusal::PrincipalDisabled
    );
    store
        .set_principal_enabled("usr-alice", true)
        .await
        .unwrap();

    // It stops working by the rules of a token she created: her access to
    // a type withdrawn, then her name changed.
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &["inference", "packages"],
            &["batch"],
            &access_key_types(),
        )
        .await;
    assert_eq!(
        active(resolve_at(&store, &access_key_types(), &issued.key, now).await)
            .access_key_types
            .iter()
            .map(|access_key_type| access_key_type.name.as_str())
            .collect::<Vec<_>>(),
        ["inference"]
    );
    store
        .set_account_username("usr-alice", "alice.renamed", "admin")
        .await
        .unwrap()
        .unwrap();
    for token in [&issued.key, &own.key] {
        assert_eq!(
            reason(resolve_at(&store, &access_key_types(), token, now).await),
            AccessKeyInactiveReason::UsernameIncarnationChanged
        );
    }
    // Without a usable name nothing is issued for her either.
    store
        .set_account_username_setting("usr-alice", &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        refusal(mint_admin(&store, "usr-alice", &["inference"], HOUR).await),
        AccessKeyRefusal::NoAccountUsername
    );
    // She revokes the administrator's token like her own.
    let revoked = store
        .revoke_access_key(&issued.record.key_id, Some("usr-alice"), "usr-alice")
        .await
        .unwrap()
        .unwrap();
    assert!(revoked.newly_revoked);
    assert_eq!(revoked.record.revoked_by.as_deref(), Some("usr-alice"));
    assert_eq!(
        reason(resolve_at(&store, &access_key_types(), &issued.key, now).await),
        AccessKeyInactiveReason::Revoked
    );
}

/// The vendored copy of the fixtures shared with the resolving service.
fn shared_fixture(name: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/access-key-resolution")
            .join(name),
    )
    .unwrap()
}

#[test]
fn shared_max_group_answers_exercise_both_resolution_limits() {
    for name in [
        "answer.active.max-groups.json",
        "answer.identity-token.active.max-groups.json",
    ] {
        let wire = shared_fixture(name);
        let answer: Value = serde_json::from_str(&wire).unwrap();
        let groups = answer["groups"].as_array().unwrap();
        assert_eq!(groups.len(), ACCESS_KEY_RESOLUTION_MAX_GROUPS);
        assert!(
            groups
                .iter()
                .all(|group| group.as_str().unwrap().len() == 128)
        );
        // Consumers must handle answers above the old cap even without whitespace.
        assert!(serde_json::to_vec(&answer).unwrap().len() > 16 * 1024);
        assert!(wire.len() <= ACCESS_KEY_RESOLUTION_MAX_ANSWER_BYTES);
    }
}

/// The store produces exactly the active portal and administrator answers,
/// for a service account and for a person, and the inactive answer of the
/// shared fixtures.
#[tokio::test]
async fn resolution_answers_are_exactly_the_shared_wire_answers() {
    let index: Value = serde_json::from_str(&shared_fixture("index.json")).unwrap();
    let names = |list: &Value| {
        list.as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    // Application-origin issuance and resolution have their own coverage in
    // application_access_key_tests.
    assert_eq!(
        names(&index["answers"]["callerAcceptsAsSubject"]),
        [
            "answer.active.portal.json",
            "answer.active.application.json",
            "answer.active.administrator.json",
            "answer.active.administrator-user.json",
            "answer.active.never.json",
            "answer.active.never-finite-type.json",
            "answer.active.max-groups.json"
        ]
    );
    let unmatched_fixture = index["answers"]["endpointInactiveForms"]["unknownOrMalformedKey"]
        .as_str()
        .unwrap();
    let shared = |name: &str| serde_json::from_str::<Value>(&shared_fixture(name)).unwrap();
    let request: Value = shared(&names(&index["requests"]["valid"])[0]);
    let portal_token = request["key"].as_str().unwrap().to_string();
    assert!(is_access_key(&portal_token));

    let store = fixture().await;
    principal(&store, "nightly-evals", "service_account", None).await;
    store
        .set_principal_access_key_types_for_test(
            "nightly-evals",
            &["inference"],
            &[],
            &access_key_types(),
        )
        .await;
    principal(&store, "usr-dana", "user", None).await;
    store
        .set_principal_access_key_types_for_test(
            "usr-dana",
            &["inference"],
            &[],
            &access_key_types(),
        )
        .await;
    group(&store, "platform", &["usr-alice", "usr-dana"]).await;
    let administrator_token = "aab_ak_B1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v";
    let person_token = "aab_ak_D1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v";
    sql(&store,&format!(
            "DELETE FROM account_usernames WHERE principal_id IN ('usr-alice', 'nightly-evals', 'usr-dana');
             INSERT INTO account_usernames
               (account_username, principal_id, holder_kind, incarnation, origin, assigned_at, assigned_by)
             VALUES ('alice', 'usr-alice', 'user', 'n1-7b0c2f', 'derived', '2026-11-01T00:00:00Z', 'admin'),
                    ('nightly-evals', 'nightly-evals', 'service_account', 'n1-0001', 'service_account',
                     '2026-11-01T00:00:00Z', 'admin'),
                    ('dana', 'usr-dana', 'user', 'n1-44d0', 'administrator', '2026-11-01T00:00:00Z',
                     'admin');
             INSERT INTO access_keys
               (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at,
                created_by, expires_at)
             VALUES ('ak_01HZXK3Q8', '{}', 'usr-alice', 'laptop', 'portal', 'n1-7b0c2f',
                     '2026-11-24T02:00:00Z', 'usr-alice', '2026-12-01T02:00:00Z'),
                    ('ak_01HZXK5BB', '{}', 'nightly-evals', 'nightly job', 'administrator', 'n1-0001',
                     '2026-11-20T00:00:00Z', 'admin', '2026-12-20T00:00:00Z'),
                    ('ak_01HZXK6CC', '{}', 'usr-dana', 'workstation', 'administrator', 'n1-44d0',
                     '2026-11-24T02:00:00Z', 'admin', '2026-12-01T02:00:00Z');
             INSERT INTO access_key_type_links (key_id, access_key_type, access_key_type_order)
             VALUES ('ak_01HZXK3Q8', 'inference', 0), ('ak_01HZXK5BB', 'inference', 0),
                    ('ak_01HZXK6CC', 'inference', 0);",
            hasher().hash(&portal_token).unwrap(),
            hasher().hash(administrator_token).unwrap(),
            hasher().hash(person_token).unwrap(),
        )).await;
    let access_key_types = AccessKeyTypes::for_test([access_key_type("inference", 30 * DAY)]);
    let now = time("2026-11-26T12:00:00Z");

    let portal = resolve_at(&store, &access_key_types, &portal_token, now).await;
    assert_eq!(
        serde_json::to_value(&portal).unwrap(),
        shared("answer.active.portal.json")
    );
    // The members are written in the contract's order.
    assert_eq!(
        serde_json::to_string(&portal).unwrap(),
        r#"{"active":true,"subject":{"kind":"user","id":"alice"},"usernameIncarnation":"n1-7b0c2f","groups":["platform"],"types":[{"name":"inference","validUntil":"2026-12-01T02:00:00Z"}],"origin":"portal","application":null,"keyId":"ak_01HZXK3Q8","expiresAt":"2026-12-01T02:00:00Z"}"#
    );
    assert_eq!(
        serde_json::to_value(resolve_at(&store, &access_key_types, administrator_token, now).await)
            .unwrap(),
        shared("answer.active.administrator.json")
    );
    // An administrator's key for a person resolves as that person.
    assert_eq!(
        serde_json::to_value(resolve_at(&store, &access_key_types, person_token, now).await)
            .unwrap(),
        shared("answer.active.administrator-user.json")
    );
    // Unmatched values disclose no identity or reason.
    for (token, at) in [
        ("aab_ak_C1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v", now),
        ("aab_ak_short", now),
    ] {
        let inactive = resolve_at(&store, &access_key_types, token, at).await;
        assert!(!inactive.is_active());
        assert_eq!(
            serde_json::to_value(&inactive).unwrap(),
            shared(unmatched_fixture)
        );
        assert_eq!(
            serde_json::to_string(&inactive).unwrap(),
            r#"{"active":false}"#
        );
    }
    assert_eq!(
        serde_json::to_value(
            resolve_at(
                &store,
                &access_key_types,
                &portal_token,
                time("2026-12-01T02:00:00Z")
            )
            .await
        )
        .unwrap(),
        json!({"active": false, "keyId": "ak_01HZXK3Q8",
            "owner": {"kind": "user", "id": "alice"}, "reason": "expired"})
    );
    // The requests the endpoint answers 400 are not an object whose one
    // member is a well-formed access key: a positional array of the same
    // token is among them.
    for entry in index["requests"]["endpointMustAnswer400"]
        .as_array()
        .unwrap()
    {
        let request = shared(entry["file"].as_str().unwrap());
        let well_formed = request.as_object().is_some_and(|object| object.len() == 1)
            && request["key"].as_str().is_some_and(is_access_key);
        assert!(!well_formed, "{}", entry["why"]);
    }
}

#[tokio::test]
async fn inactive_resolutions_carry_the_reason_and_stored_identity() {
    let store = fixture().await;
    let session = session(&store, "usr-alice").await;
    let config = access_key_types();
    let mint = async |requested: &[&str]| {
        mint_portal(&store, "usr-alice", &session, requested, HOUR)
            .await
            .unwrap()
    };
    let now = Utc::now();
    let check = async |token: &str, at: DateTime<Utc>| resolve_at(&store, &config, token, at).await;

    let unknown = check("aab_ak_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", now).await;
    assert_eq!(
        unknown,
        AccessKeyResolution::Inactive(AccessKeyInactive {
            reason: AccessKeyInactiveReason::Unknown,
            key_id: None,
            owner: None,
        })
    );

    let issued = mint(&["inference"]).await;
    assert!(check(&issued.key, now).await.is_active());
    // At its expiry a token is no longer active.
    let expiry = time(issued.record.expires_at.as_deref().unwrap());
    assert!(
        check(&issued.key, expiry - Duration::seconds(1))
            .await
            .is_active()
    );
    let expired = check(&issued.key, expiry).await;
    assert_eq!(
        expired,
        AccessKeyResolution::Inactive(AccessKeyInactive {
            reason: AccessKeyInactiveReason::Expired,
            key_id: Some(issued.record.key_id.clone()),
            owner: Some(AccessKeySubject {
                kind: AccessKeySubjectKind::User,
                id: "alice".into()
            }),
        })
    );

    // A name on the operator's lists stops resolving without any write.
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&[], &[], &["alice"]));
    assert_eq!(
        reason(check(&issued.key, now).await),
        AccessKeyInactiveReason::AccountUsernameAwaitingConfirmation
    );
    store
        .confirm_account_username("usr-alice", "alice", "admin")
        .await
        .unwrap()
        .unwrap();
    assert!(check(&issued.key, now).await.is_active());
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&[], &["alice"], &[]));
    assert_eq!(
        reason(check(&issued.key, now).await),
        AccessKeyInactiveReason::AccountUsernameReserved
    );
    store.configure_account_usernames(policy());

    store
        .set_principal_enabled("usr-alice", false)
        .await
        .unwrap();
    assert_eq!(
        reason(check(&issued.key, now).await),
        AccessKeyInactiveReason::PrincipalDisabled
    );
    store
        .set_principal_enabled("usr-alice", true)
        .await
        .unwrap();
    assert!(check(&issued.key, now).await.is_active());

    // A changed name ends the tokens of the earlier incarnation, and so
    // does setting the earlier name again.
    let changed = store
        .set_account_username("usr-alice", "asmith", "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(changed.ended_keys, 1);
    assert_eq!(
        reason(check(&issued.key, now).await),
        AccessKeyInactiveReason::UsernameIncarnationChanged
    );
    store
        .set_account_username("usr-alice", "alice", "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reason(check(&issued.key, now).await),
        AccessKeyInactiveReason::UsernameIncarnationChanged
    );
    let renamed = mint(&["inference"]).await;
    assert_eq!(active(check(&renamed.key, now).await).subject.id, "alice");
    let released = store
        .set_account_username_setting("usr-alice", &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(released.ended_keys, 1);
    for token in [&issued.key, &renamed.key] {
        assert_eq!(
            reason(check(token, now).await),
            AccessKeyInactiveReason::NoAccountUsername
        );
    }

    // Revocation wins over every later state.
    store
        .set_account_username("usr-alice", "alice", "admin")
        .await
        .unwrap()
        .unwrap();
    let revoked = mint(&["inference"]).await;
    store
        .revoke_access_key(&revoked.record.key_id, None, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reason(check(&revoked.key, now).await),
        AccessKeyInactiveReason::Revoked
    );
    assert_eq!(
        reason(check(&revoked.key, expiry + Duration::days(1)).await),
        AccessKeyInactiveReason::Revoked
    );

    // More groups than an answer may hold is not answered with fewer.
    let many = mint(&["inference"]).await;
    for count in 1..=256 {
        group(&store, &format!("g{count}"), &["usr-alice"]).await;
        if matches!(count, 64 | 65 | 255 | 256) {
            assert_eq!(active(check(&many.key, now).await).groups.len(), count);
        }
    }
    group(&store, "one-too-many", &["usr-alice"]).await;
    assert_eq!(
        reason(check(&many.key, now).await),
        AccessKeyInactiveReason::GroupLimitExceeded
    );
    store
        .remove_group("usr-alice", "one-too-many")
        .await
        .unwrap();
    assert_eq!(active(check(&many.key, now).await).groups.len(), 256);
    assert_eq!(
        reason(check(&revoked.key, now).await),
        AccessKeyInactiveReason::Revoked
    );
    assert_eq!(
        reason(check(&many.key, now + Duration::days(1)).await),
        AccessKeyInactiveReason::Expired
    );
}

#[tokio::test]
async fn an_application_key_without_its_access_is_inactive_and_hidden() {
    let store = fixture().await;
    // An application key retains its row when its access is gone.
    let raw = format!("{ACCESS_KEY_PREFIX}{}", "B".repeat(43));
    let incarnation = store
        .principal_account_username("usr-alice")
        .await
        .unwrap()
        .name
        .unwrap()
        .incarnation;
    let now = Utc::now();
    let conn = store.pg_client().await;
    let insert = async |key_id: &str, owner: &str, raw: &str| {
        conn.execute(
            "INSERT INTO access_keys
              (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at,
               created_by, expires_at, revoked_at, revoked_by, last_used_at)
             VALUES ($1, $2, $3, 'from an application', 'application', $4, $5, $3, $6,
                     NULL, NULL, NULL)",
            &[
                &key_id,
                &hasher().hash(raw).unwrap(),
                &owner,
                &incarnation,
                &normalized_timestamp(now),
                &normalized_timestamp(now + Duration::hours(1)),
            ],
        )
        .await?;
        conn.execute(
            "INSERT INTO access_key_type_links (key_id, access_key_type, access_key_type_order)
             VALUES ($1,'inference',0)",
            &[&key_id],
        )
        .await
    };
    insert("ak_application", "usr-alice", &raw).await.unwrap();
    let later = now + Duration::minutes(1);
    // The absent access makes the key inactive, even with a usable owner.
    assert_eq!(
        resolve_at(&store, &access_key_types(), &raw, later).await,
        AccessKeyResolution::Inactive(AccessKeyInactive {
            reason: AccessKeyInactiveReason::Revoked,
            key_id: Some("ak_application".into()),
            owner: Some(AccessKeySubject {
                kind: AccessKeySubjectKind::User,
                id: "alice".into()
            }),
        })
    );
    assert_eq!(
        serde_json::to_value(resolve_at(&store, &access_key_types(), &raw, later).await).unwrap(),
        json!({"active": false, "keyId": "ak_application",
            "owner": {"kind": "user", "id": "alice"}, "reason": "revoked"})
    );
    assert!(
        store
            .list_access_key_views_at(
                &access_key_types(),
                &AccessKeyListFilter {
                    principal_id: Some("usr-alice".into()),
                    ..Default::default()
                },
                later,
            )
            .await
            .unwrap()
            .keys
            .is_empty()
    );
    assert!(store.access_key("ak_application").await.unwrap().is_none());
    // A service account never holds a key of that origin: the store
    // refuses the row.
    let refused = insert(
        "ak_application_robot",
        "robot",
        &format!("{ACCESS_KEY_PREFIX}{}", "C".repeat(43)),
    )
    .await
    .unwrap_err();
    let error = refused.as_db_error().unwrap();
    assert_eq!(error.code().code(), "23514");
    assert_eq!(error.constraint(), Some("access_keys_origin_matches_owner"));
}

#[tokio::test]
async fn pausing_a_person_s_identity_access_pauses_their_access_keys_until_resumed() {
    let store = fixture().await;
    let alice = session(&store, "usr-alice").await;
    let issued = mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    let robot = mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();
    let config = access_key_types();
    let check = async |token: &str| resolve_at(&store, &config, token, Utc::now()).await;
    let set_paused = async |paused: bool| {
        let version = store.identity_access("usr-alice").await.unwrap().version;
        store
            .set_identity_access_paused("usr-alice", paused, version, "admin")
            .await
            .unwrap();
    };
    assert!(check(&issued.key).await.is_active());

    set_paused(true).await;
    let paused = check(&issued.key).await;
    assert_eq!(
        paused,
        AccessKeyResolution::Inactive(AccessKeyInactive {
            reason: AccessKeyInactiveReason::IdentityAccessPaused,
            key_id: Some(issued.record.key_id.clone()),
            owner: Some(AccessKeySubject {
                kind: AccessKeySubjectKind::User,
                id: "alice".into()
            }),
        })
    );
    assert_eq!(
        serde_json::to_value(&paused).unwrap(),
        json!({"active": false, "keyId": issued.record.key_id,
            "owner": {"kind": "user", "id": "alice"}, "reason": "identity_access_paused"})
    );
    // A paused person cannot mint either; nobody else is affected.
    assert_eq!(
        refusal(mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR).await),
        AccessKeyRefusal::IdentityAccessPaused
    );
    assert!(check(&robot.key).await.is_active());
    // The pause changes no token row.
    let stored = store
        .access_key(&issued.record.key_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (&stored.revoked_at, &stored.expires_at),
        (&None, &issued.record.expires_at)
    );

    set_paused(false).await;
    assert!(check(&issued.key).await.is_active());
    mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();

    // A person without a gate row never resolves or mints: the mint is
    // refused with the reason a resolution records.
    sql(
        &store,
        "DELETE FROM principal_identity_access WHERE principal_id = 'usr-alice'",
    )
    .await;
    assert_eq!(
        reason(check(&issued.key).await),
        AccessKeyInactiveReason::IdentityAccessMissing
    );
    assert_eq!(
        refusal(
            store
                .mint_portal_access_key(
                    &hasher(),
                    &config,
                    &portal_request("usr-alice", &alice, &["inference"], HOUR)
                )
                .await
                .unwrap()
        ),
        AccessKeyRefusal::IdentityAccessMissing
    );
    assert!(check(&robot.key).await.is_active());
}

#[tokio::test]
async fn access_key_type_lifetime_and_eligibility_are_read_at_resolution() {
    let store = fixture().await;
    group(&store, "research", &["usr-alice"]).await;
    group(&store, "retired", &["usr-alice"]).await;
    sql(
        &store,
        "UPDATE groups SET status = 'disabled' WHERE group_id = 'retired'",
    )
    .await;
    let session = session(&store, "usr-alice").await;
    let issued = mint_portal(
        &store,
        "usr-alice",
        &session,
        &["research", "packages", "inference"],
        DAY,
    )
    .await
    .unwrap();
    let created = time(&issued.record.created_at);
    let expires = time(issued.record.expires_at.as_deref().unwrap());
    let names = |facts: &AccessKeyFacts| {
        facts
            .access_key_types
            .iter()
            .map(|access_key_type| access_key_type.name.clone())
            .collect::<Vec<_>>()
    };

    let facts = active(resolve_at(&store, &access_key_types(), &issued.key, created).await);
    assert_eq!(names(&facts), ["research", "packages", "inference"]);
    // Only active local groups are returned.
    assert_eq!(facts.groups, ["research"]);
    assert_eq!(facts.expires_at, issued.record.expires_at);
    for access_key_type in &facts.access_key_types {
        // Never later than the token's expiry, even under a longer maximum.
        assert_eq!(access_key_type.valid_until, issued.record.expires_at);
    }

    // Lowering a maximum shortens that access key type for an existing token.
    let lowered = AccessKeyTypes::for_test([
        access_key_type("inference", 7 * DAY),
        access_key_type("packages", 2 * HOUR),
        access_key_type("research", 6 * HOUR),
    ]);
    let facts =
        active(resolve_at(&store, &lowered, &issued.key, created + Duration::hours(1)).await);
    assert_eq!(names(&facts), ["research", "packages", "inference"]);
    assert_eq!(
        facts
            .access_key_types
            .iter()
            .map(|access_key_type| time(access_key_type.valid_until.as_deref().unwrap()) - created)
            .collect::<Vec<_>>(),
        [Duration::hours(6), Duration::hours(2), Duration::days(1)]
    );
    // An access key type is not returned from its `validUntil` on.
    let facts =
        active(resolve_at(&store, &lowered, &issued.key, created + Duration::hours(2)).await);
    assert_eq!(names(&facts), ["research", "inference"]);
    let facts =
        active(resolve_at(&store, &lowered, &issued.key, created + Duration::hours(6)).await);
    assert_eq!(names(&facts), ["inference"]);
    // Raising a maximum never extends a token past its expiry.
    assert_eq!(
        reason(resolve_at(&store, &lowered, &issued.key, expires).await),
        AccessKeyInactiveReason::Expired
    );

    // What a group allows follows current local membership.
    store.remove_group("usr-alice", "research").await.unwrap();
    let facts = active(resolve_at(&store, &access_key_types(), &issued.key, created).await);
    assert_eq!(names(&facts), ["packages", "inference"]);
    assert!(facts.groups.is_empty());
    // Access withdrawn after the mint stops the access key type for a token
    // minted before, one access key type at a time, and restoring it brings the
    // access key type back.
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &["packages"],
            &["inference"],
            &access_key_types(),
        )
        .await;
    assert_eq!(
        names(&active(
            resolve_at(&store, &access_key_types(), &issued.key, created).await
        )),
        ["packages"]
    );
    // A group's allowance does not lift the account's own denial.
    group(&store, "inference", &["usr-alice"]).await;
    assert_eq!(
        names(&active(
            resolve_at(&store, &access_key_types(), &issued.key, created).await
        )),
        ["packages"]
    );
    // With nothing said by the account, the group's allowance is enough.
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &["packages"],
            &[],
            &access_key_types(),
        )
        .await;
    assert_eq!(
        names(&active(
            resolve_at(&store, &access_key_types(), &issued.key, created).await
        )),
        ["packages", "inference"]
    );

    // A token whose every access key type was removed or expired is inactive.
    for remaining in [
        AccessKeyTypes::default(),
        AccessKeyTypes::for_test([access_key_type("other", DAY)]),
    ] {
        assert_eq!(
            reason(resolve_at(&store, &remaining, &issued.key, created).await),
            AccessKeyInactiveReason::NoAccessKeyType
        );
    }
    // So is one whose subject may hold none of them any more.
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &[],
            &["inference", "packages"],
            &access_key_types(),
        )
        .await;
    assert_eq!(
        reason(resolve_at(&store, &access_key_types(), &issued.key, created).await),
        AccessKeyInactiveReason::NoAccessKeyType
    );
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &ACCOUNT_ACCESS_KEY_TYPES,
            &[],
            &access_key_types(),
        )
        .await;
    assert!(
        resolve_at(&store, &access_key_types(), &issued.key, created)
            .await
            .is_active()
    );
    assert_eq!(
        reason(
            resolve_at(
                &store,
                &AccessKeyTypes::for_test([access_key_type("packages", HOUR)]),
                &issued.key,
                created + Duration::hours(1)
            )
            .await
        ),
        AccessKeyInactiveReason::NoAccessKeyType
    );
}

#[tokio::test]
async fn last_used_is_written_at_most_once_in_five_minutes_and_never_fails_a_resolution() {
    let store = fixture().await;
    let session = session(&store, "usr-alice").await;
    let issued = mint_portal(&store, "usr-alice", &session, &["inference"], DAY)
        .await
        .unwrap();
    let config = access_key_types();
    let created = time(&issued.record.created_at);
    let last_used = async || {
        store
            .access_key(&issued.record.key_id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at
            .map(|value| time(&value))
    };
    let at = |seconds: i64| created + Duration::seconds(seconds);

    // An inspection without a use records nothing.
    assert!(
        store
            .access_key_resolution(&config, &issued.record.key_id)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
    assert_eq!(last_used().await, None);

    assert!(
        resolve_at(&store, &config, &issued.key, at(10))
            .await
            .is_active()
    );
    assert_eq!(last_used().await, Some(at(10)));
    for seconds in [11, 150, 309] {
        assert!(
            resolve_at(&store, &config, &issued.key, at(seconds))
                .await
                .is_active()
        );
        assert_eq!(last_used().await, Some(at(10)), "{seconds}");
    }
    assert!(
        resolve_at(&store, &config, &issued.key, at(310))
            .await
            .is_active()
    );
    assert_eq!(last_used().await, Some(at(310)));

    // An inactive resolution is not a use.
    store
        .set_principal_enabled("usr-alice", false)
        .await
        .unwrap();
    assert!(
        !resolve_at(&store, &config, &issued.key, at(1000))
            .await
            .is_active()
    );
    store
        .set_principal_enabled("usr-alice", true)
        .await
        .unwrap();
    assert_eq!(last_used().await, Some(at(310)));

    // A write that fails leaves the answer as it is.
    sql(
        &store,
        "CREATE TRIGGER refuse_last_used BEFORE UPDATE OF last_used_at ON access_keys
         FOR EACH ROW EXECUTE FUNCTION main.reject_mutation();",
    )
    .await;
    let logged = LoggedEvents::default();
    let resolved = {
        use tracing_subscriber::layer::SubscriberExt;
        let _capture =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(logged.clone()));
        active(resolve_at(&store, &config, &issued.key, at(2000)).await)
    };
    assert_eq!(resolved.key_id, issued.record.key_id);
    assert_eq!(last_used().await, Some(at(310)));
    // The failure is logged under the key's ID, in the member name the
    // records and audit details use, and never with the key itself.
    let events = logged.0.lock().unwrap().clone();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(
        events[0].get("event").map(String::as_str),
        Some("access_key_last_used_write_failed")
    );
    assert_eq!(events[0].get("keyId"), Some(&issued.record.key_id));
    assert!(!events[0].contains_key("tokenId"), "{events:?}");
    assert!(
        events[0].values().all(|value| !value.contains("aab_ak_")),
        "{events:?}"
    );
    sql(&store, "DROP TRIGGER refuse_last_used ON access_keys").await;
    assert!(
        resolve_at(&store, &config, &issued.key, at(2001))
            .await
            .is_active()
    );
    assert_eq!(last_used().await, Some(at(2001)));
}

#[tokio::test]
async fn a_key_no_store_holds_costs_one_indexed_read_and_no_write() {
    let store = fixture().await;
    let issued = mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();
    let now = time(&issued.record.created_at) + Duration::minutes(1);
    // The normal PostgreSQL planner can prefer a sequential scan on a
    // single-row table. Give it representative cardinality and real stats.
    let client = store.pg_client().await;
    // Each managed write installs a fresh transaction receipt, including
    // updates that assign an unchanged value.
    let last_write = async || {
        client
            .query_one(
                "SELECT operation_id::text FROM main.broker_mutation WHERE singleton",
                &[],
            )
            .await
            .unwrap()
            .get::<_, String>(0)
    };
    insert_history(&client, &issued.record.key_id, 1500).await;
    let unknown = format!("{ACCESS_KEY_PREFIX}{}", "A".repeat(43));
    let before = last_write().await;
    for _ in 0..3 {
        let resolution = query::BUSINESS_READS
            .scope(std::cell::RefCell::default(), async {
                let answer = resolve_at(&store, &access_key_types(), &unknown, now).await;
                query::BUSINESS_READS.with(|reads| {
                    assert_eq!(reads.borrow().as_slice(), [token_lookup_query("key_hash")]);
                });
                answer
            })
            .await;
        assert_eq!(
            resolution,
            AccessKeyResolution::Inactive(AccessKeyInactive {
                reason: AccessKeyInactiveReason::Unknown,
                key_id: None,
                owner: None,
            })
        );
    }
    assert_eq!(last_write().await, before);
    let plan = bounded_plan(
        &client,
        &token_lookup_query("key_hash"),
        bind![hasher().hash(&unknown).unwrap()],
    )
    .await;
    assert_eq!(plan["Index Name"], "access_keys_key_hash_key");
    assert_eq!(plan_rows(&plan, "Actual Rows"), 0.0);
    assert!(plan["Index Cond"].as_str().unwrap().contains("key_hash ="));

    // Nor does a stored key that is not active: only an active answer
    // records a use.
    store
        .revoke_access_key(&issued.record.key_id, None, "admin")
        .await
        .unwrap()
        .unwrap();
    let before = last_write().await;
    assert_eq!(
        reason(resolve_at(&store, &access_key_types(), &issued.key, now).await),
        AccessKeyInactiveReason::Revoked
    );
    assert_eq!(last_write().await, before);
}

#[tokio::test]
async fn tokens_are_listed_and_revoked_by_their_owner_or_an_administrator() {
    let store = fixture().await;
    let alice = session(&store, "usr-alice").await;
    let bob = session(&store, "usr-bob").await;
    let first = mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    let second = mint_portal(&store, "usr-alice", &alice, &["packages"], HOUR)
        .await
        .unwrap();
    let other = mint_portal(&store, "usr-bob", &bob, &["inference"], HOUR)
        .await
        .unwrap();
    let robot = mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();

    let ids = |views: Vec<AccessKeyView>| {
        views
            .into_iter()
            .map(|view| view.record.key_id)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        ids(views_of(&store, Some("usr-alice"), false, false).await),
        BTreeSet::from([first.record.key_id.clone(), second.record.key_id.clone()])
    );
    assert_eq!(ids(views_of(&store, None, false, false).await).len(), 4);
    assert_eq!(
        store.access_key(&robot.record.key_id).await.unwrap(),
        Some(robot.record.clone())
    );
    assert_eq!(store.access_key("ak_missing").await.unwrap(), None);
    assert_eq!(store.access_key("not an id").await.unwrap(), None);
    assert!(matches!(
        store
            .list_access_key_views(
                &access_key_types(),
                &AccessKeyListFilter {
                    principal_id: Some("missing".into()),
                    ..Default::default()
                }
            )
            .await,
        Err(ManagedStoreError::PrincipalNotFound)
    ));

    // A person revokes only their own tokens.
    assert_eq!(
        store
            .revoke_access_key(&other.record.key_id, Some("usr-alice"), "usr-alice")
            .await
            .unwrap(),
        None
    );
    assert!(
        resolve_at(&store, &access_key_types(), &other.key, Utc::now())
            .await
            .is_active()
    );
    let revoked = store
        .revoke_access_key(&first.record.key_id, Some("usr-alice"), "usr-alice")
        .await
        .unwrap()
        .unwrap();
    assert!(revoked.newly_revoked);
    assert_eq!(revoked.record.revoked_by.as_deref(), Some("usr-alice"));
    assert!(revoked.record.revoked_at.is_some());
    // Revocation is final: a second request, by anyone, writes nothing.
    let again = store
        .revoke_access_key(&first.record.key_id, None, "admin")
        .await
        .unwrap()
        .unwrap();
    assert!(!again.newly_revoked);
    assert_eq!(again.record, revoked.record);
    assert_eq!(
        reason(resolve_at(&store, &access_key_types(), &first.key, Utc::now()).await),
        AccessKeyInactiveReason::Revoked
    );
    assert!(
        resolve_at(&store, &access_key_types(), &second.key, Utc::now())
            .await
            .is_active()
    );
    assert_eq!(
        store
            .revoke_access_key("ak_missing", None, "admin")
            .await
            .unwrap(),
        None
    );

    // The schema keeps a token's identity, expiry and revocation fixed.
    let conn = store.pg_client().await;
    for statement in [
        "UPDATE access_keys SET expires_at = '2099-01-01T00:00:00Z'",
        "UPDATE access_keys SET principal_id = 'usr-bob'",
        "UPDATE access_keys SET username_incarnation = 'other'",
        "UPDATE access_keys SET revoked_at = NULL, revoked_by = NULL WHERE revoked_at IS NOT NULL",
        "INSERT INTO access_keys (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at, created_by, expires_at)
         VALUES ('ak_x', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'robot', 'n', 'portal', 'i', '2026-01-01T00:00:00Z', 'admin', '2026-01-02T00:00:00Z')",
        "INSERT INTO access_keys (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at, created_by, expires_at)
         VALUES ('token-1', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'usr-alice', 'n', 'portal', 'i', '2026-01-01T00:00:00Z', 'admin', '2026-01-02T00:00:00Z')",
        "INSERT INTO access_keys (key_id, key_hash, principal_id, name, origin, username_incarnation, created_at, created_by, expires_at)
         VALUES ('ak_y', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'usr-alice', 'n', 'portal', 'i', '2026-01-02T00:00:00Z', 'admin', '2026-01-02T00:00:00Z')",
    ] {
        let fault=conn.execute(statement,&[]).await.unwrap_err();
        assert_eq!(fault.code().unwrap().code(),"23514","{statement}");
    }
    // A token without an access key type is refused at admission.
    store.check_ready(None).await.unwrap();
    conn.execute(
        "DELETE FROM access_key_type_links WHERE key_id = $1",
        &[&second.record.key_id],
    )
    .await
    .unwrap();
    assert!(matches!(
        store.check_ready(None).await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
}

#[tokio::test]
async fn a_listing_shows_what_each_token_would_resolve_as_and_hides_ended_tokens_unless_asked() {
    let store = fixture().await;
    let alice = session(&store, "usr-alice").await;
    let live = mint_portal(
        &store,
        "usr-alice",
        &alice,
        &["inference", "packages"],
        HOUR,
    )
    .await
    .unwrap();
    let short = mint_portal(&store, "usr-alice", &alice, &["inference"], 60)
        .await
        .unwrap();
    let revoked = mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    let both = mint_portal(&store, "usr-alice", &alice, &["inference"], 60)
        .await
        .unwrap();
    let robot = mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();
    for token in [&revoked, &both] {
        store
            .revoke_access_key(&token.record.key_id, None, "admin")
            .await
            .unwrap()
            .unwrap();
    }
    // Ten minutes on, the two one-minute tokens have expired.
    let later = time(&live.record.created_at) + Duration::minutes(10);
    let listed = async |principal: Option<&str>, include_revoked: bool, include_expired: bool| {
        store
            .list_access_key_views_at(
                &access_key_types(),
                &AccessKeyListFilter {
                    principal_id: principal.map(str::to_string),
                    include_revoked,
                    include_expired,
                    ..Default::default()
                },
                later,
            )
            .await
            .unwrap()
            .keys
            .into_iter()
            .map(|view| (view.record.key_id.clone(), view.status.as_str()))
            .collect::<BTreeMap<_, _>>()
    };
    let id = |token: &IssuedAccessKey| token.record.key_id.clone();

    // By default only tokens that have neither expired nor been revoked.
    assert_eq!(
        listed(Some("usr-alice"), false, false).await,
        BTreeMap::from([(id(&live), "active")])
    );
    assert_eq!(
        listed(None, false, false).await,
        BTreeMap::from([(id(&live), "active"), (id(&robot), "active")])
    );
    // An expired token is listed on request; a revoked one, expired or not,
    // only when revoked tokens are asked for.
    assert_eq!(
        listed(Some("usr-alice"), false, true).await,
        BTreeMap::from([(id(&live), "active"), (id(&short), "expired")])
    );
    assert_eq!(
        listed(Some("usr-alice"), true, false).await,
        BTreeMap::from([
            (id(&live), "active"),
            (id(&revoked), "revoked"),
            (id(&both), "revoked"),
        ])
    );
    assert_eq!(listed(Some("usr-alice"), true, true).await.len(), 4);
    assert_eq!(listed(None, true, true).await.len(), 5);

    // An active token lists the access key types it may use now, as a
    // resolution would return them; reading it records no use.
    let views = store
        .list_access_key_views_at(
            &access_key_types(),
            &AccessKeyListFilter {
                principal_id: Some("usr-alice".into()),
                ..Default::default()
            },
            later,
        )
        .await
        .unwrap()
        .keys;
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].record, live.record);
    assert_eq!(views[0].record.last_used_at, None);
    assert_eq!(
        views[0]
            .usable_access_key_types
            .iter()
            .map(|access_key_type| access_key_type.name.as_str())
            .collect::<Vec<_>>(),
        ["inference", "packages"]
    );
    assert_eq!(
        serde_json::to_value(&views[0]).unwrap()["status"],
        json!("active")
    );
    assert_eq!(
        serde_json::to_value(&views[0]).unwrap()["keyId"],
        json!(live.record.key_id)
    );

    // Every other state is the reason a resolution would record: the
    // listing and the resolution route never disagree.
    store
        .set_account_username("usr-alice", "alice.renamed", "admin")
        .await
        .unwrap()
        .unwrap();
    let after_rename = listed(Some("usr-alice"), false, false).await;
    assert_eq!(
        after_rename,
        BTreeMap::from([(id(&live), "username_incarnation_changed")])
    );
    assert_eq!(
        reason(resolve_at(&store, &access_key_types(), &live.key, later).await).as_str(),
        "username_incarnation_changed"
    );
    assert!(
        store
            .list_access_key_views_at(
                &access_key_types(),
                &AccessKeyListFilter {
                    principal_id: Some("usr-alice".into()),
                    ..Default::default()
                },
                later,
            )
            .await
            .unwrap()
            .keys[0]
            .usable_access_key_types
            .is_empty()
    );
}

/// The fixture's types with names people read, `inference` lasting
/// `inference_max` seconds; `packages` is left out on request.
fn named_types(inference_max: u64, with_packages: bool) -> AccessKeyTypes {
    let mut types = vec![AccessKeyType {
        display_name: "Model inference".into(),
        ..access_key_type("inference", inference_max)
    }];
    if with_packages {
        types.push(AccessKeyType {
            display_name: "Package downloads".into(),
            ..access_key_type("packages", DAY)
        });
    }
    AccessKeyTypes::for_test(types)
}

#[tokio::test]
async fn a_listing_names_each_type_a_key_carries_and_says_whether_the_key_still_holds_it() {
    let store = fixture().await;
    let alice = session(&store, "usr-alice").await;
    let both = mint_portal(
        &store,
        "usr-alice",
        &alice,
        &["inference", "packages"],
        HOUR,
    )
    .await
    .unwrap();
    let single = mint_portal(&store, "usr-alice", &alice, &["packages"], HOUR)
        .await
        .unwrap();
    let short = mint_portal(&store, "usr-alice", &alice, &["inference"], 60)
        .await
        .unwrap();
    let revoked = mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    store
        .revoke_access_key(&revoked.record.key_id, None, "admin")
        .await
        .unwrap()
        .unwrap();
    // Ten minutes on, the one-minute key has expired.
    let later = time(&both.record.created_at) + Duration::minutes(10);
    // A key's status, how much it resolves with, and each type it carries
    // as (ID, display name, held).
    let listed = async |types: &AccessKeyTypes, token: &IssuedAccessKey| {
        let view = store
            .list_access_key_views_at(
                types,
                &AccessKeyListFilter {
                    principal_id: Some("usr-alice".into()),
                    include_revoked: true,
                    include_expired: true,
                    ..Default::default()
                },
                later,
            )
            .await
            .unwrap()
            .keys
            .into_iter()
            .find(|view| view.record.key_id == token.record.key_id)
            .unwrap();
        // The listing and a resolution never disagree: an active key
        // resolves with exactly the types the listing says it holds.
        let held: Vec<&str> = view
            .access_key_type_states
            .iter()
            .filter(|state| state.held)
            .map(|state| state.id.as_str())
            .collect();
        match resolve_at(&store, types, &token.key, later).await {
            AccessKeyResolution::Active(facts) => {
                assert_eq!(view.status, AccessKeyStatus::Active);
                assert_eq!(
                    facts
                        .access_key_types
                        .iter()
                        .map(|resolved| resolved.name.as_str())
                        .collect::<Vec<_>>(),
                    held
                );
            }
            AccessKeyResolution::Inactive(inactive) => {
                assert_eq!(view.status, AccessKeyStatus::Inactive(inactive.reason));
                assert_eq!(view.access, AccessKeyAccess::None);
            }
        }
        assert_eq!(
            view.access_key_type_states
                .iter()
                .map(|state| &state.id)
                .collect::<Vec<_>>(),
            view.record.access_key_types.iter().collect::<Vec<_>>()
        );
        (
            view.status.as_str(),
            view.access,
            view.access_key_type_states
                .into_iter()
                .map(|state| (state.id, state.display_name, state.held))
                .collect::<Vec<_>>(),
        )
    };
    let state = |id: &str, display_name: Option<&str>, held: bool| {
        (id.to_string(), display_name.map(str::to_string), held)
    };
    let inference = |held| state("inference", Some("Model inference"), held);
    let packages = |held| state("packages", Some("Package downloads"), held);
    let configured = named_types(7 * DAY, true);

    // Every type held: the display names are the configured ones.
    assert_eq!(
        listed(&configured, &both).await,
        (
            "active",
            AccessKeyAccess::Full,
            vec![inference(true), packages(true)]
        )
    );
    assert_eq!(
        serde_json::to_value(
            store
                .list_access_key_views_at(
                    &configured,
                    &AccessKeyListFilter {
                        principal_id: Some("usr-alice".into()),
                        ..Default::default()
                    },
                    later,
                )
                .await
                .unwrap()
                .keys
                .into_iter()
                .find(|view| view.record.key_id == both.record.key_id)
                .unwrap()
        )
        .unwrap()["accessKeyTypeStates"],
        json!([
            {"id": "inference", "displayName": "Model inference", "held": true},
            {"id": "packages", "displayName": "Package downloads", "held": true},
        ])
    );

    // A type withdrawn from the owner: the key that has another works with
    // the rest, and the key that has none resolves with nothing.
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &["inference", "batch"],
            &[],
            &access_key_types(),
        )
        .await;
    assert_eq!(
        listed(&configured, &both).await,
        (
            "active",
            AccessKeyAccess::Partial,
            vec![inference(true), packages(false)]
        )
    );
    assert_eq!(
        listed(&configured, &single).await,
        (
            "no_access_key_type",
            AccessKeyAccess::None,
            vec![packages(false)]
        )
    );
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &ACCOUNT_ACCESS_KEY_TYPES,
            &[],
            &access_key_types(),
        )
        .await;
    assert_eq!(listed(&configured, &single).await.1, AccessKeyAccess::Full);

    // A type the configuration no longer defines has no name to show.
    let without_packages = named_types(7 * DAY, false);
    assert_eq!(
        listed(&without_packages, &both).await,
        (
            "active",
            AccessKeyAccess::Partial,
            vec![inference(true), state("packages", None, false)]
        )
    );
    assert_eq!(
        listed(&without_packages, &single).await,
        (
            "no_access_key_type",
            AccessKeyAccess::None,
            vec![state("packages", None, false)]
        )
    );

    // A type whose maximum lifetime was lowered below the key's age is no
    // longer held, while the key works with the other.
    let shortened = named_types(5 * 60, true);
    assert_eq!(
        listed(&shortened, &both).await,
        (
            "active",
            AccessKeyAccess::Partial,
            vec![inference(false), packages(true)]
        )
    );

    // A key that ended for a reason of its own says so in its status. Its
    // types are still its own: nothing was taken from an expired or a
    // revoked key.
    assert_eq!(
        listed(&configured, &short).await,
        ("expired", AccessKeyAccess::None, vec![inference(true)])
    );
    assert_eq!(
        listed(&configured, &revoked).await,
        ("revoked", AccessKeyAccess::None, vec![inference(true)])
    );
    // Unless the type itself was: removed, withdrawn, or cut shorter than
    // the key lasted.
    assert_eq!(
        listed(&named_types(30, true), &short).await.2,
        vec![inference(false)]
    );
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &["packages"],
            &[],
            &access_key_types(),
        )
        .await;
    assert_eq!(listed(&configured, &short).await.2, vec![inference(false)]);
    assert_eq!(
        listed(&configured, &revoked).await.2,
        vec![inference(false)]
    );
}

#[tokio::test]
async fn a_person_s_options_name_the_problem_only_an_administrator_can_remove() {
    let store = fixture().await;
    let problem = async |id: &str| {
        store
            .portal_access_key_options(&access_key_types(), id)
            .await
            .unwrap()
            .problem
    };
    let alice = session(&store, "usr-alice").await;
    let issued = mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    let now = time(&issued.record.created_at) + Duration::minutes(1);
    assert_eq!(problem("usr-alice").await, None);

    // In as many groups as a resolution returns, her keys work.
    for index in 0..ACCESS_KEY_RESOLUTION_MAX_GROUPS {
        group(&store, &format!("team-{index:02}"), &["usr-alice"]).await;
    }
    assert_eq!(problem("usr-alice").await, None);
    assert!(
        resolve_at(&store, &access_key_types(), &issued.key, now)
            .await
            .is_active()
    );

    // One more local group and no key of hers resolves: the options name
    // the reason, which is the status her keys list, and a mint is refused
    // for it, since the key could not work.
    group(&store, "one-too-many", &["usr-alice"]).await;
    assert_eq!(
        problem("usr-alice").await,
        Some(AccessKeyInactiveReason::GroupLimitExceeded)
    );
    assert_eq!(
        reason(resolve_at(&store, &access_key_types(), &issued.key, now).await),
        AccessKeyInactiveReason::GroupLimitExceeded
    );
    assert_eq!(
        views_of(&store, Some("usr-alice"), false, false).await[0].status,
        AccessKeyStatus::Inactive(AccessKeyInactiveReason::GroupLimitExceeded)
    );
    let options = store
        .portal_access_key_options(&access_key_types(), "usr-alice")
        .await
        .unwrap();
    assert_eq!(options.refusal, Some(AccessKeyRefusal::GroupLimitExceeded));
    assert_eq!(
        refusal(mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR).await),
        AccessKeyRefusal::GroupLimitExceeded
    );
    assert!(options.has_keys);
    // A disabled group is not a group she holds.
    let set_status = async |status: &str| {
        store
            .patch_group(
                GroupPatchRequest {
                    group_id: "one-too-many".into(),
                    display_name: None,
                    description: None,
                    status: Some(status.into()),
                    auto_enroll_new_microsoft_users: None,
                    agent_token_issuance: None,
                    updated_by: "admin".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
    };
    set_status("disabled").await;
    assert_eq!(problem("usr-alice").await, None);
    set_status("active").await;

    // A name that cannot be used is reported first: it is what a mint
    // refuses, and what a resolution finds first.
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &[],
        &["alice", "bob"],
    ));
    assert_eq!(
        problem("usr-alice").await,
        Some(AccessKeyInactiveReason::AccountUsernameAwaitingConfirmation)
    );
    assert_eq!(
        problem("usr-bob").await,
        Some(AccessKeyInactiveReason::AccountUsernameAwaitingConfirmation)
    );
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &["bob"],
        &[],
    ));
    assert_eq!(
        problem("usr-bob").await,
        Some(AccessKeyInactiveReason::AccountUsernameReserved)
    );
    store.configure_account_usernames(policy());
    store
        .set_account_username_setting("usr-bob", &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        problem("usr-bob").await,
        Some(AccessKeyInactiveReason::NoAccountUsername)
    );
    assert_eq!(
        serde_json::to_value(problem("usr-bob").await).unwrap(),
        json!("no_account_username")
    );

    // A person who may hold no type and owns no key has nothing to be told,
    // whatever their name and groups.
    store
        .set_principal_access_key_types_for_test("usr-bob", &[], &[], &access_key_types())
        .await;
    assert_eq!(problem("usr-bob").await, None);
    // One who owns a key is told why it does not work, as the key lists it.
    store
        .set_principal_access_key_types_for_test("usr-alice", &[], &[], &access_key_types())
        .await;
    assert_eq!(
        problem("usr-alice").await,
        Some(AccessKeyInactiveReason::GroupLimitExceeded)
    );
    assert_eq!(
        views_of(&store, Some("usr-alice"), false, false).await[0].status,
        AccessKeyStatus::Inactive(AccessKeyInactiveReason::GroupLimitExceeded)
    );
}

#[tokio::test]
async fn a_person_s_options_never_name_a_problem_a_resolution_would_not_find_first() {
    let store = fixture().await;
    let options = async |id: &str| {
        store
            .portal_access_key_options(&access_key_types(), id)
            .await
            .unwrap()
    };
    // What the page tells the person: the problem, or else why no key can be
    // created. It must be the status every key of theirs lists.
    let told = async |id: &str| {
        let options = options(id).await;
        let told = options
            .problem
            .map(|problem| serde_json::to_value(problem).unwrap())
            .or_else(|| options.refusal.map(|refusal| json!(refusal.as_str())));
        for view in views_of(&store, Some(id), false, false).await {
            let status = match view.status {
                AccessKeyStatus::Inactive(reason) => Some(serde_json::to_value(reason).unwrap()),
                _ => None,
            };
            assert_eq!(status, told, "{id}");
        }
        told
    };
    let pause = async |id: &str, paused: bool| {
        let version = store.identity_access(id).await.unwrap().version;
        store
            .set_identity_access_paused(id, paused, version, "admin")
            .await
            .unwrap();
    };
    let alice = session(&store, "usr-alice").await;
    mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    assert_eq!(told("usr-alice").await, None);

    // Paused and with a name that cannot be used: a resolution finds the
    // pause first, so the options do not name the username over it.
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &["alice"],
        &[],
    ));
    assert_eq!(
        told("usr-alice").await,
        Some(json!("account_username_reserved"))
    );
    pause("usr-alice", true).await;
    let paused = options("usr-alice").await;
    assert_eq!(paused.refusal, Some(AccessKeyRefusal::IdentityAccessPaused));
    assert_eq!(paused.problem, None);
    assert_eq!(
        told("usr-alice").await,
        Some(json!("identity_access_paused"))
    );
    // Disabled comes before both.
    store
        .set_principal_enabled("usr-alice", false)
        .await
        .unwrap();
    let disabled = options("usr-alice").await;
    assert_eq!(disabled.refusal, Some(AccessKeyRefusal::PrincipalDisabled));
    assert_eq!(disabled.problem, None);
    assert_eq!(told("usr-alice").await, Some(json!("principal_disabled")));
    store
        .set_principal_enabled("usr-alice", true)
        .await
        .unwrap();
    // Paused and in too many groups, with a usable name.
    store.configure_account_usernames(policy());
    for index in 0..=ACCESS_KEY_RESOLUTION_MAX_GROUPS {
        group(&store, &format!("team-{index:02}"), &["usr-alice"]).await;
    }
    assert_eq!(options("usr-alice").await.problem, None);
    assert_eq!(
        told("usr-alice").await,
        Some(json!("identity_access_paused"))
    );
    pause("usr-alice", false).await;
    assert_eq!(
        options("usr-alice").await.problem,
        Some(AccessKeyInactiveReason::GroupLimitExceeded)
    );
    assert_eq!(told("usr-alice").await, Some(json!("group_limit_exceeded")));

    // Bob may hold only a type an administrator issues, and owns no key:
    // nothing of his can be stopped, so there is no problem to name, though
    // a mint of his own is still refused for the name.
    store
        .set_principal_access_key_types_for_test("usr-bob", &["batch"], &[], &access_key_types())
        .await;
    store
        .set_account_username_setting("usr-bob", &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    let bob = options("usr-bob").await;
    assert_eq!(bob.access_key_types.len(), 1);
    assert!(!bob.access_key_types[0].self_service);
    assert!(!bob.has_keys);
    assert_eq!(bob.refusal, Some(AccessKeyRefusal::NoAccountUsername));
    assert_eq!(bob.problem, None);
    // Nor do too many groups make one.
    store
        .set_account_username_setting("usr-bob", &AccountUsernameSetting::FromEmail, "admin")
        .await
        .unwrap()
        .unwrap();
    for index in 0..=ACCESS_KEY_RESOLUTION_MAX_GROUPS {
        store
            .add_group("usr-bob", &format!("team-{index:02}"), "admin")
            .await
            .unwrap();
    }
    let bob = options("usr-bob").await;
    assert_eq!(bob.refusal, Some(AccessKeyRefusal::GroupLimitExceeded));
    assert_eq!(bob.problem, None);
    // Once he owns a key, which an administrator can issue only while he
    // is in few enough groups, the problem stops something of his and he
    // is told.
    assert_eq!(
        refusal(mint_admin(&store, "usr-bob", &["batch"], HOUR).await),
        AccessKeyRefusal::GroupLimitExceeded
    );
    store.remove_group("usr-bob", "team-00").await.unwrap();
    mint_admin(&store, "usr-bob", &["batch"], HOUR)
        .await
        .unwrap();
    store
        .add_group("usr-bob", "team-00", "admin")
        .await
        .unwrap();
    let bob = options("usr-bob").await;
    assert!(bob.has_keys);
    assert_eq!(
        bob.problem,
        Some(AccessKeyInactiveReason::GroupLimitExceeded)
    );
    assert_eq!(told("usr-bob").await, Some(json!("group_limit_exceeded")));
}

#[tokio::test]
async fn no_key_is_issued_for_an_account_whose_keys_could_not_resolve() {
    let store = fixture().await;
    let alice = session(&store, "usr-alice").await;
    // A key each account already holds: it must be left as it is, saying
    // why it does not resolve.
    let held = mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    let robot_held = mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();
    let keys = async |id: &str| views_of(&store, Some(id), true, true).await.len();

    // Both ways of issuing refuse with the account's problem, as its code,
    // and the keys already held list that problem and are otherwise
    // untouched. A person's own request is refused for it before any type
    // is judged: a type they may not hold is not said.
    let refused = async |id: &str, expected: AccessKeyInactiveReason| {
        let problem = store.access_key_account_problem(id).await.unwrap();
        assert_eq!(problem, Some(expected), "{id}");
        let before = keys(id).await;
        let by_administrator = mint_admin(&store, id, &["inference"], HOUR)
            .await
            .unwrap_err();
        assert_eq!(by_administrator.refusal.as_str(), expected.as_str(), "{id}");
        assert_eq!(by_administrator.access_key_type, None);
        if id == "usr-alice" {
            for requested in [&["inference"][..], &["research"], &["batch"], &["nonesuch"]] {
                let own = mint_portal(&store, id, &alice, requested, HOUR)
                    .await
                    .unwrap_err();
                assert_eq!(own.refusal.as_str(), expected.as_str(), "{requested:?}");
                assert_eq!(own.access_key_type, None, "{requested:?}");
            }
            // Her options say the same of a request of her own.
            let options = store
                .portal_access_key_options(&access_key_types(), id)
                .await
                .unwrap();
            assert_eq!(
                options.refusal.map(AccessKeyRefusal::as_str),
                Some(expected.as_str())
            );
        }
        assert_eq!(keys(id).await, before, "{id}");
        for view in views_of(&store, Some(id), false, false).await {
            assert_eq!(view.status, AccessKeyStatus::Inactive(expected), "{id}");
            assert_eq!(view.record.revoked_at, None);
        }
    };
    // Once the problem is gone, both ways issue again and the keys held
    // resolve again.
    let issues = async |id: &str| {
        assert_eq!(
            store.access_key_account_problem(id).await.unwrap(),
            None,
            "{id}"
        );
        mint_admin(&store, id, &["inference"], HOUR).await.unwrap();
        if id == "usr-alice" {
            mint_portal(&store, id, &alice, &["inference"], HOUR)
                .await
                .unwrap();
        }
        for view in views_of(&store, Some(id), false, false).await {
            assert_eq!(view.status, AccessKeyStatus::Active, "{id}");
        }
    };
    let now = || Utc::now() + Duration::seconds(1);
    for id in ["usr-alice", "robot"] {
        issues(id).await;

        // More local groups than a resolution returns.
        for index in 0..=ACCESS_KEY_RESOLUTION_MAX_GROUPS {
            let group_id = format!("crowd-{index:02}");
            if id == "usr-alice" {
                group(&store, &group_id, &[id]).await;
            } else {
                store.add_group(id, &group_id, "admin").await.unwrap();
            }
        }
        refused(id, AccessKeyInactiveReason::GroupLimitExceeded).await;
        store.remove_group(id, "crowd-00").await.unwrap();
        issues(id).await;

        // Disabled.
        store.set_principal_enabled(id, false).await.unwrap();
        refused(id, AccessKeyInactiveReason::PrincipalDisabled).await;
        store.set_principal_enabled(id, true).await.unwrap();
        issues(id).await;

        // A reserved name, which also bars a service account's ID.
        store.configure_account_usernames(AccountUsernamePolicy::for_test(
            &["example.com"],
            &["alice", "robot"],
            &[],
        ));
        refused(id, AccessKeyInactiveReason::AccountUsernameReserved).await;
        store.configure_account_usernames(policy());
        issues(id).await;
    }

    // What only a person can be in: a name that awaits confirmation, no
    // name, and identity access that is paused or has no record.
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &[],
        &["alice"],
    ));
    refused(
        "usr-alice",
        AccessKeyInactiveReason::AccountUsernameAwaitingConfirmation,
    )
    .await;
    store.configure_account_usernames(policy());
    issues("usr-alice").await;
    let pause = async |paused: bool| {
        let version = store.identity_access("usr-alice").await.unwrap().version;
        store
            .set_identity_access_paused("usr-alice", paused, version, "admin")
            .await
            .unwrap();
    };
    pause(true).await;
    refused("usr-alice", AccessKeyInactiveReason::IdentityAccessPaused).await;
    pause(false).await;
    issues("usr-alice").await;
    // Bob, who holds no key: no name, and then no gate.
    store
        .set_account_username_setting("usr-bob", &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        refusal(mint_admin(&store, "usr-bob", &["inference"], HOUR).await),
        AccessKeyRefusal::NoAccountUsername
    );
    store
        .set_account_username_setting("usr-bob", &AccountUsernameSetting::FromEmail, "admin")
        .await
        .unwrap()
        .unwrap();
    mint_admin(&store, "usr-bob", &["inference"], HOUR)
        .await
        .unwrap();
    sql(
        &store,
        "DELETE FROM principal_identity_access WHERE principal_id = 'usr-alice'",
    )
    .await;
    refused("usr-alice", AccessKeyInactiveReason::IdentityAccessMissing).await;
    // Nothing above ended a key: every one of them is as it was issued.
    for key in [&held, &robot_held] {
        let stored = store.access_key(&key.record.key_id).await.unwrap().unwrap();
        assert_eq!(
            (&stored.revoked_at, &stored.expires_at),
            (&None, &key.record.expires_at)
        );
    }
    assert!(
        resolve_at(&store, &access_key_types(), &robot_held.key, now())
            .await
            .is_active()
    );
}

#[tokio::test]
async fn an_account_s_problem_is_the_status_every_key_of_it_lists() {
    let store = fixture().await;
    let alice = session(&store, "usr-alice").await;
    mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    mint_admin(&store, "usr-alice", &["batch"], HOUR)
        .await
        .unwrap();
    mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();
    // The problem of an account, which must be the status of each of its
    // keys: both are what a resolution finds first in the account.
    let problem = async |id: &str| {
        let problem = store.access_key_account_problem(id).await.unwrap();
        let listed = views_of(&store, Some(id), false, false).await;
        assert!(!listed.is_empty(), "{id}");
        for view in listed {
            assert_eq!(
                view.status,
                problem.map_or(AccessKeyStatus::Active, AccessKeyStatus::Inactive),
                "{id}"
            );
        }
        problem
    };
    for id in ["usr-alice", "robot"] {
        assert_eq!(problem(id).await, None, "{id}");
        // Disabled.
        store.set_principal_enabled(id, false).await.unwrap();
        assert_eq!(
            problem(id).await,
            Some(AccessKeyInactiveReason::PrincipalDisabled),
            "{id}"
        );
        store.set_principal_enabled(id, true).await.unwrap();
        // More local groups than a resolution returns.
        for index in 0..=ACCESS_KEY_RESOLUTION_MAX_GROUPS {
            let group_id = format!("crowd-{index:02}");
            if id == "usr-alice" {
                group(&store, &group_id, &[id]).await;
            } else {
                store.add_group(id, &group_id, "admin").await.unwrap();
            }
        }
        assert_eq!(
            problem(id).await,
            Some(AccessKeyInactiveReason::GroupLimitExceeded),
            "{id}"
        );
        store.remove_group(id, "crowd-00").await.unwrap();
        assert_eq!(problem(id).await, None, "{id}");
    }

    // A person's identity access paused; a service account has no gate.
    let version = store.identity_access("usr-alice").await.unwrap().version;
    store
        .set_identity_access_paused("usr-alice", true, version, "admin")
        .await
        .unwrap();
    assert_eq!(
        problem("usr-alice").await,
        Some(AccessKeyInactiveReason::IdentityAccessPaused)
    );
    let version = store.identity_access("usr-alice").await.unwrap().version;
    store
        .set_identity_access_paused("usr-alice", false, version, "admin")
        .await
        .unwrap();

    // A name that cannot be used: awaiting confirmation, reserved, none.
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &[],
        &["alice"],
    ));
    assert_eq!(
        problem("usr-alice").await,
        Some(AccessKeyInactiveReason::AccountUsernameAwaitingConfirmation)
    );
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &["alice", "robot"],
        &[],
    ));
    for id in ["usr-alice", "robot"] {
        assert_eq!(
            problem(id).await,
            Some(AccessKeyInactiveReason::AccountUsernameReserved),
            "{id}"
        );
    }
    store.configure_account_usernames(policy());
    assert_eq!(problem("usr-alice").await, None);
    // Released, her keys are of an earlier name: that is each key's own
    // status, and the account's problem is that it has no name.
    store
        .set_account_username_setting("usr-alice", &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        store.access_key_account_problem("usr-alice").await.unwrap(),
        Some(AccessKeyInactiveReason::NoAccountUsername)
    );
    assert_eq!(
        views_of(&store, Some("usr-alice"), false, false).await[0].status,
        AccessKeyStatus::Inactive(AccessKeyInactiveReason::NoAccountUsername)
    );
    // The first cause a resolution finds is the one reported.
    store
        .set_principal_enabled("usr-alice", false)
        .await
        .unwrap();
    assert_eq!(
        store.access_key_account_problem("usr-alice").await.unwrap(),
        Some(AccessKeyInactiveReason::PrincipalDisabled)
    );
    assert!(matches!(
        store.access_key_account_problem("missing").await,
        Err(ManagedStoreError::PrincipalNotFound)
    ));
}

#[tokio::test]
async fn a_name_s_view_counts_the_live_keys_a_change_of_the_name_would_end() {
    let store = fixture().await;
    let live_keys = async |id: &str| {
        store
            .principal_account_username(id)
            .await
            .unwrap()
            .live_keys
    };
    assert_eq!(live_keys("usr-alice").await, 0);
    let alice = session(&store, "usr-alice").await;
    let kept = mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    let revoked = mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR)
        .await
        .unwrap();
    mint_admin(&store, "usr-alice", &["batch"], HOUR)
        .await
        .unwrap();
    mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();
    assert_eq!(live_keys("usr-alice").await, 3);
    assert_eq!(live_keys("robot").await, 1);
    assert_eq!(live_keys("usr-bob").await, 0);
    // A revoked key is not one a rename would end.
    store
        .revoke_access_key(&revoked.record.key_id, None, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(live_keys("usr-alice").await, 2);
    // The count is what the change then reports, and the keys of the name
    // held afterwards start from none.
    let renamed = store
        .set_account_username("usr-alice", "alice.renamed", "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(renamed.ended_keys, 2);
    assert_eq!(renamed.view.live_keys, 0);
    assert_eq!(live_keys("usr-alice").await, 0);
    assert_eq!(
        reason(
            resolve_at(
                &store,
                &access_key_types(),
                &kept.key,
                time(&kept.record.created_at) + Duration::minutes(1)
            )
            .await
        ),
        AccessKeyInactiveReason::UsernameIncarnationChanged
    );
    let outcome = renamed.outcome();
    assert_eq!(outcome["renamed"], json!(true));
    assert_eq!(outcome["endedKeys"], json!(2));
    assert_eq!(outcome["before"]["accountUsername"], json!("alice"));
    assert_eq!(outcome["after"]["accountUsername"], json!("alice.renamed"));
    assert_eq!(outcome["previousMode"], json!("from_email"));
    assert_eq!(outcome["mode"], json!("manual"));
    assert_eq!(outcome["reason"], json!(null));
    // Released: no name afterwards, and the reason.
    mint_admin(&store, "usr-alice", &["batch"], HOUR)
        .await
        .unwrap();
    let released = store
        .set_account_username_setting("usr-alice", &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        released.outcome(),
        json!({
            "previousMode": "manual",
            "mode": "manual",
            "before": released.before,
            "after": null,
            "renamed": true,
            "endedKeys": 1,
            "reason": "not_set",
            "conflict": null,
        })
    );
}

#[tokio::test]
async fn a_person_s_options_are_the_types_they_may_hold_now_and_why_they_can_create_none() {
    let store = fixture().await;
    let options = async |id: &str| {
        let options = store
            .portal_access_key_options(&access_key_types(), id)
            .await
            .unwrap();
        (
            options
                .account_username
                .and_then(|view| view.name)
                .map(|name| (name.account_username, name.state)),
            options.refusal,
            options
                .access_key_types
                .into_iter()
                .map(|access_key_type| access_key_type.id)
                .collect::<Vec<_>>(),
        )
    };
    let ids = |ids: &[&str]| ids.iter().map(|id| (*id).to_string()).collect::<Vec<_>>();
    // The types her access allows, `batch` included although only an
    // administrator issues it; not `research`, which only its group allows.
    assert_eq!(
        options("usr-alice").await,
        (
            Some(("alice".to_string(), AccountUsernameState::Usable)),
            None,
            ids(&["batch", "inference", "packages"]),
        )
    );
    assert_eq!(
        store
            .portal_access_key_options(&access_key_types(), "usr-alice")
            .await
            .unwrap()
            .access_key_types
            .into_iter()
            .map(|access_key_type| (access_key_type.id, access_key_type.self_service))
            .collect::<Vec<_>>(),
        [
            ("batch".to_string(), false),
            ("inference".to_string(), true),
            ("packages".to_string(), true),
        ]
    );
    group(&store, "research", &["usr-alice"]).await;
    assert_eq!(
        options("usr-alice").await.2,
        ids(&["batch", "inference", "packages", "research"])
    );
    assert_eq!(
        options("usr-bob").await.2,
        ids(&["batch", "inference", "packages"])
    );
    // Her account's deny removes a type, whatever her group allows.
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &["inference", "packages"],
            &["research"],
            &access_key_types(),
        )
        .await;
    assert_eq!(
        options("usr-alice").await.2,
        ids(&["inference", "packages"])
    );
    store
        .set_principal_access_key_types_for_test(
            "usr-alice",
            &["inference", "packages"],
            &[],
            &access_key_types(),
        )
        .await;

    // What the options say is what a mint decides.
    let alice = session(&store, "usr-alice").await;
    let version = store.identity_access("usr-alice").await.unwrap().version;
    store
        .set_identity_access_paused("usr-alice", true, version, "admin")
        .await
        .unwrap();
    assert_eq!(
        options("usr-alice").await.1,
        Some(AccessKeyRefusal::IdentityAccessPaused)
    );
    assert_eq!(
        refusal(mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR).await),
        AccessKeyRefusal::IdentityAccessPaused
    );
    let version = store.identity_access("usr-alice").await.unwrap().version;
    store
        .set_identity_access_paused("usr-alice", false, version, "admin")
        .await
        .unwrap();

    store
        .set_account_username_setting("usr-alice", &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        options("usr-alice").await,
        (
            None,
            Some(AccessKeyRefusal::NoAccountUsername),
            vec![
                "inference".to_string(),
                "packages".to_string(),
                "research".to_string()
            ],
        )
    );
    assert_eq!(
        refusal(mint_portal(&store, "usr-alice", &alice, &["inference"], HOUR).await),
        AccessKeyRefusal::NoAccountUsername
    );
    // A name that awaits confirmation is shown with its state.
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &[],
        &["bob"],
    ));
    assert_eq!(
        options("usr-bob").await,
        (
            Some((
                "bob".to_string(),
                AccountUsernameState::AwaitingConfirmation
            )),
            Some(AccessKeyRefusal::AccountUsernameAwaitingConfirmation),
            ids(&["batch", "inference", "packages"]),
        )
    );
    // A service account creates nothing for itself.
    assert_eq!(options("robot").await.1, Some(AccessKeyRefusal::OwnerKind));
    assert!(matches!(
        store
            .portal_access_key_options(&access_key_types(), "missing")
            .await,
        Err(ManagedStoreError::PrincipalNotFound)
    ));
}

#[tokio::test]
async fn no_broker_token_path_accepts_an_access_key() {
    let store = fixture().await;
    let issued = mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();
    assert!(issued.key.starts_with("aab_"));
    assert!(matches!(
        store.resolve_broker_token(&hasher(), &issued.key).await,
        Err(ManagedStoreError::BrokerTokenNotFound)
    ));
    assert!(matches!(
        store.resolve_browser_session(&hasher(), &issued.key).await,
        Err(ManagedStoreError::BrokerTokenNotFound)
    ));
    assert_eq!(
        store
            .revoke_application_token(&hasher(), "example-runner", &issued.key)
            .await
            .unwrap(),
        ApplicationRevocation::Unknown
    );
    // Neither does resolution accept a Broker token.
    let agent = store
        .issue_broker_token(
            &hasher(),
            BrokerTokenIssueRequest {
                principal_id: "robot".into(),
                name: "agent".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: json!({"readOnly": true, "allowedExecutionContexts": ["default"]}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        reason(resolve_at(&store, &access_key_types(), &agent.token, Utc::now()).await),
        AccessKeyInactiveReason::Malformed
    );
    assert!(
        resolve_at(&store, &access_key_types(), &issued.key, Utc::now())
            .await
            .is_active()
    );
}

const INACTIVE_WIRE_REASONS: [AccessKeyInactiveReason; 11] = [
    AccessKeyInactiveReason::Revoked,
    AccessKeyInactiveReason::Expired,
    AccessKeyInactiveReason::PrincipalDisabled,
    AccessKeyInactiveReason::IdentityAccessPaused,
    AccessKeyInactiveReason::IdentityAccessMissing,
    AccessKeyInactiveReason::NoAccountUsername,
    AccessKeyInactiveReason::AccountUsernameAwaitingConfirmation,
    AccessKeyInactiveReason::AccountUsernameReserved,
    AccessKeyInactiveReason::UsernameIncarnationChanged,
    AccessKeyInactiveReason::GroupLimitExceeded,
    AccessKeyInactiveReason::NoAccessKeyType,
];

fn assert_stored_inactive_wire(
    resolution: AccessKeyResolution,
    key_id: &str,
    reason: AccessKeyInactiveReason,
    owner: Option<(AccessKeySubjectKind, &str)>,
) {
    let owner = owner.map(|(kind, id)| AccessKeySubject {
        kind,
        id: id.into(),
    });
    assert_eq!(
        serde_json::to_value(&resolution).unwrap(),
        json!({"active": false, "keyId": key_id, "owner": owner, "reason": reason})
    );
}

#[tokio::test]
async fn stored_inactive_answers_identify_the_current_usable_owner_for_every_reason() {
    use AccessKeyInactiveReason::*;
    for expected in INACTIVE_WIRE_REASONS {
        let store = fixture().await;
        let config = access_key_types();
        let issued = match expected {
            Revoked => {
                mint_portal(
                    &store,
                    "usr-alice",
                    &session(&store, "usr-alice").await,
                    &["inference"],
                    HOUR,
                )
                .await
            }
            Expired => mint_admin(&store, "robot", &["inference"], HOUR).await,
            _ => mint_admin(&store, "usr-alice", &["inference"], HOUR).await,
        }
        .unwrap();
        let mut at = time(&issued.record.created_at) + Duration::seconds(1);
        match expected {
            Revoked => {
                store
                    .revoke_access_key(&issued.record.key_id, None, "admin")
                    .await
                    .unwrap()
                    .unwrap();
                store
                    .set_account_username("usr-alice", "alice.current", "admin")
                    .await
                    .unwrap()
                    .unwrap();
            }
            Expired => {
                at = time(issued.record.expires_at.as_deref().unwrap());
            }
            PrincipalDisabled => {
                store
                    .set_principal_enabled("usr-alice", false)
                    .await
                    .unwrap();
            }
            IdentityAccessPaused => {
                let version = store.identity_access("usr-alice").await.unwrap().version;
                store
                    .set_identity_access_paused("usr-alice", true, version, "admin")
                    .await
                    .unwrap();
            }
            IdentityAccessMissing => {
                sql(
                    &store,
                    "DELETE FROM principal_identity_access WHERE principal_id = 'usr-alice'",
                )
                .await;
            }
            NoAccountUsername => {
                store
                    .set_account_username_setting(
                        "usr-alice",
                        &AccountUsernameSetting::ManualNone,
                        "admin",
                    )
                    .await
                    .unwrap()
                    .unwrap();
            }
            AccountUsernameAwaitingConfirmation => {
                store.configure_account_usernames(AccountUsernamePolicy::for_test(
                    &["example.com"],
                    &[],
                    &["alice"],
                ));
            }
            AccountUsernameReserved => {
                store.configure_account_usernames(AccountUsernamePolicy::for_test(
                    &["example.com"],
                    &["alice"],
                    &[],
                ));
            }
            UsernameIncarnationChanged => {
                store
                    .set_account_username("usr-alice", "alice.renamed", "admin")
                    .await
                    .unwrap()
                    .unwrap();
            }
            GroupLimitExceeded => {
                for index in 0..=ACCESS_KEY_RESOLUTION_MAX_GROUPS {
                    group(&store, &format!("wire-{index}"), &["usr-alice"]).await;
                }
            }
            NoAccessKeyType => {
                store
                    .set_principal_access_key_types_for_test("usr-alice", &[], &[], &config)
                    .await;
            }
            Malformed | Unknown => unreachable!(),
        }
        let owner = match expected {
            NoAccountUsername | AccountUsernameAwaitingConfirmation | AccountUsernameReserved => {
                None
            }
            Revoked => Some((AccessKeySubjectKind::User, "alice.current")),
            Expired => Some((AccessKeySubjectKind::ServiceAccount, "robot")),
            UsernameIncarnationChanged => Some((AccessKeySubjectKind::User, "alice.renamed")),
            _ => Some((AccessKeySubjectKind::User, "alice")),
        };
        assert_stored_inactive_wire(
            resolve_at(&store, &config, &issued.key, at).await,
            &issued.record.key_id,
            expected,
            owner,
        );
        if expected == Expired {
            // Reuse the service-account key before expiry for both unusable-name policies.
            for policy in [
                AccountUsernamePolicy::for_test(&[], &["robot"], &[]),
                AccountUsernamePolicy::for_test(&[], &[], &["robot"]),
            ] {
                store.configure_account_usernames(policy);
                assert_stored_inactive_wire(
                    resolve_at(
                        &store,
                        &config,
                        &issued.key,
                        time(&issued.record.created_at),
                    )
                    .await,
                    &issued.record.key_id,
                    AccountUsernameReserved,
                    None,
                );
            }
        }
    }
}

#[tokio::test]
async fn unmatched_keys_never_disclose_owner_id_or_reason() {
    let store = fixture().await;
    for raw in [
        "aab_ak_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "aab_ak_short",
        "another-kind",
    ] {
        let resolution = resolve_at(&store, &access_key_types(), raw, Utc::now()).await;
        assert_eq!(
            serde_json::to_string(&resolution).unwrap(),
            r#"{"active":false}"#
        );
        assert_eq!(
            resolution,
            AccessKeyResolution::Inactive(AccessKeyInactive {
                reason: if is_access_key(raw) {
                    AccessKeyInactiveReason::Unknown
                } else {
                    AccessKeyInactiveReason::Malformed
                },
                key_id: None,
                owner: None,
            })
        );
    }
}

#[test]
fn longest_stored_inactive_answers_fit_the_existing_answer_bound() {
    let key_id = format!("ak_{}", "x".repeat(60));
    let id = "x".repeat(256);
    for reason in INACTIVE_WIRE_REASONS {
        for owner in [
            None,
            Some(AccessKeySubject {
                kind: AccessKeySubjectKind::User,
                id: id.clone(),
            }),
            Some(AccessKeySubject {
                kind: AccessKeySubjectKind::ServiceAccount,
                id: id.clone(),
            }),
        ] {
            let expected =
                json!({"active": false, "keyId": key_id, "owner": owner, "reason": reason});
            let answer = AccessKeyResolution::Inactive(AccessKeyInactive {
                reason,
                key_id: Some(key_id.clone()),
                owner,
            });
            let bytes = serde_json::to_vec(&answer).unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                expected
            );
            assert!(bytes.len() <= largest_access_key_resolution_answer_bytes());
            assert!(bytes.len() <= ACCESS_KEY_RESOLUTION_MAX_ANSWER_BYTES);
        }
    }
}

#[tokio::test]
async fn stored_inactive_answers_match_the_shared_endpoint_fixtures() {
    let index: Value = serde_json::from_str(&shared_fixture("index.json")).unwrap();
    let stored = index["answers"]["endpointInactiveForms"]["storedKey"]
        .as_array()
        .unwrap();
    assert_eq!(stored.len(), 3);
    for name in stored {
        let name = name.as_str().unwrap();
        let mut expected: Value = serde_json::from_str(&shared_fixture(name)).unwrap();
        let store = fixture().await;
        let config = access_key_types();
        let issued = if expected["owner"].is_null() || expected["owner"]["kind"] == json!("user") {
            if !expected["owner"].is_null() {
                assert_eq!(expected["owner"]["id"], "alice", "{name}");
            }
            mint_portal(
                &store,
                "usr-alice",
                &session(&store, "usr-alice").await,
                &["inference"],
                HOUR,
            )
            .await
            .unwrap()
        } else {
            assert_eq!(expected["owner"]["kind"], "service_account", "{name}");
            let id = expected["owner"]["id"].as_str().unwrap();
            principal(&store, id, "service_account", None).await;
            store
                .set_principal_access_key_types_for_test(id, &["inference"], &[], &config)
                .await;
            mint_admin(&store, id, &["inference"], HOUR).await.unwrap()
        };
        let mut at = time(&issued.record.created_at) + Duration::seconds(1);
        match expected["reason"].as_str().unwrap() {
            "revoked" => {
                store
                    .revoke_access_key(&issued.record.key_id, None, "admin")
                    .await
                    .unwrap()
                    .unwrap();
            }
            "no_account_username" => {
                store
                    .set_account_username_setting(
                        "usr-alice",
                        &AccountUsernameSetting::ManualNone,
                        "admin",
                    )
                    .await
                    .unwrap()
                    .unwrap();
            }
            "expired" => at = time(issued.record.expires_at.as_deref().unwrap()),
            reason => panic!("unsupported stored fixture reason {reason}: {name}"),
        }
        // The fixture's owner and reason remain authoritative. Only the
        // freshly generated key ID differs from its representative value.
        expected["keyId"] = json!(issued.record.key_id);
        assert_eq!(
            serde_json::to_value(resolve_at(&store, &config, &issued.key, at).await).unwrap(),
            expected,
            "{name}"
        );
    }
}

#[test]
fn stored_inactive_wire_reasons_match_the_shared_index() {
    let index: Value = serde_json::from_str(&shared_fixture("index.json")).unwrap();
    assert_eq!(
        serde_json::to_value(INACTIVE_WIRE_REASONS).unwrap(),
        index["inactiveReasons"]
    );
}

#[test]
fn access_key_id_grammar_excludes_broker_secrets() {
    for id in [
        "ak_a".to_string(),
        "ak_Az09_-".to_string(),
        format!("ak_{}", "a".repeat(60)),
    ] {
        assert!(is_access_key_id(&id));
    }
    for id in [
        "ak_".to_string(),
        "AK_a".to_string(),
        "ak_a.b".to_string(),
        "ak_a/b".to_string(),
        "ak_é".to_string(),
        "ak_a\n".to_string(),
        format!("ak_{}", "a".repeat(61)),
    ] {
        assert!(!is_access_key_id(&id));
    }
    for prefix in [
        "aab_",
        "aab_ak_",
        "aab_ai_",
        "aab_um_",
        "aab_ad_",
        "aab_future_",
    ] {
        assert!(!is_access_key_id(&format!("ak_{prefix}{}", "A".repeat(43))));
    }
}

fn lifetime_type(id: &str, choices: &[&str]) -> AccessKeyType {
    AccessKeyType {
        lifetime_options: choices.iter().map(|value| (*value).into()).collect(),
        default_lifetime: choices[0].into(),
        ..access_key_type(id, HOUR)
    }
}

#[tokio::test]
async fn issuance_matches_every_types_offered_lifetime_after_account_and_type_checks() {
    let store = fixture().await;
    let alice = session(&store, "usr-alice").await;
    let types = AccessKeyTypes::for_test([
        lifetime_type("inference", &["2h", "60m", "never"]),
        lifetime_type("packages", &["1h", "never"]),
    ]);
    for administrator in [false, true] {
        let issue = async |requested: &[&str], lifetime: &str| {
            if administrator {
                let mut request = admin_request("usr-alice", requested, HOUR);
                request.lifetime = lifetime.into();
                store
                    .mint_administrator_access_key(&hasher(), &types, &request)
                    .await
                    .unwrap()
            } else {
                let mut request = portal_request("usr-alice", &alice, requested, HOUR);
                request.lifetime = lifetime.into();
                store
                    .mint_portal_access_key(&hasher(), &types, &request)
                    .await
                    .unwrap()
            }
        };
        for lifetime in ["3600s", "60m", "01h", "never"] {
            let issued = issue(&["inference", "packages"], lifetime).await.unwrap();
            if lifetime == "never" {
                assert_eq!(issued.record.expires_at, None);
            } else {
                assert_eq!(
                    time(issued.record.expires_at.as_deref().unwrap())
                        - time(&issued.record.created_at),
                    Duration::hours(1)
                );
            }
        }
        for (requested, lifetime, first) in [
            (vec!["inference", "packages"], "2h", "packages"),
            (vec!["inference", "packages"], "30m", "inference"),
            (vec!["packages", "inference"], "30m", "packages"),
        ] {
            let refused = issue(&requested, lifetime).await.unwrap_err();
            assert_eq!(refused.refusal, AccessKeyRefusal::LifetimeNotOffered);
            assert_eq!(refused.access_key_type.as_deref(), Some(first));
            assert_eq!(
                refused.audit_details(),
                json!({"refusal": "lifetime_not_offered", "accessKeyType": first})
            );
        }
        let refused = issue(&["inference", "missing"], "30m").await.unwrap_err();
        assert_eq!(
            refused.refusal,
            if administrator {
                AccessKeyRefusal::AccessKeyTypeUnknown
            } else {
                AccessKeyRefusal::AccessKeyTypeNotEligible
            }
        );
        store
            .set_principal_enabled("usr-alice", false)
            .await
            .unwrap();
        assert_eq!(
            issue(&["missing"], "30m").await.unwrap_err().refusal,
            AccessKeyRefusal::PrincipalDisabled
        );
        store
            .set_principal_enabled("usr-alice", true)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn never_expiry_is_stored_listed_counted_and_immutable_in_both_null_directions() {
    let store = fixture().await;
    let types = AccessKeyTypes::for_test([lifetime_type("inference", &["1h", "never"])]);
    let mut request = admin_request("usr-alice", &["inference"], HOUR);
    request.lifetime = "never".into();
    let never = store
        .mint_administrator_access_key(&hasher(), &types, &request)
        .await
        .unwrap()
        .unwrap();
    request.lifetime = "1h".into();
    let finite = store
        .mint_administrator_access_key(&hasher(), &types, &request)
        .await
        .unwrap()
        .unwrap();
    let later = time(&never.record.created_at) + Duration::days(4000);
    let views = store
        .list_access_key_views_at(&types, &AccessKeyListFilter::default(), later)
        .await
        .unwrap()
        .keys;
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].record.key_id, never.record.key_id);
    assert_eq!(views[0].record.expires_at, None);
    assert_eq!(views[0].status, AccessKeyStatus::Active);
    assert_eq!(views[0].usable_access_key_types[0].valid_until, None);
    let serialized = serde_json::to_value(&views[0]).unwrap();
    assert!(serialized.as_object().unwrap().contains_key("expiresAt"));
    assert_eq!(serialized["expiresAt"], Value::Null);
    assert_eq!(
        store
            .principal_account_username("usr-alice")
            .await
            .unwrap()
            .live_keys,
        2
    );
    let refs = store
        .access_key_types_still_referenced(&AccessKeyTypes::default())
        .await
        .unwrap();
    assert_eq!(
        refs.iter()
            .find(|item| item.access_key_type == "inference")
            .unwrap()
            .unexpired_keys,
        2
    );
    {
        let conn = store.pg_client().await;
        assert!(
            conn.execute(
                "UPDATE access_keys SET expires_at = '2099-01-01T00:00:00Z' WHERE key_id = $1",
                &[&never.record.key_id]
            )
            .await
            .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE access_keys SET expires_at = NULL WHERE key_id = $1",
                &[&finite.record.key_id]
            )
            .await
            .is_err()
        );
        assert_eq!(
            conn.execute(
                "UPDATE access_keys SET expires_at = NULL WHERE key_id = $1",
                &[&never.record.key_id]
            )
            .await
            .unwrap(),
            1
        );
        store.check_ready(None).await.unwrap();
    }
    assert_eq!(
        store
            .set_account_username("usr-alice", "renamed-alice", "admin")
            .await
            .unwrap()
            .unwrap()
            .ended_keys,
        2
    );
    assert_eq!(
        reason(resolve_at(&store, &types, &never.key, later).await),
        AccessKeyInactiveReason::UsernameIncarnationChanged
    );
    store
        .revoke_access_key(&never.record.key_id, None, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reason(resolve_at(&store, &types, &never.key, later).await),
        AccessKeyInactiveReason::Revoked
    );
}

#[tokio::test]
async fn current_type_options_bound_old_keys_without_changing_their_stored_expiry() {
    let store = fixture().await;
    let unlimited = AccessKeyTypes::for_test([lifetime_type("inference", &["1h", "never"])]);
    let mut request = admin_request("usr-alice", &["inference"], HOUR);
    request.lifetime = "never".into();
    let never = store
        .mint_administrator_access_key(&hasher(), &unlimited, &request)
        .await
        .unwrap()
        .unwrap();
    request.lifetime = "1h".into();
    let finite = store
        .mint_administrator_access_key(&hasher(), &unlimited, &request)
        .await
        .unwrap()
        .unwrap();
    let created = time(&never.record.created_at);
    let shorter = AccessKeyTypes::for_test([lifetime_type("inference", &["30m"])]);
    let finite_type = AccessKeyTypes::for_test([lifetime_type("inference", &["1h"])]);
    let before = created + Duration::minutes(10);
    let never_facts = active(resolve_at(&store, &unlimited, &never.key, before).await);
    assert_eq!(never_facts.expires_at, None);
    assert_eq!(never_facts.access_key_types[0].valid_until, None);
    let limited = active(resolve_at(&store, &finite_type, &never.key, before).await);
    assert_eq!(limited.expires_at, None);
    assert_eq!(
        limited.access_key_types[0].valid_until,
        Some(normalized_timestamp(created + Duration::hours(1)))
    );
    for key in [&never, &finite] {
        let facts = active(resolve_at(&store, &shorter, &key.key, before).await);
        assert_eq!(
            facts.access_key_types[0].valid_until,
            Some(normalized_timestamp(
                time(&key.record.created_at) + Duration::minutes(30)
            ))
        );
        assert_eq!(
            reason(resolve_at(&store, &shorter, &key.key, created + Duration::minutes(31)).await),
            AccessKeyInactiveReason::NoAccessKeyType
        );
    }
    let finite_facts = active(resolve_at(&store, &unlimited, &finite.key, before).await);
    assert_eq!(finite_facts.expires_at, finite.record.expires_at);
    assert_eq!(
        finite_facts.access_key_types[0].valid_until,
        finite.record.expires_at
    );
    let after = created + Duration::hours(2);
    assert_eq!(
        reason(resolve_at(&store, &unlimited, &finite.key, after).await),
        AccessKeyInactiveReason::Expired
    );
    assert!(
        resolve_at(&store, &unlimited, &never.key, after)
            .await
            .is_active()
    );
    assert_eq!(
        reason(resolve_at(&store, &finite_type, &never.key, after).await),
        AccessKeyInactiveReason::NoAccessKeyType
    );
}

#[tokio::test]
async fn never_expiring_store_answers_match_the_shared_fixtures() {
    let store = fixture().await;
    group(&store, "platform", &["usr-alice"]).await;
    let request: Value = serde_json::from_str(&shared_fixture("request.valid.json")).unwrap();
    let key = request["key"].as_str().unwrap();
    {
        let client = store.pg_client().await;
        client.batch_execute(
            "DELETE FROM account_usernames WHERE principal_id='usr-alice';
             INSERT INTO account_usernames(account_username,principal_id,holder_kind,incarnation,origin,assigned_at,assigned_by)
                VALUES ('alice','usr-alice','user','n1-7b0c2f','derived','2026-11-01T00:00:00Z','admin')"
        ).await.unwrap();
        client.execute(
            "INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by,expires_at)
             VALUES('ak_01HZXK3Q8',$1,'usr-alice','laptop','portal','n1-7b0c2f','2026-11-24T02:00:00Z','usr-alice',NULL)",
            &[&hasher().hash(key).unwrap()]
        ).await.unwrap();
        client
            .execute(
                "INSERT INTO access_key_type_links(key_id,access_key_type,access_key_type_order)
                  VALUES ('ak_01HZXK3Q8','inference',0)",
                &[],
            )
            .await
            .unwrap();
    }
    for (choices, fixture) in [
        (vec!["never"], "answer.active.never.json"),
        (vec!["7d"], "answer.active.never-finite-type.json"),
    ] {
        let types = AccessKeyTypes::for_test([lifetime_type("inference", &choices)]);
        let answer = resolve_at(&store, &types, key, time("2026-11-26T12:00:00Z")).await;
        let expected: Value = serde_json::from_str(&shared_fixture(fixture)).unwrap();
        assert_eq!(
            serde_json::to_value(&answer).unwrap(),
            expected,
            "{fixture}"
        );
    }
}

#[tokio::test]
async fn malformed_lifetimes_are_input_errors_before_issuance_policy_without_echoing_values() {
    let store = fixture().await;
    let alice = session(&store, "usr-alice").await;
    let types = access_key_types();
    store
        .set_principal_enabled("usr-alice", false)
        .await
        .unwrap();
    for value in [
        "",
        "0s",
        "-1h",
        "1 h",
        "Never",
        "never ",
        "3651d",
        "18446744073709551615d",
        "aab_ak_must_not_echo",
    ] {
        let mut own = portal_request("usr-alice", &alice, &["missing"], HOUR);
        own.lifetime = value.into();
        let mut admin = admin_request("usr-alice", &["missing"], HOUR);
        admin.lifetime = value.into();
        for error in [
            store
                .mint_portal_access_key(&hasher(), &types, &own)
                .await
                .unwrap_err(),
            store
                .mint_administrator_access_key(&hasher(), &types, &admin)
                .await
                .unwrap_err(),
        ] {
            let ManagedStoreError::InputInvalid(message) = error else {
                panic!("expected malformed-input error")
            };
            assert_eq!(
                message,
                "access key lifetime must be a positive duration of at most 3650d or never"
            );
        }
    }
}

#[tokio::test]
async fn planted_access_key_hashes_never_authenticate_as_broker_or_browser_tokens() {
    let store = fixture().await;
    let token_id = session(&store, "usr-alice").await;
    // A real live browser token is also a valid Broker token. Replacing its
    // hash plants the condition the prefix guards must independently refuse.
    for raw in [
        "ordinary-browser-secret",
        "aab_ak_malformed",
        "aab_ak_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq",
    ] {
        store
            .pg_client()
            .await
            .execute(
                "UPDATE broker_tokens SET token_hash = $1 WHERE token_id = $2",
                &[&hasher().hash(raw).unwrap(), &token_id],
            )
            .await
            .unwrap();
        if raw.starts_with(ACCESS_KEY_PREFIX) {
            assert!(matches!(
                store.resolve_broker_token(&hasher(), raw).await,
                Err(ManagedStoreError::BrokerTokenNotFound)
            ));
            assert!(matches!(
                store.resolve_browser_session(&hasher(), raw).await,
                Err(ManagedStoreError::BrokerTokenNotFound)
            ));
        } else {
            assert!(store.resolve_broker_token(&hasher(), raw).await.is_ok());
            assert!(store.resolve_browser_session(&hasher(), raw).await.is_ok());
        }
    }
}

#[tokio::test]
async fn account_live_key_cap_serializes_portal_and_administrator_mints_and_revocation_releases_it()
{
    let store = fixture().await;
    let browser = session(&store, "usr-alice").await;
    let first = mint_admin(&store, "usr-alice", &["inference"], HOUR)
        .await
        .unwrap();
    // Historical keys do not consume a live slot. The insert uses a distinct
    // hash and valid timestamps, with every ordinary constraint enabled.
    let client = store.pg_client().await;
    client.execute(
        "INSERT INTO access_keys (key_id,key_hash,principal_id,name,origin,username_incarnation,
          created_at,created_by,expires_at)
         SELECT 'ak_expired',$1,principal_id,name,origin,username_incarnation,
          '2020-01-01T00:00:00Z',created_by,'2020-01-02T00:00:00Z' FROM access_keys WHERE key_id=$2",
        &[&hasher().hash("historical-expired-key").unwrap(), &first.record.key_id],
    ).await.unwrap();
    client
        .execute(
            "INSERT INTO access_key_type_links (key_id,access_key_type,access_key_type_order)
                    VALUES ('ak_expired','inference',0)",
            &[],
        )
        .await
        .unwrap();
    for _ in 1..ACCESS_KEY_MAX_LIVE_PER_ACCOUNT - 1 {
        mint_admin(&store, "usr-alice", &["inference"], HOUR)
            .await
            .unwrap();
    }
    // Both requests start together on independent pooled sessions.
    let (admin, portal) = tokio::join!(
        mint_admin(&store, "usr-alice", &["inference"], HOUR),
        mint_portal(&store, "usr-alice", &browser, &["inference"], HOUR)
    );
    let results = [admin, portal];
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .find_map(|result| result.as_ref().err())
            .unwrap()
            .refusal,
        AccessKeyRefusal::LiveKeyLimitExceeded
    );
    assert_eq!(
        mint_admin(&store, "usr-alice", &["inference"], HOUR)
            .await
            .unwrap_err()
            .refusal,
        AccessKeyRefusal::LiveKeyLimitExceeded
    );
    assert_eq!(
        mint_portal(&store, "usr-alice", &browser, &["inference"], HOUR)
            .await
            .unwrap_err()
            .refusal,
        AccessKeyRefusal::LiveKeyLimitExceeded
    );
    store
        .revoke_access_key(&first.record.key_id, None, "admin")
        .await
        .unwrap();
    mint_portal(&store, "usr-alice", &browser, &["inference"], HOUR)
        .await
        .unwrap();
    // Another account has its own capacity.
    mint_admin(&store, "usr-bob", &["inference"], HOUR)
        .await
        .unwrap();
}

#[tokio::test]
async fn access_key_listing_is_bounded_and_keyset_pages_equal_the_full_order() {
    let store = fixture().await;
    let mut expected = Vec::new();
    for owner in ["usr-alice", "usr-bob", "robot"] {
        for _ in 0..80 {
            expected.push(
                mint_admin(&store, owner, &["inference"], HOUR)
                    .await
                    .unwrap()
                    .record,
            );
        }
    }
    expected.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then(left.key_id.cmp(&right.key_id))
    });
    let first = store
        .list_access_key_views(&access_key_types(), &AccessKeyListFilter::default())
        .await
        .unwrap()
        .keys;
    assert_eq!(first.len(), 50);
    assert!(
        store
            .list_access_key_views(
                &access_key_types(),
                &AccessKeyListFilter {
                    limit: 201,
                    ..Default::default()
                }
            )
            .await
            .is_err()
    );
    let mut filter = AccessKeyListFilter {
        limit: 17,
        ..Default::default()
    };
    let mut ids = Vec::new();
    loop {
        let page = store
            .list_access_key_views(&access_key_types(), &filter)
            .await
            .unwrap()
            .keys;
        assert!(page.len() <= 17);
        let Some(last) = page.last() else { break };
        filter.after = Some(AccessKeyListPosition {
            created_at: last.record.created_at.clone(),
            key_id: last.record.key_id.clone(),
        });
        ids.extend(page.into_iter().map(|view| view.record.key_id));
    }
    assert_eq!(
        ids,
        expected
            .into_iter()
            .map(|record| record.key_id)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn history_filtered_pages_advance_even_when_no_keys_match() {
    let store = fixture().await;
    for _ in 0..5 {
        mint_admin(&store, "usr-alice", &["inference"], HOUR)
            .await
            .unwrap();
    }
    let all = views_of(&store, Some("usr-alice"), true, true).await;
    for key in &all[..2] {
        store
            .revoke_access_key(&key.record.key_id, None, "admin")
            .await
            .unwrap();
    }
    let mut filter = AccessKeyListFilter {
        principal_id: Some("usr-alice".into()),
        limit: 2,
        ..Default::default()
    };
    let first = store
        .list_access_key_views(&access_key_types(), &filter)
        .await
        .unwrap();
    assert!(first.keys.is_empty());
    assert_eq!(first.next.as_ref().unwrap().key_id, all[1].record.key_id);
    filter.after = first.next;
    let second = store
        .list_access_key_views(&access_key_types(), &filter)
        .await
        .unwrap();
    assert_eq!(
        second
            .keys
            .iter()
            .map(|key| &key.record.key_id)
            .collect::<Vec<_>>(),
        all[2..4]
            .iter()
            .map(|key| &key.record.key_id)
            .collect::<Vec<_>>()
    );
    filter.after = second.next;
    let third = store
        .list_access_key_views(&access_key_types(), &filter)
        .await
        .unwrap();
    assert_eq!(third.keys.len(), 1);
    assert_eq!(third.keys[0].record.key_id, all[4].record.key_id);
    assert!(third.next.is_none());
}

async fn insert_history(client: &tokio_postgres::Client, key_id: &str, count: i64) {
    let inserted = client
        .execute(
            "INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,
                                  created_at,created_by,expires_at)
         SELECT 'ak_history_'||lpad(i::text,8,'0'),lpad(i::text,43,'0'),
                CASE WHEN i<=10000 THEN 'usr-alice' ELSE 'usr-bob' END,
                'historical','administrator',username_incarnation,'2020-01-01T00:00:00Z',
                'admin','2020-01-02T00:00:00Z'
           FROM generate_series(1,$2::bigint) AS n(i)
           CROSS JOIN access_keys WHERE key_id=$1",
            &[&key_id, &count],
        )
        .await
        .unwrap();
    assert_eq!(inserted, count as u64);
    client
        .batch_execute("ANALYZE main.access_keys")
        .await
        .unwrap();
}

// PostgreSQL 18 emits 11.0 where earlier EXPLAIN JSON emitted 11.
// These plans run once, so compare whole counts exactly, without rounding.
fn plan_rows(node: &Value, field: &str) -> f64 {
    let count = node[field]
        .as_f64()
        .unwrap_or_else(|| panic!("missing or nonnumeric {field}: {node}"));
    assert!(count >= 0.0 && count.fract() == 0.0, "{field}: {node}");
    count
}

// Explain the production SQL with the same argument types and real data.
// Check work performed, not planner costs, estimates or wall-clock duration.
async fn bounded_plan(
    client: &tokio_postgres::Client,
    sql: &str,
    values: &[query::Argument<'_>],
) -> Value {
    use tokio_postgres::types::{ToSql, Type};
    let typed = values
        .iter()
        .map(|v| -> (&(dyn ToSql + Sync), Type) {
            match v {
                query::Argument::Integer(n) => (n, Type::INT8),
                query::Argument::Text(s) => (s, Type::TEXT),
                _ => panic!("unexpected query parameter"),
            }
        })
        .collect::<Vec<_>>();
    let statement = format!("EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) {sql}");
    let rows = client.query_typed(&statement, &typed).await.unwrap();
    let plan: Value = rows[0].get(0);
    let root = &plan[0]["Plan"];
    assert!(
        root["Shared Hit Blocks"].as_u64().unwrap() + root["Shared Read Blocks"].as_u64().unwrap()
            < 200,
        "{plan}"
    );
    fn bounded(node: &Value) {
        assert!(
            !matches!(
                node["Node Type"].as_str(),
                Some("Seq Scan" | "Sort" | "Incremental Sort")
            ),
            "{node}"
        );
        if node.get("Filter").is_some() || node.get("Rows Removed by Filter").is_some() {
            assert!(plan_rows(node, "Rows Removed by Filter") < 100.0, "{node}");
        }
        for child in node["Plans"].as_array().into_iter().flatten() {
            bounded(child);
        }
    }
    bounded(root);
    root.clone()
}

#[tokio::test]
async fn key_page_and_live_count_use_bounded_index_seeks_with_large_histories() {
    let store = fixture().await;
    let seed = mint_admin(&store, "usr-alice", &["inference"], HOUR)
        .await
        .unwrap();
    let client = store.pg_client().await;
    insert_history(&client, &seed.record.key_id, 20000).await;
    let after = AccessKeyListPosition {
        created_at: "2020-01-01T00:00:00Z".into(),
        key_id: "ak_history_00009990".into(),
    };
    for principal in [
        None,
        Some("usr-alice".to_string()),
        Some("usr-bob".to_string()),
    ] {
        for position in [None, Some((&after, true)), Some((&after, false))] {
            let (sql, values) = token_candidate_query(&principal, position, 11);
            let plan = bounded_plan(&client, &sql, &values).await;
            let found = plan_rows(&plan, "Actual Rows");
            let expected = match (principal.as_deref(), position) {
                (_, Some((_, false))) => 0.0,
                (Some("usr-alice"), Some((_, true))) => 10.0,
                _ => 11.0,
            };
            assert_eq!(found, expected, "{principal:?}, {position:?}");
        }
    }
    let now = expiration_floor(Utc::now());
    let limit = ACCESS_KEY_MAX_LIVE_PER_ACCOUNT as i64;
    bounded_plan(&client, LIVE_KEY_COUNT_SQL, bind!["usr-alice", now, limit]).await;
    let live: i64 = client
        .query_one(LIVE_KEY_COUNT_SQL, &[&"usr-alice", &now, &limit])
        .await
        .unwrap()
        .get(0);
    assert_eq!(live, 1);
}

#[tokio::test]
async fn portal_and_administrator_keys_never_match_trusted_or_resolution_fingerprints() {
    let store = fixture().await;
    let session = session(&store, "usr-alice").await;
    for issued in [
        mint_portal(&store, "usr-alice", &session, &["inference"], HOUR)
            .await
            .unwrap(),
        mint_admin(&store, "usr-alice", &["inference"], HOUR)
            .await
            .unwrap(),
    ] {
        let fingerprint = format!("sha256:{}", sha256_hex(issued.key.as_bytes()));
        let stored: Option<String> = store
            .pg_client()
            .await
            .query_one(
                "SELECT broker_tools_fingerprint FROM access_keys WHERE key_id=$1",
                &[&issued.record.key_id],
            )
            .await
            .unwrap()
            .get(0);
        assert!(stored.is_none());
        assert!(matches!(
            store
                .resolve_identity_fingerprint_with_proof(
                    &fingerprint,
                    &|_| None,
                    &access_key_types()
                )
                .await,
            Err(ManagedStoreError::AttestedIdentityDenied)
        ));
        assert!(matches!(
            store
                .resolve_identity_token_fingerprint(&fingerprint)
                .await
                .unwrap(),
            IdentityTokenResolution::Unknown
        ));
    }
}

fn snapshot_limits() -> AccessKeySnapshotLimits {
    AccessKeySnapshotLimits {
        max_candidates: 20,
        max_entries: 10,
        max_bytes: 64 * 1024,
        deadline: Instant::now() + StdDuration::from_secs(10),
    }
}

async fn export(
    cut: AccessKeySnapshotCut,
    covered: &[&str],
    limits: AccessKeySnapshotLimits,
) -> Result<Value, AccessKeySnapshotError> {
    let requested = ["batch".into(), "inference".into(), "packages".into()];
    let covered = covered
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    let (bytes, count) = cut.export(&requested, &covered, limits).await?;
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(count, value["entryCount"].as_u64().unwrap() as usize);
    assert_eq!(count, value["entries"].as_array().unwrap().len());
    Ok(value)
}

#[tokio::test]
async fn snapshot_pins_its_reader_after_the_preceding_writer_commits() {
    let store = fixture().await;
    let types = access_key_types();
    let key = mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();
    let tx = store.test_writer().await;
    assert_eq!(
        tx.execute(
            "UPDATE main.access_keys SET revoked_at=created_at, revoked_by='admin' WHERE key_id=$1",
            bind![key.record.key_id],
        )
        .await
        .unwrap(),
        1
    );

    // The export lane has its own transaction before it waits for this
    // writer. A data or ownership read on that lane before acquiring the
    // guard would pin the old key, even though the generation is unchanged.
    let (cut, ()) = tokio::join!(store.begin_access_key_resolution_snapshot(&types), async {
        crate::managed_store::tests::wait_for_contender(&tx).await;
        tx.commit().await.unwrap();
    });
    let snapshot = export(cut.unwrap(), &["inference"], snapshot_limits())
        .await
        .unwrap();
    assert_eq!(snapshot["generation"], "1");
    assert_eq!(snapshot["entryCount"], 0);
}

#[tokio::test]
async fn snapshot_pins_a_cut_across_connections_and_never_marks_keys_used() {
    let store = fixture().await;
    let types = access_key_types();
    let first = mint_admin(&store, "robot", &["inference", "batch"], HOUR)
        .await
        .unwrap();
    let second = mint_portal(
        &store,
        "usr-alice",
        &session(&store, "usr-alice").await,
        &["packages"],
        HOUR,
    )
    .await
    .unwrap();
    let other = store.for_reload();
    other.configure_account_usernames(policy());
    assert!(Arc::ptr_eq(store.term(), other.term()));
    let point = async |key: &str| {
        other
            .resolve_access_key_ordered(&hasher(), &types, &|_| None, key)
            .await
            .unwrap()
    };
    let (before, unknown) = point(&generate_access_key()).await;
    assert!(!unknown.is_active());
    assert_eq!(before.generation, 0);
    let cut = store
        .begin_access_key_resolution_snapshot(&types)
        .await
        .unwrap();
    other
        .revoke_access_key(&first.record.key_id, None, "admin")
        .await
        .unwrap()
        .unwrap();
    let (after, withdrawn) = point(&first.key).await;
    assert_eq!(after.stream_id, before.stream_id);
    assert_eq!(after.generation, 1);
    assert!(!withdrawn.is_active());
    let old = export(cut, &["batch", "inference"], snapshot_limits())
        .await
        .unwrap();
    assert_eq!(old["generation"], "1");
    assert_eq!(old["streamId"], before.stream_id);
    assert_eq!(old["entryCount"], 1);
    assert_eq!(old["entries"][0]["answer"]["keyId"], first.record.key_id);
    assert_eq!(
        old["entries"][0]["answer"]["types"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        old["entries"][0]["cacheFingerprint"],
        format!("sha256:{}", sha256_hex(first.key.as_bytes()))
    );
    let next = other
        .begin_access_key_resolution_snapshot(&types)
        .await
        .unwrap();
    let fresh = export(next, &["batch", "inference"], snapshot_limits())
        .await
        .unwrap();
    assert_eq!(fresh["generation"], "2");
    assert_eq!(fresh["entries"], json!([]));
    let both = export(
        store
            .begin_access_key_resolution_snapshot(&types)
            .await
            .unwrap(),
        &["packages"],
        snapshot_limits(),
    )
    .await
    .unwrap();
    assert_eq!(
        both["entries"][0]["cacheFingerprint"],
        format!("sha256:{}", sha256_hex(second.key.as_bytes()))
    );
    assert_eq!(both["entries"][0]["answer"]["origin"], "portal");
    assert_eq!(
        store
            .access_key(&second.record.key_id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        None
    );
    assert_eq!(point(&second.key).await.0.generation, 3);
    assert!(
        store
            .access_key(&second.record.key_id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at
            .is_some()
    );
}

#[tokio::test]
async fn snapshot_projects_eligible_types_and_refuses_oversized_complete_results() {
    let store = fixture().await;
    // The answer may exceed 16 KiB but must still fit the aggregate export.
    for index in 0..256 {
        group(&store, &format!("g{index:0127}"), &["robot"]).await;
    }
    let key = mint_admin(&store, "robot", &["packages", "inference"], HOUR)
        .await
        .unwrap();
    let types = access_key_types();
    let cut = async || {
        store
            .begin_access_key_resolution_snapshot(&types)
            .await
            .unwrap()
    };
    let result = export(cut().await, &["batch", "inference"], snapshot_limits())
        .await
        .unwrap();
    let row = &result["entries"][0]["answer"];
    let mut expected = serde_json::to_value(
        store
            .resolve_access_key(&hasher(), &types, &|_| None, &key.key)
            .await
            .unwrap(),
    )
    .unwrap();
    expected["types"]
        .as_array_mut()
        .unwrap()
        .retain(|t| t["name"] == "inference");
    assert_eq!(*row, expected);
    assert_eq!(row["groups"].as_array().unwrap().len(), 256);
    assert!(serde_json::to_vec(row).unwrap().len() > 16 * 1024);
    group(&store, "one-too-many", &["robot"]).await;
    assert_eq!(
        export(cut().await, &["inference"], snapshot_limits())
            .await
            .unwrap()["entryCount"],
        0
    );
    store.remove_group("robot", "one-too-many").await.unwrap();
    let too_small = [
        AccessKeySnapshotLimits {
            max_candidates: 0,
            ..snapshot_limits()
        },
        AccessKeySnapshotLimits {
            max_bytes: 180,
            ..snapshot_limits()
        },
        AccessKeySnapshotLimits {
            max_entries: 0,
            ..snapshot_limits()
        },
    ];
    for limits in too_small {
        assert!(matches!(
            export(cut().await, &["inference"], limits).await,
            Err(AccessKeySnapshotError::CapacityExceeded)
        ));
    }
    let elapsed = AccessKeySnapshotLimits {
        deadline: Instant::now(),
        ..snapshot_limits()
    };
    assert!(matches!(
        export(cut().await, &["inference"], elapsed).await,
        Err(AccessKeySnapshotError::DeadlineExceeded)
    ));
    let conn = store.pg_client().await;
    assert!(
        conn.execute(
            "UPDATE access_keys SET cache_fingerprint=NULL WHERE key_id=$1",
            &[&key.record.key_id]
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn snapshot_migration_preserves_point_resolution_and_only_qualifying_legacy_keys_block_export()
 {
    // A final-release SQLite backup can retain pre-fingerprint keys.
    // Import those exact rows before testing current eligibility changes.
    use crate::postgresql::{
        deployment::{DeploymentApproval, LocalDeployment},
        driver::Driver,
        import::{import_sqlite, legacy_snapshot},
        ownership::TestOwner,
        test_support::Database,
    };
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("source.sqlite");
    let types = access_key_types();
    let raw = generate_access_key();
    let id = "ak_legacy";
    legacy_snapshot(&path, &raw, &generate_access_key());
    let db = Database::new().await;
    let driver = Driver::new(db.config());
    let local = LocalDeployment::fixture();
    let approval = DeploymentApproval::initial(&local).unwrap();
    import_sqlite(&driver, &approval, path, None).await.unwrap();
    let owner = TestOwner::start(driver.clone(), local).await.unwrap();
    let store = Arc::new(crate::StorageScope::new(driver)).bind(owner.term());
    store.configure_account_usernames(policy());
    assert!(
        store
            .resolve_access_key(&hasher(), &types, &|_| None, &raw)
            .await
            .unwrap()
            .is_active()
    );
    let snapshot = async |scope| {
        export(
            store
                .begin_access_key_resolution_snapshot(&types)
                .await
                .unwrap(),
            &[scope],
            snapshot_limits(),
        )
        .await
    };
    assert!(matches!(
        snapshot("inference").await,
        Err(AccessKeySnapshotError::Incomplete)
    ));
    assert_eq!(snapshot("batch").await.unwrap()["entryCount"], 0);
    let new_key = mint_admin(&store, "robot", &["batch"], HOUR).await.unwrap();
    assert_eq!(
        snapshot("batch").await.unwrap()["entries"][0]["answer"]["keyId"],
        new_key.record.key_id
    );
    store
        .set_principal_access_key_types_for_test("robot", &["batch"], &[], &types)
        .await;
    assert_eq!(snapshot("inference").await.unwrap()["entryCount"], 0);
    store
        .set_principal_access_key_types_for_test("robot", &["batch", "inference"], &[], &types)
        .await;
    store.set_principal_enabled("robot", false).await.unwrap();
    assert_eq!(snapshot("inference").await.unwrap()["entryCount"], 0);
    store.set_principal_enabled("robot", true).await.unwrap();
    store
        .revoke_access_key(id, None, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot("inference").await.unwrap()["entryCount"], 0);
    let client = crate::postgresql::test_support::test_client(db.config()).await;
    let refusal = client.execute(
        "UPDATE access_keys SET cache_fingerprint=decode(repeat('00',32),'hex') WHERE key_id=$1",
        &[&id],
    ).await.unwrap_err();
    assert_eq!(refusal.code().unwrap().code(), "23514");
    owner.shutdown().await.unwrap();
}

#[tokio::test]
async fn snapshot_keysets_cross_type_boundaries_once_and_stop_at_the_last_unsigned_generation() {
    let store = fixture().await;
    let types = access_key_types();
    let mut expected = Vec::new();
    // Fill a whole 64-candidate page, then cross both a cursor boundary
    // and the next covered type. Multi-type keys occur only once.
    for i in 0..68 {
        let carried = if i < 65 {
            &["inference", "batch"][..]
        } else {
            &["inference"][..]
        };
        let issued = mint_admin(&store, "robot", carried, HOUR).await.unwrap();
        expected.push((*carried.iter().min().unwrap(), issued.record.key_id));
    }
    expected.sort();
    let client = store.pg_client().await;
    client
        .execute(
            "UPDATE access_key_snapshot_sequence SET generation=decode('fffffffffffffffe','hex')",
            &[],
        )
        .await
        .unwrap();
    let cut = store
        .begin_access_key_resolution_snapshot(&types)
        .await
        .unwrap();
    let result = query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let result = export(
                cut,
                &["batch", "inference"],
                AccessKeySnapshotLimits {
                    max_candidates: 68,
                    max_entries: 68,
                    max_bytes: 256 * 1024,
                    ..snapshot_limits()
                },
            )
            .await
            .unwrap();
            query::BUSINESS_READS.with(|reads| {
                // Exactly two reads per page, independent of the number of keys.
                assert_eq!(reads.borrow().len(), 4);
            });
            result
        })
        .await;
    let actual = result["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["answer"]["keyId"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        expected
            .iter()
            .map(|(_, id)| id.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(result["generation"], u64::MAX.to_string());
    assert!(matches!(
        store.begin_access_key_resolution_snapshot(&types).await,
        Err(ManagedStoreError::Unavailable(_))
    ));
    let (last, _) = store
        .resolve_access_key_ordered(&hasher(), &types, &|_| None, &generate_access_key())
        .await
        .unwrap();
    assert_eq!(last.generation, u64::MAX);
    assert_eq!(result["streamId"], last.stream_id);
}

#[tokio::test]
async fn imported_expiries_match_point_listing_and_snapshot_at_the_exact_instant() {
    let store = fixture().await;
    let types = access_key_types();
    let client = store.pg_client().await;
    let now = time("2026-12-14T00:00:00Z");
    let mut expected = BTreeMap::new();
    for (id, expires, live) in [
        ("ak_fraction", "2026-12-14T00:00:00.000000001Z", true),
        ("ak_offset", "2026-12-13T19:01:00-05:00", true),
        ("ak_ended", "2026-12-14T01:59:59.999999999+02:00", false),
        ("ak_equal", "2026-12-14T02:00:00+02:00", false),
    ] {
        let raw = generate_access_key();
        let hash = hasher().hash(&raw).unwrap();
        client.execute(
            "INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,
                     created_at,created_by,expires_at,cache_fingerprint)
             SELECT $1,$2,principal_id,'imported','portal',incarnation,
                    '2026-12-12T00:00:00Z',principal_id,$3,decode($4,'hex')
             FROM account_usernames WHERE principal_id='usr-alice'",
             &[&id,&hash,&expires,&sha256_hex(raw.as_bytes())],
        ).await.unwrap();
        client
            .execute(
                "INSERT INTO access_key_type_links VALUES ($1,'inference',0)",
                &[&id],
            )
            .await
            .unwrap();
        let point = resolve_at(&store, &types, &raw, now).await;
        assert_eq!(point.is_active(), live, "{id}");
        if live {
            let answer = serde_json::to_value(&point).unwrap();
            assert_eq!(time(answer["expiresAt"].as_str().unwrap()), time(expires));
            assert_eq!(answer["types"][0]["validUntil"], answer["expiresAt"]);
            expected.insert(id.to_owned(), answer);
        }
    }
    let list = store
        .list_access_key_views_at(
            &types,
            &AccessKeyListFilter {
                include_expired: false,
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        list.keys
            .iter()
            .map(|v| &v.record.key_id)
            .collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>()
    );
    let cut = store
        .begin_access_key_resolution_snapshot(&types)
        .await
        .unwrap()
        .at(now);
    let result = export(
        cut,
        &["inference"],
        AccessKeySnapshotLimits {
            max_candidates: 2,
            ..snapshot_limits()
        },
    )
    .await
    .unwrap();
    let actual = result["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let answer = entry["answer"].clone();
            (answer["keyId"].as_str().unwrap().to_owned(), answer)
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn usage_waits_on_the_key_row_and_rechecks_the_locked_timestamp() {
    let store = fixture().await;
    let key = mint_admin(&store, "usr-alice", &["inference"], DAY)
        .await
        .unwrap();
    let id = &key.record.key_id;
    let answer = store
        .access_key_resolution(&access_key_types(), id)
        .await
        .unwrap()
        .unwrap();
    assert!(answer.is_active());
    let locked = store.begin(Class::Usage).await.unwrap();
    let previous = "2030-04-02T21:00:00.123456789-05:00";
    locked
        .execute(
            "UPDATE main.access_keys SET last_used_at=$2 WHERE key_id=$1",
            bind![id, previous],
        )
        .await
        .unwrap();

    // A second shared usage holder must reach the row lock. An exclusive
    // advisory request would only queue for the outer writer guard.
    tokio::join!(
        record_key_use(&store, &answer, None, time("2030-04-03T00:00:00Z")),
        async {
            tokio::time::timeout(StdDuration::from_secs(3), async {
            loop {
                let blocked = locked.fetch_one(
                    "SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND locktype='transactionid'
                     AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                    &[], |row| row.get::<bool>(0),
                ).await.unwrap();
                if blocked { break; }
                tokio::task::yield_now().await;
            }
        }).await.expect("concurrent touch must reach a row lock");
            locked.commit().await.unwrap();
        }
    );
    let used = async || {
        store
            .access_key(id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at
            .unwrap()
    };
    assert_eq!(used().await, previous);
    let next = time(previous) + Duration::seconds(ACCESS_KEY_LAST_USED_INTERVAL_SECONDS);
    record_key_use(&store, &answer, None, next - Duration::nanoseconds(1)).await;
    assert_eq!(used().await, previous);
    record_key_use(&store, &answer, None, next).await;
    assert_eq!(time(&used().await), next);
}

#[tokio::test]
async fn normal_refusals_return_both_access_key_connections_to_the_pool() {
    let store = fixture().await;
    let types = access_key_types();
    let pid = async |class| {
        let tx = store.driver().begin(class).await.unwrap();
        let id: i32 = tx
            .query_typed_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        tx.rollback().await.unwrap();
        id
    };
    let data = pid(Class::Snapshot).await;
    assert!(matches!(
        store.access_key_account_problem("usr-nobody").await,
        Err(ManagedStoreError::PrincipalNotFound)
    ));
    assert!(
        store
            .revoke_access_key("ak_absent", None, "admin")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        mint_admin(&store, "robot", &["unconfigured"], HOUR)
            .await
            .is_err()
    );
    assert_eq!(pid(Class::Snapshot).await, data);

    mint_admin(&store, "robot", &["inference"], HOUR)
        .await
        .unwrap();
    let reader = pid(Class::Export).await;
    let cut = store
        .begin_access_key_resolution_snapshot(&types)
        .await
        .unwrap();
    assert!(matches!(
        export(
            cut,
            &["inference"],
            AccessKeySnapshotLimits {
                max_entries: 0,
                ..snapshot_limits()
            }
        )
        .await,
        Err(AccessKeySnapshotError::CapacityExceeded)
    ));
    assert_eq!(pid(Class::Export).await, reader);

    sql(
        &store,
        "UPDATE access_key_snapshot_sequence SET generation=decode('ffffffffffffffff','hex')",
    )
    .await;
    assert!(matches!(
        store.begin_access_key_resolution_snapshot(&types).await,
        Err(ManagedStoreError::Unavailable(_))
    ));
    assert_eq!(pid(Class::Export).await, reader);
    assert_eq!(pid(Class::Snapshot).await, data);
}

#[tokio::test]
async fn owner_key_deadlines_follow_usable_types_and_ignore_unrelated_history() {
    let store = fixture().await;
    let unlimited = AccessKeyTypes::for_test([
        lifetime_type("packages", &["1h", "never"]),
        lifetime_type("inference", &["1h", "never"]),
    ]);
    let mut request = admin_request("usr-alice", &["packages", "inference"], HOUR);
    request.lifetime = "never".into();
    let key = store
        .mint_administrator_access_key(&hasher(), &unlimited, &request)
        .await
        .unwrap()
        .unwrap();
    let created = time(&key.record.created_at);
    mint_admin(&store, "usr-bob", &["inference"], HOUR)
        .await
        .unwrap();
    let revoked = mint_admin(&store, "usr-alice", &["inference"], HOUR)
        .await
        .unwrap();
    store
        .revoke_access_key(&revoked.record.key_id, Some("usr-alice"), "usr-alice")
        .await
        .unwrap()
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    assert!(
        store
            .key_deadlines("usr-alice", &unlimited, created)
            .await
            .unwrap()
            .is_empty()
    );
    let config = access_key_types();
    let facts = store
        .key_deadlines("usr-alice", &config, created)
        .await
        .unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].affected_types, ["packages"]);
    assert_eq!(facts[0].created_at, created);
    assert_eq!(facts[0].expires_at, created + Duration::days(1));
    assert!(!facts[0].whole_key && !facts[0].all_uses_end);
    let next = store
        .key_deadlines("usr-alice", &config, facts[0].expires_at)
        .await
        .unwrap();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].affected_types, ["inference"]);
    assert_eq!(next[0].created_at, created);
    assert_eq!(next[0].expires_at, created + Duration::days(7));
    assert!(next[0].all_uses_end && !next[0].whole_key);
    let tied = AccessKeyTypes::for_test([
        access_key_type("packages", DAY),
        access_key_type("inference", DAY),
    ]);
    let facts = store
        .key_deadlines("usr-alice", &tied, created)
        .await
        .unwrap();
    assert_eq!(facts[0].affected_types, ["packages", "inference"]);
    assert!(facts[0].all_uses_end);
    assert_eq!(
        store
            .access_key(&key.record.key_id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        None
    );
    let version = store.identity_access("usr-alice").await.unwrap().version;
    store
        .set_identity_access_paused("usr-alice", true, version, "admin")
        .await
        .unwrap();
    assert!(
        store
            .key_deadlines("usr-alice", &config, created)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn owner_key_deadlines_advance_past_a_full_batch_of_expired_candidates() {
    let store = fixture().await;
    store.pg_client().await.batch_execute(
        "WITH inserted AS (
            INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,
                                    created_at,created_by,expires_at)
            SELECT 'ak_'||i::text,lpad(i::text,43,'0'),principal_id,'imported','administrator',
                   incarnation,'2027-01-01T03:00:00Z','admin',
                   CASE WHEN i=999 THEN '2027-01-01T07:00:00.000000001-05:00'
                        ELSE '2027-01-01T19:00:00+07:00' END
            FROM account_usernames CROSS JOIN generate_series(700,999) i WHERE principal_id='usr-alice'
            RETURNING key_id)
         INSERT INTO access_key_type_links SELECT key_id,'inference',0 FROM inserted",
    ).await.unwrap();
    let now = time("2027-01-01T12:00:00Z");
    let facts = query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let facts = store
                .key_deadlines("usr-alice", &access_key_types(), now)
                .await
                .unwrap();
            query::BUSINESS_READS.with(|reads| {
                let reads = reads.borrow();
                assert_eq!(reads.len(), 4);
                assert!(
                    reads
                        .iter()
                        .all(|sql| !sql.contains("key_hash") && !sql.contains("UPDATE "))
                );
            });
            facts
        })
        .await;
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].key_id, "ak_999");
    assert_eq!(facts[0].expires_at, now + Duration::nanoseconds(1));
    assert!(facts[0].whole_key && facts[0].all_uses_end);
}

#[tokio::test]
async fn mint_cap_and_username_counts_compare_imported_instants_across_pages() {
    let store = fixture().await;
    let client = store.pg_client().await;
    let now = Utc::now();
    let created = normalized_timestamp(now - Duration::days(2));
    let live = (now + Duration::hours(1))
        .with_timezone(&chrono::FixedOffset::west_opt(5 * 3600).unwrap())
        .to_rfc3339();
    let ended = (now - Duration::hours(1))
        .with_timezone(&chrono::FixedOffset::east_opt(5 * 3600).unwrap())
        .to_rfc3339();
    let cap = ACCESS_KEY_MAX_LIVE_PER_ACCOUNT as i64;
    // Both unexpired and expired spellings sort in the wrong direction.
    // The conservative date filter sees every row. Only cap-1 are live.
    assert!(live < normalized_timestamp(now));
    assert!(ended > normalized_timestamp(now));
    let inserted = client.execute(
        "WITH inserted AS (
            INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,
                   created_at,created_by,expires_at)
            SELECT 'ak_count_'||i::text,lpad(i::text,43,'0'),principal_id,'imported',
                   'administrator',incarnation,$1,'admin',CASE WHEN i<$2 THEN $3::text ELSE $4::text END
            FROM account_usernames CROSS JOIN generate_series(1,300) i WHERE principal_id='usr-alice'
            RETURNING key_id)
         INSERT INTO access_key_type_links
         SELECT key_id,'inference',0 FROM inserted",
        &[&created,&(cap as i32),&live,&ended],
    ).await.unwrap();
    assert_eq!(inserted, 300);
    let original = store.principal_account_username("usr-alice").await.unwrap();
    assert_eq!(original.live_keys, (cap - 1) as u64);
    mint_admin(&store, "usr-alice", &["inference"], HOUR)
        .await
        .unwrap();
    assert_eq!(
        refusal(mint_admin(&store, "usr-alice", &["inference"], HOUR).await),
        AccessKeyRefusal::LiveKeyLimitExceeded
    );
    let references = store
        .access_key_types_still_referenced(&AccessKeyTypes::default())
        .await
        .unwrap();
    assert_eq!(
        references
            .iter()
            .find(|r| r.access_key_type == "inference")
            .unwrap()
            .unexpired_keys,
        cap as u64
    );
    let change = store
        .set_account_username("usr-alice", "alice-updated", "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(change.ended_keys, cap as u64);
    assert_eq!(change.view.live_keys, 0);
    let notice = store
        .account_username_notice("usr-alice")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(notice.ended_keys, cap as u64);
}

#[test]
fn shared_carried_types_effective_expires_and_proof_evaluators_cover_edge_cases() {
    let created = time("2026-11-01T00:00:00Z");
    let key_exp = Some(created + Duration::hours(2));
    let types = AccessKeyTypes::for_test([
        AccessKeyType {
            id: "short".into(),
            display_name: "Short".into(),
            description: None,
            lifetime_options: vec!["30m".into()],
            default_lifetime: "30m".into(),
            self_service: true,
        },
        AccessKeyType {
            id: "long".into(),
            display_name: "Long".into(),
            description: None,
            lifetime_options: vec!["24h".into()],
            default_lifetime: "24h".into(),
            self_service: true,
        },
        AccessKeyType {
            id: "never".into(),
            display_name: "Never".into(),
            description: None,
            lifetime_options: vec!["never".into()],
            default_lifetime: "never".into(),
            self_service: true,
        },
    ]);
    let setting = PrincipalAccessKeyTypes::new(vec!["short".into()], vec!["long".into()]).unwrap();
    let requested = vec![
        "short".into(),
        "long".into(),
        "missing".into(),
        "never".into(),
    ];

    // short allowed by principal, long denied over inherit, missing unconfigured, never inherited.
    let carried =
        evaluate_carried_types(&types, &requested, created, key_exp, Some(&setting), |id| {
            id == "long" || id == "never"
        });
    assert_eq!(carried.len(), 4);
    assert!(carried[0].eligible);
    assert_eq!(
        carried[0].valid_until,
        Some(created + Duration::minutes(30))
    );
    assert!(!carried[0].outlasts_key);
    assert!(!carried[1].eligible);
    assert!(!carried[2].eligible);
    assert!(carried[3].eligible);
    assert_eq!(carried[3].valid_until, key_exp);
    assert!(carried[3].outlasts_key);

    // resolve_effective_expires picks the latest still-live bounded deadline, or None if unbounded.
    let bounded = vec![
        Some(created + Duration::minutes(30)),
        Some(created + Duration::hours(2)),
    ];
    assert_eq!(
        resolve_effective_expires(key_exp, &bounded, created + Duration::minutes(10)),
        Some(Some(created + Duration::hours(2)))
    );
    assert_eq!(
        resolve_effective_expires(
            key_exp,
            &[Some(created + Duration::minutes(30))],
            created + Duration::minutes(30)
        ),
        None
    );
    assert_eq!(
        resolve_effective_expires(
            None,
            &[Some(created + Duration::minutes(30)), None],
            created + Duration::hours(1)
        ),
        Some(None)
    );
    assert_eq!(
        resolve_effective_expires(key_exp, &[None], created + Duration::hours(2)),
        None
    );

    // Shared proof builder enforces read_only ceiling from either terms or access.
    let terms = crate::ApplicationAccessTerms {
        application_id: "app-1".into(),
        access_token_ttl_seconds: 600,
        refresh_idle_ttl_seconds: 3600,
        read_only: false,
        allowed_execution_contexts: vec!["default".into()],
        allowed_services: Some(vec!["jira".into()]),
        access_key_types: vec!["short".into()],
    };
    let (scopes_rw, proof_rw) = build_application_key_proof(
        &terms,
        "alice".into(),
        "inc-1".into(),
        1,
        "sha256:aa".into(),
        "k1".into(),
        "acc-1".into(),
        false,
        2,
    );
    let (scopes_ro, proof_ro) = build_application_key_proof(
        &terms,
        "alice".into(),
        "inc-1".into(),
        1,
        "sha256:aa".into(),
        "k1".into(),
        "acc-1".into(),
        true,
        2,
    );
    assert!(!proof_rw.read_only());
    assert!(proof_ro.read_only());
    assert_ne!(scopes_rw, scopes_ro);
    assert_ne!(proof_rw, proof_ro);
}
