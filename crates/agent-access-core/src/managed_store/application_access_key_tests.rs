use super::*;
use crate::AccessKeyType;

#[path = "application_grants_tests.rs"]
mod grants;
#[path = "application_key_identity_tests.rs"]
mod identity;

fn types() -> AccessKeyTypes {
    AccessKeyTypes::for_test(
        [
            ("inference", vec!["1h", "4h"]),
            ("packages", vec!["15m", "1h"]),
            ("unlimited", vec!["never"]),
        ]
        .into_iter()
        .map(|(id, options)| AccessKeyType {
            id: id.into(),
            display_name: id.into(),
            description: None,
            lifetime_options: options.iter().map(|value| (*value).into()).collect(),
            default_lifetime: options[0].into(),
            self_service: false,
        }),
    )
}

fn key_registration() -> ApplicationRegistration {
    let mut current = registration(false);
    current.terms.as_mut().unwrap().access_key_types = vec!["inference".into(), "packages".into()];
    current
}

fn key_fixture() -> (TempDir, ManagedStore, ApplicationTokenMint) {
    let (temp, store) = fixture();
    // Consent and the initial Broker token do not require a username.
    let connection = connect(&store, "alice");
    store
        .set_account_username("alice", "alice", "admin")
        .unwrap()
        .unwrap();
    store.set_principal_access_key_types_for_test(
        "alice",
        &["inference", "packages", "unlimited"],
        &[],
        &types(),
    );
    (temp, store, connection)
}

fn mint_key(
    store: &ManagedStore,
    registration: Option<&ApplicationRegistration>,
    refresh_token: &str,
    broker_tools: bool,
) -> Result<ApplicationAccessKeyMint, ApplicationGrantRefused> {
    store
        .mint_application_token(
            &hasher(),
            APP,
            registration,
            &types(),
            ApplicationGrant::RefreshToken {
                refresh_token,
                target: ApplicationTokenTarget::AccessKey { broker_tools },
            },
        )
        .unwrap()
        .map(|minted| match minted {
            ApplicationMint::AccessKey(minted) => minted,
            ApplicationMint::Broker(_) => panic!("expected an application key"),
        })
}

fn key(store: &ManagedStore, connection: &ApplicationTokenMint) -> ApplicationAccessKeyMint {
    mint_key(
        store,
        Some(&key_registration()),
        connection.refresh_token.as_deref().unwrap(),
        false,
    )
    .unwrap()
}

fn resolution(
    store: &ManagedStore,
    current: Option<ApplicationRegistration>,
    types: &AccessKeyTypes,
    key: &str,
    now: DateTime<Utc>,
) -> AccessKeyResolution {
    store
        .resolve_access_key_at(&hasher(), types, &registered(current), key, now)
        .unwrap()
}

fn active(resolution: AccessKeyResolution) -> Box<AccessKeyFacts> {
    match resolution {
        AccessKeyResolution::Active(facts) => facts,
        inactive => panic!("{inactive:?}"),
    }
}

fn reason(resolution: AccessKeyResolution) -> AccessKeyInactiveReason {
    match resolution {
        AccessKeyResolution::Inactive(inactive) => inactive.reason,
        active => panic!("{active:?}"),
    }
}

fn stored_key(store: &ManagedStore, key: &ApplicationAccessKeyMint) -> AccessKeyRecord {
    access_keys::token_by(
        &store.connection.lock().unwrap(),
        "key_id",
        &key.issued.record.key_id,
    )
    .unwrap()
    .unwrap()
}

#[test]
fn refresh_mints_independent_keys_with_private_optional_fingerprints_and_no_type_links() {
    let (_temp, store, connection) = key_fixture();
    let mut previous = None;
    for broker_tools in [false, true] {
        let minted = mint_key(
            &store,
            Some(&key_registration()),
            connection.refresh_token.as_deref().unwrap(),
            broker_tools,
        )
        .unwrap();
        assert!(is_access_key(&minted.issued.key));
        assert_ne!(previous.as_ref(), Some(&minted.issued.key));
        previous = Some(minted.issued.key.clone());
        let record = &minted.issued.record;
        assert_eq!(record.origin, AccessKeyOrigin::Application);
        assert_eq!(record.name, APP);
        assert_eq!(record.principal_id, "alice");
        assert!(record.access_key_types.is_empty());
        assert_eq!(minted.expires_in_seconds, 3600);
        assert_eq!(record.last_used_at, None);
        let (hash, link, fingerprint): (String, String, Option<String>) = store.connection.lock().unwrap().query_row(
            "SELECT key_hash, application_access_id, broker_tools_fingerprint FROM access_keys WHERE key_id = ?1",
            [&record.key_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap();
        assert_eq!(hash, hasher().hash(&minted.issued.key).unwrap());
        assert_eq!(link, connection.access.access_id);
        let expected = format!("sha256:{}", sha256_hex(minted.issued.key.as_bytes()));
        assert_eq!(fingerprint, broker_tools.then_some(expected.clone()));
        for output in [
            format!("{minted:?}"),
            serde_json::to_string(record).unwrap(),
            record.audit_details().to_string(),
        ] {
            assert!(!output.contains(&minted.issued.key));
            assert!(!output.contains(&expected));
            assert!(!output.contains(&hash));
        }
        assert!(matches!(
            store.resolve_broker_token(&hasher(), &minted.issued.key),
            Err(ManagedStoreError::BrokerTokenNotFound)
        ));
        assert_eq!(
            serde_json::to_value(store.resolve_identity_token_fingerprint(&expected).unwrap())
                .unwrap(),
            json!({"active": false})
        );
    }
    // Expired rows do not enter the display count.
    key_at(&store, &connection, Utc::now() - Duration::days(1));
    assert_eq!(
        store.list_application_access("alice").unwrap()[0].live_token_count,
        3
    );
}

#[test]
fn key_expiry_uses_only_eligible_maxima_and_the_registration_lifetime() {
    let (_temp, store, connection) = key_fixture();
    let refresh = connection.refresh_token.as_deref().unwrap();
    for (allowed, configured, ttl, expected) in [
        (
            vec!["inference"],
            vec!["inference", "packages"],
            8 * 3600,
            4 * 3600,
        ),
        (
            vec!["inference", "packages"],
            vec!["inference", "packages"],
            8 * 3600,
            3600,
        ),
        (vec!["unlimited"], vec!["unlimited"], 8 * 3600, 8 * 3600),
        (vec!["inference"], vec!["inference"], 1800, 1800),
    ] {
        store.set_principal_access_key_types_for_test("alice", &allowed, &[], &types());
        let mut registration = key_registration();
        let terms = registration.terms.as_mut().unwrap();
        terms.access_key_types = configured.into_iter().map(str::to_string).collect();
        terms.access_token_ttl_seconds = ttl;
        let minted = mint_key(&store, Some(&registration), refresh, false).unwrap();
        assert_eq!(minted.expires_in_seconds, expected);
        let parse = |time: &str| DateTime::parse_from_rfc3339(time).unwrap();
        assert_eq!(
            (parse(minted.issued.record.expires_at.as_deref().unwrap())
                - parse(&minted.issued.record.created_at))
            .num_seconds(),
            expected as i64
        );
    }
}

#[test]
fn key_mint_checks_grant_then_types_then_standing_then_eligibility() {
    let (_temp, store, connection) = key_fixture();
    let refresh = connection.refresh_token.as_deref().unwrap();
    let empty = registration(false);
    let current = key_registration();
    assert_eq!(
        mint_key(&store, Some(&empty), "unknown", false)
            .unwrap_err()
            .refusal,
        ApplicationGrantRefusal::GrantInvalid
    );
    assert_eq!(
        mint_key(&store, None, refresh, false).unwrap_err().refusal,
        ApplicationGrantRefusal::ApplicationUnavailable
    );
    store.set_principal_enabled("alice", false).unwrap();
    assert_eq!(
        mint_key(&store, Some(&empty), refresh, false)
            .unwrap_err()
            .refusal,
        ApplicationGrantRefusal::PrincipalUnavailable
    );
    store.set_principal_enabled("alice", true).unwrap();
    let version = store.identity_access("alice").unwrap().version;
    store
        .set_identity_access_paused("alice", true, version, "admin")
        .unwrap();
    assert_eq!(
        mint_key(&store, Some(&empty), refresh, false)
            .unwrap_err()
            .refusal,
        ApplicationGrantRefusal::AccessKeyTypesMissing
    );
    assert_eq!(
        mint_key(&store, Some(&current), refresh, false)
            .unwrap_err()
            .refusal,
        ApplicationGrantRefusal::AccessKeyStanding
    );
    let version = store.identity_access("alice").unwrap().version;
    store
        .set_identity_access_paused("alice", false, version, "admin")
        .unwrap();
    store.set_principal_access_key_types_for_test("alice", &[], &[], &types());
    assert_eq!(
        mint_key(&store, Some(&current), refresh, false)
            .unwrap_err()
            .refusal,
        ApplicationGrantRefusal::AccessKeyNotEligible
    );
}

#[test]
fn two_key_mints_racing_at_255_serialize_the_cap_and_never_evict() {
    let (temp, store, connection) = key_fixture();
    for _ in 0..255 {
        key(&store, &connection);
    }
    // Two database connections, so the immediate transaction itself owns
    // the cap rather than relying on a shared in-process mutex.
    let other = store_at(&temp.path().join("store.sqlite"), None);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let results: Vec<_> = std::thread::scope(|scope| {
        [store.clone(), other]
            .into_iter()
            .map(|store| {
                let barrier = barrier.clone();
                let refresh = connection.refresh_token.clone().unwrap();
                scope.spawn(move || {
                    barrier.wait();
                    mint_key(&store, Some(&key_registration()), &refresh, false)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter_map(|result| result.as_ref().err())
            .next()
            .unwrap()
            .refusal,
        ApplicationGrantRefusal::AccessKeyLimit
    );
    let count: i64 = store
        .connection
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM access_keys WHERE revoked_at IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 256);
    // A full key allowance leaves the independent Broker-token allowance usable.
    assert!(
        refresh(
            &store,
            Some(&registration(false)),
            connection.refresh_token.as_deref().unwrap()
        )
        .is_ok()
    );
    assert!(
        store
            .mint_administrator_access_key(
                &hasher(),
                &types(),
                &AdministratorAccessKeyRequest {
                    principal_id: "alice".into(),
                    name: "Personal".into(),
                    access_key_types: vec!["inference".into()],
                    lifetime: "1h".into(),
                    created_by: "admin".into(),
                }
            )
            .unwrap()
            .is_ok(),
        "application keys do not consume the account cap"
    );
}

#[test]
fn application_resolution_reads_current_eligible_types_and_never_extends_key_expiry() {
    let (_temp, store, connection) = key_fixture();
    store.set_principal_access_key_types_for_test("alice", &["inference"], &[], &types());
    let minted = key(&store, &connection);
    let created = DateTime::parse_from_rfc3339(&minted.issued.record.created_at)
        .unwrap()
        .with_timezone(&Utc);
    let lookup = |current, types: &AccessKeyTypes, at| {
        resolution(&store, current, types, &minted.issued.key, at)
    };
    let first = active(lookup(Some(key_registration()), &types(), created));
    assert_eq!(first.application.as_deref(), Some(APP));
    assert_eq!(first.origin, AccessKeyOrigin::Application);
    assert_eq!(first.subject.id, "alice");
    assert_eq!(first.access_key_types.len(), 1);
    assert_eq!(first.access_key_types[0].name, "inference");
    assert_eq!(
        first.access_key_types[0].valid_until,
        minted.issued.record.expires_at
    );
    store.set_principal_access_key_types_for_test(
        "alice",
        &["inference", "packages"],
        &[],
        &types(),
    );
    let gained = active(lookup(
        Some(key_registration()),
        &types(),
        created + Duration::minutes(30),
    ));
    assert_eq!(gained.expires_at, first.expires_at);
    assert_eq!(gained.access_key_types.len(), 2);
    assert_eq!(
        gained.access_key_types[1].valid_until,
        Some(normalized_timestamp(created + Duration::hours(1)))
    );
    assert_eq!(
        active(lookup(
            Some(key_registration()),
            &types(),
            created + Duration::hours(1)
        ))
        .access_key_types
        .len(),
        1
    );
    let mut narrowed = key_registration();
    narrowed.terms.as_mut().unwrap().access_key_types = vec!["packages".into()];
    assert_eq!(
        reason(lookup(
            Some(narrowed),
            &types(),
            created + Duration::hours(1)
        )),
        AccessKeyInactiveReason::NoAccessKeyType
    );
    let shortened = AccessKeyTypes::for_test([AccessKeyType {
        id: "inference".into(),
        display_name: "Inference".into(),
        description: None,
        lifetime_options: vec!["30m".into()],
        default_lifetime: "30m".into(),
        self_service: false,
    }]);
    assert_eq!(
        reason(lookup(
            Some(key_registration()),
            &shortened,
            created + Duration::minutes(31)
        )),
        AccessKeyInactiveReason::NoAccessKeyType
    );
    assert_eq!(
        reason(lookup(
            Some(key_registration()),
            &types(),
            created + Duration::hours(4)
        )),
        AccessKeyInactiveReason::Expired
    );
    assert_eq!(stored_key(&store, &minted).expires_at, first.expires_at);
}

#[test]
fn keys_are_hidden_from_management_but_count_toward_username_changes() {
    let (_temp, store, connection) = key_fixture();
    let minted = key(&store, &connection);
    let id = &minted.issued.record.key_id;
    for owner in [None, Some("alice")] {
        assert!(
            store
                .revoke_access_key(id, owner, "admin")
                .unwrap()
                .is_none()
        );
    }
    assert!(store.access_key(id).unwrap().is_none());
    assert!(store.access_key_resolution(&types(), id).unwrap().is_none());
    for principal in [None, Some("alice".into())] {
        assert!(
            store
                .list_access_key_views(
                    &types(),
                    &AccessKeyListFilter {
                        principal_id: principal,
                        include_revoked: true,
                        include_expired: true,
                        ..Default::default()
                    }
                )
                .unwrap()
                .keys
                .is_empty()
        );
    }
    let options = store.portal_access_key_options(&types(), "alice").unwrap();
    assert!(!options.has_keys);
    assert!(options.problem.is_none());
    assert_eq!(
        store.principal_account_username("alice").unwrap().live_keys,
        1
    );
    let change = store
        .set_account_username("alice", "alice.changed", "admin")
        .unwrap()
        .unwrap();
    assert_eq!(change.ended_keys, 1);
    assert_eq!(
        reason(resolution(
            &store,
            Some(key_registration()),
            &types(),
            &minted.issued.key,
            Utc::now()
        )),
        AccessKeyInactiveReason::UsernameIncarnationChanged
    );
    // Application keys alone do not create the Keys page's problem state.
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &[],
        &["alice.changed"],
        &[],
    ));
    assert!(
        store
            .portal_access_key_options(&types(), "alice")
            .unwrap()
            .problem
            .is_none()
    );
}

#[test]
fn pause_and_principal_disable_are_reversible_without_revoking_keys() {
    let (_temp, store, connection) = key_fixture();
    let minted = key(&store, &connection);
    let lookup = || {
        resolution(
            &store,
            Some(key_registration()),
            &types(),
            &minted.issued.key,
            Utc::now(),
        )
    };
    let version = store.identity_access("alice").unwrap().version;
    store
        .set_identity_access_paused("alice", true, version, "admin")
        .unwrap();
    assert_eq!(
        reason(lookup()),
        AccessKeyInactiveReason::IdentityAccessPaused
    );
    assert!(resolves(&store, &connection.token).is_ok());
    let version = store.identity_access("alice").unwrap().version;
    store
        .set_identity_access_paused("alice", false, version, "admin")
        .unwrap();
    assert!(lookup().is_active());
    store.set_principal_enabled("alice", false).unwrap();
    assert_eq!(reason(lookup()), AccessKeyInactiveReason::PrincipalDisabled);
    assert!(stored_key(&store, &minted).revoked_at.is_none());
    store.set_principal_enabled("alice", true).unwrap();
    assert!(lookup().is_active());
    assert!(matches!(
        resolves(&store, &connection.token),
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
}

#[test]
fn every_connection_end_revokes_both_kinds_and_neither_resume_nor_reconnect_restores_keys() {
    for event in [
        "disconnect",
        "reconnect",
        "refresh_revocation",
        "disable",
        "remove",
        "registration_removed",
        "connecting_disabled",
    ] {
        let (_temp, store, connection) = key_fixture();
        let minted = key(&store, &connection);
        let access = &connection.access;
        match event {
            "disconnect" => {
                store
                    .disconnect_application_access("alice", &access.access_id, "alice")
                    .unwrap();
            }
            "reconnect" => {
                let replacement = connect(&store, "alice");
                assert_ne!(replacement.refresh_token, connection.refresh_token);
            }
            "refresh_revocation" => {
                let result = store
                    .revoke_application_token(
                        &hasher(),
                        APP,
                        connection.refresh_token.as_deref().unwrap(),
                    )
                    .unwrap();
                assert!(matches!(
                    result,
                    ApplicationRevocation::Access {
                        revoked_tokens: 2,
                        ..
                    }
                ));
            }
            "disable" => {
                set_settings(&store, access, Some(false), None);
            }
            "remove" => {
                store
                    .remove_application_access("alice", &access.access_id, access.version, "admin")
                    .unwrap();
            }
            "registration_removed" | "connecting_disabled" => {
                let current = (event == "connecting_disabled").then(|| ApplicationRegistration {
                    terms: None,
                    ..key_registration()
                });
                let result = store
                    .reconcile_application_tokens(&registered(current), &|_| false)
                    .unwrap();
                assert_eq!(result.len(), 1);
                assert_eq!(result[0].revoked_tokens, 2);
            }
            _ => unreachable!(),
        }
        assert!(stored_key(&store, &minted).revoked_at.is_some(), "{event}");
        assert!(
            matches!(
                resolves(&store, &connection.token),
                Err(ManagedStoreError::BrokerTokenRevoked)
            ),
            "{event}"
        );
        if event == "disable" {
            set_settings(&store, &only_access(&store, "alice"), Some(true), None);
        }
        let replacement = connect(&store, "alice");
        assert_eq!(
            reason(resolution(
                &store,
                Some(key_registration()),
                &types(),
                &minted.issued.key,
                Utc::now()
            )),
            AccessKeyInactiveReason::Revoked,
            "{event}"
        );
        assert!(
            resolution(
                &store,
                Some(key_registration()),
                &types(),
                &key(&store, &replacement).issued.key,
                Utc::now()
            )
            .is_active()
        );
    }
}

#[test]
fn narrowed_limits_end_broker_tokens_but_leave_keys_in_the_live_count() {
    let (_temp, store, connection) = key_fixture();
    let minted = key(&store, &connection);
    set_settings(&store, &connection.access, None, Some(true));
    assert_eq!(only_access(&store, "alice").live_token_count, 1);
    assert!(stored_key(&store, &minted).revoked_at.is_none());
    for narrowed in [
        {
            let mut app = key_registration();
            app.terms.as_mut().unwrap().read_only = true;
            app
        },
        {
            let mut app = key_registration();
            app.terms.as_mut().unwrap().allowed_services = Some(vec!["other".into()]);
            app
        },
        {
            let mut app = key_registration();
            app.terms.as_mut().unwrap().allowed_execution_contexts = vec!["other".into()];
            app
        },
        {
            let mut app = key_registration();
            app.terms.as_mut().unwrap().access_key_types = vec!["packages".into()];
            app
        },
    ] {
        assert!(
            store
                .reconcile_application_tokens(&registered(Some(narrowed.clone())), &|_| false)
                .unwrap()
                .is_empty()
        );
        assert!(
            resolution(
                &store,
                Some(narrowed),
                &types(),
                &minted.issued.key,
                Utc::now()
            )
            .is_active()
        );
    }
    assert!(stored_key(&store, &minted).revoked_at.is_none());
}

#[test]
fn reconciliation_ends_confidential_credentials_when_the_client_type_changes() {
    let (_temp, store, connection) = key_fixture();
    let minted = identity::tools_key(&store, &connection);
    assert!(identity::lookup(&store, &minted).is_ok());
    let mut public = key_registration();
    public.client_type = ApplicationClientType::Public;
    public.terms.as_mut().unwrap().access_key_types.clear();
    let reconciled = store
        .reconcile_application_tokens(&registered(Some(public)), &|_| false)
        .unwrap();
    assert_eq!(
        reconciled,
        vec![ApplicationTokenReconciliation {
            application_id: APP.into(),
            reason: ApplicationTokenReconciliationReason::ClientChanged,
            revoked_tokens: 2,
        }]
    );
    let access = only_access(&store, "alice");
    assert!(access.connected);
    assert_eq!(access.live_token_count, 0);
    assert!(matches!(
        resolves(&store, &connection.token),
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(stored_key(&store, &minted).revoked_at.is_some());
}

#[test]
fn resolution_refuses_missing_connections_and_unavailable_registrations_without_reconciliation() {
    let (_temp, store, connection) = key_fixture();
    let minted = key(&store, &connection);
    for current in [
        None,
        Some(ApplicationRegistration {
            terms: None,
            ..key_registration()
        }),
    ] {
        assert_eq!(
            reason(resolution(
                &store,
                current,
                &types(),
                &minted.issued.key,
                Utc::now()
            )),
            AccessKeyInactiveReason::NoAccessKeyType
        );
    }
    assert!(stored_key(&store, &minted).revoked_at.is_none());
    for statement in [
        "UPDATE application_access SET enabled = 0",
        "UPDATE application_access SET enabled = 1; DELETE FROM application_grants",
        "DELETE FROM application_access",
    ] {
        sql(&store, statement);
        assert_eq!(
            reason(resolution(
                &store,
                Some(key_registration()),
                &types(),
                &minted.issued.key,
                Utc::now()
            )),
            AccessKeyInactiveReason::Revoked
        );
    }
}

#[test]
fn client_revocation_is_scoped_to_the_application_and_is_final() {
    let (_temp, store, connection) = key_fixture();
    let minted = key(&store, &connection);
    let other = key(&store, &connection);
    assert_eq!(
        store
            .revoke_application_token(&hasher(), "other-runner", &minted.issued.key)
            .unwrap(),
        ApplicationRevocation::Unknown
    );
    assert!(stored_key(&store, &minted).revoked_at.is_none());
    assert_eq!(
        store
            .revoke_application_token(&hasher(), APP, &minted.issued.key)
            .unwrap(),
        ApplicationRevocation::AccessKey {
            principal_id: "alice".into(),
            access_id: connection.access.access_id.clone(),
            key_id: minted.issued.record.key_id.clone(),
        }
    );
    assert_eq!(
        store
            .revoke_application_token(&hasher(), APP, &minted.issued.key)
            .unwrap(),
        ApplicationRevocation::Unknown
    );
    assert!(stored_key(&store, &minted).revoked_at.is_some());
    assert!(stored_key(&store, &other).revoked_at.is_none());
    assert!(resolves(&store, &connection.token).is_ok());
}

#[test]
fn purge_retains_live_keys_and_deletes_ended_application_keys_after_seven_days() {
    let (_temp, store, connection) = key_fixture();
    let revoked = key(&store, &connection);
    let expired = key(&store, &connection);
    store
        .revoke_application_token(&hasher(), APP, &revoked.issued.key)
        .unwrap();
    let revoked_at =
        DateTime::parse_from_rfc3339(stored_key(&store, &revoked).revoked_at.as_deref().unwrap())
            .unwrap()
            .with_timezone(&Utc);
    let expires_at =
        DateTime::parse_from_rfc3339(expired.issued.record.expires_at.as_deref().unwrap())
            .unwrap()
            .with_timezone(&Utc);
    sql(
        &store,
        "DELETE FROM application_grants;
        UPDATE broker_tokens SET revoked_at = created_at, revoked_by = 'alice';",
    );
    let conn = store.connection.lock().unwrap();
    let idle_ttls = BTreeMap::new();
    purge(&conn, revoked_at, &idle_ttls).unwrap();
    assert_eq!(
        count_table(&conn, "application_access").unwrap(),
        1,
        "a live key keeps its disconnected access row"
    );
    purge(
        &conn,
        revoked_at + Duration::days(7) - Duration::seconds(1),
        &idle_ttls,
    )
    .unwrap();
    assert_eq!(count_table(&conn, "access_keys").unwrap(), 2);
    purge(&conn, revoked_at + Duration::days(7), &idle_ttls).unwrap();
    assert_eq!(count_table(&conn, "access_keys").unwrap(), 1);
    assert_eq!(count_table(&conn, "application_access").unwrap(), 0);
    purge(&conn, expires_at + Duration::days(7), &idle_ttls).unwrap();
    assert_eq!(count_table(&conn, "access_keys").unwrap(), 0);
}

fn status(
    store: &ManagedStore,
    current: Option<&ApplicationRegistration>,
    token: &str,
) -> ApplicationTokenStatus {
    store
        .introspect_application_token(&hasher(), APP, current, &types(), token)
        .unwrap()
}

fn key_at(
    store: &ManagedStore,
    connection: &ApplicationTokenMint,
    at: DateTime<Utc>,
) -> ApplicationAccessKeyMint {
    let policy = store.account_username_policy();
    let configured = types();
    let current = key_registration();
    let mut conn = store.connection.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let minted = mint_tx(
        false,
        &tx,
        &hasher(),
        APP,
        MintConfig {
            registration: Some(&current),
            access_key_types: &configured,
            usernames: &policy,
            installed_idle_ttl: None,
            idle_ttls: &store.application_idle_ttls,
        },
        ApplicationGrant::RefreshToken {
            refresh_token: connection.refresh_token.as_deref().unwrap(),
            target: ApplicationTokenTarget::AccessKey {
                broker_tools: false,
            },
        },
        at,
    )
    .unwrap()
    .unwrap();
    tx.commit().unwrap();
    match minted {
        ApplicationMint::AccessKey(minted) => minted,
        _ => panic!("expected a key"),
    }
}

#[test]
fn token_status_is_client_scoped_and_read_only_for_both_kinds() {
    let (_temp, store, connection) = key_fixture();
    let registration = key_registration();
    let mut tokens = vec![(
        connection.token.clone(),
        ApplicationTokenUse::Broker,
        connection.record.expires_at.clone().unwrap(),
    )];
    let bob = connect(&store, "bob");
    tokens.push((
        bob.token,
        ApplicationTokenUse::Broker,
        bob.record.expires_at.unwrap(),
    ));
    for tools in [false, true] {
        let minted = mint_key(
            &store,
            Some(&registration),
            connection.refresh_token.as_deref().unwrap(),
            tools,
        )
        .unwrap();
        tokens.push((
            minted.issued.key,
            ApplicationTokenUse::AccessKey,
            minted.issued.record.expires_at.unwrap(),
        ));
    }
    let before_access = only_access(&store, "alice");
    for (token, token_use, expiry) in tokens {
        let expected = ApplicationTokenStatus::Active {
            exp: DateTime::parse_from_rfc3339(&expiry).unwrap().timestamp(),
            token_use,
        };
        assert_eq!(status(&store, Some(&registration), &token), expected);
        assert!(serde_json::to_vec(&expected).unwrap().len() <= 1024);
        let other = ApplicationRegistration {
            application_id: "other-runner".into(),
            ..registration.clone()
        };
        assert_eq!(
            store
                .introspect_application_token(
                    &hasher(),
                    "other-runner",
                    Some(&other),
                    &types(),
                    &token
                )
                .unwrap(),
            ApplicationTokenStatus::Inactive
        );
        assert_eq!(
            status(&store, None, &token),
            ApplicationTokenStatus::Inactive
        );
    }
    assert_eq!(only_access(&store, "alice"), before_access);
    assert_eq!(
        store
            .broker_token(&connection.record.token_id)
            .unwrap()
            .last_used_at,
        None
    );
    let conn = store.connection.lock().unwrap();
    let used: i64 = conn
        .query_row(
            "SELECT count(*) FROM access_keys WHERE last_used_at IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(used, 0);
    drop(conn);
    for token in [
        "unknown",
        "aab_ak_short",
        connection.refresh_token.as_deref().unwrap(),
    ] {
        let answer = status(&store, Some(&registration), token);
        assert_eq!(answer, ApplicationTokenStatus::Inactive);
        assert_eq!(
            serde_json::to_value(answer).unwrap(),
            json!({"active": false})
        );
    }
}

#[test]
fn broker_status_uses_pause_and_current_registration_terms_without_reconciliation() {
    let (_temp, store, connection) = key_fixture();
    let current = key_registration();
    // This is stored token pause state; personal management routes hide
    // application tokens, which applications revoke through their endpoint.
    sql(
        &store,
        "UPDATE broker_tokens SET paused_at = created_at, paused_by = 'admin'
        WHERE application_access_id IS NOT NULL",
    );
    assert_eq!(
        status(&store, Some(&current), &connection.token),
        ApplicationTokenStatus::Inactive
    );
    sql(
        &store,
        "UPDATE broker_tokens SET paused_at = NULL, paused_by = NULL
        WHERE application_access_id IS NOT NULL",
    );
    assert!(matches!(
        status(&store, Some(&current), &connection.token),
        ApplicationTokenStatus::Active {
            token_use: ApplicationTokenUse::Broker,
            ..
        }
    ));
    for registration in [
        {
            let mut app = current.clone();
            app.terms.as_mut().unwrap().read_only = true;
            app
        },
        {
            let mut app = current.clone();
            app.terms.as_mut().unwrap().allowed_services = None;
            app
        },
        {
            let mut app = current.clone();
            app.terms.as_mut().unwrap().allowed_execution_contexts = vec!["other".into()];
            app
        },
        ApplicationRegistration {
            terms: None,
            ..current.clone()
        },
    ] {
        assert_eq!(
            status(&store, Some(&registration), &connection.token),
            ApplicationTokenStatus::Inactive
        );
    }
    assert!(
        store
            .broker_token(&connection.record.token_id)
            .unwrap()
            .revoked_at
            .is_none()
    );
    store
        .revoke_application_token(&hasher(), APP, &connection.token)
        .unwrap();
    assert_eq!(
        status(&store, Some(&current), &connection.token),
        ApplicationTokenStatus::Inactive
    );
}

#[test]
fn key_status_uses_the_full_resolution_test_without_recording_use() {
    for stopped_by in [
        "paused",
        "disabled",
        "username",
        "eligibility",
        "revoked",
        "disconnected",
        "no_registration",
        "no_connect",
        "type_deadline",
        "expired",
    ] {
        let (_temp, store, connection) = key_fixture();
        let minted = key_at(
            &store,
            &connection,
            Utc::now()
                - if stopped_by == "expired" {
                    Duration::hours(2)
                } else {
                    Duration::minutes(2)
                },
        );
        let mut current = Some(key_registration());
        let mut configured = types();
        match stopped_by {
            "paused" => {
                let version = store.identity_access("alice").unwrap().version;
                store
                    .set_identity_access_paused("alice", true, version, "admin")
                    .unwrap();
            }
            "disabled" => {
                store.set_principal_enabled("alice", false).unwrap();
            }
            "username" => {
                store
                    .set_account_username("alice", "alice.changed", "admin")
                    .unwrap()
                    .unwrap();
            }
            "eligibility" => {
                store.set_principal_access_key_types_for_test("alice", &[], &[], &configured)
            }
            "revoked" => {
                store
                    .revoke_application_token(&hasher(), APP, &minted.issued.key)
                    .unwrap();
            }
            "disconnected" => {
                store
                    .disconnect_application_access("alice", &connection.access.access_id, "alice")
                    .unwrap();
            }
            "no_registration" => current = None,
            "no_connect" => current.as_mut().unwrap().terms = None,
            "type_deadline" => {
                // A maximum below the key's age; no wall-clock sleeps are needed.
                configured =
                    AccessKeyTypes::for_test(configured.iter().cloned().map(|mut kind| {
                        kind.lifetime_options = vec!["1s".into()];
                        kind.default_lifetime = "1s".into();
                        kind
                    }));
            }
            "expired" => {}
            _ => unreachable!(),
        }
        let answer = store
            .introspect_application_token(
                &hasher(),
                APP,
                current.as_ref(),
                &configured,
                &minted.issued.key,
            )
            .unwrap();
        assert_eq!(answer, ApplicationTokenStatus::Inactive, "{stopped_by}");
        assert!(
            !resolution(&store, current, &configured, &minted.issued.key, Utc::now()).is_active()
        );
        assert!(stored_key(&store, &minted).last_used_at.is_none());
    }
}
