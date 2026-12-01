use super::*;
use crate::AccessKeyType;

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
    assert_eq!(
        store.list_application_access("alice").unwrap()[0].live_token_count,
        1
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
}
