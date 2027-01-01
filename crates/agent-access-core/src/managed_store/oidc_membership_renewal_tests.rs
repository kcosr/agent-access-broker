//! Microsoft membership renewal in PostgreSQL. Frozen records imported from
//! SQLite must decrypt without an AAD or encoding change.
use super::*;
use crate::managed_store::oauth::{test_rows, test_sql as sql};
use crate::microsoft_oidc::microsoft_oidc_nonce_sha256;
use crate::postgresql::test_support::ManagedFixture;
use serde_json::json;

const TENANT: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1";
const CLIENT: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2";
const OTHER_CLIENT: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb9";
const USER: &str = "cccccccc-cccc-4ccc-8ccc-ccccccccccc3";
const OTHER_USER: &str = "dddddddd-dddd-4ddd-8ddd-ddddddddddd4";
const THIRD_USER: &str = "cccccccc-cccc-4ccc-8ccc-ccccccccccc7";
const GROUP_A: &str = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5";
const GROUP_B: &str = "ffffffff-ffff-4fff-8fff-fffffffffff6";

// A renewal record as the first release of `031_oidc_membership_renewal`
// wrote it under key `golden` (`[23; 32]`) with nonce GOLDEN_NONCE. Upgrades
// must keep decrypting it, so its columns, AAD inputs and encoding, the state
// and reason spellings and the payload encoding are a persisted contract.
// Adapt assertions to a changed API, but never regenerate this vector to make
// a change pass.
const GOLDEN_METHOD: &str = "7f3c9a2e-5b1d-4e8f-9a6c-3d2b1e0f4a57";
const GOLDEN_TOKEN_VERSION: &str = "2c6e8a41-9d3f-4b7a-8e15-6f0a9c3d7b28";
const GOLDEN_NONCE: &str = "0a1b2c3d4e5f60718293a4b5";
const GOLDEN_NONCE_SHA256: &str = "2wuvOk5iHptFXsDJbvpPlwE6rOkMzwRLcYx0htmEU9I";
const GOLDEN_PAYLOAD: &str = r#"{"refreshToken":"golden-microsoft-refresh-token","subject":"golden-pairwise-subject","audience":["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2","api://golden-resource"],"azp":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2","nonceSha256":"2wuvOk5iHptFXsDJbvpPlwE6rOkMzwRLcYx0htmEU9I","authTime":1792000000}"#;
const GOLDEN_CIPHERTEXT: &str = "f2faf55ba545eac3ffe4503eb5411e0eb23d4291be2b5e45bee533bfb591c4c80f7ce6b84c31c0aa4a6dd72104f741ce6bf88c7ba6b5f3467aa85f5656c1eb8238a24493c8aca2317d31dd9f10f685fe502655c573082ac77295e867aedeb9a0eef87fd2815cb82d579cef754d7b6b55f842473cfc05fcf5415d93626f923002475c6c01bccbba3ce2592d146cfce5ad7e9988404cb89fc750e963a36c8087b169ed8bd6c73b72b15bab4299c59cf31881db43bc9a173b5a2b68ade1f447676e097ec6dde68345917da4a5f5cd61f39fc2b7a3ef1f68960d90778eb2bfce43c28db666e7cdaf2195ec8a6a20001784c31cf192a5f7d65f5df0bdf6b8bbadca561f2044aea7aaee7941473421611ac76c9429d88c2fe5ef269199affb44e14bb71549e4a14d98b840f77677599f9e0029";

fn golden_hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn ring() -> CredentialKeyRing {
    CredentialKeyRing {
        active_key: "golden".into(),
        keys: Arc::new(BTreeMap::from([
            ("golden".into(), [23; 32]),
            ("next".into(), [24; 32]),
        ])),
    }
}

fn next_only_ring() -> CredentialKeyRing {
    CredentialKeyRing {
        active_key: "next".into(),
        keys: Arc::new(BTreeMap::from([("next".into(), [24; 32])])),
    }
}

fn subject(user_object_id: &str) -> String {
    format!("entra:v1:{TENANT}:{user_object_id}")
}

async fn reconcile(
    store: &ManagedStore,
    enabled: bool,
    membership_renewal: bool,
    client_id: &str,
    fingerprint: &str,
    ttl_seconds: impl Into<Option<u64>>,
) -> OidcProviderStateRecord {
    store
        .reconcile_oidc_provider_state(OidcProviderStateReconcileRequest {
            tenant_id: TENANT.into(),
            client_id: client_id.into(),
            enabled,
            config_fingerprint: fingerprint.into(),
            external_membership_ttl_seconds: ttl_seconds.into(),
            membership_renewal,
            invalidate_existing_evidence: false,
            actor: "system".into(),
        })
        .await
        .unwrap()
}

const PRINCIPAL_SQL: &str = "INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by,role,self_service_enabled)";
const METHOD_SQL: &str = "INSERT INTO principal_login_methods(login_method_id,principal_id,method,external_provider,external_subject,status,created_at,updated_at,created_by,updated_by)";
const RENEWAL_SQL: &str = "INSERT INTO oidc_membership_renewals(login_method_id,token_version,state,ended_reason,payload_version,key_id,nonce,ciphertext,recorded_at,observation_iat,updated_at)";

/// A user `principal` with a Microsoft login method `method` for `user`.
fn microsoft_user_sql(principal: &str, method: &str, user: &str) -> String {
    format!(
        "{PRINCIPAL_SQL} VALUES('{principal}','user','active','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z','admin','user',1);
         {METHOD_SQL} VALUES('{method}','{principal}','oidc','microsoft','{}','active','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z','admin','admin');",
        subject(user)
    )
}

fn ended_row_sql(method: &str, token_version: &str) -> String {
    format!(
        "{RENEWAL_SQL} VALUES('{method}','{token_version}','ended','not_issued',NULL,NULL,NULL,NULL,'2026-10-20T00:00:00Z',1792000000,'2026-10-20T00:00:00Z');"
    )
}

/// The store holding the golden record of `alice`, a second Microsoft
/// method `bob-method` and a third user's subject that no method uses.
async fn golden_store() -> ManagedStore {
    let store = ManagedFixture::new().await.store();
    reconcile(&store, true, true, CLIENT, "golden", 3_600).await;
    sql(&store, &microsoft_user_sql("alice", GOLDEN_METHOD, USER)).await;
    sql(&store, &microsoft_user_sql("bob", "bob-method", OTHER_USER)).await;
    insert_golden(&store).await;
    store
}

async fn insert_golden(store: &ManagedStore) {
    let tx = store.begin(Class::Exclusive).await.unwrap();
    tx.execute(
            &format!(
                "{RENEWAL_SQL} VALUES($1,$2,'active',NULL,1,'golden',$3,$4,'2026-10-20T00:00:00Z',1792000000,'2026-10-20T00:00:00Z')"
            ),
            bind![
                GOLDEN_METHOD,
                GOLDEN_TOKEN_VERSION,
                golden_hex(GOLDEN_NONCE),
                golden_hex(GOLDEN_CIPHERTEXT)
            ],
        )
        .await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn golden_renewal_record_still_decrypts_and_binds_every_column() {
    let store = golden_store().await;
    let ring = ring();
    assert_eq!(
        microsoft_oidc_nonce_sha256("golden-flow-nonce"),
        GOLDEN_NONCE_SHA256
    );
    let golden_subject = subject(USER);
    let binding = Binding {
        login_method_id: GOLDEN_METHOD,
        external_subject: &golden_subject,
        tenant_id: TENANT,
        client_id: CLIENT,
        token_version: GOLDEN_TOKEN_VERSION,
    };
    assert_eq!(
        String::from_utf8(aad(&binding, "golden")).unwrap(),
        format!(
            r#"["aab-oidc-membership-renewal",1,"{GOLDEN_METHOD}","{golden_subject}","{TENANT}","{CLIENT}","{GOLDEN_TOKEN_VERSION}","golden"]"#
        )
    );
    // The exact payload bytes.
    let plaintext = Aes256Gcm::new_from_slice(&[23; 32])
        .unwrap()
        .decrypt(
            Nonce::from_slice(&golden_hex(GOLDEN_NONCE)),
            Payload {
                msg: &golden_hex(GOLDEN_CIPHERTEXT),
                aad: &aad(&binding, "golden"),
            },
        )
        .unwrap();
    assert_eq!(String::from_utf8(plaintext).unwrap(), GOLDEN_PAYLOAD);
    let material = store
        .oidc_membership_renewal_material(&ring, GOLDEN_METHOD)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(material.token_version(), GOLDEN_TOKEN_VERSION);
    assert_eq!(material.refresh_token(), "golden-microsoft-refresh-token");
    let reference = material.reference();
    assert_eq!(reference.subject(), "golden-pairwise-subject");
    assert_eq!(
        reference.audience(),
        &json!([CLIENT, "api://golden-resource"])
    );
    assert_eq!(reference.azp(), Some(CLIENT));
    assert_eq!(reference.nonce_sha256(), GOLDEN_NONCE_SHA256);
    assert_eq!(reference.auth_time(), Some(1_792_000_000));
    let debug = format!("{material:?}");
    assert!(!debug.contains("golden-microsoft-refresh-token"), "{debug}");
    let record = store
        .oidc_membership_renewal(GOLDEN_METHOD)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.state, OidcMembershipRenewalState::Active);
    assert_eq!(record.observation_iat, 1_792_000_000);
    store.check_ready(Some(&ring)).await.unwrap();

    // Every bound column is authenticated: the method, its subject, the
    // provider's tenant and client, the token version and the key.
    let other_subject = subject(THIRD_USER);
    for (column, tamper, restore) in [
        (
            "login_method_id",
            "UPDATE oidc_membership_renewals SET login_method_id='bob-method'".to_string(),
            format!("UPDATE oidc_membership_renewals SET login_method_id='{GOLDEN_METHOD}'"),
        ),
        (
            "external_subject",
            format!(
                "UPDATE principal_login_methods SET external_subject='{other_subject}' WHERE login_method_id='{GOLDEN_METHOD}'"
            ),
            format!(
                "UPDATE principal_login_methods SET external_subject='{golden_subject}' WHERE login_method_id='{GOLDEN_METHOD}'"
            ),
        ),
        (
            "tenant_id",
            "UPDATE oidc_provider_state SET tenant_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa9'"
                .to_string(),
            format!("UPDATE oidc_provider_state SET tenant_id='{TENANT}'"),
        ),
        (
            "client_id",
            format!("UPDATE oidc_provider_state SET client_id='{OTHER_CLIENT}'"),
            format!("UPDATE oidc_provider_state SET client_id='{CLIENT}'"),
        ),
        (
            "token_version",
            "UPDATE oidc_membership_renewals SET token_version='3c6e8a41-9d3f-4b7a-8e15-6f0a9c3d7b28'"
                .to_string(),
            format!("UPDATE oidc_membership_renewals SET token_version='{GOLDEN_TOKEN_VERSION}'"),
        ),
        (
            "key_id",
            "UPDATE oidc_membership_renewals SET key_id='next'".to_string(),
            "UPDATE oidc_membership_renewals SET key_id='golden'".to_string(),
        ),
    ] {
        sql(&store, &tamper).await;
        assert!(
            matches!(
                store.check_ready(Some(&ring)).await,
                Err(ManagedStoreError::CredentialDecryptFailed)
            ),
            "{column}"
        );
        sql(&store, &restore).await;
        store.check_ready(Some(&ring)).await.unwrap();
    }
}

#[tokio::test]
async fn renewal_row_state_payload_failure_and_method_constraints() {
    use tokio_postgres::error::SqlState;
    let store = ManagedFixture::new().await.store();
    sql(&store, &microsoft_user_sql("alice", "alice-method", USER)).await;
    let pg = store.pg_client().await;
    // The constraints couple state, reason, payload and failure columns.
    let version = "4d6e8a41-9d3f-4b7a-8e15-6f0a9c3d7b28";
    let payload = "1,'golden',decode('000102030405060708090a0b','hex'),decode('00112233445566778899aabbccddeeff','hex')";
    for (case, columns, values) in [
        ("active-without-payload", "", "'active',NULL,NULL,NULL,NULL,NULL".to_string()),
        ("ended-without-reason", "", "'ended',NULL,NULL,NULL,NULL,NULL".to_string()),
        ("ended-with-payload", "", format!("'ended','not_issued',{payload}")),
        ("active-with-reason", "", format!("'active','not_issued',{payload}")),
        ("unknown-state", "", format!("'paused',NULL,{payload}")),
        ("unknown-reason", "", "'ended','revoked',NULL,NULL,NULL,NULL".to_string()),
        ("payload-version-2", "", "'active',NULL,2,'golden',decode('000102030405060708090a0b','hex'),decode('00112233445566778899aabbccddeeff','hex')".to_string()),
        ("short-nonce", "", "'active',NULL,1,'golden',decode('0001','hex'),decode('00112233445566778899aabbccddeeff','hex')".to_string()),
        ("partial-payload", "", "'active',NULL,1,NULL,decode('000102030405060708090a0b','hex'),decode('00112233445566778899aabbccddeeff','hex')".to_string()),
        ("retrying-without-failure", "", format!("'retrying',NULL,{payload}")),
        (
            "failure-without-time",
            ",last_failure_code,next_attempt_after",
            format!("'retrying',NULL,{payload},'unavailable','2026-10-20T00:01:00Z'"),
        ),
        (
            "active-with-failure",
            ",last_failure_code,last_failure_at",
            format!("'active',NULL,{payload},'unavailable','2026-10-20T00:00:00Z'"),
        ),
        (
            "unknown-failure-code",
            ",last_failure_code,last_failure_at,next_attempt_after",
            format!("'blocked',NULL,{payload},'oops','2026-10-20T00:00:00Z','2026-10-20T01:00:00Z'"),
        ),
        ("missing-method", "", "'ended','not_issued',NULL,NULL,NULL,NULL".to_string()),
    ] {
        let method = if case == "missing-method" {
            "no-such-method"
        } else {
            "alice-method"
        };
        let error = pg.batch_execute(&format!(
            "INSERT INTO oidc_membership_renewals(
               login_method_id,token_version,recorded_at,observation_iat,updated_at,
               state,ended_reason,payload_version,key_id,nonce,ciphertext{columns}
             ) VALUES('{method}','{version}','t',0,'t',{values})"
        )).await.unwrap_err();
        let expected = if case == "missing-method" {
            SqlState::FOREIGN_KEY_VIOLATION
        } else {
            SqlState::CHECK_VIOLATION
        };
        assert_eq!(error.code(),Some(&expected),"{case}");
    }
    // All fields supplied together form a valid blocked record.
    pg.batch_execute(&format!(
        "INSERT INTO oidc_membership_renewals(
           login_method_id,token_version,recorded_at,observation_iat,updated_at,
           state,ended_reason,payload_version,key_id,nonce,ciphertext,
           last_failure_code,last_failure_at,next_attempt_after,failure_count
         ) VALUES('alice-method','{version}','t',0,'t','blocked',NULL,
            {payload},'client_rejected','t','t',2)"
    ))
    .await
    .unwrap();
    pg.batch_execute("DELETE FROM oidc_membership_renewals")
        .await
        .unwrap();
    store.check_ready(None).await.unwrap();
}

#[tokio::test]
async fn structural_validator_rejects_drift_and_invalid_rows() {
    let version = "5e6e8a41-9d3f-4b7a-8e15-6f0a9c3d7b28";
    let bob_local = format!(
        "{PRINCIPAL_SQL} VALUES('bob','user','active','t','t','admin','user',1);
         INSERT INTO principal_login_methods(login_method_id,principal_id,method,status,password_hash_phc,created_at,updated_at,created_by,updated_by)
           VALUES('bob-local','bob','local_password','active','unused-test-password-hash','t','t','admin','admin');
         {}",
        ended_row_sql("bob-local", version)
    );
    // The same validation gate checks schema and data on readiness.
    enum Expect {
        Admitted,
        Rejected,
    }
    for (name, drift, expect) in [
        (
            "well-formed-ended-row",
            ended_row_sql("alice-method", version),
            Expect::Admitted,
        ),
        (
            "dropped-index",
            "DROP INDEX main.idx_oidc_membership_renewals_key;".to_string(),
            Expect::Rejected,
        ),
        (
            "relaxed-table",
            "DROP TABLE main.oidc_membership_renewals;
             CREATE TABLE main.oidc_membership_renewals(login_method_id TEXT PRIMARY KEY);"
                .to_string(),
            Expect::Rejected,
        ),
        (
            "dropped-enrollment-column",
            "ALTER TABLE main.groups DROP COLUMN auto_enroll_new_microsoft_users;".to_string(),
            Expect::Rejected,
        ),
        ("local-password-row", bob_local, Expect::Rejected),
        (
            "non-canonical-token-version",
            ended_row_sql("alice-method", &version.to_uppercase()),
            Expect::Rejected,
        ),
        (
            "unparseable-timestamp",
            ended_row_sql("alice-method", version).replace("'2026-10-20T00:00:00Z'", "'yesterday'"),
            Expect::Rejected,
        ),
        (
            "missing-identity-token",
            "DELETE FROM principal_identity_tokens WHERE principal_id = 'alice';".to_string(),
            Expect::Rejected,
        ),
    ] {
        let store = ManagedFixture::new().await.store();
        sql(&store, &microsoft_user_sql("alice", "alice-method", USER)).await;
        sql(&store, &drift).await;
        let readiness = store.check_ready(None).await;
        match expect {
            Expect::Admitted => readiness.unwrap(),
            Expect::Rejected => assert!(
                matches!(readiness, Err(ManagedStoreError::SchemaInvalid(_))),
                "{name}: {readiness:?}"
            ),
        }
    }
}

async fn raw_valid_until(store: &ManagedStore, method: &str) -> String {
    let tx = store.begin(Class::Read).await.unwrap();
    let result = tx
        .fetch_one(
            "SELECT valid_until FROM oidc_membership_refresh_state WHERE login_method_id = $1",
            bind![method],
            |row| row.get(0),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    result
}

fn hasher() -> BrokerTokenHasher {
    BrokerTokenHasher {
        key: Arc::new([5; 32]),
    }
}

fn reference() -> OidcRenewalReference {
    OidcRenewalReference::new(
        "pairwise-subject".into(),
        json!(CLIENT),
        None,
        microsoft_oidc_nonce_sha256("flow-nonce"),
        None,
    )
    .unwrap()
}

fn issued(ring: &CredentialKeyRing, token: &str) -> Option<OidcMembershipRenewalSignIn> {
    Some(OidcMembershipRenewalSignIn::issued(ring.clone(), token.into(), reference()).unwrap())
}

fn not_issued(ring: &CredentialKeyRing) -> Option<OidcMembershipRenewalSignIn> {
    Some(OidcMembershipRenewalSignIn::not_issued(ring.clone()))
}

struct Fixture {
    store: ManagedStore,
    ring: CredentialKeyRing,
    generation: u64,
    flow: std::cell::Cell<u64>,
    now: i64,
}

async fn fixture(membership_renewal: bool) -> Fixture {
    let store = ManagedFixture::new().await.store();
    let provider = reconcile(&store, true, membership_renewal, CLIENT, "fixture", 3_600).await;
    for (group, external) in [("team-a", GROUP_A), ("team-b", GROUP_B)] {
        store
            .create_group(
                GroupWriteRequest {
                    agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                    group_id: group.into(),
                    display_name: None,
                    description: None,
                    auto_enroll_new_microsoft_users: false,
                    created_by: "admin".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store
            .create_external_group_binding(ExternalGroupBindingCreateRequest {
                external_group_id: external.into(),
                group_id: group.into(),
                actor: "admin".into(),
            })
            .await
            .unwrap();
    }
    Fixture {
        store,
        ring: ring(),
        generation: provider.config_generation,
        flow: std::cell::Cell::new(0),
        now: Utc::now().timestamp(),
    }
}

impl Fixture {
    /// A sign-in of `user` (JIT-created as `principal`) at the next flow
    /// sequence, whose ID token was issued `iat_offset` seconds from the
    /// fixture's start by Microsoft's clock.
    async fn sign_in(
        &self,
        user: &str,
        principal: &str,
        groups: &[&str],
        iat_offset: i64,
        membership_renewal: Option<OidcMembershipRenewalSignIn>,
    ) -> OidcCompletionOutcome {
        self.flow.set(self.flow.get() + 1);
        self.sign_in_at(
            self.flow.get(),
            user,
            principal,
            Some(groups),
            iat_offset,
            membership_renewal,
        )
        .await
    }

    async fn sign_in_at(
        &self,
        flow: u64,
        user: &str,
        principal: &str,
        groups: Option<&[&str]>,
        iat_offset: i64,
        membership_renewal: Option<OidcMembershipRenewalSignIn>,
    ) -> OidcCompletionOutcome {
        let now = Utc::now();
        let issued_at = self.now + iat_offset;
        let evidence_at =
            DateTime::<Utc>::from_timestamp(issued_at.min(now.timestamp()), 0).unwrap();
        self.store
            .complete_oidc_login(
                &hasher(),
                OidcCompleteLoginRequest {
                    directory: None,
                    flow_sequence: flow,
                    provider_generation: self.generation,
                    external_subject: subject(user),
                    external_group_ids: groups
                        .map(|groups| groups.iter().map(|group| group.to_string()).collect()),
                    jit_provisioning: true,
                    jit_principal_id: principal.into(),
                    display_name: None,
                    email: None,
                    evidence_at: normalized_timestamp(evidence_at),
                    method_created_at: now,
                    callback_now: normalized_timestamp(now),
                    session_ttl_seconds: 3_600,
                    created_by: "oidc-microsoft".into(),
                    issued_at,
                    membership_renewal,
                },
            )
            .await
            .unwrap()
    }

    async fn incomplete(&self, flow: u64, user: &str, iat_offset: i64) -> bool {
        self.store
            .record_trusted_incomplete_oidc_callback(
                &subject(user),
                flow,
                self.generation,
                &normalized_now_string(),
                self.now + iat_offset,
            )
            .await
            .unwrap()
    }

    async fn groups(&self, principal: &str) -> Vec<String> {
        self.store
            .effective_membership_at(principal, &normalized_now_string())
            .await
            .unwrap()
            .groups
    }

    async fn renewal(&self, method: &str) -> Option<OidcMembershipRenewalRecord> {
        self.store.oidc_membership_renewal(method).await.unwrap()
    }

    async fn material(&self, method: &str) -> Option<OidcMembershipRenewalMaterial> {
        self.store
            .oidc_membership_renewal_material(&self.ring, method)
            .await
            .unwrap()
    }
}

fn succeeded(outcome: OidcCompletionOutcome) -> OidcCompleteLoginResult {
    match outcome {
        OidcCompletionOutcome::Succeeded { result, .. } => *result,
        other => panic!("expected a successful sign-in, got {other:?}"),
    }
}

/// With renewal enabled a sign-in stores its refresh token under a new token
/// version, or records `not_issued`; either way failures and the backoff are
/// cleared and the attempt and renewal times are kept. Without renewal, a
/// sign-in stores nothing.
#[tokio::test]
async fn sign_in_records_the_refresh_token_or_not_issued_and_keeps_the_attempt_interval() {
    let fixture = fixture(true).await;
    let first = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -100,
                issued(&fixture.ring, "refresh-1"),
            )
            .await,
    );
    let method = first.login_method.login_method_id.clone();
    assert_eq!(first.membership_evidence, OidcMembershipEvidence::Replaced);
    let row = fixture.renewal(&method).await.unwrap();
    assert_eq!(row.state, OidcMembershipRenewalState::Active);
    assert_eq!(row.ended_reason, None);
    assert_eq!(row.observation_iat, fixture.now - 100);
    assert_eq!(row.failure_count, 0);
    assert_eq!(row.last_attempt_at, None);
    assert_eq!(row.last_renewed_at, None);
    assert_eq!(row.recorded_at, first.session.record.created_at);
    assert!(Uuid::parse_str(&row.token_version).is_ok());
    let material = fixture.material(&method).await.unwrap();
    assert_eq!(material.refresh_token(), "refresh-1");
    assert_eq!(material.token_version(), row.token_version);
    assert_eq!(material.reference(), &reference());
    assert_eq!(
        fixture.store.active_credential_key_ids().await.unwrap(),
        ["golden"]
    );
    {
        let tx = fixture.store.begin(Class::Read).await.unwrap();
        let ciphertext: Vec<u8> = tx
            .fetch_one(
                "SELECT ciphertext FROM oidc_membership_renewals WHERE login_method_id = $1",
                bind![method],
                |row| row.get(0),
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(!ciphertext.windows(9).any(|window| window == b"refresh-1"));
    }

    // A renewal attempt recorded its start, a renewal and a failure.
    sql(
        &fixture.store,
        &format!(
            "UPDATE oidc_membership_renewals SET state='retrying', failure_count=3,
               last_failure_code='unavailable', last_failure_at='2026-10-20T01:00:00Z',
               next_attempt_after='2099-01-01T00:00:00Z', last_attempt_at='2026-10-20T01:00:00Z',
               last_renewed_at='2026-10-20T00:30:00Z'
             WHERE login_method_id='{method}'"
        ),
    )
    .await;
    let second = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -50,
                issued(&fixture.ring, "refresh-2"),
            )
            .await,
    );
    assert_eq!(second.membership_evidence, OidcMembershipEvidence::Replaced);
    let renewed = fixture.renewal(&method).await.unwrap();
    assert_ne!(renewed.token_version, row.token_version);
    assert_eq!(renewed.state, OidcMembershipRenewalState::Active);
    assert_eq!(renewed.failure_count, 0);
    assert_eq!(renewed.last_failure_code, None);
    assert_eq!(renewed.last_failure_at, None);
    assert_eq!(renewed.next_attempt_after, None);
    assert_eq!(
        renewed.last_attempt_at.as_deref(),
        Some("2026-10-20T01:00:00Z")
    );
    assert_eq!(
        renewed.last_renewed_at.as_deref(),
        Some("2026-10-20T00:30:00Z")
    );
    assert_eq!(renewed.observation_iat, fixture.now - 50);
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-2"
    );

    let third = succeeded(
        fixture
            .sign_in(USER, "alice", &[GROUP_A], -40, not_issued(&fixture.ring))
            .await,
    );
    assert_eq!(third.membership_evidence, OidcMembershipEvidence::Replaced);
    let ended = fixture.renewal(&method).await.unwrap();
    assert_ne!(ended.token_version, renewed.token_version);
    assert_eq!(ended.state, OidcMembershipRenewalState::Ended);
    assert_eq!(
        ended.ended_reason,
        Some(OidcMembershipRenewalEndedReason::NotIssued)
    );
    assert_eq!(
        ended.last_attempt_at.as_deref(),
        Some("2026-10-20T01:00:00Z")
    );
    assert_eq!(ended.observation_iat, fixture.now - 40);
    assert!(fixture.material(&method).await.is_none());
    assert!(
        fixture
            .store
            .active_credential_key_ids()
            .await
            .unwrap()
            .is_empty()
    );
    fixture.store.check_ready(None).await.unwrap();

    // Renewal disabled for this sign-in: nothing is stored for a method
    // without a row.
    let other = succeeded(
        fixture
            .sign_in(OTHER_USER, "bob", &[GROUP_B], -10, None)
            .await,
    );
    assert!(
        fixture
            .renewal(&other.login_method.login_method_id)
            .await
            .is_none()
    );
    // And a refresh token never reaches the request's debug output.
    let debug = format!("{:?}", issued(&fixture.ring, "debug-sentinel-token"));
    assert!(!debug.contains("debug-sentinel-token"), "{debug}");
}

/// A JIT sign-in with renewal enabled adds the new account to the groups that
/// enroll new Microsoft users and records its refresh token in the same
/// transaction: when an enrollment insert fails, neither the account nor its
/// renewal row remains. A returning sign-in records its token without
/// enrolling the account again.
#[tokio::test]
async fn jit_sign_in_records_the_renewal_row_with_group_enrollment_in_one_transaction() {
    let fixture = fixture(true).await;
    fixture
        .store
        .create_group(
            GroupWriteRequest {
                agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                group_id: "defaults".into(),
                display_name: None,
                description: None,
                auto_enroll_new_microsoft_users: true,
                created_by: "admin".into(),
            },
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    sql(
        &fixture.store,
        "CREATE FUNCTION main.reject_enrollment() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'enrollment failure'; END; $$;
         CREATE TRIGGER reject_enrollment BEFORE INSERT ON principal_groups
         FOR EACH ROW WHEN (NEW.group_id = 'defaults') EXECUTE FUNCTION main.reject_enrollment();",
    )
    .await;
    fixture.flow.set(fixture.flow.get() + 1);
    let now = normalized_now_string();
    assert!(matches!(
        fixture
            .store
            .complete_oidc_login(
                &hasher(),
                OidcCompleteLoginRequest {
                    directory: None,
                    flow_sequence: fixture.flow.get(),
                    provider_generation: fixture.generation,
                    external_subject: subject(USER),
                    external_group_ids: Some([GROUP_A.to_string()].into()),
                    jit_provisioning: true,
                    jit_principal_id: "alice".into(),
                    display_name: None,
                    email: None,
                    evidence_at: now.clone(),
                    method_created_at: now.parse().unwrap(),
                    callback_now: now,
                    session_ttl_seconds: 3_600,
                    created_by: "oidc-microsoft".into(),
                    issued_at: fixture.now,
                    membership_renewal: issued(&fixture.ring, "refresh-rolled-back"),
                },
            )
            .await,
        Err(ManagedStoreError::StorageFailure)
    ));
    {
        for table in [
            "principals",
            "principal_login_methods",
            "principal_groups",
            "oidc_membership_renewals",
        ] {
            assert!(
                test_rows(&fixture.store, &format!("SELECT 1 FROM {table}"))
                    .await
                    .is_empty(),
                "{table}"
            );
        }
    }
    sql(&fixture.store, "DROP TRIGGER reject_enrollment ON principal_groups; DROP FUNCTION main.reject_enrollment();").await;

    let created = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                0,
                issued(&fixture.ring, "refresh-1"),
            )
            .await,
    );
    assert_eq!(created.auto_enrolled_group_ids, ["defaults"]);
    assert_eq!(created.membership.groups, ["defaults", "team-a"]);
    let method = created.login_method.login_method_id.clone();
    assert_eq!(
        fixture.renewal(&method).await.unwrap().state,
        OidcMembershipRenewalState::Active
    );
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-1"
    );

    let returning = succeeded(
        fixture
            .sign_in(
                USER,
                "unused",
                &[GROUP_A],
                1,
                issued(&fixture.ring, "refresh-2"),
            )
            .await,
    );
    assert!(returning.auto_enrolled_group_ids.is_empty());
    assert_eq!(returning.login_method.login_method_id, method);
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-2"
    );
    assert_eq!(
        fixture.store.group_members("defaults").await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn no_expiry_preserves_newer_overage_across_restart_and_ignores_late_complete_groups() {
    let mut f = fixture(false).await;
    f.generation = reconcile(&f.store, true, false, CLIENT, "never", None)
        .await
        .config_generation;
    succeeded(
        f.sign_in_at(1, USER, "alice", Some(&[GROUP_A]), -10, None)
            .await,
    );
    assert_eq!(f.groups("alice").await, ["team-a"]);
    // Both issue times are ahead of the Broker clock. The clamped evidence
    // time alone cannot protect against a late token restoring stale access.
    succeeded(f.sign_in_at(2, USER, "alice", None, 110, None).await);
    f.store = f.store.fixture().store();
    let late = succeeded(
        f.sign_in_at(3, USER, "alice", Some(&[GROUP_A]), 109, None)
            .await,
    );
    assert_eq!(late.membership_evidence, OidcMembershipEvidence::KeptNewer);
    assert!(f.groups("alice").await.is_empty());
    let status = f
        .store
        .microsoft_membership("alice")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.groups_received, Some(false));
    assert!(status.renewal.is_none());
    assert!(
        f.store
            .resolve_browser_session(&hasher(), &late.session.token)
            .await
            .is_ok()
    );

    succeeded(
        f.sign_in_at(4, USER, "alice", Some(&[GROUP_B]), 111, None)
            .await,
    );
    let late = succeeded(f.sign_in_at(5, USER, "alice", None, 110, None).await);
    assert_eq!(late.membership_evidence, OidcMembershipEvidence::KeptNewer);
    assert_eq!(f.groups("alice").await, ["team-b"]);
}

/// A sign-in that keeps newer evidence still issues its session and records
/// any renewal token. Without a renewal row, flow order breaks ties.
#[tokio::test]
async fn evidence_ordering_uses_raw_iat_even_without_a_renewal_row() {
    let fixture = fixture(true).await;
    succeeded(
        fixture
            .sign_in(OTHER_USER, "bob", &[GROUP_A], -10, None)
            .await,
    );
    let older = succeeded(
        fixture
            .sign_in(OTHER_USER, "bob", &[GROUP_B], -100, None)
            .await,
    );
    assert_eq!(older.membership_evidence, OidcMembershipEvidence::KeptNewer);
    assert_eq!(fixture.groups("bob").await, ["team-a"]);
    let equal = succeeded(
        fixture
            .sign_in(OTHER_USER, "bob", &[GROUP_B], -10, None)
            .await,
    );
    assert_eq!(equal.membership_evidence, OidcMembershipEvidence::Replaced);
    assert_eq!(fixture.groups("bob").await, ["team-b"]);

    let first = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -50,
                issued(&fixture.ring, "refresh-1"),
            )
            .await,
    );
    let method = first.login_method.login_method_id.clone();
    assert_eq!(fixture.groups("alice").await, ["team-a"]);
    for (offset, token) in [(-50, "refresh-equal"), (-60, "refresh-older")] {
        let before = fixture.renewal(&method).await.unwrap();
        let kept = succeeded(
            fixture
                .sign_in(
                    USER,
                    "alice",
                    &[GROUP_B],
                    offset,
                    issued(&fixture.ring, token),
                )
                .await,
        );
        assert_eq!(
            kept.membership_evidence,
            OidcMembershipEvidence::KeptNewer,
            "{token}"
        );
        assert_eq!(kept.membership.groups, ["team-a"], "{token}");
        assert_eq!(fixture.groups("alice").await, ["team-a"], "{token}");
        assert!(
            fixture
                .store
                .resolve_browser_session(&hasher(), &kept.session.token)
                .await
                .is_ok(),
            "{token}"
        );
        let after = fixture.renewal(&method).await.unwrap();
        assert_ne!(after.token_version, before.token_version, "{token}");
        assert_eq!(after.observation_iat, fixture.now - 50, "{token}");
        assert_eq!(
            fixture.material(&method).await.unwrap().refresh_token(),
            token
        );
    }
    let newer = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_B],
                -40,
                issued(&fixture.ring, "refresh-newer"),
            )
            .await,
    );
    assert_eq!(newer.membership_evidence, OidcMembershipEvidence::Replaced);
    assert_eq!(fixture.groups("alice").await, ["team-b"]);
    assert_eq!(
        fixture.renewal(&method).await.unwrap().observation_iat,
        fixture.now - 40
    );

    // Microsoft's clock 60 s ahead of the Broker's: the evidence time is
    // clamped to now, the ordering key is not, so a token issued 30 s ahead
    // cannot look newer.
    let ahead = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                60,
                issued(&fixture.ring, "refresh-ahead"),
            )
            .await,
    );
    assert_eq!(ahead.membership_evidence, OidcMembershipEvidence::Replaced);
    assert_eq!(
        fixture.renewal(&method).await.unwrap().observation_iat,
        fixture.now + 60
    );
    let behind = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_B],
                30,
                issued(&fixture.ring, "refresh-behind"),
            )
            .await,
    );
    assert_eq!(
        behind.membership_evidence,
        OidcMembershipEvidence::KeptNewer
    );
    assert_eq!(fixture.groups("alice").await, ["team-a"]);
}

/// A trusted incomplete sign-in raises an existing method's watermark and
/// changes no evidence or token; once Microsoft reported an incomplete claim,
/// only a newer complete claim replaces the evidence. Superseded flows,
/// complete or incomplete, still raise the watermark of their trusted
/// observation but write nothing else; denied sign-ins never touch the row.
#[tokio::test]
async fn incomplete_observations_raise_the_watermark_and_denials_never_touch_it() {
    let fixture = fixture(true).await;
    succeeded(
        fixture
            .sign_in(OTHER_USER, "bob", &[GROUP_A], -10, None)
            .await,
    );
    let flow = fixture.flow.get() + 1;
    fixture.flow.set(flow);
    assert!(fixture.incomplete(flow, OTHER_USER, 50).await);
    let bob = fixture
        .store
        .list_login_methods("bob")
        .await
        .unwrap()
        .remove(0);
    assert!(fixture.renewal(&bob.login_method_id).await.is_none());
    let stale = succeeded(
        fixture
            .sign_in(OTHER_USER, "bob", &[GROUP_B], 40, not_issued(&fixture.ring))
            .await,
    );
    assert_eq!(stale.membership_evidence, OidcMembershipEvidence::KeptNewer);
    assert_eq!(
        fixture
            .renewal(&bob.login_method_id)
            .await
            .unwrap()
            .observation_iat,
        fixture.now + 50
    );

    let first = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -100,
                issued(&fixture.ring, "refresh-1"),
            )
            .await,
    );
    let method = first.login_method.login_method_id.clone();
    let before = fixture.renewal(&method).await.unwrap();
    let flow = fixture.flow.get() + 1;
    fixture.flow.set(flow);
    assert!(fixture.incomplete(flow, USER, -20).await);
    let raised = fixture.renewal(&method).await.unwrap();
    assert_eq!(raised.observation_iat, fixture.now - 20);
    assert_eq!(raised.token_version, before.token_version);
    assert_eq!(fixture.groups("alice").await, ["team-a"]);
    // A lower incomplete observation leaves the watermark.
    let flow = fixture.flow.get() + 1;
    fixture.flow.set(flow);
    assert!(fixture.incomplete(flow, USER, -90).await);
    assert_eq!(
        fixture.renewal(&method).await.unwrap().observation_iat,
        fixture.now - 20
    );

    let kept = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_B],
                -30,
                issued(&fixture.ring, "refresh-2"),
            )
            .await,
    );
    assert_eq!(kept.membership_evidence, OidcMembershipEvidence::KeptNewer);
    assert_eq!(fixture.groups("alice").await, ["team-a"]);
    let replaced = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_B],
                -10,
                issued(&fixture.ring, "refresh-3"),
            )
            .await,
    );
    assert_eq!(
        replaced.membership_evidence,
        OidcMembershipEvidence::Replaced
    );
    assert_eq!(fixture.groups("alice").await, ["team-b"]);

    // Superseded flows, complete or incomplete, raise the watermark to their
    // trusted `iat` and write nothing else: no session, token or evidence.
    let current = fixture.renewal(&method).await.unwrap();
    let sessions = async |store: &ManagedStore| -> i64 {
        test_rows(store, "SELECT COUNT(*) FROM browser_sessions").await[0].get(0)
    };
    let session_count = sessions(&fixture.store).await;
    assert!(!fixture.incomplete(1, USER, 100).await);
    let raised = fixture.renewal(&method).await.unwrap();
    assert_eq!(raised.observation_iat, fixture.now + 100);
    assert_eq!(
        OidcMembershipRenewalRecord {
            observation_iat: current.observation_iat,
            updated_at: current.updated_at.clone(),
            ..raised.clone()
        },
        current
    );
    assert_eq!(
        fixture
            .sign_in_at(
                1,
                USER,
                "alice",
                Some(&[GROUP_A]),
                110,
                issued(&fixture.ring, "stale")
            )
            .await,
        OidcCompletionOutcome::Superseded
    );
    let raised = fixture.renewal(&method).await.unwrap();
    assert_eq!(raised.observation_iat, fixture.now + 110);
    assert_eq!(
        OidcMembershipRenewalRecord {
            observation_iat: current.observation_iat,
            updated_at: current.updated_at.clone(),
            ..raised.clone()
        },
        current
    );
    assert_eq!(sessions(&fixture.store).await, session_count);
    assert_eq!(fixture.groups("alice").await, ["team-b"]);
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-3"
    );
    // A lower superseded observation leaves the watermark.
    assert!(!fixture.incomplete(1, USER, 50).await);
    assert_eq!(fixture.renewal(&method).await.unwrap(), raised);
    let current = raised;
    // A denied sign-in writes nothing either.
    sql(
        &fixture.store,
        &format!(
            "UPDATE principal_login_methods SET status='disabled' WHERE login_method_id='{method}'"
        ),
    )
    .await;
    assert!(matches!(
        fixture.sign_in(USER, "alice", &[GROUP_A], 100, issued(&fixture.ring, "denied")).await,
        OidcCompletionOutcome::Denied { ref reason } if reason == "login_method_disabled"
    ));
    assert_eq!(fixture.renewal(&method).await.unwrap(), current);
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-3"
    );
}

/// Flow creation order need not match Microsoft's issuance order. A trusted
/// observation from a superseded flow, incomplete or complete, still raises
/// the watermark, so a later flow whose token predates it keeps the stored
/// evidence (and still issues its session and records its token).
#[tokio::test]
async fn superseded_trusted_observations_still_order_later_flows() {
    let fixture = fixture(true).await;
    // Flow 2 commits its token issued at -30.
    let second = succeeded(
        fixture
            .sign_in_at(
                2,
                USER,
                "alice",
                Some(&[GROUP_A]),
                -30,
                issued(&fixture.ring, "refresh-2"),
            )
            .await,
    );
    let method = second.login_method.login_method_id.clone();
    assert_eq!(fixture.groups("alice").await, ["team-a"]);
    // Flow 1's delayed incomplete callback carries a token issued at -10.
    assert!(!fixture.incomplete(1, USER, -10).await);
    assert_eq!(
        fixture.renewal(&method).await.unwrap().observation_iat,
        fixture.now - 10
    );
    // Flow 3's token, issued at -20, predates that incomplete observation.
    let third = succeeded(
        fixture
            .sign_in_at(
                3,
                USER,
                "alice",
                Some(&[GROUP_B]),
                -20,
                issued(&fixture.ring, "refresh-3"),
            )
            .await,
    );
    assert_eq!(third.membership_evidence, OidcMembershipEvidence::KeptNewer);
    assert_eq!(third.membership.groups, ["team-a"]);
    assert_eq!(fixture.groups("alice").await, ["team-a"]);
    assert!(
        fixture
            .store
            .resolve_browser_session(&hasher(), &third.session.token)
            .await
            .is_ok()
    );
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-3"
    );
    assert_eq!(
        fixture.renewal(&method).await.unwrap().observation_iat,
        fixture.now - 10
    );

    // The same holds for a superseded complete callback: flow 5 commits at
    // 0, delayed flow 4 (issued at +20) is superseded, and flow 6 (issued at
    // +10) keeps flow 5's evidence.
    let fifth = succeeded(
        fixture
            .sign_in_at(
                5,
                USER,
                "alice",
                Some(&[GROUP_B]),
                0,
                issued(&fixture.ring, "refresh-5"),
            )
            .await,
    );
    assert_eq!(fifth.membership_evidence, OidcMembershipEvidence::Replaced);
    assert_eq!(fixture.groups("alice").await, ["team-b"]);
    assert_eq!(
        fixture
            .sign_in_at(
                4,
                USER,
                "alice",
                Some(&[GROUP_A]),
                20,
                issued(&fixture.ring, "refresh-4")
            )
            .await,
        OidcCompletionOutcome::Superseded
    );
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-5"
    );
    assert_eq!(
        fixture.renewal(&method).await.unwrap().observation_iat,
        fixture.now + 20
    );
    let sixth = succeeded(
        fixture
            .sign_in_at(
                6,
                USER,
                "alice",
                Some(&[GROUP_A]),
                10,
                issued(&fixture.ring, "refresh-6"),
            )
            .await,
    );
    assert_eq!(sixth.membership_evidence, OidcMembershipEvidence::KeptNewer);
    assert_eq!(fixture.groups("alice").await, ["team-b"]);
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-6"
    );
}

/// Unlinking the method, disabling the principal (either route), disabling
/// the provider, changing its client and turning renewal off delete stored
/// tokens; turning renewal on, other provider changes and re-enabling a
/// principal store nothing.
#[tokio::test]
async fn lifecycle_events_delete_renewal_rows() {
    let fixture = fixture(true).await;
    let sign_in = async |user: &str, principal: &str| {
        succeeded(
            fixture
                .sign_in(
                    user,
                    principal,
                    &[GROUP_A],
                    -10,
                    issued(&fixture.ring, "refresh"),
                )
                .await,
        )
        .login_method
        .login_method_id
    };
    let alice = sign_in(USER, "alice").await;
    let bob = sign_in(OTHER_USER, "bob").await;
    let carol = sign_in(THIRD_USER, "carol").await;

    fixture
        .store
        .unlink_oidc_login_method("alice", "admin")
        .await
        .unwrap();
    assert!(fixture.renewal(&alice).await.is_none());
    assert!(fixture.renewal(&bob).await.is_some());

    fixture
        .store
        .set_principal_enabled("bob", false)
        .await
        .unwrap();
    assert!(fixture.renewal(&bob).await.is_none());
    fixture
        .store
        .set_principal_enabled("bob", true)
        .await
        .unwrap();
    assert!(fixture.renewal(&bob).await.is_none());

    fixture
        .store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "carol".into(),
            display_name: None,
            email: None,
            status: Some("disabled".into()),
        })
        .await
        .unwrap();
    assert!(fixture.renewal(&carol).await.is_none());
    fixture
        .store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "carol".into(),
            display_name: None,
            email: None,
            status: Some("active".into()),
        })
        .await
        .unwrap();
    let bob = sign_in(OTHER_USER, "bob").await;
    let carol = sign_in(THIRD_USER, "carol").await;

    // Other provider changes keep the rows: a new fingerprint (for example a
    // rotated client secret) and a lower TTL.
    reconcile(&fixture.store, true, true, CLIENT, "rotated", 3_600).await;
    reconcile(&fixture.store, true, true, CLIENT, "rotated", 900).await;
    assert!(fixture.renewal(&bob).await.is_some() && fixture.renewal(&carol).await.is_some());
    fixture
        .store
        .check_ready(Some(&fixture.ring))
        .await
        .unwrap();

    // Renewal off deletes every row; on again stores nothing until sign-in.
    reconcile(&fixture.store, true, false, CLIENT, "renewal-off", 3_600).await;
    assert!(fixture.renewal(&bob).await.is_none() && fixture.renewal(&carol).await.is_none());
    let generation = reconcile(&fixture.store, true, true, CLIENT, "renewal-on", 3_600).await;
    assert!(fixture.renewal(&bob).await.is_none());
    let fixture = Fixture {
        generation: generation.config_generation,
        ..fixture
    };
    let bob = succeeded(
        fixture
            .sign_in(
                OTHER_USER,
                "bob",
                &[GROUP_A],
                -10,
                issued(&fixture.ring, "refresh"),
            )
            .await,
    )
    .login_method
    .login_method_id;
    assert!(fixture.renewal(&bob).await.is_some());

    reconcile(
        &fixture.store,
        true,
        true,
        OTHER_CLIENT,
        "client-change",
        3_600,
    )
    .await;
    assert!(fixture.renewal(&bob).await.is_none());
    let generation = reconcile(&fixture.store, true, true, CLIENT, "client-back", 3_600).await;
    let fixture = Fixture {
        generation: generation.config_generation,
        ..fixture
    };
    let bob = succeeded(
        fixture
            .sign_in(
                OTHER_USER,
                "bob",
                &[GROUP_A],
                -10,
                issued(&fixture.ring, "refresh"),
            )
            .await,
    )
    .login_method
    .login_method_id;
    assert!(fixture.renewal(&bob).await.is_some());
    reconcile(&fixture.store, false, false, CLIENT, "client-back", 3_600).await;
    assert!(fixture.renewal(&bob).await.is_none());
}

/// Rows holding tokens join key readiness and the used-key inventory, and
/// rewrap moves them to another key keeping their token version and plain
/// columns; ended rows hold no key.
#[tokio::test]
async fn renewal_rows_join_key_readiness_inventory_and_rewrap() {
    let fixture = fixture(true).await;
    let alice = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -10,
                issued(&fixture.ring, "refresh-alice"),
            )
            .await,
    )
    .login_method
    .login_method_id;
    let bob = succeeded(
        fixture
            .sign_in(
                OTHER_USER,
                "bob",
                &[GROUP_A],
                -10,
                not_issued(&fixture.ring),
            )
            .await,
    )
    .login_method
    .login_method_id;
    assert_eq!(
        fixture.store.active_credential_key_ids().await.unwrap(),
        ["golden"]
    );
    assert!(
        fixture
            .store
            .active_credentials_need_key_ring()
            .await
            .unwrap()
    );
    assert!(matches!(
        fixture.store.check_ready(None).await,
        Err(ManagedStoreError::EncryptionKeyMissing(ref key)) if key == "golden"
    ));
    assert!(matches!(
        fixture.store.check_ready(Some(&next_only_ring())).await,
        Err(ManagedStoreError::EncryptionKeyMissing(_))
    ));
    fixture
        .store
        .check_ready(Some(&fixture.ring))
        .await
        .unwrap();

    let before = (
        fixture.renewal(&alice).await.unwrap(),
        fixture.renewal(&bob).await.unwrap(),
    );
    assert_eq!(
        fixture
            .store
            .rewrap_credentials(&fixture.ring, "golden", "next", "admin")
            .await
            .unwrap()
            .rewrapped,
        1
    );
    assert_eq!(
        fixture.store.active_credential_key_ids().await.unwrap(),
        ["next"]
    );
    assert_eq!(
        (
            fixture.renewal(&alice).await.unwrap(),
            fixture.renewal(&bob).await.unwrap()
        ),
        before
    );
    fixture
        .store
        .check_ready(Some(&next_only_ring()))
        .await
        .unwrap();
    let material = fixture
        .store
        .oidc_membership_renewal_material(&next_only_ring(), &alice)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(material.refresh_token(), "refresh-alice");
    assert_eq!(material.token_version(), before.0.token_version);

    // Without the token row, the ended row needs no key.
    fixture
        .store
        .unlink_oidc_login_method("alice", "admin")
        .await
        .unwrap();
    assert!(
        fixture
            .store
            .active_credential_key_ids()
            .await
            .unwrap()
            .is_empty()
    );
    fixture.store.check_ready(None).await.unwrap();
}

/// Readiness rejects payloads that do not decrypt or are not well formed,
/// and a payload row without the provider row it is bound to.
#[tokio::test]
async fn corrupt_payloads_fail_readiness() {
    let encrypt_raw = async |fixture: &Fixture, method: &str, plaintext: &[u8]| {
        let row = fixture.renewal(method).await.unwrap();
        let method_subject = subject(USER);
        let binding = Binding {
            login_method_id: method,
            external_subject: &method_subject,
            tenant_id: TENANT,
            client_id: CLIENT,
            token_version: &row.token_version,
        };
        let nonce = [7_u8; 12];
        let ciphertext = Aes256Gcm::new_from_slice(&[23; 32])
            .unwrap()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad(&binding, "golden"),
                },
            )
            .unwrap();
        let tx = fixture.store.begin(Class::Exclusive).await.unwrap();
        tx.execute(
            "UPDATE oidc_membership_renewals SET nonce=$2, ciphertext=$3 WHERE login_method_id=$1",
            bind![method, nonce.to_vec(), ciphertext],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    };
    let valid = |refresh_token: &str| {
        serde_json::to_vec(&json!({
            "refreshToken": refresh_token,
            "subject": "pairwise-subject",
            "audience": CLIENT,
            "azp": null,
            "nonceSha256": microsoft_oidc_nonce_sha256("flow-nonce"),
            "authTime": null,
        }))
        .unwrap()
    };
    let mut unknown_field: Value = serde_json::from_slice(&valid("refresh")).unwrap();
    unknown_field["extra"] = json!(1);
    let mut array_of_numbers: Value = serde_json::from_slice(&valid("refresh")).unwrap();
    array_of_numbers["audience"] = json!([1]);
    let mut bad_digest: Value = serde_json::from_slice(&valid("refresh")).unwrap();
    bad_digest["nonceSha256"] = json!("flow-nonce");
    for (case, plaintext) in [
        ("empty-token", valid("")),
        ("oversized-token", valid(&"r".repeat(16 * 1024 + 1))),
        ("unknown-field", serde_json::to_vec(&unknown_field).unwrap()),
        (
            "non-string-audience",
            serde_json::to_vec(&array_of_numbers).unwrap(),
        ),
        ("bad-digest", serde_json::to_vec(&bad_digest).unwrap()),
        ("not-json", b"not json".to_vec()),
    ] {
        let fixture = fixture(true).await;
        let method = succeeded(
            fixture
                .sign_in(
                    USER,
                    "alice",
                    &[GROUP_A],
                    -10,
                    issued(&fixture.ring, "refresh"),
                )
                .await,
        )
        .login_method
        .login_method_id;
        encrypt_raw(&fixture, &method, &valid("re-encrypted")).await;
        fixture
            .store
            .check_ready(Some(&fixture.ring))
            .await
            .unwrap();
        encrypt_raw(&fixture, &method, &plaintext).await;
        assert!(
            matches!(
                fixture.store.check_ready(Some(&fixture.ring)).await,
                Err(ManagedStoreError::CredentialDecryptFailed)
            ),
            "{case}"
        );
    }
    let fixture = fixture(true).await;
    let method = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -10,
                issued(&fixture.ring, "refresh"),
            )
            .await,
    )
    .login_method
    .login_method_id;
    sql(
        &fixture.store,
        &format!(
            "UPDATE oidc_membership_renewals SET ciphertext=decode('00112233445566778899aabbccddeeff00','hex') WHERE login_method_id='{method}'"
        ),
    ).await;
    assert!(matches!(
        fixture.store.check_ready(Some(&fixture.ring)).await,
        Err(ManagedStoreError::CredentialDecryptFailed)
    ));
    sql(&fixture.store, "DELETE FROM oidc_provider_state").await;
    assert!(matches!(
        fixture.store.check_ready(Some(&fixture.ring)).await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
}

/// The sign-in inputs refuse malformed reference values and tokens.
#[test]
fn renewal_sign_in_inputs_are_validated() {
    let digest = microsoft_oidc_nonce_sha256("flow-nonce");
    for (case, subject, audience, azp, nonce_sha256) in [
        ("empty-subject", "", json!(CLIENT), None, digest.clone()),
        (
            "long-subject",
            &*"s".repeat(1025),
            json!(CLIENT),
            None,
            digest.clone(),
        ),
        ("empty-audience", "subject", json!(""), None, digest.clone()),
        (
            "empty-audience-array",
            "subject",
            json!([]),
            None,
            digest.clone(),
        ),
        (
            "numeric-audience",
            "subject",
            json!(7),
            None,
            digest.clone(),
        ),
        (
            "empty-azp",
            "subject",
            json!(CLIENT),
            Some(String::new()),
            digest.clone(),
        ),
        (
            "raw-nonce",
            "subject",
            json!(CLIENT),
            None,
            "flow-nonce".to_string(),
        ),
    ] {
        assert!(
            OidcRenewalReference::new(subject.into(), audience, azp, nonce_sha256, None).is_err(),
            "{case}"
        );
    }
    for token in [String::new(), "r".repeat(16 * 1024 + 1)] {
        assert!(OidcMembershipRenewalSignIn::issued(ring(), token, reference()).is_err());
    }
    assert!(
        OidcMembershipRenewalSignIn::issued(ring(), "r".repeat(16 * 1024), reference()).is_ok()
    );
}

// Renewal attempts and their outcome writes (design §8.4, §8.7, §8.8). The
// fixture's provider TTL is one hour, so its renewal window is 15 minutes.

fn at(fixture: &Fixture, offset: i64) -> String {
    normalized_timestamp(DateTime::<Utc>::from_timestamp(fixture.now + offset, 0).unwrap())
}

impl Fixture {
    async fn attempt(&self, method: &str, offset: i64) -> OidcMembershipRenewalAttempt {
        self.attempt_at_generation(method, offset, self.generation)
            .await
    }

    async fn attempt_at_generation(
        &self,
        method: &str,
        offset: i64,
        config_generation: u64,
    ) -> OidcMembershipRenewalAttempt {
        self.store
            .start_oidc_membership_renewal(
                &self.ring,
                &OidcMembershipRenewalAttemptRequest {
                    login_method_id: method.into(),
                    config_generation,
                },
                || DateTime::<Utc>::from_timestamp(self.now + offset, 0).unwrap(),
            )
            .await
            .unwrap()
    }

    async fn start(&self, method: &str, offset: i64) -> OidcMembershipRenewalStart {
        match self.attempt(method, offset).await {
            OidcMembershipRenewalAttempt::Started(start) => *start,
            OidcMembershipRenewalAttempt::Skipped(reason) => panic!("attempt skipped: {reason:?}"),
        }
    }

    async fn commit(
        &self,
        fence: &OidcMembershipRenewalFence,
        offset: i64,
        result: OidcMembershipRenewalResult,
        rotation: Option<&str>,
    ) -> OidcMembershipRenewalCommit {
        self.store
            .commit_oidc_membership_renewal(OidcMembershipRenewalCommitRequest {
                fence: fence.clone(),
                now: at(self, offset),
                result,
                rotation: rotation.map(|token| {
                    OidcMembershipRenewalRotation::new(self.ring.clone(), token.into(), reference())
                        .unwrap()
                }),
            })
            .await
            .unwrap()
    }

    async fn groups_at(&self, principal: &str, offset: i64) -> Vec<String> {
        self.store
            .effective_membership_at(principal, &at(self, offset))
            .await
            .unwrap()
            .groups
    }
}

#[tokio::test]
async fn overage_sign_in_keeps_its_new_token_and_fences_an_in_flight_renewal() {
    let fixture = fixture(true).await;
    let first = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -10,
                issued(&fixture.ring, "first"),
            )
            .await,
    );
    let method = first.login_method.login_method_id;
    let attempt = fixture.start(&method, 3600).await;
    let result = succeeded(
        fixture
            .sign_in_at(2, USER, "alice", None, -5, issued(&fixture.ring, "second"))
            .await,
    );
    assert_eq!(
        result.membership_evidence,
        OidcMembershipEvidence::GroupsNotReceived
    );
    assert!(matches!(
        fixture
            .commit(
                &attempt.fence,
                3601,
                renewed(fixture.now + 3600, &[GROUP_A]),
                Some("rotated")
            )
            .await,
        OidcMembershipRenewalCommit::Superseded
    ));
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "second"
    );
    assert_eq!(
        fixture.renewal(&method).await.unwrap().observation_iat,
        fixture.now - 5
    );
    assert!(fixture.groups("alice").await.is_empty());
}

#[tokio::test]
async fn an_older_or_equal_overage_sign_in_keeps_newer_groups_and_renewal() {
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -10).await;
    let original = fixture.material(&method).await.unwrap();
    for (flow, issued_at) in [(2, -20), (3, -10)] {
        let result = succeeded(
            fixture
                .sign_in_at(
                    flow,
                    USER,
                    "alice",
                    None,
                    issued_at,
                    not_issued(&fixture.ring),
                )
                .await,
        );
        assert_eq!(
            result.membership_evidence,
            OidcMembershipEvidence::KeptNewer
        );
        assert_eq!(fixture.groups("alice").await, ["team-a"]);
        assert_eq!(
            fixture.renewal(&method).await.unwrap().observation_iat,
            fixture.now - 10
        );
        let retained = fixture.material(&method).await.unwrap();
        assert_eq!(retained.refresh_token(), original.refresh_token());
        assert_eq!(retained.reference(), original.reference());
    }
}

#[tokio::test]
async fn overage_without_a_successor_preserves_only_a_usable_token_and_its_reference() {
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -100).await;
    let initial = fixture.material(&method).await.unwrap();
    succeeded(
        fixture
            .sign_in_at(2, USER, "alice", None, -30, not_issued(&fixture.ring))
            .await,
    );
    let retained = fixture.material(&method).await.unwrap();
    assert_ne!(retained.token_version(), initial.token_version());
    assert_eq!(retained.refresh_token(), initial.refresh_token());
    assert_eq!(retained.reference(), initial.reference());
    assert!(fixture.groups("alice").await.is_empty());
    let start = fixture.start(&method, 0).await;
    let fresh = committed(
        fixture
            .commit(&start.fence, 0, renewed(fixture.now, &[GROUP_B]), None)
            .await,
    );
    assert_eq!(fresh.membership.groups, ["team-b"]);

    let bob = succeeded(
        fixture
            .sign_in_at(3, OTHER_USER, "bob", Some(&[GROUP_A]), -10, None)
            .await,
    );
    let other = bob.login_method.login_method_id;
    succeeded(
        fixture
            .sign_in_at(4, OTHER_USER, "bob", None, -5, not_issued(&fixture.ring))
            .await,
    );
    assert!(fixture.material(&other).await.is_none());
    assert_eq!(
        fixture.renewal(&other).await.unwrap().ended_reason,
        Some(OidcMembershipRenewalEndedReason::NotIssued)
    );
}

#[tokio::test]
async fn only_a_new_confirmed_overage_clears_grants_and_a_new_complete_list_restores_them() {
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -2800).await;
    let overage = |iat| OidcMembershipRenewalResult::Failed {
        code: OidcMembershipRenewalFailureCode::GroupsIncomplete,
        observed_issued_at: Some(fixture.now + iat),
        next_attempt_after: at(&fixture, 60),
        overage: true,
    };
    let start = fixture.start(&method, 0).await;
    let kept = committed(fixture.commit(&start.fence, 0, overage(-2800), None).await);
    assert_eq!(kept.evidence, Some(OidcMembershipEvidence::KeptNewer));
    assert_eq!(kept.membership.groups, ["team-a"]);
    let start = fixture.start(&method, 60).await;
    let cleared = committed(fixture.commit(&start.fence, 60, overage(60), None).await);
    assert_eq!(
        cleared.evidence,
        Some(OidcMembershipEvidence::GroupsNotReceived)
    );
    assert!(cleared.membership_changed);
    assert_eq!(cleared.valid_until, None);
    assert!(cleared.membership.groups.is_empty());
    let start = fixture.start(&method, 120).await;
    let kept = committed(
        fixture
            .commit(
                &start.fence,
                120,
                renewed(fixture.now + 60, &[GROUP_A]),
                None,
            )
            .await,
    );
    assert_eq!(kept.evidence, Some(OidcMembershipEvidence::KeptNewer));
    assert!(kept.membership.groups.is_empty());
    let start = fixture.start(&method, 180).await;
    let fresh = committed(
        fixture
            .commit(&start.fence, 180, renewed(fixture.now + 180, &[]), None)
            .await,
    );
    assert_eq!(fresh.evidence, Some(OidcMembershipEvidence::Replaced));
    assert!(fresh.membership.groups.is_empty());
    assert_eq!(fresh.valid_until, Some(at(&fixture, 3780)));
    assert_eq!(
        fixture
            .store
            .microsoft_membership("alice")
            .await
            .unwrap()
            .unwrap()
            .groups_received,
        Some(true)
    );
}

fn committed(commit: OidcMembershipRenewalCommit) -> OidcMembershipRenewalCommitted {
    match commit {
        OidcMembershipRenewalCommit::Committed(committed) => *committed,
        OidcMembershipRenewalCommit::Superseded => panic!("superseded"),
    }
}

fn renewed(issued_at: i64, groups: &[&str]) -> OidcMembershipRenewalResult {
    OidcMembershipRenewalResult::Renewed {
        issued_at,
        external_group_ids: groups.iter().map(|group| group.to_string()).collect(),
    }
}

fn failed(
    code: OidcMembershipRenewalFailureCode,
    observed_issued_at: Option<i64>,
    next: String,
) -> OidcMembershipRenewalResult {
    OidcMembershipRenewalResult::Failed {
        code,
        observed_issued_at,
        overage: false,
        next_attempt_after: next,
    }
}

/// Signs `alice` in with renewal at `iat_offset`; her evidence lasts until
/// `iat_offset + 3600`.
async fn renewable_alice(fixture: &Fixture, iat_offset: i64) -> String {
    succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                iat_offset,
                issued(&fixture.ring, "refresh-1"),
            )
            .await,
    )
    .login_method
    .login_method_id
}

#[tokio::test]
async fn sign_in_without_an_offline_scope_keeps_the_credential_and_fences_older_renewal() {
    let f = fixture(true).await;
    let method = renewable_alice(&f, -2800).await;
    let previous = f.material(&method).await.unwrap();
    let start = f.start(&method, 0).await;
    // A login started in Graph mode can complete in token mode.
    succeeded(f.sign_in(USER, "alice", &[GROUP_B], -10, None).await);
    assert!(matches!(
        f.commit(&start.fence, 1, renewed(f.now, &[GROUP_A]), Some("late"))
            .await,
        OidcMembershipRenewalCommit::Superseded
    ));
    assert_eq!(f.groups("alice").await, ["team-b"]);
    assert_eq!(
        f.material(&method).await.unwrap().token_version(),
        previous.token_version()
    );
}

#[tokio::test]
async fn never_only_removes_expiry_for_new_complete_token_evidence() {
    let mut f = fixture(true).await;
    let login = succeeded(
        f.sign_in(USER, "alice", &[GROUP_A], -1200, issued(&f.ring, "refresh"))
            .await,
    );
    let method = login.login_method.login_method_id;
    let status =
        async |store: &ManagedStore| store.microsoft_membership("alice").await.unwrap().unwrap();
    let old_deadline = at(&f, 2400);
    assert_eq!(
        status(&f.store).await.valid_until,
        Some(old_deadline.clone())
    );

    f.generation = reconcile(&f.store, true, false, CLIENT, "never", None)
        .await
        .config_generation;
    assert!(f.renewal(&method).await.is_none());
    assert_eq!(status(&f.store).await.valid_until, Some(old_deadline));
    assert_eq!(f.groups_at("alice", 2399).await, ["team-a"]);
    assert!(f.groups_at("alice", 2400).await.is_empty());
    // Shorter finite settings can make even live evidence immediately
    // stale. A restart and disabling expiry cannot restore it.
    reconcile(&f.store, true, false, CLIENT, "short", 900).await;
    f.generation = reconcile(&f.store, true, false, CLIENT, "never", None)
        .await
        .config_generation;
    f.store = f.store.fixture().store();
    assert_eq!(status(&f.store).await.valid_until, Some(at(&f, -300)));
    assert!(f.groups("alice").await.is_empty());
    assert!(
        f.store
            .resolve_browser_session(&hasher(), &login.session.token)
            .await
            .is_ok()
    );

    succeeded(f.sign_in(USER, "alice", &[GROUP_B], -60, None).await);
    f.store = f.store.fixture().store();
    assert_eq!(status(&f.store).await.valid_until, None);
    assert_eq!(status(&f.store).await.groups_received, Some(true));
    assert_eq!(f.groups_at("alice", 10_000_000).await, ["team-b"]);
    let details = f
        .store
        .effective_membership_at("alice", &at(&f, 10_000_000))
        .await
        .unwrap()
        .details;
    assert_eq!(details[0].microsoft[0].valid_until, None);

    succeeded(f.sign_in_at(3, USER, "alice", None, -30, None).await);
    assert!(f.groups("alice").await.is_empty());
    assert_eq!(status(&f.store).await.groups_received, Some(false));
    succeeded(f.sign_in_at(4, USER, "alice", Some(&[]), -20, None).await);
    assert!(f.groups("alice").await.is_empty());
    assert_eq!(status(&f.store).await.groups_received, Some(true));

    succeeded(
        f.sign_in_at(5, USER, "alice", Some(&[GROUP_A]), -10, None)
            .await,
    );
    reconcile(&f.store, true, true, CLIENT, "short", 900).await;
    reconcile(&f.store, true, true, CLIENT, "long", 86_400).await;
    assert_eq!(status(&f.store).await.valid_until, Some(at(&f, 890)));
    assert_eq!(f.groups_at("alice", 889).await, ["team-a"]);
    assert!(f.groups_at("alice", 890).await.is_empty());
    assert!(f.renewal(&method).await.is_none());
}

#[tokio::test]
async fn never_keeps_transfers_bounded_in_both_directions() {
    let mut f = fixture(false).await;
    f.generation = reconcile(&f.store, true, false, CLIENT, "never", None)
        .await
        .config_generation;
    succeeded(f.sign_in(USER, "alice", &[GROUP_A], -60, None).await);
    let on = f.store.clone().with_microsoft_directory(true);
    on.apply_directory_switch().await.unwrap();
    let pending = on.microsoft_membership("alice").await.unwrap().unwrap();
    assert_eq!(pending.groups_received, None);
    let deadline = pending.valid_until.unwrap();
    assert_eq!(on.principal("alice").await.unwrap().groups, ["team-a"]);
    assert!(
        on.effective_membership_at("alice", &deadline)
            .await
            .unwrap()
            .groups
            .is_empty()
    );
    assert!(
        on.effective_membership_at("alice", &at(&f, 32_400))
            .await
            .unwrap()
            .groups
            .is_empty()
    );
    f.store.apply_directory_switch().await.unwrap();
    assert_eq!(
        f.store
            .microsoft_membership("alice")
            .await
            .unwrap()
            .unwrap()
            .valid_until,
        Some(deadline)
    );

    // A prior 24-hour policy must not give a confirmed directory read
    // more than eight hours when the switch-off policy is never.
    f.generation = reconcile(&f.store, true, false, CLIENT, "long", 86_400)
        .await
        .config_generation;
    on.apply_directory_switch().await.unwrap();
    let mapping = on
        .directory_mappings(Some("team-a"), true)
        .await
        .unwrap()
        .remove(0);
    on.apply_mapping_results(
        f.generation,
        &[MappingRead {
            binding_id: mapping.binding_id,
            sequence: 100,
            started: at(&f, 60),
            result: Ok((
                "Team A".into(),
                vec![serde_json::from_value(json!({"id":USER, "accountEnabled":true})).unwrap()],
            )),
        }],
        &Default::default(),
        &at(&f, 61),
    )
    .await
    .unwrap();
    assert_eq!(
        on.microsoft_membership("alice")
            .await
            .unwrap()
            .unwrap()
            .valid_until,
        None
    );
    let confirmed = on
        .effective_membership_at("alice", &at(&f, 100_000))
        .await
        .unwrap();
    assert_eq!(confirmed.groups, ["team-a"]);
    assert_eq!(confirmed.details[0].microsoft[0].valid_until, None);
    reconcile(&f.store, true, false, CLIENT, "never", None).await;
    f.store.apply_directory_switch().await.unwrap();
    f.store = f.store.fixture().store();
    f.store.apply_directory_switch().await.unwrap();
    let transferred = f
        .store
        .microsoft_membership("alice")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(transferred.groups_received, None);
    assert_eq!(transferred.valid_until, Some(at(&f, 28_860)));
    assert_eq!(f.groups_at("alice", 28_859).await, ["team-a"]);
    assert!(f.groups_at("alice", 28_860).await.is_empty());
    reconcile(&f.store, true, false, CLIENT, "long", 86_400).await;
    assert!(f.groups_at("alice", 28_860).await.is_empty());
}

#[tokio::test]
async fn renewal_uses_the_configured_last_quarter_across_multiple_periods() {
    for ttl in [900, 28_800, 86_400] {
        let mut f = fixture(true).await;
        f.generation = reconcile(&f.store, true, true, CLIENT, "finite", ttl)
            .await
            .config_generation;
        let method = renewable_alice(&f, 0).await;
        let period = ttl as i64;
        for n in 1..=3 {
            let due = n * (period * 3 / 4);
            assert!(matches!(
                f.attempt(&method, due - 1).await,
                OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::EvidenceCurrent)
            ));
            let attempt = f.start(&method, due).await;
            let updated = committed(
                f.commit(&attempt.fence, due, renewed(f.now + due, &[GROUP_A]), None)
                    .await,
            );
            assert_eq!(updated.valid_until, Some(at(&f, due + period)));
        }
    }
}

/// A successful list must confirm an existing grant even without a delta.
/// A failed list in the same pass must not share that confirmation.
#[tokio::test]
async fn directory_transfer_honors_each_binding_deadline_and_fresh_confirmation() {
    use crate::microsoft_oidc::directory::DirectoryError;
    let mut f = fixture(true).await;
    f.generation = reconcile(&f.store, true, true, CLIENT, "long", 86_400)
        .await
        .config_generation;
    let login = succeeded(
        f.sign_in(
            USER,
            "alice",
            &[GROUP_A, GROUP_B],
            -60,
            issued(&f.ring, "refresh"),
        )
        .await,
    );
    let method = login.login_method.login_method_id;
    let on = f.store.clone().with_microsoft_directory(true);
    on.apply_directory_switch().await.unwrap();
    let groups = async |store: &ManagedStore, offset| {
        store
            .effective_membership_at("alice", &at(&f, offset))
            .await
            .unwrap()
            .policy_groups
    };
    let keys = async || {
        let tx = on.begin(Class::Read).await.unwrap();
        let rows = tx
            .fetch(
                &key_groups_sql(true),
                bind![at(&f, 300), true, "alice"],
                |row| row.get::<String>(0),
            )
            .await
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        tx.commit().await.unwrap();
        rows
    };
    assert_eq!(groups(&on, 300).await, ["team-a", "team-b"]);
    assert!(keys().await.is_empty());
    assert!(groups(&on, 32_400).await.is_empty()); // Capped at eight hours, not the 24-hour token TTL.
    let refresh = async |offset| {
        let reads = on
            .directory_mappings(None, true)
            .await
            .unwrap()
            .into_iter()
            .map(|m| MappingRead {
                binding_id: m.binding_id,
                sequence: offset,
                started: at(&f, offset),
                result: if m.external_group_id == GROUP_A {
                    Ok((
                        "Team A".into(),
                        vec![
                            serde_json::from_value(json!({"id":USER, "accountEnabled":true}))
                                .unwrap(),
                        ],
                    ))
                } else {
                    Err(DirectoryError::Unavailable)
                },
            })
            .collect::<Vec<_>>();
        let deltas = on
            .apply_mapping_results(
                f.generation,
                &reads,
                &Default::default(),
                &at(&f, offset + 1),
            )
            .await
            .unwrap();
        assert!(deltas.iter().all(|(_, delta)| delta.is_none()));
    };
    refresh(60).await;
    refresh(120).await;
    assert_eq!(keys().await, ["team-a"]);
    assert_eq!(groups(&on, 200_000).await, ["team-a"]);
    f.store.apply_directory_switch().await.unwrap();
    assert!(keys().await.is_empty());
    assert_eq!(groups(&f.store, 86_519).await, ["team-a"]);
    assert!(groups(&f.store, 86_520).await.is_empty());
    assert_eq!(
        f.store.oidc_membership_valid_until(&method).await.unwrap(),
        None
    );
    assert!(f.material(&method).await.is_some());
    on.apply_directory_switch().await.unwrap();
    assert!(keys().await.is_empty());
    f.store.apply_directory_switch().await.unwrap();
    let restarted = f.store.fixture().store();
    restarted.apply_directory_switch().await.unwrap();
    assert_eq!(groups(&restarted, 300).await, ["team-a", "team-b"]);
    assert!(groups(&restarted, 32_400).await.is_empty());
    let attempt = f.start(&method, 300).await;
    let fresh = committed(
        f.commit(&attempt.fence, 301, renewed(f.now + 300, &[GROUP_B]), None)
            .await,
    );
    assert_eq!(fresh.membership.groups, ["team-b"]);
    assert_eq!(groups(&restarted, 32_400).await, ["team-b"]);
}

#[tokio::test]
async fn directory_switch_off_cannot_revive_old_graph_evidence() {
    let f = fixture(false).await;
    succeeded(f.sign_in(USER, "alice", &[GROUP_A], -10, None).await);
    let on = f.store.clone().with_microsoft_directory(true);
    on.apply_directory_switch().await.unwrap();
    sql(&on, "UPDATE external_principal_groups SET directory_confirmed=1, transition_until=NULL,
        observed_at='2000-01-01T00:00:00Z', evidence_at='2000-01-01T00:00:00Z', valid_until='2000-01-01T01:00:00Z'").await;
    assert_eq!(on.principal("alice").await.unwrap().groups, ["team-a"]);
    f.store.apply_directory_switch().await.unwrap();
    assert!(f.groups("alice").await.is_empty());
    on.apply_directory_switch().await.unwrap();
    assert!(on.principal("alice").await.unwrap().groups.is_empty());
}

/// The hint is read with the membership on every store identity path, and
/// only while renewal applies: an enabled user, an active Microsoft method
/// with a non-ended row, and an enabled provider.
#[tokio::test]
async fn renewal_hint_is_read_with_identity_only_when_renewal_applies() {
    let fixture = fixture(true).await;
    let first = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -10,
                issued(&fixture.ring, "refresh-1"),
            )
            .await,
    );
    let method = first.login_method.login_method_id.clone();
    let row = fixture.renewal(&method).await.unwrap();
    let session = fixture
        .store
        .resolve_browser_session(&hasher(), &first.session.token)
        .await
        .unwrap();
    let hint = session.membership_renewal.clone().unwrap();
    assert_eq!(hint.login_method_id, method);
    assert_eq!(hint.state, OidcMembershipRenewalState::Active);
    assert_eq!(hint.token_version, row.token_version);
    assert_eq!(hint.next_attempt_after, None);
    let valid_until = raw_valid_until(&fixture.store, &method).await;
    assert_eq!(hint.valid_until.as_deref(), Some(valid_until.as_str()));
    let token = fixture
        .store
        .resolve_broker_token(&hasher(), &first.session.token)
        .await
        .unwrap();
    assert_eq!(token.membership_renewal, Some(hint.clone()));

    // Retrying and blocked rows still renew, and report their backoff.
    for state in ["retrying", "blocked"] {
        sql(
            &fixture.store,
            &format!(
                "UPDATE oidc_membership_renewals SET state='{state}',
                   last_failure_code='unavailable', last_failure_at='2026-10-20T00:00:00Z',
                   next_attempt_after='2026-10-20T01:00:00Z'
                 WHERE login_method_id='{method}'"
            ),
        )
        .await;
        let hint = fixture
            .store
            .resolve_broker_token(&hasher(), &first.session.token)
            .await
            .unwrap()
            .membership_renewal
            .unwrap();
        assert_eq!(hint.state.as_str(), state);
        assert_eq!(
            hint.next_attempt_after.as_deref(),
            Some("2026-10-20T01:00:00Z")
        );
    }
    // A disabled provider, an inactive method and an ended row do not.
    let resolve = async || {
        fixture
            .store
            .resolve_broker_token(&hasher(), &first.session.token)
            .await
            .unwrap()
            .membership_renewal
    };
    sql(&fixture.store, "UPDATE oidc_provider_state SET enabled = 0").await;
    assert_eq!(resolve().await, None);
    sql(&fixture.store, "UPDATE oidc_provider_state SET enabled = 1").await;
    assert!(resolve().await.is_some());
    sql(
        &fixture.store,
        &format!(
            "UPDATE oidc_membership_renewals SET state='ended', ended_reason='sign_in_required',
               payload_version=NULL, key_id=NULL, nonce=NULL, ciphertext=NULL,
               last_failure_code=NULL, last_failure_at=NULL, next_attempt_after=NULL
             WHERE login_method_id='{method}'"
        ),
    )
    .await;
    assert_eq!(resolve().await, None);
    // No row, as without renewal: no hint.
    let other = succeeded(
        fixture
            .sign_in(OTHER_USER, "bob", &[GROUP_A], -10, None)
            .await,
    );
    assert_eq!(
        fixture
            .store
            .resolve_broker_token(&hasher(), &other.session.token)
            .await
            .unwrap()
            .membership_renewal,
        None
    );
}

#[tokio::test]
async fn renewal_errors_and_skips_finish_the_guarded_connection() {
    let f = fixture(true).await;
    let method = renewable_alice(&f, -2800).await;
    let backend = async || {
        let tx = f.store.begin(Class::Exclusive).await.unwrap();
        let id = tx
            .fetch_one("SELECT pg_backend_pid()", bind![], |r| r.get::<i32>(0))
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        id
    };
    let original = backend().await;
    let start = f
        .store
        .start_oidc_membership_renewal(
            &next_only_ring(),
            &OidcMembershipRenewalAttemptRequest {
                login_method_id: method.clone(),
                config_generation: f.generation,
            },
            || DateTime::<Utc>::from_timestamp(f.now, 0).unwrap(),
        )
        .await;
    assert!(matches!(
        start,
        Err(ManagedStoreError::EncryptionKeyMissing(_))
    ));
    assert_eq!(backend().await, original);
    let start = f.start(&method, 0).await;
    assert!(matches!(
        f.attempt(&method, 1).await,
        OidcMembershipRenewalAttempt::Skipped(_)
    ));
    assert_eq!(backend().await, original);
    let invalid = f
        .store
        .commit_oidc_membership_renewal(OidcMembershipRenewalCommitRequest {
            fence: start.fence.clone(),
            now: at(&f, 1),
            result: renewed(i64::MIN, &[GROUP_A]),
            rotation: None,
        })
        .await;
    assert!(matches!(invalid, Err(ManagedStoreError::InputInvalid(_))));
    assert_eq!(backend().await, original);
    committed(
        f.commit(&start.fence, 1, renewed(f.now, &[GROUP_B]), None)
            .await,
    );
    assert!(matches!(
        f.commit(&start.fence, 2, renewed(f.now, &[GROUP_B]), None)
            .await,
        OidcMembershipRenewalCommit::Superseded
    ));
    assert_eq!(backend().await, original);
}

/// An attempt starts only inside the renewal window, at the provider's
/// generation, for an eligible non-ended row whose backoff passed and whose
/// previous attempt started at least 60 s ago. The start is durable and
/// decrypts the payload; a skip writes nothing.
#[tokio::test]
async fn attempt_start_rechecks_eligibility_and_records_the_interval() {
    let fixture = fixture(true).await;
    // Evidence until +3600-2800 = +800, inside the 900 s window now.
    let method = renewable_alice(&fixture, -2800).await;
    let before = fixture.renewal(&method).await.unwrap();
    // Outside the window (at -200 the evidence has 1000 s left): nothing.
    assert!(matches!(
        fixture.attempt(&method, -200).await,
        OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::EvidenceCurrent)
    ));
    fixture
        .store
        .clone()
        .with_microsoft_directory(true)
        .apply_directory_switch()
        .await
        .unwrap();
    assert!(matches!(
        fixture.attempt(&method, 0).await,
        OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::ProviderChanged)
    ));
    assert_eq!(fixture.renewal(&method).await.unwrap(), before);
    fixture.store.apply_directory_switch().await.unwrap();
    // Carried grants keep their own deadline. A new token observation
    // is due after switch-off, even when the previous list was current.
    assert_eq!(
        fixture
            .store
            .oidc_membership_valid_until(&method)
            .await
            .unwrap(),
        None
    );
    assert_eq!(fixture.groups("alice").await, ["team-a"]);
    assert!(matches!(
        fixture
            .attempt_at_generation(&method, 0, fixture.generation + 1)
            .await,
        OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::ProviderChanged)
    ));
    assert_eq!(fixture.renewal(&method).await.unwrap(), before);

    let start = fixture.start(&method, 0).await;
    assert_eq!(start.fence.login_method_id, method);
    assert_eq!(start.fence.principal_id, "alice");
    assert_eq!(start.fence.external_subject, subject(USER));
    assert_eq!(start.fence.config_generation, fixture.generation);
    assert_eq!(start.fence.tenant_id, TENANT);
    assert_eq!(start.fence.client_id, CLIENT);
    assert_eq!(start.fence.token_version, before.token_version);
    assert_eq!(start.failure_count, 0);
    assert_eq!(start.material.refresh_token(), "refresh-1");
    assert_eq!(start.material.reference(), &reference());
    let started = fixture.renewal(&method).await.unwrap();
    assert_eq!(started.last_attempt_at, Some(at(&fixture, 0)));
    assert_eq!(started.token_version, before.token_version);
    assert!(!format!("{start:?}").contains("refresh-1"));

    // The durable interval: 59 s later no attempt starts; 60 s later one does.
    assert!(matches!(
        fixture.attempt(&method, 59).await,
        OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::AttemptInterval)
    ));
    let _ = fixture.start(&method, 60).await;
    // A backoff in the future, an ended row and an inactive method skip.
    sql(
        &fixture.store,
        &format!(
            "UPDATE oidc_membership_renewals SET state='retrying',
               last_failure_code='unavailable', last_failure_at='{now}',
               next_attempt_after='{next}'
             WHERE login_method_id='{method}'",
            now = at(&fixture, 60),
            next = at(&fixture, 300),
        ),
    )
    .await;
    assert!(matches!(
        fixture.attempt(&method, 200).await,
        OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::NotDue)
    ));
    let retried = fixture.start(&method, 300).await;
    assert_eq!(retried.fence.token_version, before.token_version);
    sql(
        &fixture.store,
        &format!(
            "UPDATE principal_login_methods SET status='disabled' WHERE login_method_id='{method}'"
        ),
    )
    .await;
    assert!(matches!(
        fixture.attempt(&method, 400).await,
        OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::NotRenewable)
    ));
    sql(
        &fixture.store,
        &format!(
            "UPDATE principal_login_methods SET status='active' WHERE login_method_id='{method}';
             UPDATE oidc_membership_renewals SET state='ended', ended_reason='sign_in_required',
               payload_version=NULL, key_id=NULL, nonce=NULL, ciphertext=NULL,
               last_failure_code=NULL, last_failure_at=NULL, next_attempt_after=NULL
             WHERE login_method_id='{method}'"
        ),
    )
    .await;
    assert!(matches!(
        fixture.attempt(&method, 500).await,
        OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::NotRenewable)
    ));
    // Absent evidence counts as expired.
    let bob = succeeded(
        fixture
            .sign_in(
                OTHER_USER,
                "bob",
                &[GROUP_A],
                -10,
                issued(&fixture.ring, "refresh-bob"),
            )
            .await,
    )
    .login_method
    .login_method_id;
    sql(
        &fixture.store,
        &format!("DELETE FROM oidc_membership_refresh_state WHERE login_method_id='{bob}'"),
    )
    .await;
    let _ = fixture.start(&bob, 0).await;
}

/// A renewal with complete groups from a strictly newer token replaces the
/// evidence with the same matching as sign-in, rotates the returned token
/// under a new version and clears failures; one not newer keeps the stored
/// evidence but still succeeds.
#[tokio::test]
async fn renewal_invalidates_only_the_affected_principal() {
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -2800).await;
    succeeded(
        fixture
            .sign_in(OTHER_USER, "bob", &[GROUP_A], -10, None)
            .await,
    );
    let store = &fixture.store;
    let hasher = hasher();
    let issue = async |id: &str| {
        store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: id.into(),
                    name: "test".into(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly":false,"allowedExecutionContexts":["default"]}),
                    expires_at: None,
                    created_by: "test".into(),
                },
            )
            .await
            .unwrap()
            .token
    };
    let alice = issue("alice").await;
    let bob = issue("bob").await;
    let check = async |token: &str| {
        store
            .resolve_broker_token_for_request(&hasher, token)
            .await
            .unwrap()
    };
    store.refresh_request_snapshot().await.unwrap();
    let start = fixture.start(&method, 0).await;
    // An attempt records only its start. It cannot change either projection.
    let (before, admission) = check(&alice).await;
    assert!(admission.is_some());
    assert_eq!(before.policy_groups, ["team-a"]);
    assert!(check(&bob).await.1.is_some());
    committed(
        fixture
            .commit(
                &start.fence,
                1,
                renewed(fixture.now, &[GROUP_B]),
                Some("refresh-2"),
            )
            .await,
    );
    let (live, admission) = check(&alice).await;
    assert!(admission.is_none());
    assert_eq!(live.policy_groups, ["team-b"]);
    assert_ne!(before.membership_renewal, live.membership_renewal);
    assert!(check(&bob).await.1.is_some());

    store.refresh_request_snapshot().await.unwrap();
    let (current, admission) = check(&alice).await;
    assert!(admission.is_some());
    assert_eq!(current, live);
}

#[tokio::test]
async fn successful_renewals_replace_or_keep_evidence_and_rotate_the_token() {
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -2800).await;
    sql(
        &fixture.store,
        &format!(
            "UPDATE oidc_membership_renewals SET state='retrying', failure_count=2,
               last_failure_code='unavailable', last_failure_at='{now}', next_attempt_after='{now}'
             WHERE login_method_id='{method}'",
            now = at(&fixture, -1),
        ),
    )
    .await;
    let start = fixture.start(&method, 0).await;
    assert_eq!(start.failure_count, 2);
    assert_eq!(fixture.groups_at("alice", 0).await, ["team-a"]);
    let done = committed(
        fixture
            .commit(
                &start.fence,
                1,
                renewed(fixture.now, &[GROUP_B]),
                Some("refresh-2"),
            )
            .await,
    );
    assert_eq!(done.evidence, Some(OidcMembershipEvidence::Replaced));
    assert!(done.membership_changed);
    assert_eq!(done.membership.groups, ["team-b"]);
    assert_eq!(done.principal_id, "alice");
    // Evidence counts from min(iat, now) for the provider's TTL.
    assert_eq!(done.valid_until, Some(at(&fixture, 3600)));
    let row = fixture.renewal(&method).await.unwrap();
    assert_eq!(done.record, row);
    assert_eq!(row.state, OidcMembershipRenewalState::Active);
    assert_eq!(row.failure_count, 0);
    assert_eq!(row.last_failure_code, None);
    assert_eq!(row.next_attempt_after, None);
    assert_eq!(row.last_renewed_at, Some(at(&fixture, 1)));
    assert_eq!(row.recorded_at, at(&fixture, 1));
    assert_eq!(row.observation_iat, fixture.now);
    assert_ne!(row.token_version, start.fence.token_version);
    let material = fixture.material(&method).await.unwrap();
    assert_eq!(material.refresh_token(), "refresh-2");
    assert_eq!(material.reference(), &reference());
    assert_eq!(fixture.groups_at("alice", 3599).await, ["team-b"]);
    assert!(fixture.groups_at("alice", 3600).await.is_empty());

    // The same groups from a newer token: replaced, unchanged.
    let start = fixture.start(&method, 2900).await;
    let same = committed(
        fixture
            .commit(
                &start.fence,
                2900,
                renewed(fixture.now + 2900, &[GROUP_B]),
                None,
            )
            .await,
    );
    assert_eq!(same.evidence, Some(OidcMembershipEvidence::Replaced));
    assert!(!same.membership_changed);
    assert_eq!(same.valid_until, Some(at(&fixture, 6500)));
    // Without a returned token the stored one stays at its version.
    assert_eq!(same.record.token_version, start.fence.token_version);
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-2"
    );

    // A token not newer than the watermark (equal `iat`) keeps the evidence.
    let start = fixture.start(&method, 5800).await;
    let kept = committed(
        fixture
            .commit(
                &start.fence,
                5800,
                renewed(fixture.now + 2900, &[GROUP_A]),
                Some("refresh-3"),
            )
            .await,
    );
    assert_eq!(kept.evidence, Some(OidcMembershipEvidence::KeptNewer));
    assert!(!kept.membership_changed);
    assert_eq!(kept.membership.groups, ["team-b"]);
    assert_eq!(kept.valid_until, Some(at(&fixture, 6500)));
    assert_eq!(kept.record.last_renewed_at, Some(at(&fixture, 5800)));
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-3"
    );

    // Microsoft's clock ahead: evidence counts from now, the watermark keeps
    // the raw `iat`.
    let start = fixture.start(&method, 5900).await;
    let ahead = committed(
        fixture
            .commit(
                &start.fence,
                5900,
                renewed(fixture.now + 5960, &[GROUP_A]),
                None,
            )
            .await,
    );
    assert_eq!(ahead.evidence, Some(OidcMembershipEvidence::Replaced));
    assert_eq!(ahead.valid_until, Some(at(&fixture, 9500)));
    assert_eq!(ahead.record.observation_iat, fixture.now + 5960);
}

/// Renewal never creates an account, so it never enrolls one: a group that
/// adds new Microsoft users gains no member when an existing account renews.
#[tokio::test]
async fn renewal_never_runs_group_auto_enrollment() {
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -2800).await;
    fixture
        .store
        .create_group(
            GroupWriteRequest {
                agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                group_id: "defaults".into(),
                display_name: None,
                description: None,
                auto_enroll_new_microsoft_users: true,
                created_by: "admin".into(),
            },
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    let start = fixture.start(&method, 0).await;
    let done = committed(
        fixture
            .commit(
                &start.fence,
                1,
                renewed(fixture.now, &[GROUP_A, GROUP_B]),
                Some("refresh-2"),
            )
            .await,
    );
    assert_eq!(done.evidence, Some(OidcMembershipEvidence::Replaced));
    assert_eq!(done.membership.groups, ["team-a", "team-b"]);
    assert!(
        fixture
            .store
            .group_members("defaults")
            .await
            .unwrap()
            .is_empty()
    );
}

/// Failures leave the evidence to expire: throttled and unavailable retry,
/// the rest block; incomplete groups and a stale `iat` raise the watermark,
/// and only incomplete groups store a returned token; endings delete it.
#[tokio::test]
async fn failed_renewals_retry_block_or_end_without_extending_evidence() {
    use OidcMembershipRenewalFailureCode as Code;
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -2800).await;
    let evidence = async |fixture: &Fixture| raw_valid_until(&fixture.store, &method).await;
    let initial_evidence = evidence(&fixture).await;
    let mut offset = 0;
    let mut failures = 0;
    for (code, observed, rotation, state) in [
        (Code::Unavailable, None, None, "retrying"),
        (Code::Throttled, None, None, "retrying"),
        (Code::ClientRejected, None, None, "blocked"),
        (Code::RequestRejected, None, None, "blocked"),
        (Code::InvalidResponse, None, None, "blocked"),
        (Code::InvalidResponse, Some(-2000), None, "blocked"),
        (
            Code::GroupsIncomplete,
            Some(-1000),
            Some("refresh-incomplete"),
            "blocked",
        ),
    ] {
        let before = fixture.renewal(&method).await.unwrap();
        let start = fixture.start(&method, offset).await;
        let next = at(&fixture, offset + 30);
        let done = committed(
            fixture
                .commit(
                    &start.fence,
                    offset,
                    failed(
                        code,
                        observed.map(|delta| fixture.now + delta),
                        next.clone(),
                    ),
                    rotation,
                )
                .await,
        );
        failures += 1;
        let row = fixture.renewal(&method).await.unwrap();
        assert_eq!(done.record, row, "{code:?}");
        assert_eq!(done.evidence, None);
        assert_eq!(row.state.as_str(), state, "{code:?}");
        assert_eq!(row.last_failure_code, Some(code), "{code:?}");
        assert_eq!(row.last_failure_at, Some(at(&fixture, offset)));
        assert_eq!(row.next_attempt_after, Some(next));
        assert_eq!(row.failure_count, failures);
        assert_eq!(
            row.observation_iat,
            observed
                .map(|delta| fixture.now + delta)
                .unwrap_or(before.observation_iat)
                .max(before.observation_iat),
            "{code:?}"
        );
        match rotation {
            Some(token) => {
                assert_ne!(row.token_version, before.token_version);
                assert_eq!(
                    fixture.material(&method).await.unwrap().refresh_token(),
                    token
                );
            }
            None => {
                assert_eq!(row.token_version, before.token_version, "{code:?}");
                assert_eq!(
                    fixture.material(&method).await.unwrap().refresh_token(),
                    "refresh-1",
                    "{code:?}"
                );
            }
        }
        assert_eq!(evidence(&fixture).await, initial_evidence, "{code:?}");
        offset += 60;
    }
    // Only a renewal or incomplete groups may store a returned token.
    let start = fixture.start(&method, offset).await;
    assert!(matches!(
        fixture
            .store
            .commit_oidc_membership_renewal(OidcMembershipRenewalCommitRequest {
                fence: start.fence.clone(),
                now: at(&fixture, offset),
                result: failed(Code::Unavailable, None, at(&fixture, offset + 30)),
                rotation: Some(
                    OidcMembershipRenewalRotation::new(
                        fixture.ring.clone(),
                        "refresh-x".into(),
                        reference()
                    )
                    .unwrap()
                ),
            })
            .await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    // Ending deletes the token; readiness and inventory accept the row.
    for reason in [
        OidcMembershipRenewalEndedReason::IdentityMismatch,
        OidcMembershipRenewalEndedReason::SignInRequired,
    ] {
        let method = renewable_alice(&fixture, -2800).await;
        let start = fixture.start(&method, offset + 600).await;
        let done = committed(
            fixture
                .commit(
                    &start.fence,
                    offset + 600,
                    OidcMembershipRenewalResult::Ended(reason),
                    None,
                )
                .await,
        );
        assert_eq!(done.record.state, OidcMembershipRenewalState::Ended);
        assert_eq!(done.record.ended_reason, Some(reason));
        assert_eq!(done.record.next_attempt_after, None);
        assert_eq!(done.record.last_failure_code, None);
        assert_eq!(done.record.recorded_at, at(&fixture, offset + 600));
        assert!(fixture.material(&method).await.is_none());
        fixture
            .store
            .check_ready(Some(&fixture.ring))
            .await
            .unwrap();
        assert!(matches!(
            fixture.attempt(&method, offset + 1200).await,
            OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::NotRenewable)
        ));
        offset += 1200;
    }
}

#[tokio::test]
async fn same_token_later_attempt_and_repeated_outcome_are_superseded() {
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -2800).await;
    let first = fixture.start(&method, 0).await;
    let current = fixture.start(&method, 60).await;
    assert_eq!(first.fence.token_version, current.fence.token_version);
    let before = fixture.renewal(&method).await.unwrap();
    assert!(matches!(
        fixture
            .commit(
                &first.fence,
                61,
                renewed(fixture.now + 61, &[GROUP_B]),
                Some("late-refresh")
            )
            .await,
        OidcMembershipRenewalCommit::Superseded
    ));
    assert_eq!(fixture.renewal(&method).await.unwrap(), before);
    assert_eq!(fixture.groups_at("alice", 61).await, ["team-a"]);
    let failure = failed(
        OidcMembershipRenewalFailureCode::Unavailable,
        None,
        at(&fixture, 120),
    );
    let done = committed(
        fixture
            .commit(&current.fence, 62, failure.clone(), None)
            .await,
    );
    assert_eq!(done.record.failure_count, 1);
    assert!(matches!(
        fixture.commit(&current.fence, 63, failure, None).await,
        OidcMembershipRenewalCommit::Superseded
    ));
    assert_eq!(fixture.renewal(&method).await.unwrap(), done.record);
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-1"
    );
}

/// Every outcome write runs under the full fence: a provider at another
/// generation, tenant or client, a disabled or relinked method, a disabled
/// principal and a token version replaced by a sign-in each discard it.
#[tokio::test]
async fn outcome_writes_are_discarded_when_the_fence_fails() {
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -2800).await;
    let start = fixture.start(&method, 0).await;
    let attempted = fixture.renewal(&method).await.unwrap();
    let outcomes = || {
        [
            renewed(fixture.now, &[GROUP_B]),
            failed(
                OidcMembershipRenewalFailureCode::Unavailable,
                None,
                at(&fixture, 30),
            ),
            OidcMembershipRenewalResult::Ended(OidcMembershipRenewalEndedReason::SignInRequired),
        ]
    };
    // The stored evidence: its window and matched bindings.
    let evidence = async || {
        let tx = fixture.store.begin(Class::Snapshot).await.unwrap();
        let result = (
            evidence_valid_until(&tx, &method).await.unwrap(),
            evidence_bindings(&tx, &method).await.unwrap(),
        );
        tx.commit().await.unwrap();
        result
    };
    let superseded = async |fence: &OidcMembershipRenewalFence, case: &str| {
        let before = fixture.renewal(&method).await;
        let initial = evidence().await;
        for result in outcomes() {
            assert!(
                matches!(
                    fixture.commit(fence, 1, result, None).await,
                    OidcMembershipRenewalCommit::Superseded
                ),
                "{case}"
            );
            assert_eq!(fixture.renewal(&method).await, before, "{case}");
            assert_eq!(evidence().await, initial, "{case}");
        }
    };
    for (case, fence) in [
        (
            "generation",
            OidcMembershipRenewalFence {
                config_generation: start.fence.config_generation + 1,
                ..start.fence.clone()
            },
        ),
        (
            "tenant",
            OidcMembershipRenewalFence {
                tenant_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa9".into(),
                ..start.fence.clone()
            },
        ),
        (
            "client",
            OidcMembershipRenewalFence {
                client_id: OTHER_CLIENT.into(),
                ..start.fence.clone()
            },
        ),
        (
            "subject",
            OidcMembershipRenewalFence {
                external_subject: subject(OTHER_USER),
                ..start.fence.clone()
            },
        ),
        (
            "principal",
            OidcMembershipRenewalFence {
                principal_id: "bob".into(),
                ..start.fence.clone()
            },
        ),
        (
            "token version",
            OidcMembershipRenewalFence {
                token_version: Uuid::new_v4().to_string(),
                ..start.fence.clone()
            },
        ),
    ] {
        superseded(&fence, case).await;
    }
    // The row still holds the attempt's start only.
    assert_eq!(fixture.renewal(&method).await.unwrap(), attempted);

    fixture
        .store
        .clone()
        .with_microsoft_directory(true)
        .apply_directory_switch()
        .await
        .unwrap();
    superseded(&start.fence, "directory switch applied").await;
    fixture.store.apply_directory_switch().await.unwrap();

    // A disabled method or provider discards it too.
    sql(
        &fixture.store,
        &format!(
            "UPDATE principal_login_methods SET status='disabled' WHERE login_method_id='{method}'"
        ),
    )
    .await;
    superseded(&start.fence, "method disabled").await;
    sql(
        &fixture.store,
        &format!(
            "UPDATE principal_login_methods SET status='active' WHERE login_method_id='{method}';
             UPDATE principals SET status='disabled' WHERE principal_id='alice'"
        ),
    )
    .await;
    superseded(&start.fence, "principal disabled").await;
    sql(
        &fixture.store,
        "UPDATE principals SET status='active' WHERE principal_id='alice';
         UPDATE oidc_provider_state SET enabled = 0",
    )
    .await;
    superseded(&start.fence, "provider disabled").await;
    sql(&fixture.store, "UPDATE oidc_provider_state SET enabled = 1").await;

    // A sign-in during the attempt wins: its new token version fences the
    // renewal out, whatever the renewal's `iat`.
    let signed_in = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -2700,
                issued(&fixture.ring, "refresh-sign-in"),
            )
            .await,
    );
    assert_eq!(
        signed_in.membership_evidence,
        OidcMembershipEvidence::Replaced
    );
    let after_sign_in = fixture.renewal(&method).await.unwrap();
    assert!(matches!(
        fixture
            .commit(
                &start.fence,
                1,
                renewed(fixture.now + 60, &[GROUP_B]),
                Some("late")
            )
            .await,
        OidcMembershipRenewalCommit::Superseded
    ));
    assert_eq!(fixture.renewal(&method).await.unwrap(), after_sign_in);
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-sign-in"
    );
    // The sign-in kept the attempt time, so no new attempt starts yet.
    assert_eq!(after_sign_in.last_attempt_at, Some(at(&fixture, 0)));
    assert!(matches!(
        fixture.attempt(&method, 30).await,
        OidcMembershipRenewalAttempt::Skipped(OidcMembershipRenewalSkip::AttemptInterval)
    ));
}

/// Sign-in and renewal order evidence by raw `iat` in both completion
/// orders, and incomplete observations from either writer keep older
/// complete claims out (design §8.7).
#[tokio::test]
async fn sign_in_and_renewal_order_evidence_by_raw_iat() {
    use OidcMembershipRenewalFailureCode as Code;
    let fixture = fixture(true).await;
    // Renewal first (iat -100), then a delayed sign-in with an older token
    // (iat -200): the sign-in keeps the renewal's evidence but records its
    // session and token.
    let method = renewable_alice(&fixture, -2800).await;
    let start = fixture.start(&method, 0).await;
    committed(
        fixture
            .commit(
                &start.fence,
                0,
                renewed(fixture.now - 100, &[GROUP_B]),
                None,
            )
            .await,
    );
    let delayed = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -200,
                issued(&fixture.ring, "refresh-delayed"),
            )
            .await,
    );
    assert_eq!(
        delayed.membership_evidence,
        OidcMembershipEvidence::KeptNewer
    );
    assert_eq!(fixture.groups_at("alice", 0).await, ["team-b"]);
    assert_eq!(
        fixture.material(&method).await.unwrap().refresh_token(),
        "refresh-delayed"
    );

    // A trusted stale-`iat` renewal (iat -50) raises the watermark, so a
    // delayed older sign-in (iat -60) does not replace the evidence either.
    sql(
        &fixture.store,
        &format!(
            "UPDATE oidc_membership_refresh_state SET valid_until='{until}'
             WHERE login_method_id='{method}'",
            until = at(&fixture, 200),
        ),
    )
    .await;
    let start = fixture.start(&method, 100).await;
    committed(
        fixture
            .commit(
                &start.fence,
                100,
                failed(
                    Code::InvalidResponse,
                    Some(fixture.now - 50),
                    at(&fixture, 3700),
                ),
                None,
            )
            .await,
    );
    let older = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -60,
                issued(&fixture.ring, "refresh-older"),
            )
            .await,
    );
    assert_eq!(older.membership_evidence, OidcMembershipEvidence::KeptNewer);
    assert_eq!(fixture.groups_at("alice", 0).await, ["team-b"]);

    // An incomplete sign-in (iat -20) keeps an older renewal (iat -30) out.
    let flow = fixture.flow.get() + 1;
    fixture.flow.set(flow);
    assert!(fixture.incomplete(flow, USER, -20).await);
    sql(
        &fixture.store,
        &format!(
            "UPDATE oidc_membership_refresh_state SET valid_until='{until}'
             WHERE login_method_id='{method}';
             UPDATE oidc_membership_renewals SET state='active', last_failure_code=NULL,
               last_failure_at=NULL, next_attempt_after=NULL
             WHERE login_method_id='{method}'",
            until = at(&fixture, 300),
        ),
    )
    .await;
    let start = fixture.start(&method, 200).await;
    let kept = committed(
        fixture
            .commit(
                &start.fence,
                200,
                renewed(fixture.now - 30, &[GROUP_A]),
                None,
            )
            .await,
    );
    assert_eq!(kept.evidence, Some(OidcMembershipEvidence::KeptNewer));
    assert_eq!(fixture.groups_at("alice", 0).await, ["team-b"]);
    // An incomplete renewal (iat -10) keeps an older complete sign-in out.
    let start = fixture.start(&method, 300).await;
    committed(
        fixture
            .commit(
                &start.fence,
                300,
                failed(
                    Code::GroupsIncomplete,
                    Some(fixture.now - 10),
                    at(&fixture, 3900),
                ),
                None,
            )
            .await,
    );
    let older = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -15,
                issued(&fixture.ring, "refresh-15"),
            )
            .await,
    );
    assert_eq!(older.membership_evidence, OidcMembershipEvidence::KeptNewer);
    assert_eq!(fixture.groups_at("alice", 0).await, ["team-b"]);
    // A newer complete one replaces it.
    let newer = succeeded(
        fixture
            .sign_in(
                USER,
                "alice",
                &[GROUP_A],
                -5,
                issued(&fixture.ring, "refresh-5"),
            )
            .await,
    );
    assert_eq!(newer.membership_evidence, OidcMembershipEvidence::Replaced);
    assert_eq!(fixture.groups_at("alice", 0).await, ["team-a"]);
}

/// One renewal status shape serves every API: every key is present, an
/// ended row reports its reason as its state, and the accessors read a
/// method's evidence window and renewal row.
#[tokio::test]
async fn renewal_status_and_microsoft_membership_report_each_state() {
    let fixture = fixture(true).await;
    let method = renewable_alice(&fixture, -10).await;
    let valid_until = raw_valid_until(&fixture.store, &method).await;
    assert_eq!(
        fixture
            .store
            .oidc_membership_valid_until(&method)
            .await
            .unwrap(),
        Some(valid_until.clone())
    );
    let membership = fixture
        .store
        .microsoft_membership("alice")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(membership.login_method_id, method);
    assert_eq!(membership.valid_until, Some(valid_until));
    assert_eq!(membership.renewal, fixture.renewal(&method).await);
    let status = async |fixture: &Fixture| {
        serde_json::to_value(fixture.renewal(&method).await.unwrap().status()).unwrap()
    };
    assert_eq!(
        status(&fixture).await,
        json!({"state": "active", "lastRenewedAt": null, "nextAttemptAfter": null, "lastFailure": null})
    );
    for state in ["retrying", "blocked"] {
        sql(
            &fixture.store,
            &format!(
                "UPDATE oidc_membership_renewals SET state='{state}',
                   last_renewed_at='2026-10-20T00:30:00Z', last_failure_code='client_rejected',
                   last_failure_at='2026-10-20T01:00:00Z', next_attempt_after='2026-10-20T02:00:00Z'
                 WHERE login_method_id='{method}'"
            ),
        )
        .await;
        assert_eq!(
            status(&fixture).await,
            json!({
                "state": state,
                "lastRenewedAt": "2026-10-20T00:30:00Z",
                "nextAttemptAfter": "2026-10-20T02:00:00Z",
                "lastFailure": {"code": "client_rejected", "at": "2026-10-20T01:00:00Z"},
            })
        );
    }
    for reason in ["sign_in_required", "not_issued", "identity_mismatch"] {
        sql(
            &fixture.store,
            &format!(
                "UPDATE oidc_membership_renewals SET state='ended', ended_reason='{reason}',
                   payload_version=NULL, key_id=NULL, nonce=NULL, ciphertext=NULL,
                   last_failure_code=NULL, last_failure_at=NULL, next_attempt_after=NULL
                 WHERE login_method_id='{method}'"
            ),
        )
        .await;
        assert_eq!(
            status(&fixture).await,
            json!({
                "state": reason,
                "lastRenewedAt": "2026-10-20T00:30:00Z",
                "nextAttemptAfter": null,
                "lastFailure": null,
            })
        );
    }

    // A method without a renewal row or evidence, and a principal without a
    // Microsoft method.
    let bob = succeeded(
        fixture
            .sign_in(OTHER_USER, "bob", &[GROUP_A], -10, None)
            .await,
    )
    .login_method
    .login_method_id;
    sql(
        &fixture.store,
        &format!("DELETE FROM oidc_membership_refresh_state WHERE login_method_id='{bob}'"),
    )
    .await;
    assert_eq!(
        fixture.store.microsoft_membership("bob").await.unwrap(),
        Some(MicrosoftMembershipRecord {
            login_method_id: bob.clone(),
            groups_received: None,
            valid_until: None,
            renewal: None,
        })
    );
    assert_eq!(
        fixture
            .store
            .oidc_membership_valid_until(&bob)
            .await
            .unwrap(),
        None
    );
    fixture
        .store
        .create_principal(
            PrincipalWriteRequest {
                agent_token_issuance: test_principal_issuance(PrincipalAgentTokenIssuance::Inherit),
                principal_id: "carol".into(),
                kind: "user".into(),
                role: PrincipalRole::User,
                self_service_enabled: None,
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "test".into(),
            },
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert_eq!(
        fixture.store.microsoft_membership("carol").await.unwrap(),
        None
    );
}

#[tokio::test]
async fn directory_switch_cleanup_requires_current_evidence_and_refresh_state() {
    let f = fixture(false).await;
    for (user, principal) in [
        (USER, "current"),
        (OTHER_USER, "expired-state"),
        (THIRD_USER, "missing-state"),
    ] {
        assert!(matches!(
            f.sign_in(user, principal, &[GROUP_A], 0, None).await,
            OidcCompletionOutcome::Succeeded { .. }
        ));
    }
    sql(&f.store, "UPDATE oidc_membership_refresh_state SET evidence_at='1999-12-31T00:00:00Z',valid_until='2000-01-01T00:00:00Z'
        WHERE login_method_id=(SELECT login_method_id FROM principal_login_methods WHERE principal_id='expired-state');
        DELETE FROM oidc_membership_refresh_state WHERE login_method_id=(SELECT login_method_id FROM principal_login_methods WHERE principal_id='missing-state')").await;
    let on = f.store.clone().with_microsoft_directory(true);
    on.apply_directory_switch().await.unwrap();
    let members = on.group_members("team-a").await.unwrap();
    assert_eq!(
        members
            .into_iter()
            .map(|m| m.principal_id)
            .collect::<Vec<_>>(),
        ["current"]
    );
}

#[tokio::test]
async fn directory_jit_requires_a_person_read_even_if_token_groups_would_grant() {
    let mut f = fixture(false).await;
    f.store = f.store.with_microsoft_directory(true);
    let outcome = f.sign_in(USER, "new-person", &[GROUP_A], 0, None).await;
    assert!(
        matches!(outcome, OidcCompletionOutcome::Denied { reason } if reason=="directory_read_required")
    );
    assert!(f.store.list_principals().await.unwrap().is_empty());
}

#[tokio::test]
async fn lost_renewal_commit_reply_preserves_one_failure_and_the_intended_rotation() {
    use crate::{
        StorageScope, managed_store::commit_fault::lose_commit_reply,
        postgresql::driver::FaultRelay,
    };
    let f = fixture(true).await;
    let method = renewable_alice(&f, -2800).await;
    let initial = f.renewal(&method).await.unwrap();
    let previous = raw_valid_until(&f.store, &method).await;
    let start = f.start(&method, 0).await;
    let relay = FaultRelay::for_config(&f.store.fixture().config()).await;
    let routed = Arc::new(StorageScope::new(relay.driver.clone())).bind(f.store.term().clone());
    let rotation = OidcMembershipRenewalRotation::new(
        f.ring.clone(),
        "rotated-after-incomplete-groups".into(),
        reference(),
    )
    .unwrap();
    let intended = rotation.token_version.clone();
    let result = || {
        failed(
            OidcMembershipRenewalFailureCode::GroupsIncomplete,
            Some(f.now),
            at(&f, 90),
        )
    };
    let request = OidcMembershipRenewalCommitRequest {
        fence: start.fence.clone(),
        now: at(&f, 1),
        result: result(),
        rotation: Some(rotation),
    };
    let confirmed = lose_commit_reply(
        &f.store,
        &relay,
        "UPDATE",
        routed.commit_oidc_membership_renewal(request),
    )
    .await
    .unwrap();
    let value = committed(confirmed);
    let saved = f.renewal(&method).await.unwrap();
    assert_eq!(value.record, saved);
    assert_eq!(saved.token_version, intended);
    assert_ne!(saved.token_version, initial.token_version);
    assert_eq!(saved.failure_count, 1);
    assert_eq!(saved.next_attempt_after, Some(at(&f, 90)));
    assert_eq!(
        f.material(&method).await.unwrap().refresh_token(),
        "rotated-after-incomplete-groups"
    );
    assert_eq!(raw_valid_until(&f.store, &method).await, previous);
    assert!(matches!(
        f.commit(&start.fence, 1, result(), None).await,
        OidcMembershipRenewalCommit::Superseded
    ));
    assert_eq!(f.renewal(&method).await.unwrap(), saved);
}

#[tokio::test]
async fn sign_in_target_snapshots_reuse_the_connection_for_all_outcomes() {
    let f = fixture(true).await;
    f.sign_in(USER, "alice", &[GROUP_A], 0, issued(&f.ring, "refresh"))
        .await;
    let pid = async || test_rows(&f.store, "SELECT pg_backend_pid()").await[0].get::<_, i32>(0);
    let before = pid().await;
    for (user, jit, targets) in [
        (USER, true, false),
        (OTHER_USER, false, false),
        (OTHER_USER, true, true),
    ] {
        let result = f
            .store
            .sign_in_read_targets(f.generation, &subject(user), None, jit)
            .await
            .unwrap();
        assert_eq!(result.is_some(), targets);
        assert_eq!(pid().await, before);
    }
    assert!(
        f.store
            .sign_in_read_targets(f.generation + 1, &subject(OTHER_USER), None, true)
            .await
            .is_err()
    );
    assert_eq!(pid().await, before);
}
