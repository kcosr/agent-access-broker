//! Synthetic users and caller-held inputs exercise the actual managed API
//! after import. Preflight has neither request IDs nor raw refresh tokens.

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{SecondsFormat, Utc};
use rusqlite::params;
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    AccessKeySnapshotError, AccessKeySnapshotLimits, AccessKeyType, AccessKeyTypes,
    AccountUsernamePolicy, ApplicationAccessTerms, ApplicationAuthorizationParameters,
    ApplicationClientType, ApplicationGrant, ApplicationMint, ApplicationRegistration,
    ManagedStore, StorageScope, postgresql::ownership::TestOwner, test_token_hasher,
};

pub(super) async fn open(copy: &Backup) -> (Database, TestOwner, ManagedStore) {
    let db = Database::new().await;
    let driver = Driver::new(db.config());
    let local = LocalDeployment::fixture();
    let approval = DeploymentApproval::initial(&local).unwrap();
    import_sqlite(&driver, &approval, copy.path.clone(), None)
        .await
        .unwrap();
    let owner = TestOwner::start(driver.clone(), local).await.unwrap();
    let store = Arc::new(StorageScope::new(driver)).bind(owner.term());
    (db, owner, store)
}

fn raw_key(byte: u8) -> String {
    format!("aab_ak_{}", URL_SAFE_NO_PAD.encode([byte; 32]))
}

fn seed_keys(copy: &Backup) {
    copy.change(ALICE);
    copy.change(
        "INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by)
            VALUES('robot','service_account','active','2026-10-13T00:00:00Z','2026-10-13T00:00:00Z','admin');
         INSERT INTO principal_access_key_types VALUES('robot','inference','allow'),('robot','batch','allow');
         UPDATE access_key_snapshot_sequence SET generation=X'8000000000000000';
         INSERT INTO broker_tokens(token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,
                                   created_by,revoked_at,revoked_by,application_access_id,application_grant_id)
         VALUES ('withdrawn','old','alice','old','agent_invoke','{}','t','admin','u','admin','gone','old-grant');
         INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,
                                 created_at,created_by,revoked_at,revoked_by,application_access_id,application_grant_id)
         VALUES ('ak_withdrawn',printf('%043d',7),'alice','old','application','before',
                 't','admin','u','admin','gone','old-grant');"
    );
    let db = Connection::open(&copy.path).unwrap();
    for (index, id) in [(1, "ak_legacy"), (2, "ak_present")] {
        let raw = raw_key(index);
        let fingerprint = (index == 2).then(|| Sha256::digest(raw.as_bytes()).to_vec());
        db.execute(
            "INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,
                                      created_at,created_by,cache_fingerprint)
             SELECT ?1,?2,'robot','test','administrator',incarnation,'2026-10-13T00:00:00Z','admin',?3
             FROM account_usernames WHERE principal_id='robot'",
            params![id,test_token_hasher().hash(&raw).unwrap(),fingerprint]
        ).unwrap();
    }
    db.execute_batch(
        "INSERT INTO access_key_type_links VALUES('ak_legacy','inference',0),
            ('ak_present','inference',0),('ak_present','batch',1)",
    )
    .unwrap();
}

#[tokio::test]
async fn legacy_fingerprints_and_dead_grant_references_keep_their_original_semantics() {
    let copy = Backup::new();
    seed_keys(&copy);
    let (_db, owner, store) = open(&copy).await;
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&[], &[], &[]));
    let types = AccessKeyTypes::for_test(["batch", "inference"].map(|name| AccessKeyType {
        id: name.into(),
        display_name: name.into(),
        description: None,
        lifetime_options: vec!["never".into()],
        default_lifetime: "never".into(),
        self_service: false,
    }));
    let (stamp, answer) = store
        .resolve_access_key_ordered(&test_token_hasher(), &types, &|_| None, &raw_key(1))
        .await
        .unwrap();
    assert!(answer.is_active());
    assert_eq!(stamp.generation, 1_u64 << 63);
    let scope = vec!["batch".to_owned(), "inference".to_owned()];
    let limits = || AccessKeySnapshotLimits {
        max_candidates: 2,
        max_entries: 2,
        max_bytes: 64 * 1024,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
    };
    let first = store
        .begin_access_key_resolution_snapshot(&types)
        .await
        .unwrap();
    let (bytes, count) = first.export(&scope, &scope[..1], limits()).await.unwrap();
    assert_eq!(count, 1);
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["generation"], "9223372036854775809");
    assert_eq!(value["entries"][0]["answer"]["keyId"], "ak_present");
    let second = store
        .begin_access_key_resolution_snapshot(&types)
        .await
        .unwrap();
    assert!(matches!(
        second.export(&scope, &scope, limits()).await,
        Err(AccessKeySnapshotError::Incomplete)
    ));
    let tx = store.driver().begin(Class::Snapshot).await.unwrap();
    let row = tx.query_typed_one(
        "SELECT (SELECT application_grant_id='old-grant' FROM main.broker_tokens WHERE token_id='withdrawn')
            AND (SELECT application_grant_id='old-grant' FROM main.access_keys WHERE key_id='ak_withdrawn')
            AND NOT EXISTS(SELECT FROM main.application_grants)",&[]
    ).await.unwrap();
    assert!(row.get::<_, bool>(0));
    tx.commit().await.unwrap();
    owner.shutdown().await.unwrap();
}

fn seal(context: &[u8], input: &[u8], nonce: &[u8; 12], msg: &[u8], aad: &[u8]) -> Vec<u8> {
    let key = URL_SAFE_NO_PAD
        .decode(test_token_hasher().hmac_base64url(context, input).unwrap())
        .unwrap();
    Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(Nonce::from_slice(nonce), Payload { msg, aad })
        .unwrap()
}

const REDIRECT: &str = "https://client.example.test/callback";
const CLIENT: &str = "https://client.example.test/client.json";
const RESOURCE: &str = "https://broker.example.test/mcp";
const VERIFIER: &str = "client-code-verifier-with-enough-bytes-for-pkce-01";
fn seed_request(copy: &Backup) -> String {
    let id = URL_SAFE_NO_PAD.encode([77; 32]);
    let hash = Sha256::digest(id.as_bytes()).to_vec();
    let parameters = ApplicationAuthorizationParameters {
        redirect_uri: REDIRECT.into(),
        state: Some("opaque-state".into()),
        code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes())),
        resource: Some(RESOURCE.into()),
    };
    let nonce = [27_u8; 12];
    let encrypted = seal(
        b"agent-access/application-authorization/payload/v1",
        id.as_bytes(),
        &nonce,
        &serde_json::to_vec(&parameters).unwrap(),
        &hash,
    );
    Connection::open(&copy.path).unwrap().execute(
        "INSERT INTO application_authorization_requests
           (request_hash,application_id,client_id,client_type,encrypted_payload,encryption_nonce,created_at,expires_at)
         VALUES(?1,'app',?4,'public',?2,?3,'2026-10-13T00:00:00Z','2100-01-01T00:00:00Z')",
        params![hash,encrypted,&nonce[..],CLIENT]
    ).unwrap();
    id
}

fn seed_refresh(copy: &Backup) -> (String, String) {
    let mut raw = [33_u8; 48];
    let previous = format!("aar_{}", URL_SAFE_NO_PAD.encode(raw));
    let handle = test_token_hasher()
        .hmac_base64url(b"agent-access/application-refresh/handle/v1", &raw[..16])
        .unwrap();
    let nonce = [42_u8; 12];
    let retired = raw;
    raw[16..].fill(34);
    let current = format!("aar_{}", URL_SAFE_NO_PAD.encode(raw));
    let hash = test_token_hasher().hash(&current).unwrap();
    let encrypted = seal(
        b"agent-access/application-refresh/retry/v1",
        &retired,
        &nonce,
        &raw[16..],
        hash.as_bytes(),
    );
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
    let db = Connection::open(&copy.path).unwrap();
    db.execute(
        "INSERT INTO application_access
           (access_id,principal_id,application_id,enabled,read_only,version,created_at,connected_at,updated_at,updated_by)
         VALUES ('access','alice','app',1,0,7,?1,?1,?1,'admin')",[&now]
    ).unwrap();
    db.execute(
        "INSERT INTO application_grants
           (grant_id,access_id,rotates,client_id,created_at,last_used_at,refresh_token_hash,refresh_handle_hash,resource)
         VALUES ('grant','access',1,?4,?1,?1,?2,?3,?5)",params![now,hash,handle,CLIENT,RESOURCE]
    ).unwrap();
    db.execute(
        "INSERT INTO application_grant_retired_tokens
           (grant_id,refresh_token_hash,retired_at,retry_secret_nonce,retry_secret_ciphertext)
         VALUES ('grant',?1,?2,?3,?4)",
        params![
            test_token_hasher().hash(&previous).unwrap(),
            now,
            &nonce[..],
            encrypted
        ],
    )
    .unwrap();
    (previous, current)
}

fn listed_client() -> ApplicationRegistration {
    ApplicationRegistration {
        application_id: "app".into(),
        client_type: ApplicationClientType::Public,
        client_id: Some(CLIENT.into()),
        redirect_uris: Some(vec![REDIRECT.into()]),
        terms: Some(ApplicationAccessTerms {
            application_id: "app".into(),
            read_only: false,
            allowed_execution_contexts: vec!["default".into()],
            allowed_services: Some(vec!["jira".into()]),
            access_token_ttl_seconds: 3600,
            refresh_idle_ttl_seconds: 86400,
            access_key_types: Vec::new(),
        }),
    }
}

async fn refresh(store: &ManagedStore, token: &str) -> crate::ApplicationTokenMint {
    let issue = store
        .mint_application_token(
            &test_token_hasher(),
            "app",
            Some(&listed_client()),
            &AccessKeyTypes::default(),
            ApplicationGrant::RotatingRefreshToken {
                refresh_token: token,
                resource_valid: true,
            },
        )
        .await
        .unwrap()
        .unwrap();
    let ApplicationMint::Broker(mint) = issue else {
        panic!("unexpected application mint")
    };
    mint
}

#[tokio::test]
async fn caller_inputs_open_the_copied_request_and_retry_then_allow_another_rotation() {
    let copy = Backup::new();
    copy.change(ALICE);
    let request = seed_request(&copy);
    let (previous, current) = seed_refresh(&copy);
    let code = format!("aac_{}", URL_SAFE_NO_PAD.encode([39; 32]));
    let hasher = test_token_hasher();
    Connection::open(&copy.path).unwrap().execute(
        "INSERT INTO application_authorization_codes
           (code_hash,access_id,application_id,client_id,client_type,redirect_uri,code_challenge,resource,
            created_at,expires_at)
         VALUES(?1,'access','app',?2,'public',?3,?4,?5,'2026-10-13T00:00:00Z','2100-01-01T00:00:00Z')",
        params![hasher.hash(&code).unwrap(), CLIENT, REDIRECT,
            URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes())), RESOURCE]
    ).unwrap();
    let (_db, owner, store) = open(&copy).await;
    let pending = store
        .application_authorization_request(&test_token_hasher(), &request)
        .await
        .unwrap();
    assert!(pending.matches_registration(&listed_client()));
    assert_eq!(pending.parameters.redirect_uri, REDIRECT);
    assert_eq!(pending.parameters.resource.as_deref(), Some(RESOURCE));
    assert!(pending.parameters.state.as_deref() == Some("opaque-state"));
    let retry = refresh(&store, &previous).await;
    assert!(retry.refresh_retry);
    assert_eq!(retry.grant_id, "grant");
    assert_eq!(retry.client_id.as_deref(), Some(CLIENT));
    let access = store.list_application_access("alice").await.unwrap();
    assert_eq!(access.len(), 1);
    let [grant] = access[0].grants.as_slice() else {
        panic!("expected the original grant")
    };
    assert_eq!(grant.resource.as_deref(), Some(RESOURCE));
    assert!(retry.refresh_token.as_ref() == Some(&current));
    let next = refresh(&store, &current).await;
    assert!(!next.refresh_retry);
    assert!(next.refresh_token.is_some() && next.refresh_token.as_ref() != Some(&current));
    let replay = refresh(&store, &current).await;
    assert!(replay.refresh_retry);
    assert!(replay.refresh_token == next.refresh_token);
    let present_code = async || {
        store
            .mint_application_token(
                &hasher,
                "app",
                Some(&listed_client()),
                &AccessKeyTypes::default(),
                ApplicationGrant::AuthorizationCode {
                    code: &code,
                    redirect_uri: Some(REDIRECT),
                    code_verifier: VERIFIER,
                },
            )
            .await
            .unwrap()
    };
    let ApplicationMint::Broker(exchanged) = present_code().await.unwrap() else {
        panic!("unexpected application mint")
    };
    assert_eq!(exchanged.client_id.as_deref(), Some(CLIENT));
    assert_ne!(exchanged.grant_id, "grant");
    assert_eq!(
        present_code().await.unwrap_err().refusal,
        crate::ApplicationGrantRefusal::GrantInvalid
    );
    owner.shutdown().await.unwrap();
}
