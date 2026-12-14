//! OAuth revocation rows imported from schema 046 and written on PostgreSQL.
//! The frozen release vector, key inventory, readiness, rewrap and constraints
//! must remain valid independently of the storage engine.
use super::*;
use crate::managed_store::oauth::test_sql as test_sql_revocation;
use crate::oauth::revocation::{KeptFamily, MemberOutcome, MemberType, RevocationMember};
use crate::postgresql::test_support::ManagedFixture;

// A pending revocation as the first release of `028_oauth_revocations`
// wrote it under key `golden` (`[9; 32]`). Upgrades must keep decrypting
// it, so its columns, AAD inputs and encoding, the cause and state
// spellings and the payload encoding are a persisted contract. Adapt
// assertions to a changed API, but never regenerate this vector to make a
// change pass.
const GOLDEN_FAMILY: &str = "9a5e2b8f-3c71-4d0a-8e6b-1f2c3d4e5f60";
const GOLDEN_ATTEMPT: &str = "4b7d2c9e-8f1a-4e3b-9c6d-2a5f8e1b7c30";
const GOLDEN_REVOCATION: (&str, &str, &str, &str) = (
    "5d1c3c1e-6c0f-4f0e-9b1a-6a3f2f0d8c41",
    "d11c02781d5768a3b87793792b940453b12faf457979621c595b76cb8873765d",
    "42bf499aafd9be8ba40c40ab",
    "82b55d94f8cc2b0606fe2df3e0e57c9b9be73c24750607dcb04cac5938579a38c6801bdab46dac9fd24611ec7028eb61fe77b16f9cc0b13429888055ff4526a6ea1d2b8fd8e23a3bef2dad859e769e80c340e5885e48625b2cf2b123ee521fbc6d28663a98eab2fe6939747b816f710bf33f69b4287f32c8f307554e0e78de05ae5cdfe75015987570ffdace2be1efdb66dbefdf36704af3f5d66f206e639be2522b652b0e0cdbf66e316eb8b85b061a5d44677d7104f2d7eee63719604a2dee1b9b4828d0a366d008307a4c4d4443c4191da9dac7189541b356ccc70aff6acb1cff77cd94fa1cdcf80ff647a8b0268ba4c296ca6fa3ea55802f1de6228967bb44861151f01ea7ca2e2535c4879cc2612aa40f8360c1fb775828891bdee8516025c0cfb070d5bf8918062f84dacd4cd4f96c46b435b57b206f02513f084de652",
);

fn golden_hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn golden_ring() -> CredentialKeyRing {
    CredentialKeyRing {
        active_key: "golden".into(),
        keys: Arc::new(BTreeMap::from([
            ("golden".into(), [9; 32]),
            ("next".into(), [10; 32]),
        ])),
    }
}

fn golden_material() -> RevocationMaterial {
    RevocationMaterial {
        members: vec![
            RevocationMember {
                token: "golden-refresh-token".into(),
                token_type: MemberType::RefreshToken,
                outcome: MemberOutcome::Pending,
                tries: 2,
                not_before: 1_792_000_120,
            },
            RevocationMember {
                token: "golden-access-token".into(),
                token_type: MemberType::AccessToken,
                outcome: MemberOutcome::Revoked,
                tries: 1,
                not_before: 1_791_999_990,
            },
        ],
        refresh_awaited_until: Some(1_792_000_000),
        unknown_successor: false,
    }
}

async fn insert_golden(store: &ManagedStore) {
    let (id, fingerprint, nonce, ciphertext) = GOLDEN_REVOCATION;
    let tx = store.begin(Class::Exclusive).await.unwrap();
    tx.execute(
            "INSERT INTO oauth_revocations(revocation_id,owner_principal_id,registration_id,config_fingerprint,family_id,cause,state,refresh_attempt_id,due_at,created_at,updated_at,payload_version,key_id,nonce,ciphertext)
             VALUES($1,'alice','gitlab',$2,$3,'disconnect','pending',$4,1792000001,'2026-10-16T00:00:00Z','2026-10-16T00:00:00Z',1,'golden',$5,$6)",
            bind![
                id,
                fingerprint,
                GOLDEN_FAMILY,
                GOLDEN_ATTEMPT,
                golden_hex(nonce),
                golden_hex(ciphertext)
            ],
        )
        .await.unwrap();
    tx.commit().await.unwrap();
}

fn assert_golden(row: &RevocationRow) {
    let (id, fingerprint, _, _) = GOLDEN_REVOCATION;
    assert_eq!(row.id, id);
    assert_eq!(row.owner, "alice");
    assert_eq!(row.registration, "gitlab");
    assert_eq!(row.fingerprint, fingerprint);
    assert_eq!(row.family_id, GOLDEN_FAMILY);
    assert_eq!(row.cause, RevocationCause::Disconnect);
    assert_eq!(row.state, RemoteRevocation::Pending);
    assert_eq!(row.refresh_attempt.as_deref(), Some(GOLDEN_ATTEMPT));
    assert_eq!(row.due_at, 1_792_000_001);
    let material = row.material.as_ref().unwrap();
    let expected = golden_material();
    assert_eq!(material.members.len(), 2);
    for (member, expected) in material.members.iter().zip(&expected.members) {
        assert_eq!(member.token, expected.token);
        assert_eq!(member.token_type, expected.token_type);
        assert_eq!(member.outcome, expected.outcome);
        assert_eq!(member.tries, expected.tries);
        assert_eq!(member.not_before, expected.not_before);
    }
    assert_eq!(material.refresh_awaited_until, Some(1_792_000_000));
    assert!(!material.unknown_successor);
    assert_eq!(material.state(), RemoteRevocation::Pending);
}

#[tokio::test]
async fn golden_revocation_record_still_decrypts() {
    let store = ManagedFixture::new().await.store();
    insert_golden(&store).await;
    let ring = golden_ring();
    let (id, fingerprint, _, _) = GOLDEN_REVOCATION;
    assert_eq!(
        String::from_utf8(aad(
            (id, "alice", "gitlab", fingerprint, GOLDEN_FAMILY),
            "disconnect",
            "golden"
        ))
        .unwrap(),
        format!(
            r#"["broker-oauth-revocation",1,"{id}","alice","gitlab","{fingerprint}","{GOLDEN_FAMILY}","disconnect","golden"]"#
        )
    );
    assert_golden(
        &store
            .oauth_revocation_read(&ring, id)
            .await
            .unwrap()
            .unwrap(),
    );
    store.check_ready(Some(&ring)).await.unwrap();
    // Every bound column is authenticated.
    for (column, value) in [
        ("owner_principal_id", "mallory"),
        ("registration_id", "other"),
        ("config_fingerprint", "changed"),
        ("family_id", "other-family"),
        ("cause", "superseded"),
    ] {
        test_sql_revocation(
            &store,
            &format!("UPDATE oauth_revocations SET {column}='{value}'"),
        )
        .await;
        assert!(store.check_ready(Some(&ring)).await.is_err(), "{column}");
        test_sql_revocation(&store, "DELETE FROM oauth_revocations").await;
        insert_golden(&store).await;
    }
}

#[tokio::test]
async fn revocation_state_and_ciphertext_constraints() {
    let store = ManagedFixture::new().await.store();
    for (state, attempt, material) in [
        ("pending", "NULL", "NULL,NULL,NULL,NULL"),
        (
            "revoked",
            "NULL",
            "1,'golden',decode('000102030405060708090a0b','hex'),decode('00112233445566778899aabbccddeeff','hex')",
        ),
        ("pending", "NULL", "1,NULL,NULL,NULL"),
        ("unknown", "NULL", "NULL,NULL,NULL,NULL"),
        ("revoked", "'attempt'", "NULL,NULL,NULL,NULL"),
        ("failed", "'attempt'", "NULL,NULL,NULL,NULL"),
        ("unconfirmed", "''", "NULL,NULL,NULL,NULL"),
    ] {
        let tx = store.begin(Class::Exclusive).await.unwrap();
        let rejected = tx.raw().batch_execute(
                &format!(
                    "INSERT INTO oauth_revocations(revocation_id,owner_principal_id,registration_id,config_fingerprint,family_id,cause,state,refresh_attempt_id,due_at,created_at,updated_at,payload_version,key_id,nonce,ciphertext)
                     VALUES('00000000-0000-4000-8000-000000000000','alice','gitlab','fingerprint','family','disconnect','{state}',{attempt},0,'t','t',{material})"
                ),
        ).await.unwrap_err();
        assert_eq!(
            rejected.code(),
            Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
            "{state} {attempt} {material}"
        );
        tx.rollback().await.unwrap();
    }
    // A finished unconfirmed revocation may still name its attempt.
    test_sql_revocation(&store,
        "INSERT INTO oauth_revocations(revocation_id,owner_principal_id,registration_id,config_fingerprint,family_id,cause,state,refresh_attempt_id,due_at,created_at,updated_at)
         VALUES('00000000-0000-4000-8000-000000000000','alice','gitlab','fingerprint','family','refresh_uncertain','unconfirmed','attempt',0,'t','t')",
    ).await;
}

#[tokio::test]
async fn structural_validator_rejects_a_drifted_revocation_table() {
    for drift in [
        "DROP INDEX main.oauth_revocations_due",
        "DROP TABLE main.oauth_revocations; CREATE TABLE main.oauth_revocations(revocation_id TEXT PRIMARY KEY)",
    ] {
        let store = ManagedFixture::new().await.store();
        test_sql_revocation(&store, drift).await;
        assert!(
            crate::postgresql::schema::verify(store.driver())
                .await
                .is_err(),
            "{drift}"
        );
    }
}

/// Pending revocations join key readiness and the used-key inventory, and
/// rewrap moves them with their state, schedule and outcomes; finished ones
/// hold no key.
#[tokio::test]
async fn revocations_join_key_readiness_inventory_and_rewrap() {
    let store = ManagedFixture::new().await.store();
    let ring = golden_ring();
    assert!(store.active_credential_key_ids().await.unwrap().is_empty());
    insert_golden(&store).await;
    let finished = {
        let conn = store.begin(Class::Exclusive).await.unwrap();
        let mut material = golden_material();
        material.refresh_awaited_until = None;
        material.members.truncate(1);
        let id = insert(
            &conn,
            &ring,
            NewRevocation {
                owner: "alice",
                registration: "gitlab",
                fingerprint: "fingerprint",
                cause: RevocationCause::PrincipalDisabled,
                family: KeptFamily {
                    family_id: "family".into(),
                    refresh_attempt: None,
                    material,
                },
                now: 5,
            },
        )
        .await
        .unwrap();
        conn.commit().await.unwrap();
        id
    };
    store
        .oauth_revocation_update(&ring, &finished, |row| {
            row.material.as_mut().unwrap().members[0].outcome = MemberOutcome::Revoked;
            let material = row.material.take().unwrap();
            row.state = material.state();
            row.due_at = 99;
        })
        .await
        .unwrap();
    assert_eq!(store.active_credential_key_ids().await.unwrap(), ["golden"]);
    assert!(store.active_credentials_need_key_ring().await.unwrap());
    assert!(store.check_ready(None).await.is_err());
    let without_golden = CredentialKeyRing {
        active_key: "next".into(),
        keys: Arc::new(BTreeMap::from([("next".into(), [10; 32])])),
    };
    assert!(store.check_ready(Some(&without_golden)).await.is_err());
    store.check_ready(Some(&ring)).await.unwrap();
    let mut states = store
        .oauth_revocation_states("alice", "gitlab")
        .await
        .unwrap();
    states.sort_by_key(|state| state.as_str());
    assert_eq!(
        states,
        [RemoteRevocation::Pending, RemoteRevocation::Revoked]
    );
    assert_eq!(
        store
            .rewrap_credentials(&ring, "golden", "next", "admin")
            .await
            .unwrap()
            .rewrapped,
        1
    );
    assert_eq!(store.active_credential_key_ids().await.unwrap(), ["next"]);
    store.check_ready(Some(&without_golden)).await.unwrap();
    let row = store
        .oauth_revocation_read(&without_golden, GOLDEN_REVOCATION.0)
        .await
        .unwrap()
        .unwrap();
    assert_golden(&row);
    // The schedule and the finished row's answer are unchanged.
    let finished = store
        .oauth_revocation_read(&without_golden, &finished)
        .await
        .unwrap()
        .unwrap();
    assert!(finished.material.is_none());
    assert_eq!(finished.state, RemoteRevocation::Revoked);
    assert_eq!(finished.due_at, 99);
    assert_eq!(
        store.oauth_revocation_next_due().await.unwrap().0,
        Some(1_792_000_001)
    );
    assert_eq!(
        store.oauth_revocations_due(1_792_000_001, 8).await.unwrap(),
        [GOLDEN_REVOCATION.0]
    );
    assert!(
        store
            .oauth_revocations_due(1_792_000_000, 8)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.oauth_revocations_prune(99).await.unwrap(), 1);
    assert_eq!(store.oauth_revocations_prune(99).await.unwrap(), 0);
}
