use super::*;
use crate::{
    CredentialEncryptionConfig, CredentialEncryptionKeyConfig, CredentialKeyRing,
    postgresql::{
        driver::{Class, Driver},
        test_support::Database,
    },
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::time::Duration;
use tokio::time::Instant;
use tokio_postgres::types::Type;

fn ring(ids: &[&str]) -> CredentialKeyRing {
    let dir = tempfile::tempdir().unwrap();
    let keys = ids
        .iter()
        .map(|id| {
            let path = dir.path().join(id);
            std::fs::write(&path, URL_SAFE_NO_PAD.encode([id.as_bytes()[0]; 32])).unwrap();
            CredentialEncryptionKeyConfig {
                id: id.to_string(),
                provider: "file".to_owned(),
                env: None,
                path: Some(path.to_str().unwrap().to_owned()),
            }
        })
        .collect();
    CredentialKeyRing::load(&CredentialEncryptionConfig {
        active_key: ids[0].to_string(),
        keys,
    })
    .unwrap()
}

fn binding() -> Binding {
    Binding {
        deployment_id: Uuid::new_v4(),
        holder_id: Uuid::new_v4(),
        generation: 8,
        owner: "user".into(),
        registration: "registration".into(),
        fingerprint: "fingerprint".into(),
        slot_generation: "slot".into(),
        connection_id: "connection".into(),
        family_id: "family".into(),
        profile: "scope".into(),
        material_version: "original".into(),
    }
}

fn successor() -> Successor {
    Successor {
        refresh: Some("test-refresh".into()),
        access: "test-access".into(),
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

async fn writer(driver: &Driver) -> Transaction {
    driver.begin(Class::Exclusive).await.unwrap()
}

async fn fixture() -> (Database, Driver) {
    let db = Database::new().await;
    let driver = Driver::new(db.config());
    let tx = writer(&driver).await;
    tx.batch_execute("CREATE SCHEMA main").await.unwrap();
    tx.batch_execute(DDL).await.unwrap();
    tx.commit_if(|| true).await.unwrap();
    (db, driver)
}

async fn issue(driver: &Driver, ring: &CredentialKeyRing) -> Permit {
    let tx = writer(driver).await;
    let permit = Permit::issue(&tx, binding(), Uuid::new_v4(), ring)
        .await
        .unwrap();
    tx.commit_if(|| true).await.unwrap();
    permit
}

#[tokio::test]
async fn only_a_rolled_back_install_leaves_a_permit() {
    let (_db, driver) = fixture().await;
    let ring = ring(&["old"]);
    for commit in [true, false] {
        let permit = issue(&driver, &ring).await;
        let id = permit.identity.attempt_id;
        let tx = writer(&driver).await;
        permit.finish(&tx).await.unwrap();
        if commit {
            tx.commit_if(|| true).await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        // Treat the installation reply as lost. A deposit cannot supersede
        // an installed successor or rewrite the preexisting active slot.
        let deposit = permit.seal(&ring, &successor()).unwrap();
        assert_eq!(deposit.submit(&driver, deadline()).await.unwrap(), !commit);
        assert!(!deposit.submit(&driver, deadline()).await.unwrap());
        let tx = writer(&driver).await;
        let record = lock(&tx, id).await.unwrap();
        if commit {
            assert!(record.is_none());
        } else {
            let locked = record.unwrap();
            let result = locked.successor(&ring).unwrap().unwrap();
            assert_eq!(result.access, "test-access");
            assert_eq!(result.refresh.as_deref(), Some("test-refresh"));
            locked.consume().await.unwrap();
        }
        tx.commit_if(|| true).await.unwrap();
        assert!(!deposit.submit(&driver, deadline()).await.unwrap());
    }
}

#[tokio::test]
async fn no_global_lock_or_overwrite_during_an_unconfirmed_deposit() {
    let (_db, driver) = fixture().await;
    let ring = ring(&["old"]);
    let permit = issue(&driver, &ring).await;
    let id = permit.identity.attempt_id;
    let mut deposit = permit.seal(&ring, &successor()).unwrap();
    let sender = driver.begin(Class::Auxiliary).await.unwrap();
    assert!(deposit.append(&sender).await.unwrap());
    let tx = writer(&driver).await;
    assert!(lock(&tx, id).await.unwrap().is_none());
    tx.commit_if(|| true).await.unwrap();
    sender.commit().await.unwrap();

    deposit.envelope.ciphertext[0] ^= 1;
    assert!(!deposit.submit(&driver, deadline()).await.unwrap());
    let tx = writer(&driver).await;
    assert_eq!(candidates(&tx, None).await.unwrap(), vec![id]);
    assert!(candidates(&tx, Some(id)).await.unwrap().is_empty());
    let locked = lock(&tx, id).await.unwrap().unwrap();
    assert!(locked.successor(&ring).unwrap().is_some());
    locked.consume().await.unwrap();
    tx.commit_if(|| true).await.unwrap();
    let tx = writer(&driver).await;
    assert!(lock(&tx, id).await.unwrap().is_none());
    tx.commit_if(|| true).await.unwrap();
}

#[tokio::test]
async fn reject_wrong_capability_stale_identity_and_tampered_result() {
    let (_db, driver) = fixture().await;
    let ring = ring(&["old"]);
    let permit = issue(&driver, &ring).await;
    let id = permit.identity.attempt_id;
    let mut deposit = permit.seal(&ring, &successor()).unwrap();
    deposit.capability[0] ^= 1;
    assert!(!deposit.submit(&driver, deadline()).await.unwrap());
    deposit.capability[0] ^= 1;
    deposit.identity.binding.generation += 1;
    assert!(!deposit.submit(&driver, deadline()).await.unwrap());
    deposit.identity.binding.generation -= 1;
    deposit.identity.binding.family_id.push('x');
    assert!(!deposit.submit(&driver, deadline()).await.unwrap());
    deposit.identity.binding.family_id.pop();
    deposit.envelope.ciphertext[0] ^= 1;
    assert!(deposit.submit(&driver, deadline()).await.unwrap());
    let tx = writer(&driver).await;
    let record = lock(&tx, id).await.unwrap().unwrap();
    assert!(matches!(record.successor(&ring), Err(Error::Invalid)));
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn rewrap_a_received_result_without_reviving_a_used_permit() {
    let (_db, driver) = fixture().await;
    let keys = ring(&["old", "new"]);
    let permit = issue(&driver, &keys).await;
    let id = permit.identity.attempt_id;
    let tx = writer(&driver).await;
    let locked = lock(&tx, id).await.unwrap().unwrap();
    assert_eq!(locked.required_key(), "old");
    assert!(!locked.rewrap(&keys, "new").await.unwrap());
    tx.commit_if(|| true).await.unwrap();
    let deposit = permit.seal(&keys, &successor()).unwrap();
    assert!(deposit.submit(&driver, deadline()).await.unwrap());
    let tx = writer(&driver).await;
    assert_eq!(rewrap(&tx, &keys, "old", "new").await.unwrap(), 1);
    assert_eq!(rewrap(&tx, &keys, "old", "new").await.unwrap(), 0);
    tx.commit_if(|| true).await.unwrap();
    assert!(!deposit.submit(&driver, deadline()).await.unwrap());
    let tx = writer(&driver).await;
    let locked = lock(&tx, id).await.unwrap().unwrap();
    assert_eq!(locked.required_key(), "new");
    assert_eq!(locked.identity.issued_key_id, "old");
    let result = locked.successor(&ring(&["new"])).unwrap().unwrap();
    assert_eq!(result.access, "test-access");
    locked.consume().await.unwrap();
    tx.commit_if(|| true).await.unwrap();
}

#[tokio::test]
async fn sender_returning_after_five_minutes_cannot_deposit_even_before_pruning() {
    let (_db, driver) = fixture().await;
    let keys = ring(&["old"]);
    let mut permit = issue(&driver, &keys).await;
    let id = permit.identity.attempt_id;
    let tx = writer(&driver).await;
    // Move the fixture's entire issuance timeline, keeping both checked
    // intervals and the sender's bound time exact.
    let stamp = tx
        .query_typed_one(
            "UPDATE main.oauth_refresh_permits
         SET issued_at=issued_at-interval '301 seconds',
             attempt_until=attempt_until-interval '301 seconds',
             accept_until=accept_until-interval '301 seconds'
         WHERE attempt_id=$1 RETURNING issued_at",
            &[(&id, Type::UUID)],
        )
        .await
        .unwrap();
    permit.identity.issued_at = stamp.try_get("issued_at").unwrap();
    tx.commit_if(|| true).await.unwrap();
    let deposit = permit.seal(&keys, &successor()).unwrap();
    assert!(!deposit.submit(&driver, deadline()).await.unwrap());
    let tx = writer(&driver).await;
    let locked = lock(&tx, id).await.unwrap().unwrap();
    assert!(locked.deposit_expired);
    assert!(locked.identity.attempt_until() < locked.now.timestamp());
    assert!(locked.successor(&keys).unwrap().is_none());
    locked.consume().await.unwrap();
    tx.commit_if(|| true).await.unwrap();
    assert!(!deposit.submit(&driver, deadline()).await.unwrap());
}
