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
        assert_eq!(
            deposit.submit(&driver, deadline()).await.unwrap(),
            if commit {
                DepositStatus::Refused
            } else {
                DepositStatus::Accepted
            }
        );
        // Losing the acknowledgement and retrying with the same sealed
        // bytes confirms an existing receipt without another insert.
        assert_eq!(
            deposit.submit(&driver, deadline()).await.unwrap(),
            if commit {
                DepositStatus::Refused
            } else {
                DepositStatus::Accepted
            }
        );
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
        assert_eq!(
            deposit.submit(&driver, deadline()).await.unwrap(),
            DepositStatus::Refused
        );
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
    assert_eq!(
        deposit.append(&sender).await.unwrap(),
        DepositStatus::Accepted
    );
    let tx = writer(&driver).await;
    assert!(lock(&tx, id).await.unwrap().is_none());
    tx.commit_if(|| true).await.unwrap();
    sender.commit().await.unwrap();

    deposit.envelope.ciphertext[0] ^= 1;
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Refused
    );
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
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Refused
    );
    deposit.capability[0] ^= 1;
    deposit.identity.binding.generation += 1;
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Refused
    );
    deposit.identity.binding.generation -= 1;
    deposit.identity.binding.family_id.push('x');
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Refused
    );
    deposit.identity.binding.family_id.pop();
    deposit.envelope.ciphertext[0] ^= 1;
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Accepted
    );
    let tx = writer(&driver).await;
    let record = lock(&tx, id).await.unwrap().unwrap();
    assert!(matches!(record.successor(&ring), Err(Error::Invalid)));
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn rewrap_pages_advance_past_a_locked_receipt_without_retiring_its_issuing_key() {
    let (db, driver) = fixture().await;
    let keys = ring(&["old", "new"]);
    let mut ids = Vec::new();
    for _ in 0..3 {
        let permit = issue(&driver, &keys).await;
        ids.push(permit.identity.attempt_id);
        let deposit = permit.seal(&keys, &successor()).unwrap();
        assert_eq!(
            deposit.submit(&driver, deadline()).await.unwrap(),
            DepositStatus::Accepted
        );
    }
    ids.sort();
    let mut db_client = crate::postgresql::test_support::test_client(db.config()).await;
    let sender = db_client.transaction().await.unwrap();
    sender
        .query_one(
            "SELECT 1 FROM main.oauth_refresh_permits WHERE attempt_id=$1 FOR UPDATE",
            &[&ids[1]],
        )
        .await
        .unwrap();
    let tx = writer(&driver).await;
    let page = rewrap(&tx, &keys, "old", "new", None, 2).await.unwrap();
    assert_eq!(page, (Some(ids[1]), 2, 1));
    tx.commit_if(|| true).await.unwrap();
    let tx = writer(&driver).await;
    let next = rewrap(&tx, &keys, "old", "new", page.0, 2).await.unwrap();
    assert_eq!(next, (Some(ids[2]), 1, 1));
    tx.commit_if(|| true).await.unwrap();
    sender.rollback().await.unwrap();
    let tx = writer(&driver).await;
    let retry = rewrap(&tx, &keys, "old", "new", None, 2).await.unwrap();
    assert_eq!(retry, (Some(ids[1]), 1, 1));
    for id in ids {
        let received = lock(&tx, id).await.unwrap().unwrap();
        assert_eq!(received.identity.issued_key_id, "old");
        assert_eq!(received.required_key(), "new");
        assert!(received.successor(&ring(&["new"])).unwrap().is_some());
    }
    tx.commit_if(|| true).await.unwrap();
}

#[tokio::test]
async fn rewrap_summary_counts_a_locked_receipt_and_retries_only_that_receipt() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let keys = ring(&["old", "new"]);
    let mut ids = Vec::new();
    for _ in 0..2 {
        let permit = issue(store.driver(), &keys).await;
        let deposit = permit.seal(&keys, &successor()).unwrap();
        ids.push(deposit.attempt_id());
        assert_eq!(
            deposit.submit(store.driver(), deadline()).await.unwrap(),
            DepositStatus::Accepted
        );
    }
    ids.sort();
    let mut client = store.pg_client().await;
    let sender = client.transaction().await.unwrap();
    sender
        .query_one(
            "SELECT 1 FROM main.oauth_refresh_permits WHERE attempt_id=$1 FOR UPDATE",
            &[&ids[0]],
        )
        .await
        .unwrap();

    let summary = store
        .rewrap_credentials(&keys, "old", "new", "admin")
        .await
        .unwrap();
    assert_eq!((summary.rewrapped, summary.conflicts), (1, 1));
    let rows = sender
        .query(
            "SELECT key_id FROM main.oauth_refresh_results ORDER BY attempt_id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, &str>(0), "old");
    assert_eq!(rows[1].get::<_, &str>(0), "new");
    sender.rollback().await.unwrap();

    let retry = store
        .rewrap_credentials(&keys, "old", "new", "admin")
        .await
        .unwrap();
    assert_eq!((retry.rewrapped, retry.conflicts), (1, 0));
    assert_eq!(store.active_credential_key_ids().await.unwrap(), ["new"]);

    // An unfilled permit retains its issuing key but has no receipt to skip.
    let _unfilled = issue(store.driver(), &keys).await;
    let empty = store
        .rewrap_credentials(&keys, "old", "new", "admin")
        .await
        .unwrap();
    assert_eq!((empty.rewrapped, empty.conflicts), (0, 0));
    assert_eq!(
        store.active_credential_key_ids().await.unwrap(),
        ["new", "old"]
    );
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
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Accepted
    );
    let tx = writer(&driver).await;
    assert_eq!(
        rewrap(&tx, &keys, "old", "new", None, 1).await.unwrap(),
        (Some(id), 1, 1)
    );
    assert_eq!(
        rewrap(&tx, &keys, "old", "new", None, 1).await.unwrap(),
        (None, 0, 0)
    );
    tx.commit_if(|| true).await.unwrap();
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Refused
    );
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
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Refused
    );
    let tx = writer(&driver).await;
    let locked = lock(&tx, id).await.unwrap().unwrap();
    assert!(locked.deposit_expired);
    assert!(locked.identity.attempt_until() < locked.now.timestamp());
    assert!(locked.successor(&keys).unwrap().is_none());
    locked.consume().await.unwrap();
    tx.commit_if(|| true).await.unwrap();
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Refused
    );
}

#[tokio::test]
async fn only_a_lock_collision_with_the_exact_permit_is_retryable() {
    let (_db, driver) = fixture().await;
    let keys = ring(&["old"]);
    let permit = issue(&driver, &keys).await;
    let id = permit.identity.attempt_id;
    let mut deposit = permit.seal(&keys, &successor()).unwrap();
    let owner = writer(&driver).await;
    assert!(lock(&owner, id).await.unwrap().is_some());
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Busy
    );
    deposit.capability[0] ^= 1;
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Refused
    );
    deposit.capability[0] ^= 1;
    owner.rollback().await.unwrap();
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Accepted
    );
    assert_eq!(
        deposit.submit(&driver, deadline()).await.unwrap(),
        DepositStatus::Accepted
    );
}

#[tokio::test]
async fn sealed_return_survives_a_cancelled_waiter_and_an_outage_longer_than_five_seconds() {
    use crate::oauth::returns::ReturnTasks;
    static CAPACITY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

    let (mut db, driver) = fixture().await;
    let ring = ring(&["old"]);
    let permit = issue(&driver, &ring).await;
    let sealed = permit.seal(&ring, &successor()).unwrap();
    let id = sealed.attempt_id();
    let tasks = ReturnTasks::default();
    db.stop();
    let waiter = tasks
        .submit(driver.clone(), sealed, CAPACITY.try_acquire().unwrap())
        .unwrap();
    // The authorization task and its caller can both exit. No live owner,
    // request, key ring or access tokens are needed to retry this return.
    drop(waiter);
    drop(ring);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(CAPACITY.try_acquire().is_err());
    db.start();
    assert_eq!(tasks.drain(Duration::from_secs(30)).await, 0);
    assert_eq!(CAPACITY.available_permits(), 1);
    let tx = writer(&driver).await;
    let locked = lock(&tx, id).await.unwrap().unwrap();
    assert!(locked.successor(&self::ring(&["old"])).unwrap().is_some());
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn deadline_and_process_shutdown_each_bound_retries_on_a_locked_permit() {
    use crate::oauth::returns::ReturnTasks;
    static CAPACITY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

    let (_db, driver) = fixture().await;
    let ring = ring(&["old"]);
    for close in [false, true] {
        let tasks = ReturnTasks::default();
        let permit = issue(&driver, &ring).await;
        let mut sealed = permit.seal(&ring, &successor()).unwrap();
        let id = sealed.attempt_id();
        let owner = writer(&driver).await;
        assert!(lock(&owner, id).await.unwrap().is_some());
        if !close {
            // Shorten the local deadline only. PostgreSQL would still accept
            // the receipt if the sender continued after this bound.
            sealed.retry_until = Instant::now() + Duration::from_millis(500);
        }
        let waiter = tasks
            .submit(driver.clone(), sealed, CAPACITY.try_acquire().unwrap())
            .unwrap();
        if close {
            assert_eq!(tasks.drain(Duration::from_millis(50)).await, 1);
        }
        assert!(
            !tokio::time::timeout(Duration::from_secs(3), waiter)
                .await
                .unwrap()
                .unwrap()
        );
        assert_eq!(tasks.drain(Duration::from_secs(1)).await, 0);
        assert_eq!(CAPACITY.available_permits(), 1);
        owner.rollback().await.unwrap();
        let tx = writer(&driver).await;
        let locked = lock(&tx, id).await.unwrap().unwrap();
        assert!(locked.successor(&ring).unwrap().is_none());
        tx.rollback().await.unwrap();
        let after_close = issue(&driver, &ring)
            .await
            .seal(&ring, &successor())
            .unwrap();
        assert!(
            tasks
                .submit(driver.clone(), after_close, CAPACITY.try_acquire().unwrap())
                .is_none()
        );
    }
}

#[tokio::test]
async fn lost_return_commit_reply_retries_exactly_the_same_envelope() {
    use crate::{
        managed_store::commit_fault::lose_commit_reply,
        oauth::returns::ReturnTasks,
        postgresql::{driver::FaultRelay, test_support::ManagedFixture},
    };
    static CAPACITY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

    let store = ManagedFixture::new().await.store();
    let ring = ring(&["old"]);
    let permit = issue(store.driver(), &ring).await;
    let sealed = permit.seal(&ring, &successor()).unwrap();
    let id = sealed.attempt_id();
    let old_nonce = sealed.envelope.nonce;
    let relay = FaultRelay::for_config(&store.fixture().config()).await;
    let tasks = ReturnTasks::default();
    let accepted = lose_commit_reply(&store, &relay, "INSERT", async {
        let task = tasks
            .submit(
                relay.driver.clone(),
                sealed,
                CAPACITY.try_acquire().unwrap(),
            )
            .unwrap();
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap()
    })
    .await;
    assert!(accepted);
    let tx = writer(store.driver()).await;
    let locked = lock(&tx, id).await.unwrap().unwrap();
    assert_eq!(locked.envelope.as_ref().unwrap().nonce, old_nonce);
    assert!(locked.successor(&ring).unwrap().is_some());
    tx.rollback().await.unwrap();
}
