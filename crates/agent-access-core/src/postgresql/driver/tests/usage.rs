//! Fixed lookups must cross both the PostgreSQL ownership check and the
//! local admission gate before business logic can see the selected row.
use super::{Class, Outcome};
use crate::postgresql::{
    driver::UsageLookup, ownership::OwnershipError, test_support::ManagedFixture,
};
use tokio_postgres::error::SqlState;

pub(super) const SEED: &str = "
    INSERT INTO main.principals (principal_id,kind,status,created_at,updated_at,created_by)
    VALUES ('example','user','active','2026-01-01','2026-01-01','admin');
    INSERT INTO main.broker_tokens
        (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by)
    VALUES ('token','test-hash','example','sample','agent_invoke','[]','2026-01-01','admin');
    INSERT INTO main.principal_service_limits
        (principal_id,service,requests,window_seconds,created_at,created_by,updated_at,updated_by)
    VALUES ('example','sample',42,60,'2026-01-01','admin','2026-01-01','admin');";

pub(super) const TOKEN: UsageLookup<'static> = UsageLookup::BrokerToken("test-hash");
pub(super) const PERSONAL: UsageLookup<'static> = UsageLookup::PersonalCredential {
    principal: "example",
    service: "sample",
    name: "default",
};

#[tokio::test]
async fn a_checked_usage_holds_the_row_without_touching_or_committing_it() {
    let store = ManagedFixture::new().await.store();
    let observer = store.pg_client().await;
    observer.batch_execute(SEED).await.unwrap();
    let permit = store.term().admit().unwrap();
    let driver = store.driver();
    let tx = driver.begin(Class::Usage).await.unwrap();
    let row = permit.checked_usage(&tx, TOKEN).await.unwrap().unwrap();
    assert_eq!(row.get::<_, String>("principal_id"), "example");
    assert!(row.get::<_, Option<String>>("last_used_at").is_none());
    let lock = "SELECT last_used_at FROM main.broker_tokens FOR UPDATE NOWAIT";
    let denied = observer.query_one(lock, &[]).await.unwrap_err();
    assert_eq!(denied.code(), Some(&SqlState::LOCK_NOT_AVAILABLE));
    tx.rollback().await.unwrap();
    let fresh = observer.query_one(lock, &[]).await.unwrap();
    assert!(fresh.get::<_, Option<String>>(0).is_none());

    let tx = driver.begin(Class::Usage).await.unwrap();
    assert!(permit.checked_usage(&tx, PERSONAL).await.unwrap().is_none());
    tx.rollback().await.unwrap();
    let limit = permit
        .service_limit(driver, "example", "sample")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(limit.get::<_, i64>("requests"), 42);
    assert!(
        permit
            .service_limit(driver, "example", "other")
            .await
            .unwrap()
            .is_none()
    );

    let unguarded = driver.begin(Class::Auxiliary).await.unwrap();
    assert!(permit.checked_usage(&unguarded, TOKEN).await.is_err());
    assert_eq!(
        unguarded.commit().await.unwrap_err().outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn lookup_failure_latches_and_cannot_mask_a_failed_authority_check() {
    let store = ManagedFixture::new().await.store();
    let observer = store.pg_client().await;
    observer.batch_execute(SEED).await.unwrap();
    let driver = store.driver();
    let permit = store.term().admit().unwrap();
    let other = store.pg_client().await;
    other
        .batch_execute("BEGIN; SELECT 1 FROM main.broker_tokens FOR UPDATE")
        .await
        .unwrap();
    for expired in [false, true] {
        if expired {
            observer
                .batch_execute("UPDATE main.broker_ownership SET lease_until=clock_timestamp()")
                .await
                .unwrap();
        }
        let tx = driver.begin(Class::Usage).await.unwrap();
        tx.batch_execute("SET LOCAL lock_timeout='80ms'")
            .await
            .unwrap();
        let result = permit.checked_usage(&tx, TOKEN).await;
        if expired {
            assert!(matches!(result, Err(OwnershipError::Replaced)));
            assert!(!permit.can_commit());
        } else {
            let Err(OwnershipError::Driver(error)) = result else {
                panic!("expected the token row lock timeout");
            };
            assert_eq!(error.code(), Some(&SqlState::LOCK_NOT_AVAILABLE));
            assert!(permit.can_commit());
        }
        let error = tx.query_typed_one("SELECT 1", &[]).await.unwrap_err();
        assert_eq!(error.code(), Some(&SqlState::LOCK_NOT_AVAILABLE));
        tx.rollback().await.unwrap();
    }
    other.batch_execute("ROLLBACK").await.unwrap();
}

#[tokio::test]
async fn a_limit_error_discards_the_socket_and_never_turns_into_a_missing_override() {
    let store = ManagedFixture::new().await.store();
    let observer = store.pg_client().await;
    observer.batch_execute(SEED).await.unwrap();
    let permit = store.term().admit().unwrap();
    let driver = store.driver();
    let epoch = driver.pool_epoch();
    observer
        .batch_execute("BEGIN; LOCK TABLE main.principal_service_limits IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let Err(OwnershipError::Driver(error)) =
        permit.service_limit(driver, "example", "sample").await
    else {
        panic!("the limit projection should hit the transaction-local lock timeout");
    };
    assert_eq!(error.code(), Some(&SqlState::LOCK_NOT_AVAILABLE));
    assert_eq!(driver.pools.size(Class::Snapshot), 0);
    assert_eq!(driver.pool_epoch(), epoch);
    observer.batch_execute("ROLLBACK").await.unwrap();
    let row = permit
        .service_limit(driver, "example", "sample")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<_, i64>("requests"), 42);
}

#[tokio::test]
async fn missing_or_mismatched_approval_never_exposes_the_requested_row() {
    for check_limit in [false, true] {
        let store = ManagedFixture::new().await.store();
        let observer = store.pg_client().await;
        observer.batch_execute(SEED).await.unwrap();
        let permit = store.term().admit().unwrap();
        let driver = store.driver();
        let denied = if check_limit {
            observer
                .batch_execute("UPDATE main.deployment_approval SET pending=true")
                .await
                .unwrap();
            permit.service_limit(driver, "example", "sample").await
        } else {
            observer
                .batch_execute("DELETE FROM main.deployment_approval")
                .await
                .unwrap();
            let tx = driver.begin(Class::Usage).await.unwrap();
            let result = permit.checked_usage(&tx, TOKEN).await;
            tx.rollback().await.unwrap();
            result
        };
        assert!(matches!(denied, Err(OwnershipError::Ineligible)));
        assert!(!permit.can_commit());
    }
}
