//! A refusal must return the same backend to its lane, with no open
//! transaction. No supervisor runs here, so no unrelated renewals can mask
//! an abandoned checkout or race the independent lock checks.
use tokio_postgres::types::Type;

use super::*;
use crate::postgresql::deployment::{ReleaseAction, ReleaseApproval};

fn control(driver: &Driver) -> control::Control {
    control::Control {
        driver: driver.clone(),
        process_id: Uuid::new_v4(),
        node_id: "candidate".into(),
        route: None,
        stop: CancellationToken::new(),
    }
}

async fn backend(driver: &Driver, class: Class) -> i32 {
    let tx = driver.begin(class).await.unwrap();
    let row = tx
        .query_typed_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    row.get(0)
}

async fn assert_reusable(observer: &Driver, driver: &Driver, class: Class, pid: i32) {
    // Obtain the exclusive guard and ownership row on a different connection
    // before reusing the original. No cleanup on the next checkout can help.
    let tx = observer.begin(Class::Control).await.unwrap();
    tx.query_typed_one(
        "SELECT singleton FROM main.broker_ownership WHERE singleton FOR UPDATE NOWAIT",
        &[],
    )
    .await
    .unwrap();
    let locks = tx
        .query_typed_one(
            "SELECT count(*) FROM pg_catalog.pg_locks WHERE pid = $1",
            &[(&pid, Type::INT4)],
        )
        .await
        .unwrap();
    assert_eq!(locks.get::<_, i64>(0), 0);
    tx.commit().await.unwrap();
    assert_eq!(backend(driver, class).await, pid);
}

#[tokio::test]
async fn stale_eligibility_and_administrator_refusals_keep_their_backends() {
    let (db, driver, local) = database().await;
    let observer = Driver::new(db.config());
    let mut site = control(&driver);
    let pid = backend(&driver, Class::ControlRead).await;
    let stale = LocalDeployment {
        settings_digest: [2; 32],
        ..local.clone()
    };
    assert!(matches!(
        site.elect(&stale, &mut None).await,
        Err(OwnershipError::Ineligible)
    ));
    assert_reusable(&observer, &driver, Class::ControlRead, pid).await;

    // Fail the acquisition itself after the unlocked poll and schema checks.
    site.node_id.clear();
    assert!(matches!(
        site.elect(&local, &mut None).await,
        Err(OwnershipError::Invalid)
    ));
    assert_reusable(&observer, &driver, Class::Control, pid).await;
    site.node_id = "candidate".into();
    let acquired = site.elect(&local, &mut None).await.unwrap().unwrap();
    let term = Term::new(acquired, Arc::new(local.clone()), site.stop.clone());
    publish(&term);
    assert!(matches!(
        term.validate_reload(&driver, &stale).await,
        Err(OwnershipError::Revision(_))
    ));
    assert_reusable(&observer, &driver, Class::Control, pid).await;
    let reload = term
        .apply_reload(
            &driver,
            Arc::new(stale),
            async { panic!("refused before reconciliation") },
            |_: ()| Ok::<_, ()>(()),
        )
        .await;
    assert!(matches!(
        reload,
        Err(ReloadError::Refused(OwnershipError::Revision(_)))
    ));
    assert!(term.serving());
    assert_reusable(&observer, &driver, Class::Control, pid).await;
    let initial = DeploymentApproval::initial(&local).unwrap();
    let release = ReleaseApproval {
        expected: initial.clone(),
        candidate: local.clone(),
        action: ReleaseAction::RetireOtherBuild,
    };
    assert!(matches!(
        term.apply_release(&driver, &release).await,
        Err(OwnershipError::Ineligible)
    ));
    assert_reusable(&observer, &driver, Class::Control, pid).await;

    // An offline approval is valid in isolation but cannot supersede a live term.
    let data_pid = backend(&driver, Class::Offline).await;
    let next = LocalDeployment {
        configuration_revision: 2,
        ..local
    };
    assert!(matches!(
        initial.approve_offline(&driver, &next).await,
        Err(DeploymentError::Mismatch)
    ));
    assert_reusable(&observer, &driver, Class::Offline, data_pid).await;
    assert_eq!(
        DeploymentApproval::inspect(&driver, initial.deployment_id)
            .await
            .unwrap(),
        initial
    );
}

#[tokio::test]
async fn expired_renewal_readback_status_and_release_leave_no_locks() {
    let (db, driver, local) = database().await;
    let observer = Driver::new(db.config());
    let site = control(&driver);
    let acquired = site.elect(&local, &mut None).await.unwrap().unwrap();
    let term = Term::new(acquired, Arc::new(local.clone()), site.stop.clone());
    publish(&term);
    let pid = backend(&driver, Class::Renewal).await;
    mutate(
        &observer,
        "UPDATE main.broker_ownership SET lease_until=clock_timestamp()",
    )
    .await;
    assert!(matches!(
        site.renew(&term, false, false).await,
        Err(OwnershipError::Replaced)
    ));
    assert_reusable(&observer, &driver, Class::Renewal, pid).await;
    let mut pending = Some(term.id());
    assert!(matches!(
        site.elect(&local, &mut pending).await,
        Err(OwnershipError::Replaced)
    ));
    assert!(pending.is_none());
    assert_reusable(&observer, &driver, Class::Control, pid).await;
    let next = compete(&observer, Uuid::new_v4()).await.unwrap();
    let data_pid = backend(&driver, Class::Read).await;
    assert!(matches!(
        term.status(&driver).await,
        Err(OwnershipError::Replaced)
    ));
    assert!(!term.serving());
    assert_reusable(&observer, &driver, Class::Read, data_pid).await;
    term.retire();
    assert!(matches!(
        site.release(&term, None).await,
        Err(OwnershipError::Replaced)
    ));
    assert_reusable(&observer, &driver, Class::Control, pid).await;
    let tx = observer.begin(Class::ControlRead).await.unwrap();
    check(&tx, next).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn sql_failure_preserves_the_original_error_and_returns_the_offer_backend() {
    let (db, driver, local) = database().await;
    let observer = Driver::new(db.config());
    let id = compete(&driver, Uuid::new_v4()).await.unwrap();
    let offer_pid = backend(&driver, Class::Offer).await;
    let data_pid = backend(&driver, Class::Offline).await;
    mutate(
        &observer,
        "ALTER TABLE main.broker_route_offer RENAME TO unavailable",
    )
    .await;
    assert!(matches!(
        offer::candidate(&driver, id).await,
        Err(OwnershipError::Driver(error))
            if error.code() == Some(&tokio_postgres::error::SqlState::UNDEFINED_TABLE)
    ));
    assert_reusable(&observer, &driver, Class::Offer, offer_pid).await;
    assert!(
        DeploymentApproval::inspect(&driver, local.deployment_id)
            .await
            .is_err()
    );
    assert_reusable(&observer, &driver, Class::Offline, data_pid).await;
}
