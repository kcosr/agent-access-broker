use super::*;
use crate::tests::{TestBroker, managed_lifecycle::Site};
use agent_access_core::postgresql::deployment::{BuildIdentity, ReleaseAction};

// Exercise the checks under real permits with private contact observations.
// Material proofs still belong to the live configuration and key binding.
fn observations(broker: &TestBroker) -> Published {
    Published {
        term: broker.runtime().managed_store().unwrap().term().clone(),
        state: broker.state(),
        public: axum::Router::new(),
        gateway: None,
        checks: Checks::default(),
        requests: Arc::default(),
    }
}

#[test]
fn data_only_failures_require_a_new_renewal_followed_by_a_new_failed_check() {
    let mut streak = Streak::default();
    let previous = Instant::now();
    assert!(streak.failed(Failure::Contact, previous, true));
    let first = streak.first_interruption.unwrap();
    // Delayed acknowledgements of older work and checks already running
    // when the new renewal completed cannot establish a data-only outage.
    for confirmed in [previous, first, first, previous] {
        assert!(streak.failed(Failure::Contact, confirmed, true));
        assert_eq!(streak.failures, 0);
    }
    let newer = first + Duration::from_millis(1);
    for count in 1..=4 {
        assert!(!streak.failed(Failure::Contact, newer, true));
        assert_eq!(streak.failures, count);
    }
    for (kind, verified) in [
        (Failure::Contact, false),
        (Failure::Invalid, true),
        (Failure::Local, true),
    ] {
        let mut streak = Streak::default();
        assert!(!streak.failed(kind, previous, verified));
        assert!(streak.first_interruption.is_none());
        assert_eq!(streak.failures, 1);
    }
}

#[tokio::test]
async fn recovery_cannot_extend_a_scan_or_reuse_invalidated_material() {
    let site = Site::new().await;
    let broker = site.start().await;
    let owner = observations(&broker);
    let permit = owner.term.admit().unwrap();
    let completed = owner.state.current().verified_material_at().unwrap();
    permit.scope(owner.verify()).await.unwrap();
    assert_eq!(
        owner.state.current().verified_material_at(),
        Some(completed)
    );
    assert!(!owner.fresh_integrity(Duration::ZERO));
    assert!(owner.eligible());

    let runtime = broker.runtime();
    let driver = runtime.managed_store().unwrap().driver();
    let local = owner.term.local();
    let request = ReleaseApproval {
        expected: DeploymentApproval::initial(&local).unwrap(),
        candidate: agent_access_core::postgresql::deployment::LocalDeployment {
            build: BuildIdentity::fixture(73),
            ..(*local).clone()
        },
        action: ReleaseAction::AdmitBidirectionalPatchV1,
    };
    let approval = permit
        .scope(owner.approve_release(driver, &request))
        .await
        .unwrap();
    assert_eq!(
        approval.admission_revision,
        request.expected.admission_revision + 1
    );
    assert!(owner.eligible());
    assert_eq!(
        owner.state.current().verified_material_at(),
        Some(completed)
    );

    // The same request is now stale. Reject it and require new contact
    // before readiness, without restamping the existing material proof.
    assert!(
        permit
            .scope(owner.approve_release(driver, &request))
            .await
            .is_err()
    );
    assert!(!owner.eligible());
    permit.scope(owner.verify()).await.unwrap();
    assert!(owner.eligible());
    assert_eq!(
        owner.state.current().verified_material_at(),
        Some(completed)
    );

    let client = agent_access_core::postgresql::test_support::test_client(
        runtime.config().postgresql.as_ref().unwrap(),
    )
    .await;
    client
        .batch_execute("CREATE TABLE main.unexpected_material (id bigint PRIMARY KEY)")
        .await
        .unwrap();
    assert!(runtime.managed_integrity().await.is_err());
    client
        .batch_execute("DROP TABLE main.unexpected_material")
        .await
        .unwrap();
    assert!(!owner.fresh_integrity(SWEEP_TTL));
    drop((owner, permit, runtime));
    assert!(broker.stop().await.is_clean());
}

#[tokio::test]
async fn connection_limit_requires_a_verified_login_and_does_not_mask_a_bad_password() {
    let site = Site::new().await;
    let broker = site.start().await;
    let owner = observations(&broker);
    let permit = owner.term.admit().unwrap();
    let runtime = broker.runtime();
    let pg = runtime.config().postgresql.as_ref().unwrap();
    let client = agent_access_core::postgresql::test_support::test_client(pg).await;
    let limited = "ALTER DATABASE broker_test CONNECTION LIMIT 0";
    let open = "ALTER DATABASE broker_test CONNECTION LIMIT -1";
    client.batch_execute(limited).await.unwrap();
    assert!(permit.scope(owner.contact()).await.is_err());
    client.batch_execute(open).await.unwrap();
    assert!(permit.scope(owner.contact()).await.unwrap());
    client.batch_execute(limited).await.unwrap();
    for _ in 0..5 {
        assert!(permit.scope(owner.contact()).await.unwrap());
    }
    // The old login by itself proves nothing if data-lane checks stall.
    client
        .batch_execute("BEGIN; LOCK TABLE main.schema_migrations IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let stalled = permit.scope(owner.contact()).await;
    client.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(stalled, Err(Failure::Contact));
    assert!(
        owner
            .checks
            .contact
            .lock()
            .unwrap()
            .verified(runtime.managed_store().unwrap().driver())
    );
    client.batch_execute(open).await.unwrap();
    assert!(permit.scope(owner.contact()).await.unwrap());
    let path = pg.password_file.as_ref().unwrap();
    let password = std::fs::read(path).unwrap();
    std::fs::write(path, "invalid-test-password").unwrap();
    let refused = permit.scope(owner.contact()).await;
    std::fs::write(path, password).unwrap();
    assert_eq!(refused, Err(Failure::Invalid));
    assert!(
        owner
            .checks
            .contact
            .lock()
            .unwrap()
            .verified_driver
            .is_none()
    );
    client.batch_execute(limited).await.unwrap();
    assert!(permit.scope(owner.contact()).await.is_err());
    client.batch_execute(open).await.unwrap();
    assert!(permit.scope(owner.contact()).await.unwrap());
    drop((owner, permit, runtime));
    assert!(broker.stop().await.is_clean());
}

#[tokio::test]
async fn refused_new_tcp_dials_require_the_same_verified_driver_and_live_data() {
    use std::net::Ipv4Addr;
    use tokio::{
        io::copy_bidirectional,
        net::{TcpListener, TcpStream},
        sync::oneshot,
        task::JoinSet,
    };

    // Reopen the commissioned test deployment through a loopback relay.
    // Stopping only the listener leaves the authenticated TLS streams intact.
    let site = Site::new().await;
    let first = site.start().await;
    let mut config = first.runtime().config().clone();
    assert!(first.stop().await.is_clean());
    let target = config.postgresql.as_ref().unwrap().clone();
    let admin = agent_access_core::postgresql::test_support::test_client(&target).await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    config.postgresql.as_mut().unwrap().port = listener.local_addr().unwrap().port();
    let (stop, mut stopped) = oneshot::channel();
    let relay = tokio::spawn(async move {
        let mut streams = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stopped => return streams,
                accepted = listener.accept() => {
                    let (mut inbound, _) = accepted.unwrap();
                    streams.spawn(async move {
                        let mut outbound = TcpStream::connect((Ipv4Addr::LOCALHOST, target.port))
                            .await.unwrap();
                        let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
                    });
                }
            }
        }
    });
    let broker = timeout(
        Duration::from_secs(40),
        TestBroker::start_with(TestBroker::config_builder(&config).body_hard_cap(4096)),
    )
    .await
    .expect("the owner reopens through the relay");
    let owner = observations(&broker);
    let cold = observations(&broker);
    let other = observations(&broker);
    let permit = owner.term.admit().unwrap();
    assert!(permit.scope(owner.contact()).await.unwrap());
    assert!(permit.scope(other.contact()).await.unwrap());
    other.checks.contact.lock().unwrap().verified_driver =
        Some(Driver::new(config.postgresql.as_ref().unwrap()));
    stop.send(()).unwrap();
    let mut streams = relay.await.unwrap();
    assert!(permit.scope(cold.contact()).await.is_err());
    assert!(permit.scope(other.contact()).await.is_err());
    for _ in 0..3 {
        assert!(permit.scope(owner.contact()).await.unwrap());
        assert!(matches!(
            owner.checks.contact.lock().unwrap().last_success,
            Some(PhysicalProbe::DialUnavailable)
        ));
    }

    // A single local dependency failure must not turn a refused new dial
    // into a requirement to replace healthy authenticated connections.
    let last_contact = || {
        owner
            .checks
            .contact
            .lock()
            .unwrap()
            .latest
            .as_ref()
            .unwrap()
            .at
    };
    let before = last_contact();
    let token = std::path::Path::new(
        config.credentials.service["fake"]
            .token_ref
            .as_deref()
            .unwrap()
            .strip_prefix("file:")
            .unwrap(),
    );
    let missing = token.with_extension("unavailable");
    std::fs::rename(token, &missing).unwrap();
    let unavailable = permit.scope(owner.contact()).await;
    let ready = permit.scope(owner.ready()).await;
    std::fs::rename(&missing, token).unwrap();
    assert_eq!(unavailable, Err(Failure::Local));
    assert!(!ready);
    assert_eq!(last_contact(), before);
    assert!(permit.scope(owner.contact()).await.unwrap());
    // The failure threshold can withdraw readiness without discarding
    // the login. A full successful dependency check is still required.
    owner.checks.contact.lock().unwrap().latest = None;
    assert!(!owner.eligible());
    assert!(permit.scope(owner.contact()).await.unwrap());
    let before = last_contact();
    admin
        .batch_execute("BEGIN; LOCK TABLE main.schema_migrations IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let stalled = permit.scope(owner.contact()).await;
    admin.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(stalled, Err(Failure::Contact));
    assert_eq!(last_contact(), before);
    assert!(
        owner
            .checks
            .contact
            .lock()
            .unwrap()
            .verified(broker.runtime().managed_store().unwrap().driver())
    );
    // Even with a verified login, losing every established socket prevents
    // the pooled authority check and must never refresh contact.
    let proof = owner.state.current().verified_material_at().unwrap();
    streams.shutdown().await;
    assert_eq!(permit.scope(owner.contact()).await, Err(Failure::Contact));
    assert_eq!(permit.scope(owner.scan()).await, Err(Failure::Contact));
    // A cold local probe can still succeed. Neither the old contact nor
    // the last successful integrity pass acquires a newer timestamp.
    assert!(owner.checks.cheap.lock().await.is_none());
    assert!(permit.scope(owner.ready()).await);
    assert_eq!(owner.state.current().verified_material_at(), Some(proof));
    assert_eq!(last_contact(), before);
    drop((owner, other, cold, permit));
    assert!(broker.stop().await.is_clean());
}
