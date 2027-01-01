use super::*;
use crate::{
    BrokerTokenClass, BrokerTokenHasher, BrokerTokenIssueRequest, CredentialKeyRing,
    CredentialManagementPurpose, CredentialWriteRequest, IssuedBrokerToken,
    postgresql::test_support::ManagedFixture,
};
use serde_json::json;
use tokio::time::timeout;
use tokio_postgres::Client;
use uuid::Uuid;

struct Fixture {
    store: ManagedStore,
    db: Client,
    token: IssuedBrokerToken,
    hasher: BrokerTokenHasher,
    ring: CredentialKeyRing,
    credential: String,
    version: String,
}

async fn put(store: &ManagedStore, ring: &CredentialKeyRing) -> String {
    store
        .upsert_user_credential(
            ring,
            CredentialWriteRequest {
                owner_principal_id: "alice".into(),
                service: "jira".into(),
                name: "default".into(),
                profile: "jira-cloud-api-token".into(),
                credential_kind: "basic_api_token".into(),
                secret: json!({"username":"alice@example.com", "token":"synthetic"}),
                metadata: json!({}),
                actor: "alice".into(),
            },
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap()
        .credential_id
}

impl Fixture {
    async fn new() -> Self {
        let store = ManagedFixture::new().await.store();
        let db = store.pg_client().await;
        db.batch_execute(
            "INSERT INTO principals
                (principal_id,kind,status,created_at,updated_at,created_by)
             VALUES ('alice','user','active','2001-01-01T00:00:00Z','2001-01-01T00:00:00Z','admin')"
        ).await.unwrap();
        let hasher = BrokerTokenHasher {
            key: Arc::new([7; 32]),
        };
        let token = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".into(),
                    name: "snapshot".into(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly":false,"allowedExecutionContexts":["default"]}),
                    expires_at: None,
                    created_by: "admin".into(),
                },
            )
            .await
            .unwrap();
        let ring = CredentialKeyRing {
            active_key: "k".into(),
            keys: Arc::new([("k".into(), [3; 32])].into()),
        };
        let credential = put(&store, &ring).await;
        let version = db
            .query_one("SELECT material_version FROM credentials", &[])
            .await
            .unwrap()
            .get(0);
        Self {
            store,
            db,
            token,
            hasher,
            ring,
            credential,
            version,
        }
    }

    fn reports(&self, used_at: DateTime<Utc>) -> [Report; 2] {
        let accepted = Instant::now();
        [
            Report {
                key: Key {
                    id: self.token.record.token_id.as_str().into(),
                    version: None,
                },
                used_at,
                accepted,
            },
            Report {
                key: Key {
                    id: self.credential.as_str().into(),
                    version: Some(self.version.as_str().into()),
                },
                used_at,
                accepted,
            },
        ]
    }

    async fn report(&self, used_at: DateTime<Utc>) -> Summary {
        write(
            &self.store,
            self.store.term().admission_generation(),
            &self.reports(used_at),
        )
        .await
        .unwrap()
    }

    async fn stamps(&self) -> (Option<String>, Option<String>) {
        let row = self.db.query_one(
            "SELECT t.last_used_at,c.last_used_at FROM broker_tokens t CROSS JOIN credentials c", &[]
        ).await.unwrap();
        (row.get(0), row.get(1))
    }

    async fn revision(&self) -> (i64, Uuid) {
        let row = self
            .db
            .query_one(
                "SELECT revision,tag FROM main.request_snapshot_revision",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    }

    fn queue(&self) -> &Touches {
        &self.store.binding.touches
    }

    fn start(&self) -> tokio::task::JoinHandle<()> {
        let store = self.store.clone();
        tokio::spawn(async move { store.binding.touches.run(&store).await })
    }
}

#[test]
fn first_use_duplicates_five_minute_boundary_and_bounded_pressure() {
    let now = Instant::now();
    let report = |n: u128, delta| Report {
        key: Key {
            id: Uuid::from_u128(n).to_string().into(),
            version: None,
        },
        used_at: Utc::now(),
        accepted: now + delta,
    };
    let mut queue = Queue::default();
    assert!(queue.push(report(0, Duration::ZERO)));
    for _ in 0..500 {
        assert!(queue.push(report(0, COOLDOWN - Duration::from_nanos(1))));
    }
    assert_eq!(queue.pending.len(), 1);
    queue.pending.clear();
    assert!(queue.push(report(0, COOLDOWN)));
    assert_eq!(queue.pending.len(), 1);
    for n in 1..MAX_PENDING {
        assert!(queue.push(report(n as u128, COOLDOWN)));
    }
    assert!(!queue.push(report(MAX_PENDING as u128, COOLDOWN)));
    assert_eq!(queue.pending.len(), MAX_PENDING);
    queue.pending.clear();
    for n in MAX_PENDING..2 * MAX_RECENT {
        assert!(queue.push(report(n as u128, COOLDOWN)));
        queue.pending.clear();
    }
    assert_eq!(queue.recent.len(), MAX_RECENT);
    assert_eq!(queue.order.len(), MAX_RECENT);
    // Reusing the oldest key while at capacity must not prematurely evict
    // its renewed suppression window and enqueue it twice.
    let key = MAX_RECENT as u128;
    assert!(queue.push(report(key, COOLDOWN * 2)));
    assert!(queue.push(report(2 * key, COOLDOWN * 2)));
    assert!(queue.push(report(key, COOLDOWN * 2)));
    assert_eq!(queue.pending.len(), 2);
}

#[tokio::test]
async fn cached_first_use_is_asynchronous_and_writes_no_authority_revision() {
    let f = Fixture::new().await;
    f.store.refresh_request_snapshot().await.unwrap();
    let revision = f.revision().await;
    for _ in 0..50 {
        let permit = f.store.term().admit().unwrap();
        permit
            .scope(async {
                let (identity, admission) = f
                    .store
                    .resolve_broker_token_for_request(&f.hasher, &f.token.token)
                    .await
                    .unwrap();
                assert_eq!(identity.token_id, f.token.record.token_id);
                let profiles = ["jira-cloud-api-token".to_owned()];
                f.store
                    .test_snapshot_credential_selection(
                        &identity,
                        admission.expect("cached identity"),
                        f.store.resolve_user_credential(
                            &f.ring, "alice", "jira", "default", &profiles,
                        ),
                    )
                    .await
                    .unwrap();
            })
            .await;
    }
    assert_eq!(f.stamps().await, (None, None));
    assert_eq!(f.queue().queue.lock().unwrap().pending.len(), 2);
    let worker = f.start();
    timeout(Duration::from_secs(3), async {
        while !matches!(f.stamps().await, (Some(_), Some(_))) || f.store.term().outstanding() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    assert_eq!(f.revision().await, revision);
    assert_eq!(f.queue().dropped(), 0);
    assert_eq!(f.store.term().outstanding(), 0);
}

#[tokio::test]
async fn exact_interval_and_monotonicity_survive_restart_and_imported_offsets() {
    let f = Fixture::new().await;
    let previous = "2023-07-02T13:00:00.123456789+01:00";
    let start = DateTime::parse_from_rfc3339(previous).unwrap().to_utc();
    f.db.execute(
        "UPDATE credentials SET last_used_at=$1,updated_at='2023-06-01T00:00:00Z'",
        &[&previous],
    )
    .await
    .unwrap();
    f.db.execute("UPDATE broker_tokens SET last_used_at=$1", &[&previous])
        .await
        .unwrap();
    let both = (Some(previous.to_owned()), Some(previous.to_owned()));
    let end = start + chrono::Duration::minutes(5);
    let before = end - chrono::Duration::nanoseconds(1);
    let summary = f.report(before).await;
    assert_eq!(summary.skipped(), 0);
    assert_eq!(summary.cooldowns.len(), 2);
    assert!(
        summary
            .cooldowns
            .iter()
            .all(|left| *left == Some(Duration::from_nanos(1)))
    );
    assert_eq!(f.stamps().await, both);
    assert_eq!(f.report(end).await.cooldowns, vec![Some(COOLDOWN); 2]);
    let advanced = (Some(end.to_rfc3339()), Some(end.to_rfc3339()));
    assert_eq!(f.stamps().await, advanced);
    assert_eq!(f.report(start).await.cooldowns, vec![Some(COOLDOWN); 2]);
    assert_eq!(f.stamps().await, advanced);
}

#[tokio::test]
async fn application_issued_agent_use_updates_the_token_without_bumping_the_revision() {
    let f = Fixture::new().await;
    f.db.batch_execute("UPDATE broker_tokens SET application_access_id='app'")
        .await
        .unwrap();
    let before = f.revision().await;
    let now = Utc::now();
    assert_eq!(f.report(now).await.skipped(), 0);
    assert_eq!(f.stamps().await.0, Some(now.to_rfc3339()));
    assert_eq!(f.revision().await, before);
}

#[tokio::test]
async fn stale_rotated_material_and_ineligible_tokens_cannot_be_touched() {
    let f = Fixture::new().await;
    let old = Utc::now() - chrono::Duration::seconds(15);
    f.db.execute(
        "UPDATE credentials SET last_used_at=$1",
        &[&old.to_rfc3339()],
    )
    .await
    .unwrap();
    assert_eq!(put(&f.store, &f.ring).await, f.credential);
    let version: String =
        f.db.query_one("SELECT material_version FROM credentials", &[])
            .await
            .unwrap()
            .get(0);
    assert_ne!(version, f.version);
    for change in [
        "paused_at='2026-01-01T00:00:00Z',paused_by='admin'",
        "revoked_at='2026-01-01T00:00:00Z',revoked_by='admin'",
        "token_class='admin'",
        "token_class='user_manage'",
        "expires_at='1999-01-01T00:00:00Z'",
        "expires_at='malformed'",
    ] {
        f.db.batch_execute(&format!("UPDATE broker_tokens SET {change}"))
            .await
            .unwrap();
        assert_eq!(f.report(Utc::now()).await.skipped(), 2, "{change}");
        f.db.batch_execute("UPDATE broker_tokens SET paused_at=NULL,paused_by=NULL,revoked_at=NULL,revoked_by=NULL,
                           token_class='agent_invoke',application_access_id=NULL,expires_at=NULL").await.unwrap();
    }
    assert_eq!(f.stamps().await, (None, Some(old.to_rfc3339())));
    let now = Utc::now();
    let mut reports = f.reports(now);
    reports[1].key.version = Some(version.into());
    let generation = f.store.term().admission_generation();
    let summary = write(&f.store, generation, &reports[1..]).await.unwrap();
    assert_eq!(summary.skipped(), 0);
    assert_eq!(f.stamps().await, (None, Some(now.to_rfc3339())));
    f.db.batch_execute("UPDATE credentials SET status='disabled',last_used_at=NULL")
        .await
        .unwrap();
    let summary = write(&f.store, generation, &reports[1..]).await.unwrap();
    assert_eq!(summary.skipped(), 1);
    f.db.batch_execute(
        "UPDATE credentials SET status='active';
         UPDATE principals SET status='disabled' WHERE principal_id='alice'",
    )
    .await
    .unwrap();
    let summary = write(&f.store, generation, &reports).await.unwrap();
    assert_eq!(summary.skipped(), 2);
    assert_eq!(f.stamps().await, (None, None));
}

#[tokio::test]
async fn busy_rows_skip_without_waiting_and_later_live_use_wins() {
    let f = Fixture::new().await;
    let revision = f.revision().await;
    let guard = f.store.begin(Class::Usage).await.unwrap();
    f.db.batch_execute("BEGIN; SELECT token_id FROM broker_tokens FOR UPDATE")
        .await
        .unwrap();
    let now = Utc::now();
    assert_eq!(f.report(now).await.skipped(), 1);
    assert_eq!(f.stamps().await, (None, Some(now.to_rfc3339())));
    let later = now + chrono::Duration::seconds(2);
    f.db.execute(
        "UPDATE broker_tokens SET last_used_at=$1",
        &[&later.to_rfc3339()],
    )
    .await
    .unwrap();
    f.db.batch_execute("COMMIT").await.unwrap();
    assert_eq!(f.report(now).await.cooldowns, vec![Some(COOLDOWN); 2]);
    assert_eq!(
        f.stamps().await,
        (Some(later.to_rfc3339()), Some(now.to_rfc3339()))
    );
    assert_eq!(f.revision().await, revision);
    guard.rollback().await.unwrap();
}

#[tokio::test]
async fn reconfirmation_drops_old_generation_and_the_same_worker_serves_fresh_work() {
    let f = Fixture::new().await;
    let term = f.store.term();
    let stale = term.admit().unwrap();
    f.queue().token(&f.token.record.token_id);
    term.reconfirm();
    let worker = f.start();
    timeout(Duration::from_secs(12), async {
        while !term.accepts_work() || f.queue().dropped() == 0 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    assert_ne!(term.admission_generation(), stale.generation());
    stale.sync_scope(|| f.queue().token(&f.token.record.token_id));
    assert_eq!(f.queue().dropped(), 2);
    assert_eq!(f.stamps().await, (None, None));
    assert!(
        write(&f.store, stale.generation(), &f.reports(Utc::now()))
            .await
            .is_err()
    );
    f.queue().token(&f.token.record.token_id);
    timeout(Duration::from_secs(3), async {
        while f.stamps().await.0.is_none() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn draining_cancels_blocked_usage_without_flushing_or_accepting_more() {
    let f = Fixture::new().await;
    let blocker = f.store.begin(Class::Exclusive).await.unwrap();
    f.queue().token(&f.token.record.token_id);
    let worker = f.start();
    crate::managed_store::tests::wait_for_contender(&blocker).await;
    f.queue().credential(&f.credential, &f.version);
    f.store.term().withdraw();
    f.queue().token(&f.token.record.token_id);
    timeout(Duration::from_secs(2), async {
        while f.queue().dropped() != 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    blocker.rollback().await.unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    assert_eq!(f.stamps().await, (None, None));
    assert_eq!(f.store.term().outstanding(), 0);
}

#[tokio::test]
async fn only_the_matching_database_owner_can_write_queued_reports() {
    let f = Fixture::new().await;
    f.queue().token(&f.token.record.token_id);
    f.queue().credential(&f.credential, &f.version);
    let (generation, batch) = f.queue().take(f.store.term()).unwrap();
    assert_eq!(batch.len(), 2);
    f.db.batch_execute(
        "UPDATE main.broker_ownership SET holder_id=gen_random_uuid(),generation=generation+1
         WHERE singleton",
    )
    .await
    .unwrap();
    assert!(write(&f.store, generation, &batch).await.is_err());
    assert_eq!(f.stamps().await, (None, None));
}

#[tokio::test]
async fn flush_is_bounded_and_writes_only_matching_rows_in_a_mixed_batch() {
    let f = Fixture::new().await;
    let ids: Vec<_> = (0..MAX_BATCH).map(|n| format!("legacy-{n}")).collect();
    f.db.execute(
        "INSERT INTO broker_tokens (token_id,token_hash,principal_id,name,token_class,
            scopes_json,created_at,created_by,revoked_at)
         SELECT id, 'hash-' || id, principal_id, id, token_class, scopes_json,
                created_at, created_by, CASE WHEN n % 2 = 0 THEN created_at END
           FROM broker_tokens CROSS JOIN unnest($1::text[]) WITH ORDINALITY AS b(id,n)",
        &[&ids],
    )
    .await
    .unwrap();
    let before = f.revision().await;
    f.queue().credential(&f.credential, &f.version);
    for id in &ids {
        f.queue().token(id);
        f.queue().token(id);
    }
    f.queue().token(&"x".repeat(MAX_ID_BYTES + 1));
    assert_eq!(f.queue().dropped(), 1);
    let (generation, batch) = f.queue().take(f.store.term()).unwrap();
    assert_eq!(batch.len(), MAX_BATCH);
    let result = write(&f.store, generation, &batch).await.unwrap();
    assert_eq!(result.skipped(), MAX_BATCH / 2 - 1);
    let (_, remainder) = f.queue().take(f.store.term()).unwrap();
    assert_eq!(remainder.len(), 1);
    assert_eq!(
        write(&f.store, generation, &remainder)
            .await
            .unwrap()
            .skipped(),
        1
    );
    assert!(f.queue().take(f.store.term()).is_none());
    let row =
        f.db.query_one(
            "SELECT count(*) FILTER (WHERE last_used_at IS NOT NULL),
                count(*) FILTER (WHERE last_used_at IS NOT NULL AND revoked_at IS NOT NULL),
                (SELECT last_used_at IS NOT NULL FROM credentials)
         FROM broker_tokens",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), (MAX_BATCH / 2) as i64);
    assert_eq!(row.get::<_, i64>(1), 0);
    assert!(row.get::<_, bool>(2));
    assert_eq!(f.revision().await, before);
}

fn warm_discovery(f: &Fixture) -> crate::managed_store::credential_discovery::TokenInspection {
    let profiles = ["jira-cloud-api-token".to_owned()];
    let check = crate::managed_store::credential_discovery::TokenCheck {
        profiles: &profiles,
        requirement: None,
    };
    f.store
        .snapshot_discovery_token(&f.ring, "alice", "jira", &check, Utc::now())
        .expect("the matching clean request snapshot serves discovery")
        .unwrap()
}

#[tokio::test]
async fn warm_credential_selection_refuses_a_malformed_legacy_date() {
    let f = Fixture::new().await;
    f.db.execute(
        "UPDATE credentials SET metadata_json=$1",
        &[&json!({"expiresAt":false}).to_string()],
    )
    .await
    .unwrap();
    f.store.refresh_request_snapshot().await.unwrap();
    let permit = f.store.term().admit().unwrap();
    permit
        .scope(async {
            let (identity, admission) = f
                .store
                .resolve_broker_token_for_request(&f.hasher, &f.token.token)
                .await
                .unwrap();
            f.store
                .test_snapshot_credential_selection(&identity, admission.unwrap(), async {
                    let fact = warm_discovery(&f);
                    assert_eq!(fact.generation.as_ref(), Some(&f.version));
                    assert!(fact.expiration.is_none());
                    assert!(matches!(
                        fact.availability,
                        Err(ManagedStoreError::CredentialInvalid(_))
                    ));
                    assert!(matches!(
                        f.store.snapshot_credential(
                            &f.ring,
                            &["jira-cloud-api-token".to_owned()],
                            "alice",
                            "jira",
                            "default",
                            crate::managed_store::CredentialLookup::Execution(None),
                        ),
                        Err(ManagedStoreError::CredentialInvalid(_))
                    ));
                })
                .await;
        })
        .await;
}

#[tokio::test]
async fn selected_material_checks_snapshot_time_when_wall_time_still_allows_it() {
    let f = Fixture::new().await;
    let deadline = Utc::now() + chrono::Duration::minutes(1);
    f.db.execute(
        "UPDATE credentials SET metadata_json=$1",
        &[&json!({"expiresAt": deadline}).to_string()],
    )
    .await
    .unwrap();
    f.store.refresh_request_snapshot().await.unwrap();
    let permit = f.store.term().admit().unwrap();
    permit
        .scope(async {
            let (identity, admission) = f
                .store
                .resolve_broker_token_for_request(&f.hasher, &f.token.token)
                .await
                .unwrap();
            f.store
                .test_snapshot_credential_selection(&identity, admission.unwrap(), async {
                    let (_, fence) = f
                        .store
                        .resolve_user_credential_with_material_fence(
                            &f.ring,
                            "alice",
                            "jira",
                            "default",
                            &["jira-cloud-api-token".to_owned()],
                            None,
                        )
                        .await
                        .unwrap();
                    assert!(f.store.snapshot_fence_current(&fence).unwrap());
                    {
                        let mut state = f.store.binding.requests.state.write().unwrap();
                        let records = &mut state.view.as_mut().unwrap().records;
                        Arc::get_mut(records).unwrap().origin = deadline;
                    }
                    let fact = warm_discovery(&f);
                    assert_eq!(fact.expiration.unwrap().deadline(), Some(deadline));
                    assert!(matches!(
                        fact.availability,
                        Err(ManagedStoreError::CredentialExpired)
                    ));
                    assert!(fence.validate_current().is_ok());
                    assert!(matches!(
                        f.store.snapshot_fence_current(&fence),
                        Err(ManagedStoreError::CredentialExpired)
                    ));
                })
                .await;
        })
        .await;
}

#[tokio::test]
async fn a_slow_guard_discards_only_the_batch_and_allows_a_fresh_use() {
    let f = Fixture::new().await;
    let blocker = f.store.begin(Class::Exclusive).await.unwrap();
    let epoch = f.store.driver().pool_epoch();
    f.queue().token(&f.token.record.token_id);
    f.queue().credential(&f.credential, &f.version);
    let worker = f.start();
    crate::managed_store::tests::wait_for_contender(&blocker).await;
    timeout(Duration::from_secs(3), async {
        while f.queue().dropped() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(f.queue().dropped(), 2);
    assert_eq!(f.store.driver().pool_epoch(), epoch);
    blocker.rollback().await.unwrap();
    assert_eq!(f.stamps().await, (None, None));
    assert!(f.queue().take(f.store.term()).is_none());
    f.queue().token(&f.token.record.token_id);
    f.queue().credential(&f.credential, &f.version);
    timeout(Duration::from_secs(3), async {
        while !matches!(f.stamps().await, (Some(_), Some(_))) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn only_the_skipped_row_accepts_a_new_report_in_the_same_window() {
    let f = Fixture::new().await;
    f.db.batch_execute("BEGIN; SELECT token_id FROM broker_tokens FOR UPDATE")
        .await
        .unwrap();
    f.queue().token(&f.token.record.token_id);
    f.queue().credential(&f.credential, &f.version);
    let (generation, batch) = f.queue().take(f.store.term()).unwrap();
    let summary = write(&f.store, generation, &batch).await.unwrap();
    assert_eq!(summary.cooldowns, [None, Some(COOLDOWN)]);
    f.db.batch_execute("ROLLBACK").await.unwrap();
    f.queue().finish(generation, &batch, Some(summary));
    assert_eq!(f.queue().dropped(), 1);
    f.queue().token(&f.token.record.token_id);
    f.queue().credential(&f.credential, &f.version);
    let (_, retry) = f.queue().take(f.store.term()).unwrap();
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].key.id.as_ref(), f.token.record.token_id);
    assert!(retry[0].key.version.is_none());
}

#[test]
fn late_batch_cannot_clear_a_newer_suppression_window() {
    let touches = Touches::default();
    let key = Key {
        id: "original".into(),
        version: None,
    };
    let start = Instant::now();
    let report = |accepted| Report {
        key: key.clone(),
        accepted,
        used_at: Utc::now(),
    };
    let old = report(start);
    let later = report(start + COOLDOWN);
    {
        let mut queue = touches.queue.lock().unwrap();
        queue.generation = Some(7);
        assert!(queue.push(report(old.accepted)));
        queue.pending.clear();
        assert!(queue.push(report(later.accepted)));
    }
    touches.finish(7, &[old], None);
    touches.finish(6, &[later], None);
    let queue = touches.queue.lock().unwrap();
    assert_eq!(queue.recent[&key].until, start + 2 * COOLDOWN);
    assert_eq!(queue.pending.len(), 1);
}
