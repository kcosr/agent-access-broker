use super::ManagedStore;
use crate::postgresql::driver::FaultRelay;
use tokio::time::{Duration, sleep, timeout};

/// The test server pauses in a deferred trigger. By then the operation,
/// including its transaction receipt, has been sent and COMMIT has reached
/// PostgreSQL. Lose only its encrypted reply and observe that fault before
/// allowing the test to finish. No production transaction hook is needed.
pub(crate) async fn lose_commit_reply<T>(
    store: &ManagedStore,
    relay: &crate::postgresql::driver::FaultRelay,
    event: &'static str,
    operation: impl std::future::Future<Output = T>,
) -> T {
    let table = match event {
        "DELETE" => "main.oauth_refresh_permits",
        "INSERT" => "main.oauth_refresh_results",
        "UPDATE" => "main.oidc_membership_renewals",
        _ => panic!("unsupported test event"),
    };
    let fault = CommitFault::new(store, event, table).await;
    let (result, ()) = tokio::join!(operation, fault.intercept(relay));
    result
}

pub(crate) struct CommitFault {
    observer: tokio_postgres::Client,
    table: &'static str,
}
impl CommitFault {
    pub(super) async fn new(
        store: &ManagedStore,
        event: &'static str,
        table: &'static str,
    ) -> Self {
        Self::install(store.pg_client().await, event, table).await
    }

    pub(crate) async fn install(
        observer: tokio_postgres::Client,
        event: &'static str,
        table: &'static str,
    ) -> Self {
        observer
            .batch_execute(&format!(
                "CREATE FUNCTION main.pause_commit() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN PERFORM pg_advisory_xact_lock(1094795856,910); RETURN NULL; END; $$;
         CREATE CONSTRAINT TRIGGER pause_commit AFTER {event} ON {table}
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION main.pause_commit();
         SELECT pg_advisory_lock(1094795856,910)"
            ))
            .await
            .unwrap();

        Self { observer, table }
    }

    // Use a deferred constraint error to roll back the actual transaction
    // after the driver has sent COMMIT but before the reply can arrive.
    pub(super) async fn reject(self) -> Self {
        self.observer
            .batch_execute(
                "CREATE OR REPLACE FUNCTION main.pause_commit() RETURNS trigger
                 LANGUAGE plpgsql AS $$
                 BEGIN
                   PERFORM pg_advisory_xact_lock(1094795856,910);
                   RAISE EXCEPTION 'fixture rollback' USING ERRCODE='23503';
                 END $$",
            )
            .await
            .unwrap();
        self
    }

    pub(crate) async fn intercept(self, relay: &FaultRelay) {
        let Self { observer, table } = self;
        timeout(Duration::from_secs(5), async {
            while !observer
                .query_one(
                    "SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory'
                    AND classid=1094795856 AND objid=910 AND NOT granted)",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("operation reached deferred COMMIT");
        relay.lose_commit_reply();
        observer
            .batch_execute("SELECT pg_advisory_unlock(1094795856,910)")
            .await
            .unwrap();
        relay.observed().await;
        observer
            .batch_execute(&format!(
                "DROP TRIGGER pause_commit ON {table}; DROP FUNCTION main.pause_commit()"
            ))
            .await
            .unwrap();
    }
}
