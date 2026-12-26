//! Detached managed operations retain their snapshot's local audit and spool
//! locks after the caller is cancelled, through the last owner completion.
use super::{TEST_LOCK_HOLDER, fake_config, temp_path};
use crate::handlers::management::common::{
    ManagementAccess, management_context, management_store_call,
};
use crate::state::{AppState, ReloadableState, RuntimeSnapshot};
use agent_access_core::{
    BrokerConfig, BrokerRuntime, IdentityConfig, IdentitySourceConfig, ManagementConfig,
    StateLockFailureKind, StateLockSet, StaticPrincipalConfig,
};
use agent_access_provider::REQUEST_ID_HEADER;
use axum::http::{HeaderMap, HeaderValue};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

/// Signal entry into the async operation and hold it until the test releases it.
struct BlockedWrite {
    started: oneshot::Sender<()>,
    released: oneshot::Receiver<()>,
}

impl BlockedWrite {
    async fn run(self) {
        self.started.send(()).unwrap();
        // A failed test drops the release sender; the write then just ends.
        let _ = self.released.await;
    }
}

/// Submits `write` through one entry point; the returned future is its owner.
type Submit = fn(
    Arc<ReloadableState>,
    Arc<RuntimeSnapshot>,
    BlockedWrite,
) -> Pin<Box<dyn Future<Output = ()> + Send>>;

#[tokio::test]
async fn token_store_write_keeps_the_state_locks_after_the_waiter_is_cancelled() {
    assert_write_keeps_the_state_locks("token-store", |state, snapshot, write| {
        Box::pin(async move {
            let _ = state
                .token_store_call_from_snapshot(snapshot, move |_runtime| async move {
                    write.run().await;
                    Ok(())
                })
                .await;
        })
    })
    .await;
}

#[tokio::test]
async fn managed_policy_write_keeps_the_state_locks_after_the_waiter_is_cancelled() {
    assert_write_keeps_the_state_locks("managed-policy", |state, snapshot, write| {
        Box::pin(async move {
            let _ = state
                .managed_policy_mutation_from_snapshot(snapshot, move |_runtime| async move {
                    write.run().await;
                    Ok(())
                })
                .await;
        })
    })
    .await;
}

#[tokio::test]
async fn import_write_keeps_the_state_locks_after_the_waiter_is_cancelled() {
    assert_write_keeps_the_state_locks("import", |state, snapshot, write| {
        Box::pin(async move {
            let _ = state
                .imported_service_mutation(snapshot, move |runtime| async move {
                    write.run().await;
                    Ok((runtime, ()))
                })
                .await;
        })
    })
    .await;
}

#[tokio::test]
async fn snapshot_store_call_keeps_its_own_state_locks_after_reload_and_cancellation() {
    // Local password, browser-session and OIDC flow writes run on the
    // snapshot their request took, which a reload may replace meanwhile.
    assert_write_keeps_the_state_locks("snapshot-store", |state, snapshot, write| {
        Box::pin(async move {
            state
                .publish_snapshot(RuntimeSnapshot::new(
                    2,
                    "state-lock-lifetime-replacement".into(),
                    snapshot.runtime.clone(),
                    StateLockSet::empty(),
                ))
                .await;
            drop(state);
            let _ = snapshot
                .managed_store_call(move |_store| async move {
                    write.run().await;
                    Ok(())
                })
                .await;
        })
    })
    .await;
}

#[tokio::test]
async fn management_store_write_keeps_the_state_locks_after_the_waiter_is_cancelled() {
    assert_write_keeps_the_state_locks("management", |state, _snapshot, write| {
        Box::pin(async move {
            let mut headers = HeaderMap::new();
            headers.insert(ADMIN_TOKEN_HEADER, HeaderValue::from_static(ADMIN_TOKEN));
            headers.insert(
                REQUEST_ID_HEADER,
                HeaderValue::from_static("state-lock-lifetime"),
            );
            let Ok(context) = management_context(
                &AppState { reloadable: state },
                "127.0.0.1:43210".parse().unwrap(),
                &headers,
                "admin.principals.list",
                ManagementAccess::AdminRead,
            )
            .await
            else {
                panic!("the management request is admitted");
            };
            let _ = management_store_call(&context, move |_store| async move {
                write.run().await;
                Ok(())
            })
            .await;
        })
    })
    .await;
}

#[tokio::test]
async fn current_policy_write_keeps_the_state_locks_after_the_waiter_is_cancelled() {
    assert_write_keeps_the_state_locks("current-policy", |state, _snapshot, write| {
        Box::pin(async move {
            let _ = state
                .managed_policy_mutation(move |_runtime| async move {
                    write.run().await;
                    Ok(())
                })
                .await;
        })
    })
    .await;
}

const ADMIN_TOKEN_HEADER: &str = "X-Agent-Access-Identity-Token";
const ADMIN_TOKEN: &str = "state-lock-lifetime-admin-token";

/// Audit, upload spool and managed store state, and a configured
/// administrator for management requests.
fn lock_lifetime_config(name: &str) -> BrokerConfig {
    let audit_path = temp_path(&format!("state-lock-lifetime-{name}.audit.jsonl"));
    let admin_token = temp_path(&format!("state-lock-lifetime-{name}.admin-token"));
    std::fs::write(&admin_token, ADMIN_TOKEN).unwrap();
    let mut config = fake_config(audit_path.to_str().unwrap());
    config.identity = IdentityConfig {
        trusted_callers: Default::default(),
        mode: "required".into(),
        authority: "toml".into(),
        sources: vec![IdentitySourceConfig {
            name: "bootstrap-admin".into(),
            kind: "static_principals".into(),
            header: ADMIN_TOKEN_HEADER.into(),
            scheme: "raw".into(),
            principals: vec![StaticPrincipalConfig {
                principal: "admin".into(),
                token_refs: vec![format!("file:{}", admin_token.display())],
            }],
        }],
        groups: vec![],
    };
    config.management = ManagementConfig {
        enabled: true,
        admin_principals: vec!["admin".into()],
        allow_classless_admin_identities: true,
        ..ManagementConfig::default()
    };
    config
}

async fn assert_write_keeps_the_state_locks(name: &str, submit: Submit) {
    let config_path = temp_path(&format!("state-lock-lifetime-{name}.toml"));
    let mut config = lock_lifetime_config(name);
    let db = agent_access_core::postgresql::test_support::ManagedFixture::new().await;
    db.configure(&mut config, false);
    let acquire =
        || StateLockSet::acquire_for_config(&config, &config_path, &TEST_LOCK_HOLDER, None);
    let locks = acquire().unwrap();
    let runtime = BrokerRuntime::new(config.clone()).await.unwrap();
    let audit_registry = runtime.audit_registry();
    let snapshot = RuntimeSnapshot::new(1, "state-lock-lifetime".into(), runtime, locks);
    let state = Arc::new(ReloadableState::from_snapshot(
        PathBuf::new(),
        Arc::new(crate::backend_registry()),
        crate::broker_build_status(),
        Arc::clone(&snapshot),
        1024 * 1024,
        Duration::from_secs(1),
        Duration::from_secs(1),
        audit_registry,
    ));
    let (started, write_started) = oneshot::channel();
    let (release_write, released) = oneshot::channel();
    let waiter = tokio::spawn(submit(state, snapshot, BlockedWrite { started, released }));
    tokio::time::timeout(Duration::from_secs(30), write_started)
        .await
        .expect("the write starts")
        .unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    assert_eq!(
        acquire()
            .expect_err("the owner keeps its local locks")
            .kind(),
        StateLockFailureKind::Held
    );
    release_write.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match acquire() {
                Ok(_) => break,
                Err(error) if error.kind() == StateLockFailureKind::Held => {
                    tokio::task::yield_now().await
                }
                Err(error) => panic!("{error}"),
            }
        }
    })
    .await
    .expect("the completed operation released its locks");
}
