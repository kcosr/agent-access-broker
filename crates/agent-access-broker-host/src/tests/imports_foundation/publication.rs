//! The fixture owns its PostgreSQL term but does not start a monitor.
//! Drive it explicitly so the checked writer always sees the peer first.
use super::*;
use crate::state::{McpAdmissionBarrier, ReloadableState};
use tokio::time::timeout;

async fn administrator(runtime: &BrokerRuntime) -> agent_access_core::IssuedBrokerToken {
    runtime
        .managed_store()
        .unwrap()
        .issue_broker_token(
            &BrokerTokenHasher::load(runtime.config().broker_tokens.as_ref().unwrap()).unwrap(),
            BrokerTokenIssueRequest {
                principal_id: "admin".into(),
                name: "publication".into(),
                token_class: BrokerTokenClass::Admin,
                scopes: json!({}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap()
}

fn pause_before_catch_up(state: &ReloadableState) -> Arc<McpAdmissionBarrier> {
    let barrier = Arc::new(McpAdmissionBarrier {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.before_writer_catch_up.lock().unwrap() = Some(barrier.clone());
    barrier
}

async fn wait_for_rollback(state: &ReloadableState, barrier: &McpAdmissionBarrier) {
    timeout(Duration::from_secs(10), barrier.reached.notified())
        .await
        .expect("writer saw drift");
    assert!(state.portal_publishers.try_lock().is_err());
    assert!(state.policy_mutation_lock.try_lock().is_ok());
}

fn peer_definition() -> ImportedServiceDefinition {
    let mut service = definition();
    service.service = "toolbox".into();
    service
}

async fn monitor(store: &agent_access_core::ManagedStore, state: &ReloadableState) {
    store
        .monitor_policy(
            &state.policy_mutation_lock,
            || state.current().runtime.clone(),
            |runtime, evidence| {
                let Some(next) =
                    state.publish_managed_catalog(&state.current(), runtime, Some(evidence))
                else {
                    return false;
                };
                next.runtime.warn_aggregate_mcp_names();
                true
            },
        )
        .await;
}

#[tokio::test]
async fn import_intent_waits_for_the_policy_observer_and_commits_once() {
    let fixture = fixture().await;
    let broker = import_broker(&fixture.config).await;
    let state = broker.state();
    let runtime = broker.runtime();
    runtime.publish_policy_versions();
    let store = runtime.managed_store().unwrap();
    let admin = administrator(&runtime).await;
    let p = runtime.policy_generation();
    let c = runtime.import_catalog_revision();
    // Simulate a committed peer grant, deliberately without local publication.
    store
        .create_policy_grant(grant("admin", "service"), |_, _, _, _| Ok(()))
        .await
        .unwrap();
    let barrier = pause_before_catch_up(&state);
    let app = broker.app();
    let create = tokio::spawn(async move {
        authed_json_request(
            app,
            Method::POST,
            "/v1/admin/imports",
            "import-after-grant",
            "Authorization",
            format!("Bearer {}", admin.token),
            Some(&json!(peer_definition()).to_string()),
        )
        .await
    });
    wait_for_rollback(&state, &barrier).await;
    assert_eq!(runtime.policy_generation(), p);
    assert_eq!(store.imported_catalog().await.unwrap().revision, c);
    barrier.release.add_permits(1);
    let response = tokio::select! {
        response = timeout(Duration::from_secs(15), create) => response.unwrap().unwrap(),
        () = monitor(store, &state) => panic!("monitor stopped"),
    };
    let status = response.status();
    let body = response_json(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let current = state.current();
    assert_eq!(current.runtime.policy_generation(), p + 1);
    assert_eq!(current.runtime.import_catalog_revision(), c + 1);
    assert_eq!(store.imported_catalog().await.unwrap().revision, c + 1);
    assert!(
        current
            .runtime
            .imported_catalog()
            .service("toolbox")
            .is_some()
    );
}

async fn crossed_catalog_revoke(withdraw_admin: bool) {
    let fixture = fixture().await;
    let broker = import_broker(&fixture.config).await;
    let state = broker.state();
    let initial = state.current();
    initial.runtime.publish_policy_versions();
    let store = initial.runtime.managed_store().unwrap();
    let admin = administrator(&initial.runtime).await;
    let p = initial.runtime.policy_generation();
    let c = initial.runtime.import_catalog_revision();
    // Commit the catalog without installing it. Only the observer can
    // publish this draft in the serving host.
    store
        .create_imported_service(peer_definition(), "admin", |_| Ok(()))
        .await
        .unwrap();
    let barrier = pause_before_catch_up(&state);
    let app = broker.app();
    let deletion = tokio::spawn(async move {
        authed_json_request(
            app,
            Method::DELETE,
            "/v1/admin/policy/grants/import-alice?expectedVersion=1",
            "revoke-after-import",
            "Authorization",
            format!("Bearer {}", admin.token),
            None,
        )
        .await
    });
    wait_for_rollback(&state, &barrier).await;
    assert_eq!(store.policy_revision().await.unwrap().generation, p);
    if withdraw_admin {
        store
            .revoke_broker_token(&admin.record.token_id, "admin")
            .await
            .unwrap();
    }
    barrier.release.add_permits(1);
    let response = tokio::select! {
        response = timeout(Duration::from_secs(15), deletion) => response.unwrap().unwrap(),
        () = monitor(store, &state) => panic!("monitor stopped"),
    };
    let status = response.status();
    let body = response_json(response).await;
    let current = state.current();
    assert!(current.same_lifecycle(&initial));
    assert!(!Arc::ptr_eq(&current, &initial));
    assert_eq!(current.runtime.import_catalog_revision(), c + 1);
    let grant = store.policy_grant("import-alice").await.unwrap();
    if withdraw_admin {
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["reasonCode"], "broker_token_revoked");
        assert_eq!(grant.status, "active");
        assert_eq!(grant.version, 1);
        assert_eq!(current.runtime.policy_generation(), p);
    } else {
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(grant.status, "deleted");
        assert_eq!(grant.version, 2);
        assert_eq!(current.runtime.policy_generation(), p + 1);
    }
    assert_eq!(
        store.policy_revision().await.unwrap().generation,
        current.runtime.policy_generation()
    );
}

#[tokio::test]
async fn grant_delete_resumes_on_the_new_catalog_without_replaying_a_commit() {
    crossed_catalog_revoke(false).await;
}

#[tokio::test]
async fn grant_delete_does_not_resume_with_a_revoked_administrator_token() {
    crossed_catalog_revoke(true).await;
}
