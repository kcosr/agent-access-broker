//! Shared application-key setup for trusted HTTP and gateway identity tests.
use super::*;
use agent_access_core::{ApplicationAccessKeyMint, ApplicationTokenMint};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

pub(super) const APP: &str = "synthetic-runner";
pub(super) const KEY_TYPE: &str = "worker";
const REDIRECT: &str = "https://runner.example.test/callback";
const VERIFIER: &str = "synthetic-verifier-verifier-verifier-0123456789";

pub(super) fn configure(config: &mut BrokerConfig, services: &[&str]) {
    let secret =
        PathBuf::from(&config.limits.upload_spool_dir).with_file_name("application-client-secret");
    std::fs::write(&secret, "synthetic-application-client-secret-0123456789").unwrap();
    let csrf = secret.with_file_name("application-csrf-key");
    let pepper = secret.with_file_name("application-password-pepper");
    std::fs::write(&csrf, URL_SAFE_NO_PAD.encode([31_u8; 32])).unwrap();
    std::fs::write(&pepper, URL_SAFE_NO_PAD.encode([32_u8; 32])).unwrap();
    config.browser_auth.enabled = true;
    config.browser_auth.public_origin = Some("https://broker.example.test".into());
    config.browser_auth.csrf_key_ref = Some(format!("file:{}", csrf.display()));
    config.browser_auth.local_password.enabled = true;
    config.browser_auth.local_password.pepper_ref = Some(format!("file:{}", pepper.display()));
    // Reload readiness requires available material even for the test providers.
    for (service, credential) in &mut config.credentials.service {
        for (kind, reference) in [
            ("token", &mut credential.token_ref),
            ("username", &mut credential.username_ref),
        ] {
            if reference
                .as_ref()
                .is_some_and(|reference| reference.starts_with("env:"))
            {
                let path = secret.with_file_name(format!("application-{service}-{kind}"));
                std::fs::write(&path, format!("synthetic-{service}-{kind}")).unwrap();
                *reference = Some(format!("file:{}", path.display()));
            }
        }
    }
    config.access_key_types.insert(
        KEY_TYPE.into(),
        agent_access_core::AccessKeyTypeConfig {
            display_name: "Worker".into(),
            description: None,
            lifetime_options: vec!["1h".into()],
            default_lifetime: "1h".into(),
            self_service: true,
        },
    );
    config.applications.insert(
        APP.into(),
        agent_access_core::ApplicationConfig {
            display_name: "Synthetic runner".into(),
            client_type: agent_access_core::ApplicationClientType::Confidential,
            client_id_url: None,
            client_secret_ref: Some(format!("file:{}", secret.display())),
            redirect_uris: Some(vec![REDIRECT.into()]),
            connect: agent_access_core::ApplicationConnectLevel::ReadWrite,
            allowed_execution_contexts: config
                .execution_context
                .as_ref()
                .map(|value| value.allowed_values.clone())
                .unwrap_or_else(|| vec!["default".into()]),
            allowed_services: Some(services.iter().map(|value| (*value).into()).collect()),
            access_key_types: Some(vec![KEY_TYPE.into()]),
            access_token_ttl: "1h".into(),
            mcp: None,
            refresh_idle_ttl: "90d".into(),
        },
    );
}

pub(super) async fn connect(runtime: &BrokerRuntime, principal: &str) -> ApplicationTokenMint {
    let store = runtime.managed_store().unwrap();
    store
        .set_account_username(principal, principal, "admin")
        .await
        .unwrap()
        .unwrap();
    super::access_key_resolve::allow_access_key_types(store, runtime, principal, &[KEY_TYPE]).await;
    let hasher = runtime.broker_token_hasher().unwrap();
    let registration = runtime.applications().registration(APP).unwrap();
    let request = store
        .create_application_authorization_request(
            hasher,
            &registration,
            &agent_access_core::ApplicationAuthorizationParameters {
                redirect_uri: REDIRECT.into(),
                state: Some("synthetic-state".into()),
                code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes())),
                resource: None,
            },
        )
        .await
        .unwrap();
    let decision = store
        .decide_application_authorization(
            hasher,
            &request,
            principal,
            &|id| runtime.applications().registration(id),
            true,
        )
        .await
        .unwrap();
    let minted = store
        .mint_application_token(
            hasher,
            APP,
            Some(&registration),
            runtime.access_key_types(),
            agent_access_core::ApplicationGrant::AuthorizationCode {
                code: decision.code.as_deref().unwrap(),
                redirect_uri: Some(REDIRECT),
                code_verifier: VERIFIER,
            },
        )
        .await
        .unwrap()
        .unwrap();
    match minted {
        agent_access_core::ApplicationMint::Broker(value) => value,
        _ => panic!("expected initial Broker token"),
    }
}

pub(super) async fn mint(
    runtime: &BrokerRuntime,
    connection: &ApplicationTokenMint,
    broker_tools: bool,
) -> ApplicationAccessKeyMint {
    let minted = runtime
        .managed_store()
        .unwrap()
        .mint_application_token(
            runtime.broker_token_hasher().unwrap(),
            APP,
            runtime.applications().registration(APP).as_ref(),
            runtime.access_key_types(),
            agent_access_core::ApplicationGrant::RefreshToken {
                refresh_token: connection.refresh_token.as_deref().unwrap(),
                target: agent_access_core::ApplicationTokenTarget::AccessKey { broker_tools },
            },
        )
        .await
        .unwrap()
        .unwrap();
    match minted {
        agent_access_core::ApplicationMint::AccessKey(value) => value,
        _ => panic!("expected application key"),
    }
}

pub(super) fn fingerprint(key: &str) -> String {
    format!("sha256:{:x}", Sha256::digest(key.as_bytes()))
}

pub(super) async fn set_read_only(
    runtime: &BrokerRuntime,
    connection: &ApplicationTokenMint,
    read_only: bool,
) {
    let store = runtime.managed_store().unwrap();
    let current = store
        .list_application_access(&connection.access.principal_id)
        .await
        .unwrap()
        .into_iter()
        .find(|access| access.access_id == connection.access.access_id)
        .unwrap();
    store
        .update_application_access(
            &current.principal_id,
            &current.access_id,
            agent_access_core::ApplicationAccessUpdate {
                enabled: None,
                read_only: Some(read_only),
            },
            current.version,
            "admin",
        )
        .await
        .unwrap();
}

/// Observe the production scheduler before changing the pinned identity.
pub(super) async fn wait_for_queue(state: &Arc<ReloadableState>, service: &'static str) {
    let snapshot = state.current();
    let limiter = &state.shared_invocations;
    let epoch = limiter
        .runtime_epoch(|| Arc::ptr_eq(&state.current(), &snapshot))
        .unwrap();
    let max_wait = snapshot
        .runtime
        .configured_invocation_limits()
        .max_wait(service);
    let resolve: crate::ingress::invocation_limits::InvocationLimitResolver = Arc::new(move || {
        let runtime = snapshot.runtime.clone();
        Box::pin(async move {
            runtime
                .effective_invocation_limit("alice", service)
                .await
                .map(|value| value.limit())
        })
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if limiter
                .observe(epoch, "alice", service, max_wait, resolve.clone())
                .await
                .unwrap()
                .invocations
                .queued_requests
                == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("application request must queue before its identity changes");
}
