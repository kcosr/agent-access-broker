use super::*;
use agent_access_core::{
    CreateResourceRequest, ManagedPolicyGrantCreateRequest, ManagedPolicyGrantStatusRequest,
};

async fn managed_required_action_fixture(audit_path: &Path) -> (Arc<ReloadableState>, String) {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = format!("https://{}", reserved.local_addr().unwrap());
    let (state, _) = managed_gateway_body_fixture("repo.push", None, |config| {
        let gateway = config.gateways.get_mut("gitlab_git").unwrap();
        gateway.upstream_base_url = upstream.clone();
        gateway.allowed_upstream_hosts = vec![format!("{upstream}/**")];
        config.policy.authority = "managed".into();
        config.policy.grants.clear();
        config.policy.resources.clear();
        config.audit = Some(AuditConfig::new(
            agent_access_core::AuditStoreType::Jsonl,
            audit_path.display().to_string(),
        ));
        config
            .gateways
            .get_mut("gitlab_git")
            .unwrap()
            .protocol_fields
            .get_mut("git")
            .unwrap()["deny_ref_patterns"] =
            toml::Value::Array(vec![toml::Value::String("refs/heads/main".into())]);
    })
    .await;
    drop(reserved);
    let snapshot = state.current();
    let runtime = &snapshot.runtime;
    runtime
        .create_managed_resource(CreateResourceRequest {
            id: Some("repository".into()),
            display_name: None,
            browser_url: None,
            resource_type: agent_access_provider::GIT_REPOSITORY_RESOURCE.id().clone(),
            selector: agent_access_provider::ResourceSelector::Exact {
                value: "sip/service".into(),
            },
            allowed_execution_contexts: vec!["default".into()],
            enabled: true,
            attributes: Default::default(),
            created_by: "test".into(),
        })
        .await
        .unwrap();
    let issued = runtime.managed_store().unwrap().issue_broker_token(
        runtime.broker_token_hasher().unwrap(), agent_access_core::BrokerTokenIssueRequest {
            principal_id: "gateway-user".into(), name: "required actions".into(),
            token_class: agent_access_core::BrokerTokenClass::AgentInvoke,
            scopes: json!({"readOnly":false,"allowedExecutionContexts":["default"],"allowedServices":["gitlab_git"]}),
            expires_at: None, created_by: "test".into(),
        }).await.unwrap();
    let authorization = format!(
        "Basic {}",
        BASE64.encode(format!("agent-access:{}", issued.token))
    );
    (state, authorization)
}

async fn add_required_grant(runtime: &BrokerRuntime, id: &str, action: &str) {
    runtime
        .create_managed_policy_grant(ManagedPolicyGrantCreateRequest {
            grant_id: Some(id.into()),
            subjects: vec!["user:gateway-user".into()],
            execution_contexts: vec!["default".into()],
            service: "gitlab_git".into(),
            actions: vec![action.into()],
            resources: agent_access_core::ResourceSelection {
                resource_ids: vec!["repository".into()],
                resource_group_ids: vec![],
            },
            credential_mode: "service".into(),
            priority: None,
            status: None,
            description: None,
            created_by: "test".into(),
        })
        .await
        .unwrap();
}

async fn disable_required_grant(runtime: &BrokerRuntime, id: &str) {
    runtime
        .disable_managed_policy_grant(ManagedPolicyGrantStatusRequest {
            grant_id: id.into(),
            expected_version: 1,
            updated_by: "test".into(),
        })
        .await
        .unwrap();
}

fn required_action_request(authorization: &str, id: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/sip/service.git/git-receive-pack")
        .extension(ConnectInfo(
            "127.0.0.1:41080".parse::<SocketAddr>().unwrap(),
        ))
        .header(HOST, "git.example.test")
        .header(AUTHORIZATION, authorization)
        .header(REQUEST_ID_HEADER, id)
        .header(CONTENT_TYPE, "application/x-git-receive-pack-request")
        .body(body)
        .unwrap()
}

fn tag_and_local_refusal_prefix() -> Vec<u8> {
    let mut prefix = pkt_line(
        format!(
            "{} {} refs/tags/new\0report-status\n",
            "0".repeat(40),
            RECEIVE_PACK_NEW
        )
        .as_bytes(),
    );
    prefix.extend(pkt_line(
        format!("{RECEIVE_PACK_OLD} {RECEIVE_PACK_NEW} refs/heads/main\n").as_bytes(),
    ));
    prefix
}

#[tokio::test]
async fn gateway_required_actions_use_policy_published_during_complete_prefix_reading() {
    // A completed edit during the client-paced prefix affects both actions.
    // In particular, push from an earlier generation cannot be combined with
    // a new tag grant after push has been withdrawn.
    for edit in [
        "add-tag",
        "replace-push-with-tag",
        "remove-tag",
        "disable-resource",
    ] {
        let temp = test_temp_dir();
        let audit_path = temp.join("prefix-policy.jsonl");
        let (state, authorization) = managed_required_action_fixture(&audit_path).await;
        let runtime = state.current().runtime.clone();
        add_required_grant(&runtime, "push", "repo.push").await;
        if matches!(edit, "remove-tag" | "disable-resource") {
            add_required_grant(&runtime, "tag", "repo.tag.create").await;
        }
        let before = runtime.policy_generation();
        let reached = Arc::new(tokio::sync::Notify::new());
        let waiting = reached.clone();
        let (release, tail) = oneshot::channel::<()>();
        let body = Body::from_stream(
            stream::once(async { Ok::<_, io::Error>(Bytes::from(tag_and_local_refusal_prefix())) })
                .chain(stream::once(async move {
                    waiting.notify_one();
                    tail.await.unwrap();
                    Ok::<_, io::Error>(Bytes::from_static(b"0000PACK"))
                })),
        );
        let pending = tokio::spawn(
            build_gateway_router(state.clone()).oneshot(required_action_request(
                &authorization,
                edit,
                body,
            )),
        );
        timeout(Duration::from_secs(10), reached.notified())
            .await
            .unwrap();
        match edit {
            "add-tag" => add_required_grant(&runtime, "tag", "repo.tag.create").await,
            "replace-push-with-tag" => {
                disable_required_grant(&runtime, "push").await;
                add_required_grant(&runtime, "tag", "repo.tag.create").await;
            }
            "remove-tag" => disable_required_grant(&runtime, "tag").await,
            "disable-resource" => {
                runtime
                    .patch_managed_resource(agent_access_core::PatchResourceRequest {
                        id: "repository".into(),
                        expected_version: 1,
                        display_name: None,
                        browser_url: None,
                        resource_type: None,
                        selector: None,
                        allowed_execution_contexts: None,
                        enabled: Some(false),
                        attributes: Default::default(),
                        updated_by: "test".into(),
                    })
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let after = runtime.policy_generation();
        assert!(after > before);
        release.send(()).unwrap();
        let response = timeout(Duration::from_secs(10), pending)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            response.headers()[REASON_CODE_HEADER],
            if edit == "add-tag" {
                "git_ref_denied"
            } else {
                "service_action_denied"
            }
        );
        let _ = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        drain_gateway_test_audit(&runtime).await;
        let records = audit_records(&audit_path);
        let record = records
            .iter()
            .find(|record| record["agentRequestId"] == edit)
            .unwrap();
        assert_eq!(record["policyGeneration"], after);
        if matches!(edit, "replace-push-with-tag" | "disable-resource") {
            assert!(record.get("requiredActions").is_none());
        } else {
            assert_eq!(record["requiredActions"][0]["policyGeneration"], after);
            assert_eq!(
                record["requiredActions"][0]["decision"],
                if edit == "add-tag" { "allow" } else { "deny" }
            );
        }
        assert!(
            !records
                .iter()
                .any(|record| record["providerAudit"]["gateway"]["phase"] == "started")
        );
    }
}

#[tokio::test]
async fn gateway_structurally_incomplete_inventory_never_asserts_supplemental_authority() {
    let temp = test_temp_dir();
    let audit_path = temp.join("incomplete.jsonl");
    let (state, authorization) = managed_required_action_fixture(&audit_path).await;
    let runtime = state.current().runtime.clone();
    add_required_grant(&runtime, "push", "repo.push").await;
    // The valid earlier tag command is not an actionable inventory until every
    // command and the terminating flush are structurally valid.
    for suffix in [b"".as_slice(), b"zzzz", b"0008bad\n0000"] {
        let mut body = tag_and_local_refusal_prefix();
        body.extend(suffix);
        let response = build_gateway_router(state.clone())
            .oneshot(required_action_request(
                &authorization,
                "incomplete-inventory",
                Body::from(body),
            ))
            .await
            .unwrap();
        assert_ne!(
            response.headers()[REASON_CODE_HEADER],
            "service_action_denied"
        );
        let _ = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
    }
    drain_gateway_test_audit(&runtime).await;
    let records = audit_records(&audit_path);
    assert_eq!(records.len(), 3);
    assert!(
        records
            .iter()
            .all(|record| record.get("requiredActions").is_none())
    );
}

#[tokio::test]
async fn gateway_branch_probe_and_tag_keep_admitted_policy_after_preparation() {
    use crate::state::{GatewayDispatchPhase, McpAdmissionBarrier};
    for kind in ["branch", "probe", "tag"] {
        let temp = test_temp_dir();
        let audit_path = temp.join("admitted.jsonl");
        let (state, authorization) = managed_required_action_fixture(&audit_path).await;
        let runtime = state.current().runtime.clone();
        add_required_grant(&runtime, "push", "repo.push").await;
        if kind == "tag" {
            add_required_grant(&runtime, "tag", "repo.tag.create").await;
        }
        let generation = runtime.policy_generation();
        let barrier = Arc::new(McpAdmissionBarrier {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Semaphore::new(0),
        });
        *state.gateway_dispatch_barrier.lock().unwrap() =
            Some((GatewayDispatchPhase::AfterPrepare, barrier.clone()));
        let payload = if kind == "probe" {
            b"0000".to_vec()
        } else {
            receive_pack_payload(
                if kind == "tag" {
                    "0000000000000000000000000000000000000000"
                } else {
                    RECEIVE_PACK_OLD
                },
                RECEIVE_PACK_NEW,
                if kind == "tag" {
                    "refs/tags/new"
                } else {
                    "refs/heads/topic"
                },
                Some("report-status"),
                b"PACK",
            )
        };
        let pending = tokio::spawn(build_gateway_router(state.clone()).oneshot(
            required_action_request(&authorization, kind, Body::from(payload)),
        ));
        timeout(Duration::from_secs(10), barrier.reached.notified())
            .await
            .unwrap();
        disable_required_grant(&runtime, "push").await;
        if kind == "tag" {
            disable_required_grant(&runtime, "tag").await;
        }
        barrier.release.add_permits(1);
        let response = timeout(Duration::from_secs(10), pending)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // The synthetic upstream is deliberately unavailable. A revoked grant
        // must not produce a new policy-generation or authorization refusal.
        assert_ne!(
            response.headers()[REASON_CODE_HEADER],
            "service_action_denied"
        );
        let _ = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        drain_gateway_test_audit(&runtime).await;
        let records = audit_records(&audit_path);
        assert!(
            records
                .iter()
                .any(|record| record["providerAudit"]["gateway"]["phase"] == "started")
        );
        for record in records
            .iter()
            .filter(|record| record["agentRequestId"] == kind)
        {
            assert_eq!(record["policyGeneration"], generation);
            if kind == "tag" {
                assert_eq!(record["requiredActions"][0]["policyGeneration"], generation);
            } else {
                assert!(record.get("requiredActions").is_none());
            }
        }
    }
}
