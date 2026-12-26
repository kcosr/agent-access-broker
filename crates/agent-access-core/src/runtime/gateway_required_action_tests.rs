use super::*;

const SERVICE: &str = "gitlab_git";
const PUSH: &str = "repo.push";
const TAG: &str = "repo.tag.create";

fn grant(actions: &[&str], resources: &[&str], mode: &str, priority: i32) -> PolicyGrantConfig {
    PolicyGrantConfig {
        subjects: vec!["user:agent-one".into()],
        service: SERVICE.into(),
        actions: actions.iter().map(|value| (*value).into()).collect(),
        resources: resource_selection(resources),
        execution_contexts: None,
        credential_mode: mode.into(),
        priority: Some(priority),
    }
}

async fn fixture(grants: Vec<PolicyGrantConfig>) -> (BrokerRuntime, TempDir, IdentityContext) {
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let token = directory.path().join("token");
    let personal = directory.path().join("personal.json");
    fs::write(&token, "synthetic-service-token").unwrap();
    fs::write(&personal, r#"{"credentials":[]}"#).unwrap();
    let mut config = base_fake_config();
    config.identity =
        static_identity_config("required", &token, "agent-one", vec!["agents".into()]);
    config.credentials.service.insert(
        SERVICE.into(),
        fake_service_credential(format!("file:{}", token.display())),
    );
    config.credentials.per_user.insert(
        SERVICE.into(),
        fake_per_user_credential(personal.to_str().unwrap()),
    );
    let mut gateway = git_gateway_config();
    gateway.credential_modes = vec!["service".into(), "per_user".into()];
    config.gateways.insert(SERVICE.into(), gateway);
    config.policy.grants = grants;
    config.audit = Some(jsonl_audit_config(
        directory.path().join("audit.jsonl").display().to_string(),
    ));
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let identity = runtime.identity_from_principal_groups(
        "agent-one".into(),
        None,
        Some("agent-one".into()),
        vec!["agents".into()],
        None,
        None,
    );
    (runtime, directory, identity)
}

fn operation(identity: IdentityContext, name: &str) -> GovernedOperationContext {
    GovernedOperationContext {
        admission: Some(InvocationAdmissionAudit::admitted(false, 0)),
        ..governed(OperationContext {
            agent_request_id: name.into(),
            broker_request_id: format!("broker-{name}"),
            identity,
            service: SERVICE.into(),
            action: PUSH.into(),
            source: SourceContext::unknown(),
        })
    }
}

fn repository(value: &str) -> ResourceScopes {
    ResourceScopes::from([("repository".into(), vec![value.into()])])
}

fn tags() -> [GatewayRequiredAction; 1] {
    [GatewayRequiredAction::new(TAG)]
}

#[tokio::test]
async fn gateway_required_actions_combine_independent_grants_on_one_target() {
    for separate in [false, true] {
        let grants = if separate {
            vec![
                grant(
                    &[PUSH],
                    &["repository-sip-service", "repository-sip-tool"],
                    "service",
                    0,
                ),
                grant(&[TAG], &["repository-sip-service"], "service", 0),
            ]
        } else {
            vec![
                grant(&[PUSH, TAG], &["repository-sip-service"], "service", 0),
                grant(&[PUSH], &["repository-sip-tool"], "service", 0),
            ]
        };
        let (runtime, _directory, identity) = fixture(grants).await;
        let plan = runtime
            .plan_gateway_operation(
                operation(identity.clone(), "both"),
                repository("sip/service"),
                &tags(),
            )
            .await
            .ok()
            .unwrap();
        assert_eq!(plan.credential_mode, "service");
        let evidence = &plan.finalize_context.required_actions;
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].decision, Decision::Allow);
        assert_eq!(
            evidence[0].policy_generation,
            plan.finalize_context.policy_generation
        );
        assert_eq!(
            evidence[0]
                .matched_grant
                .as_ref()
                .unwrap()
                .policy_generation,
            Some(plan.finalize_context.policy_generation)
        );
        assert!(
            runtime
                .plan_gateway_operation(
                    operation(identity.clone(), "branch"),
                    repository("sip/tool"),
                    &[]
                )
                .await
                .is_ok()
        );
        let denied = runtime
            .plan_gateway_operation(
                operation(identity, "narrow-tag"),
                repository("sip/tool"),
                &tags(),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(denied.status, 403);
        assert_eq!(
            denied.envelope.reason_code,
            Some(ReasonCode::ServiceActionDenied.into())
        );
    }
}

#[tokio::test]
async fn gateway_required_action_winners_never_fall_back_to_a_compatible_mode() {
    for (primary, supplemental) in [("service", "per_user"), ("per_user", "service")] {
        for subject_rank in [false, true] {
            let mut winning = grant(
                &[TAG],
                &["repository-all"],
                supplemental,
                if subject_rank { 0 } else { 10 },
            );
            let mut losing = grant(&[TAG], &["repository-all"], primary, 0);
            if subject_rank {
                losing.subjects = vec!["group:agents".into()];
                losing.priority = Some(100);
                winning.priority = Some(-100);
            }
            let (mut runtime, directory, identity) = fixture(vec![
                grant(&[PUSH], &["repository-all"], primary, 0),
                losing,
                winning,
            ])
            .await;
            // The conflicting winner must not trigger an unrelated provisioning
            // error, even if that mode is no longer configured locally.
            let credentials = Arc::make_mut(&mut runtime.effective_credentials);
            if supplemental == "per_user" {
                credentials.per_user.remove(SERVICE);
            } else {
                credentials.service.remove(SERVICE);
            }
            // Both selected stores are absent. A mismatch must precede any
            // material lookup and must not suggest provisioning the supplement.
            fs::remove_file(directory.path().join("token")).unwrap();
            fs::remove_file(directory.path().join("personal.json")).unwrap();
            let denied = runtime
                .prepare_gateway_operation(
                    operation(identity, "mode-mismatch"),
                    repository("sip/service"),
                    &tags(),
                )
                .await
                .err()
                .unwrap();
            assert_eq!(denied.status, 403);
            assert_eq!(
                denied.envelope.reason.as_deref(),
                Some("Required gateway actions select incompatible credential modes.")
            );
            runtime
                .shutdown_audit(Duration::from_secs(1))
                .await
                .unwrap();
            let records = audit_records(&directory.path().join("audit.jsonl"));
            let record = records.last().unwrap();
            assert_eq!(record["action"], PUSH);
            assert_eq!(record["credentialMode"], primary);
            assert_eq!(record["requiredActions"][0]["credentialMode"], supplemental);
            assert_eq!(record["requiredActions"][0]["decision"], "deny");
            assert_eq!(
                record["requiredActions"][0]["reasonCode"],
                "service_action_denied"
            );
            assert!(
                record["requiredActions"][0]
                    .get("credentialConnection")
                    .is_none()
            );
        }
    }
}

#[tokio::test]
async fn gateway_required_action_obeys_token_ceilings_and_follow_grants() {
    let (runtime, _directory, _) =
        fixture(vec![grant(&[PUSH, TAG], &["repository-all"], "service", 0)]).await;
    for (actions, expected) in [
        (Some(vec![PUSH]), false),
        (Some(vec![TAG]), false),
        (Some(vec![PUSH, TAG]), true),
        (None, true),
    ] {
        let mut caveats = json!({"readOnly":false,"allowedExecutionContexts":["default"],"allowedServices":[SERVICE]});
        if let Some(actions) = actions {
            caveats["serviceRestrictions"] = json!({SERVICE:{"actions":actions}});
        }
        let result = runtime
            .plan_gateway_operation(
                operation(shell_token_identity(caveats), "token-actions"),
                repository("sip/service"),
                &tags(),
            )
            .await;
        assert_eq!(result.is_ok(), expected);
    }
    for caveats in [
        json!({"readOnly":true,"allowedExecutionContexts":["default"],"allowedServices":[SERVICE]}),
        json!({"readOnly":false,"allowedExecutionContexts":["default"],"allowedServices":["fake"]}),
        json!({"readOnly":false,"allowedExecutionContexts":["default"],"allowedServices":[SERVICE],
            "serviceRestrictions":{SERVICE:{"actions":[PUSH,TAG],"resources":{"resourceIds":["repository-sip-tool"],"resourceGroupIds":[]}}}}),
    ] {
        assert!(
            runtime
                .plan_gateway_operation(
                    operation(shell_token_identity(caveats), "token-ceiling"),
                    repository("sip/service"),
                    &tags()
                )
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn gateway_complete_refusal_checks_supplement_before_local_error_without_credential() {
    for allowed in [false, true] {
        let actions = if allowed { vec![PUSH, TAG] } else { vec![PUSH] };
        let (runtime, directory, identity) =
            fixture(vec![grant(&actions, &["repository-all"], "service", 0)]).await;
        fs::remove_file(directory.path().join("token")).unwrap();
        let response = runtime
            .reject_gateway_operation_without_credential(
                operation(identity, "local-refusal"),
                repository("sip/service"),
                &tags(),
                ProviderError::deny(ReasonCode::GitRefDenied, "local ref refused")
                    .with_audit(json!({"requiredActions":[{"action":TAG,"decision":"allow"}]})),
            )
            .await;
        assert_eq!(
            response.envelope.reason_code,
            Some(
                if allowed {
                    ReasonCode::GitRefDenied
                } else {
                    ReasonCode::ServiceActionDenied
                }
                .into()
            )
        );
        runtime
            .shutdown_audit(Duration::from_secs(1))
            .await
            .unwrap();
        let records = audit_records(&directory.path().join("audit.jsonl"));
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0]["requiredActions"][0]["decision"],
            if allowed { "allow" } else { "deny" }
        );
        assert_eq!(
            records[0]["providerAudit"]["admission"]["outcome"],
            "admitted"
        );
    }
}

#[tokio::test]
async fn gateway_required_action_contract_rejects_invalid_requests() {
    let (runtime, _directory, identity) =
        fixture(vec![grant(&[PUSH, TAG], &["repository-all"], "service", 0)]).await;
    for required in [
        vec![GatewayRequiredAction::new("repo.fetch")],
        vec![GatewayRequiredAction::new("foreign.repo.tag.create")],
        vec![
            GatewayRequiredAction::new(TAG),
            GatewayRequiredAction::new(TAG),
        ],
    ] {
        let result = runtime
            .plan_gateway_operation(
                operation(identity.clone(), "bad-requirement"),
                repository("sip/service"),
                &required,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(
            result.envelope.reason_code,
            Some(ReasonCode::BrokerProviderContractFailed.into())
        );
    }
    for scopes in [
        ResourceScopes::new(),
        ResourceScopes::from([(
            "repository".into(),
            vec!["sip/service".into(), "sip/tool".into()],
        )]),
        ResourceScopes::from([("namespace".into(), vec!["sip".into()])]),
    ] {
        assert!(
            runtime
                .validate_gateway_required_actions(SERVICE, PUSH, &scopes, &tags())
                .is_err()
        );
    }
    let mut context = operation(identity, "bad-primary");
    context.operation.action = TAG.into();
    let result = runtime
        .plan_gateway_operation(context, repository("sip/service"), &[])
        .await
        .err()
        .unwrap();
    assert_eq!(
        result.envelope.reason_code,
        Some(ReasonCode::BrokerProviderContractFailed.into())
    );
}

#[tokio::test]
async fn gateway_required_action_audit_survives_started_terminal_and_policy_publication() {
    let grants = vec![grant(&[PUSH, TAG], &["repository-all"], "service", 0)];
    let (runtime, directory, identity) = fixture(grants).await;
    let mut admitted = (*runtime.policy_snapshot()).clone();
    admitted.generation = 17;
    runtime.policy_snapshot.store(Arc::new(admitted));
    let mut prepared = runtime
        .prepare_gateway_operation(
            operation(identity, "one-upload"),
            repository("sip/service"),
            &tags(),
        )
        .await
        .ok()
        .unwrap();
    // A later policy publication does not change this already-admitted request.
    let mut withdrawn = (*runtime.policy_snapshot()).clone();
    withdrawn.generation = 18;
    withdrawn.grants.clear();
    runtime.policy_snapshot.store(Arc::new(withdrawn));
    runtime
        .start_prepared_gateway_operation(
            &mut prepared,
            json!({"gateway":{},"requiredActions":[{"action":"forged"}]}),
        )
        .await
        .unwrap();
    runtime
        .complete_prepared_gateway_operation(prepared, 200, 1, json!({"gateway":{}}))
        .await
        .unwrap();
    runtime
        .shutdown_audit(Duration::from_secs(1))
        .await
        .unwrap();
    let records = audit_records(&directory.path().join("audit.jsonl"));
    assert_eq!(records.len(), 2);
    for record in records {
        assert_eq!(record["action"], PUSH);
        assert_eq!(record["policyGeneration"], 17);
        assert_eq!(record["requiredActions"][0]["policyGeneration"], 17);
        assert_eq!(record["requiredActions"][0]["action"], TAG);
        assert_eq!(record["requiredActions"][0]["decision"], "allow");
    }
}

#[derive(Debug)]
struct SupplementalProbe;
impl GatewayProtocol for SupplementalProbe {
    fn classify(&self, _: GatewayRequestHead<'_>) -> Result<GatewayClassification, ProviderError> {
        unreachable!("verification never classifies a client request")
    }
    fn verification(
        &self,
        _: Option<&str>,
    ) -> Result<Option<Box<dyn GatewayVerificationProbe>>, ProviderError> {
        Ok(Some(Box::new(WriteProbe(GatewayProbeRequest::new(
            TAG,
            repository("sip/service"),
            "sip/service",
            "/sip/service.git/info/refs?service=git-upload-pack",
            1024,
        )))))
    }
}
#[derive(Debug)]
struct WriteProbe(GatewayProbeRequest);
impl GatewayVerificationProbe for WriteProbe {
    fn request(&self) -> &GatewayProbeRequest {
        &self.0
    }
    fn validate_response(
        &self,
        _: u16,
        _: &reqwest::header::HeaderMap,
        _: &[u8],
        _: bool,
    ) -> Result<GatewayProbeStatus, ProviderError> {
        panic!("write-classified verification must be refused before upstream work")
    }
}
#[tokio::test]
async fn gateway_supplemental_verification_probe_is_rejected_by_existing_read_only_guard() {
    let (mut runtime, _directory, identity) =
        fixture(vec![grant(&[PUSH, TAG], &["repository-all"], "service", 0)]).await;
    Arc::make_mut(&mut runtime.gateways).insert(SERVICE.into(), Arc::new(SupplementalProbe));
    let error = runtime
        .preflight_execution_credential_verification(
            SERVICE,
            &identity,
            CredentialVerificationInput {
                repository: Some("sip/service".into()),
            },
        )
        .unwrap_err();
    assert_eq!(
        error.reason_code(),
        ReasonCode::BrokerProviderContractFailed
    );
}

#[tokio::test]
async fn gateway_required_action_preserves_ambiguity_and_required_audit_failure() {
    let (runtime, _directory, identity) = fixture(vec![
        grant(&[PUSH], &["repository-all"], "service", 0),
        grant(&[TAG], &["repository-all"], "service", 0),
        grant(&[TAG], &["repository-all"], "per_user", 10),
    ])
    .await;
    // Publication validation ordinarily rejects this ambiguity; keep the
    // runtime winner check fail-closed if it nevertheless encounters that band.
    let mut ambiguous = (*runtime.config).clone();
    ambiguous.policy.grants[2].priority = Some(0);
    runtime
        .policy_snapshot
        .store(Arc::new(PolicySnapshot::from_config(&ambiguous, 11)));
    let denied = runtime
        .plan_gateway_operation(
            operation(identity, "ambiguous"),
            repository("sip/service"),
            &tags(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(
        denied.envelope.reason.as_deref(),
        Some("ambiguous credential mode precedence")
    );

    let (runtime, directory, identity) =
        fixture(vec![grant(&[PUSH], &["repository-all"], "service", 0)]).await;
    // Refusal accounting still depends on the required audit owner. An unusable
    // sink must win over a missing supplement and a retained protocol refusal.
    fs::create_dir(directory.path().join("audit.jsonl")).unwrap();
    let denied = runtime
        .reject_gateway_operation_without_credential(
            operation(identity, "audit-failed"),
            repository("sip/service"),
            &tags(),
            ProviderError::deny(ReasonCode::GitRefDenied, "local refusal"),
        )
        .await;
    assert_eq!(
        denied.envelope.reason_code,
        Some(ReasonCode::AuditUnavailable.into())
    );
}
