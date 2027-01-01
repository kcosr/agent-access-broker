use super::reads::{
    ISSUE_SEARCH_PATH, PR, assert_read_with_token, issue, page_result, sonar_read_with_token,
};
use super::writes::{COMMENT_PATH, assert_write_requests_with_token, exact_lookup};
use super::*;
use reqwest::Method;

const CONNECTION: &str = "sonar-account";
const CREDENTIAL_PATH: &str = "/v1/credentials/connections/sonar-account";
const VERIFY_PATH: &str = "/v1/credentials/connections/sonar-account/verify";
const PROFILE: &str = "sonarqube-user-token";
const PROFILE_LABEL: &str = "SonarQube User token";
const ADMIN: &str = "fixture-admin";
const OWNER: &str = "exact-agent";
const PEER: &str = "peer-agent";
const OWNER_TOKEN: &str = "fixture-sonar-personal-bearer";
const COMMENT: &str = "issue.comment.add";
const COMMENT_TEXT: &str = "  PRIVATE_PERSONAL_SONAR_COMMENT &=+ ☀  ";

async fn configure_credentials(
    directory: &FixtureDir,
    config: &mut toml::Value,
) -> (Option<ManagedFixture>, [String; 5]) {
    let credentials = config["credentials"].as_table_mut().unwrap();
    credentials.insert(
        "connections".into(),
        toml::Value::try_from(json!({
            (CONNECTION): {"display_name": "SonarQube", "token_profiles": [PROFILE]}
        }))
        .unwrap(),
    );
    credentials.insert(
        "per_user".into(),
        toml::Value::try_from(json!({
            "sonarqube": {"type": "connection", "connection": CONNECTION}
        }))
        .unwrap(),
    );
    config.as_table_mut().unwrap().insert(
        "management".into(),
        toml::Value::try_from(json!({"enabled": true})).unwrap(),
    );
    config["policy"]["resources"].as_array_mut().unwrap().push(
        toml::Value::try_from(json!({
            "id": "operations",
            "resource_type": "sonarqube_project",
            "selector": {"kind": "exact", "value": SECOND_PROJECT},
            "allowed_execution_contexts": ["default"]
        }))
        .unwrap(),
    );
    let owner_and_peer = ["user:exact-agent", "user:peer-agent"];
    let grant = |mode, priority, actions: &[&str], resource| {
        json!({
            "subjects": owner_and_peer,
            "service": "sonarqube",
            "actions": actions,
            "resources": {"resource_ids": [resource]},
            "execution_contexts": ["default"],
            "credential_mode": mode,
            "priority": priority
        })
    };
    config["policy"]["grants"] = toml::Value::try_from([
        grant("per_user", 20, &["project.view", COMMENT], "payments"),
        grant("service", 1, &["project.view", COMMENT], "payments"),
        grant("service", 1, &["project.view"], "operations"),
    ])
    .unwrap();

    let (pg, contexts, hasher) = configure_managed_token_store(directory, config).await;
    let store = pg.store();
    for (principal, role) in [
        (OWNER, PrincipalRole::User),
        (PEER, PrincipalRole::User),
        (ADMIN, PrincipalRole::Admin),
    ] {
        create_fixture_principal(&store, &contexts, principal, role).await;
    }
    let invoke_scopes = json!({
        "readOnly": false,
        "allowedServices": ["sonarqube"],
        "allowedExecutionContexts": ["default"]
    });
    let mut issued = Vec::with_capacity(5);
    for (principal, token_class, scopes) in [
        (OWNER, BrokerTokenClass::AgentInvoke, invoke_scopes.clone()),
        (OWNER, BrokerTokenClass::UserManage, json!({})),
        (PEER, BrokerTokenClass::AgentInvoke, invoke_scopes),
        (PEER, BrokerTokenClass::UserManage, json!({})),
        (ADMIN, BrokerTokenClass::Admin, json!({})),
    ] {
        issued.push(
            store
                .issue_broker_token(
                    &hasher,
                    BrokerTokenIssueRequest {
                        principal_id: principal.into(),
                        name: "SonarQube smoke".into(),
                        token_class,
                        scopes,
                        expires_at: None,
                        created_by: "test".into(),
                    },
                )
                .await
                .unwrap()
                .token,
        );
    }
    (Some(pg), issued.try_into().unwrap())
}

async fn manage_credentials(
    fixture: &SonarFixture,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let request = fixture
        .client
        .request(method, format!("{}{path}", fixture.broker.public_url()))
        .bearer_auth(token)
        .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string());
    let request = match body {
        Some(body) => request.json(&body),
        None => request,
    };
    let response = request.send().await.unwrap();
    (response.status(), response.json().await.unwrap())
}

async fn save_owner_token(fixture: &SonarFixture, owner_manage: &str) -> Value {
    let (status, saved) = manage_credentials(
        fixture,
        owner_manage,
        Method::PUT,
        CREDENTIAL_PATH,
        Some(json!({"profile": PROFILE, "secret": {"token": OWNER_TOKEN}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    saved
}

async fn stored_owner_credential(fixture: &SonarFixture, owner_manage: &str) -> Value {
    let (status, stored) =
        manage_credentials(fixture, owner_manage, Method::GET, CREDENTIAL_PATH, None).await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    stored["result"].clone()
}

async fn verify_owner_project(
    fixture: &SonarFixture,
    caller: &str,
    verify_path: &str,
    inputs: Value,
    upstream: ResponseTemplate,
) -> (StatusCode, Value) {
    let query = [("component", FIRST_PROJECT)];
    let before = fixture.requests().await.len();
    let _mock = sonar_read_with_token(SHOW_PATH, &query, OWNER_TOKEN)
        .respond_with(upstream)
        .mount_as_scoped(&fixture.server)
        .await;
    let result = manage_credentials(fixture, caller, Method::POST, verify_path, Some(inputs)).await;
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), before + 1);
    assert_read_with_token(&requests[before], SHOW_PATH, &query, OWNER_TOKEN);
    result
}

#[tokio::test]
async fn managed_sonar_token_is_provisioned_by_its_owner_and_selected_by_the_winning_grant() {
    let (fixture, [owner_invoke, owner_manage, peer_invoke, peer_manage, _]) =
        SonarFixture::start_configured(&["project.view", COMMENT], configure_credentials).await;
    let (status, targets) = manage_credentials(
        &fixture,
        &owner_manage,
        Method::GET,
        "/v1/credentials/targets",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{targets}");
    let targets = targets["result"].as_array().unwrap();
    assert_eq!(targets.len(), 1, "{targets:?}");
    let target = &targets[0];
    assert_eq!(target["connection"], CONNECTION);
    assert_eq!(target["displayName"], "SonarQube");
    assert_eq!(
        target["consumers"],
        json!([{
            "service": "sonarqube",
            "displayName": "SonarQube",
            "credentialVerificationInputs": ["projectKey"],
            "credentialVerificationSupported": true
        }])
    );
    let profiles = target["tokenProfiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1, "{target}");
    let profile = &profiles[0];
    assert_eq!(profile["profile"], PROFILE);
    assert_eq!(profile["label"], PROFILE_LABEL);
    assert_eq!(profile["credentialKind"], "bearer_token");
    let fields = profile["inputSchema"]["fields"].as_array().unwrap();
    assert_eq!(fields.len(), 1, "{profile}");
    assert_eq!(fields[0]["name"], "token");
    assert_eq!(fields[0]["required"], true);
    assert_eq!(fields[0]["secret"], true);

    let payments = json!({"projectKey": FIRST_PROJECT});
    let (status, missing) = fixture
        .invoke_with_broker_token(&owner_invoke, "project.view", payments.clone())
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    assert_eq!(missing["reasonCode"], "credential_not_found", "{missing}");
    assert!(fixture.requests().await.is_empty());

    let saved = save_owner_token(&fixture, &owner_manage).await;
    assert_eq!(saved["result"]["ownerPrincipal"], OWNER);
    assert_eq!(saved["result"]["connection"], CONNECTION);
    assert_eq!(saved["result"]["profile"], PROFILE);
    assert_eq!(saved["result"]["label"], PROFILE_LABEL);
    assert_eq!(saved["result"]["credentialKind"], "bearer_token");
    assert_eq!(
        saved["result"]["verificationStatus"], "not_verified",
        "{saved}"
    );
    assert!(saved["result"]["lastVerifiedAt"].is_null(), "{saved}");
    assert!(!saved.to_string().contains(OWNER_TOKEN));
    assert!(fixture.requests().await.is_empty());

    let (status, peer_list) =
        manage_credentials(&fixture, &peer_manage, Method::GET, "/v1/credentials", None).await;
    assert_eq!(status, StatusCode::OK, "{peer_list}");
    let peers = peer_list["result"]["connections"].as_array().unwrap();
    assert_eq!(peers.len(), 1, "{peer_list}");
    assert_eq!(peers[0]["connection"], CONNECTION);
    assert!(peers[0]["credential"].is_null(), "{peer_list}");
    assert!(!peer_list.to_string().contains(OWNER_TOKEN));
    let (status, missing) = fixture
        .invoke_with_broker_token(&peer_invoke, "project.view", payments.clone())
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    assert_eq!(missing["reasonCode"], "credential_not_found", "{missing}");
    assert!(fixture.requests().await.is_empty());

    let payments_query = [("component", FIRST_PROJECT)];
    sonar_read_with_token(SHOW_PATH, &payments_query, OWNER_TOKEN)
        .respond_with(ResponseTemplate::new(200).set_body_json(project_show(FIRST_PROJECT)))
        .mount(&fixture.server)
        .await;
    project_request(SECOND_PROJECT)
        .respond_with(ResponseTemplate::new(200).set_body_json(project_show(SECOND_PROJECT)))
        .mount(&fixture.server)
        .await;
    let (status, personal) = fixture
        .invoke_with_broker_token(&owner_invoke, "project.view", payments)
        .await;
    assert_eq!(status, StatusCode::OK, "{personal}");
    assert_eq!(personal["result"]["projectKey"], FIRST_PROJECT);
    let (status, shared) = fixture
        .invoke_with_broker_token(
            &owner_invoke,
            "project.view",
            json!({"projectKey": SECOND_PROJECT}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{shared}");
    assert_eq!(shared["result"]["projectKey"], SECOND_PROJECT);
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 2);
    assert_read_with_token(&requests[0], SHOW_PATH, &payments_query, OWNER_TOKEN);
    assert_show_call(&requests[1], SECOND_PROJECT);

    let key = "personal-issue";
    for (action, inputs) in [
        (
            "issue.transition.apply",
            json!({"projectKey": FIRST_PROJECT, "issueKey": key, "transition": "accept"}),
        ),
        (
            COMMENT,
            json!({"projectKey": SECOND_PROJECT, "issueKey": key, "text": COMMENT_TEXT}),
        ),
    ] {
        let (status, denied) = fixture
            .invoke_with_broker_token(&owner_invoke, action, inputs)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        assert_eq!(denied["reasonCode"], "service_action_denied", "{denied}");
        assert_eq!(fixture.requests().await.len(), 2);
    }

    let row = issue(FIRST_PROJECT, key, Some(PR));
    sonar_read_with_token(ISSUE_SEARCH_PATH, &exact_lookup(key, false), OWNER_TOKEN)
        .respond_with(ResponseTemplate::new(200).set_body_json(page_result(
            1,
            2,
            1,
            vec![row.clone()],
        )))
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path(COMMENT_PATH))
        .and(header("authorization", format!("Bearer {OWNER_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"issue": row})))
        .mount(&fixture.server)
        .await;
    let (status, comment) = fixture
        .invoke_with_broker_token(
            &owner_invoke,
            COMMENT,
            json!({"projectKey": FIRST_PROJECT, "issueKey": key, "text": COMMENT_TEXT}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{comment}");
    assert_eq!(comment["result"]["mutationStatus"], "applied_unverified");
    assert_eq!(
        comment["result"]["safeLocators"],
        json!({"projectKey": FIRST_PROJECT, "issueKey": key})
    );
    assert_write_requests_with_token(
        &fixture.requests().await[2..],
        key,
        COMMENT_PATH,
        ("text", COMMENT_TEXT),
        OWNER_TOKEN,
    );

    let audit = fixture.broker.audit().unwrap();
    for (response, action, mode, connection) in [
        (&personal, "project.view", "per_user", json!(CONNECTION)),
        (&shared, "project.view", "service", Value::Null),
        (&comment, COMMENT, "per_user", json!(CONNECTION)),
    ] {
        let request = response["agentRequestId"].as_str().unwrap();
        let records = audit.require_request(request, "sonarqube", action);
        assert!(
            records.iter().any(|record| {
                record["principal"] == OWNER
                    && record["credentialMode"] == mode
                    && record["credentialConnection"] == connection
            }),
            "{records:?}"
        );
    }
    audit.require_action("broker", "credentials.put");
    let audit_text = audit.text();
    for private in [
        OWNER_TOKEN,
        SONAR_TOKEN,
        owner_invoke.as_str(),
        owner_manage.as_str(),
        "PRIVATE_PERSONAL_SONAR_COMMENT",
    ] {
        assert!(!audit_text.contains(private));
        assert!(!comment.to_string().contains(private));
    }
    fixture.stop().await;
}

#[tokio::test]
async fn verifies_private_project_access_only_for_the_stored_owner_and_personal_grant() {
    let (fixture, [_, owner_manage, _, peer_manage, admin_manage]) =
        SonarFixture::start_configured(&[COMMENT], async |directory, config| {
            let tokens = configure_credentials(directory, config).await;
            config["policy"]["resource_groups"]
                .as_array_mut()
                .unwrap()
                .push(
                    toml::Value::try_from(json!({
                        "id": "personal-projects",
                        "name": "Projects for personal SonarQube calls",
                        "included_resource_ids": ["payments", "operations"],
                        "excluded_resource_ids": ["operations"]
                    }))
                    .unwrap(),
                );
            let grants = config["policy"]["grants"].as_array_mut().unwrap();
            let personal_grant = grants
                .iter_mut()
                .find(|grant| grant["credential_mode"].as_str() == Some("per_user"))
                .unwrap();
            personal_grant["actions"] = toml::Value::try_from([COMMENT]).unwrap();
            personal_grant["resources"] =
                toml::Value::try_from(json!({"resource_group_ids": ["personal-projects"]}))
                    .unwrap();
            let mut admin_grant = personal_grant.clone();
            admin_grant["subjects"] = toml::Value::try_from([format!("user:{ADMIN}")]).unwrap();
            admin_grant["resources"] =
                toml::Value::try_from(json!({"resource_ids": ["operations"]})).unwrap();
            grants.push(admin_grant);
            tokens
        })
        .await;
    let admin_verify_path =
        format!("/v1/admin/principals/{OWNER}/credentials/connections/{CONNECTION}/verify");

    let saved = save_owner_token(&fixture, &owner_manage).await;
    assert_eq!(saved["result"]["verificationStatus"], "not_verified");
    assert!(fixture.requests().await.is_empty());
    for (token, verify_path, inputs, expected_status, expected_reason) in [
        (
            &owner_manage,
            VERIFY_PATH,
            json!({"service": "sonarqube"}),
            StatusCode::BAD_REQUEST,
            "input_invalid",
        ),
        (
            &owner_manage,
            VERIFY_PATH,
            json!({"service": "sonarqube", "repository": "team/app", "projectKey": FIRST_PROJECT}),
            StatusCode::BAD_REQUEST,
            "input_invalid",
        ),
        (
            &peer_manage,
            VERIFY_PATH,
            json!({"service": "sonarqube", "projectKey": SECOND_PROJECT}),
            StatusCode::FORBIDDEN,
            "service_action_denied",
        ),
        (
            &owner_manage,
            VERIFY_PATH,
            json!({"service": "sonarqube", "projectKey": "example:Payments-v2._"}),
            StatusCode::FORBIDDEN,
            "service_action_denied",
        ),
        (
            &peer_manage,
            VERIFY_PATH,
            json!({"service": "sonarqube", "projectKey": FIRST_PROJECT}),
            StatusCode::NOT_FOUND,
            "credential_not_found",
        ),
        (
            &admin_manage,
            admin_verify_path.as_str(),
            json!({"service": "sonarqube", "projectKey": SECOND_PROJECT}),
            StatusCode::FORBIDDEN,
            "service_action_denied",
        ),
    ] {
        let (status, denied) =
            manage_credentials(&fixture, token, Method::POST, verify_path, Some(inputs)).await;
        assert_eq!(status, expected_status, "{denied}");
        assert_eq!(denied["reasonCode"], expected_reason, "{denied}");
        assert_eq!(denied["decision"], "deny", "{denied}");
        assert!(denied.get("result").is_none(), "{denied}");
        assert!(!denied.to_string().contains(OWNER_TOKEN), "{denied}");
        assert!(fixture.requests().await.is_empty());
    }

    let mut public_project = project_show(FIRST_PROJECT);
    public_project["component"]["visibility"] = json!("public");
    let inputs = json!({"service": "sonarqube", "projectKey": FIRST_PROJECT});
    let (status, refused) = verify_owner_project(
        &fixture,
        &owner_manage,
        VERIFY_PATH,
        inputs.clone(),
        ResponseTemplate::new(200).set_body_json(public_project),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["reasonCode"], "input_invalid", "{refused}");
    assert!(refused.get("result").is_none(), "{refused}");
    let refused = refused.to_string();

    for (caller, verify_path, actor, operation, inputs) in [
        (
            &owner_manage,
            VERIFY_PATH,
            OWNER,
            "credentials.verify",
            inputs.clone(),
        ),
        (
            &owner_manage,
            VERIFY_PATH,
            OWNER,
            "credentials.verify",
            json!({"projectKey": FIRST_PROJECT}),
        ),
        (
            &admin_manage,
            admin_verify_path.as_str(),
            ADMIN,
            "admin.credentials.verify",
            inputs,
        ),
    ] {
        let (status, verified) = verify_owner_project(
            &fixture,
            caller,
            verify_path,
            inputs,
            ResponseTemplate::new(200).set_body_json(project_show(FIRST_PROJECT)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{verified}");
        assert_eq!(verified["result"]["ownerPrincipal"], OWNER);
        assert_eq!(
            verified["result"]["credentialId"],
            saved["result"]["credentialId"]
        );
        assert_eq!(verified["result"]["probeService"], "sonarqube");
        assert_eq!(
            verified["result"]["verificationStatus"],
            "upstream_verified"
        );
        assert!(
            verified["result"]["lastVerifiedAt"].as_str().is_some(),
            "{verified}"
        );

        let audit = fixture.broker.audit().unwrap();
        let request_id = verified["requestId"].as_str().unwrap();
        let records = audit.require_request(request_id, "broker", operation);
        let record = records
            .iter()
            .find(|record| {
                record["providerAudit"]["management"]["phase"] == "upstream_verification"
            })
            .unwrap_or_else(|| panic!("no upstream verification audit in {records:?}"));
        assert_eq!(record["principal"], actor);
        assert_eq!(record["decision"], "allow");
        assert_eq!(record["upstreamStatus"], 200);
        let target = &record["providerAudit"]["management"]["target"];
        assert_eq!(target["principal"], OWNER);
        assert_eq!(target["connection"], CONNECTION);
        assert_eq!(target["probeService"], "sonarqube");
        assert_eq!(target["projectKey"], FIRST_PROJECT);
        assert_eq!(
            record["providerAudit"]["verification"]["projectKey"],
            FIRST_PROJECT
        );
        let audit_text = audit.text();
        let verified = verified.to_string();
        for private in [
            OWNER_TOKEN,
            SONAR_TOKEN,
            PRIVATE_UPSTREAM_VALUE,
            caller.as_str(),
        ] {
            assert!(!verified.contains(private));
            assert!(!refused.contains(private));
            assert!(!audit_text.contains(private));
        }
    }
    fixture.stop().await;
}

#[tokio::test]
async fn records_bearer_rejection_and_preserves_verification_when_project_proof_is_inconclusive() {
    let (fixture, [_, owner_manage, _, _, _]) =
        SonarFixture::start_configured(&["project.view"], configure_credentials).await;
    save_owner_token(&fixture, &owner_manage).await;
    let inputs = json!({"service": "sonarqube", "projectKey": FIRST_PROJECT});
    let (status, verified) = verify_owner_project(
        &fixture,
        &owner_manage,
        VERIFY_PATH,
        inputs.clone(),
        ResponseTemplate::new(200).set_body_json(project_show(FIRST_PROJECT)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    let verified = &verified["result"];
    assert_eq!(verified["verificationStatus"], "upstream_verified");
    assert!(verified["lastVerifiedAt"].as_str().is_some(), "{verified}");
    assert_eq!(
        verified["lastVerificationAttemptAt"],
        verified["lastVerifiedAt"]
    );
    assert!(
        verified["lastVerificationErrorCode"].is_null(),
        "{verified}"
    );

    let mut missing_visibility = project_show(FIRST_PROJECT);
    missing_visibility["component"]
        .as_object_mut()
        .unwrap()
        .remove("visibility")
        .unwrap();
    let mut invalid_visibility = project_show(FIRST_PROJECT);
    invalid_visibility["component"]["visibility"] = json!("internal");
    for (upstream, expected_status, reason) in [
        (sonar_error(404), StatusCode::FORBIDDEN, "scope_unresolved"),
        (
            ResponseTemplate::new(200).set_body_json(missing_visibility),
            StatusCode::BAD_GATEWAY,
            "upstream_protocol_failed",
        ),
        (
            ResponseTemplate::new(200).set_body_json(invalid_visibility),
            StatusCode::BAD_GATEWAY,
            "upstream_protocol_failed",
        ),
    ] {
        let (status, inconclusive) = verify_owner_project(
            &fixture,
            &owner_manage,
            VERIFY_PATH,
            inputs.clone(),
            upstream,
        )
        .await;
        assert_eq!(status, expected_status, "{inconclusive}");
        assert_eq!(inconclusive["reasonCode"], reason, "{inconclusive}");
        assert!(inconclusive.get("result").is_none(), "{inconclusive}");
        let stored = stored_owner_credential(&fixture, &owner_manage).await;
        for field in [
            "verificationStatus",
            "lastVerifiedAt",
            "lastVerificationAttemptAt",
            "lastVerificationErrorCode",
        ] {
            assert_eq!(stored[field], verified[field], "{field}: {stored}");
        }
    }

    for (upstream_status, reason) in [(401, "upstream_unauthorized"), (403, "upstream_forbidden")] {
        let saved = save_owner_token(&fixture, &owner_manage).await;
        assert_eq!(saved["result"]["verificationStatus"], "not_verified");
        assert!(saved["result"]["lastVerificationAttemptAt"].is_null());
        assert!(saved["result"]["lastVerificationErrorCode"].is_null());

        let (status, rejected) = verify_owner_project(
            &fixture,
            &owner_manage,
            VERIFY_PATH,
            inputs.clone(),
            sonar_error(upstream_status),
        )
        .await;
        assert_eq!(status, StatusCode::FAILED_DEPENDENCY, "{rejected}");
        assert_eq!(rejected["decision"], "deny", "{rejected}");
        assert_eq!(rejected["reasonCode"], reason, "{rejected}");
        assert!(rejected.get("result").is_none(), "{rejected}");
        let stored = stored_owner_credential(&fixture, &owner_manage).await;
        assert_eq!(stored["credentialId"], saved["result"]["credentialId"]);
        assert_eq!(
            stored["verificationStatus"], "verification_failed",
            "{stored}"
        );
        assert!(
            stored["lastVerificationAttemptAt"]
                .as_str()
                .is_some_and(|timestamp| !timestamp.is_empty()),
            "{stored}"
        );
        assert_eq!(stored["lastVerificationErrorCode"], reason, "{stored}");
        assert!(stored["lastVerifiedAt"].is_null(), "{stored}");
    }
    fixture.stop().await;
}
