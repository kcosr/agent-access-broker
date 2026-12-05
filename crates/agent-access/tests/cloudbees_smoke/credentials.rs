//! Production Broker credential management against a synthetic controller.
use super::{Cloudbees, IsolatedBroker, RunningBroker, secret_ref, toml_string};
use agent_access_core::{
    BrokerTokenClass, BrokerTokenHasher, BrokerTokenIssueRequest, ConfiguredExecutionContexts,
    ManagedStore, ManagedStoreOpenMode, PrincipalRole, PrincipalWriteRequest,
};
use agent_access_provider::REQUEST_ID_HEADER;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockBuilder, MockServer, Request, ResponseTemplate,
    matchers::{header, method, path, query_param},
};

const SERVICE: &str = "cloudbees_ci";
const CONNECTION: &str = "build-account";
const PROFILE: &str = "cloudbees-ci-api-token";
const OWNER: &str = "ci-agent";
const ADMIN: &str = "ci-admin";
const OWNER_USERNAME: &str = "fixture-cloudbees-user";
const OWNER_TOKEN: &str = "fixture-cloudbees-personal-token";
const PRIVATE_UPSTREAM: &str = "PRIVATE_CLOUDBEES_VERIFICATION_PAYLOAD";
const CONTROLLER: &str = "team-ci";
const ADMIN_CONTROLLER: &str = "ops-ci";
const OWNER_JOB: &str = "payments/feature%2Fverification";
const EXCLUDED_JOB: &str = "payments/excluded";
const SERVICE_ONLY_JOB: &str = "services/maintenance";
const WHO_PATH: &str = "/jenkins/team-ci/whoAmI/api/json";
const JOB_PATH: &str = "/jenkins/team-ci/job/payments/job/feature%252Fverification/api/json";
const CREDENTIAL_PATH: &str = "/v1/credentials/connections/build-account";
const VERIFY_PATH: &str = "/v1/credentials/connections/build-account/verify";

struct Fixture {
    broker: RunningBroker,
    server: MockServer,
    client: Client,
    owner: String,
    admin: String,
}

impl Fixture {
    async fn start() -> Self {
        let server = MockServer::start().await;
        let application = IsolatedBroker::new(
            agent_access_broker::composition().unwrap(),
            agent_access_broker::build_identity(),
        )
        .unwrap();
        let directory = application.directory();
        let mut config: toml::Value = toml::from_str(
            &Cloudbees::ci_agent(&server).document(directory, &application.public_url()),
        )
        .unwrap();
        let store_path = toml_string(directory.join("credentials.sqlite").display());
        let hash_key = URL_SAFE_NO_PAD.encode([44_u8; 32]);
        let hash_ref = secret_ref(directory, "token-hash-key", &hash_key);
        let encryption_key = directory
            .secret_file("encryption-key", URL_SAFE_NO_PAD.encode([45_u8; 32]))
            .unwrap();
        let managed: toml::Table = toml::from_str(&format!(
            r#"
[identity]
mode = "required"
authority = "managed"
[[identity.sources]]
name = "broker"
type = "broker_tokens"
header = "Authorization"
scheme = "Bearer"

[managed_store]
type = "sqlite"
path = {store_path}
auto_migrate = true

[broker_tokens]
hash_key_ref = {hash_ref}

[credential_encryption]
active_key = "fixture"
[[credential_encryption.keys]]
id = "fixture"
provider = "file"
path = {encryption_key}

[management]
enabled = true
"#,
            encryption_key = toml_string(encryption_key.display())
        ))
        .unwrap();
        config.as_table_mut().unwrap().extend(managed);

        let personal: toml::Table = toml::from_str(&format!(
            r#"
[connections.{CONNECTION}]
display_name = "CloudBees CI"
token_profiles = ["{PROFILE}"]

[per_user.{SERVICE}]
type = "connection"
connection = "{CONNECTION}"
"#
        ))
        .unwrap();
        config["credentials"]
            .as_table_mut()
            .unwrap()
            .extend(personal);

        let origin = server.uri();
        let provider = &mut config["providers"][SERVICE];
        provider["allowed_upstream_hosts"] = toml::Value::try_from([
            format!("{origin}/jenkins/{CONTROLLER}/**"),
            format!("{origin}/jenkins/{ADMIN_CONTROLLER}/**"),
        ])
        .unwrap();
        provider["controllers"] = toml::Value::try_from(json!({
            (CONTROLLER): {"base_url": format!("{origin}/jenkins/{CONTROLLER}/")},
            (ADMIN_CONTROLLER): {"base_url": format!("{origin}/jenkins/{ADMIN_CONTROLLER}/")}
        }))
        .unwrap();
        config["policy"] = verification_policy();

        let [owner, admin] = fixture_tokens(&config);
        let broker = application
            .config_document(toml::to_string(&config).unwrap())
            .start()
            .await
            .unwrap_or_else(|error| panic!("{error:#}"));
        upstream_get(WHO_PATH, "authenticated,anonymous")
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "authenticated": true,
                "anonymous": false,
                "name": PRIVATE_UPSTREAM
            })))
            .mount(&server)
            .await;
        Self {
            broker,
            server,
            client: Client::builder().no_proxy().build().unwrap(),
            owner,
            admin,
        }
    }

    async fn request(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = self
            .client
            .request(method, format!("{}{path}", self.broker.public_url()))
            .bearer_auth(token)
            .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string());
        let response = match body {
            Some(body) => request.json(&body),
            None => request,
        }
        .send()
        .await
        .unwrap();
        (response.status(), response.json().await.unwrap())
    }

    async fn save(&self) -> Value {
        let before = self.requests().await.len();
        let (status, response) = self
            .request(
                &self.owner,
                Method::PUT,
                CREDENTIAL_PATH,
                Some(json!({
                    "profile": PROFILE,
                    "secret": {"username": OWNER_USERNAME, "token": OWNER_TOKEN}
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert!(!response.to_string().contains(OWNER_TOKEN), "{response}");
        assert_eq!(self.requests().await.len(), before);
        let saved = &response["result"];
        assert_eq!(saved["ownerPrincipal"], OWNER);
        assert_eq!(saved["credentialKind"], "basic_api_token");
        assert_eq!(saved["verificationStatus"], "not_verified");
        assert!(saved["lastVerificationAttemptAt"].is_null(), "{response}");
        assert!(saved["lastVerificationErrorCode"].is_null(), "{response}");
        saved.clone()
    }

    async fn stored(&self) -> Value {
        let (status, response) = self
            .request(&self.owner, Method::GET, CREDENTIAL_PATH, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        response["result"].clone()
    }

    async fn assert_recorded_failure(
        &self,
        saved: &Value,
        (status, refused): (StatusCode, Value),
        reason: &str,
    ) {
        assert_eq!(status, StatusCode::FAILED_DEPENDENCY, "{refused}");
        assert_eq!(refused["reasonCode"], reason, "{refused}");
        assert_eq!(refused["decision"], "error", "{refused}");
        assert!(refused.get("result").is_none(), "{refused}");
        assert!(!refused.to_string().contains(PRIVATE_UPSTREAM));
        let stored = self.stored().await;
        assert_eq!(stored["credentialId"], saved["credentialId"]);
        assert_eq!(stored["verificationStatus"], "verification_failed");
        assert!(
            stored["lastVerificationAttemptAt"].as_str().is_some(),
            "{stored}"
        );
        assert_eq!(stored["lastVerificationErrorCode"], reason);
        assert!(stored["lastVerifiedAt"].is_null(), "{stored}");
    }

    async fn verify(
        &self,
        caller: &str,
        verify_path: &str,
        job_response: ResponseTemplate,
    ) -> (StatusCode, Value) {
        let before = self.requests().await.len();
        let _job = upstream_get(JOB_PATH, "fullName")
            .respond_with(job_response)
            .mount_as_scoped(&self.server)
            .await;
        let result = self
            .request(
                caller,
                Method::POST,
                verify_path,
                Some(verify_inputs(CONTROLLER, OWNER_JOB)),
            )
            .await;
        let requests = self.requests().await;
        assert_eq!(requests.len(), before + 2, "{result:?}");
        assert_upstream_get(&requests[before], WHO_PATH, "authenticated,anonymous");
        assert_upstream_get(&requests[before + 1], JOB_PATH, "fullName");
        result
    }

    async fn requests(&self) -> Vec<Request> {
        self.server.received_requests().await.unwrap()
    }

    async fn stop(self) {
        self.broker.shutdown();
        assert!(self.broker.join().await.unwrap().is_clean());
    }
}

fn verification_policy() -> toml::Value {
    let resource = |id, kind, value| {
        json!({
            "id": id,
            "resource_type": "cloudbees_ci_job",
            "selector": {"kind": kind, "value": value},
            "allowed_execution_contexts": ["default"]
        })
    };
    let grant = |principal, mode, selection| {
        json!({
            "subjects": [format!("user:{principal}")],
            "service": SERVICE,
            "actions": ["build.log.read"],
            "resources": selection,
            "credential_mode": mode
        })
    };
    toml::Value::try_from(json!({
        "authority": "toml",
        "default_decision": "deny",
        "resources": [
            resource("payments", "namespace", format!("{CONTROLLER}/payments")),
            resource("excluded", "exact", format!("{CONTROLLER}/{EXCLUDED_JOB}")),
            resource("admin-job", "exact", format!("{ADMIN_CONTROLLER}/{OWNER_JOB}")),
            resource("shared-job", "exact", format!("{CONTROLLER}/{SERVICE_ONLY_JOB}"))
        ],
        "resource_groups": [{
            "id": "personal-payments",
            "name": "Personal payments jobs",
            "included_resource_ids": ["payments"],
            "excluded_resource_ids": ["excluded"]
        }],
        "grants": [
            grant(OWNER, "per_user", json!({"resource_group_ids": ["personal-payments"]})),
            grant(OWNER, "service", json!({"resource_ids": ["shared-job"]})),
            grant(ADMIN, "per_user", json!({"resource_ids": ["admin-job", "excluded"]}))
        ]
    }))
    .unwrap()
}

fn fixture_tokens(config: &toml::Value) -> [String; 2] {
    let contexts = ConfiguredExecutionContexts::from_config(None).unwrap();
    let store = ManagedStore::open(
        &config["managed_store"].clone().try_into().unwrap(),
        &contexts,
        ManagedStoreOpenMode::Startup,
    )
    .unwrap();
    let hasher =
        BrokerTokenHasher::load(&config["broker_tokens"].clone().try_into().unwrap()).unwrap();
    [
        (OWNER, PrincipalRole::User, BrokerTokenClass::UserManage),
        (ADMIN, PrincipalRole::Admin, BrokerTokenClass::Admin),
    ]
    .map(|(principal, role, token_class)| {
        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: Default::default(),
                    principal_id: principal.into(),
                    kind: "user".into(),
                    role,
                    self_service_enabled: None,
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "test".into(),
                },
                &contexts,
            )
            .unwrap();
        store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: principal.into(),
                    name: "CloudBees verification smoke".into(),
                    token_class,
                    scopes: json!({}),
                    expires_at: None,
                    created_by: "test".into(),
                },
            )
            .unwrap()
            .token
    })
}

fn owner_authorization() -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{OWNER_USERNAME}:{OWNER_TOKEN}"))
    )
}

fn upstream_get(route: &str, tree: &str) -> MockBuilder {
    Mock::given(method("GET"))
        .and(path(route))
        .and(query_param("tree", tree))
        .and(header("authorization", owner_authorization()))
}

fn assert_upstream_get(request: &Request, route: &str, tree: &str) {
    assert_eq!(request.method.as_str(), "GET");
    assert_eq!(request.url.path(), route);
    assert_eq!(request.headers["authorization"], owner_authorization());
    let query: Vec<_> = request.url.query_pairs().collect();
    assert_eq!(query.len(), 1);
    assert_eq!((query[0].0.as_ref(), query[0].1.as_ref()), ("tree", tree));
    assert!(request.body.is_empty());
}

fn verify_inputs(controller: &str, job: &str) -> Value {
    json!({"service": SERVICE, "controller": controller, "job": job})
}

fn job_reply(job: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(json!({"fullName": job, "displayName": PRIVATE_UPSTREAM}))
}

#[tokio::test]
async fn verifies_job_with_the_owners_token_and_grants_on_both_management_routes() {
    let fixture = Fixture::start().await;
    let admin_base = format!("/v1/admin/principals/{OWNER}/credentials");
    let admin_verify = format!("{admin_base}/connections/{CONNECTION}/verify");
    for (caller, target_path) in [
        (&fixture.owner, "/v1/credentials/targets".to_owned()),
        (&fixture.admin, format!("{admin_base}/targets")),
    ] {
        let (status, targets) = fixture
            .request(caller, Method::GET, &target_path, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{targets}");
        let targets = targets["result"].as_array().unwrap();
        assert_eq!(targets.len(), 1);
        let target = &targets[0];
        assert_eq!(target["connection"], CONNECTION);
        assert_eq!(target["tokenProfiles"][0]["profile"], PROFILE);
        assert_eq!(
            target["consumers"],
            json!([{
                "service": SERVICE,
                "displayName": "CloudBees CI",
                "credentialVerificationSupported": true,
                "credentialVerificationInputs": ["controller", "job"],
                "credentialVerificationControllers": [CONTROLLER]
            }])
        );
    }

    for (caller, verify_path, input, expected, reason) in [
        (
            &fixture.owner,
            VERIFY_PATH,
            json!({"service": SERVICE, "controller": CONTROLLER}),
            StatusCode::BAD_REQUEST,
            "input_invalid",
        ),
        (
            &fixture.owner,
            VERIFY_PATH,
            json!({"service": SERVICE, "job": OWNER_JOB}),
            StatusCode::BAD_REQUEST,
            "input_invalid",
        ),
        (
            &fixture.owner,
            VERIFY_PATH,
            json!({"service": SERVICE, "controller": CONTROLLER, "job": OWNER_JOB, "repository": "team/app"}),
            StatusCode::BAD_REQUEST,
            "input_invalid",
        ),
        (
            &fixture.owner,
            VERIFY_PATH,
            verify_inputs("Team-CI", OWNER_JOB),
            StatusCode::BAD_REQUEST,
            "input_invalid",
        ),
        (
            &fixture.owner,
            VERIFY_PATH,
            verify_inputs(CONTROLLER, "payments//build-api"),
            StatusCode::BAD_REQUEST,
            "input_invalid",
        ),
        (
            &fixture.owner,
            VERIFY_PATH,
            verify_inputs(CONTROLLER, EXCLUDED_JOB),
            StatusCode::FORBIDDEN,
            "service_action_denied",
        ),
        (
            &fixture.owner,
            VERIFY_PATH,
            verify_inputs(CONTROLLER, SERVICE_ONLY_JOB),
            StatusCode::FORBIDDEN,
            "service_action_denied",
        ),
        (
            &fixture.admin,
            admin_verify.as_str(),
            verify_inputs(ADMIN_CONTROLLER, OWNER_JOB),
            StatusCode::FORBIDDEN,
            "service_action_denied",
        ),
        (
            &fixture.admin,
            admin_verify.as_str(),
            verify_inputs(CONTROLLER, EXCLUDED_JOB),
            StatusCode::FORBIDDEN,
            "service_action_denied",
        ),
    ] {
        let (status, denied) = fixture
            .request(caller, Method::POST, verify_path, Some(input))
            .await;
        assert_eq!(status, expected, "{denied}");
        assert_eq!(denied["reasonCode"], reason, "{denied}");
        assert_eq!(denied["decision"], "deny", "{denied}");
        assert!(denied.get("result").is_none(), "{denied}");
        assert!(fixture.requests().await.is_empty());
    }

    let saved = fixture.save().await;
    let owner_basic = owner_authorization();
    for (caller, verify_path, actor, operation) in [
        (&fixture.owner, VERIFY_PATH, OWNER, "credentials.verify"),
        (
            &fixture.admin,
            admin_verify.as_str(),
            ADMIN,
            "admin.credentials.verify",
        ),
    ] {
        let (status, verified) = fixture
            .verify(caller, verify_path, job_reply(OWNER_JOB))
            .await;
        assert_eq!(status, StatusCode::OK, "{verified}");
        let result = &verified["result"];
        assert_eq!(result["ownerPrincipal"], OWNER);
        assert_eq!(result["credentialId"], saved["credentialId"]);
        assert_eq!(result["probeService"], SERVICE);
        assert_eq!(result["verificationStatus"], "upstream_verified");
        assert!(result["lastVerifiedAt"].as_str().is_some(), "{verified}");

        let audit = fixture.broker.audit().unwrap();
        let request_id = verified["requestId"].as_str().unwrap();
        let records = audit.require_request(request_id, "broker", operation);
        let entry = records
            .iter()
            .find(|record| {
                record["providerAudit"]["management"]["phase"] == "upstream_verification"
            })
            .unwrap_or_else(|| panic!("no upstream verification audit in {records:?}"));
        assert_eq!(entry["principal"], actor);
        assert_eq!(entry["decision"], "allow");
        assert_eq!(entry["upstreamStatus"], 200);
        let target = &entry["providerAudit"]["management"]["target"];
        assert_eq!(target["principal"], OWNER);
        assert_eq!(target["connection"], CONNECTION);
        assert_eq!(target["probeService"], SERVICE);
        assert_eq!(target["controller"], CONTROLLER);
        assert_eq!(target["job"], OWNER_JOB);
        let proof = &entry["providerAudit"]["verification"];
        assert_eq!(proof["controller"], CONTROLLER);
        assert_eq!(proof["job"], OWNER_JOB);
        let audit_text = audit.text();
        let response_text = verified.to_string();
        for private in [
            OWNER_TOKEN,
            OWNER_USERNAME,
            PRIVATE_UPSTREAM,
            caller.as_str(),
            owner_basic.as_str(),
        ] {
            assert!(!audit_text.contains(private));
            assert!(!response_text.contains(private));
        }
    }
    fixture.stop().await;
}

#[tokio::test]
async fn records_authentication_and_access_failures_but_preserves_an_inconclusive_job_probe() {
    let fixture = Fixture::start().await;
    fixture.save().await;
    let (status, verified) = fixture
        .verify(&fixture.owner, VERIFY_PATH, job_reply(OWNER_JOB))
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

    for response in [
        ResponseTemplate::new(404).set_body_string(PRIVATE_UPSTREAM),
        job_reply("payments/feature/verification"),
    ] {
        let (status, inconclusive) = fixture.verify(&fixture.owner, VERIFY_PATH, response).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{inconclusive}");
        assert_eq!(
            inconclusive["reasonCode"], "scope_unresolved",
            "{inconclusive}"
        );
        assert!(inconclusive.get("result").is_none(), "{inconclusive}");
        let stored = fixture.stored().await;
        for key in [
            "verificationStatus",
            "lastVerifiedAt",
            "lastVerificationAttemptAt",
            "lastVerificationErrorCode",
        ] {
            assert_eq!(stored[key], verified[key], "{key}: {stored}");
        }
    }

    for (upstream, reason) in [(401, "upstream_unauthorized"), (403, "upstream_forbidden")] {
        let saved = fixture.save().await;
        let refused = fixture
            .verify(
                &fixture.owner,
                VERIFY_PATH,
                ResponseTemplate::new(upstream).set_body_string(PRIVATE_UPSTREAM),
            )
            .await;
        fixture
            .assert_recorded_failure(&saved, refused, reason)
            .await;
    }

    let saved = fixture.save().await;
    let before = fixture.requests().await.len();
    let anonymous = upstream_get(WHO_PATH, "authenticated,anonymous")
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "authenticated": false,
            "anonymous": true,
            "name": PRIVATE_UPSTREAM
        })))
        .with_priority(1)
        .mount_as_scoped(&fixture.server)
        .await;
    let refused = fixture
        .request(
            &fixture.owner,
            Method::POST,
            VERIFY_PATH,
            Some(verify_inputs(CONTROLLER, OWNER_JOB)),
        )
        .await;
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), before + 1, "{refused:?}");
    assert_upstream_get(&requests[before], WHO_PATH, "authenticated,anonymous");
    fixture
        .assert_recorded_failure(&saved, refused, "upstream_unauthorized")
        .await;
    drop(anonymous);
    fixture.stop().await;
}
