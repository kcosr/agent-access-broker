//! Installed application discovery, renewal and sign-in removal against a real Broker.
use super::{admin_cli, document, seed, write_fixture_secrets};
use crate::managed_fixture::{ManagedBroker, ManagedFixture, with_endpoint};
use agent_access_broker_host::test_support::{FixtureDir, IsolatedBroker, RunningBroker};
use agent_access_provider::REQUEST_ID_HEADER;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, Method, Response, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Duration;
use url::Url;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TYPED_ID: &str = "example-editor";
const CLIENT_ADDRESS: &str = "https://assistant.example.test/oauth/client.json";
const CALLBACK_PATH: &str = "/oauth/callback";
const PROTOCOL_VERSION: &str = "2025-11-25";

fn broker_document(directory: &FixtureDir, origin: &str) -> String {
    let mut config: toml::Value = toml::from_str(&document(directory)).unwrap();
    config["browser_auth"]["public_origin"] = origin.into();
    config.as_table_mut().unwrap().insert(
        "mcp".into(),
        toml::Value::try_from(json!({
            "enabled": true,
            "public_url": format!("{origin}/mcp"),
        }))
        .unwrap(),
    );
    let registration = |name| {
        json!({
            "display_name": name,
            "client_type": "public",
            "redirect_uris": [format!("http://127.0.0.1{CALLBACK_PATH}")],
            "connect": "read_write",
            "allowed_execution_contexts": ["default"],
            "allowed_services": ["fake"],
        })
    };
    let mut addressed = registration("Example Assistant");
    addressed["client_id_url"] = json!(CLIENT_ADDRESS);
    let applications = config["applications"].as_table_mut().unwrap();
    applications.insert(
        TYPED_ID.into(),
        toml::Value::try_from(registration("Example Editor")).unwrap(),
    );
    applications.insert(
        "example-assistant".into(),
        toml::Value::try_from(addressed).unwrap(),
    );
    toml::to_string(&config).unwrap()
}

fn unlisted_document(directory: &FixtureDir, origin: &str, enabled: bool) -> String {
    let mut config: toml::Value = toml::from_str(&broker_document(directory, origin)).unwrap();
    let root = config.as_table_mut().unwrap();
    root.remove("applications");
    root.insert(
        "unlisted_applications".into(),
        toml::Value::try_from(json!({
            "enabled": enabled,
            "connect": "read_only",
            "allowed_execution_contexts": ["default"],
            "allowed_services": ["fake"],
        }))
        .unwrap(),
    );
    toml::to_string(&config).unwrap()
}

fn http_client() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap()
}

struct ScriptedClient {
    http: Client,
    mcp_address: Url,
    client_id: &'static str,
}

struct AuthorizationServer {
    issuer: String,
    authorize: Url,
    token: Url,
    scope: String,
}

struct Tokens {
    access: String,
    refresh: String,
}

impl Tokens {
    async fn from_response(response: Response) -> Self {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["scope"], "broker");
        assert!(body["expires_in"].as_u64().unwrap() > 61);
        Self {
            access: body["access_token"].as_str().unwrap().to_owned(),
            refresh: body["refresh_token"].as_str().unwrap().to_owned(),
        }
    }
}

impl ScriptedClient {
    async fn post_mcp(
        &self,
        token: Option<&str>,
        session: Option<&str>,
        message: Value,
    ) -> Response {
        let mut request = self
            .http
            .post(self.mcp_address.clone())
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", PROTOCOL_VERSION)
            .header(REQUEST_ID_HEADER, Uuid::new_v4().to_string());
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(session) = session {
            request = request.header("Mcp-Session-Id", session);
        }
        request.json(&message).send().await.unwrap()
    }

    async fn discover_authorization_server(&self) -> AuthorizationServer {
        let unauthorized = self.post_mcp(None, None, initialize_request()).await;
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        let challenge = unauthorized.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap();
        assert!(challenge.starts_with("Bearer "));
        let (_, parameters) = challenge.split_once("resource_metadata=\"").unwrap();
        let (pointer, _) = parameters.split_once('"').unwrap();
        let resource_metadata_url = Url::parse(pointer).unwrap();
        assert_eq!(resource_metadata_url.origin(), self.mcp_address.origin());
        assert_eq!(resource_metadata_url.query(), self.mcp_address.query());
        let resource: Value = self
            .http
            .get(resource_metadata_url)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resource["resource"], self.mcp_address.as_str());
        assert_eq!(resource["bearer_methods_supported"], json!(["header"]));
        let [scope] = resource["scopes_supported"].as_array().unwrap().as_slice() else {
            panic!("expected a single scope");
        };
        assert_eq!(scope, "broker");
        let [issuer] = resource["authorization_servers"]
            .as_array()
            .unwrap()
            .as_slice()
        else {
            panic!("expected a single authorization server");
        };
        let issuer = issuer.as_str().unwrap();
        let issuer_origin = Url::parse(issuer).unwrap();
        let metadata: Value = self
            .http
            .get(
                issuer_origin
                    .join("/.well-known/oauth-authorization-server")
                    .unwrap(),
            )
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(metadata["issuer"], issuer);
        assert_eq!(
            metadata["authorization_response_iss_parameter_supported"],
            true
        );
        assert!(
            metadata["code_challenge_methods_supported"]
                .as_array()
                .unwrap()
                .contains(&json!("S256"))
        );
        assert!(
            metadata["token_endpoint_auth_methods_supported"]
                .as_array()
                .unwrap()
                .contains(&json!("none"))
        );
        if self.client_id.starts_with("https://") {
            assert_eq!(metadata["client_id_metadata_document_supported"], true);
        }
        let endpoint = |key| {
            let url = Url::parse(metadata[key].as_str().unwrap()).unwrap();
            assert_eq!(url.origin(), issuer_origin.origin());
            url
        };
        AuthorizationServer {
            issuer: issuer.to_owned(),
            authorize: endpoint("authorization_endpoint"),
            token: endpoint("token_endpoint"),
            scope: scope.as_str().unwrap().to_owned(),
        }
    }

    async fn authorize(&self, server: &AuthorizationServer) -> Tokens {
        self.authorize_with_review(server, |_| {}).await
    }

    fn authorization_request(
        &self,
        browser: &Client,
        server: &AuthorizationServer,
        return_uri: &Url,
        state: &str,
        challenge: &str,
    ) -> reqwest::RequestBuilder {
        browser.get(server.authorize.clone()).query(&[
            ("response_type", "code"),
            ("client_id", self.client_id),
            ("redirect_uri", return_uri.as_str()),
            ("state", state),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
            ("resource", self.mcp_address.as_str()),
            ("scope", server.scope.as_str()),
        ])
    }

    async fn authorize_with_review(
        &self,
        server: &AuthorizationServer,
        check_review: impl FnOnce(&Value),
    ) -> Tokens {
        let callback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(CALLBACK_PATH))
            .respond_with(ResponseTemplate::new(200))
            .mount(&callback)
            .await;
        let return_uri = Url::parse(&callback.uri())
            .unwrap()
            .join(CALLBACK_PATH)
            .unwrap();
        let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let state = Uuid::new_v4().to_string();
        let browser = http_client();
        let authorization = self
            .authorization_request(&browser, server, &return_uri, &state, &challenge)
            .send()
            .await
            .unwrap();
        assert_eq!(
            authorization.status(),
            StatusCode::SEE_OTHER,
            "authorization for {} at {}",
            self.client_id,
            self.mcp_address,
        );
        let consent = server
            .authorize
            .join(authorization.headers()[header::LOCATION].to_str().unwrap())
            .unwrap();
        assert_eq!(consent.origin(), server.authorize.origin());
        let returned = approve_in_browser(&browser, &consent, check_review).await;
        assert_eq!(returned.origin(), return_uri.origin());
        assert_eq!(returned.path(), return_uri.path());
        let response = browser
            .get(returned)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let requests = callback.received_requests().await.unwrap();
        let [navigation] = requests.as_slice() else {
            panic!("expected one browser navigation to the loopback callback");
        };
        let returned: BTreeMap<_, _> = navigation.url.query_pairs().collect();
        assert_eq!(returned["iss"], server.issuer.as_str());
        assert_eq!(returned["state"], state.as_str());

        let exchange = self.http.post(server.token.clone()).form(&[
            ("grant_type", "authorization_code"),
            ("client_id", self.client_id),
            ("code", returned["code"].as_ref()),
            ("code_verifier", verifier.as_str()),
            ("redirect_uri", return_uri.as_str()),
            ("resource", self.mcp_address.as_str()),
        ]);
        Tokens::from_response(exchange.send().await.unwrap()).await
    }

    async fn refresh(&self, server: &AuthorizationServer, token: &str) -> Response {
        self.http
            .post(server.token.clone())
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", self.client_id),
                ("refresh_token", token),
                ("resource", self.mcp_address.as_str()),
            ])
            .send()
            .await
            .unwrap()
    }

    async fn initialize(&self, token: &str) -> String {
        let response = self.post_mcp(Some(token), None, initialize_request()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let session = response.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            rpc_result(response).await["protocolVersion"],
            PROTOCOL_VERSION
        );
        let initialized = self
            .post_mcp(
                Some(token),
                Some(&session),
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            )
            .await;
        assert_eq!(initialized.status(), StatusCode::ACCEPTED);
        session
    }

    async fn close_session(&self, token: &str, session: &str) {
        let response = self
            .http
            .delete(self.mcp_address.clone())
            .bearer_auth(token)
            .header("MCP-Protocol-Version", PROTOCOL_VERSION)
            .header("Mcp-Session-Id", session)
            .header(REQUEST_ID_HEADER, Uuid::new_v4().to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    async fn echo(&self, token: &str, session: &str, message: &str) {
        let listing = rpc_result(
            self.post_mcp(Some(token), Some(session), tools_list())
                .await,
        )
        .await;
        let name = listing["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| {
                tool["_meta"]["agent-access/service"] == "fake"
                    && tool["_meta"]["agent-access/action"] == "echo"
            })
            .and_then(|tool| tool["name"].as_str())
            .unwrap();
        let call = self
            .post_mcp(
                Some(token),
                Some(session),
                json!({
                    "jsonrpc":"2.0", "id":3, "method":"tools/call",
                    "params":{"name":name,"arguments":{"inputs":{"project":"TEST","message":message}}}
                }),
            )
            .await;
        let result = rpc_result(call).await;
        assert_eq!(result["isError"], false, "{result}");
        assert_eq!(result["structuredContent"]["result"]["message"], message);
        assert_eq!(result["structuredContent"]["result"]["principal"], "alice");
    }
}

struct PortalSession<'a> {
    browser: &'a Client,
    page: &'a Url,
    origin: String,
    cookie: String,
    csrf: String,
}

impl<'a> PortalSession<'a> {
    async fn login(browser: &'a Client, page: &'a Url) -> Self {
        let origin = page.origin().ascii_serialization();
        let login = browser
            .post(page.join("/v1/auth/local/login").unwrap())
            .header(header::ORIGIN, &origin)
            .header(REQUEST_ID_HEADER, Uuid::new_v4().to_string())
            .json(
                &json!({"principalId":"alice", "password":"alice-password", "returnTo":page.path()}),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let cookie = login.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let session: Value = login.json().await.unwrap();
        assert_eq!(session["result"]["returnTo"], page.path());
        let csrf = session["result"]["csrfToken"].as_str().unwrap().to_owned();
        Self {
            browser,
            page,
            origin,
            cookie,
            csrf,
        }
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.browser
            .request(method, self.page.join(path).unwrap())
            .header(header::ORIGIN, &self.origin)
            .header(header::COOKIE, &self.cookie)
            .header("X-Agent-Access-CSRF", &self.csrf)
            .header(REQUEST_ID_HEADER, Uuid::new_v4().to_string())
    }

    async fn get_json(&self, path: &str) -> Value {
        let response = self.request(Method::GET, path).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "GET {path}");
        response.json().await.unwrap()
    }

    async fn application_access(&self) -> Value {
        self.get_json("/v1/applications/access").await["result"].take()
    }

    async fn remove_application_grant(&self, access_id: &str, grant_id: &str) {
        let response = self
            .request(
                Method::DELETE,
                &format!("/v1/applications/access/{access_id}/grants/{grant_id}"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>().await.unwrap()["result"],
            json!({"removed":true})
        );
    }
}

/// The browser follows the consent location and uses the portal's session and
/// decision routes. The scripted client receives the result at its callback.
async fn approve_in_browser(
    browser: &Client,
    consent: &Url,
    check_review: impl FnOnce(&Value),
) -> Url {
    let request_id = consent.path().strip_prefix("/ui/authorize/").unwrap();
    let portal = PortalSession::login(browser, consent).await;
    let pending = format!("/v1/applications/authorizations/{request_id}");
    let review = portal.request(Method::GET, &pending).send().await.unwrap();
    assert_eq!(review.status(), StatusCode::OK);
    let review: Value = review.json().await.unwrap();
    assert_eq!(review["result"]["canConnect"], true);
    let principal = review["principal"].as_str().unwrap();
    assert_eq!(principal, "alice");
    check_review(&review["result"]);
    let decision = portal
        .request(Method::POST, &format!("{pending}/decision"))
        .json(&json!({"decision":"approve", "principalId":principal}))
        .send()
        .await
        .unwrap();
    assert_eq!(decision.status(), StatusCode::OK);
    let decision: Value = decision.json().await.unwrap();
    Url::parse(decision["result"]["redirectTo"].as_str().unwrap()).unwrap()
}

fn initialize_request() -> Value {
    json!({
        "jsonrpc":"2.0", "id":1, "method":"initialize",
        "params":{
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo":{"name":"example-mcp-client","version":"1"}
        }
    })
}

fn tools_list() -> Value {
    json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{}})
}

async fn rpc_result(response: Response) -> Value {
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.unwrap();
    let data = body
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .unwrap_or(&body);
    let mut message: Value = serde_json::from_str(data).unwrap();
    assert!(message.get("error").is_none(), "{message}");
    message["result"].take()
}

async fn start_installed_broker() -> RunningBroker {
    start_application_broker(broker_document).await
}

async fn start_application_broker(
    config: impl FnOnce(&FixtureDir, &str) -> String,
) -> RunningBroker {
    let application = IsolatedBroker::new(
        agent_access_broker::composition().unwrap(),
        agent_access_broker::build_identity(),
    )
    .unwrap();
    let origin = application.public_url();
    let directory = application.directory().clone();
    write_fixture_secrets(&directory);
    let pg = ManagedFixture::new().await;
    directory
        .secret_file("admin.token", seed(&pg, &directory).await)
        .unwrap();
    application
        .managed_document(&pg, config(&directory, &origin))
        .start()
        .await
        .unwrap()
}

fn listed_sign_in<'a>(listing: &'a Value, client: &ScriptedClient) -> (&'a str, &'a str) {
    let [access] = listing["access"].as_array().unwrap().as_slice() else {
        panic!("expected one application access");
    };
    assert_eq!(access["clientType"], "public");
    let [grant] = access["grants"].as_array().unwrap().as_slice() else {
        panic!("expected one installed sign-in");
    };
    let mut resource = client.mcp_address.clone();
    resource.set_query(None);
    assert_eq!(grant["resource"], resource.as_str());
    if client.client_id.starts_with("https://") {
        assert_eq!(grant["clientId"], client.client_id);
    } else {
        assert!(grant.get("clientId").is_none());
    }
    assert!(grant["createdAt"].is_string());
    assert!(grant["lastUsedAt"].is_string());
    assert_eq!(grant["lapsed"], false);
    assert_eq!(grant["liveTokenCount"], 1);
    (
        access["accessId"].as_str().unwrap(),
        grant["grantId"].as_str().unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn installed_clients_discover_sign_in_renew_and_end_a_grant_on_reuse() {
    let broker = start_installed_broker().await;
    let origin = broker.public_url();

    let mut signed_in = Vec::new();
    for client_id in [TYPED_ID, CLIENT_ADDRESS] {
        for endpoint in [
            "/mcp?includeTextCopy=false&outputSchemas=on",
            "/mcp/fake?outputSchemas=on&includeTextCopy=false",
        ] {
            let client = ScriptedClient {
                http: http_client(),
                mcp_address: Url::parse(&format!("{origin}{endpoint}")).unwrap(),
                client_id,
            };
            let server = client.discover_authorization_server().await;
            let first = client.authorize(&server).await;
            let first_session = client.initialize(&first.access).await;
            client
                .echo(&first.access, &first_session, "before renewal")
                .await;

            let renewed =
                Tokens::from_response(client.refresh(&server, &first.refresh).await).await;
            assert!(first.access != renewed.access);
            assert!(first.refresh != renewed.refresh);
            let previous_session = client
                .post_mcp(Some(&renewed.access), Some(&first_session), tools_list())
                .await;
            assert_eq!(previous_session.status(), StatusCode::NOT_FOUND);
            assert_eq!(
                previous_session.json::<Value>().await.unwrap()["error"],
                "MCP session unavailable; initialize again"
            );
            client.close_session(&first.access, &first_session).await;
            let next_session = client.initialize(&renewed.access).await;
            assert_ne!(next_session, first_session);
            client
                .echo(&renewed.access, &next_session, "after renewal")
                .await;
            signed_in.push((client, server, first, renewed, next_session));
        }
    }

    // Wait once for every installed client's real retry window to close.
    tokio::time::sleep(Duration::from_secs(61)).await;
    for (client, server, first, renewed, session) in &signed_in {
        let before_reuse = client
            .post_mcp(Some(&renewed.access), Some(session), tools_list())
            .await;
        assert_eq!(before_reuse.status(), StatusCode::OK);
        let reuse = client.refresh(server, &first.refresh).await;
        assert_eq!(reuse.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            reuse.json::<Value>().await.unwrap(),
            json!({"error":"invalid_grant"})
        );
        let dead_session = client
            .post_mcp(Some(&renewed.access), Some(session), tools_list())
            .await;
        assert_eq!(dead_session.status(), StatusCode::UNAUTHORIZED);
        let ended_grant = client.refresh(server, &renewed.refresh).await;
        assert_eq!(ended_grant.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            ended_grant.json::<Value>().await.unwrap(),
            json!({"error":"invalid_grant"})
        );
    }

    // A new sign-in can be found and removed from the person's Account.
    let (client, server, ..) = signed_in.last().unwrap();
    let minted = client.authorize(server).await;
    let mcp_session = client.initialize(&minted.access).await;
    client
        .echo(&minted.access, &mcp_session, "before removal")
        .await;
    let account = Url::parse(&server.issuer)
        .unwrap()
        .join("/ui/account")
        .unwrap();
    let browser = http_client();
    let portal = PortalSession::login(&browser, &account).await;
    let listing = portal.application_access().await;
    let (access_id, grant_id) = listed_sign_in(&listing, client);
    portal.remove_application_grant(access_id, grant_id).await;
    assert_eq!(portal.application_access().await["access"], json!([]));
    let dead_session = client
        .post_mcp(Some(&minted.access), Some(&mcp_session), tools_list())
        .await;
    assert_eq!(dead_session.status(), StatusCode::UNAUTHORIZED);

    broker.shutdown();
    assert!(broker.join().await.unwrap().is_clean());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlisted_clients_discover_sign_in_renew_and_remove_from_account() {
    let broker =
        start_application_broker(|directory, origin| unlisted_document(directory, origin, true))
            .await;
    let origin = broker.public_url();
    let mut signed_in = Vec::new();
    for (client_id, path) in [(CLIENT_ADDRESS, "/mcp"), (TYPED_ID, "/mcp/fake")] {
        let client = ScriptedClient {
            http: http_client(),
            mcp_address: Url::parse(&format!("{origin}{path}")).unwrap(),
            client_id,
        };
        let server = client.discover_authorization_server().await;
        let first = client
            .authorize_with_review(&server, |consent| {
                assert_eq!(consent["applicationId"], "~unlisted");
                assert_eq!(consent["clientId"], client_id);
                assert_eq!(
                    consent["returnTo"],
                    json!({"kind":"local","host":"127.0.0.1"})
                );
            })
            .await;
        let first_session = client.initialize(&first.access).await;
        client
            .echo(&first.access, &first_session, "before unlisted renewal")
            .await;
        let renewed = Tokens::from_response(client.refresh(&server, &first.refresh).await).await;
        assert!(first.access != renewed.access);
        assert!(first.refresh != renewed.refresh);
        client.close_session(&first.access, &first_session).await;
        let session = client.initialize(&renewed.access).await;
        client
            .echo(&renewed.access, &session, "after unlisted renewal")
            .await;
        signed_in.push((client, server, first, renewed, session));
    }

    let (_, server, ..) = &signed_in[0];
    let account = Url::parse(&server.issuer)
        .unwrap()
        .join("/ui/account")
        .unwrap();
    let browser = http_client();
    let portal = PortalSession::login(&browser, &account).await;
    for (removed, (client, server, first, renewed, session)) in signed_in.iter().enumerate() {
        let listing = portal.application_access().await;
        let [access] = listing["access"].as_array().unwrap().as_slice() else {
            panic!("expected one shared access");
        };
        assert_eq!(access["applicationId"], "~unlisted");
        assert_eq!(access["applicationName"], "Unlisted applications");
        let grants = access["grants"].as_array().unwrap();
        assert_eq!(grants.len(), signed_in.len() - removed);
        let grant = grants
            .iter()
            .find(|grant| grant["clientId"] == client.client_id)
            .expect("the account must list this client's sign-in");
        assert_eq!(grant["resource"], client.mcp_address.as_str());
        assert_eq!(grant["liveTokenCount"], 2);
        let tools = rpc_result(
            client
                .post_mcp(Some(&renewed.access), Some(session), tools_list())
                .await,
        )
        .await;
        assert!(!tools["tools"].as_array().unwrap().is_empty());
        portal
            .remove_application_grant(
                access["accessId"].as_str().unwrap(),
                grant["grantId"].as_str().unwrap(),
            )
            .await;
        for tokens in [first, renewed] {
            assert_eq!(
                client
                    .post_mcp(Some(&tokens.access), None, initialize_request())
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            let refused = client.refresh(server, &tokens.refresh).await;
            assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                refused.json::<Value>().await.unwrap(),
                json!({"error":"invalid_grant"})
            );
        }
    }
    assert_eq!(portal.application_access().await["access"], json!([]));

    let current: toml::Value =
        toml::from_str(&std::fs::read_to_string(broker.config_path()).unwrap()).unwrap();
    broker
        .rewrite_config(with_endpoint(
            unlisted_document(broker.directory(), &origin, false),
            current["managed_store"]["deployment_id"].as_str().unwrap(),
            &current["postgresql"],
        ))
        .unwrap();
    let reloaded = broker.reload().await.unwrap();
    assert!(reloaded.is_success(), "{reloaded:?}");
    let callback = MockServer::start().await;
    let return_uri = Url::parse(&callback.uri())
        .unwrap()
        .join(CALLBACK_PATH)
        .unwrap();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(b"synthetic verifier with no exchange"));
    let audit = broker.audit().unwrap();
    // Try the same clients' cached authorization endpoints after discovery turns off.
    for (client, server, _, renewed, _) in &signed_in {
        let discovery = client.post_mcp(None, None, initialize_request()).await;
        assert_eq!(discovery.status(), StatusCode::UNAUTHORIZED);
        let authenticate = discovery.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap();
        assert!(!authenticate.contains("resource_metadata="));

        let request_id = Uuid::new_v4().to_string();
        let refused = client
            .authorization_request(&browser, server, &return_uri, &request_id, &challenge)
            .header(REQUEST_ID_HEADER, &request_id)
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert!(!refused.headers().contains_key(header::LOCATION));
        let page = refused.text().await.unwrap();
        assert!(page.contains("Authorization request refused"));
        assert!(!page.contains(return_uri.as_str()));
        let records =
            audit.require_request(&request_id, "broker", "applications.authorize.refused");
        let [record] = records.as_slice() else {
            panic!("expected one authorization refusal");
        };
        let details = &record["providerAudit"]["application"];
        assert_eq!(details["reason"], "client_unknown");
        if client.client_id == CLIENT_ADDRESS {
            assert_eq!(details["clientId"], CLIENT_ADDRESS);
            assert!(page.contains(&format!("<code>{CLIENT_ADDRESS}</code>")));
        } else {
            assert!(details.get("clientId").is_none());
            assert!(!record.to_string().contains(TYPED_ID));
            assert!(!page.contains(TYPED_ID));
        }
        let refused_refresh = client.refresh(server, &renewed.refresh).await;
        assert_eq!(refused_refresh.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            refused_refresh.json::<Value>().await.unwrap(),
            json!({"error":"invalid_client"})
        );
    }
    assert!(callback.received_requests().await.unwrap().is_empty());
    broker.shutdown();
    assert!(broker.join().await.unwrap().is_clean());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_lists_and_removes_an_installed_application_sign_in() {
    let broker = start_installed_broker().await;
    let origin = broker.public_url();
    let client = ScriptedClient {
        http: http_client(),
        mcp_address: Url::parse(&format!("{origin}/mcp/fake?outputSchemas=on")).unwrap(),
        client_id: TYPED_ID,
    };
    let server = client.discover_authorization_server().await;
    let minted = client.authorize(&server).await;
    let session = client.initialize(&minted.access).await;

    let token_file = broker.directory().join("admin.token");
    let list = ["principals", "application-access", "list", "alice"];
    let (success, listing) = admin_cli(&origin, &token_file, &list);
    assert!(success, "{listing}");
    let (access_id, grant_id) = listed_sign_in(&listing["result"], &client);
    let (success, removed) = admin_cli(
        &origin,
        &token_file,
        &[
            "principals",
            "application-access",
            "grants",
            "delete",
            "alice",
            access_id,
            grant_id,
        ],
    );
    assert!(success, "{removed}");
    assert_eq!(removed["result"], json!({"removed":true}));
    let (success, listing) = admin_cli(&origin, &token_file, &list);
    assert!(success, "{listing}");
    assert_eq!(listing["result"]["access"], json!([]));
    let dead_session = client
        .post_mcp(Some(&minted.access), Some(&session), tools_list())
        .await;
    assert_eq!(dead_session.status(), StatusCode::UNAUTHORIZED);
    let ended = client.refresh(&server, &minted.refresh).await;
    assert_eq!(ended.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        ended.json::<Value>().await.unwrap(),
        json!({"error":"invalid_grant"})
    );

    broker.shutdown();
    assert!(broker.join().await.unwrap().is_clean());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlisted_only_configuration_exposes_application_routes_and_exact_client_ids() {
    let broker =
        start_application_broker(|directory, origin| unlisted_document(directory, origin, true))
            .await;
    let origin = broker.public_url();
    let account = Url::parse(&origin).unwrap().join("/ui/account").unwrap();
    let browser = http_client();
    let portal = PortalSession::login(&browser, &account).await;
    assert_eq!(portal.application_access().await["access"], json!([]));

    let catalog = portal.get_json("/v1/spec/catalog").await;
    let openapi = portal.get_json("/v1/spec/openapi.json").await;
    let send = portal.get_json("/v1/spec/send-schema.json").await;
    let catalog_route = |path: &str, method: &str| {
        catalog["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|route| route["route"] == path && route["method"] == method)
            .unwrap_or_else(|| panic!("catalog is missing {method} {path}"))
    };
    let inspect = "/v1/applications/authorizations/{request}";
    let list = "/v1/applications/access";
    for (path, method) in [
        (inspect, "GET"),
        ("/v1/applications/authorizations/{request}/decision", "POST"),
        (list, "GET"),
        ("/v1/applications/access/{access}", "DELETE"),
        ("/v1/applications/access/{access}/grants/{grant}", "DELETE"),
    ] {
        let route = catalog_route(path, method);
        let method_key = method.to_ascii_lowercase();
        assert_eq!(
            openapi["paths"][path][method_key.as_str()]["operationId"],
            route["operation"],
        );
        assert!(
            send["oneOf"].as_array().unwrap().iter().any(|variant| {
                variant["properties"]["route"]["const"] == path
                    && variant["properties"]["method"]["const"] == method
            }),
            "send schema is missing {method} {path}"
        );
    }
    let result_validator = |path: &str| {
        let schema = &catalog_route(path, "GET")["resultSchema"];
        assert_eq!(
            schema,
            &openapi["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
                ["properties"]["result"]
        );
        jsonschema::options()
            .should_validate_formats(true)
            .build(schema)
            .unwrap()
    };
    let consent_validator = result_validator(inspect);
    for client_id in [TYPED_ID, CLIENT_ADDRESS] {
        let client = ScriptedClient {
            http: http_client(),
            mcp_address: Url::parse(&format!("{origin}/mcp")).unwrap(),
            client_id,
        };
        let server = client.discover_authorization_server().await;
        client
            .authorize_with_review(&server, |consent| {
                assert_eq!(consent["applicationId"], "~unlisted");
                assert_eq!(consent["applicationName"], "Unlisted applications");
                assert_eq!(consent["clientId"], client_id);
                assert!(consent_validator.is_valid(consent), "{consent}");
            })
            .await;
    }

    let token_file = broker.directory().join("admin.token");
    let (success, listing) = admin_cli(
        &origin,
        &token_file,
        &["principals", "application-access", "list", "alice"],
    );
    assert!(success, "{listing}");
    let listing = &listing["result"];
    assert_eq!(listing, &portal.application_access().await);
    assert!(result_validator(list).is_valid(listing), "{listing}");
    let [access] = listing["access"].as_array().unwrap().as_slice() else {
        panic!("expected one shared application access");
    };
    assert_eq!(access["applicationId"], "~unlisted");
    assert_eq!(access["applicationName"], "Unlisted applications");
    assert_eq!(access["clientType"], "public");
    let mut client_ids: Vec<_> = access["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|grant| grant["clientId"].as_str().unwrap())
        .collect();
    client_ids.sort_unstable();
    assert_eq!(client_ids, [TYPED_ID, CLIENT_ADDRESS]);

    broker.shutdown();
    assert!(broker.join().await.unwrap().is_clean());
}
