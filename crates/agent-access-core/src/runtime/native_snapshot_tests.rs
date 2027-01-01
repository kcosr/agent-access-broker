//! Real linked providers over HTTPS, with the managed database disconnected
//! before the first catalog, service lookup, or invocation.
use super::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::future::Future;
use std::io::{Read, Write};
use tokio::net::TcpListener;

#[path = "native_snapshot_tests/atlassian.rs"]
mod atlassian;
#[path = "native_snapshot_tests/teams.rs"]
mod teams;

fn headers(stream: &mut impl Read) -> String {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        assert!(data.len() < 16_384);
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        data.push(byte[0]);
    }
    String::from_utf8(data).unwrap()
}

type Calls = Arc<Mutex<Vec<(String, &'static str)>>>;

// The providers pin HTTPS and the default port. Accept their CONNECTs
// locally, then act as the tenant using the test CA and native fixture leaf.
fn receive(
    mut socket: std::net::TcpStream,
    tls: Arc<rustls::ServerConfig>,
    calls: Calls,
) -> (impl Write + Send, String) {
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let connect = headers(&mut socket);
    let authority = connect
        .strip_prefix("CONNECT ")
        .unwrap()
        .split_once(' ')
        .unwrap()
        .0;
    socket
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .unwrap();
    let mut stream = rustls::StreamOwned::new(rustls::ServerConnection::new(tls).unwrap(), socket);
    let request = headers(&mut stream);

    let body = match authority {
        "localhost:443" => atlassian::respond(&request, &mut stream, &calls),
        "example.environment.api.powerplatform.com:443" => {
            teams::respond(&request, &mut stream, &calls)
        }
        _ => panic!("unexpected authority {authority}"),
    };
    (stream, body)
}

struct Tenant {
    listener: TcpListener,
    calls: Calls,
}

impl Tenant {
    async fn run<F: Future>(&self, operation: F) -> F::Output {
        self.run_with_hook(operation, |_| std::future::ready(()))
            .await
    }

    // Advance managed state between receiving a request and returning its
    // body. The provider cannot start its next dispatch until the hook finishes.
    async fn run_with_hook<F: Future, H: Future<Output = ()>>(
        &self,
        operation: F,
        before_reply: impl Fn(&str) -> H,
    ) -> F::Output {
        let tls = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![
                        CertificateDer::from_pem_slice(include_bytes!(
                            "../../tests/fixtures/outbound-tls/leaf-native.pem"
                        ))
                        .unwrap(),
                    ],
                    PrivateKeyDer::from_pem_slice(include_bytes!(
                        "../../tests/fixtures/outbound-tls/leaf-a.key"
                    ))
                    .unwrap(),
                )
                .unwrap(),
        );
        let server = async {
            loop {
                let socket = self.listener.accept().await.unwrap().0.into_std().unwrap();
                let tls = tls.clone();
                let calls = self.calls.clone();
                let (mut stream, body) =
                    tokio::task::spawn_blocking(move || receive(socket, tls, calls))
                        .await
                        .unwrap();
                let hook = {
                    let calls = self.calls.lock().unwrap();
                    before_reply(&calls.last().unwrap().0)
                };
                hook.await;
                tokio::task::spawn_blocking(move || {
                    write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).unwrap();
                    stream.flush().unwrap();
                })
                .await
                .unwrap();
            }
        };
        tokio::select! {
            result = Box::pin(operation) => result,
            _ = server => unreachable!(),
        }
    }

    fn assert_calls(&self, expected: &[(&str, &str)]) {
        let calls = self.calls.lock().unwrap();
        let seen: Vec<_> = calls
            .iter()
            .map(|(path, auth)| (path.as_str(), *auth))
            .collect();
        assert_eq!(seen, expected);
    }
}

const BINDING_ID: &str = "00000000-0000-0000-0000-000000000003";

// Project the state left by a Microsoft sign-in. The only grant for
// these products is a group that has no manual members.
async fn entra_membership(store: &ManagedStore) {
    store.pg_client().await.batch_execute(&format!(
        "INSERT INTO main.principal_login_methods
            (login_method_id,principal_id,method,status,external_provider,external_subject,
             created_at,updated_at,created_by,updated_by)
         SELECT 'login',principal_id,'oidc','active','microsoft',
                'entra:v1:00000000-0000-0000-0000-000000000001:00000000-0000-0000-0000-000000000002',
                created_at,updated_at,'admin','admin'
           FROM main.principals WHERE principal_id='agent-one';
         INSERT INTO main.oidc_provider_state
            (provider_id,tenant_id,client_id,enabled,config_generation,config_fingerprint,
             external_membership_ttl_s,updated_at)
         VALUES ('microsoft','00000000-0000-0000-0000-000000000001',gen_random_uuid()::text,
                 1,1,'test',3600,'2026-01-01T00:00:00Z');
         INSERT INTO main.groups(group_id,status,created_at,created_by,updated_at,updated_by)
         SELECT 'engineers','active',created_at,'admin',updated_at,'admin'
           FROM main.principals WHERE principal_id='agent-one';
         INSERT INTO main.external_group_bindings
            (binding_id,external_group_id,group_id,status,created_at,created_by,updated_at,updated_by)
         SELECT '{BINDING_ID}',gen_random_uuid()::text,group_id,status,created_at,created_by,updated_at,updated_by
           FROM main.groups WHERE group_id='engineers';
         INSERT INTO main.oidc_membership_refresh_state
            (login_method_id,observed_at,evidence_at,valid_until,updated_at,groups_received)
         SELECT login_method_id,created_at,created_at,'2099-01-01T00:00:00Z',created_at,1
           FROM main.principal_login_methods WHERE login_method_id='login';
         INSERT INTO main.external_principal_groups
            (login_method_id,binding_id,observed_at,evidence_at,valid_until,updated_at)
         SELECT login_method_id,'{BINDING_ID}',observed_at,evidence_at,valid_until,updated_at
           FROM main.oidc_membership_refresh_state WHERE login_method_id='login'"
    )).await.unwrap();
}

async fn start(mut config: BrokerConfig) -> (BrokerRuntime, Tenant) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.network.egress_proxy = Some(agent_access_provider::EgressProxyConfig {
        url: format!("http://{}", listener.local_addr().unwrap()),
        username_ref: None,
        password_ref: None,
    });
    config.network.outbound_tls = crate::OutboundTlsConfig {
        trust: crate::OutboundTlsTrustMode::Custom,
        ca_certificate: Some(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/outbound-tls/ca-native.pem"),
        ),
    };
    config
        .managed_store
        .as_mut()
        .unwrap()
        .require_registered_principal_for_invocation = true;
    config.identity = IdentityConfig {
        trusted_callers: BTreeMap::new(),
        mode: "required".into(),
        authority: "managed".into(),
        sources: vec![IdentitySourceConfig {
            name: "broker".into(),
            kind: "broker_tokens".into(),
            header: "Authorization".into(),
            scheme: "Bearer".into(),
            principals: vec![],
        }],
        groups: vec![],
    };
    let key =
        write_temp_secret(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9_u8; 32]));
    config.broker_tokens = Some(BrokerTokensConfig {
        hash_key_ref: format!("file:{}", key.display()),
        ..Default::default()
    });
    let store = config
        .postgresql
        .as_ref()
        .unwrap()
        .fixture
        .as_ref()
        .unwrap()
        .store();
    ensure_agent_principal(&store).await;
    entra_membership(&store).await;
    let runtime = BrokerRuntime::new_with_egress_environment(
        config,
        crate::network::EgressProxyEnvironment::empty(),
    )
    .await
    .unwrap();

    (
        runtime,
        Tenant {
            listener,
            calls: Default::default(),
        },
    )
}

async fn publish(runtime: &BrokerRuntime) -> HeaderMap {
    let token = agent_token(runtime, "agent-one").await;
    runtime
        .managed_store()
        .unwrap()
        .activate_request_snapshot()
        .await;
    let mut headers = HeaderMap::new();
    headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
    headers
}

async fn prepare(
    runtime: &BrokerRuntime,
    identity: IdentityContext,
    service: &str,
    action: &str,
    inputs: Value,
) -> PreparedInvocation {
    assert!(
        identity
            .policy_groups
            .iter()
            .any(|group| group == "engineers")
    );
    Box::pin(runtime.begin_invoke(
        governed(OperationContext {
            agent_request_id: "agent-request".into(),
            broker_request_id: "broker-request".into(),
            service: service.into(),
            action: action.into(),
            identity,
            source: SourceContext::unknown(),
        }),
        InvokeRequest::new(inputs),
    ))
    .await
    .unwrap()
}
