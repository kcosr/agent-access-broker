#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "synthetic-local-identity-token-1234567890";

fn command(socket: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-access"));
    command
        .arg("identity-token")
        .arg("--socket")
        .arg(socket)
        .stdin(Stdio::null());
    command
}

fn response(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn run(response: Vec<u8>, configure: impl FnOnce(&mut Command)) -> (Output, String) {
    let temp = tempfile::tempdir().unwrap();
    let socket = temp.path().join("local.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "helper did not contact the socket"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = Vec::new();
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let mut bytes = [0; 1024];
            let length = stream.read(&mut bytes).unwrap();
            assert!(length > 0, "helper closed before its request headers");
            request.extend_from_slice(&bytes[..length]);
            assert!(request.len() <= 8192);
        }
        // The helper may stop reading immediately on a disallowed size/header.
        let _ = stream.write_all(&response);
        String::from_utf8(request).unwrap()
    });
    let mut command = command(&socket);
    configure(&mut command);
    let output = command.output().unwrap();
    let request = server.join().unwrap();
    (output, request)
}

fn assert_failure(output: &Output) -> &str {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "failure must not write to stdout");
    let message = std::str::from_utf8(&output.stderr).unwrap();
    assert!(message.ends_with('\n'));
    assert_eq!(message.lines().count(), 1, "one plain failure message");
    assert!(!message.as_bytes().contains(&0x1b));
    assert!(!message.contains(TOKEN));
    message
}

#[test]
fn consumes_the_broker_owned_local_operation_fixtures() {
    for (status, body, expected_stdout, expected_stderr) in [
        (
            200,
            include_str!("../../../tests/fixtures/local-identity-token/success.json"),
            "synthetic-local-identity-token-0123456789abcdef\n",
            "",
        ),
        (
            403,
            include_str!("../../../tests/fixtures/local-identity-token/refused.json"),
            "",
            "this OS account cannot obtain an identity token\n",
        ),
        (
            400,
            include_str!("../../../tests/fixtures/local-identity-token/invalid.json"),
            "",
            "the local credential request was refused as invalid\n",
        ),
        (
            503,
            include_str!("../../../tests/fixtures/local-identity-token/unavailable.json"),
            "",
            "local credential socket is unavailable\n",
        ),
        (
            429,
            r#"{"error":"rate_limited","message":"Try again later."}"#,
            "",
            "too many local credential requests; try again in a minute\n",
        ),
    ] {
        let (output, _) = run(response(status, body), |_| {});
        assert_eq!(output.status.success(), status == 200);
        assert_eq!(output.stdout, expected_stdout.as_bytes());
        assert_eq!(output.stderr, expected_stderr.as_bytes());
    }
}

#[test]
fn emits_only_the_token_and_newline_without_ordinary_cli_configuration_or_credentials() {
    let (output, request) = run(
        response(
            200,
            &serde_json::json!({"identityToken": TOKEN}).to_string(),
        ),
        |command| {
            command
                .args([
                    "--config",
                    "/does-not-exist/config.toml",
                    "--url",
                    "not-a-url",
                    "--token-value",
                    "must-not-be-sent",
                    "--token-file",
                    "/does-not-exist/token",
                    "--identity-header",
                    "not a header",
                    "--identity-scheme",
                    "not a scheme",
                ])
                .env("AGENT_ACCESS_CONFIG", "/does-not-exist/env-config.toml")
                .env("AGENT_ACCESS_TOKEN", "environment-secret")
                .env("AGENT_ACCESS_TOKEN_FILE", "/does-not-exist/env-token")
                .env("AGENT_ACCESS_NO_TOKEN", "invalid")
                .env("AGENT_ACCESS_OUTPUT_FORMAT", "retired")
                .env("HTTP_PROXY", "http://127.0.0.1:1")
                .env("ALL_PROXY", "http://127.0.0.1:1");
        },
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, format!("{TOKEN}\n").as_bytes());
    assert!(output.stderr.is_empty());
    let request = request.to_ascii_lowercase();
    assert!(request.starts_with("post /v1/local/identity-token http/1.1\r\n"));
    for forbidden in [
        "authorization:",
        "cookie:",
        "x-aw-",
        "must-not-be-sent",
        "environment-secret",
    ] {
        assert!(!request.contains(forbidden));
    }
    assert!(request.ends_with("\r\n\r\n"));
    assert!(!request.contains("transfer-encoding:"));
    assert!(
        request
            .lines()
            .all(|line| !line.starts_with("content-length:") || line == "content-length: 0")
    );
}

#[test]
fn every_refusal_emits_one_value_free_plain_message_only_on_stderr() {
    for (status, code, expected) in [
        (
            403,
            "os_account_refused",
            "this OS account cannot obtain an identity token",
        ),
        (
            403,
            "os_account_unknown",
            "the OS account could not be verified",
        ),
        (
            403,
            "no_matching_account",
            "no user account matches this OS account",
        ),
        (403, "principal_disabled", "the user account is disabled"),
        (403, "identity_access_paused", "identity access is paused"),
        (
            403,
            "identity_access_missing",
            "identity access is not configured",
        ),
        (
            403,
            "no_account_username",
            "the user account has no usable username",
        ),
        (
            403,
            "account_username_awaiting_confirmation",
            "the account username needs administrator confirmation",
        ),
        (
            403,
            "account_username_reserved",
            "the account username is reserved",
        ),
        (
            403,
            "group_limit_exceeded",
            "the user account exceeds the group limit",
        ),
        (
            403,
            "identity_token_unavailable",
            "the user account has no identity token",
        ),
        (
            400,
            "request_invalid",
            "the local credential request was refused as invalid",
        ),
        (503, "unavailable", "local credential socket is unavailable"),
    ] {
        let body = serde_json::json!({"error": code, "message": format!("{TOKEN}\n\u{1b}[31m")});
        let (output, _) = run(response(status, &body.to_string()), |_| {});
        assert_eq!(assert_failure(&output), format!("{expected}\n"));
    }
}

#[test]
fn malformed_success_never_emits_a_partial_credential() {
    for body in [
        "null".into(),
        "{}".into(),
        "not json".into(),
        "{\"identityToken\":null}".into(),
        "{\"identityToken\":42}".into(),
        serde_json::json!([TOKEN]).to_string(),
        serde_json::json!({"identityToken": TOKEN, "other": true}).to_string(),
        format!("{{\"identityToken\":\"{TOKEN}\",\"identityToken\":\"{TOKEN}\"}}"),
        format!("{{\"identityToken\":\"{TOKEN}\"}} trailing"),
    ] {
        let (output, _) = run(response(200, &body), |_| {});
        assert_eq!(
            assert_failure(&output),
            "local credential socket returned an invalid response\n"
        );
    }
}

#[test]
fn invalid_token_bytes_and_lengths_never_reach_stdout() {
    for token in [
        String::new(),
        "a".repeat(31),
        "a".repeat(4097),
        format!("{TOKEN}\n"),
        format!("{TOKEN}\r"),
        format!("{TOKEN}\t"),
        format!("{TOKEN}\0"),
        format!("{TOKEN} another-line"),
        format!("{TOKEN}é"),
        format!("{TOKEN}/"),
        format!("{TOKEN}="),
        format!("aab_ak_{}", "a".repeat(43)),
    ] {
        let body = serde_json::json!({"identityToken": token}).to_string();
        let (output, _) = run(response(200, &body), |_| {});
        assert_eq!(
            assert_failure(&output),
            "local credential socket returned an invalid response\n"
        );
    }
}

#[test]
fn accepts_the_existing_identity_token_bounds_and_token_byte_grammar() {
    for token in [
        "a".repeat(32),
        "a".repeat(4096),
        format!("{TOKEN}!#$%&'*+-.^_`|~"),
    ] {
        let body = serde_json::json!({"identityToken": token}).to_string();
        let (output, _) = run(response(200, &body), |_| {});
        assert!(output.status.success());
        assert_eq!(output.stdout, format!("{token}\n").as_bytes());
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn bounds_known_and_streamed_response_sizes() {
    let oversized = " ".repeat(16 * 1024 + 1);
    let responses = [
        response(200, &oversized),
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{oversized}\r\n0\r\n\r\n", oversized.len()).into_bytes(),
    ];
    for response in responses {
        let (output, _) = run(response, |_| {});
        assert_eq!(
            assert_failure(&output),
            "local credential socket returned an invalid response\n"
        );
    }
}

#[test]
fn rejects_unknown_refusals_redirects_wrong_status_and_non_json() {
    for response in [
        response(403, &serde_json::json!({"error": TOKEN, "message": TOKEN}).to_string()),
        response(403, &serde_json::json!({"error": "os_account_refused", "message": TOKEN, "extra": true}).to_string()),
        response(201, &serde_json::json!({"identityToken": TOKEN}).to_string()),
        response(403, "[\"os_account_refused\", \"refused\"]"),
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    ] {
        let (output, _) = run(response, |_| {});
        assert_eq!(assert_failure(&output), "local credential socket returned an invalid response\n");
    }
}

#[test]
fn missing_socket_is_value_free_and_output_file_is_rejected_without_creation() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join(TOKEN);
    let output = command(&missing).output().unwrap();
    assert_eq!(
        assert_failure(&output),
        "local credential socket is unavailable\n"
    );
    let destination = temp.path().join("must-not-exist");
    let output = command(&missing)
        .arg("--output")
        .arg(&destination)
        .output()
        .unwrap();
    assert_eq!(
        assert_failure(&output),
        "identity-token writes only to stdout; --output is not supported\n"
    );
    assert!(!destination.exists());
}
