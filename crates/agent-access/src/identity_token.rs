//! Raw-string credential helper for the local OS user's identity token.
//!
//! This transport is deliberately independent of ordinary CLI configuration,
//! environment credentials, HTTP proxies, redirects, and Broker identity headers.

use std::path::Path;

pub(crate) const DEFAULT_SOCKET: &str = "/run/agent-access-broker/local.sock";

#[cfg(target_os = "linux")]
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
#[cfg(target_os = "linux")]
const MALFORMED: &str = "local credential socket returned an invalid response";
#[cfg(target_os = "linux")]
const UNAVAILABLE: &str = "local credential socket is unavailable";

pub(crate) async fn run(socket: &Path) -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;

        let token = fetch(socket, std::time::Duration::from_secs(10)).await?;
        let mut output = token.into_bytes();
        output.push(b'\n');
        std::io::stdout()
            .lock()
            .write_all(&output)
            .map_err(|_| "could not write the identity token to stdout")
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Err("identity-token requires Linux peer credentials")
    }
}

#[cfg(target_os = "linux")]
async fn fetch(socket: &Path, timeout: std::time::Duration) -> Result<String, &'static str> {
    // One deadline includes connection, headers and every body chunk. No retry
    // or alternate transport may turn a local operation into a network request.
    tokio::time::timeout(timeout, async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .unix_socket(socket.to_owned())
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| UNAVAILABLE)?;
        let mut response = client
            .post("http://localhost/v1/local/identity-token")
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::CONNECTION, "close")
            .send()
            .await
            .map_err(|_| UNAVAILABLE)?;
        let status = response.status();
        if !response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
            })
            || response
                .content_length()
                .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(MALFORMED);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| UNAVAILABLE)? {
            if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(body.len()) {
                return Err(MALFORMED);
            }
            body.extend_from_slice(&chunk);
        }
        parse_answer(status, &body)
    })
    .await
    .map_err(|_| "local credential socket request timed out")?
}

#[cfg(target_os = "linux")]
fn parse_answer(status: reqwest::StatusCode, body: &[u8]) -> Result<String, &'static str> {
    #[derive(serde::Deserialize)]
    #[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
    struct Success {
        identity_token: String,
    }
    agent_access_core::deserialize_object_only!(Success);

    #[derive(serde::Deserialize)]
    #[serde(remote = "Self", deny_unknown_fields)]
    struct Refusal {
        error: String,
        // Require the wire member, but never emit arbitrary response text. It
        // could carry control characters, personal data or a reflected secret.
        #[serde(rename = "message")]
        _message: String,
    }
    agent_access_core::deserialize_object_only!(Refusal);

    if status == reqwest::StatusCode::OK {
        let answer: Success = serde_json::from_slice(body).map_err(|_| MALFORMED)?;
        let token = answer.identity_token;
        if !(32..=4096).contains(&token.len())
            || token.starts_with("aab_ak_")
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return Err(MALFORMED);
        }
        return Ok(token);
    }
    let answer: Refusal = serde_json::from_slice(body).map_err(|_| MALFORMED)?;
    let message = match (status.as_u16(), answer.error.as_str()) {
        (403, "os_account_refused") => "this OS account cannot obtain an identity token",
        (403, "os_account_unknown") => "the OS account could not be verified",
        (403, "no_matching_account") => "no user account matches this OS account",
        (403, "principal_disabled") => "the user account is disabled",
        (403, "identity_access_paused") => "identity access is paused",
        (403, "identity_access_missing") => "identity access is not configured",
        (403, "no_account_username") => "the user account has no usable username",
        (403, "account_username_awaiting_confirmation") => {
            "the account username needs administrator confirmation"
        }
        (403, "account_username_reserved") => "the account username is reserved",
        (403, "group_limit_exceeded") => "the user account exceeds the group limit",
        (403, "identity_token_unavailable") => "the user account has no identity token",
        (400, "request_invalid") => "the local credential request was refused as invalid",
        (429, "rate_limited") => "too many local credential requests; try again in a minute",
        (503, "unavailable") => UNAVAILABLE,
        _ => return Err(MALFORMED),
    };
    Err(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_default_and_explicit_socket_paths() {
        for (args, expected) in [
            (vec!["agent-access", "identity-token"], DEFAULT_SOCKET),
            (
                vec![
                    "agent-access",
                    "identity-token",
                    "--socket",
                    "/run/example.sock",
                ],
                "/run/example.sock",
            ),
        ] {
            let super::super::Command::IdentityToken { socket } =
                super::super::Cli::try_parse_from(args).unwrap().command
            else {
                panic!("expected identity-token command");
            };
            assert_eq!(socket, Path::new(expected));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn total_deadline_bounds_stalled_headers_and_stalled_bodies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for partial_body in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let socket = temp.path().join("socket");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                // An HTTP peer must receive the request before responding;
                // otherwise Hyper correctly rejects an unsolicited response.
                let mut request = Vec::new();
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let mut bytes = [0; 1024];
                    let length = stream.read(&mut bytes).await.unwrap();
                    assert!(length > 0);
                    request.extend_from_slice(&bytes[..length]);
                    assert!(request.len() <= 8192);
                }
                if partial_body {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"identityToken\":\"").await.unwrap();
                }
                std::future::pending::<()>().await;
            });
            let result = fetch(&socket, std::time::Duration::from_millis(100)).await;
            server.abort();
            let _ = server.await;
            assert_eq!(
                result,
                Err("local credential socket request timed out"),
                "partial body: {partial_body}"
            );
        }
    }
}
