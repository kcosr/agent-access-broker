//! One optional directory read for the unlabeled mentions in an admitted read.
use super::*;
use agent_access_atlassian::{known_account_id, valid_display_name};
use serde::de::{Error as _, SeqAccess, Visitor};
use serde_json::value::RawValue;

#[cfg(test)]
mod tests;

pub(crate) const MAX_DIRECTORY_USERS: usize = 100;
const MAX_REQUEST_BYTES: u64 = 16 * 1024;
const MAX_RESPONSE_BYTES: u64 = 512 * 1024;
const DIRECTORY_SCOPE: &str = "read:user:confluence";

/// Only an explicitly optional outcome may accompany a successful read.
/// The map contains usable names keyed by exact requested account ID.
#[derive(Clone, PartialEq, Eq)]
pub enum ConfluenceDirectoryOutcome {
    Users(BTreeMap<String, String>),
    ScopeMissing,
    Denied,
    Limited,
    Timeout,
    RateLimited,
    UpstreamUnavailable,
}

pub(crate) fn directory_timeout(limits: &ProviderLimits, reserve: Duration) -> Option<Duration> {
    let remaining = current_provider_finalization()
        .and_then(|context| context.deadline())
        .map(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()));
    io_timeout(
        Duration::from_millis(limits.request_timeout_ms),
        reserve,
        remaining,
    )
}

fn io_timeout(
    provider: Duration,
    reserve: Duration,
    remaining: Option<Duration>,
) -> Option<Duration> {
    let mut timeout = provider.min(Duration::from_secs(1));
    if let Some(left) = remaining {
        let reserve = reserve.max(Duration::from_millis(500));
        timeout = timeout.min(left / 4).min(left.saturating_sub(reserve));
    }
    (timeout >= Duration::from_millis(100)).then_some(timeout)
}

pub(super) async fn resolve_mentions(
    backend: &HttpConfluenceBackend,
    credential: &AtlassianCredential,
    ids: &[String],
    reserve: Duration,
) -> Result<ConfluenceDirectoryOutcome, ConfluenceBackendError> {
    use ConfluenceDirectoryOutcome::*;
    let limits = &backend.limits;
    if directory_timeout(limits, reserve).is_none() {
        return Ok(Timeout);
    }
    if ids.is_empty() || ids.len() > MAX_DIRECTORY_USERS {
        return Ok(Limited);
    }
    let mut requested = BTreeSet::new();
    for id in ids {
        if !known_account_id(id) || !requested.insert(id.as_str()) {
            return Ok(UpstreamUnavailable);
        }
    }
    // The ID grammar excludes JSON escapes and bounds the serialized batch.
    let Ok(body) = serde_json::to_vec(&json!({"accountIds": ids})) else {
        return Ok(UpstreamUnavailable);
    };
    if body.len() as u64 > MAX_REQUEST_BYTES.min(limits.max_http_body_bytes) {
        return Ok(Limited);
    }
    let url = backend
        .api_v2_base(credential)?
        .join("users-bulk")
        .map_err(|_| {
            ConfluenceBackendError::Protocol("Confluence directory route is invalid".to_owned())
        })?;
    let client = &backend.client_for(credential)?.single_attempt_client;
    let Some(presented) = credential.present_for_scope(DIRECTORY_SCOPE).await? else {
        return Ok(ScopeMissing);
    };
    let Some(timeout) = directory_timeout(limits, reserve) else {
        return Ok(Timeout);
    };

    // The transport deadline covers sending and consuming the response. Host
    // checks and access revalidation must never be cancelled as a soft timeout.
    let request = client
        .request(Method::POST, url)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .body(body)
        .timeout(timeout);
    let budget = UpstreamRequestBudget::new(1);
    let call = UpstreamCall::new(mentions::PERMISSION)
        .with_authorization(presented.authorization())
        .with_request_budget(&budget);
    // A users-bulk 401 can mean missing directory permission. It must never
    // reject the execution credential, consume its recovery, or trigger a replay.
    let mut response = match client.send(request, call).await {
        Ok(response) => response,
        Err(error) => return send_failure(error),
    };
    let trace = take_upstream_trace(&mut response);
    let cap = MAX_RESPONSE_BYTES.min(limits.max_upstream_response_bytes);
    let (outcome, reason) = match read_users(response, cap, requested).await {
        Ok(users) => (Users(users), None),
        Err((outcome, reason)) => (outcome, Some(reason.into())),
    };
    if let Some(trace) = trace {
        trace.complete(reason);
    }
    Ok(outcome)
}

fn send_failure(
    error: UpstreamError,
) -> Result<ConfluenceDirectoryOutcome, ConfluenceBackendError> {
    match error {
        UpstreamError::Authorization(failure) => Err(ConfluenceBackendError::Credential(*failure)),
        UpstreamError::Timeout
        | UpstreamError::NotSent {
            timed_out: true, ..
        } => Ok(ConfluenceDirectoryOutcome::Timeout),
        UpstreamError::Transport(_) | UpstreamError::NotSent { .. } | UpstreamError::Redirect => {
            Ok(ConfluenceDirectoryOutcome::UpstreamUnavailable)
        }
        other => Err(confluence_upstream_error(other)),
    }
}

async fn read_users(
    response: reqwest::Response,
    cap: u64,
    requested: BTreeSet<&str>,
) -> Result<BTreeMap<String, String>, (ConfluenceDirectoryOutcome, ReasonCode)> {
    use ConfluenceDirectoryOutcome::*;
    match response.status().as_u16() {
        200 => {}
        401 => return Err((Denied, ReasonCode::UpstreamUnauthorized)),
        403 | 404 => return Err((Denied, ReasonCode::UpstreamForbidden)),
        429 => return Err((RateLimited, ReasonCode::UpstreamRateLimited)),
        201..=399 => return Err((UpstreamUnavailable, ReasonCode::UpstreamProtocolFailed)),
        _ => return Err((UpstreamUnavailable, ReasonCode::UpstreamFailed)),
    }
    let bytes = read_bounded_body(response, cap, None)
        .await
        .map_err(|error| match error {
            BodyReadError::TooLarge | BodyReadError::BudgetExceeded => {
                (Limited, ReasonCode::UpstreamProtocolFailed)
            }
            BodyReadError::IdleTimeout
            | BodyReadError::Transport {
                timed_out: true, ..
            } => (Timeout, ReasonCode::UpstreamTimeout),
            _ => (UpstreamUnavailable, ReasonCode::UpstreamConnectionFailed),
        })?;
    parse_users(&bytes, requested).ok_or((UpstreamUnavailable, ReasonCode::UpstreamProtocolFailed))
}

// Serde structs also accept positional arrays. Require JSON objects here so
// an array can never supply an identity or an envelope by field position.
fn object<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Option<T> {
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

fn parse_users(bytes: &[u8], requested: BTreeSet<&str>) -> Option<BTreeMap<String, String>> {
    #[derive(Deserialize)]
    struct Response<'a> {
        #[serde(borrow)]
        results: &'a RawValue,
    }

    let response: Response<'_> = object(bytes)?;
    let mut decoder = serde_json::Deserializer::from_str(response.results.get());
    serde::Deserializer::deserialize_seq(&mut decoder, RequestedUsers(requested)).ok()
}

/// Consume each requested ID once, including rows with no usable name. Avoid
/// allocating a user list or decoding unrelated profile data into a JSON tree.
struct RequestedUsers<'a>(BTreeSet<&'a str>);

impl<'de> Visitor<'de> for RequestedUsers<'_> {
    type Value = BTreeMap<String, String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an array of the requested Confluence users")
    }

    fn visit_seq<S: SeqAccess<'de>>(mut self, mut rows: S) -> Result<Self::Value, S::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct User {
            account_id: String,
            display_name: Option<String>,
        }

        let mut users = BTreeMap::new();
        while let Some(row) = rows.next_element::<&RawValue>()? {
            let user: User = object(row.get().as_bytes())
                .ok_or_else(|| S::Error::custom("invalid Confluence user"))?;
            if !self.0.remove(user.account_id.as_str()) {
                return Err(S::Error::custom("unexpected Confluence user"));
            }
            if let Some(name) = user.display_name {
                if !valid_display_name(&name) {
                    return Err(S::Error::custom("invalid Confluence display name"));
                }
                users.insert(user.account_id, name);
            }
        }
        Ok(users)
    }
}
