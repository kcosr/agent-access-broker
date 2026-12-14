//! App-only directory reads. Each operation shares a retry budget across its
//! token requests and Graph pages. Directory response bodies never enter errors.
use crate::state::MicrosoftOidcProviderRuntime;
use agent_access_core::microsoft_oidc::directory::{
    self, Collection, DirectoryError, Group, GroupId, Page, User,
};
use agent_access_core::microsoft_oidc::renewal::{TokenEndpointBody, TokenEndpointResponse};
use axum::http::{Request, header};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::Instant;
use url::Url;

type Result<T> = std::result::Result<T, DirectoryError>;

pub(crate) struct MicrosoftDirectory {
    token: Mutex<Option<(String, Instant)>>,
    person_reads: Semaphore,
}
impl Default for MicrosoftDirectory {
    fn default() -> Self {
        Self {
            token: Mutex::new(None),
            person_reads: Semaphore::new(4),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Caller,
    Capacity,
    Token,
    Graph,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ReadFailure {
    pub(crate) kind: DirectoryError,
    pub(crate) endpoint: Endpoint,
    pub(crate) status: Option<u16>,
    pub(crate) retries: u8,
}
impl ReadFailure {
    pub(crate) fn graph_access_refused(&self) -> bool {
        self.endpoint == Endpoint::Graph && matches!(self.status, Some(401 | 403))
    }

    pub(crate) fn mark_capacity_refusal(&self, details: &mut Value) {
        if self.endpoint == Endpoint::Capacity {
            details["directoryRead"] = Value::from("busy");
        }
    }
}

type ReadResult<T> = std::result::Result<T, ReadFailure>;

struct Read<'a> {
    provider: &'a MicrosoftOidcProviderRuntime,
    account_pass: Option<&'a AtomicBool>,
    retries: u8,
    endpoint: Endpoint,
    status: Option<u16>,
}

impl<'a> Read<'a> {
    fn new(provider: &'a MicrosoftOidcProviderRuntime) -> Self {
        Self {
            provider,
            account_pass: None,
            retries: 0,
            endpoint: Endpoint::Token,
            status: None,
        }
    }

    fn finish<T>(&self, operation: &str, result: Result<T>) -> ReadResult<T> {
        result.map_err(|kind| {
            let failure = ReadFailure {
                kind,
                endpoint: self.endpoint,
                status: self.status,
                retries: self.retries,
            };
            tracing::warn!(event = "microsoft_directory_read_failed", read = operation,
                endpoint = ?failure.endpoint, httpStatus = failure.status,
                retries = failure.retries, reasonCode = failure.kind.reason().as_str(),
                "Microsoft directory read failed");
            failure
        })
    }

    async fn retry(&mut self, response: &TokenEndpointResponse) -> Result<bool> {
        if response.status() != Some(429) {
            return Ok(false);
        }
        let now = self.provider.clock().now();
        let wait = response
            .retry_after()
            .ok_or(DirectoryError::Unavailable)?
            .not_before(now)
            .signed_duration_since(now)
            .to_std()
            .map_err(|_| DirectoryError::Unavailable)?;
        if self.retries >= 3 || wait > Duration::from_secs(10) {
            return Err(DirectoryError::Unavailable);
        }
        self.retries += 1;
        tokio::time::sleep(wait).await;
        Ok(true)
    }

    async fn token(&mut self) -> Result<String> {
        self.endpoint = Endpoint::Token;
        self.status = None;
        let mut cache = self.provider.directory.token.lock().await;
        // A concurrent reader may have failed to acquire an application
        // token while this buffered account was waiting for the cache.
        if self
            .account_pass
            .is_some_and(|allowed| !allowed.load(Ordering::Relaxed))
        {
            self.endpoint = Endpoint::Caller;
            return Err(DirectoryError::Unavailable);
        }
        if let Some((token, until)) = cache.as_ref()
            && *until > Instant::now() + Duration::from_secs(300)
        {
            return Ok(token.clone());
        }
        let config = self.provider.config();
        let metadata = self
            .provider
            .metadata_for_start()
            .await
            .map_err(|_| DirectoryError::Unavailable)?;
        let endpoint = metadata
            .metadata()
            .token_endpoint()
            .ok_or(DirectoryError::Unavailable)?;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "client_credentials")
            .append_pair("client_id", config.client_id())
            .append_pair("client_secret", config.secrets().client_secret())
            .append_pair("scope", "https://graph.microsoft.com/.default")
            .finish();
        let issued = Instant::now();
        loop {
            let request = Request::post(endpoint.url().as_str())
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT, "application/json")
                .body(form.as_bytes().to_vec())
                .map_err(|_| DirectoryError::Unavailable)?;
            let response = self.provider.http_client().token_request(request).await;
            self.status = response.status();
            if self.retry(&response).await? {
                continue;
            }
            #[derive(Deserialize)]
            struct AppToken {
                access_token: String,
                token_type: String,
                expires_in: u64,
            }
            if response.status() != Some(200) {
                return Err(DirectoryError::Unavailable);
            }
            let token: AppToken = decode(object_body(response)?)?;
            if !token.token_type.eq_ignore_ascii_case("bearer")
                || token.expires_in == 0
                || token.access_token.is_empty()
                || !token.access_token.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(DirectoryError::Unavailable);
            }
            let expiry = issued
                .checked_add(Duration::from_secs(token.expires_in))
                .ok_or(DirectoryError::Unavailable)?;
            *cache = Some((token.access_token.clone(), expiry));
            return Ok(token.access_token);
        }
    }

    async fn get(&mut self, url: &Url, list: bool) -> Result<Value> {
        loop {
            let token = self.token().await?;
            let mut bearer = header::HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| DirectoryError::Unavailable)?;
            bearer.set_sensitive(true);
            let mut request = Request::get(url.as_str())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, bearer);
            if list {
                request = request.header("ConsistencyLevel", "eventual");
            }
            self.endpoint = Endpoint::Graph;
            self.status = None;
            let response = self
                .provider
                .http_client()
                .graph_request(
                    request
                        .body(Vec::new())
                        .map_err(|_| DirectoryError::Unavailable)?,
                )
                .await;
            self.status = response.status();
            if matches!(self.status, Some(401 | 403)) {
                let mut cache = self.provider.directory.token.lock().await;
                if cache.as_ref().is_some_and(|(current, _)| current == &token) {
                    *cache = None;
                }
            }
            if self.retry(&response).await? {
                continue;
            }
            return match response.status() {
                Some(200) => object_body(response),
                Some(404) if !list => {
                    let body = object_body(response)?;
                    match body.pointer("/error/code").and_then(Value::as_str) {
                        Some("Request_ResourceNotFound") => Err(DirectoryError::NotFound),
                        _ => Err(DirectoryError::Unavailable),
                    }
                }
                _ => Err(DirectoryError::Unavailable),
            };
        }
    }

    async fn one_user(&mut self, id: &str) -> Result<User> {
        let user: User = decode(self.get(&Collection::Users.by_id(id)?, false).await?)?;
        if !user.id.eq_ignore_ascii_case(id) {
            return Err(DirectoryError::Unavailable);
        }
        Ok(user)
    }

    async fn one_group(&mut self, id: &str) -> Result<Group> {
        let group: Group = decode(self.get(&Collection::Groups.by_id(id)?, false).await?)?;
        if !group.id.eq_ignore_ascii_case(id) {
            return Err(DirectoryError::Unavailable);
        }
        if !group.security_enabled {
            return Err(DirectoryError::NotSecurityGroup);
        }
        Ok(group)
    }

    async fn page<T: DeserializeOwned>(&mut self, url: &Url) -> Result<(Vec<T>, Option<Url>)> {
        let page: Page<Value> = decode(self.get(url, true).await?)?;
        let entries = page
            .value
            .into_iter()
            .map(decode)
            .collect::<Result<Vec<T>>>()?;
        let next = page
            .next
            .map(|link| directory::next_page(url, &link))
            .transpose()?;
        Ok((entries, next))
    }

    async fn pages<T: DeserializeOwned>(
        &mut self,
        first: Url,
        page_limit_error: DirectoryError,
        mut collect: impl FnMut(Vec<T>) -> Result<()>,
    ) -> Result<()> {
        let mut url = first;
        for _ in 0..100 {
            let (entries, next) = self.page(&url).await?;
            collect(entries)?;
            match next {
                Some(next) => url = next,
                None => return Ok(()),
            }
        }
        Err(page_limit_error)
    }
}

fn object_body(response: TokenEndpointResponse) -> Result<Value> {
    let TokenEndpointBody::Complete(body) = response.into_body() else {
        return Err(DirectoryError::Unavailable);
    };
    let object: Value = serde_json::from_slice(&body).map_err(|_| DirectoryError::Unavailable)?;
    if !object.is_object() {
        return Err(DirectoryError::Unavailable);
    }
    Ok(object)
}

fn decode<T: DeserializeOwned>(value: Value) -> Result<T> {
    if !value.is_object() {
        return Err(DirectoryError::Unavailable);
    }
    serde_json::from_value(value).map_err(|_| DirectoryError::Unavailable)
}

fn found<T>(result: Result<T>) -> Result<Vec<T>> {
    match result {
        Ok(v) => Ok(vec![v]),
        Err(DirectoryError::NotFound | DirectoryError::NotSecurityGroup) => Ok(vec![]),
        Err(e) => Err(e),
    }
}

impl MicrosoftOidcProviderRuntime {
    pub(crate) async fn directory_user(&self, id: &str) -> ReadResult<User> {
        let mut read = Read::new(self);
        let result = read.one_user(id).await;
        read.finish("user_by_id", result)
    }

    pub(crate) async fn buffered_directory_user(
        &self,
        id: &str,
        allowed: &AtomicBool,
    ) -> Option<ReadResult<User>> {
        let mut read = Read::new(self);
        read.account_pass = Some(allowed);
        let result = read.one_user(id).await;
        (read.endpoint != Endpoint::Caller).then(|| read.finish("user_by_id", result))
    }

    pub(crate) async fn search_users(&self, q: &str) -> ReadResult<Vec<User>> {
        let mut read = Read::new(self);
        let result = async {
            if let Ok(id) = directory::object_id(q) {
                return found(read.one_user(&id).await);
            }
            let (rows, _) = read.page(&Collection::Users.search(q)).await?;
            if rows.len() > 20 {
                return Err(DirectoryError::Unavailable);
            }
            Ok(rows)
        }
        .await;
        read.finish("search_users", result)
    }

    pub(crate) async fn search_groups(&self, q: &str) -> ReadResult<Vec<Group>> {
        let mut read = Read::new(self);
        let result = async {
            if let Ok(id) = directory::object_id(q) {
                return found(read.one_group(&id).await);
            }
            let (mut rows, _) = read.page::<Group>(&Collection::Groups.search(q)).await?;
            if rows.len() > 20 {
                return Err(DirectoryError::Unavailable);
            }
            rows.retain(|group| group.security_enabled);
            Ok(rows)
        }
        .await;
        read.finish("search_groups", result)
    }

    pub(crate) async fn directory_group(&self, id: &str) -> ReadResult<Group> {
        let mut read = Read::new(self);
        let result = read.one_group(id).await;
        read.finish("group", result)
    }
    pub(crate) async fn group_members(&self, id: &str) -> ReadResult<(Group, Vec<User>)> {
        let mut read = Read::new(self);
        let result = async {
            let group = read.one_group(id).await?;
            let mut users = Vec::new();
            read.pages(
                directory::group_members(id)?,
                DirectoryError::TooLarge,
                |entries| {
                    if users.len() + entries.len() > 10_000 {
                        return Err(DirectoryError::TooLarge);
                    }
                    users.extend(entries);
                    Ok(())
                },
            )
            .await?;
            Ok((group, users))
        }
        .await;
        read.finish("group_members", result)
    }

    pub(crate) async fn verified_person(
        &self,
        id: &str,
        targets: Vec<agent_access_core::DirectoryMapping>,
    ) -> ReadResult<agent_access_core::DirectoryPerson> {
        let ids = targets
            .iter()
            .map(|target| target.external_group_id.clone())
            .collect();
        let (user, groups) = self.person(id, &ids).await?;
        Ok(agent_access_core::DirectoryPerson {
            user,
            groups,
            targets,
        })
    }

    pub(crate) async fn person(
        &self,
        id: &str,
        mapped: &BTreeSet<String>,
    ) -> ReadResult<(User, BTreeSet<String>)> {
        let caller_error = |kind| ReadFailure {
            kind,
            endpoint: Endpoint::Caller,
            status: None,
            retries: 0,
        };
        let normalize = |id: &str| {
            directory::object_id(id).map_err(|_| caller_error(DirectoryError::InvalidInput))
        };
        let id = normalize(id)?;
        let mapped = mapped
            .iter()
            .map(|id| normalize(id))
            .collect::<ReadResult<BTreeSet<_>>>()?;
        let _permit = self
            .directory
            .person_reads
            .try_acquire()
            .map_err(|_| ReadFailure {
                endpoint: Endpoint::Capacity,
                ..caller_error(DirectoryError::Unavailable)
            })?;
        let mut read = Read::new(self);
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            let user = read.one_user(&id).await?;
            let mut matched = BTreeSet::new();
            if !mapped.is_empty() {
                read.pages(
                    directory::member_of(&id)?,
                    DirectoryError::Unavailable,
                    |entries: Vec<GroupId>| {
                        matched.extend(
                            entries
                                .into_iter()
                                .map(|g| g.id)
                                .filter(|id| mapped.contains(id)),
                        );
                        Ok(())
                    },
                )
                .await?;
            }
            Ok((user, matched))
        })
        .await
        .unwrap_or(Err(DirectoryError::Unavailable));
        read.finish("person", result)
    }
}
