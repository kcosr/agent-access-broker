//! Microsoft Graph v1.0 requests and complete-response validation.
use super::canonical_microsoft_uuid;
use crate::canonical_microsoft_enrollment_email;
use agent_access_provider::ReasonCode;
use serde::Deserialize;
use url::Url;

pub const GRAPH_HOST: &str = "graph.microsoft.com";
const USER_FIELDS: &str = "id,displayName,mail,userPrincipalName,accountEnabled";
const GROUP_FIELDS: &str = "id,displayName,securityEnabled";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryError {
    InvalidInput,
    Unavailable,
    NotFound,
    NotSecurityGroup,
    TooLarge,
}

impl DirectoryError {
    pub fn reason(self) -> ReasonCode {
        match self {
            Self::InvalidInput => ReasonCode::InputInvalid,
            Self::Unavailable => ReasonCode::DirectoryUnavailable,
            Self::NotFound => ReasonCode::DirectoryObjectNotFound,
            Self::NotSecurityGroup => ReasonCode::DirectoryNotSecurityGroup,
            Self::TooLarge => ReasonCode::DirectoryTooLarge,
        }
    }
}

pub fn object_id(value: &str) -> Result<String, DirectoryError> {
    canonical_microsoft_uuid(&value.to_ascii_lowercase()).map_err(|_| DirectoryError::Unavailable)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Collection {
    Users,
    Groups,
}

impl Collection {
    fn path(self) -> &'static str {
        match self {
            Self::Users => "users",
            Self::Groups => "groups",
        }
    }
    fn fields(self) -> &'static str {
        match self {
            Self::Users => USER_FIELDS,
            Self::Groups => GROUP_FIELDS,
        }
    }

    pub fn search(self, query: &str) -> Url {
        let quoted = query.replace('\'', "''");
        let filter = match self {
            Self::Users => format!(
                "startswith(displayName,'{quoted}') or startswith(mail,'{quoted}') or startswith(userPrincipalName,'{quoted}')"
            ),
            Self::Groups => {
                format!("securityEnabled eq true and startswith(displayName,'{quoted}')")
            }
        };
        let mut url = endpoint(self.path());
        url.query_pairs_mut().extend_pairs([
            ("$filter", filter.as_str()),
            ("$select", self.fields()),
            ("$count", "true"),
            ("$top", "20"),
        ]);
        url
    }

    pub fn by_id(self, id: &str) -> Result<Url, DirectoryError> {
        let mut url = endpoint(&format!("{}/{}", self.path(), object_id(id)?));
        url.query_pairs_mut().append_pair("$select", self.fields());
        Ok(url)
    }
}

fn endpoint(path: &str) -> Url {
    Url::parse(&format!("https://{GRAPH_HOST}/v1.0/{path}"))
        .expect("fixed Graph URL and validated path")
}

pub fn group_members(id: &str) -> Result<Url, DirectoryError> {
    let mut url = endpoint(&format!(
        "groups/{}/transitiveMembers/microsoft.graph.user",
        object_id(id)?
    ));
    url.query_pairs_mut().extend_pairs([
        ("$select", USER_FIELDS),
        ("$top", "200"),
        ("$count", "true"),
    ]);
    Ok(url)
}

pub fn member_of(id: &str) -> Result<Url, DirectoryError> {
    let mut url = endpoint(&format!(
        "users/{}/transitiveMemberOf/microsoft.graph.group",
        object_id(id)?
    ));
    url.query_pairs_mut()
        .extend_pairs([("$select", "id"), ("$top", "200"), ("$count", "true")]);
    Ok(url)
}

pub fn next_page(first: &Url, link: &str) -> Result<Url, DirectoryError> {
    // Inspect the original authority and path before URL normalization drops
    // default ports or resolves dot segments. Never send the bearer elsewhere.
    let uri: http::Uri = link.parse().map_err(|_| DirectoryError::Unavailable)?;
    if uri.scheme_str() != Some("https")
        || !uri
            .authority()
            .is_some_and(|a| a.as_str().eq_ignore_ascii_case(GRAPH_HOST))
        || uri.path() != first.path()
        || link.contains('#')
    {
        return Err(DirectoryError::Unavailable);
    }
    let mut url = Url::parse(link).map_err(|_| DirectoryError::Unavailable)?;
    let mut count = url.query_pairs().filter(|(name, _)| name == "$count");
    match (count.next(), count.next()) {
        (None, None) => {
            url.query_pairs_mut().append_pair("$count", "true");
        }
        (Some((_, value)), None) if value == "true" => {}
        _ => return Err(DirectoryError::Unavailable),
    }
    Ok(url)
}

#[derive(Deserialize)]
pub struct Page<T> {
    pub value: Vec<T>,
    #[serde(default, rename = "@odata.nextLink", deserialize_with = "present_link")]
    pub next: Option<String>,
}
fn present_link<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    #[serde(deserialize_with = "deserialize_id")]
    pub id: String,
    pub display_name: Option<String>,
    pub mail: Option<String>,
    pub user_principal_name: Option<String>,
    pub account_enabled: bool,
}

fn deserialize_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    object_id(&String::deserialize(d)?)
        .map_err(|_| serde::de::Error::custom("invalid directory object ID"))
}

impl User {
    pub fn name(&self) -> String {
        self.display_name
            .as_deref()
            .and_then(display_name)
            .or_else(|| self.user_principal_name.as_deref().and_then(display_name))
            .unwrap_or_else(|| self.id.clone())
    }

    pub fn email(&self) -> Option<String> {
        self.mail
            .as_deref()
            .and_then(canonical_microsoft_enrollment_email)
    }
}

/// Clean a name from a Microsoft token or Graph before applying its byte limit.
pub fn display_name(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    let mut end = value.len().min(256);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    Some(value[..end].trim_end().to_owned())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    #[serde(deserialize_with = "deserialize_id")]
    pub id: String,
    pub display_name: Option<String>,
    pub security_enabled: bool,
}

impl Group {
    pub fn name(&self) -> String {
        self.display_name
            .as_deref()
            .and_then(display_name)
            .unwrap_or_else(|| self.id.clone())
    }
}

#[derive(Deserialize)]
pub struct GroupId {
    #[serde(deserialize_with = "deserialize_id")]
    pub id: String,
}
