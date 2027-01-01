mod documentation;

use super::*;
use agent_access_provider::test_support::{InvocationBuilder, TestHost, bearer_credential};
use reqwest::header::{HeaderName, HeaderValue};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn config(server: &MockServer) -> GitlabProviderConfig {
    serde_json::from_value(json!({"api_base_url":format!("{}/api/v4",server.uri()),"web_base_url":format!("{}/gitlab",server.uri()),"allowed_upstream_hosts":[format!("{}/api/v4/**",server.uri())]})).unwrap()
}
fn scope() -> SearchAuthorizationScope {
    SearchAuthorizationScope::from_selectors(
        vec![ScalarResourceSelector::Namespace {
            value: "team".into(),
        }],
        vec![ScalarResourceSelector::Namespace {
            value: "team/private".into(),
        }],
    )
}
fn invocation(action: &str, input: Value, scope: SearchAuthorizationScope) -> ProviderInvocation {
    InvocationBuilder::new("gitlab", action)
        .inputs(input)
        .search(SearchAuthorization::new("repository", scope))
        .credential(bearer_credential("execution-only"))
        .build()
}
fn provider(config: GitlabProviderConfig) -> GitlabProvider {
    GitlabProvider::new(config, &TestHost::default().context()).unwrap()
}
fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (key, value) in pairs {
        out.append(
            HeaderName::from_bytes(key.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    out
}
fn offset_url(page: u64, size: u32) -> Url {
    Url::parse(&format!("https://gitlab.example/api/v4/search?search=needle&scope=issues&search_type=advanced&page={page}&per_page={size}")).unwrap()
}
fn link(url: &Url, position: u64, relation: &str) -> String {
    let mut url = url.clone();
    let mut fields: Vec<_> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    fields.iter_mut().find(|(key, _)| key == "page").unwrap().1 = position.to_string();
    url.query_pairs_mut().clear().extend_pairs(fields);
    format!("<{url}>; rel=\"{relation}\"")
}
fn issue(project: u64, id: u64) -> Value {
    json!({"project_id":project,"id":1000+id,"iid":id,"title":"authorized title","state":"opened","description":"preview"})
}
async fn project(server: &MockServer, id: u64, path_with_namespace: &str, status: u16) {
    Mock::given(method("GET"))
        .and(path(format!("/api/v4/projects/{id}")))
        .and(header("authorization", "Bearer execution-only"))
        .respond_with(
            ResponseTemplate::new(status)
                .set_body_json(json!({"id":id,"path_with_namespace":path_with_namespace})),
        )
        .mount(server)
        .await;
}
async fn page(server: &MockServer, page: u64, body: Value, next: Option<&str>) {
    let mut response = ResponseTemplate::new(200)
        .insert_header("X-Search-Type", "basic")
        .set_body_json(body);
    if let Some(next) = next {
        response = response.insert_header("X-Next-Page", next);
    }
    Mock::given(method("GET"))
        .and(path("/api/v4/search"))
        .and(query_param("page", page.to_string()))
        .and(query_param("scope", "issues"))
        .and(query_param("search_type", "basic"))
        .and(header("authorization", "Bearer execution-only"))
        .respond_with(response)
        .mount(server)
        .await;
}

#[test]
fn input_validation_and_capability_matrix_are_closed() {
    let config = GitlabSearchConfig::default();
    assert!(parse_inputs("project.list", &json!({}), &config).is_ok());
    for input in [
        json!({"search":"needle"}),
        json!({"includeNamespaces":true}),
        json!({"archived":false}),
        json!({"project":"team/repo"}),
        json!({"engine":"basic"}),
        json!({"maxResults":0}),
        json!({"maxResults":51}),
        json!({"maxResults":null}),
        json!({"pageToken":null}),
        json!({"pageToken":""}),
        json!({"pageToken":"x".repeat(513)}),
    ] {
        assert!(
            parse_inputs("project.list", &input, &config).is_err(),
            "{input}"
        );
    }
    assert!(parse_inputs("project.search", &json!({}), &config).is_ok());
    assert!(parse_inputs("search.issues", &json!({"search":" needle "}), &config).is_ok());
    for input in [
        json!({"search":""}),
        json!({"search":"  "}),
        json!({"search":"x","maxResults":0}),
        json!({"search":"x","pageToken":"é"}),
        json!({"search":"x","scope":"users"}),
        json!({"search":"x","project":"/team/repo"}),
        json!({"search":"x","engine":"zoekt"}),
        json!({"search":"x","regex":false}),
        json!({"search":"x","project":null}),
    ] {
        assert!(
            parse_inputs("search.issues", &input, &config).is_err(),
            "{input}"
        );
    }
    assert!(parse_inputs("search.code", &json!({"search":"x"}), &config).is_err());
    assert!(
        parse_inputs(
            "search.code",
            &json!({"search":"x","project":"team/repo"}),
            &config
        )
        .is_ok()
    );
    let mut zoekt = config;
    zoekt.engines.zoekt.instance_categories = vec!["code".into()];
    assert_eq!(
        parse_inputs(
            "search.code",
            &json!({"search":"x","engine":"zoekt"}),
            &zoekt
        )
        .unwrap()
        .regex,
        Some(false)
    );
    assert!(
        parse_inputs(
            "search.code",
            &json!({"search":"é".repeat(257),"project":"team/repo"}),
            &zoekt
        )
        .is_err()
    );
}

fn assert_invalid_search_outcome(error: &ProviderError, message: &str) {
    assert_eq!(error.message, message);
    assert_eq!(error.decision(), Decision::Deny);
    assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
    assert_eq!(error.reason_code().http_status(), 400);
    assert!(error.result.is_none());
    assert!(error.audit.is_none());
    assert!(error.object_ids.is_none());
    assert!(error.upstream_status.is_none());
    assert!(error.upstream_duration_ms.is_none());
}

#[test]
fn search_input_denials_name_fields_without_supplied_values() {
    let config = GitlabSearchConfig::default();
    for (action, input, message) in [
        (
            "search.issues",
            json!(["PRIVATE_VALUE"]),
            "GitLab search inputs must be an object",
        ),
        (
            "project.list",
            json!({"PRIVATE_VALUE": true}),
            "GitLab project.list accepts only maxResults and pageToken",
        ),
        (
            "search.issues",
            json!({"search": null}),
            "GitLab search requires search to be a string",
        ),
        (
            "search.issues",
            json!({}),
            "GitLab search requires search to contain 1–512 UTF-8 bytes after trimming; omit it only for project discovery",
        ),
        (
            "project.search",
            json!({"search": "  "}),
            "GitLab search requires search to contain 1–512 UTF-8 bytes after trimming; omit it only for project discovery",
        ),
        (
            "search.issues",
            json!({"search": "PRIVATE_VALUE", "project": null}),
            "GitLab search project must be a string",
        ),
        (
            "search.issues",
            json!({"search": "PRIVATE_VALUE", "project": "PRIVATE_VALUE"}),
            "GitLab search project must be a canonical namespace/project path",
        ),
        (
            "search.issues",
            json!({"search": "PRIVATE_VALUE", "engine": null}),
            "GitLab search engine must be a string",
        ),
        (
            "search.issues",
            json!({"search": "PRIVATE_VALUE", "engine": "PRIVATE_VALUE"}),
            "GitLab search engine is not enabled for this action",
        ),
        (
            "search.code",
            json!({"search": "PRIVATE_VALUE", "project": "team/repo", "regex": null}),
            "GitLab search regex must be a boolean",
        ),
        (
            "search.code",
            json!({"search": "PRIVATE_VALUE", "project": "team/repo", "regex": false}),
            "GitLab search regex is accepted only with engine zoekt, including regex: false",
        ),
        (
            "search.code",
            json!({"search": "PRIVATE_VALUE", "regex": null}),
            "GitLab search.code requires project with engine basic",
        ),
        (
            "project.list",
            json!({"maxResults": null}),
            "GitLab search maxResults must be an integer within the published range",
        ),
        (
            "project.search",
            json!({"maxResults": 0}),
            "GitLab search maxResults must be an integer within the published range",
        ),
        (
            "project.list",
            json!({"pageToken": null}),
            "GitLab search pageToken must be a string",
        ),
        (
            "project.search",
            json!({"pageToken": "PRIVATE_VALUE_é"}),
            "GitLab search pageToken must contain 1–512 ASCII bytes",
        ),
        (
            "project.search",
            json!({"includeNamespaces": null}),
            "GitLab search includeNamespaces must be a boolean",
        ),
        (
            "project.search",
            json!({"archived": "PRIVATE_VALUE"}),
            "GitLab search archived must be a boolean",
        ),
    ] {
        let error = parse_inputs(action, &input, &config).err().unwrap();
        assert_invalid_search_outcome(&error, message);
        assert!(!format!("{error:?}").contains("PRIVATE_VALUE"));
    }
}

#[test]
fn search_route_denials_never_echo_unknown_action_or_engine_names() {
    for (action, engine) in [
        ("search.PRIVATE_VALUE", "basic"),
        ("search.code", "PRIVATE_VALUE"),
        ("search.code", "zoekt PRIVATE_VALUE"),
    ] {
        for has_project in [false, true] {
            let error = invalid_project_route(action, engine, has_project);
            assert_invalid_search_outcome(
                &error,
                "GitLab search engine is not enabled for this action",
            );
            assert!(!format!("{error:?}").contains("PRIVATE_VALUE"));
        }
    }
    let config = GitlabSearchConfig::default();
    for engine in ["advanced", "zoekt", "PRIVATE_VALUE"] {
        let error = parse_inputs(
            "search.issues",
            &json!({"search": "PRIVATE_VALUE", "engine": engine}),
            &config,
        )
        .err()
        .unwrap();
        assert_invalid_search_outcome(
            &error,
            "GitLab search engine is not enabled for this action",
        );
        assert!(!format!("{error:?}").contains("PRIVATE_VALUE"));
    }
}

#[test]
fn search_input_normalization_and_optional_discovery_are_unchanged() {
    let config = GitlabSearchConfig::default();
    for action in ["project.list", "project.search"] {
        let inputs = parse_inputs(action, &json!({}), &config).unwrap();
        assert!(inputs.search.is_none());
        assert!(inputs.engine.is_none());
        assert!(inputs.regex.is_none());
        assert!(inputs.archived.is_none());
        assert!(inputs.include_namespaces);
        assert_eq!(inputs.max_results, 50);
    }
    let query = "é".repeat(256);
    let token = "x".repeat(512);
    let inputs = parse_inputs(
        "search.issues",
        &json!({"search": format!("  {query}  "), "maxResults": 50, "pageToken": token}),
        &config,
    )
    .unwrap();
    assert_eq!(inputs.search.as_deref(), Some(query.as_str()));
    assert_eq!(inputs.page_token.as_deref(), Some(token.as_str()));
    assert_eq!(inputs.max_results, 50);
    assert_eq!(inputs.engine.as_deref(), Some("basic"));
    assert!(inputs.regex.is_none());
    for input in [
        json!({"search": "é".repeat(257)}),
        json!({"search": "x", "maxResults": 51}),
        json!({"search": "x", "pageToken": "x".repeat(513)}),
        json!({"search": "x", "project": " team/repo "}),
        json!({"search": "x", "engine": " basic "}),
    ] {
        assert!(parse_inputs("search.issues", &input, &config).is_err());
    }
    let inputs = parse_inputs(
        "project.search",
        &json!({"includeNamespaces": false, "archived": false}),
        &config,
    )
    .unwrap();
    assert!(!inputs.include_namespaces);
    assert_eq!(inputs.archived, Some(false));
}

#[test]
fn configuration_rejects_unknown_duplicate_impossible_and_unusable_defaults() {
    assert!(
        serde_json::from_value::<GitlabSearchConfig>(json!({"engines":{"elastic":{}}})).is_err()
    );
    for patch in [
        json!({"default_engine":"other"}),
        json!({"max_candidate_pages":0}),
        json!({"max_candidate_pages":33}),
        json!({"max_upstream_requests":51}),
        json!({"max_upstream_requests":4097}),
        json!({"max_scan_bytes":1048575}),
        json!({"engines":{"basic":{"instance_categories":["code"]}}}),
        json!({"engines":{"basic":{"project_categories":["issues","issues"]}}}),
        json!({"engines":{"advanced":{"project_categories":["unknown"]}}}),
        json!({"engines":{"zoekt":{"project_categories":["issues"]}}}),
        json!({"default_engine":"advanced"}),
    ] {
        let config: GitlabSearchConfig = serde_json::from_value(patch.clone()).unwrap();
        let mut errors = vec![];
        config.validate(&mut errors);
        assert!(!errors.is_empty(), "{patch}");
    }
    let config: GitlabSearchConfig = serde_json::from_value(
        json!({"engines":{"basic":{"project_categories":[],"instance_categories":[]}}}),
    )
    .unwrap();
    let mut errors = vec![];
    config.validate(&mut errors);
    assert!(errors.is_empty());
}

#[test]
fn offset_pagination_obeys_every_evidence_case() {
    use pagination::Next::*;
    let url = offset_url(1, 10);
    for count in [1, 9, 10] {
        assert_eq!(
            pagination::offset(&HeaderMap::new(), &url, 1, 10, count, false).unwrap(),
            Position(2)
        );
    }
    assert_eq!(
        pagination::offset(&HeaderMap::new(), &url, 1, 10, 0, false).unwrap(),
        End
    );
    assert_eq!(
        pagination::offset(&headers(&[("x-next-page", "")]), &url, 1, 10, 10, false).unwrap(),
        End
    );
    assert_eq!(
        pagination::offset(&headers(&[("x-next-page", "2")]), &url, 1, 10, 0, false).unwrap(),
        Position(2)
    );
    for relation in ["next", "last"] {
        assert_eq!(
            pagination::offset(
                &headers(&[("link", &link(&url, 2, relation))]),
                &url,
                1,
                10,
                0,
                false
            )
            .unwrap(),
            Position(2)
        );
    }
    assert_eq!(
        pagination::offset(
            &headers(&[("link", &link(&url, 1, "last"))]),
            &url,
            1,
            10,
            10,
            false
        )
        .unwrap(),
        End
    );
    assert_eq!(
        pagination::offset(
            &headers(&[("link", "<https://elsewhere.example/help>; rel=\"help\"")]),
            &url,
            1,
            10,
            1,
            false
        )
        .unwrap(),
        Position(2)
    );
    assert_eq!(
        pagination::offset(
            &headers(&[("link", &link(&url, 1, "first"))]),
            &url,
            1,
            10,
            1,
            false
        )
        .unwrap(),
        Position(2)
    );
    // With a numeric header, proxy-generated origin/base/query values are not
    // authority. The scalar page and any supplied page size still must agree.
    assert_eq!(
        pagination::offset(
            &headers(&[
                ("x-next-page", "2"),
                (
                    "link",
                    "<https://proxy.example/other?different=x&page=2&per_page=10>; rel=\"next\""
                )
            ]),
            &url,
            1,
            10,
            10,
            false
        )
        .unwrap(),
        Position(2)
    );
}

#[test]
fn pagination_rejects_skips_duplicates_loops_and_untrusted_link_evidence() {
    let url = offset_url(2, 10);
    for pairs in [
        vec![("x-next-page", "4")],
        vec![("x-next-page", "3"), ("x-next-page", "3")],
        vec![("x-next-page", "+3")],
        vec![("x-next-page", ""), ("link", &link(&url, 3, "last"))],
        vec![("link", &link(&url, 1, "last"))],
        vec![("link", &link(&url, 4, "next"))],
        vec![
            ("x-next-page", "3"),
            ("link", "<https://proxy.example/?page=3&page=3>; rel=next"),
        ],
        vec![
            ("x-next-page", "3"),
            (
                "link",
                "<https://proxy.example/?page=3&per_page=9>; rel=next",
            ),
        ],
        vec![(
            "link",
            "<https://proxy.example/?page=3&per_page=10>; rel=next",
        )],
        vec![(
            "link",
            &format!("{}, {}", link(&url, 3, "next"), link(&url, 3, "next")),
        )],
        vec![("x-next-page", "3"), ("link", "not a link; rel=next")],
    ] {
        assert!(
            pagination::offset(&headers(&pairs), &url, 2, 10, 1, false).is_err(),
            "{pairs:?}"
        );
    }
}

#[test]
fn advanced_window_never_claims_completion_at_ceiling() {
    use pagination::Next::*;
    for count in [0, 1, 100] {
        assert_eq!(
            pagination::offset(
                &headers(&[("x-next-page", "")]),
                &offset_url(100, 100),
                100,
                100,
                count,
                true
            )
            .unwrap(),
            Window
        );
    }
    assert_eq!(
        pagination::offset(
            &headers(&[("x-next-page", "")]),
            &offset_url(133, 75),
            133,
            75,
            75,
            true
        )
        .unwrap(),
        Window
    );
    assert_eq!(
        pagination::offset(
            &headers(&[("x-next-page", "")]),
            &offset_url(133, 75),
            133,
            75,
            1,
            true
        )
        .unwrap(),
        End
    );
    assert_eq!(
        pagination::offset(&HeaderMap::new(), &offset_url(133, 75), 133, 75, 1, true).unwrap(),
        Window
    );
    assert_eq!(
        pagination::offset(&HeaderMap::new(), &offset_url(133, 75), 133, 75, 0, true).unwrap(),
        Window
    );
}

#[test]
fn keyset_validates_complete_page_progress_and_exact_next_id() {
    use pagination::Next::*;
    let url = Url::parse(
        "https://gitlab.example/api/v4/projects?per_page=2&id_after=10&pagination=keyset",
    )
    .unwrap();
    let items = vec![json!({"id":11}), json!({"id":15})];
    assert_eq!(
        pagination::keyset(&HeaderMap::new(), &url, 10, &items).unwrap(),
        Position(15)
    );
    assert_eq!(
        pagination::keyset(&HeaderMap::new(), &url, 10, &[]).unwrap(),
        End
    );
    let next = "<https://gitlab.example/api/v4/projects?per_page=2&id_after=15&pagination=keyset>; rel=next";
    assert_eq!(
        pagination::keyset(&headers(&[("link", next)]), &url, 10, &items).unwrap(),
        Position(15)
    );
    for next in [
        next.replace("id_after=15", "id_after=16"),
        next.replace("gitlab.example", "evil.example"),
        next.replace("per_page=2", "per_page=1"),
    ] {
        assert!(pagination::keyset(&headers(&[("link", &next)]), &url, 10, &items).is_err());
    }
    assert!(pagination::keyset(&headers(&[("link", next)]), &url, 10, &[]).is_err());
    assert!(pagination::keyset(&HeaderMap::new(), &url, 10, &[json!({"id":10})]).is_err());
    assert!(
        pagination::keyset(
            &HeaderMap::new(),
            &url,
            10,
            &[json!({"id":12}), json!({"id":11})]
        )
        .is_err()
    );
}

fn project_keyset_url(after: u64) -> Url {
    let mut url = Url::parse("https://gitlab.example/api/v4/projects?per_page=2&simple=false&pagination=keyset&order_by=id&sort=asc&search_namespaces=true").unwrap();
    if after > 0 {
        url.query_pairs_mut()
            .append_pair("id_after", &after.to_string());
    }
    url
}

fn project_keyset_default_link() -> &'static str {
    // Synthetic reserved-host reproduction of GitLab's added Link defaults.
    include_str!("fixtures/project-keyset-defaults.link").trim()
}

#[test]
fn project_keyset_accepts_known_link_defaults_for_browse_filters_and_later_pages() {
    let items = [json!({"id":11}), json!({"id":15})];
    for after in [0, 10] {
        for archived in [None, Some(false), Some(true)] {
            let mut url = project_keyset_url(after);
            let mut next = project_keyset_default_link().to_string();
            if let Some(archived) = archived {
                url = Url::parse(
                    &url.to_string()
                        .replace("search_namespaces=true", "search_namespaces=false"),
                )
                .unwrap();
                url.query_pairs_mut()
                    .append_pair("search", "needle & hay")
                    .append_pair("archived", if archived { "true" } else { "false" });
                next = next
                    .replace("search_namespaces=true", "search_namespaces=false")
                    .replace(
                        ">;",
                        &format!("&search=needle%20%26%20hay&archived={archived}>;"),
                    );
            }
            assert_eq!(
                pagination::keyset(&headers(&[("link", &next)]), &url, after, &items).unwrap(),
                pagination::Next::Position(15),
                "after={after}, archived={archived:?}"
            );
        }
    }
}

#[test]
fn project_keyset_default_links_reject_mutated_contracts_and_duplicate_fields() {
    let url = project_keyset_url(10);
    let next = project_keyset_default_link();
    let items = [json!({"id":11}), json!({"id":15})];
    let mut invalid = Vec::new();
    for key in [
        "imported",
        "include_hidden",
        "membership",
        "owned",
        "repository_checksum_failed",
        "starred",
        "statistics",
        "wiki_checksum_failed",
        "with_custom_attributes",
        "with_issues_enabled",
        "with_merge_requests_enabled",
    ] {
        invalid.push(next.replace(&format!("{key}=false"), &format!("{key}=true")));
    }
    for (original, replacement) in [
        ("page=1&", "page=2&"),
        ("page=1&", "page=0&"),
        ("membership=false", "membership=0"),
        ("membership=false", "membership=False"),
        ("membership=false", "membership="),
        ("simple=false&", ""),
        ("simple=false", "simple=true"),
        ("pagination=keyset&", ""),
        ("pagination=keyset", "pagination=offset"),
        ("order_by=id&", ""),
        ("order_by=id", "order_by=name"),
        ("sort=asc&", ""),
        ("sort=asc", "sort=desc"),
        ("per_page=2&", ""),
        ("per_page=2", "per_page=3"),
        ("search_namespaces=true&", ""),
        ("search_namespaces=true", "search_namespaces=false"),
        ("id_after=15&", ""),
        ("id_after=15", "id_after=16"),
        ("id_after=15", "id_after=10"),
        ("id_after=15", "id_after=0"),
        ("id_after=15", "id_after=-1"),
        ("id_after=15", "id_after=18446744073709551616"),
        ("https://", "http://"),
        ("gitlab.example", "elsewhere.example"),
        ("gitlab.example", "gitlab.example:8443"),
        ("gitlab.example", "user:password@gitlab.example"),
        ("/api/v4/projects?", "/api/v4/groups?"),
        (">;", "#fragment>;"),
    ] {
        assert!(next.contains(original));
        invalid.push(next.replace(original, replacement));
    }
    for added in [
        "unknown=false",
        "archived=false",
        "search=needle",
        "page=1",
        "membership=false",
        "id_after=15",
        "per_page=2",
        "per_%70age=2",
        "search_namespaces=true",
    ] {
        invalid.push(next.replace(">;", &format!("&{added}>;")));
    }
    invalid.push(format!("{next}, {next}"));
    for next in invalid {
        assert_eq!(
            pagination::keyset(&headers(&[("link", &next)]), &url, 10, &items)
                .unwrap_err()
                .reason_code(),
            ReasonCode::UpstreamProtocolFailed,
            "{next}"
        );
    }

    let mut filtered = Url::parse(
        &url.to_string()
            .replace("search_namespaces=true", "search_namespaces=false"),
    )
    .unwrap();
    filtered
        .query_pairs_mut()
        .append_pair("search", "needle")
        .append_pair("archived", "true");
    let next = next
        .replace("search_namespaces=true", "search_namespaces=false")
        .replace(">;", "&search=needle&archived=true>;");
    for (original, replacement) in [
        ("&search=needle", ""),
        ("search=needle", "search=other"),
        ("&archived=true", ""),
        ("archived=true", "archived=false"),
        ("search_namespaces=false&", ""),
        ("search_namespaces=false", "search_namespaces=true"),
    ] {
        let next = next.replace(original, replacement);
        assert!(
            pagination::keyset(&headers(&[("link", &next)]), &filtered, 10, &items).is_err(),
            "{next}"
        );
    }
    for (key, value) in [("membership", "true"), ("page", "2")] {
        let mut url = url.clone();
        url.query_pairs_mut().append_pair(key, value);
        assert!(
            pagination::keyset(
                &headers(&[("link", project_keyset_default_link())]),
                &url,
                10,
                &items
            )
            .is_err()
        );
    }
}

#[tokio::test]
async fn project_search_default_links_filter_results_and_reconstruct_continuation_requests() {
    assert_project_collection_pages("project.search").await;
}

#[tokio::test]
async fn project_list_default_links_filter_results_and_reconstruct_continuation_requests() {
    assert_project_collection_pages("project.list").await;
}

async fn assert_project_collection_pages(action: &str) {
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    let next = project_keyset_default_link().replace("https://gitlab.example", &server.uri());
    Mock::given(method("GET"))
        .and(path("/api/v4/projects"))
        .and(header("authorization", "Bearer execution-only"))
        .respond_with(move |request: &wiremock::Request| {
            let after = request.url.query_pairs().find(|(key, _)| key == "id_after").map(|(_, value)| value.into_owned());
            let (body, next) = match after.as_deref() {
                None => (json!([
                    {"id":11,"path_with_namespace":"hidden/secret","name":"DENIED_NAME","description":"DENIED_BODY"},
                    {"id":15,"path_with_namespace":"team/first","name":"First"}
                ]), Some(next.clone())),
                Some("15") => (json!([
                    {"id":16,"path_with_namespace":"team/private/secret","name":"DENIED_NAME","description":"DENIED_BODY"},
                    {"id":20,"path_with_namespace":"team/second","name":"Second"}
                ]), Some(next.replace("id_after=15", "id_after=20"))),
                Some("20") => (json!([]), None),
                _ => return ResponseTemplate::new(400),
            };
            let mut response = ResponseTemplate::new(200).set_body_json(body);
            if let Some(next) = next {
                response = response.insert_header("Link", next.as_str());
            }
            response
        })
        .expect(3)
        .mount(&server)
        .await;

    let mut input = json!({"maxResults":2});
    for expected in [Some("team/first"), Some("team/second"), None] {
        let result = provider
            .invoke_strict(invocation(action, input.clone(), scope()))
            .await
            .unwrap();
        let released = format!(
            "{:?}{:?}{:?}",
            result.result, result.audit, result.object_ids
        );
        for denied in ["DENIED", "hidden/secret", "team/private/secret"] {
            assert!(!released.contains(denied));
        }
        if let Some(expected) = expected {
            assert_eq!(result.result["count"], 1);
            assert_eq!(result.result["items"][0]["project"], expected);
            assert_eq!(result.result["scanStatus"], "more");
            input["pageToken"] = result.result["nextPageToken"].clone();
            assert!(input["pageToken"].is_string());
        } else {
            assert_eq!(result.result["count"], 0);
            assert_eq!(result.result["scanStatus"], "exhausted");
            assert!(result.result.get("nextPageToken").is_none());
        }
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    for (request, after) in requests.iter().zip([0, 15, 20]) {
        let actual: BTreeMap<_, _> = request.url.query_pairs().collect();
        let expected = project_keyset_url(after);
        let expected: BTreeMap<_, _> = expected.query_pairs().collect();
        assert_eq!(
            actual, expected,
            "Upstream Link defaults must not become request inputs"
        );
    }
}

#[tokio::test]
async fn discovery_filters_live_listing_without_project_lookups_and_resumes_keysets() {
    assert_project_collection_binding("project.search").await;
}

#[tokio::test]
async fn project_list_filters_without_lookups_and_binds_its_own_action_and_scope() {
    assert_project_collection_binding("project.list").await;
}

async fn assert_project_collection_binding(action: &str) {
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    Mock::given(method("GET")).and(path("/api/v4/projects")).and(query_param("simple","false")).and(query_param("pagination","keyset")).and(query_param("order_by","id")).and(query_param("sort","asc")).and(query_param("search_namespaces","true"))
        .respond_with(|req:&wiremock::Request|{
            let after=req.url.query_pairs().find(|(key,_)|key=="id_after").map(|(_,v)|v.into_owned());
            ResponseTemplate::new(200).set_body_json(if after.is_some(){json!([])}else{json!([{"id":1,"path_with_namespace":"hidden/secret","name":"DENIED_NAME","description":"DENIED_BODY","archived":false},{"id":2,"path_with_namespace":"team/new-repository","name":"New","description":"visible","archived":false}])})
        }).expect(2).mount(&server).await;
    let first = provider
        .invoke_strict(invocation(action, json!({"maxResults":2}), scope()))
        .await
        .unwrap();
    assert_eq!(first.result["count"], 1);
    assert_eq!(first.result["items"][0]["project"], "team/new-repository");
    assert_eq!(first.result["scanStatus"], "more");
    let serialized = format!("{:?}{:?}{:?}", first.result, first.audit, first.object_ids);
    assert!(!serialized.contains("DENIED"));
    assert!(!serialized.contains("hidden/secret"));
    let token = first.result["nextPageToken"].as_str().unwrap();
    assert_eq!(token.len(), 99);
    let other_action = if action == "project.list" {
        "project.search"
    } else {
        "project.list"
    };
    for (action, size, boundary) in [
        (other_action, 2, scope()),
        (action, 1, scope()),
        (
            action,
            2,
            SearchAuthorizationScope::from_selectors(vec![ScalarResourceSelector::All], vec![]),
        ),
    ] {
        let error = provider
            .invoke_strict(invocation(
                action,
                json!({"maxResults":size,"pageToken":token}),
                boundary,
            ))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    let second = provider
        .invoke_strict(invocation(
            action,
            json!({"maxResults":2,"pageToken":token}),
            scope(),
        ))
        .await
        .unwrap();
    assert_eq!(second.result["scanStatus"], "exhausted");
    assert!(second.result.get("engine").is_none());
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn project_list_empty_budget_pages_preserve_independent_allows_and_current_inventory() {
    let server = MockServer::start().await;
    let mut cfg = config(&server);
    cfg.search.max_candidate_pages = 1;
    let provider = provider(cfg);
    let scope = scope().union(&SearchAuthorizationScope::from_selectors(
        vec![ScalarResourceSelector::Exact {
            value: "team/private/reallowed".into(),
        }],
        vec![],
    ));
    Mock::given(method("GET")).and(path("/api/v4/projects"))
        .respond_with(|request: &wiremock::Request| {
            assert!(!request.url.query_pairs().any(|(key, _)| matches!(key.as_ref(), "search" | "archived")));
            let after = request.url.query_pairs().find(|(key, _)| key == "id_after").map(|(_, value)| value.into_owned());
            let items = match after.as_deref() {
                None => json!([{"id":1,"path_with_namespace":"team/private/denied","name":"DENIED_NAME"}]),
                Some("1") => json!([{"id":2,"path_with_namespace":"elsewhere/denied","name":"DENIED_NAME"}]),
                Some("2") => json!([{"id":3,"path_with_namespace":"team/private/reallowed","name":"Allowed","archived":true}]),
                Some("3") => json!([]),
                _ => panic!("unexpected continuation position"),
            };
            ResponseTemplate::new(200).set_body_json(items)
        }).expect(4).mount(&server).await;
    let mut input = json!({"maxResults":1});
    for (status, count) in [
        ("scan_budget", 0),
        ("scan_budget", 0),
        ("more", 1),
        ("exhausted", 0),
    ] {
        let result = provider
            .invoke_strict(invocation("project.list", input.clone(), scope.clone()))
            .await
            .unwrap();
        assert_eq!(result.result["scanStatus"], status);
        assert_eq!(result.result["count"], count);
        assert!(!format!("{:?}{:?}", result.result, result.audit).contains("DENIED"));
        if count == 1 {
            assert_eq!(
                result.result["items"][0]["project"],
                "team/private/reallowed"
            );
            assert_eq!(result.result["items"][0]["archived"], true);
        }
        if status == "exhausted" {
            assert!(result.result.get("nextPageToken").is_none());
        } else {
            input["pageToken"] = result.result["nextPageToken"].clone();
            assert!(input["pageToken"].is_string());
        }
    }
}

#[tokio::test]
async fn content_confirms_current_paths_discards_denied_and_unavailable_then_returns_whole_page() {
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    page(
        &server,
        1,
        json!([issue(1, 1), issue(2, 2), issue(3, 3), issue(4, 4)]),
        Some(""),
    )
    .await;
    project(&server, 1, "outside/moved", 200).await;
    project(&server, 2, "team/private/secret", 200).await;
    project(&server, 3, "team/deleted", 404).await;
    project(&server, 4, "team/reused", 200).await;
    let result = provider
        .invoke_strict(invocation(
            "search.issues",
            json!({"search":"needle","maxResults":4}),
            scope(),
        ))
        .await
        .unwrap();
    assert_eq!(result.result["count"], 1);
    assert_eq!(result.result["items"][0]["iid"], 4);
    assert_eq!(result.result["scanStatus"], "exhausted");
    let all = format!(
        "{:?}{:?}{:?}",
        result.result, result.audit, result.object_ids
    );
    for denied in ["outside/moved", "team/private/secret", "team/deleted"] {
        assert!(!all.contains(denied));
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 5);
}

#[tokio::test]
async fn filtered_page_budget_returns_empty_resumable_page_and_missing_headers_need_terminal_probe()
{
    let server = MockServer::start().await;
    let mut cfg = config(&server);
    cfg.search.max_candidate_pages = 1;
    let provider = provider(cfg);
    page(&server, 1, json!([issue(1, 1)]), None).await;
    project(&server, 1, "outside/hidden", 200).await;
    page(&server, 2, json!([issue(2, 2)]), None).await;
    project(&server, 2, "team/visible", 200).await;
    page(&server, 3, json!([]), None).await;
    let first = provider
        .invoke_strict(invocation(
            "search.issues",
            json!({"search":"needle","maxResults":2}),
            scope(),
        ))
        .await
        .unwrap();
    assert_eq!(first.result["count"], 0);
    assert_eq!(first.result["scanStatus"], "scan_budget");
    let second = provider
        .invoke_strict(invocation(
            "search.issues",
            json!({"search":"needle","maxResults":2,"pageToken":first.result["nextPageToken"]}),
            scope(),
        ))
        .await
        .unwrap();
    assert_eq!(second.result["count"], 1);
    assert_eq!(second.result["scanStatus"], "more");
    let last = provider
        .invoke_strict(invocation(
            "search.issues",
            json!({"search":"needle","maxResults":2,"pageToken":second.result["nextPageToken"]}),
            scope(),
        ))
        .await
        .unwrap();
    assert_eq!(last.result["scanStatus"], "exhausted");
}

#[tokio::test]
async fn every_confirmation_failure_except_candidate_403_404_aborts_without_cursor() {
    for status in [401, 403, 404, 500] {
        let server = MockServer::start().await;
        let provider = provider(config(&server));
        page(&server, 1, json!([issue(1, 1)]), Some("")).await;
        project(&server, 1, "team/repo", status).await;
        let result = provider
            .invoke_strict(invocation(
                "search.issues",
                json!({"search":"needle","maxResults":1}),
                scope(),
            ))
            .await;
        if matches!(status, 403 | 404) {
            assert_eq!(result.unwrap().result["count"], 0);
        } else {
            assert!(result.is_err());
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }
    for metadata in [
        json!({"id":0,"path_with_namespace":"team/repo"}),
        json!({"id":2,"path_with_namespace":"team/repo"}),
        json!({"id":1,"path_with_namespace":"bad path/repo"}),
    ] {
        let server = MockServer::start().await;
        let provider = provider(config(&server));
        page(&server, 1, json!([issue(1, 1)]), Some("2")).await;
        Mock::given(path("/api/v4/projects/1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
            .mount(&server)
            .await;
        assert!(
            provider
                .invoke_strict(invocation(
                    "search.issues",
                    json!({"search":"needle","maxResults":1}),
                    scope()
                ))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn all_six_categories_use_fixed_scopes_and_allowlisted_projections() {
    let cases = [
        ("issues", "issues", issue(7, 1), "descriptionPreview"),
        (
            "merge_requests",
            "merge_requests",
            json!({"id":12,"iid":2,"project_id":7,"target_project_id":7,"source_project_id":999,"title":"MR","state":"opened","description":"description"}),
            "descriptionPreview",
        ),
        (
            "code",
            "blobs",
            json!({"project_id":7,"path":"src/main.rs","ref":"main","startline":12,"data":"fn main()"}),
            "snippet",
        ),
        (
            "commits",
            "commits",
            json!({"project_id":7,"id":"a".repeat(40),"title":"Commit","message":"message"}),
            "messagePreview",
        ),
        (
            "wiki",
            "wiki_blobs",
            json!({"project_id":7,"group_id":null,"path":"guide.md","title":"Guide","data":"wiki"}),
            "snippet",
        ),
        (
            "comments",
            "notes",
            json!({"project_id":7,"id":123,"noteable_type":"Issue","noteable_iid":4,"noteable_id":999,"body":"comment"}),
            "bodyPreview",
        ),
    ];
    for (category, scope_name, mut hit, preview) in cases {
        let server = MockServer::start().await;
        let mut cfg = config(&server);
        cfg.search.default_engine = "advanced".into();
        cfg.search.engines.advanced.project_categories =
            CATEGORIES.iter().map(|s| (*s).into()).collect();
        cfg.search.engines.advanced.instance_categories =
            CATEGORIES.iter().map(|s| (*s).into()).collect();
        let provider = provider(cfg);
        hit["unexpected_secret"] = json!("DROP_THIS_FIELD");
        Mock::given(method("GET"))
            .and(path("/api/v4/search"))
            .and(query_param("scope", scope_name))
            .and(query_param("search_type", "advanced"))
            .and(query_param("search", "native expression"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("X-Search-Type", "advanced")
                    .insert_header("X-Next-Page", "")
                    .set_body_json(json!([hit])),
            )
            .mount(&server)
            .await;
        project(&server, 7, "team/repo", 200).await;
        let result = provider
            .invoke_strict(invocation(
                &format!("search.{category}"),
                json!({"search":" native expression ","maxResults":1}),
                scope(),
            ))
            .await
            .unwrap();
        assert_eq!(result.result["count"], 1, "{category}");
        assert_eq!(result.result["items"][0]["project"], "team/repo");
        assert!(result.result["items"][0].get(preview).is_some());
        assert!(!result.result.to_string().contains("DROP_THIS_FIELD"));
        assert!(!result.result.to_string().contains("source_project"));
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn explicit_project_uses_safe_rename_current_authority_and_numeric_route() {
    let server = MockServer::start().await;
    let mut cfg = config(&server);
    cfg.search.max_results = 1;
    cfg.search.max_upstream_requests = 4;
    let provider = provider(cfg);
    Mock::given(path("/api/v4/projects/old%2Frepo"))
        .respond_with(
            ResponseTemplate::new(301)
                .insert_header("Location", "https://untrusted.example/api/v4/projects/7")
                .set_body_string("redirect body"),
        )
        .expect(1)
        .mount(&server)
        .await;
    project(&server, 7, "team/current", 200).await;
    Mock::given(path("/api/v4/projects/7/search")).and(query_param("scope","blobs")).and(query_param("search_type","basic"))
        .respond_with(ResponseTemplate::new(200).insert_header("X-Search-Type","basic").insert_header("X-Next-Page","").set_body_json(json!([{"project_id":7,"path":"lib.rs","ref":"main","startline":1,"data":"needle"}]))).expect(1).mount(&server).await;
    let result = provider
        .invoke_strict(invocation(
            "search.code",
            json!({"search":"needle","project":"old/repo"}),
            scope(),
        ))
        .await
        .unwrap();
    assert_eq!(result.result["items"][0]["project"], "team/current");
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn explicit_project_and_collection_403_404_are_errors_and_hit_ownership_is_strict() {
    for status in [403, 404] {
        let server = MockServer::start().await;
        let provider = provider(config(&server));
        Mock::given(path("/api/v4/projects/team%2Frepo"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        assert!(
            provider
                .invoke_strict(invocation(
                    "search.code",
                    json!({"search":"needle","project":"team/repo"}),
                    scope()
                ))
                .await
                .is_err()
        );
        Mock::given(path("/api/v4/search"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        assert!(
            provider
                .invoke_strict(invocation(
                    "search.issues",
                    json!({"search":"needle"}),
                    scope()
                ))
                .await
                .is_err()
        );
    }
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    Mock::given(path("/api/v4/projects/team%2Frepo"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"id":1,"path_with_namespace":"team/repo"})),
        )
        .mount(&server)
        .await;
    Mock::given(path("/api/v4/projects/1/search"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("X-Search-Type", "basic")
                .insert_header("X-Next-Page", "")
                .set_body_json(json!([issue(2, 1)])),
        )
        .mount(&server)
        .await;
    assert_eq!(
        provider
            .invoke_strict(invocation(
                "search.issues",
                json!({"search":"needle","project":"team/repo"}),
                scope()
            ))
            .await
            .unwrap_err()
            .reason_code(),
        ReasonCode::UpstreamProtocolFailed
    );
}

#[tokio::test]
async fn headers_and_page_failure_never_return_partially_projected_items() {
    for engine in [None, Some("advanced"), Some("unknown")] {
        let server = MockServer::start().await;
        let provider = provider(config(&server));
        let mut response = ResponseTemplate::new(200).set_body_json(json!([issue(1, 1)]));
        if let Some(engine) = engine {
            response = response.insert_header("X-Search-Type", engine);
        }
        Mock::given(path("/api/v4/search"))
            .respond_with(response)
            .mount(&server)
            .await;
        assert_eq!(
            provider
                .invoke_strict(invocation(
                    "search.issues",
                    json!({"search":"needle"}),
                    scope()
                ))
                .await
                .unwrap_err()
                .reason_code(),
            ReasonCode::UpstreamProtocolFailed
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    page(
        &server,
        1,
        json!([issue(1,1),{"id":88,"project_id":"ambiguous"}]),
        Some("2"),
    )
    .await;
    project(&server, 1, "team/repo", 200).await;
    let error = provider
        .invoke_strict(invocation(
            "search.issues",
            json!({"search":"needle","maxResults":2}),
            scope(),
        ))
        .await
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert!(!format!("{error:?}").contains("ambiguous"));
}

#[tokio::test]
async fn unavailable_projects_are_memoized_and_reconfirmed_on_later_operations() {
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    page(&server, 1, json!([issue(1, 1), issue(1, 2)]), Some("")).await;
    project(&server, 1, "hidden/deleted", 404).await;
    for _ in 0..2 {
        assert_eq!(
            provider
                .invoke_strict(invocation(
                    "search.issues",
                    json!({"search":"needle","maxResults":2}),
                    scope()
                ))
                .await
                .unwrap()
                .result["count"],
            0
        );
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path() == "/api/v4/projects/1")
            .count(),
        2
    );
}

#[tokio::test]
async fn changing_boundaries_inputs_and_explicit_identity_invalidates_continuations() {
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    page(&server, 1, json!([issue(1, 1)]), Some("2")).await;
    project(&server, 1, "team/repo", 200).await;
    let input = json!({"search":"needle","maxResults":1});
    let first = provider
        .invoke_strict(invocation("search.issues", input.clone(), scope()))
        .await
        .unwrap();
    let token = first.result["nextPageToken"].clone();
    for (query, boundary) in [
        (
            json!({"search":"different","maxResults":1,"pageToken":token}),
            scope(),
        ),
        (
            json!({"search":"needle","maxResults":2,"pageToken":token}),
            scope(),
        ),
        (
            json!({"search":"needle","maxResults":1,"pageToken":token}),
            SearchAuthorizationScope::from_selectors(
                vec![ScalarResourceSelector::Exact {
                    value: "team/repo".into(),
                }],
                vec![],
            ),
        ),
    ] {
        assert_eq!(
            provider
                .invoke_strict(invocation("search.issues", query, boundary))
                .await
                .unwrap_err()
                .reason_code(),
            ReasonCode::InputInvalid
        );
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn request_and_decoded_byte_budgets_fail_before_partial_page_release() {
    let server = MockServer::start().await;
    let mut cfg = config(&server);
    cfg.search.max_results = 2;
    cfg.search.max_upstream_requests = 3;
    assert_eq!(
        provider(cfg)
            .invoke_strict(invocation(
                "search.issues",
                json!({"search":"needle"}),
                scope()
            ))
            .await
            .unwrap_err()
            .reason_code(),
        ReasonCode::UpstreamProtocolFailed
    );
    assert!(server.received_requests().await.unwrap().is_empty());
    page(&server, 1, json!([issue(1, 1)]), Some("2")).await;
    project(&server, 1, "team/repo", 200).await;
    let mut cfg = config(&server);
    let body = json!([issue(1, 1)]).to_string();
    cfg.search.max_scan_bytes = body.len() as u64 + 5;
    assert_eq!(
        provider(cfg)
            .invoke_strict(invocation(
                "search.issues",
                json!({"search":"needle","maxResults":1}),
                scope()
            ))
            .await
            .unwrap_err()
            .reason_code(),
        ReasonCode::UpstreamProtocolFailed
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[test]
fn projections_validate_owned_locators_preview_boundaries_and_comment_parents() {
    let config:GitlabProviderConfig=serde_json::from_value(json!({"api_base_url":"https://gitlab.example/gitlab/api/v4","web_base_url":"https://gitlab.example/gitlab"})).unwrap();
    let project =
        projection::Project::parse(&json!({"id":1,"path_with_namespace":"team/repo"})).unwrap();
    let mut candidate = issue(1, 8);
    candidate["description"] = json!("é".repeat(3000));
    let item = projection::content_item("search.issues", &candidate, &project, &config).unwrap();
    assert_eq!(item["descriptionPreview"].as_str().unwrap().len(), 4096);
    assert_eq!(item["previewTruncated"], true);
    assert_eq!(
        item["webUrl"],
        "https://gitlab.example/gitlab/team/repo/-/issues/8"
    );
    for url in [
        "https://gitlab.example/gitlab/other/repo/-/issues/8",
        "https://gitlab.example/gitlab/team/repo/-/issues/9",
        "https://gitlab.example/team/repo/-/issues/8",
        "https://evil.example/gitlab/team/repo/-/issues/8",
        "https://user:password@gitlab.example/gitlab/team/repo/-/issues/8",
        "https://gitlab.example/gitlab/team/repo/-/issues/8?search=hidden",
        "https://gitlab.example/gitlab/team/repo/-/issues/8#bad",
        "https://gitlab.example/gitlab/team%2Frepo/-/issues/8",
    ] {
        candidate["web_url"] = json!(url);
        assert!(
            projection::content_item("search.issues", &candidate, &project, &config)
                .unwrap()
                .get("webUrl")
                .is_none(),
            "{url}"
        );
    }
    for kind in ["Issue", "MergeRequest", "Snippet", "Commit"] {
        let mut note = json!({"id":11,"project_id":1,"noteable_type":kind,"noteable_id":987,"noteable_iid":4,"body":"preview","commit_id":"a".repeat(40)});
        let item = projection::content_item("search.comments", &note, &project, &config).unwrap();
        assert_eq!(item["parentKind"], kind);
        if kind == "Commit" {
            assert!(item.get("webUrl").is_none());
        } else {
            assert!(item["webUrl"].as_str().unwrap().ends_with("#note_11"));
        }
        note.as_object_mut().unwrap().remove("noteable_iid");
        if matches!(kind, "Issue" | "MergeRequest") {
            assert!(
                projection::content_item("search.comments", &note, &project, &config)
                    .unwrap()
                    .get("webUrl")
                    .is_none()
            );
        }
    }
    assert!(
        projection::owner(
            "search.comments",
            &json!({"project_id":1,"noteable_type":"Epic"})
        )
        .is_err()
    );
    assert_eq!(
        projection::owner(
            "search.comments",
            &json!({"project_id":null,"noteable_type":"Snippet"})
        )
        .unwrap(),
        None
    );
    assert_eq!(
        projection::owner("search.wiki", &json!({"group_id":4,"project_id":null})).unwrap(),
        None
    );
    assert_eq!(
        projection::owner("search.wiki", &json!({"group_id":4,"project_id":1})).unwrap(),
        Some(1)
    );
    assert!(
        projection::owner(
            "search.merge_requests",
            &json!({"project_id":1,"target_project_id":2})
        )
        .is_err()
    );
    let code = json!({"project_id":1,"path":"src/main.rs","ref":"main","data":"text","web_url":"https://gitlab.example/gitlab/team/repo/-/blob/other/src/main.rs"});
    assert!(
        projection::content_item("search.code", &code, &project, &config)
            .unwrap()
            .get("webUrl")
            .is_none()
    );
}

#[test]
fn descriptors_are_independent_sensitive_reads_with_plain_project_schemas() {
    let config:GitlabProviderConfig=serde_json::from_value(json!({"api_base_url":"https://gitlab.example/api/v4","web_base_url":"https://gitlab.example"})).unwrap();
    let descriptor = gitlab_descriptor(&config);
    descriptor.validate().unwrap();
    let actions: Vec<_> = descriptor
        .actions
        .iter()
        .filter(|a| is_search_action(&a.action))
        .collect();
    assert_eq!(actions.len(), 8);
    for action in &actions {
        assert!(action.read_only);
        assert_eq!(
            action.native_search,
            Some(NativeSearchEnforcement::ResultFiltered)
        );
        assert_eq!(action.lookup, LookupRequirement::None);
        assert!(action.presentation.is_none());
        assert!(!action.sensitive_output_pointers.is_empty());
        assert_eq!(action.input_schema["additionalProperties"], false);
    }
    let code = actions.iter().find(|a| a.action == "search.code").unwrap();
    assert_eq!(
        code.input_schema["properties"]["engine"]["enum"],
        json!(["basic"])
    );
    assert_eq!(code.input_schema["required"], json!(["search", "project"]));
    assert!(code.input_schema.get("allOf").is_none());
    assert!(code.input_schema["properties"].get("regex").is_none());
    let mut disabled = config;
    disabled.search.engines.basic = GitlabSearchEngineConfig::default();
    let descriptor = gitlab_descriptor(&disabled);
    assert_eq!(
        descriptor
            .actions
            .iter()
            .filter(|a| is_search_action(&a.action))
            .count(),
        2
    );
    assert!(
        descriptor
            .actions
            .iter()
            .any(|a| a.action == "project.search")
    );
    let list = descriptor
        .actions
        .iter()
        .find(|a| a.action == "project.list")
        .unwrap();
    assert_eq!(
        list.input_schema["properties"].as_object().unwrap().len(),
        2
    );
    assert!(list.input_schema["properties"].get("search").is_none());
}

#[test]
fn configured_search_routes_publish_plain_fields_and_preserve_acceptance() {
    for category in CATEGORIES {
        for engine in ["basic", "advanced", "zoekt"] {
            if engine == "zoekt" && *category != "code" {
                continue;
            }
            for (project_route, instance_route, project_guidance, action_guidance) in [
                (
                    true,
                    false,
                    "Required with every configured engine.",
                    "in one project",
                ),
                (
                    false,
                    true,
                    "Not available with the configured search engines; omit.",
                    "across authorized repositories",
                ),
                (
                    true,
                    true,
                    "Omit to search across authorized repositories, or give project to search one.",
                    "across authorized repositories; give project to search one",
                ),
            ] {
                if engine == "basic"
                    && instance_route
                    && !["issues", "merge_requests"].contains(category)
                {
                    continue;
                }
                let mut config: GitlabProviderConfig = serde_json::from_value(json!({
                    "api_base_url": "https://gitlab.example/api/v4",
                    "web_base_url": "https://gitlab.example",
                    "search": {
                        "default_engine": engine,
                        "engines": {"basic": {"project_categories": [], "instance_categories": []}}
                    }
                }))
                .unwrap();
                let routes = GitlabSearchEngineConfig {
                    project_categories: if project_route {
                        vec![(*category).into()]
                    } else {
                        vec![]
                    },
                    instance_categories: if instance_route {
                        vec![(*category).into()]
                    } else {
                        vec![]
                    },
                };
                match engine {
                    "basic" => config.search.engines.basic = routes,
                    "advanced" => config.search.engines.advanced = routes,
                    "zoekt" => config.search.engines.zoekt = routes,
                    _ => unreachable!(),
                }
                let mut errors = vec![];
                config.search.validate(&mut errors);
                assert!(errors.is_empty(), "{errors:?}");
                let descriptor = gitlab_descriptor(&config);
                descriptor.validate().unwrap();
                let action_name = format!("search.{category}");
                let action = descriptor
                    .actions
                    .iter()
                    .find(|action| action.action == action_name)
                    .unwrap();
                let schema = &action.input_schema;
                for key in ["oneOf", "anyOf", "allOf", "if", "then", "else", "not"] {
                    assert!(schema.get(key).is_none(), "{action_name}: {key}");
                }
                assert_eq!(schema["type"], "object");
                assert_eq!(schema["additionalProperties"], false);
                assert_eq!(schema["properties"]["engine"]["enum"], json!([engine]));
                assert_eq!(schema["properties"]["engine"]["default"], engine);
                assert_eq!(
                    schema["required"],
                    if instance_route {
                        json!(["search"])
                    } else {
                        json!(["search", "project"])
                    }
                );
                assert!(
                    schema["properties"]["project"]["description"]
                        .as_str()
                        .unwrap()
                        .contains(project_guidance)
                );
                assert!(
                    schema["properties"]["engine"]["description"]
                        .as_str()
                        .unwrap()
                        .contains(&format!("Omit engine to use {engine}."))
                );
                assert!(action.description.ends_with(action_guidance));
                assert_eq!(
                    action
                        .audit_inputs
                        .iter()
                        .map(AuditInput::input)
                        .collect::<Vec<_>>(),
                    if engine == "zoekt" {
                        vec!["project", "search", "regex"]
                    } else {
                        vec!["project", "search"]
                    }
                );
                if engine == "zoekt" {
                    assert_eq!(schema["properties"]["regex"]["type"], "boolean");
                    assert_eq!(schema["properties"]["regex"]["default"], false);
                    assert!(
                        schema["properties"]["regex"]["description"]
                            .as_str()
                            .unwrap()
                            .contains("Only with engine zoekt, including regex: false.")
                    );
                    assert!(
                        schema["properties"]["engine"]["description"]
                            .as_str()
                            .unwrap()
                            .contains(
                                "regex is accepted only with engine zoekt, including regex: false."
                            )
                    );
                } else {
                    assert!(schema["properties"].get("regex").is_none());
                }
                for explicit_engine in [false, true] {
                    for with_project in [false, true] {
                        for regex in [
                            None,
                            Some(json!(false)),
                            Some(json!(true)),
                            Some(Value::Null),
                        ] {
                            let mut input = json!({"search": "needle"});
                            if explicit_engine {
                                input["engine"] = json!(engine);
                            }
                            if with_project {
                                input["project"] = json!("team/repo");
                            }
                            if let Some(regex) = &regex {
                                input["regex"] = regex.clone();
                            }
                            let route_allowed = if with_project {
                                project_route
                            } else {
                                instance_route
                            };
                            let regex_allowed = regex.is_none()
                                || (engine == "zoekt"
                                    && regex.as_ref().is_some_and(Value::is_boolean));
                            let result = parse_inputs(&action_name, &input, &config.search);
                            assert_eq!(
                                result.is_ok(),
                                route_allowed && regex_allowed,
                                "{action_name} {engine} {project_route}/{instance_route}: {input}"
                            );
                            if !route_allowed && regex.is_none() {
                                let message = if with_project {
                                    format!(
                                        "GitLab {action_name} does not accept project with engine {engine}; omit project"
                                    )
                                } else {
                                    format!(
                                        "GitLab {action_name} requires project with engine {engine}"
                                    )
                                };
                                assert_invalid_search_outcome(
                                    result.as_ref().err().unwrap(),
                                    &message,
                                );
                            }
                            if let Ok(inputs) = result {
                                assert_eq!(inputs.engine.as_deref(), Some(engine));
                                assert_eq!(
                                    inputs.regex,
                                    if engine == "zoekt" {
                                        Some(
                                            regex
                                                .as_ref()
                                                .and_then(Value::as_bool)
                                                .unwrap_or(false),
                                        )
                                    } else {
                                        None
                                    }
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn mixed_search_routes_describe_each_engine_and_do_not_fall_back() {
    let mut config: GitlabProviderConfig = serde_json::from_value(json!({
        "api_base_url": "https://gitlab.example/api/v4",
        "web_base_url": "https://gitlab.example"
    }))
    .unwrap();
    config.search.engines.basic = GitlabSearchEngineConfig {
        project_categories: CATEGORIES
            .iter()
            .map(|category| (*category).into())
            .collect(),
        instance_categories: vec![],
    };
    config.search.engines.advanced.instance_categories = CATEGORIES
        .iter()
        .map(|category| (*category).into())
        .collect();
    config.search.engines.zoekt = GitlabSearchEngineConfig {
        project_categories: vec!["code".into()],
        instance_categories: vec!["code".into()],
    };
    for default_engine in ["basic", "advanced"] {
        config.search.default_engine = default_engine.into();
        let mut errors = vec![];
        config.search.validate(&mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        let descriptor = gitlab_descriptor(&config);
        descriptor.validate().unwrap();
        for category in CATEGORIES {
            let action_name = format!("search.{category}");
            let action = descriptor
                .actions
                .iter()
                .find(|action| action.action == action_name)
                .unwrap();
            assert_eq!(action.input_schema["required"], json!(["search"]));
            for field in ["project", "engine"] {
                let description = action.input_schema["properties"][field]["description"]
                    .as_str()
                    .unwrap();
                for clause in [
                    "project is required when engine is basic.",
                    "Omit project when engine is advanced.",
                    &format!("Omit engine to use {default_engine}."),
                ] {
                    assert!(
                        description.contains(clause),
                        "{action_name} {field}: {description}"
                    );
                    assert!(action.description.contains(clause));
                }
                if *category == "code" {
                    assert!(description.contains("project is optional when engine is zoekt."));
                }
            }
            for (engine, project, accepted, message) in [
                (
                    None,
                    false,
                    default_engine == "advanced",
                    format!("GitLab {action_name} requires project with engine basic"),
                ),
                (
                    None,
                    true,
                    default_engine == "basic",
                    format!(
                        "GitLab {action_name} does not accept project with engine advanced; omit project"
                    ),
                ),
                (
                    Some("basic"),
                    false,
                    false,
                    format!("GitLab {action_name} requires project with engine basic"),
                ),
                (Some("basic"), true, true, String::new()),
                (Some("advanced"), false, true, String::new()),
                (
                    Some("advanced"),
                    true,
                    false,
                    format!(
                        "GitLab {action_name} does not accept project with engine advanced; omit project"
                    ),
                ),
            ] {
                let mut input = json!({"search": "needle"});
                if let Some(engine) = engine {
                    input["engine"] = json!(engine);
                }
                if project {
                    input["project"] = json!("team/repo");
                }
                let result = parse_inputs(&action_name, &input, &config.search);
                assert_eq!(
                    result.is_ok(),
                    accepted,
                    "{action_name} {default_engine}: {input}"
                );
                if let Err(error) = result {
                    assert_invalid_search_outcome(&error, &message);
                }
            }
        }
    }
}

#[test]
fn advertised_search_default_matches_runtime_selection() {
    let mut config: GitlabProviderConfig = serde_json::from_value(json!({
        "api_base_url": "https://gitlab.example/api/v4",
        "web_base_url": "https://gitlab.example"
    }))
    .unwrap();
    config.search.engines.advanced.project_categories = CATEGORIES
        .iter()
        .map(|category| (*category).into())
        .collect();
    config.search.engines.advanced.instance_categories = CATEGORIES
        .iter()
        .map(|category| (*category).into())
        .collect();
    config.search.engines.zoekt = GitlabSearchEngineConfig {
        project_categories: vec!["code".into()],
        instance_categories: vec!["code".into()],
    };

    for default_engine in ["basic", "advanced"] {
        config.search.default_engine = default_engine.into();
        let descriptor = gitlab_descriptor(&config);
        descriptor.validate().unwrap();
        for category in CATEGORIES {
            let action_name = format!("search.{category}");
            let action = descriptor
                .actions
                .iter()
                .find(|action| action.action == action_name)
                .unwrap();
            let selected = parse_inputs(
                &action_name,
                &json!({"search": "needle", "project": "team/repo"}),
                &config.search,
            )
            .unwrap();
            assert_eq!(selected.engine.as_deref(), Some(default_engine));
            assert_eq!(
                action.input_schema["properties"]["engine"]["default"],
                default_engine
            );
            assert_eq!(
                action.documentation.as_ref().unwrap()["defaultEngine"],
                default_engine
            );
        }
    }
}

#[tokio::test]
async fn discovery_reapplies_archived_filter_and_rejects_duplicate_current_paths() {
    let server = MockServer::start().await;
    let mut cfg = config(&server);
    cfg.search.max_candidate_pages = 1;
    let provider = provider(cfg);
    Mock::given(path("/api/v4/projects"))
        .and(query_param("archived", "false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id":1,"path_with_namespace":"team/archived","archived":true},
            {"id":2,"path_with_namespace":"team/active","archived":false}
        ])))
        .mount(&server)
        .await;
    let result = provider
        .invoke_strict(invocation(
            "project.search",
            json!({"archived":false,"maxResults":2}),
            scope(),
        ))
        .await
        .unwrap();
    assert_eq!(result.result["count"], 1);
    assert_eq!(result.result["items"][0]["project"], "team/active");
    server.reset().await;
    Mock::given(path("/api/v4/projects"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id":1,"path_with_namespace":"team/same","archived":false},
            {"id":2,"path_with_namespace":"team/same","archived":false}
        ])))
        .mount(&server)
        .await;
    assert_eq!(
        provider
            .invoke_strict(invocation(
                "project.search",
                json!({"maxResults":2}),
                scope()
            ))
            .await
            .unwrap_err()
            .reason_code(),
        ReasonCode::UpstreamProtocolFailed
    );
}

#[tokio::test]
async fn exact_path_grants_do_not_follow_moved_projects_but_reused_paths_are_current_authority() {
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    page(&server, 1, json!([issue(1, 1), issue(2, 2)]), Some("")).await;
    project(&server, 1, "moved/new-home", 200).await;
    project(&server, 2, "team/old-home", 200).await;
    let exact = SearchAuthorizationScope::from_selectors(
        vec![ScalarResourceSelector::Exact {
            value: "team/old-home".into(),
        }],
        vec![],
    );
    let result = provider
        .invoke_strict(invocation(
            "search.issues",
            json!({"search":"needle","maxResults":2}),
            exact,
        ))
        .await
        .unwrap();
    assert_eq!(result.result["count"], 1);
    assert_eq!(result.result["items"][0]["projectId"], 2);
}

#[tokio::test]
async fn any_unsupported_capability_fails_before_a_request_without_engine_fallback() {
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    for (action, input) in [
        ("search.code", json!({"search":"x"})),
        ("search.commits", json!({"search":"x"})),
        ("search.comments", json!({"search":"x","engine":"advanced"})),
        ("search.issues", json!({"search":"x","engine":"zoekt"})),
        (
            "search.wiki",
            json!({"search":"x","project":"team/repo","regex":false}),
        ),
    ] {
        assert_eq!(
            provider
                .invoke_strict(invocation(action, input, scope()))
                .await
                .unwrap_err()
                .reason_code(),
            ReasonCode::InputInvalid
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn zoekt_sends_explicit_regex_choice_and_never_tries_basic() {
    for default_engine in ["basic", "zoekt"] {
        let server = MockServer::start().await;
        let mut cfg = config(&server);
        cfg.search.default_engine = default_engine.into();
        cfg.search.engines.basic = GitlabSearchEngineConfig {
            project_categories: vec!["code".into()],
            instance_categories: vec![],
        };
        cfg.search.engines.zoekt.instance_categories = vec!["code".into()];
        let provider = provider(cfg);
        for (regex, requests) in [("false", 2), ("true", 1)] {
            Mock::given(path("/api/v4/search"))
                .and(query_param("scope", "blobs"))
                .and(query_param("search_type", "zoekt"))
                .and(query_param("regex", regex))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("X-Search-Type", "zoekt")
                        .insert_header("X-Next-Page", "")
                        .set_body_json(json!([])),
                )
                .expect(requests)
                .mount(&server)
                .await;
        }
        if default_engine == "basic" {
            let error = provider
                .invoke_strict(invocation(
                    "search.code",
                    json!({"search": "literal"}),
                    scope(),
                ))
                .await
                .unwrap_err();
            assert_invalid_search_outcome(
                &error,
                "GitLab search.code requires project with engine basic",
            );
            assert!(server.received_requests().await.unwrap().is_empty());
        }
        for regex in [None, Some(false), Some(true)] {
            let mut input = json!({"search": "literal"});
            if default_engine == "basic" {
                input["engine"] = json!("zoekt");
            }
            if let Some(regex) = regex {
                input["regex"] = json!(regex);
            }
            assert_eq!(
                provider
                    .invoke_strict(invocation("search.code", input, scope()))
                    .await
                    .unwrap()
                    .result["engine"],
                "zoekt"
            );
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }
}

#[tokio::test]
async fn invalid_confidential_payloads_and_binding_changes_make_no_collection_request() {
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    for token in ["a".repeat(99), "a".repeat(100), "bad".into()] {
        assert_eq!(
            provider
                .invoke_strict(invocation(
                    "project.search",
                    json!({"pageToken":token}),
                    scope()
                ))
                .await
                .unwrap_err()
                .reason_code(),
            ReasonCode::InputInvalid
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
    for payload in [encode_position(2, 5), encode_position(1, 0)] {
        assert!(decode_position(&payload, 1).is_err());
    }
    let mut payload = encode_position(1, 1);
    payload[31] = 1;
    assert!(decode_position(&payload, 1).is_err());
}

struct Lease {
    target: String,
    version: std::sync::atomic::AtomicUsize,
    recoveries: std::sync::atomic::AtomicUsize,
    rejected: std::sync::Mutex<Vec<String>>,
    rejection_failure: Option<ProviderError>,
}
#[async_trait]
impl DelegatedLease for Lease {
    fn access(&self) -> DelegatedAccess {
        let version = self.version.load(Ordering::Acquire);
        DelegatedAccess::new(
            format!("oauth-{version}"),
            self.target.clone(),
            "gitlab",
            format!("v{version}"),
            i64::MAX,
        )
    }
    fn binding_identity(&self) -> DelegatedBindingId {
        agent_access_provider::test_support::delegated_binding_id("search-user")
    }
    async fn revalidate(&self) -> Result<(), ProviderError> {
        Ok(())
    }
    async fn mark_rejected(&self, version: &str) -> Result<(), ProviderError> {
        self.rejected.lock().unwrap().push(version.to_string());
        if let Some(failure) = &self.rejection_failure {
            tokio::task::yield_now().await;
            return Err(failure.clone());
        }
        Ok(())
    }
    async fn recover_after_unauthorized(&self) -> Result<DelegatedAccess, ProviderError> {
        self.recoveries.fetch_add(1, Ordering::AcqRel);
        self.version.fetch_add(1, Ordering::AcqRel);
        Ok(self.access())
    }
}
fn delegated_request(action: &str, input: Value, lease: &Arc<Lease>) -> ProviderInvocation {
    InvocationBuilder::new("gitlab", action)
        .inputs(input)
        .search(SearchAuthorization::new("repository", scope()))
        .credential_mode(CredentialMode::PerUser)
        .delegated(agent_access_provider::host::delegated_credential(
            lease.clone(),
        ))
        .build()
}

#[tokio::test]
async fn one_candidate_page_allows_one_401_replay_and_smallest_budget_covers_rename() {
    let server = MockServer::start().await;
    let mut cfg = config(&server);
    cfg.search.max_results = 1;
    cfg.search.max_candidate_pages = 1;
    cfg.search.max_upstream_requests = 4;
    let provider = provider(cfg);
    let lease = Arc::new(Lease {
        target: server.uri(),
        version: std::sync::atomic::AtomicUsize::new(1),
        recoveries: std::sync::atomic::AtomicUsize::new(0),
        rejected: std::sync::Mutex::new(Vec::new()),
        rejection_failure: None,
    });
    Mock::given(path("/api/v4/projects/old%2Frepo"))
        .and(header("authorization", "Bearer oauth-1"))
        .respond_with(ResponseTemplate::new(401).set_body_string("authentication failed"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/api/v4/projects/old%2Frepo"))
        .and(header("authorization", "Bearer oauth-2"))
        .respond_with(
            ResponseTemplate::new(301)
                .insert_header("Location", "https://proxy.example/api/v4/projects/7")
                .set_body_string("moved"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/api/v4/projects/7"))
        .and(header("authorization", "Bearer oauth-2"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"id":7,"path_with_namespace":"team/current"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/api/v4/projects/7/search"))
        .and(header("authorization", "Bearer oauth-2"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("X-Search-Type", "basic")
                .insert_header("X-Next-Page", "")
                .set_body_json(json!([issue(7, 1)])),
        )
        .expect(1)
        .mount(&server)
        .await;
    let result = provider
        .invoke_strict(delegated_request(
            "search.issues",
            json!({"search":"needle","project":"old/repo"}),
            &lease,
        ))
        .await
        .unwrap();
    assert_eq!(result.result["count"], 1);
    assert_eq!(lease.recoveries.load(Ordering::Acquire), 1);
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
}

#[tokio::test]
async fn collection_replay_consumes_one_page_slot_and_repeated_401_cannot_recover_again() {
    for second_unauthorized in [false, true] {
        let server = MockServer::start().await;
        let mut cfg = config(&server);
        cfg.search.max_results = 1;
        cfg.search.max_candidate_pages = 1;
        cfg.search.max_upstream_requests = 4;
        let provider = provider(cfg);
        let lease = Arc::new(Lease {
            target: server.uri(),
            version: std::sync::atomic::AtomicUsize::new(1),
            recoveries: std::sync::atomic::AtomicUsize::new(0),
            rejected: std::sync::Mutex::new(Vec::new()),
            rejection_failure: None,
        });
        Mock::given(path("/api/v4/search"))
            .and(header("authorization", "Bearer oauth-1"))
            .respond_with(ResponseTemplate::new(401).set_body_string("401 body"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/api/v4/search"))
            .and(header("authorization", "Bearer oauth-2"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("X-Search-Type", "basic")
                    .insert_header("X-Next-Page", "")
                    .set_body_json(json!([issue(1, 1)])),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/api/v4/projects/1"))
            .and(header("authorization", "Bearer oauth-2"))
            .respond_with(if second_unauthorized {
                ResponseTemplate::new(401)
            } else {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id":1,"path_with_namespace":"team/repo"}))
            })
            .expect(1)
            .mount(&server)
            .await;
        let result = provider
            .invoke_strict(delegated_request(
                "search.issues",
                json!({"search":"needle"}),
                &lease,
            ))
            .await;
        if second_unauthorized {
            assert_eq!(
                result.unwrap_err().reason_code(),
                ReasonCode::CredentialInvalid
            );
        } else {
            assert_eq!(result.unwrap().result["count"], 1);
        }
        assert_eq!(lease.recoveries.load(Ordering::Acquire), 1);
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }
}

#[tokio::test]
async fn search_rejection_failure_stops_recovery_and_replay() {
    let server = MockServer::start().await;
    let failure = agent_access_provider::host::port_failure(
        agent_access_provider::host::HostPort::DelegatedLease,
        ProviderError::error(ReasonCode::ConcurrencyLimited, "oauth_refresh_busy"),
    );
    let lease = Arc::new(Lease {
        target: server.uri(),
        version: std::sync::atomic::AtomicUsize::new(1),
        recoveries: std::sync::atomic::AtomicUsize::new(0),
        rejected: std::sync::Mutex::new(Vec::new()),
        rejection_failure: Some(failure.clone()),
    });
    Mock::given(path("/api/v4/search"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;

    let error = provider(config(&server))
        .invoke_strict(delegated_request(
            "search.issues",
            json!({"search":"needle"}),
            &lease,
        ))
        .await
        .unwrap_err();
    assert_eq!(error, failure);
    assert_eq!(lease.recoveries.load(Ordering::Acquire), 0);
    assert_eq!(*lease.rejected.lock().unwrap(), ["v1"]);
}

#[tokio::test]
async fn consumed_error_body_exhaustion_prevents_authentication_replay() {
    let server = MockServer::start().await;
    let mut cfg = config(&server);
    cfg.search.max_scan_bytes = 8;
    let provider = provider(cfg);
    let lease = Arc::new(Lease {
        target: server.uri(),
        version: std::sync::atomic::AtomicUsize::new(1),
        recoveries: std::sync::atomic::AtomicUsize::new(0),
        rejected: std::sync::Mutex::new(Vec::new()),
        rejection_failure: None,
    });
    Mock::given(path("/api/v4/search"))
        .respond_with(ResponseTemplate::new(401).set_body_string("too much error body"))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        provider
            .invoke_strict(delegated_request(
                "search.issues",
                json!({"search":"needle"}),
                &lease
            ))
            .await
            .unwrap_err()
            .reason_code(),
        ReasonCode::UpstreamProtocolFailed
    );
    assert_eq!(lease.recoveries.load(Ordering::Acquire), 0);
    assert_eq!(*lease.rejected.lock().unwrap(), ["v1"]);
}

#[test]
fn wiki_parent_group_metadata_preserves_project_ownership() {
    for hit in [
        json!({"project_id":1}),
        json!({"project_id":1,"group_id":null}),
        json!({"project_id":1,"group_id":4}),
    ] {
        assert_eq!(projection::owner("search.wiki", &hit).unwrap(), Some(1));
    }
    for hit in [
        json!({"group_id":4}),
        json!({"project_id":null,"group_id":4}),
    ] {
        assert_eq!(projection::owner("search.wiki", &hit).unwrap(), None);
    }
    for hit in [
        json!({}),
        json!({"project_id":null,"group_id":null}),
        json!({"project_id":0,"group_id":4}),
        json!({"project_id":"1","group_id":4}),
        json!({"project_id":-1,"group_id":4}),
        json!({"project_id":1,"group_id":0}),
        json!({"project_id":1,"group_id":"4"}),
        json!({"project_id":1,"group_id":-1}),
    ] {
        assert_eq!(
            projection::owner("search.wiki", &hit)
                .unwrap_err()
                .reason_code(),
            ReasonCode::UpstreamProtocolFailed,
            "{hit}"
        );
    }
}

#[tokio::test]
async fn wiki_parent_group_metadata_uses_current_project_authority_on_both_routes() {
    for explicit in [false, true] {
        let server = MockServer::start().await;
        let mut cfg = config(&server);
        cfg.search.default_engine = "advanced".into();
        cfg.search.engines.advanced.project_categories = vec!["wiki".into()];
        cfg.search.engines.advanced.instance_categories = vec!["wiki".into()];
        let provider = provider(cfg);
        let hit = json!({"project_id":1,"group_id":4,"basename":"guide","path":"guide.md","filename":"guide.md","id":null,"ref":"main","startline":5,"data":"visible wiki"});
        let (route, input, body) = if explicit {
            Mock::given(path("/api/v4/projects/team%2Frepo"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"id":1,"path_with_namespace":"team/repo"})),
                )
                .expect(1)
                .mount(&server)
                .await;
            (
                "/api/v4/projects/1/search",
                json!({"search":"needle","project":"team/repo","maxResults":3}),
                json!([hit]),
            )
        } else {
            project(&server, 1, "team/repo", 200).await;
            project(&server, 2, "team/private/secret", 200).await;
            (
                "/api/v4/search",
                json!({"search":"needle","maxResults":3}),
                json!([
                    hit,
                    {"project_id":2,"group_id":4,"path":"denied.md","data":"DENIED_WIKI"},
                    {"project_id":null,"group_id":4,"path":"group.md","data":"DENIED_GROUP_WIKI"}
                ]),
            )
        };
        // A terminal advanced-search response still carries first/last links
        // with GitLab's include_archived default and an empty X-Next-Page.
        let page_url = format!(
            "{}{route}?include_archived=false&page=1&per_page=3&scope=wiki_blobs&search=needle&search_type=advanced",
            server.uri()
        );
        let links = format!("<{page_url}>; rel=\"first\", <{page_url}>; rel=\"last\"");
        Mock::given(method("GET"))
            .and(path(route))
            .and(query_param("scope", "wiki_blobs"))
            .and(query_param("search_type", "advanced"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("X-Search-Type", "advanced")
                    .insert_header("X-Next-Page", "")
                    .insert_header("X-Page", "1")
                    .insert_header("X-Prev-Page", "")
                    .insert_header("X-Per-Page", "3")
                    .insert_header("Link", links)
                    .set_body_json(body),
            )
            .expect(1)
            .mount(&server)
            .await;
        let result = provider
            .invoke_strict(invocation("search.wiki", input, scope()))
            .await
            .unwrap();
        assert_eq!(result.result["count"], 1);
        assert_eq!(result.result["items"][0]["project"], "team/repo");
        assert_eq!(result.result["items"][0]["projectId"], 1);
        assert_eq!(result.result["scanStatus"], "exhausted");
        let released = format!(
            "{:?}{:?}{:?}",
            result.result, result.audit, result.object_ids
        );
        for denied in ["DENIED", "team/private/secret", "group_id", "groupId"] {
            assert!(!released.contains(denied), "{released}");
        }
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            if explicit { 2 } else { 3 }
        );
    }
}

#[tokio::test]
async fn explicit_routes_reject_non_repository_hits_while_instance_routes_discard_them() {
    for (category, upstream, hit) in [
        (
            "wiki",
            "wiki_blobs",
            json!({"group_id":4,"project_id":null,"path":"home.md","data":"group wiki"}),
        ),
        (
            "comments",
            "notes",
            json!({"id":9,"project_id":null,"noteable_type":"Snippet","body":"personal snippet"}),
        ),
    ] {
        let server = MockServer::start().await;
        let mut cfg = config(&server);
        cfg.search.default_engine = "advanced".into();
        cfg.search.engines.advanced.project_categories =
            CATEGORIES.iter().map(|s| (*s).into()).collect();
        cfg.search.engines.advanced.instance_categories =
            CATEGORIES.iter().map(|s| (*s).into()).collect();
        let provider = provider(cfg);
        Mock::given(path("/api/v4/projects/team%2Frepo"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id":1,"path_with_namespace":"team/repo"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        for route in ["/api/v4/projects/1/search", "/api/v4/search"] {
            Mock::given(path(route))
                .and(query_param("scope", upstream))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("X-Search-Type", "advanced")
                        .insert_header("X-Next-Page", "")
                        .set_body_json(json!([hit])),
                )
                .expect(1)
                .mount(&server)
                .await;
        }
        assert_eq!(
            provider
                .invoke_strict(invocation(
                    &format!("search.{category}"),
                    json!({"search":"needle","project":"team/repo"}),
                    scope()
                ))
                .await
                .unwrap_err()
                .reason_code(),
            ReasonCode::UpstreamProtocolFailed
        );
        let result = provider
            .invoke_strict(invocation(
                &format!("search.{category}"),
                json!({"search":"needle"}),
                scope(),
            ))
            .await
            .unwrap();
        assert_eq!(result.result["count"], 0);
        assert_eq!(result.result["scanStatus"], "exhausted");
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }
}

#[tokio::test]
async fn legal_git_names_and_empty_commit_titles_survive_http_projection() {
    let server = MockServer::start().await;
    let provider = provider(config(&server));
    Mock::given(path("/api/v4/projects/team%2Frepo"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"id":1,"path_with_namespace":"team/repo"})),
        )
        .mount(&server)
        .await;
    let paths = ["back\\slash.rs", "line\nbreak.rs", "carriage\rreturn.rs"];
    let hits:Vec<_>=paths.iter().map(|path|json!({"project_id":1,"path":path,"ref":"topic#tag","startline":1,"data":"needle"})).collect();
    Mock::given(path("/api/v4/projects/1/search"))
        .and(query_param("scope", "blobs"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("X-Search-Type", "basic")
                .insert_header("X-Next-Page", "")
                .set_body_json(hits),
        )
        .mount(&server)
        .await;
    let result = provider
        .invoke_strict(invocation(
            "search.code",
            json!({"search":"needle","project":"team/repo"}),
            scope(),
        ))
        .await
        .unwrap();
    assert_eq!(result.result["count"], 3);
    for (item, original) in result.result["items"].as_array().unwrap().iter().zip(paths) {
        assert_eq!(item["path"], original);
        assert_eq!(item["ref"], "topic#tag");
        if original.chars().any(char::is_control) {
            assert!(item.get("webUrl").is_none());
        } else {
            let url = Url::parse(item["webUrl"].as_str().unwrap()).unwrap();
            assert!(url.fragment().is_none());
            let segments: Vec<_> = url
                .path_segments()
                .unwrap()
                .map(|s| {
                    percent_encoding::percent_decode_str(s)
                        .decode_utf8()
                        .unwrap()
                        .into_owned()
                })
                .collect();
            assert_eq!(&segments[segments.len() - 2..], &["topic#tag", original]);
        }
    }
    Mock::given(path("/api/v4/projects/1/search"))
        .and(query_param("scope", "commits"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("X-Search-Type", "basic")
                .insert_header("X-Next-Page", "")
                .set_body_json(
                    json!([{"project_id":1,"id":"a".repeat(40),"title":"","message":""}]),
                ),
        )
        .mount(&server)
        .await;
    let result = provider
        .invoke_strict(invocation(
            "search.commits",
            json!({"search":"needle","project":"team/repo"}),
            scope(),
        ))
        .await
        .unwrap();
    assert_eq!(result.result["items"][0]["title"], "");
    assert_eq!(result.result["count"], 1);
}

#[test]
fn relaxed_git_data_still_rejects_invalid_paths_and_malformed_commit_titles() {
    let config:GitlabProviderConfig=serde_json::from_value(json!({"api_base_url":"https://gitlab.example/api/v4","web_base_url":"https://gitlab.example"})).unwrap();
    let project =
        projection::Project::parse(&json!({"id":1,"path_with_namespace":"team/repo"})).unwrap();
    for path in ["", "/absolute", "a//b", "a/./b", "a/../b", "nul\0name"] {
        assert!(
            projection::content_item(
                "search.code",
                &json!({"project_id":1,"path":path,"ref":"main","data":"preview"}),
                &project,
                &config
            )
            .is_err()
        );
    }
    for title in [json!(null), json!(1), json!([])] {
        assert!(
            projection::content_item(
                "search.commits",
                &json!({"project_id":1,"id":"a".repeat(40),"title":title}),
                &project,
                &config
            )
            .is_err()
        );
    }
}

#[tokio::test]
async fn advanced_window_ends_resumed_scans_without_a_continuation() {
    let server = MockServer::start().await;
    let mut cfg = config(&server);
    cfg.search.max_results = 100;
    cfg.search.max_candidate_pages = 32;
    cfg.search.default_engine = "advanced".into();
    cfg.search.engines.advanced.project_categories =
        CATEGORIES.iter().map(|s| (*s).into()).collect();
    let provider = provider(cfg);
    Mock::given(path("/api/v4/projects/team%2Frepo"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"id":1,"path_with_namespace":"team/repo"})),
        )
        .mount(&server)
        .await;
    // Every page is empty and names its successor; the 100th page of 100
    // reaches advanced search's 10,000-result retrieval window.
    Mock::given(path("/api/v4/projects/1/search"))
        .and(query_param("search_type", "advanced"))
        .respond_with(|request: &wiremock::Request| {
            let page: u64 = request
                .url
                .query_pairs()
                .find(|(key, _)| key == "page")
                .map(|(_, value)| value.parse().unwrap())
                .unwrap();
            let next = if page < 100 {
                (page + 1).to_string()
            } else {
                String::new()
            };
            ResponseTemplate::new(200)
                .insert_header("X-Search-Type", "advanced")
                .insert_header("X-Next-Page", next.as_str())
                .set_body_json(json!([]))
        })
        .mount(&server)
        .await;
    let mut input = json!({"search":"needle","project":"team/repo","maxResults":100});
    let mut statuses = Vec::new();
    loop {
        let result = provider
            .invoke_strict(invocation("search.issues", input.clone(), scope()))
            .await
            .unwrap();
        assert_eq!(result.result["count"], 0);
        assert_eq!(result.result["engine"], "advanced");
        statuses.push(result.result["scanStatus"].as_str().unwrap().to_owned());
        let Some(token) = result.result.get("nextPageToken") else {
            break;
        };
        input["pageToken"] = token.clone();
        assert!(statuses.len() < 8, "{statuses:?}");
    }
    assert_eq!(
        statuses,
        [
            "scan_budget",
            "scan_budget",
            "scan_budget",
            "upstream_window"
        ]
    );
}
