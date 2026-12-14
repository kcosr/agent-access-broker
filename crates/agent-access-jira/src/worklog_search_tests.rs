//! Worklog candidate searches reuse the native search harness and continuations.
use super::*;
use crate::worklog_search::ACTION;

const CANDIDATE: &str = r#"worklogAuthor = "acct:123" AND worklogDate >= startOfDay(-17d) AND worklogComment ~ "release notes""#;

fn inputs(jql: &str) -> Value {
    json!({"query": {"type": "jql", "value": jql}})
}

fn build(
    jql: &str,
    scope: &EffectiveSearchScope,
    mode: CredentialMode,
) -> Result<BuiltJiraSearchQuery, ProviderError> {
    build_worklog_search_query(
        &JiraSearchQueryInput::Jql {
            value: jql.to_owned(),
        },
        scope,
        mode,
    )
}

fn candidate(scope: SearchAuthorizationScope, token: Option<&str>) -> InvocationBuilder {
    search(inputs(CANDIDATE), scope, token).action(ACTION)
}

#[test]
fn grammar_and_discovery_are_isolated_by_action() {
    let descriptor = jira_descriptor(&jira_config());
    let action = descriptor.action(ACTION).unwrap();
    assert!(action.read_only);
    assert_eq!(
        action.native_search,
        Some(NativeSearchEnforcement::UpstreamConstrained)
    );
    assert_eq!(action.lookup, LookupRequirement::None);
    assert_eq!(action.sensitive_output_pointers, ["/result/issues"]);
    assert_eq!(action.audit_inputs.len(), 1);
    assert_eq!(action.audit_inputs[0].input(), "projects");
    let grammar = &action.documentation.as_ref().unwrap()["jql"];
    assert_eq!(
        grammar["fields"],
        json!([
            {"name":"worklogDate","operators":["=","!=","<","<=",">",">="]},
            {"name":"worklogAuthor","operators":["=","IN"]},
            {"name":"worklogComment","operators":["~"]}
        ])
    );
    assert!(grammar.get("orderBy").is_none());
    for function in grammar["functions"].as_array().unwrap() {
        let field = if function["name"] == "currentUser" {
            "worklogAuthor"
        } else {
            "worklogDate"
        };
        assert_eq!(function["fields"], json!([field]));
    }
    let ordinary = descriptor.action("search").unwrap();
    let guidance = &ordinary.documentation.as_ref().unwrap()["jql"];
    for field in ["worklogAuthor", "worklogDate", "worklogComment"] {
        assert!(jql_field_capabilities(field).is_none());
        assert!(!guidance.to_string().contains(field));
        let err =
            parse_jql_query(&format!("{field} = private"), CredentialMode::PerUser).unwrap_err();
        assert!(!err.message.contains("worklog"));
        assert!(err.message.contains("cf[ID]"));
    }
    let err = build(
        "summary ~ 'private'",
        &EffectiveSearchScope::AllExcept(BTreeSet::new()),
        CredentialMode::Service,
    )
    .unwrap_err();
    assert!(
        err.message
            .contains("worklogDate, worklogAuthor, worklogComment")
    );
    assert!(!err.message.contains("cf[ID]"));
}

#[test]
fn canonical_emission_preserves_quoted_accounts_and_escaped_text() {
    let scope = EffectiveSearchScope::AllExcept(BTreeSet::new());
    for (jql, expected) in [
        ("WORKLOGauthor = 'abc'", r#"worklogAuthor = "abc""#),
        (
            r#"WorklogAuthor in ('abc-1', "def:456")"#,
            r#"worklogAuthor IN ("abc-1", "def:456")"#,
        ),
        (
            "WORKLOGDATE <= STARTOFDAY(-2d)",
            "worklogDate <= startOfDay(-2d)",
        ),
        (
            "worklogDate > '2026/12/01 12:30'",
            r#"worklogDate > "2026/12/01 12:30""#,
        ),
        (
            r#"WorklogComment ~ 'text "quoted"'"#,
            r#"worklogComment ~ "text \"quoted\"""#,
        ),
    ] {
        assert_eq!(
            build(jql, &scope, CredentialMode::Service).unwrap().jql,
            expected
        );
    }
    let personal = "worklogAuthor = currentUser()";
    assert_eq!(
        build(personal, &scope, CredentialMode::PerUser)
            .unwrap()
            .jql,
        personal
    );
    assert!(build(personal, &scope, CredentialMode::Service).is_err());

    for n in [1, 100, 101] {
        let ids = vec!["'abc'"; n].join(",");
        assert_eq!(
            build(
                &format!("worklogAuthor IN ({ids})"),
                &scope,
                CredentialMode::PerUser
            )
            .is_ok(),
            n <= 100
        );
    }
    for n in [128, 129] {
        let account = "a".repeat(n);
        assert_eq!(
            build(
                &format!("worklogAuthor = '{account}'"),
                &scope,
                CredentialMode::PerUser
            )
            .is_ok(),
            n == 128
        );
    }
}

#[test]
fn unsupported_forms_fail_without_echoing_literals() {
    let scope = EffectiveSearchScope::Finite(set(["PROJ"]));
    for jql in [
        "",
        " ",
        "ORDER BY updated",
        "worklogDate >= -1d ORDER BY key",
        "project = PROJ",
        "type = Task",
        "cf[123] = private",
        "author = 'private'",
        "worklogDate ~ 'private'",
        "worklogDate IN (-1d)",
        "worklogDate = currentUser()",
        "worklogAuthor IN ()",
        "worklogAuthor = private",
        "worklogAuthor = 'private*'",
        "worklogAuthor = 'private@example.com'",
        "worklogAuthor != 'private'",
        "worklogAuthor = now()",
        "worklogAuthor IN ('private', currentUser())",
        "worklogAuthor IN ('private', bare)",
        "worklogComment !~ 'private'",
        "worklogComment ~ private",
        "worklogComment = 'private'",
        "worklogDate > -1d OR worklogDate < -2d AND worklogComment ~ 'private'",
        "NOT worklogDate = -1d",
    ] {
        let err = build(jql, &scope, CredentialMode::PerUser).expect_err(jql);
        assert_eq!(err.reason_code(), ReasonCode::InputInvalid);
        assert!(!err.message.contains("private"));
    }
    assert!(
        worklog_search::parse_inputs(&json!([inputs(CANDIDATE)["query"], ["PROJ"], 10, "token"]))
            .is_err()
    );
    for (key, value) in [
        ("projects", json!([])),
        ("projects", Value::Null),
        ("maxResults", json!(0)),
        ("maxResults", Value::Null),
        ("nextPageToken", Value::Null),
        ("nextPageToken", json!("")),
        ("fields", json!(["summary"])),
        ("query", json!(["jql", "worklogDate >= -1d"])),
        ("query", json!({"type":"text","value":"private"})),
        (
            "query",
            json!({"type":"jql","value":"private","grammar":"issues"}),
        ),
    ] {
        let mut input = inputs(CANDIDATE);
        input[key] = value;
        let err = worklog_search::parse_inputs(&input).unwrap_err();
        assert_eq!(err.reason_code(), ReasonCode::InputInvalid);
        assert!(!err.message.contains("private"));
    }
}

#[test]
fn worklog_jql_shares_query_complexity_caps() {
    let scope = EffectiveSearchScope::Finite(set(["PROJ"]));
    let clause = "worklogDate = -1d";
    for query in [
        format!("{}{}", " ".repeat(MAX_JIRA_RAW_QUERY_BYTES), clause),
        format!(
            "worklogComment ~ '{}'",
            "x".repeat(MAX_JIRA_STRING_LITERAL_BYTES + 1)
        ),
        format!(
            "{}{}{}",
            "(".repeat(MAX_JIRA_QUERY_DEPTH + 1),
            clause,
            ")".repeat(MAX_JIRA_QUERY_DEPTH + 1)
        ),
        vec![clause; MAX_JIRA_QUERY_TOKENS / 4 + 1].join(" OR "),
    ] {
        let err = build(&query, &scope, CredentialMode::Service).unwrap_err();
        assert_eq!(err.reason_code(), ReasonCode::InputInvalid);
    }
}

#[test]
fn only_bound_disjunctions_can_search_broad_project_scopes() {
    for (jql, bounded) in [
        ("worklogDate != -1d", false),
        ("worklogDate != -1d AND worklogDate != -2d", false),
        ("worklogDate != -1d OR worklogComment ~ 'foo'", false),
        (
            "(worklogDate != -1d OR worklogDate > -3d) AND worklogComment ~ 'foo'",
            true,
        ),
        (
            "(worklogDate != -1d AND worklogDate > -3d) OR worklogComment ~ 'foo'",
            true,
        ),
        (
            "(worklogDate != -1d AND worklogDate != -3d) OR worklogComment ~ 'foo'",
            false,
        ),
    ] {
        let projects = EffectiveSearchScope::Finite(set(["PROJ"]));
        assert!(
            build(jql, &projects, CredentialMode::Service)
                .unwrap()
                .jql
                .ends_with(" AND project IN (PROJ)")
        );
        for exclusions in [BTreeSet::new(), set(["ARCHIVE"])] {
            let scope = EffectiveSearchScope::AllExcept(exclusions);
            assert_eq!(
                build(jql, &scope, CredentialMode::Service).is_ok(),
                bounded,
                "{jql}"
            );
        }
    }
}

fn assert_private(audit: &Value) {
    assert_eq!(audit["operation"], ACTION);
    assert_eq!(audit["queryAstVersion"], 6);
    assert_eq!(audit["queryShape"]["filter"]["type"], "and");
    let encoded = audit.to_string();
    for hidden in [
        "canonicalCallerJqlHash",
        "textOperandHashes",
        "sha256",
        "acct:123",
        "-17d",
        "release notes",
        "PROJ-1",
        "HIDDEN-2",
        "10001",
        UPSTREAM,
    ] {
        assert!(!encoded.contains(hidden), "{encoded}");
    }
}

#[tokio::test]
async fn candidates_return_references_only_and_recheck_scope_before_each_page() {
    let harness = Harness::new();
    let scope = || all_except(&["ARCHIVE"]);
    let result = harness
        .provider
        .invoke_checked(candidate(scope(), None).build())
        .await
        .unwrap();
    let sent = harness.last_search();
    assert_eq!(sent.kind, JiraSearchKind::WorklogCandidates);
    assert_eq!(
        sent.jql,
        format!("({CANDIDATE}) AND project NOT IN (ARCHIVE)")
    );
    assert_eq!(
        result.result["issues"],
        json!([{
            "id":"10001", "key":"PROJ-1", "project":"PROJ", "webUrl":"https://example.atlassian.net/browse/PROJ-1"
        }])
    );
    assert!(result.object_ids.is_none());
    assert_private(&result.audit.unwrap());
    let token = result.result["nextPageToken"].as_str().unwrap();
    assert_ne!(token, UPSTREAM);

    let changed = candidate(all_except(&["OTHER"]), Some(token)).build();
    assert_scope_changed(harness.provider.invoke_checked(changed).await.unwrap_err());
    assert_eq!(harness.upstream_searches(), 1);
    let next = harness
        .provider
        .invoke_checked(candidate(scope(), Some(token)).build())
        .await
        .unwrap();
    assert_eq!(
        harness.last_search().next_page_token.as_deref(),
        Some(UPSTREAM)
    );
    assert_private(&next.audit.unwrap());

    let issue = harness
        .provider
        .invoke_checked(search(base_inputs(), base_scope(), None).build())
        .await
        .unwrap();
    assert_eq!(issue.audit.unwrap()["queryAstVersion"], 5);
    let ordinary_token = issue.result["nextPageToken"].as_str().unwrap();
    let err = harness
        .provider
        .invoke_checked(candidate(scope(), Some(ordinary_token)).build())
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), ReasonCode::InputInvalid);
    assert!(err.message.starts_with("jira.worklog.search nextPageToken"));
    assert_rejected_token(
        harness
            .provider
            .invoke_checked(search(base_inputs(), base_scope(), Some(token)).build())
            .await
            .unwrap_err(),
    );
    assert_eq!(harness.upstream_searches(), 3);
}

#[tokio::test]
async fn explicit_projects_allow_renames_only_inside_authority() {
    let harness = Harness::new();
    let request = |authorized| {
        let mut input = inputs("worklogDate != -1d");
        input["projects"] = json!(["OLD"]);
        search(input, authorized, None).action(ACTION).build()
    };
    let error = harness
        .provider
        .invoke_checked(request(all_except(&["OLD"])))
        .await
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::ServiceActionDenied);
    assert_eq!(harness.upstream_searches(), 0);

    harness
        .provider
        .invoke_checked(request(finite(&["OLD", "PROJ"])))
        .await
        .unwrap();
    assert_eq!(
        harness.last_search().jql,
        "(worklogDate != -1d) AND project IN (OLD)"
    );
    for scope in [finite(&["OLD"]), all_except(&["PROJ"])] {
        let error = harness
            .provider
            .invoke_checked(request(scope))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
        assert!(error.result.is_none());
    }
}

#[tokio::test]
async fn one_invalid_reference_withholds_the_entire_page_without_identifier_hashes() {
    let harness = Harness::new();
    let first = harness
        .first_page(candidate(base_scope(), None).build())
        .await;
    for (key, project, id, code) in [
        ("HIDDEN-2", "HIDDEN", "10002", ReasonCode::ScopeUnresolved),
        ("PROJ-2", "OTHER", "10002", ReasonCode::ScopeUnresolved),
        ("PROJ-0", "PROJ", "10002", ReasonCode::ScopeUnresolved),
        ("PROJ-2", "PROJ", "012", ReasonCode::UpstreamProtocolFailed),
        ("PROJ-2", "PROJ", "x", ReasonCode::UpstreamProtocolFailed),
        (
            "PROJ-2",
            "PROJ",
            "123456789012345678901234567890123",
            ReasonCode::UpstreamProtocolFailed,
        ),
    ] {
        let mut page = page_with_upstream_token(UPSTREAM);
        page.issues.push(JiraIssue {
            key: key.into(),
            project: project.into(),
            id: id.into(),
            ..visible_issue()
        });
        *harness.backend.search_page.lock().unwrap() = Some(page);
        let err = harness
            .provider
            .invoke_checked(candidate(base_scope(), Some(&first)).build())
            .await
            .unwrap_err();
        assert_eq!(err.reason_code(), code);
        assert!(err.result.is_none());
        assert!(err.object_ids.is_none());
        let audit = err.audit.unwrap();
        assert_private(&audit);
        assert!(!audit.to_string().contains(&first));
        if code == ReasonCode::ScopeUnresolved {
            let flags = &audit["searchResultValidation"];
            assert_eq!(flags["issueIndex"], 1);
            assert_eq!(flags.as_object().unwrap().len(), 4);
            assert!(flags.get("issueKey").is_none());
            assert!(flags.get("reportedProject").is_none());
        }
    }
}

#[tokio::test]
async fn worklog_candidates_request_only_the_project_field() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/api/3/search/jql"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issues": [{"id":"10001","key":"PROJ-1","fields":{"project":{"key":"PROJ"}}}]
        })))
        .mount(&api)
        .await;
    let mut config = jira_config();
    config.allowed_upstream_hosts = vec![format!("{}/rest/api/3/**", api.uri())];
    let backend = HttpJiraBackend::new_with_api_base(
        config.clone(),
        ProviderLimits::default(),
        Url::parse(&format!("{}/rest/api/3/", api.uri())).unwrap(),
    );
    let provider = JiraProvider::with_backend(config, ProviderLimits::default(), Arc::new(backend));
    let request = candidate(base_scope(), None)
        .credential_mode(CredentialMode::Service)
        .credential(test_credential())
        .build();
    let result = provider.invoke_checked(request).await.unwrap();
    assert_eq!(result.result["issues"][0]["key"], "PROJ-1");
    let requests = api.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let query = requests[0]
        .url
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(query["fields"], "project");
    assert_eq!(
        query["jql"],
        format!("({CANDIDATE}) AND project IN (OPS_TOOLS, OTHER, PROJ)")
    );
}
