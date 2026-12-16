use super::reads::{
    FOREIGN_PROJECT, ISSUE_SEARCH_PATH, PR, assert_read, assert_read_with_token, config, issue,
    mount_page, mount_project, page_result, reload,
};
use super::*;

const COMMENT: &str = "issue.comment.add";
const TRANSITION: &str = "issue.transition.apply";
pub(super) const COMMENT_PATH: &str = "/sonarqube/api/issues/add_comment";
const TRANSITION_PATH: &str = "/sonarqube/api/issues/do_transition";
const COMMENT_TEXT: &str = "  PRIVATE_COMMENT_TEXT +&= % ☀\r\n\tKeep spacing  ";
const PR_REF: (&str, &str) = ("pullRequest", PR);
const BRANCH_REF: (&str, &str) = ("branch", "release/v2");

fn issue_at_ref(owner: &str, issue_key: &str, reference: (&str, &str)) -> Value {
    let mut row = issue(owner, issue_key, None);
    row[reference.0] = json!(reference.1);
    row
}

pub(super) fn exact_lookup(issue_key: &str, transitions: bool) -> Vec<(&str, &str)> {
    let mut query = vec![
        ("components", FIRST_PROJECT),
        ("issues", issue_key),
        ("p", "1"),
        ("ps", "2"),
    ];
    if transitions {
        query.push(("additionalFields", "transitions"));
    }
    query
}

async fn mount_exact_issue(
    fixture: &SonarFixture,
    issue_key: &str,
    owner: &str,
    reference: (&str, &str),
    transitions: Option<&[&str]>,
) {
    let mut row = issue_at_ref(owner, issue_key, reference);
    row["issueStatus"] = json!("IN_SANDBOX");
    if let Some(transitions) = transitions {
        row["transitions"] = json!(transitions);
    }
    mount_page(
        fixture,
        &exact_lookup(issue_key, transitions.is_some()),
        page_result(1, 2, 1, vec![row]),
    )
    .await;
}

async fn mount_post(
    fixture: &SonarFixture,
    route: &str,
    issue_key: &str,
    response: ResponseTemplate,
) {
    let key = issue_key.to_owned();
    Mock::given(method("POST"))
        .and(path(route))
        .and(header("authorization", format!("Bearer {SONAR_TOKEN}")))
        .and(move |request: &Request| {
            url::form_urlencoded::parse(&request.body)
                .any(|(field, value)| field == "issue" && value == key)
        })
        .respond_with(response)
        .mount(&fixture.server)
        .await;
}

fn assert_write_requests(requests: &[Request], issue_key: &str, route: &str, field: (&str, &str)) {
    assert_write_requests_with_token(requests, issue_key, route, field, SONAR_TOKEN);
}

pub(super) fn assert_write_requests_with_token(
    requests: &[Request],
    issue_key: &str,
    route: &str,
    field: (&str, &str),
    token: &str,
) {
    assert_eq!(requests.len(), 3);
    assert_read_with_token(
        &requests[0],
        SHOW_PATH,
        &[("component", FIRST_PROJECT)],
        token,
    );
    assert_eq!(requests[0].headers["accept"], "application/json");
    assert_read_with_token(
        &requests[1],
        ISSUE_SEARCH_PATH,
        &exact_lookup(issue_key, route == TRANSITION_PATH),
        token,
    );
    let post = &requests[2];
    assert_eq!(post.method.as_str(), "POST");
    assert_eq!(post.url.path(), route);
    assert!(post.url.query().is_none());
    assert_eq!(
        post.headers["authorization"].to_str().unwrap(),
        format!("Bearer {token}")
    );
    assert_eq!(
        post.headers["content-type"],
        "application/x-www-form-urlencoded"
    );
    let mut form: Vec<_> = url::form_urlencoded::parse(&post.body).collect();
    form.sort_unstable();
    let mut expected = [("issue", issue_key), field];
    expected.sort_unstable();
    assert_eq!(
        form.iter()
            .map(|(key, value)| (key.as_ref(), value.as_ref()))
            .collect::<Vec<_>>(),
        expected
    );
}

fn issue_locator(issue_key: &str) -> Value {
    json!({"projectKey": FIRST_PROJECT, "issueKey": issue_key})
}

fn comment_inputs(issue_key: &str) -> Value {
    let mut inputs = issue_locator(issue_key);
    inputs["text"] = json!(COMMENT_TEXT);
    inputs
}

fn transition_inputs(issue_key: &str, transition: &str) -> Value {
    let mut inputs = issue_locator(issue_key);
    inputs["transition"] = json!(transition);
    inputs
}

fn mutation_body(issue_key: &str, owner: &str, state: &str, reference: (&str, &str)) -> Value {
    let mut echo = issue_at_ref(owner, issue_key, reference);
    echo["issueStatus"] = json!(state);
    echo["comments"] = json!([{"markdown": COMMENT_TEXT}]);
    json!({"issue": echo, "users": [{"login": PRIVATE_UPSTREAM_VALUE}]})
}

fn assert_unverified(result: &Value, issue_key: &str) {
    assert_eq!(result["mutationStatus"], "applied_unverified", "{result}");
    assert_eq!(result["retrySafe"], false, "{result}");
    assert_eq!(result["verificationStage"], "mutation_response", "{result}");
    assert_eq!(result["safeLocators"], issue_locator(issue_key), "{result}");
}

#[tokio::test]
async fn issue_writes_use_verified_mqr_issues_and_send_one_exact_form() {
    let fixture = SonarFixture::start(&[COMMENT, TRANSITION]).await;
    mount_project(&fixture, FIRST_PROJECT, None).await;

    let key = "pr-comment";
    mount_exact_issue(&fixture, key, FIRST_PROJECT, PR_REF, None).await;
    mount_post(
        &fixture,
        COMMENT_PATH,
        key,
        ResponseTemplate::new(200).set_body_json(mutation_body(
            key,
            FIRST_PROJECT,
            "IN_SANDBOX",
            PR_REF,
        )),
    )
    .await;
    let (status, response) = fixture
        .invoke(EXACT_CALLER, "default", COMMENT, comment_inputs(key))
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["decision"], "allow", "{response}");
    let result = &response["result"];
    assert_eq!(result["projectKey"], FIRST_PROJECT);
    assert_eq!(result["issueKey"], key);
    assert_unverified(result, key);
    assert!(!response.to_string().contains("PRIVATE_COMMENT_TEXT"));
    assert_write_requests(
        &fixture.requests().await,
        key,
        COMMENT_PATH,
        ("text", COMMENT_TEXT),
    );

    for (key, transition, destination, reference) in [
        ("pr-accept", "accept", "ACCEPTED", PR_REF),
        (
            "pr-false-positive",
            "falsepositive",
            "FALSE_POSITIVE",
            PR_REF,
        ),
        ("branch-reopen", "reopen", "OPEN", BRANCH_REF),
    ] {
        mount_exact_issue(
            &fixture,
            key,
            FIRST_PROJECT,
            reference,
            Some(&["accept", "confirm", "falsepositive", "reopen"]),
        )
        .await;
        mount_post(
            &fixture,
            TRANSITION_PATH,
            key,
            ResponseTemplate::new(200).set_body_json(mutation_body(
                key,
                FIRST_PROJECT,
                destination,
                reference,
            )),
        )
        .await;
        let before = fixture.requests().await.len();
        let (status, response) = fixture
            .invoke(
                EXACT_CALLER,
                "default",
                TRANSITION,
                transition_inputs(key, transition),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["decision"], "allow", "{response}");
        assert_eq!(
            response["result"],
            json!({
                "projectKey": FIRST_PROJECT, "issueKey": key, "status": destination,
                "mutationStatus": "applied", "retrySafe": false
            })
        );
        assert_write_requests(
            &fixture.requests().await[before..],
            key,
            TRANSITION_PATH,
            ("transition", transition),
        );
    }
    let audit = fixture.broker.audit().unwrap();
    audit.require_action("sonarqube", COMMENT);
    audit.require_action("sonarqube", TRANSITION);
    let audit_text = audit.text();
    for private in [
        "PRIVATE_COMMENT_TEXT",
        SONAR_TOKEN,
        EXACT_CALLER,
        PRIVATE_UPSTREAM_VALUE,
    ] {
        assert!(!audit_text.contains(private));
    }
    fixture.stop().await;
}

#[tokio::test]
async fn issue_writes_respect_action_project_context_and_fresh_issue_authority() {
    let fixture = SonarFixture::start(&[COMMENT, TRANSITION]).await;
    let mut document = config(&fixture);
    let grants = document["policy"]["grants"].as_array_mut().unwrap();
    let exact = grants
        .iter_mut()
        .find(|grant| grant["subjects"][0].as_str() == Some("user:exact-agent"))
        .unwrap();
    exact["actions"] = toml::Value::try_from([COMMENT]).unwrap();
    reload(&fixture, &document).await;

    let mut foreign_project = comment_inputs("grant-denied");
    foreign_project["projectKey"] = json!(SECOND_PROJECT);
    for (caller, context, action, inputs) in [
        (
            EXACT_CALLER,
            "default",
            TRANSITION,
            transition_inputs("grant-denied", "accept"),
        ),
        (EXACT_CALLER, "default", COMMENT, foreign_project),
        (
            EXACT_CALLER,
            "internal",
            COMMENT,
            comment_inputs("context-denied"),
        ),
        (
            NO_GRANT_CALLER,
            "default",
            COMMENT,
            comment_inputs("caller-denied"),
        ),
    ] {
        let (status, response) = fixture.invoke(caller, context, action, inputs).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert_eq!(
            response["reasonCode"], "service_action_denied",
            "{response}"
        );
        assert!(response.get("result").is_none(), "{response}");
        assert!(fixture.requests().await.is_empty());
    }
    let (status, response) = fixture
        .invoke(
            ALL_CALLER,
            "default",
            TRANSITION,
            transition_inputs("unsupported", "confirm"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["reasonCode"], "input_invalid", "{response}");
    assert!(fixture.requests().await.is_empty());

    mount_project(&fixture, FIRST_PROJECT, None).await;
    for (key, action, inputs, transitions) in [
        (
            "comment-outside",
            COMMENT,
            comment_inputs("comment-outside"),
            None,
        ),
        (
            "transition-outside",
            TRANSITION,
            transition_inputs("transition-outside", "accept"),
            Some(&["accept"][..]),
        ),
    ] {
        mount_exact_issue(&fixture, key, FOREIGN_PROJECT, PR_REF, transitions).await;
        let before = fixture.requests().await.len();
        let (status, response) = fixture.invoke(ALL_CALLER, "default", action, inputs).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert_eq!(response["reasonCode"], "scope_unresolved", "{response}");
        assert!(response.get("result").is_none(), "{response}");
        assert!(!response.to_string().contains(FOREIGN_PROJECT));
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), before + 2);
        assert_show_call(&requests[before], FIRST_PROJECT);
        assert_read(
            &requests[before + 1],
            ISSUE_SEARCH_PATH,
            &exact_lookup(key, transitions.is_some()),
        );
    }

    let key = "unavailable-transition";
    mount_exact_issue(&fixture, key, FIRST_PROJECT, PR_REF, Some(&["reopen"])).await;
    let before = fixture.requests().await.len();
    let (status, response) = fixture
        .invoke(
            ALL_CALLER,
            "default",
            TRANSITION,
            transition_inputs(key, "accept"),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    assert_eq!(response["reasonCode"], "version_conflict", "{response}");
    assert!(response.get("result").is_none(), "{response}");
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), before + 2);
    assert_show_call(&requests[before], FIRST_PROJECT);
    assert_read(
        &requests[before + 1],
        ISSUE_SEARCH_PATH,
        &exact_lookup(key, true),
    );

    let audit = fixture.broker.audit().unwrap();
    audit.require_action("sonarqube", TRANSITION);
    let audit_text = audit.text();
    for private in [FOREIGN_PROJECT, "PRIVATE_COMMENT_TEXT"] {
        assert!(!audit_text.contains(private));
    }
    fixture.stop().await;
}

#[tokio::test]
async fn issue_transition_receipts_distinguish_rejection_uncertainty_and_unverified_success() {
    let fixture = SonarFixture::start(&[TRANSITION]).await;
    mount_project(&fixture, FIRST_PROJECT, None).await;
    let cases = [
        (
            "transition-rejected",
            sonar_error(400),
            StatusCode::CONFLICT,
            "version_conflict",
            None,
        ),
        (
            "transition-unknown",
            sonar_error(500),
            StatusCode::FAILED_DEPENDENCY,
            "upstream_failed",
            Some("unknown"),
        ),
        (
            "transition-wrong-owner",
            ResponseTemplate::new(200).set_body_json(mutation_body(
                "transition-wrong-owner",
                FOREIGN_PROJECT,
                "ACCEPTED",
                PR_REF,
            )),
            StatusCode::FORBIDDEN,
            "scope_unresolved",
            Some("applied_unverified"),
        ),
    ];
    for (key, upstream, broker_status, reason, receipt) in cases {
        mount_exact_issue(&fixture, key, FIRST_PROJECT, PR_REF, Some(&["accept"])).await;
        mount_post(&fixture, TRANSITION_PATH, key, upstream).await;
        let before = fixture.requests().await.len();
        let (status, response) = fixture
            .invoke(
                ALL_CALLER,
                "default",
                TRANSITION,
                transition_inputs(key, "accept"),
            )
            .await;
        assert_eq!(status, broker_status, "{response}");
        assert_eq!(response["reasonCode"], reason, "{response}");
        match receipt {
            Some("applied_unverified") => assert_unverified(&response["result"], key),
            Some("unknown") => {
                assert_eq!(
                    response["result"]["mutationStatus"], "unknown",
                    "{response}"
                );
                assert_eq!(response["result"]["retrySafe"], false, "{response}");
            }
            None => assert!(response.get("result").is_none(), "{response}"),
            _ => unreachable!(),
        }
        for private in [
            FOREIGN_PROJECT,
            PRIVATE_UPSTREAM_VALUE,
            "PRIVATE_COMMENT_TEXT",
        ] {
            assert!(!response.to_string().contains(private), "{response}");
        }
        assert_write_requests(
            &fixture.requests().await[before..],
            key,
            TRANSITION_PATH,
            ("transition", "accept"),
        );
    }
    fixture.stop().await;
}

#[tokio::test]
async fn issue_comment_denies_a_success_echo_from_another_project() {
    let fixture = SonarFixture::start(&[COMMENT]).await;
    let key = "comment-wrong-owner";
    let foreign_comment = "PRIVATE_FOREIGN_SONAR_COMMENT";
    mount_project(&fixture, FIRST_PROJECT, None).await;
    mount_exact_issue(&fixture, key, FIRST_PROJECT, PR_REF, None).await;
    let mut echo = mutation_body(key, FOREIGN_PROJECT, "IN_SANDBOX", PR_REF);
    echo["issue"]["comments"][0]["markdown"] = json!(foreign_comment);
    mount_post(
        &fixture,
        COMMENT_PATH,
        key,
        ResponseTemplate::new(200).set_body_json(echo),
    )
    .await;

    let (status, response) = fixture
        .invoke(EXACT_CALLER, "default", COMMENT, comment_inputs(key))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert_eq!(response["decision"], "deny", "{response}");
    assert_eq!(response["reasonCode"], "scope_unresolved", "{response}");
    assert_unverified(&response["result"], key);
    assert_write_requests(
        &fixture.requests().await,
        key,
        COMMENT_PATH,
        ("text", COMMENT_TEXT),
    );

    let audit = fixture.broker.audit().unwrap();
    audit.require_action("sonarqube", COMMENT);
    let audit_text = audit.text();
    let response_text = response.to_string();
    for private in [
        FOREIGN_PROJECT,
        foreign_comment,
        "PRIVATE_COMMENT_TEXT",
        PRIVATE_UPSTREAM_VALUE,
    ] {
        assert!(!response_text.contains(private), "{response}");
        assert!(!audit_text.contains(private));
    }
    fixture.stop().await;
}

#[tokio::test]
async fn read_only_broker_token_can_view_an_issue_but_cannot_send_a_write() {
    let (fixture, [token]) = SonarFixture::start_configured(
        &["issue.view", COMMENT, TRANSITION],
        async |directory, config| {
            issue_fixture_tokens(
                directory,
                config,
                "exact-agent",
                [(
                    "Read-only SonarQube smoke",
                    json!({
                        "readOnly": true,
                        "allowedServices": ["sonarqube"],
                        "allowedExecutionContexts": ["default"]
                    }),
                )],
            )
            .await
        },
    )
    .await;
    let key = "read-only-finding";
    mount_project(&fixture, FIRST_PROJECT, None).await;
    mount_exact_issue(&fixture, key, FIRST_PROJECT, PR_REF, Some(&["accept"])).await;
    let (status, response) = fixture
        .invoke_with_broker_token(&token, "issue.view", issue_locator(key))
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["result"]["issue"]["issueKey"], key, "{response}");
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 2);
    assert_show_call(&requests[0], FIRST_PROJECT);
    assert_read(&requests[1], ISSUE_SEARCH_PATH, &exact_lookup(key, true));

    for (action, inputs) in [
        (COMMENT, comment_inputs(key)),
        (TRANSITION, transition_inputs(key, "accept")),
    ] {
        let (status, response) = fixture
            .invoke_with_broker_token(&token, action, inputs)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert_eq!(
            response["reasonCode"], "service_action_denied",
            "{response}"
        );
        assert_eq!(
            response["reason"], "broker token is read-only",
            "{response}"
        );
        assert!(response.get("result").is_none(), "{response}");
        assert_eq!(fixture.requests().await.len(), 2);
    }
    fixture.stop().await;
}
