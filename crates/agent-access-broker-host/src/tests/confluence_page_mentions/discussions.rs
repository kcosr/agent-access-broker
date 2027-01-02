//! A comment grant stands on its own. No page or blog view grant is present.
use super::*;

const MISSING: &str = r#"<p>Contact <ac:link><ri:user ri:account-id="backup-88"/></ac:link></p>"#;
const LABELED: &str =
    r#"<p><ri:user ri:account-id="backup-88" ri:display-name="Local Example"/></p>"#;

fn storage(xml: &str) -> Value {
    json!({"storage":{"representation":"storage","value":xml}})
}

async fn metadata_get(server: &MockServer, route: &str, data: Value) {
    Mock::given(method("GET"))
        .and(path(format!("{V2}/{route}")))
        .and(query_param_is_missing("body-format"))
        .respond_with(ResponseTemplate::new(200).set_body_json(data))
        .mount(server)
        .await;
}

async fn storage_get(server: &MockServer, route: &str, data: Value) {
    Mock::given(method("GET"))
        .and(path(format!("{V2}/{route}")))
        .and(header("authorization", SERVICE))
        .and(query_param("body-format", "storage"))
        .respond_with(ResponseTemplate::new(200).set_body_json(data))
        .mount(server)
        .await;
}

async fn mount_owner(server: &MockServer, blog: bool) {
    // Includes the space lookup and a directory stub that accepts only the
    // missing label in this fixture, never the author or metadata-only ID.
    mount_page(server, "ENG", SERVICE, 200, None).await;
    if blog {
        let mut post = metadata();
        post["type"] = json!("blogpost");
        post["id"] = json!("700");
        metadata_get(server, "blogposts/700", post.clone()).await;
        post["body"] = storage(MISSING);
        storage_get(server, "blogposts/700", post).await;
    }
}

fn comment(id: &str, blog: bool, reply: bool) -> Value {
    let mut value = json!({
        "id":id, "status":"current","version":{"number":1},
        "author":{"accountId":"hidden-99"}
    });
    if reply {
        value["parentCommentId"] = json!("501");
    } else if blog {
        value["blogPostId"] = json!("700");
    } else {
        value["pageId"] = json!("123456");
    }
    value
}

async fn discussion(server: &MockServer, blog: bool, kind: &str, op: &str) -> Value {
    mount_owner(server, blog).await;
    let collection = format!("{kind}-comments");
    let mut parent = comment("501", blog, false);
    parent["body"] = storage(r#"<ri:user ri:account-id="hidden-99"/>"#);
    metadata_get(server, &format!("{collection}/501"), parent).await;
    let mut target = comment("502", blog, op != "list");
    if op == "view" {
        metadata_get(server, &format!("{collection}/502"), target.clone()).await;
        target["body"] = storage(MISSING);
        storage_get(server, &format!("{collection}/502"), target).await;
        return json!({"commentId":"502"});
    }
    let reply = op == "reply.list";
    let mut second = comment("503", blog, reply);
    target["body"] = storage(MISSING);
    second["body"] = storage(LABELED);
    let (path, inputs) = if reply {
        (
            format!("{collection}/501/children"),
            json!({"commentId":"501"}),
        )
    } else if blog {
        (
            format!("blogposts/700/{collection}"),
            json!({"blogId":"700"}),
        )
    } else {
        (
            format!("pages/123456/{collection}"),
            json!({"pageId":"123456"}),
        )
    };
    storage_get(server, &path, json!({"results":[target,second]})).await;
    inputs
}

// Count *every* send, including unmatched directory requests. No other body
// may be fetched, and the final owner check must follow the optional POST.
async fn assert_requests(server: &MockServer, blog: bool, authorized: bool) {
    let requests = server.received_requests().await.unwrap();
    let mut bodies = Vec::new();
    let mut lookups = Vec::new();
    let mut owner = None;
    for (i, request) in requests.iter().enumerate() {
        if request.url.query_pairs().any(|(k, _)| k == "body-format") {
            bodies.push(i);
        } else if request.url.path().ends_with(if blog {
            "/blogposts/700"
        } else {
            "/pages/123456"
        }) {
            owner = Some(i);
        }
        if request.method.as_str() == "POST" {
            assert_eq!(request.url.path(), format!("{V2}/users-bulk"));
            assert_eq!(request.headers["authorization"], SERVICE);
            assert_eq!(
                serde_json::from_slice::<Value>(&request.body).unwrap(),
                json!({"accountIds":["backup-88"]})
            );
            lookups.push(i);
        }
    }
    assert_eq!(bodies.len(), 1);
    assert_eq!(lookups.len(), usize::from(authorized));
    if authorized {
        assert!(bodies[0] < lookups[0] && lookups[0] < owner.unwrap());
    }
}

#[tokio::test]
async fn mixed_exact_permission_covers_both_owners_and_every_discussion_read() {
    for (owner, blog) in [("page", false), ("blog", true)] {
        for kind in ["footer", "inline"] {
            for op in ["view", "list", "reply.list"] {
                let server = MockServer::start().await;
                let action = format!("{owner}.{kind}_comment.{op}");
                let fixture = fixture(&server, &action, Permission::MixedExact).await;
                let inputs = discussion(&server, blog, kind, op).await;
                let envelope = invoke(&fixture, &action, inputs, StatusCode::OK).await;
                let result = &envelope["result"];
                assert_eq!(
                    result["mentionResolution"],
                    complete(),
                    "{action}: {result}"
                );
                assert!(!result.to_string().contains("resolvedUsers"));
                assert!(!result.to_string().contains(SECRET));
                let target = if op == "view" {
                    &result["comment"]
                } else {
                    assert_eq!(result["count"], 2);
                    assert_eq!(result["hasMore"], false);
                    assert!(result["nextPageToken"].is_null());
                    let second = &result["comments"][1];
                    assert_eq!(second["commentId"], "503");
                    assert_eq!(second["body"]["value"], "[user: Local Example]");
                    &result["comments"][0]
                };
                assert_eq!(target["commentId"], "502");
                assert_eq!(target["body"]["value"], "Contact [user: Backup Example]");
                if op != "list" {
                    assert_eq!(target["parentCommentId"], "501");
                }
                assert_audit(&fixture.audit_path, &envelope, &action, "complete");
                assert_requests(&server, blog, true).await;
            }
        }
    }
}

#[tokio::test]
async fn native_blog_and_replies_keep_the_original_storage_and_one_separate_mapping() {
    for action in ["blog.view", "blog.footer_comment.reply.list"] {
        let server = MockServer::start().await;
        let fixture = fixture(&server, action, Permission::MixedExact).await;
        let inputs = if action == "blog.view" {
            mount_owner(&server, true).await;
            json!({"blogId":"700"})
        } else {
            discussion(&server, true, "footer", "reply.list").await
        };
        let session = fixture.initialize().await;
        let response = fixture
            .call(
                &session,
                10,
                &tool_name("confluence", action),
                json!({"inputs":inputs,"outputContentFormat":"storage"}),
            )
            .await;
        assert_eq!(response["result"]["isError"], false, "{response}");
        let envelope = structured(&response);
        let result = &envelope["result"];
        assert_eq!(result["mentionResolution"], complete());
        assert!(!result.to_string().contains("resolvedUsers"));
        let owner = if action == "blog.view" {
            result
        } else {
            assert_eq!(result["comments"][1]["body"]["value"], LABELED);
            &result["comments"][0]
        };
        assert_eq!(owner["body"], json!({"format":"storage","value":MISSING}));
        assert_audit(&fixture.audit_path, envelope, action, "complete");
        assert_requests(&server, true, true).await;
    }
}

#[tokio::test]
async fn exact_page_permission_cannot_enrich_a_blog_or_its_comments() {
    for action in ["blog.view", "blog.inline_comment.view"] {
        let server = MockServer::start().await;
        let fixture = fixture(&server, action, Permission::PageOnly).await;
        let inputs = if action == "blog.view" {
            mount_owner(&server, true).await;
            json!({"blogId":"700"})
        } else {
            discussion(&server, true, "inline", "view").await
        };
        let envelope = invoke(&fixture, action, inputs, StatusCode::OK).await;
        let result = &envelope["result"];
        assert!(result.get("mentionResolution").is_none());
        let owner = if action == "blog.view" {
            result
        } else {
            &result["comment"]
        };
        assert_eq!(owner["body"]["value"], "Contact [user]");
        assert_audit(&fixture.audit_path, &envelope, action, "unproved");
        assert_requests(&server, true, false).await;
    }
}

#[tokio::test]
async fn disabled_comment_bodies_take_precedence_even_on_empty_results() {
    let action = "page.footer_comment.list";
    for enabled in [true, false] {
        let server = MockServer::start().await;
        let formats = if enabled { &["storage"][..] } else { &[] };
        let fixture = fixture_with_formats(&server, action, Permission::Matching, formats).await;
        mount_owner(&server, false).await;
        let collection = "pages/123456/footer-comments";
        if enabled {
            storage_get(&server, collection, json!({"results":[]})).await;
        } else {
            metadata_get(&server, collection, json!({"results":[]})).await;
        }
        let envelope = invoke(&fixture, action, json!({"pageId":"123456"}), StatusCode::OK).await;
        let result = &envelope["result"];
        assert_eq!(result["comments"], json!([]));
        let expected = if enabled {
            json!({"status":"not_needed","users":[]})
        } else {
            json!({"status":"unavailable","reason":"no_body","users":[]})
        };
        assert_eq!(result["mentionResolution"], expected);
        assert!(
            !server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|r| r.method.as_str() == "POST")
        );
    }
}
