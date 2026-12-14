//! The importer accepts only a completed 046 source. Application grants may
//! still have credentials issued by earlier SQLite releases.

use super::{ALICE, Backup, access};
use crate::{
    AccessKeyType, AccessKeyTypes, AccountUsernamePolicy, ApplicationAccessTerms,
    ApplicationClientType, ApplicationGrant, ApplicationMint, ApplicationRegistration,
    ApplicationTokenStatus, ApplicationTokenTarget, ApplicationTokenUse, test_token_hasher,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, SecondsFormat, Utc};
use rusqlite::{Connection, params};

struct Issued {
    refresh: String,
    broker: String,
    key: String,
    personal: String,
    last_used: String,
}

fn seed(copy: &Backup) -> Issued {
    copy.change(ALICE);
    copy.change(
        "INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by)
            VALUES('bob','user','active','2026-10-13T00:00:00Z','2026-10-13T00:00:00Z','admin');
         INSERT INTO account_usernames(account_username,principal_id,holder_kind,incarnation,origin,
             assigned_at,assigned_by,confirmed_at,confirmed_by)
            VALUES ('alice','alice','user','original','administrator',
                    '2026-10-13T00:00:00Z','admin','2026-10-13T00:00:00Z','alice');
         INSERT INTO principal_access_key_types VALUES ('alice','inference','allow')",
    );
    let db = Connection::open(&copy.path).unwrap();
    let hasher = test_token_hasher();
    let now = Utc::now();
    let created = (now - Duration::minutes(2)).to_rfc3339_opts(SecondsFormat::Nanos, true);
    let expires = (now + Duration::minutes(15)).to_rfc3339_opts(SecondsFormat::Nanos, true);
    let issued = Issued {
        refresh: format!("aar_{}", URL_SAFE_NO_PAD.encode([42; 32])),
        broker: format!("aab_ai_{}", URL_SAFE_NO_PAD.encode([43; 32])),
        key: format!("aab_ak_{}", URL_SAFE_NO_PAD.encode([44; 32])),
        personal: format!("aab_ai_{}", URL_SAFE_NO_PAD.encode([45; 32])),
        last_used: (now - Duration::minutes(1)).to_rfc3339_opts(SecondsFormat::Nanos, true),
    };
    db.execute(
        "INSERT INTO application_access
            (access_id,principal_id,application_id,enabled,read_only,version,created_at,connected_at,
             updated_at,updated_by,last_used_at)
         VALUES ('connected','alice','runner',1,0,1,?1,?1,?1,'alice',?2),
                ('restricted','bob','runner',0,1,4,?1,?1,?2,'admin',?2)",
        params![created, issued.last_used],
    ).unwrap();
    db.execute(
        "INSERT INTO application_grants
            (grant_id,access_id,rotates,created_at,last_used_at,refresh_token_hash)
         VALUES ('original-grant','connected',0,?1,?2,?3)",
        params![
            created,
            issued.last_used,
            hasher.hash(&issued.refresh).unwrap()
        ],
    )
    .unwrap();
    db.execute(
        r#"INSERT INTO broker_tokens
            (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,expires_at,
             created_by,application_access_id,application_grant_id)
         VALUES ('before',?1,'alice','Application runner','agent_invoke',
            '{"readOnly":false,"allowedExecutionContexts":["default"],"allowedServices":["jira"]}',
            ?2,?3,'alice','connected','original-grant')"#,
        params![hasher.hash(&issued.broker).unwrap(), created, expires],
    )
    .unwrap();
    db.execute(
        "INSERT INTO access_keys
            (key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,expires_at,
             created_by,application_access_id,application_grant_id)
         VALUES ('ak_before',?1,'alice','runner','application','original',?2,?3,
                 'alice','connected','original-grant')",
        params![hasher.hash(&issued.key).unwrap(), created, expires],
    )
    .unwrap();
    db.execute(
        r#"INSERT INTO broker_tokens
            (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by)
         VALUES ('personal',?1,'alice','Personal','agent_invoke',
            '{"readOnly":true,"allowedExecutionContexts":["default"]}',?2,'alice')"#,
        params![hasher.hash(&issued.personal).unwrap(), created],
    )
    .unwrap();
    db.execute_batch(
        "INSERT INTO access_keys
             (key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by)
         VALUES ('ak_portal',printf('%043d',7),'alice','Personal','portal','original',
                 '2026-10-13T00:00:00Z','alice');
         INSERT INTO access_key_type_links VALUES ('ak_portal','inference',0);",
    )
    .unwrap();
    issued
}

#[tokio::test]
async fn existing_confidential_grants_keep_links_restrictions_and_refresh_authority() {
    let copy = Backup::new();
    let issued = seed(&copy);
    let (_db, owner, store) = access::open(&copy).await;
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&[], &[], &[]));
    let hasher = test_token_hasher();
    let types = AccessKeyTypes::for_test([AccessKeyType {
        id: "inference".into(),
        display_name: "Inference".into(),
        description: None,
        lifetime_options: vec!["1h".into()],
        default_lifetime: "1h".into(),
        self_service: false,
    }]);
    let app = ApplicationRegistration {
        application_id: "runner".into(),
        client_type: ApplicationClientType::Confidential,
        client_id: None,
        redirect_uris: Some(vec!["https://runner.example.test/callback".into()]),
        terms: Some(ApplicationAccessTerms {
            application_id: "runner".into(),
            read_only: false,
            allowed_execution_contexts: vec!["default".into()],
            allowed_services: Some(vec!["jira".into()]),
            access_token_ttl_seconds: 3600,
            refresh_idle_ttl_seconds: 86400,
            access_key_types: vec!["inference".into()],
        }),
    };

    let personal = store
        .list_self_agent_tokens("alice", true, true)
        .await
        .unwrap();
    assert_eq!(personal.len(), 1);
    assert_eq!(personal[0].token_id, "personal");
    store
        .resolve_broker_token(&hasher, &issued.personal)
        .await
        .unwrap();
    let key = store.access_key("ak_portal").await.unwrap().unwrap();
    assert_eq!(key.name, "Personal");
    assert_eq!(key.access_key_types, ["inference"]);
    assert!(store.access_key("ak_before").await.unwrap().is_none());
    let restricted = store.list_application_access("bob").await.unwrap();
    let [bob] = restricted.as_slice() else {
        panic!("lost access settings")
    };
    assert!(!bob.connected && !bob.enabled && bob.read_only);
    assert_eq!(bob.version, 4);
    assert_eq!(bob.updated_at, issued.last_used);
    assert_eq!(bob.updated_by, "admin");
    let records = store.list_application_access("alice").await.unwrap();
    let [alice] = records.as_slice() else {
        panic!("lost active grant")
    };
    assert_eq!(alice.live_token_count, 2);
    assert_eq!(alice.grants[0].grant_id, "original-grant");
    assert_eq!(alice.grants[0].last_used_at, issued.last_used);

    for (token, expected) in [
        (&issued.broker, ApplicationTokenUse::Broker),
        (&issued.key, ApplicationTokenUse::AccessKey),
    ] {
        let status = store
            .introspect_application_token(&hasher, "runner", Some(&app), &types, token)
            .await
            .unwrap();
        assert!(
            matches!(status, ApplicationTokenStatus::Active { token_use, .. } if token_use == expected)
        );
    }
    store
        .resolve_broker_token(&hasher, &issued.broker)
        .await
        .unwrap();
    assert!(
        store
            .resolve_access_key(
                &hasher,
                &types,
                &|id| (id == "runner").then(|| app.clone()),
                &issued.key,
            )
            .await
            .unwrap()
            .is_active()
    );

    let refresh = async |target| {
        store
            .mint_application_token(
                &hasher,
                "runner",
                Some(&app),
                &types,
                ApplicationGrant::RefreshToken {
                    refresh_token: &issued.refresh,
                    target,
                },
            )
            .await
            .unwrap()
            .unwrap()
    };
    let ApplicationMint::Broker(next) = refresh(ApplicationTokenTarget::Broker).await else {
        panic!("expected Broker token")
    };
    assert!(next.refresh_token.is_none());
    assert_eq!(next.grant_id, "original-grant");
    let ApplicationMint::AccessKey(_) = refresh(ApplicationTokenTarget::AccessKey {
        broker_tools: false,
    })
    .await
    else {
        panic!("expected access key")
    };
    let records = store.list_application_access("alice").await.unwrap();
    let [grant] = records[0].grants.as_slice() else {
        panic!("grant replaced")
    };
    assert_eq!(grant.grant_id, "original-grant");
    assert_eq!(grant.live_token_count, 4);
    owner.shutdown().await.unwrap();
}
