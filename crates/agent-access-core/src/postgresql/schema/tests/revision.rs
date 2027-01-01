use super::*;

mod coverage;

pub(super) async fn stamp(tx: &Transaction) -> (i64, Uuid) {
    let row = tx
        .query_typed_one(
            "SELECT revision,tag FROM main.request_snapshot_revision WHERE singleton",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

async fn change(tx: &Transaction, sql: &str, count: i64) {
    let before = stamp(tx).await;
    tx.batch_execute(sql).await.unwrap();
    let after = stamp(tx).await;
    assert_eq!(after.0, before.0 + count, "{sql}");
    assert_eq!(after.1 == before.1, count == 0, "{sql}");
    assert!(!after.1.is_nil());
}

#[tokio::test]
async fn revision_is_atomic_with_a_multirow_change() {
    let (_db, driver, approval) = empty().await;
    initialize(&driver, &approval).await.unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    let initial = stamp(&tx).await;
    assert_eq!(initial.0, 0);
    assert!(!initial.1.is_nil());
    change(
        &tx,
        "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
         VALUES ('alice','user','active','t','t','admin'),('bob','user','active','t','t','admin')",
        5,
    )
    .await;
    change(&tx, "UPDATE main.principals SET status='disabled'", 3).await;
    change(&tx, "UPDATE main.principals SET status='disabled'", 0).await;
    change(&tx, "DELETE FROM main.principals WHERE false", 0).await;
    tx.rollback().await.unwrap();
    let tx = driver.begin(Class::Read).await.unwrap();
    assert_eq!(stamp(&tx).await, initial);
    tx.commit().await.unwrap();
}

const ACTOR: &str =
    "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
     VALUES ('alice','user','active','t','t','admin')";

async fn fixture() -> (Database, Transaction) {
    let (db, driver, approval) = empty().await;
    initialize(&driver, &approval).await.unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    // Inserting a human also inserts its identity access gate and token inventory row.
    change(&tx, ACTOR, 3).await;
    (db, tx)
}

#[tokio::test]
async fn token_class_transitions_and_usage_noise_are_distinguished() {
    let (_db, tx) = fixture().await;
    change(&tx, "INSERT INTO main.broker_tokens
        (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by,application_access_id)
        VALUES ('browser','h2','alice','name','user_manage','[]','t','admin',NULL),
               ('admin','h3','alice','name','admin','[]','t','admin',NULL)", 0).await;
    change(
        &tx,
        "UPDATE main.broker_tokens SET paused_at='t', scopes_json='[1]'",
        0,
    )
    .await;
    change(
        &tx,
        "INSERT INTO main.broker_tokens
        (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by)
        VALUES ('agent','h4','alice','name','agent_invoke','[]','t','admin')
        ON CONFLICT DO NOTHING",
        1,
    )
    .await;
    change(
        &tx,
        "INSERT INTO main.broker_tokens SELECT * FROM main.broker_tokens
        ON CONFLICT (token_id) DO UPDATE SET last_used_at='t'",
        0,
    )
    .await;
    change(
        &tx,
        "UPDATE main.broker_tokens SET last_used_at='t2',name='new'",
        0,
    )
    .await;
    for edit in [
        "paused_by='alice'",
        "paused_at='paused'",
        "scopes_json='[2]'",
        "expires_at='tomorrow'",
        "token_hash='unique'",
        "revoked_at='today'",
        "application_access_id='a'",
        "application_access_id=NULL",
        "token_class='user_manage'",
        "token_class='agent_invoke'",
    ] {
        change(
            &tx,
            &format!("UPDATE main.broker_tokens SET {edit} WHERE token_id='agent'"),
            1,
        )
        .await;
    }
    // Confidential and installed application tokens use ordinary agent
    // admission. Both must cause a revision on grant or class changes.
    change(
        &tx,
        "INSERT INTO main.broker_tokens
        (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by,
         application_access_id,application_grant_id)
        VALUES ('app','h1','alice','name','agent_invoke','[]','t','admin','a',NULL),
               ('installed','h5','alice','name','agent_invoke','[]','t','admin','a','g')",
        1,
    )
    .await;
    change(&tx, "UPDATE main.broker_tokens SET last_used_at='t3'", 0).await;
    change(
        &tx,
        "UPDATE main.broker_tokens SET expires_at='tomorrow'
        WHERE token_id='installed'",
        1,
    )
    .await;
    change(
        &tx,
        "UPDATE main.broker_tokens SET paused_by='actor' WHERE token_id='app'",
        1,
    )
    .await;
    // Disabling a user also revokes application tokens and bumps the identity
    // access gate version in nested statements.
    change(
        &tx,
        "UPDATE main.principals SET status='disabled',updated_at='now'",
        3,
    )
    .await;
    assert!(
        tx.query_typed_one(
            "SELECT revoked_at='now' FROM main.broker_tokens WHERE token_id='app'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    );
    change(&tx, "TRUNCATE main.broker_tokens,main.browser_sessions", 1).await;
    change(&tx, "TRUNCATE main.broker_tokens,main.browser_sessions", 0).await;
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn local_identity_membership_limits_and_excluded_background_changes() {
    let (_db, tx) = fixture().await;
    change(&tx, "INSERT INTO main.principal_login_methods
        (login_method_id,principal_id,method,status,password_hash_phc,created_at,updated_at,created_by,updated_by)
        VALUES ('local','alice','local_password','active','x','t','t','admin','admin');
        INSERT INTO main.local_password_failures VALUES ('alice','portal',1,'t',NULL);
        INSERT INTO main.pending_microsoft_enrollments
            (enrollment_id,principal_id,tenant_id,match_email,revision,created_at,updated_at,created_by,updated_by)
        VALUES ('en','alice','tenant','alice@example.test',1,'t','t','admin','admin');
        DELETE FROM main.pending_microsoft_enrollments;
        UPDATE main.principals SET email='new@example.test',updated_at='u';
        UPDATE main.access_key_snapshot_sequence SET generation=decode(repeat('01',8),'hex');
        UPDATE main.broker_ownership SET generation=generation+1", 0).await;
    for sql in [
        "UPDATE main.principals SET role='admin'",
        "UPDATE main.principals SET self_service_enabled=1",
        "UPDATE main.principals SET external_subject='external'",
        "UPDATE main.principals SET external_subject=NULL",
        "INSERT INTO main.principal_login_methods
          (login_method_id,principal_id,method,status,external_provider,external_subject,
           created_at,updated_at,created_by,updated_by)
          VALUES ('oidc','alice','oidc','disabled','microsoft','external','t','t','admin','admin')",
        "DELETE FROM main.principal_login_methods WHERE method='oidc'",
        "INSERT INTO main.groups(group_id,status,created_at,created_by,updated_at,updated_by)
          VALUES ('g1','active','t','admin','t','admin'),('g2','active','t','admin','t','admin')",
        "INSERT INTO main.principal_groups VALUES ('alice','g1','t','admin')",
        "UPDATE main.principal_groups SET group_id='g2'",
        "UPDATE main.groups SET status='disabled'",
        "INSERT INTO main.principal_service_limits VALUES ('alice','gitlab',10,60,'t','admin','t','admin')",
        "UPDATE main.principal_service_limits SET requests=20",
        "UPDATE main.principal_service_limits SET window_seconds=30",
        "UPDATE main.principal_service_limits SET updated_by='operator'",
    ] {
        change(&tx, sql, 1).await;
    }
    change(
        &tx,
        "DELETE FROM main.principals WHERE principal_id='alice'",
        5,
    )
    .await;
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn credential_material_rewrap_and_imported_service_existence() {
    let (_db, tx) = fixture().await;
    change(&tx, "INSERT INTO main.credentials
            (credential_id,owner_principal_id,owner_kind,service,name,profile,credential_kind,
             metadata_json,secret_backend,secret_ref,material_version,status,created_at,updated_at,created_by,updated_by)
            VALUES ('c','alice','user','gitlab','default','profile','bearer_token','{}',
             'sqlite_encrypted','secret','v1','active','t','t','admin','admin');
         INSERT INTO main.credential_secret_material
            VALUES ('secret','c','sqlite_encrypted','cipher','nonce','key','t','t')", 2).await;
    change(
        &tx,
        "UPDATE main.credentials SET last_used_at='t2',last_verified_at='t',
            verification_status='ok',last_verification_attempt_at='t';
         UPDATE main.credential_secret_material SET updated_at='t2'",
        0,
    )
    .await;
    for sql in [
        "UPDATE main.credentials SET status='disabled'",
        "UPDATE main.credentials SET material_version='v2'",
        "UPDATE main.credentials SET metadata_json='[]'",
        "UPDATE main.credentials SET name='new'",
        "UPDATE main.credential_secret_material SET key_id='other'",
        "UPDATE main.credential_secret_material SET secret_nonce='next'",
        "UPDATE main.credential_secret_material SET secret_ciphertext='updated'",
        "INSERT INTO main.imported_services
            (service,definition_json,status,version,execution_version,created_at,created_by,updated_at,updated_by)
            VALUES ('gitlab','{}','draft',1,1,'t','admin','t','admin')",
        "UPDATE main.imported_services SET service='other'",
        "DELETE FROM main.imported_services",
    ] {
        change(&tx, sql, 1).await;
    }
    change(&tx, "DELETE FROM main.credentials", 2).await;
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn missing_revision_or_exhausted_counter_rolls_back_the_business_statement() {
    let (_db, tx) = fixture().await;
    rejected(
        &tx,
        "UPDATE main.request_snapshot_revision SET revision=-1",
        "23514",
    )
    .await;
    rejected(
        &tx,
        "UPDATE main.request_snapshot_revision SET tag='00000000-0000-0000-0000-000000000000'",
        "23514",
    )
    .await;
    let edit = "UPDATE main.principals SET role='admin'";
    tx.batch_execute("UPDATE main.request_snapshot_revision SET revision=9223372036854775807")
        .await
        .unwrap();
    rejected(&tx, edit, "22003").await;
    tx.batch_execute("DELETE FROM main.request_snapshot_revision")
        .await
        .unwrap();
    rejected(&tx, edit, "23514").await;
    assert!(
        tx.query_typed_one("SELECT role='user' FROM main.principals", &[])
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    tx.rollback().await.unwrap();
}

/// Every relation outside the request projection has an explicit column
/// count. Adding a table or a column requires classifying its request impact.
#[tokio::test]
async fn coverage_tracks_the_complete_schema_and_projection_columns() {
    use std::collections::BTreeSet;

    let (_db, tx) = fixture().await;
    const OUTSIDE: &str = "
      access_key_snapshot_sequence:3 access_key_type_links:3
      application_authorization_codes:11 application_authorization_requests:10
      application_grant_retired_tokens:5 broker_mutation:4 broker_ownership:8
      broker_route_offer:9 browser_sessions:7 deployment_approval:8
      group_agent_token_issuance_contexts:2 imported_actions:7 imported_catalog_revision:2
      imported_gateway_routes:4 imported_previews:2 imported_source_documents:5
      local_password_failures:5 oauth_refresh_permits:19 oauth_refresh_results:6
      oauth_revocations:15 oidc_authorization_flows:11 oidc_subject_flow_watermarks:3
      pending_microsoft_enrollments:9 policy_grant_contexts:3 policy_grant_subjects:3
      policy_grants:16 policy_revisions:4
      principal_agent_token_issuance_contexts:2 request_snapshot_revision:10 resource_group_members:3
      resource_groups:7 rights:12 schema_migrations:5
      service_policy_management_assignments:5";
    let outside = tx
        .query_typed_one(
            "SELECT string_agg(c.relname||':'||c.relnatts, ' ' ORDER BY c.relname COLLATE \"C\")
           FROM pg_class c WHERE c.relnamespace='main'::regnamespace AND c.relkind='r'
             AND NOT EXISTS(SELECT FROM pg_trigger t
                 WHERE t.tgrelid=c.oid AND t.tgname LIKE 'request_snapshot_%')",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        outside.get::<_, String>(0),
        OUTSIDE.split_whitespace().collect::<Vec<_>>().join(" ")
    );

    // Classify every other column as a key, a projected field or explicitly
    // ignored. Check the compiled UPDATE comparisons against these lists.
    let projection = [
        (
            "application_access",
            "access_id,principal_id,application_id,enabled,read_only,version",
            "created_at,connected_at,updated_at,updated_by,last_used_at",
        ),
        (
            "application_grants",
            "grant_id,access_id,rotates,client_id",
            "resource,created_at,last_used_at,refresh_token_hash,refresh_handle_hash",
        ),
        (
            "access_keys",
            "key_id,principal_id,origin,username_incarnation,created_at,expires_at,revoked_at,revoked_by,application_access_id,broker_tools_fingerprint,application_grant_id",
            "key_hash,name,created_by,last_used_at,cache_fingerprint",
        ),
        (
            "account_usernames",
            "account_username,principal_id,holder_kind,incarnation,origin,confirmed_at",
            "assigned_at,assigned_by,confirmed_by",
        ),
        (
            "principal_access_key_types",
            "principal_id,access_key_type,decision",
            "",
        ),
        ("group_access_key_types", "group_id,access_key_type", ""),
        (
            "principal_identity_access",
            "principal_id,incarnation,paused,version",
            "updated_at,updated_by",
        ),
        (
            "principal_identity_tokens",
            "principal_id,fingerprint,revision,enabled,read_only",
            "key_id,nonce,ciphertext,updated_at",
        ),
        (
            "principal_username_bindings",
            "binding_id,principal_id,namespace,username,enabled,read_only,version",
            "created_at,created_by,updated_at,updated_by",
        ),
        (
            "broker_tokens",
            "token_id,token_hash,principal_id,token_class,scopes_json,expires_at,revoked_at,paused_at,paused_by,application_access_id,application_grant_id",
            "name,created_at,created_by,revoked_by,last_used_at",
        ),
        (
            "principals",
            "principal_id,kind,status,role,self_service_enabled,external_subject",
            "display_name,email,created_at,updated_at,disabled_at,created_by,agent_token_issuance,microsoft_group_enrollment_processed,account_username_mode,microsoft_blocked_at,microsoft_lifts_disable,previous_account_username",
        ),
        (
            "principal_login_methods",
            "login_method_id,principal_id,method,external_provider,external_subject,status",
            "password_hash_phc,password_set_at,must_change_password,created_at,updated_at,created_by,updated_by,microsoft_observation_iat",
        ),
        (
            "oidc_provider_state",
            "provider_id,enabled,external_membership_ttl_s,directory_applied",
            "tenant_id,client_id,config_generation,config_fingerprint,updated_at",
        ),
        (
            "external_group_bindings",
            "binding_id,external_group_id,group_id,status",
            "created_at,created_by,updated_at,updated_by,directory_name,directory_refreshed_at,directory_read_seq,directory_error",
        ),
        (
            "external_principal_groups",
            "login_method_id,binding_id,valid_until,directory_confirmed,transition_until",
            "observed_at,evidence_at,updated_at",
        ),
        (
            "oidc_membership_refresh_state",
            "login_method_id,groups_received,valid_until",
            "observed_at,evidence_at,updated_at",
        ),
        (
            "oidc_membership_renewals",
            "login_method_id,token_version,state,next_attempt_after",
            "ended_reason,payload_version,key_id,nonce,ciphertext,recorded_at,observation_iat,last_renewed_at,last_attempt_at,failure_count,last_failure_code,last_failure_at,updated_at",
        ),
        ("oauth_registrations", "registration_id,fingerprint", ""),
        (
            "oauth_slots",
            "owner_principal_id,registration_id,generation,config_fingerprint,payload_version,key_id,nonce,ciphertext",
            "updated_at,discovery_revision",
        ),
        (
            "groups",
            "group_id,status",
            "display_name,description,created_at,created_by,updated_at,updated_by,disabled_at,auto_enroll_new_microsoft_users,agent_token_issuance",
        ),
        (
            "principal_groups",
            "principal_id,group_id",
            "created_at,created_by",
        ),
        (
            "principal_service_limits",
            "principal_id,service,requests,window_seconds,created_at,created_by,updated_at,updated_by",
            "",
        ),
        (
            "credentials",
            "credential_id,owner_principal_id,owner_kind,service,name,profile,credential_kind,metadata_json,secret_backend,secret_ref,material_version,status",
            "created_at,updated_at,created_by,updated_by,last_used_at,last_verified_at,verification_status,last_verification_attempt_at,last_verification_error_code",
        ),
        (
            "credential_secret_material",
            "secret_ref,credential_id,backend,secret_ciphertext,secret_nonce,key_id",
            "created_at,updated_at",
        ),
        (
            "imported_services",
            "service,definition_json,status,version,accepted_metadata_json,execution_version",
            "created_at,created_by,updated_at,updated_by",
        ),
        (
            "imported_secret_material",
            "service,purpose,credential_kind,material_version,key_id,nonce,ciphertext",
            "",
        ),
        (
            "resources",
            "resource_id,resource_type,selector_kind,selector_value,allowed_execution_contexts_json,enabled,version",
            "display_name,created_at,created_by,updated_at,updated_by,browser_url",
        ),
        (
            "resource_secret_material",
            "resource_id,attribute_name,material_version,key_id,nonce,ciphertext",
            "",
        ),
    ];
    let rows = tx
        .query_typed(
            "SELECT c.relname::text, string_agg(t.tgname,',' ORDER BY t.tgname COLLATE \"C\"),
                (SELECT string_agg(a.attname,',') FROM pg_attribute a
                 WHERE a.attrelid=c.oid AND a.attnum > 0 AND NOT a.attisdropped), p.prosrc
         FROM pg_class c JOIN pg_trigger t ON t.tgrelid=c.oid JOIN pg_proc p ON p.oid=t.tgfoid
         WHERE c.relnamespace='main'::regnamespace AND t.tgname LIKE 'request_snapshot_%'
             AND t.tgenabled='O' AND (t.tgtype & 1)=0 AND NOT p.prosecdef
         GROUP BY c.oid, p.prosrc",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), projection.len());
    for (relation, projected, ignored) in projection {
        let row = rows
            .iter()
            .find(|row| row.get::<_, &str>(0) == relation)
            .unwrap();
        assert_eq!(
            row.get::<_, &str>(1),
            "request_snapshot_delete,request_snapshot_insert,request_snapshot_truncate,request_snapshot_update"
        );
        let actual = row.get::<_, &str>(2).split(',').collect::<BTreeSet<_>>();
        let classified = projected
            .split(',')
            .chain(ignored.split_terminator(','))
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, classified, "{relation}");
        for source in ["prior_rows", "later_rows"] {
            assert!(
                row.get::<_, &str>(3)
                    .contains(&format!("SELECT {projected} FROM {source}")),
                "{relation}"
            );
        }
    }
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn attested_identity_triggers_track_projected_fields_and_ignore_secrets_and_usage() {
    let (_db, tx) = fixture().await;
    change(
        &tx,
        "UPDATE main.principal_identity_access SET updated_at='t2', updated_by='ops'
          WHERE principal_id='alice'",
        0,
    )
    .await;
    change(
        &tx,
        "UPDATE main.principal_identity_access SET paused=1, version=version+1
          WHERE principal_id='alice'",
        1,
    )
    .await;

    change(
        &tx,
        "UPDATE main.principal_identity_tokens
            SET fingerprint='sha256:0000000000000000000000000000000000000000000000000000000000000001',
                key_id='k1', nonce=decode('000102030405060708090a0b','hex'),
                ciphertext=decode('deadbeef','hex'), revision=revision+1, updated_at='t2'
          WHERE principal_id='alice'",
        1,
    )
    .await;
    change(
        &tx,
        "UPDATE main.principal_identity_tokens
            SET key_id='k2', nonce=decode('0b0a09080706050403020100','hex'),
                ciphertext=decode('cafebabe','hex'), updated_at='t3'
          WHERE principal_id='alice'",
        0,
    )
    .await;
    change(
        &tx,
        "UPDATE main.principal_identity_tokens SET enabled=0, revision=revision+1
          WHERE principal_id='alice'",
        1,
    )
    .await;

    change(
        &tx,
        "INSERT INTO main.principal_username_bindings
         (binding_id,principal_id,namespace,username,enabled,read_only,version,created_at,created_by,updated_at,updated_by)
         VALUES ('00000000-0000-0000-0000-000000000001','alice','linux','alice',1,0,1,'t','admin','t','admin')",
        1,
    )
    .await;
    change(
        &tx,
        "UPDATE main.principal_username_bindings SET updated_at='t2', updated_by='ops'
          WHERE binding_id='00000000-0000-0000-0000-000000000001'",
        0,
    )
    .await;
    change(
        &tx,
        "UPDATE main.principal_username_bindings SET read_only=1, version=2
          WHERE binding_id='00000000-0000-0000-0000-000000000001'",
        1,
    )
    .await;

    change(
        &tx,
        "INSERT INTO main.application_access
         (access_id,principal_id,application_id,enabled,read_only,version,created_at,connected_at,updated_at,updated_by)
         VALUES ('acc-1','alice','app-1',1,0,1,'t','t','t','admin')",
        1,
    )
    .await;
    change(
        &tx,
        "UPDATE main.application_access SET last_used_at='t2' WHERE access_id='acc-1'",
        0,
    )
    .await;
    change(
        &tx,
        "UPDATE main.application_access SET read_only=1, version=2 WHERE access_id='acc-1'",
        1,
    )
    .await;
    change(
        &tx,
        "INSERT INTO main.application_grants
         (grant_id,access_id,rotates,client_id,created_at,last_used_at,refresh_token_hash,refresh_handle_hash)
         VALUES ('g-rot','acc-1',1,'cid','t','t','h-rot','hh-rot')",
        0,
    )
    .await;
    change(
        &tx,
        "INSERT INTO main.application_grants
         (grant_id,access_id,rotates,client_id,created_at,last_used_at,refresh_token_hash)
         VALUES ('g-app','acc-1',0,NULL,'t','t','h-app')",
        1,
    )
    .await;
    change(
        &tx,
        "UPDATE main.application_grants SET last_used_at='t2' WHERE grant_id='g-app'",
        0,
    )
    .await;

    change(
        &tx,
        "INSERT INTO main.access_keys
         (key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by)
         VALUES ('ak_portal1','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','alice','p','portal','inc1','2026-01-01T00:00:00Z','alice')",
        0,
    )
    .await;
    change(
        &tx,
        "INSERT INTO main.access_keys
         (key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by,application_access_id,broker_tools_fingerprint,application_grant_id)
         VALUES ('ak_app1','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','alice','app-1','application','inc1','2026-01-01T00:00:00Z','alice','acc-1','sha256:0000000000000000000000000000000000000000000000000000000000000002','g-app')",
        1,
    )
    .await;
    change(
        &tx,
        "UPDATE main.access_keys SET last_used_at='2026-01-02T00:00:00Z' WHERE key_id='ak_app1'",
        0,
    )
    .await;
    change(
        &tx,
        "UPDATE main.access_keys SET revoked_at='2026-01-03T00:00:00Z', revoked_by='admin' WHERE key_id='ak_app1'",
        1,
    )
    .await;

    change(
        &tx,
        "INSERT INTO main.account_usernames
         (account_username,principal_id,holder_kind,incarnation,origin,assigned_at,assigned_by)
         VALUES ('alice','alice','user','inc1','administrator','t','admin')",
        1,
    )
    .await;
    change(
        &tx,
        "UPDATE main.account_usernames SET confirmed_at='t2', confirmed_by='admin' WHERE principal_id='alice'",
        1,
    )
    .await;
    change(
        &tx,
        "INSERT INTO main.principal_access_key_types (principal_id,access_key_type,decision)
         VALUES ('alice','dev','allow')",
        1,
    )
    .await;
    change(
        &tx,
        "INSERT INTO main.groups (group_id,status,created_at,created_by,updated_at,updated_by)
         VALUES ('team','active','t','admin','t','admin')",
        1,
    )
    .await;
    change(
        &tx,
        "INSERT INTO main.group_access_key_types (group_id,access_key_type) VALUES ('team','dev')",
        1,
    )
    .await;

    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn domain_revisions_advance_only_affected_domains_and_enforce_nonnegative_checks() {
    let (_db, tx) = fixture().await;
    for col in [
        "identities_revision",
        "attested_revision",
        "oauth_revision",
        "imports_revision",
        "resources_revision",
        "credentials_revision",
        "limits_revision",
    ] {
        rejected(
            &tx,
            &format!("UPDATE main.request_snapshot_revision SET {col}=-1"),
            "23514",
        )
        .await;
    }

    async fn assert_domain_delta(
        tx: &Transaction,
        sql: &str,
        expected: impl FnOnce(DomainRevisions) -> DomainRevisions,
    ) {
        let (before_rev, before_domains) = current_revision(tx).await.unwrap();
        tx.batch_execute(sql).await.unwrap();
        let (after_rev, after_domains) = current_revision(tx).await.unwrap();
        assert!(after_rev > before_rev, "{sql}");
        assert_eq!(after_domains, expected(before_domains), "{sql}");
    }

    // broker_tokens -> identities only
    assert_domain_delta(
        &tx,
        "INSERT INTO main.broker_tokens
            (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by)
         VALUES ('tok-d','hd','alice','t','agent_invoke','[]','t','admin')",
        |d| DomainRevisions {
            identities: d.identities + 1,
            ..d
        },
    )
    .await;

    // principal_service_limits -> limits only
    assert_domain_delta(
        &tx,
        "INSERT INTO main.principal_service_limits VALUES ('alice','gitlab',10,60,'t','admin','t','admin')",
        |d| DomainRevisions {
            limits: d.limits + 1,
            ..d
        },
    )
    .await;

    // oauth_registrations + oauth_slots -> oauth only
    assert_domain_delta(
        &tx,
        "INSERT INTO main.oauth_registrations VALUES ('r','fp')",
        |d| DomainRevisions {
            oauth: d.oauth + 1,
            ..d
        },
    )
    .await;
    assert_domain_delta(
        &tx,
        "INSERT INTO main.oauth_slots
            (owner_principal_id,registration_id,generation,config_fingerprint,payload_version,
             key_id,nonce,ciphertext,updated_at)
         VALUES ('alice','r','g1','fp',1,'k1',repeat('n',12)::bytea,'cipher','t')",
        |d| DomainRevisions {
            oauth: d.oauth + 1,
            ..d
        },
    )
    .await;

    // imported_services -> imports only
    assert_domain_delta(
        &tx,
        "INSERT INTO main.imported_services
            (service,definition_json,status,version,execution_version,created_at,created_by,updated_at,updated_by)
         VALUES ('tools','{}','draft',1,1,'t','admin','t','admin')",
        |d| DomainRevisions {
            imports: d.imports + 1,
            ..d
        },
    )
    .await;

    // resources -> resources only
    assert_domain_delta(
        &tx,
        "INSERT INTO main.resources
            (resource_id,resource_type,selector_kind,selector_value,allowed_execution_contexts_json,
             enabled,version,created_at,created_by,updated_at,updated_by)
         VALUES ('res-1','project','exact','repo','[]',1,1,'t','admin','t','admin')",
        |d| DomainRevisions {
            resources: d.resources + 1,
            ..d
        },
    )
    .await;

    // credentials -> credentials only
    assert_domain_delta(
        &tx,
        "INSERT INTO main.credentials
            (credential_id,owner_principal_id,owner_kind,service,name,profile,credential_kind,
             metadata_json,secret_backend,secret_ref,material_version,status,created_at,updated_at,created_by,updated_by)
         VALUES ('cred-1','alice','user','gitlab','default','p','bearer_token','{}',
                 'sqlite_encrypted','sec-1','v1','active','t','t','admin','admin')",
        |d| DomainRevisions {
            credentials: d.credentials + 1,
            ..d
        },
    )
    .await;

    // principal_username_bindings -> attested only
    assert_domain_delta(
        &tx,
        "INSERT INTO main.principal_username_bindings
            (binding_id,principal_id,namespace,username,enabled,read_only,version,created_at,created_by,updated_at,updated_by)
         VALUES ('00000000-0000-0000-0000-000000000010','alice','linux','alice',1,0,1,'t','admin','t','admin')",
        |d| DomainRevisions {
            attested: d.attested + 1,
            ..d
        },
    )
    .await;

    // groups -> identities + attested
    assert_domain_delta(
        &tx,
        "INSERT INTO main.groups (group_id,status,created_at,created_by,updated_at,updated_by)
         VALUES ('eng','active','t','admin','t','admin')",
        |d| DomainRevisions {
            identities: d.identities + 1,
            attested: d.attested + 1,
            ..d
        },
    )
    .await;

    // application_access -> identities + attested
    assert_domain_delta(
        &tx,
        "INSERT INTO main.application_access
            (access_id,principal_id,application_id,enabled,read_only,version,created_at,connected_at,updated_at,updated_by)
         VALUES ('acc-d','alice','app-d',1,0,1,'t','t','t','admin')",
        |d| DomainRevisions {
            identities: d.identities + 1,
            attested: d.attested + 1,
            ..d
        },
    )
    .await;

    // principals -> identities + attested + oauth + credentials + limits (leaves imports & resources untouched)
    assert_domain_delta(
        &tx,
        "UPDATE main.principals SET role='admin' WHERE principal_id='alice'",
        |d| DomainRevisions {
            identities: d.identities + 1,
            attested: d.attested + 1,
            oauth: d.oauth + 1,
            credentials: d.credentials + 1,
            limits: d.limits + 1,
            ..d
        },
    )
    .await;

    // Partial index for active agent_invoke broker tokens exists and is valid.
    let index_ok: bool = tx
        .query_typed_one(
            "SELECT EXISTS(
                SELECT FROM pg_class c
                JOIN pg_index i ON i.indexrelid = c.oid
                WHERE c.relnamespace = 'main'::regnamespace
                  AND c.relname = 'idx_broker_tokens_active_agent_invoke'
                  AND i.indisvalid AND i.indisready
             )",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(index_ok);

    tx.rollback().await.unwrap();
}
