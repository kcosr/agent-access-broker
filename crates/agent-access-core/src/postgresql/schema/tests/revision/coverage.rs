use super::*;

#[tokio::test]
async fn mcp_application_binding_ignores_last_use_and_access_metadata() {
    let (_db, tx) = fixture().await;
    change(
        &tx,
        "INSERT INTO main.application_access VALUES
          ('a','alice','first',1,0,1,'t','t','t','alice',NULL)",
        1,
    )
    .await;
    change(
        &tx,
        "UPDATE main.application_access SET last_used_at='t1',connected_at='t1',
           updated_at='t1'",
        0,
    )
    .await;
    change(
        &tx,
        "UPDATE main.application_access SET version=version+1,read_only=1",
        1,
    )
    .await;
    rejected(
        &tx,
        "UPDATE main.application_access SET application_id='next'",
        "23514",
    )
    .await;
    rejected(
        &tx,
        "UPDATE main.application_access SET access_id='other'",
        "23514",
    )
    .await;
    change(&tx, "DELETE FROM main.application_access", 1).await;
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn microsoft_group_deadlines_renewal_hints_and_binding_cascades() {
    let (_db, tx) = fixture().await;
    for sql in [
        "INSERT INTO main.groups(group_id,status,created_at,created_by,updated_at,updated_by)
         VALUES ('g1','active','t','admin','t','admin'),('g2','active','t','admin','t','admin')",
        "INSERT INTO main.principal_login_methods
           (login_method_id,principal_id,method,status,external_provider,external_subject,
            created_at,updated_at,created_by,updated_by)
         VALUES ('m','alice','oidc','active','microsoft','sub','t','t','admin','admin')",
        "INSERT INTO main.oidc_provider_state
         VALUES ('microsoft',repeat('a',36),repeat('b',36),1,1,'fp',3600,'t',0)",
        "INSERT INTO main.external_group_bindings
           (binding_id,external_group_id,group_id,status,created_at,created_by,updated_at,updated_by)
         VALUES ('b',repeat('c',36),'g1','active','t','admin','t','admin')",
        "INSERT INTO main.external_principal_groups
         VALUES ('m','b','t0','t0','t3','t0',0,NULL)",
        "INSERT INTO main.oidc_membership_refresh_state VALUES ('m','t0','t0','t2','t0',1)",
        "INSERT INTO main.oidc_membership_renewals
           (login_method_id,token_version,state,payload_version,key_id,nonce,ciphertext,
            recorded_at,observation_iat,updated_at)
         VALUES ('m',repeat('d',36),'active',1,'key',repeat('n',12)::bytea,
             repeat('s',16)::bytea,'t0',1,'t0')",
        "UPDATE main.principal_login_methods SET status='disabled'",
        "UPDATE main.principal_login_methods SET status='active'",
        "UPDATE main.principal_login_methods SET external_subject='new'",
        "UPDATE main.oidc_provider_state SET enabled=0",
        "UPDATE main.oidc_provider_state SET external_membership_ttl_s=NULL",
        "UPDATE main.oidc_provider_state SET directory_applied=1",
        "UPDATE main.external_group_bindings SET group_id='g2'",
        "UPDATE main.external_group_bindings SET status='disabled'",
        "UPDATE main.external_principal_groups SET transition_until='t1'",
        "UPDATE main.external_principal_groups SET directory_confirmed=1",
        "UPDATE main.external_principal_groups SET valid_until=NULL",
        "UPDATE main.oidc_membership_refresh_state SET groups_received=0",
        "UPDATE main.oidc_membership_refresh_state SET valid_until=NULL",
        "UPDATE main.oidc_membership_renewals SET token_version=repeat('e',36)",
        "UPDATE main.oidc_membership_renewals SET state='retrying',
            last_failure_code='throttled',last_failure_at='t1',next_attempt_after='t2'",
        "UPDATE main.oidc_membership_renewals SET next_attempt_after='t3'",
    ] {
        change(&tx, sql, 1).await;
    }
    // A repeated directory observation or OIDC key rewrap with the same
    // effective membership and renewal hint does not force a rebuild.
    change(
        &tx,
        "UPDATE main.external_group_bindings SET directory_read_seq=2,directory_refreshed_at='t2';
         UPDATE main.external_principal_groups SET observed_at='t2',updated_at='t2';
         UPDATE main.oidc_membership_refresh_state SET observed_at='t2',updated_at='t2';
         UPDATE main.oidc_membership_renewals SET key_id='another',ciphertext=repeat('r',16)::bytea;
         UPDATE main.principal_login_methods SET microsoft_observation_iat=2",
        0,
    )
    .await;
    // The membership, refresh state and renewal are all removed by the FK.
    change(&tx, "DELETE FROM main.principal_login_methods", 4).await;
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn oauth_registration_and_slot_edits_track_rejection_renewal_and_rewrap() {
    let (_db, tx) = fixture().await;
    for sql in [
        "INSERT INTO main.oauth_registrations VALUES ('r','fp')",
        "UPDATE main.oauth_registrations SET fingerprint='next'",
        "INSERT INTO main.oauth_slots
            (owner_principal_id,registration_id,generation,config_fingerprint,payload_version,
             key_id,nonce,ciphertext,updated_at)
         VALUES ('alice','r','gen','next',1,'key',repeat('n',12)::bytea,'cipher','t0')",
        "UPDATE main.oauth_slots SET ciphertext='rejected'",
        "UPDATE main.oauth_slots SET generation='new'",
        "UPDATE main.oauth_slots SET config_fingerprint='changed'",
        "UPDATE main.oauth_slots SET nonce=repeat('m',12)::bytea",
        "UPDATE main.oauth_slots SET key_id='other'",
    ] {
        change(&tx, sql, 1).await;
    }
    change(&tx, "UPDATE main.oauth_slots SET updated_at='t1'", 0).await;
    change(&tx, "DELETE FROM main.principals", 4).await;
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn imported_contract_material_and_private_resource_edits() {
    let (_db, tx) = fixture().await;
    for sql in [
        "INSERT INTO main.imported_services
            (service,definition_json,status,version,execution_version,created_at,created_by,updated_at,updated_by)
         VALUES ('tools','{}','enabled',1,1,'t','admin','t','admin')",
        "UPDATE main.imported_services SET status='disabled'",
        "UPDATE main.imported_services SET version=version+1",
        "UPDATE main.imported_services SET execution_version=version",
        "UPDATE main.imported_services SET definition_json='[]'",
        "UPDATE main.imported_services SET accepted_metadata_json='{}'",
        "INSERT INTO main.imported_secret_material
            SELECT 'tools',purpose,'bearer_token','v1','key',repeat('n',12)::bytea,
                   repeat('s',16)::bytea FROM unnest(ARRAY['execution','transport']) purpose",
        "UPDATE main.imported_secret_material SET material_version='v2'",
        "UPDATE main.imported_secret_material SET ciphertext=repeat('c',16)::bytea",
        "INSERT INTO main.resources
            (resource_id,resource_type,selector_kind,selector_value,allowed_execution_contexts_json,
             enabled,version,created_at,created_by,updated_at,updated_by)
         VALUES ('r','project','exact','repo','[]',1,1,'t','admin','t','admin')",
        "INSERT INTO main.resource_secret_material
         VALUES ('r','cookie','v1','key',repeat('n',12)::bytea,repeat('s',16)::bytea)",
        "UPDATE main.resource_secret_material SET key_id='new'",
        "UPDATE main.resource_secret_material SET material_version='v2'",
        "UPDATE main.resources SET selector_value='next'",
        "UPDATE main.resources SET enabled=0",
        "UPDATE main.resources SET version=version+1",
    ] {
        change(&tx, sql, 1).await;
    }
    change(
        &tx,
        "UPDATE main.imported_services SET updated_at='later';
         UPDATE main.resources SET display_name='Renamed'",
        0,
    )
    .await;
    change(&tx, "DELETE FROM main.resources", 2).await;
    tx.rollback().await.unwrap();
}
