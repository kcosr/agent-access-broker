//! Seal synthetic records with the final SQLite wire formats independently
//! of the live store's serializers. The copy must authenticate every retained
//! class both during preflight and in the PostgreSQL readiness check.

use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use rusqlite::params;
use sha2::{Digest, Sha256};

fn add_material(copy: &Backup) {
    copy.change(ALICE);
    copy.change(JIRA);
    imported_service(copy);
    copy.change(
        "INSERT INTO resources(resource_id,resource_type,selector_kind,selector_value,
                 allowed_execution_contexts_json,enabled,version,created_at,created_by,updated_at,updated_by)
             VALUES('resource','repository','exact','project','[]',0,2,'t','admin','t','admin');
         INSERT INTO oidc_provider_state(provider_id,tenant_id,client_id,enabled,config_generation,
                 config_fingerprint,updated_at)
             VALUES('microsoft','10000000-0000-4000-8000-000000000001',
                    '20000000-0000-4000-8000-000000000002',1,1,'settings','2026-12-01T00:00:00Z');
         INSERT INTO principal_login_methods(login_method_id,principal_id,method,external_provider,
                 external_subject,status,created_at,updated_at,created_by,updated_by)
             VALUES('login','alice','oidc','microsoft','subject','active','t','t','admin','admin')",
    );
    let db = Connection::open(&copy.path).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&[7; 32]).unwrap();
    let mut index = 0_u8;
    let mut install = |sql: &str, aad: &str, plaintext: &str| {
        index += 1;
        let nonce = [index; 12];
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        assert_eq!(
            db.execute(sql, params![nonce.as_slice(), sealed]).unwrap(),
            1
        );
    };
    let token = "70000000-0000-4000-8000-000000000007";
    let fingerprint = format!("sha256:{:x}", Sha256::digest(token.as_bytes()));
    install(
        &format!(
            "UPDATE principal_identity_tokens SET fingerprint='{fingerprint}',key_id='k1',
                 nonce=?1,ciphertext=?2,enabled=0 WHERE principal_id='alice'"
        ),
        "aw-identity-token:v1:5:alice:k1",
        token,
    );
    install(
        "INSERT INTO resource_secret_material(resource_id,attribute_name,material_version,key_id,nonce,ciphertext)
         VALUES('resource','private','v1','k1',?1,?2)",
        r#"["aab-resource-attribute:v1","resource","repository","private","v1","k1"]"#,
        "fixture",
    );
    install(
        "INSERT INTO imported_secret_material(service,purpose,credential_kind,material_version,key_id,nonce,ciphertext)
         VALUES('inventory','execution','bearer_token','v1','k1',?1,?2)",
        r#"["aab-imported-service-credential:v1","inventory","execution","bearer_token","v1","k1"]"#,
        "fixture",
    );
    install(
        "INSERT INTO oauth_slots(owner_principal_id,registration_id,generation,config_fingerprint,
                 payload_version,key_id,nonce,ciphertext,updated_at)
         VALUES('alice','provider','g','settings',1,'k1',?1,?2,'t')",
        r#"["broker-oauth-slot",1,"alice","provider","g","settings","k1"]"#,
        r#"{"generation":"g","config_fingerprint":"settings","credential_revision":"1","flows":{},"connection":null}"#,
    );
    install(
        "INSERT INTO oauth_revocations(revocation_id,owner_principal_id,registration_id,config_fingerprint,
                 family_id,cause,state,due_at,created_at,updated_at,payload_version,key_id,nonce,ciphertext)
         VALUES('30000000-0000-4000-8000-000000000003','former','provider','settings',
              'family','disconnect','pending',9007199254740993,'t','t',1,'k1',?1,?2)",
        r#"["broker-oauth-revocation",1,"30000000-0000-4000-8000-000000000003","former","provider","settings","family","disconnect","k1"]"#,
        r#"{"members":[{"token":"sample","token_type":"refresh_token","outcome":"pending","tries":0,"not_before":1}],"refresh_awaited_until":null,"unknown_successor":false}"#,
    );
    install(
        "INSERT INTO oidc_membership_renewals(login_method_id,token_version,state,payload_version,key_id,
                nonce,ciphertext,recorded_at,observation_iat,updated_at)
         VALUES('login','40000000-0000-4000-8000-000000000004','active',1,'k1',?1,?2,
                 '2026-12-01T00:00:00Z',1,'2026-12-01T00:00:00Z')",
        r#"["aab-oidc-membership-renewal",1,"login","subject","10000000-0000-4000-8000-000000000001","20000000-0000-4000-8000-000000000002","40000000-0000-4000-8000-000000000004","k1"]"#,
        r#"{"refreshToken":"sample","subject":"alice","audience":"client","azp":null,"nonceSha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","authTime":null}"#,
    );
}

#[tokio::test]
async fn every_retained_ciphertext_class_authenticates_before_and_after_copy() {
    let copy = Backup::new();
    add_material(&copy);
    let key = ring(7);
    let expected = verify_source(copy.path.clone(), Some(key.clone()))
        .await
        .unwrap();
    let (_db, driver, approval) = empty().await;
    let installed = import_sqlite(&driver, &approval, copy.path.clone(), Some(key.clone()))
        .await
        .unwrap();
    assert!(expected.tables == installed.tables);
    crate::ManagedStore::verify_material(&driver, Some(&key))
        .await
        .unwrap();
    assert!(
        crate::ManagedStore::verify_material(&driver, Some(&ring(8)))
            .await
            .is_err()
    );
    for invalid in [
        "UPDATE principal_identity_tokens SET fingerprint='sha256:'||printf('%064d',1)",
        "UPDATE resource_secret_material SET material_version='v2'",
        "UPDATE imported_secret_material SET purpose='transport'",
        "UPDATE oauth_slots SET generation='later'",
        "UPDATE oauth_revocations SET cause='superseded'",
        "UPDATE oidc_provider_state SET client_id='50000000-0000-4000-8000-000000000005'",
    ] {
        let variant = Backup::new();
        fs::copy(&copy.path, &variant.path).unwrap();
        variant.change(invalid);
        assert!(
            matches!(
                Source::prepare(&variant.path, Some(&key)),
                Err(ImportError::Material)
            ),
            "{invalid}"
        );
    }
}
