use super::*;
use crate::microsoft_oidc::directory::DirectoryError;
use crate::postgresql::test_support::ManagedFixture;

const TENANT: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1";
const OLD: &str = "2026-11-01T00:00:00Z";
const START: &str = "2026-12-01T00:00:00Z";

fn object(i: i32) -> String {
    format!("11111111-1111-4111-8111-{i:012}")
}

fn group(binding: &str, sequence: i64, started: &str, users: Vec<User>) -> MappingRead {
    MappingRead {
        binding_id: binding.into(),
        sequence,
        started: started.into(),
        result: Ok(("Updated".into(), users)),
    }
}

async fn directory_seed() -> (ManagedStore, u64, tokio_postgres::Client) {
    let store = ManagedFixture::new()
        .await
        .store()
        .with_microsoft_directory(true);
    let provider = store
        .reconcile_oidc_provider_state(OidcProviderStateReconcileRequest {
            tenant_id: TENANT.into(),
            client_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2".into(),
            enabled: true,
            config_fingerprint: "directory-test".into(),
            external_membership_ttl_seconds: Some(3600),
            membership_renewal: false,
            invalidate_existing_evidence: false,
            actor: "admin".into(),
        })
        .await
        .unwrap();
    let db = store.pg_client().await;
    db.batch_execute(&format!("
        INSERT INTO groups(group_id,status,created_at,created_by,updated_at,updated_by)
        VALUES('team','active','{OLD}','admin','{OLD}','admin');
        INSERT INTO external_group_bindings
            (binding_id, external_group_id, group_id, status, created_at, created_by, updated_at,
             updated_by, directory_name, directory_refreshed_at, directory_read_seq)
        SELECT chr(96+i), '22222222-2222-4222-8222-' || lpad(i::text,12,'0'), 'team',
               CASE WHEN i=4 THEN 'disabled' ELSE 'active' END,
               '{OLD}','admin','{OLD}','admin','Original','{OLD}',1
        FROM generate_series(1,5) i;
        INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by)
        SELECT 'member-' || lpad(i::text,4,'0'),'user','active','{OLD}','{OLD}','admin'
        FROM generate_series(1,2048) i;
        INSERT INTO principal_login_methods
            (login_method_id,principal_id,method,external_provider,external_subject,
             status,created_at,updated_at,created_by,updated_by)
        SELECT 'method-' || i, 'member-' || lpad(i::text,4,'0'), 'oidc','microsoft',
               'entra:v1:' || CASE WHEN i=1028 THEN 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2'
                                   ELSE '{TENANT}' END || ':11111111-1111-4111-8111-' || lpad(i::text,12,'0'),
               CASE WHEN i IN (515,1027) THEN 'disabled' ELSE 'active' END,
               CASE WHEN i=2048 THEN '{START}' ELSE '{OLD}' END, '{OLD}','admin','admin'
        FROM generate_series(1,2048) i;
        INSERT INTO external_principal_groups
            (login_method_id,binding_id,observed_at,evidence_at,valid_until,updated_at,transition_until)
        SELECT 'method-' || i,binding_id,'{OLD}','{OLD}','{START}','{OLD}','{START}'
        FROM external_group_bindings CROSS JOIN generate_series(1,1024) i
        WHERE binding_id='a' OR i=1;

        -- Count server-side DML statements as well as the client read trace.
        -- A per-user execute() loop would be invisible to BUSINESS_READS.
        CREATE TABLE main.directory_writes (operation text);
        CREATE FUNCTION main.count_directory_writes() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO main.directory_writes VALUES (TG_OP);
            RETURN NULL;
        END;
        $$;
        CREATE TRIGGER count_memberships AFTER INSERT OR UPDATE OR DELETE ON external_principal_groups
            FOR EACH STATEMENT EXECUTE FUNCTION main.count_directory_writes();
        CREATE TRIGGER count_bindings AFTER UPDATE ON external_group_bindings
            FOR EACH STATEMENT EXECUTE FUNCTION main.count_directory_writes();
    ")).await.unwrap();
    (store, provider.config_generation, db)
}

#[tokio::test]
async fn directory_pass_batches_members_and_preserves_partial_results() {
    let (store, generation, db) = directory_seed().await;
    let mut users: Vec<_> = (513..=2048)
        .rev()
        .map(|i| User {
            id: object(i),
            display_name: None,
            mail: None,
            user_principal_name: None,
            account_enabled: !matches!(i, 513 | 517),
        })
        .collect();
    // Duplicate objects use the last observation.
    let mut duplicate = users
        .iter()
        .find(|user| user.id == object(1029))
        .unwrap()
        .clone();
    duplicate.account_enabled = false;
    users.push(duplicate);
    let disputed = BTreeMap::from([
        (object(514), Some(false)),
        (object(516), None),
        (object(517), Some(true)),
        (object(1026), None),
    ]);
    let reads = [
        group("a", 2, START, users),
        MappingRead {
            result: Err(DirectoryError::Unavailable),
            ..group("b", 2, START, vec![])
        },
        group("c", 1, "stale", vec![]),
        group("d", 2, START, vec![]),
        group("e", 2, START, vec![]),
    ];
    let applied = query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let applied = store
                .apply_mapping_results(generation, &reads, &disputed, OLD)
                .await
                .unwrap();
            // One provider read, one statement per read, including the failed
            // group's write-only statement (counted separately by its trigger).
            query::BUSINESS_READS.with(|trace| assert_eq!(trace.borrow().len(), 1 + 4));
            applied
        })
        .await;
    // Even an empty upsert can fire both the insert and update triggers.
    let writes: i64 = db
        .query_one("SELECT count(*) FROM directory_writes", &[])
        .await
        .unwrap()
        .get(0);
    assert!(
        (1..=4 * 4 + 1).contains(&writes),
        "{writes} write statements"
    );

    assert_eq!(
        applied
            .iter()
            .map(|(id, _)| id.as_str())
            .collect::<Vec<_>>(),
        ["a", "b", "e"]
    );
    let delta = applied[0].1.as_ref().unwrap();
    assert_eq!(delta.group_id, "team");
    assert_eq!(delta.binding_id, "a");
    // Missing 1..512, disabled 513..515. Held 516 is unresolved and
    // 517 is enabled by the dispute decision.
    assert_eq!(delta.removed_count, 515);
    assert_eq!(
        delta.removed,
        (1..=20)
            .map(|i| format!("member-{i:04}"))
            .collect::<Vec<_>>()
    );
    // Omit unresolved, disabled, wrong tenant, duplicate disabled and
    // newly created methods (1026..1029, 2048).
    assert_eq!(delta.added_count, 1019);
    assert_eq!(
        delta.added,
        std::iter::once(1025)
            .chain(1030..=1048)
            .map(|i| format!("member-{i:04}"))
            .collect::<Vec<_>>()
    );
    assert!(applied[1].1.is_none());
    assert_eq!(applied[2].1.as_ref().unwrap().removed, ["member-0001"]);
    let row = db.query_one(
        "SELECT count(*) FILTER (WHERE directory_confirmed=1 AND observed_at=$1 AND evidence_at=$1
                     AND updated_at=$1 AND valid_until IS NULL AND transition_until IS NULL),
                array_agg(login_method_id ORDER BY login_method_id) FILTER (WHERE directory_confirmed=0),
                count(*) FILTER (WHERE login_method_id IN ('method-1026','method-1027','method-1028',
                                                          'method-1029','method-2048'))
         FROM external_principal_groups WHERE binding_id='a'",
        &[&START],
    ).await.unwrap();
    assert_eq!(row.get::<_, i64>(0), 1527);
    assert_eq!(row.get::<_, Vec<String>>(1), ["method-516"]);
    assert_eq!(row.get::<_, i64>(2), 0);
    let preserved: Vec<String> = db.query_one(
        "SELECT array_agg(binding_id ORDER BY binding_id)
         FROM external_group_bindings JOIN external_principal_groups USING(binding_id)
         WHERE binding_id IN ('b','c','d','e') AND directory_name='Original'
           AND directory_refreshed_at=$1 AND observed_at=$1 AND evidence_at=$1
           AND ((binding_id='b' AND directory_read_seq=2 AND directory_error='directory_unavailable')
             OR (binding_id IN ('c','d') AND directory_read_seq=1 AND directory_error IS NULL))",
        &[&OLD],
    ).await.unwrap().get(0);
    assert_eq!(preserved, ["b", "c", "d"]);
}

#[tokio::test]
async fn invalid_accepted_mapping_rolls_back_the_whole_directory_pass() {
    let (store, generation, db) = directory_seed().await;
    let reads = [
        group("a", 2, START, vec![]),
        group("b", 2, "invalid", vec![]),
    ];
    assert!(matches!(
        store
            .apply_mapping_results(generation, &reads, &BTreeMap::new(), START)
            .await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    let row = db
        .query_one(
            "SELECT (SELECT count(*) FROM external_principal_groups WHERE binding_id='a'),
                (SELECT max(directory_read_seq) FROM external_group_bindings),
                (SELECT count(*) FROM directory_writes)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1024);
    assert_eq!(row.get::<_, i64>(1), 1);
    assert_eq!(row.get::<_, i64>(2), 0);
}
