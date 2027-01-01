use super::*;
use crate::postgresql::{
    driver::{Class, Driver},
    ownership::{self, TermId},
    test_support::Database,
};

fn patch(expected: &DeploymentApproval, candidate: &LocalDeployment) -> ReleaseApproval {
    ReleaseApproval {
        expected: expected.clone(),
        candidate: candidate.clone(),
        action: ReleaseAction::AdmitBidirectionalPatchV1,
    }
}

#[test]
fn revision_advice_requires_an_otherwise_valid_advance() {
    let running = LocalDeployment {
        configuration_revision: 5,
        key_set_revision: 2,
        ..LocalDeployment::fixture()
    };
    let current = DeploymentApproval::initial(&running).unwrap();
    assert!(current.admits(&running));
    let mut candidate = running.clone();
    candidate.configuration_revision = 4;
    let stale = current
        .check_reload_change(&candidate)
        .unwrap_err()
        .to_string();
    assert!(
        stale.contains("revision 4 is stale")
            && stale.contains("configuration_revision 5 for local-only edits")
    );
    candidate.configuration_revision = 6;
    current.check_reload_change(&candidate).unwrap(); // An explicit advance is allowed.
    candidate.configuration_revision = 7;
    candidate.settings_digest = [2; 32];
    let skipped = current
        .check_reload_change(&candidate)
        .unwrap_err()
        .to_string();
    assert!(
        skipped.contains("differ from approved revision 5")
            && skipped.contains("revision 7 skips revision 6")
    );

    let no_advice = |state: &DeploymentApproval, target: &LocalDeployment| {
        assert!(matches!(
            state.check_reload_change(target),
            Err(DeploymentError::Mismatch | DeploymentError::Invalid)
        ));
    };
    let mut other = candidate.clone();
    other.key_set_revision = 1;
    no_advice(&current, &other);
    other = candidate.clone();
    other.configuration_revision = 0;
    no_advice(&current, &other);
    other = candidate.clone();
    other.deployment_id = Uuid::new_v4();
    no_advice(&current, &other);
    assert!(matches!(
        current.reload_target(&other, &candidate, true),
        Err(DeploymentError::Mismatch)
    ));
    other = candidate.clone();
    other.build = BuildIdentity::fixture(2);
    no_advice(&current, &other);
    let mut state = current.clone();
    state.allowed_builds.push(other.build);
    no_advice(&state, &candidate);
    state = current.clone();
    state.pending = true;
    no_advice(&state, &candidate);
    state = current;
    state.configuration_revision = i64::MAX;
    no_advice(&state, &candidate);
}

#[test]
fn exact_qualified_builds_keep_identical_settings_until_retired() {
    let old = LocalDeployment::fixture();
    let patched = LocalDeployment {
        build: BuildIdentity::fixture(2),
        ..old.clone()
    };
    let initial = DeploymentApproval::initial(&old).unwrap();
    assert!(initial.admits(&old));
    assert!(!initial.admits(&patched));
    assert!(patch(&initial, &old).target(&old).is_err());
    let pair = patch(&initial, &patched).target(&old).unwrap();
    assert!(pair.admits(&old) && pair.admits(&patched));
    assert_eq!(pair.admission_revision, 2);
    assert_eq!(pair.configuration_revision, initial.configuration_revision);
    assert_eq!(pair.key_set_revision, initial.key_set_revision);
    let mut third = patched.clone();
    third.build = BuildIdentity::fixture(3);
    assert!(!pair.admits(&third));
    assert!(patch(&pair, &third).target(&patched).is_err());
    for changed in [
        LocalDeployment {
            settings_digest: [2; 32],
            ..patched.clone()
        },
        LocalDeployment {
            configuration_revision: 2,
            ..patched.clone()
        },
        LocalDeployment {
            key_set_revision: 2,
            ..patched.clone()
        },
        LocalDeployment {
            deployment_id: Uuid::new_v4(),
            ..patched.clone()
        },
    ] {
        assert!(!pair.admits(&changed));
        assert!(patch(&initial, &changed).target(&old).is_err());
        assert!(pair.reload_target(&patched, &changed, false).is_err());
    }
    let retire = ReleaseApproval {
        expected: pair,
        candidate: patched.clone(),
        action: ReleaseAction::RetireOtherBuild,
    };
    assert!(retire.target(&old).is_err());
    let final_state = retire.target(&patched).unwrap();
    assert_eq!(final_state.admission_revision, 3);
    assert!(!final_state.admits(&old));
    assert!(final_state.admits(&patched));
    let mut changed = patched.clone();
    changed.configuration_revision += 1;
    changed.key_set_revision += 1;
    changed.settings_digest = [42; 32];
    let pending = final_state.reload_target(&patched, &changed, true).unwrap();
    assert!(pending.pending && pending.admits(&changed));
    assert!(!pending.admits(&patched));
    assert_eq!(pending.admission_revision, 3);
    assert!(patch(&pending, &third).target(&changed).is_err());
}

#[test]
fn malformed_or_ambiguous_approvals_are_rejected() {
    let local = LocalDeployment::fixture();
    let mut state = DeploymentApproval::initial(&local).unwrap();
    let mut other = local.clone();
    other.build = BuildIdentity::fixture(2);
    state.admission_revision = i64::MAX;
    assert!(patch(&state, &other).target(&local).is_err());
    state.allowed_builds.push(local.build.clone());
    assert!(!state.admits(&local));
    state.allowed_builds.clear();
    assert!(!state.admits(&local));
    assert!(BuildIdentity::new([0; 32], [1; 32], Default::default()).is_err());
    assert!(BuildIdentity::new([1; 32], [0; 32], Default::default()).is_err());
    assert!(
        BuildIdentity::new(
            [1; 32],
            [2; 32],
            [("command:/private/path".into(), [3; 32])].into()
        )
        .is_err()
    );
    assert!(
        DeploymentApproval::initial(&LocalDeployment {
            deployment_id: Uuid::nil(),
            ..local
        })
        .is_err()
    );
}

#[tokio::test]
async fn inspection_never_approves_a_staged_target_and_offline_requires_a_stopped_predecessor() {
    let server = Database::new().await;
    let db = Driver::new(server.config());
    let local = LocalDeployment::fixture();
    let id = local.deployment_id;
    let initial = DeploymentApproval::initial(&local).unwrap();
    crate::postgresql::schema::initialize(&db, &initial)
        .await
        .unwrap();
    let target = LocalDeployment {
        configuration_revision: 2,
        key_set_revision: 2,
        settings_digest: [2; 32],
        build: BuildIdentity::fixture(3),
        ..local.clone()
    };
    let tx = db.begin(Class::Control).await.unwrap();
    let term = ownership::claim(&tx, Uuid::new_v4(), "serving")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        DeploymentApproval::inspect(&db, Uuid::new_v4())
            .await
            .is_err()
    );
    assert_eq!(DeploymentApproval::inspect(&db, id).await.unwrap(), initial);
    assert!(initial.approve_offline(&db, &target).await.is_err());
    assert_eq!(DeploymentApproval::inspect(&db, id).await.unwrap(), initial);

    let tx = db.begin(Class::Control).await.unwrap();
    ownership::surrender(&tx, term).await.unwrap();
    tx.commit().await.unwrap();
    for invalid in [
        LocalDeployment {
            configuration_revision: 3,
            ..target.clone()
        },
        LocalDeployment {
            deployment_id: Uuid::new_v4(),
            ..target.clone()
        },
        LocalDeployment {
            key_set_revision: 0,
            ..target.clone()
        },
    ] {
        assert!(initial.approve_offline(&db, &invalid).await.is_err());
    }
    let approved = initial.approve_offline(&db, &target).await.unwrap();
    assert_eq!(approved.admission_revision, 2);
    assert!(approved.admits(&target));
    assert!(!approved.admits(&local));
    assert!(initial.approve_offline(&db, &target).await.is_err());
    assert_eq!(
        DeploymentApproval::inspect(&db, id).await.unwrap(),
        approved
    );
}

async fn initialize(db: &Driver, local: &LocalDeployment) -> (DeploymentApproval, TermId) {
    let state = DeploymentApproval::initial(local).unwrap();
    let tx = db.begin(Class::Offline).await.unwrap();
    tx.batch_execute("CREATE SCHEMA main").await.unwrap();
    tx.batch_execute(DDL).await.unwrap();
    tx.batch_execute(ownership::DDL).await.unwrap();
    tx.batch_execute(ownership::SEED_SQL).await.unwrap();
    bootstrap(&tx, &state).await.unwrap();
    let term = ownership::claim(&tx, Uuid::new_v4(), "node-a")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    (state, term)
}

async fn propose(
    db: &Driver,
    term: TermId,
    owner: &LocalDeployment,
    plan: &ReleaseApproval,
) -> Result<DeploymentApproval, DeploymentError> {
    let tx = db.begin(Class::Control).await?;
    match plan.apply(&tx, term, owner).await {
        Ok(target) => {
            tx.commit().await?;
            Ok(target)
        }
        Err(error) => {
            tx.rollback().await?;
            Err(error)
        }
    }
}

#[tokio::test]
async fn conflicting_approvals_compare_both_predecessors_and_the_live_term() {
    let server = Database::new().await;
    let a = Driver::new(server.config());
    let b = Driver::new(server.config());
    let existing = LocalDeployment::fixture();
    let (state, term) = initialize(&a, &existing).await;
    let candidate = |version| LocalDeployment {
        build: BuildIdentity::fixture(version),
        ..existing.clone()
    };
    let patch_a = patch(&state, &candidate(2));
    let patch_b = patch(&state, &candidate(3));
    for stale in [
        TermId {
            holder_id: Uuid::new_v4(),
            ..term
        },
        TermId {
            generation: term.generation + 1,
            ..term
        },
    ] {
        assert!(matches!(
            propose(&a, stale, &existing, &patch_a).await,
            Err(DeploymentError::Mismatch)
        ));
    }

    let (first, second) = tokio::join!(
        propose(&a, term, &existing, &patch_a),
        propose(&b, term, &existing, &patch_b),
    );
    let (winner, loser) = match (first, second) {
        (Ok(_), Err(DeploymentError::Mismatch)) => (&patch_a, &patch_b),
        (Err(DeploymentError::Mismatch), Ok(_)) => (&patch_b, &patch_a),
        result => panic!("unexpected competing approval outcome {result:?}"),
    };

    // Reread the exact expected postcondition independently of the reply.
    let fresh = Driver::new(server.config());
    let tx = fresh.begin(Class::Control).await.unwrap();
    let pair = DeploymentApproval::read(&tx).await.unwrap();
    assert_eq!(winner.target(&existing).unwrap(), pair);
    assert_ne!(loser.target(&existing).unwrap(), pair);
    assert!(winner.apply(&tx, term, &existing).await.is_err());
    let mut changed = existing.clone();
    changed.configuration_revision += 1;
    changed.settings_digest = [7; 32];
    assert!(
        pair.reload(&tx, term, &existing, &changed, false)
            .await
            .is_err()
    );
    ownership::surrender(&tx, term).await.unwrap();
    tx.commit().await.unwrap();

    let tx = b.begin(Class::Control).await.unwrap();
    let new_term = ownership::claim(&tx, Uuid::new_v4(), "node-b")
        .await
        .unwrap()
        .unwrap();
    let retire = ReleaseApproval {
        expected: pair,
        candidate: winner.candidate.clone(),
        action: ReleaseAction::RetireOtherBuild,
    };
    assert!(retire.apply(&tx, term, &winner.candidate).await.is_err());
    let retired = retire
        .apply(&tx, new_term, &winner.candidate)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(!retired.admits(&existing));

    let tx = a.begin(Class::Control).await.unwrap();
    changed.build = winner.candidate.build.clone();
    assert!(
        retired
            .reload(&tx, term, &winner.candidate, &changed, false)
            .await
            .is_err()
    );
    let pending = retired
        .reload(&tx, new_term, &winner.candidate, &changed, true)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let tx = b.begin(Class::Control).await.unwrap();
    assert_eq!(DeploymentApproval::read(&tx).await.unwrap(), pending);
    assert!(
        pending
            .reconciled(&tx, new_term, &winner.candidate)
            .await
            .is_err()
    );
    let ready = pending.reconciled(&tx, new_term, &changed).await.unwrap();
    assert!(!ready.pending && ready.admits(&changed));
    assert_eq!(ready.admission_revision, retired.admission_revision);
    assert!(pending.reconciled(&tx, new_term, &changed).await.is_err());
    tx.commit().await.unwrap();
}
