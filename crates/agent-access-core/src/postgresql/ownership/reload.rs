//! Configuration changes may need more than one short transaction. Commit
//! the exact target as pending first, then reconcile under a private permit.
//! Only a matching activation can finish an interrupted change.

use std::{future::Future, sync::Arc};

use super::{
    DeploymentApproval, LocalDeployment, OwnershipError, Permit, Result, Term, Transaction, check,
    prepare_transaction, schema, transact,
};
use crate::postgresql::{
    deployment::ReleaseApproval,
    driver::{Class, Driver, Outcome},
};

#[derive(Debug)]
pub enum ReloadError<E> {
    /// No new shared revision was committed. The original runtime may serve.
    Refused(OwnershipError),
    /// The change could not be proven complete. Retire and re-elect.
    Pending(OwnershipError),
    /// The new pending approval is durable. No prior snapshot can now serve.
    Reconciliation(E),
    Publication(E),
}

/// Arms a fail-closed path before sending the first COMMIT. Cancellation or
/// panic at any later await cannot republish the old snapshot.
struct Change {
    permit: Permit,
    resume: bool,
}

impl Drop for Change {
    fn drop(&mut self) {
        self.permit
            .term()
            .end_reload(self.permit.generation(), self.resume);
    }
}

impl Term {
    /// Reject a stale proposal before recording the candidate authorization
    /// in the local audit. The actual write repeats these checks after the
    /// audit, under a new guard. No guard crosses local I/O.
    pub async fn validate_reload(
        self: &Arc<Self>,
        driver: &Driver,
        target: &LocalDeployment,
    ) -> Result<()> {
        let permit = self.admit()?;
        let tx = driver.begin(Class::Control).await?;
        transact(tx, async |tx| {
            schema::check_ledger(tx).await?;
            let local = self.local();
            let approved = permit.checked_approval(tx, false).await?;
            if local.as_ref() != target {
                approved.reload_target(&local, target, true)?;
            }
            Ok(())
        })
        .await?;
        if !permit.can_dispatch() {
            return Err(OwnershipError::Closed);
        }
        Ok(())
    }

    /// Settle an interrupted approval before choosing which files to stage.
    /// This is a readback only. Normal admission, claim and reconciliation
    /// are still mandatory before a candidate can serve.
    pub async fn reload_was_approved(driver: &Driver, target: &LocalDeployment) -> Result<bool> {
        let tx = driver.begin(Class::Control).await?;
        let current = transact(tx, async |tx| {
            schema::check_ledger(tx).await?;
            Ok(DeploymentApproval::read(tx).await?)
        })
        .await?;
        Ok(current.admits(target))
    }

    /// Run only after authorized reload and restart-only checks. The host
    /// must retain this future through a definitive result independently of
    /// the client. No database guard spans reconciliation or publication.
    /// A returned permit belongs to the published generation's background
    /// work only. The request's old permission remains permanently invalid.
    pub async fn apply_reload<T, E>(
        self: &Arc<Self>,
        driver: &Driver,
        target: Arc<LocalDeployment>,
        reconcile: impl Future<Output = std::result::Result<T, E>>,
        publish: impl FnOnce(T) -> std::result::Result<(), E>,
    ) -> std::result::Result<Option<Permit>, ReloadError<E>> {
        let mut change = Change {
            permit: self
                .begin_reload(target.clone())
                .map_err(ReloadError::Refused)?,
            resume: true,
        };
        let (tx, (current, pending)) = self
            .prepare(driver, &target, &change.permit)
            .await
            .map_err(ReloadError::Refused)?;
        change.resume = false;
        match commit_approval(driver, tx, &change.permit, &current, &pending).await {
            Ok(true) => {}
            Ok(false) => {
                change.resume = true;
                return Err(ReloadError::Refused(OwnershipError::Closed));
            }
            Err(error) => return Err(ReloadError::Pending(error)),
        }
        let permit = &change.permit;
        self.target_committed(permit)
            .map_err(ReloadError::Pending)?;
        let result = permit
            .scope(reconcile)
            .await
            .map_err(ReloadError::Reconciliation)?;
        self.complete_pending(driver, permit)
            .await
            .map_err(ReloadError::Pending)?;
        if !permit.can_commit() {
            return Err(ReloadError::Pending(OwnershipError::Closed));
        }
        publish(result).map_err(ReloadError::Publication)?;
        if !self.end_reload(permit.generation(), true) {
            return Err(ReloadError::Pending(OwnershipError::Closed));
        }
        Ok(self.after_reload(permit.generation()))
    }

    async fn prepare(
        &self,
        driver: &Driver,
        target: &LocalDeployment,
        permit: &Permit,
    ) -> Result<(Transaction, (DeploymentApproval, DeploymentApproval))> {
        let tx = driver.begin(Class::Control).await?;
        prepare_transaction(tx, async |tx| {
            schema::check_ledger(tx).await?;
            let local = self.local();
            let current = permit.checked_approval(tx, false).await?;
            let pending = if local.as_ref() == target {
                // Local-only changes (for example a listener identity refresh)
                // keep the previously approved deployment revision.
                current.clone()
            } else {
                current.reload(tx, self.id(), &local, target, true).await?
            };
            Ok((current, pending))
        })
        .await
    }

    /// Applies to fresh startup too, after the host's required reconciliation.
    pub(super) async fn complete_pending(&self, driver: &Driver, permit: &Permit) -> Result<()> {
        let tx = driver.begin(Class::Control).await?;
        let (tx, change) = prepare_transaction(tx, async |tx| -> Result<_> {
            schema::check_ledger(tx).await?;
            let local = self.local();
            let current = permit.checked_approval(tx, true).await?;
            if !current.pending {
                return Ok(None);
            }
            let ready = current.reconciled(tx, self.id(), &local).await?;
            Ok(Some((current, ready)))
        })
        .await?;
        let Some((current, ready)) = change else {
            tx.commit().await?;
            return Ok(());
        };
        if !commit_approval(driver, tx, permit, &current, &ready).await? {
            return Err(OwnershipError::Closed);
        }
        Ok(())
    }

    /// A qualified patch changes only build admission. The request must
    /// carry both expected tuples. Never infer the approval from a poll.
    pub async fn apply_release(
        self: &Arc<Self>,
        driver: &Driver,
        request: &ReleaseApproval,
    ) -> Result<DeploymentApproval> {
        let permit = self.admit()?;
        let tx = driver.begin(Class::Control).await?;
        let (tx, target) = prepare_transaction(tx, async |tx| -> Result<_> {
            schema::check_ledger(tx).await?;
            permit.check(tx).await?;
            Ok(request.apply(tx, self.id(), &self.local()).await?)
        })
        .await?;
        match commit_approval(driver, tx, &permit, &request.expected, &target).await {
            Ok(true) => Ok(target),
            Ok(false) => Err(OwnershipError::Closed),
            Err(error) => {
                self.reconfirm();
                Err(error)
            }
        }
    }
}

/// A confirmed rollback leaves the original snapshot usable. Compare the
/// *entire* ordered state on ambiguity. Never resubmit the mutation.
async fn commit_approval(
    driver: &Driver,
    tx: Transaction,
    permit: &Permit,
    current: &DeploymentApproval,
    target: &DeploymentApproval,
) -> Result<bool> {
    match tx.commit_if(|| permit.can_commit()).await {
        Ok(()) => Ok(true),
        Err(error) if error.outcome() == Outcome::Unknown => {
            let tx = driver.begin(Class::Control).await?;
            let actual = transact(tx, async |tx| {
                schema::check_ledger(tx).await?;
                if let Err(error) = check(tx, permit.term().id()).await {
                    if matches!(error, OwnershipError::Replaced) {
                        // The exclusive guard orders this readback against all
                        // renewals. A later clock regression must not revive it.
                        permit.term().retire();
                    }
                    return Err(error);
                }
                Ok(DeploymentApproval::read(tx).await?)
            })
            .await?;
            if &actual == target {
                Ok(true)
            } else if &actual == current {
                Ok(false)
            } else {
                Err(OwnershipError::Ineligible)
            }
        }
        Err(_) => Ok(false),
    }
}
