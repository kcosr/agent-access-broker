//! Only portal publications participate in these queues. A deferred write
//! keeps its original client conditions and audit, with no transaction or
//! publication guard held while the observer prepares its replacement.
use super::common::ManagementContext;
use crate::state::{CatalogBasis, ReloadableState, RuntimeSnapshot};
use agent_access_core::{
    BrokerRuntime, DeferredPolicyActor, DeferredPolicyWriter, ManagedStoreError, PolicyWriteScope,
};
use std::{pin::Pin, sync::Arc};
use tokio::time::{Instant, timeout_at};

enum PortalWrite {
    Policy,
    Import,
}

/// A prepared change is consumed exactly once by the publication owner.
type CommitFuture<T> =
    Pin<Box<dyn Future<Output = Result<(BrokerRuntime, T), ManagedStoreError>> + Send>>;
pub(super) type ImportCommit<T> = Box<dyn FnOnce(BrokerRuntime) -> CommitFuture<T> + Send>;

pub(super) fn import_commit<T, F, Fut>(commit: F) -> ImportCommit<T>
where
    F: FnOnce(BrokerRuntime) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(BrokerRuntime, T), ManagedStoreError>> + Send + 'static,
{
    Box::new(move |runtime| Box::pin(commit(runtime)))
}

impl ManagementContext {
    pub(super) async fn publish_policy<T, F, Fut>(
        &self,
        state: &Arc<ReloadableState>,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = Result<T, ManagedStoreError>> + Send + 'static,
    {
        self.publish_intent(
            state,
            PortalWrite::Policy,
            move |state, snapshot, check| async move {
                state
                    .managed_policy_mutation_from_snapshot(snapshot, move |runtime| {
                        operation(runtime.with_deferred_policy_writer(check))
                    })
                    .await
                    .map(Some)
            },
        )
        .await
    }

    pub(super) async fn publish_import<T, F, Fut>(
        &self,
        state: &Arc<ReloadableState>,
        basis: CatalogBasis,
        prepare: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = Result<ImportCommit<T>, ManagedStoreError>> + Send + 'static,
    {
        if !matches!(self.policy_write_scope, Some(PolicyWriteScope::Global)) {
            return Err(ManagedStoreError::RightMissing);
        }
        // The request's detached completion owner retains its term permit
        // and the import turn throughout preparation, publication and catch-up.
        self.publish_intent(
            state,
            PortalWrite::Import,
            move |state, admitted, check| async move {
                let check = check.expect("every prepared import rechecks its writer");
                let snapshot = state.current();
                if !snapshot.same_lifecycle(&admitted)
                    || (matches!(basis, CatalogBasis::Prepared)
                        && !Arc::ptr_eq(&snapshot, &admitted))
                {
                    return Err(ManagedStoreError::VersionConflict);
                }
                let commit = Box::pin(prepare(snapshot.runtime.clone())).await?;
                #[cfg(test)]
                {
                    let waiting = state.before_import_commit.lock().unwrap().take();
                    if let Some(waiting) = waiting {
                        waiting.reached.notify_one();
                        waiting.release.acquire().await.unwrap().forget();
                    }
                }
                state
                    .publish_mutation_until(
                        snapshot.clone(),
                        basis,
                        Some(check.deadline),
                        move |runtime| async move {
                            if !runtime.shares_import_catalog(&snapshot.runtime) {
                                // Only an unversioned create may follow a newer
                                // catalog. Prepare it afresh before any transaction.
                                return Ok((runtime, None));
                            }
                            let (next, value) =
                                commit(runtime.with_deferred_policy_writer(Some(check))).await?;
                            Ok((next.with_deferred_policy_writer(None), Some(value)))
                        },
                    )
                    .await
            },
        )
        .await
    }

    async fn publish_intent<T, F, Fut>(
        &self,
        state: &Arc<ReloadableState>,
        kind: PortalWrite,
        intent: F,
    ) -> Result<T, ManagedStoreError>
    where
        F: FnOnce(Arc<ReloadableState>, Arc<RuntimeSnapshot>, Option<DeferredPolicyWriter>) -> Fut
            + Clone,
        Fut: Future<Output = Result<Option<T>, ManagedStoreError>>,
    {
        // The control body's receive deadline is unrelated to publishing
        // a completed discovery. Cover queueing, preparation and all waits
        // with one fresh budget, without ever extending it on retry.
        let (publishers, deadline, mut recheck) = match kind {
            PortalWrite::Policy => (
                &state.portal_policy_publishers,
                self.policy_publication_deadline,
                false,
            ),
            PortalWrite::Import => (
                &state.portal_import_publishers,
                Instant::now() + state.reload_timeout,
                true,
            ),
        };
        let timed_out =
            || ManagedStoreError::Unavailable("managed publication wait expired".into());
        let _turn = match publishers.try_lock() {
            Ok(turn) => turn,
            Err(_) => {
                recheck = true;
                timeout_at(deadline, publishers.lock())
                    .await
                    .map_err(|_| timed_out())?
            }
        };
        loop {
            let check = if recheck {
                if Instant::now() >= deadline {
                    return Err(timed_out());
                }
                let actor = if self.principal_role.is_some() {
                    let source = self
                        .identity
                        .source
                        .as_ref()
                        .ok_or(ManagedStoreError::BrokerTokenNotFound)?;
                    let token_id = source
                        .token_id
                        .clone()
                        .ok_or(ManagedStoreError::BrokerTokenNotFound)?;
                    if let Some(session) = &self.browser_session
                        && session.token_id() != token_id
                    {
                        return Err(ManagedStoreError::BrokerTokenClassDenied);
                    }
                    Some(DeferredPolicyActor {
                        principal: self.identity.principal.clone(),
                        token_id,
                        token_class: source
                            .token_class
                            .clone()
                            .ok_or(ManagedStoreError::BrokerTokenClassDenied)?,
                        browser_session: self.browser_session.is_some(),
                        scope: self
                            .policy_write_scope
                            .clone()
                            .ok_or(ManagedStoreError::RightMissing)?,
                    })
                } else {
                    // Classless administrators are fenced by same_lifecycle.
                    None
                };
                Some(DeferredPolicyWriter { deadline, actor })
            } else {
                None
            };
            // Never time out a publisher once it owns a possible commit.
            // The checked writer is the sole source of PublicationBehind.
            let (generation, catalog) =
                match intent.clone()(state.clone(), self.snapshot.clone(), check).await {
                    Err(ManagedStoreError::PublicationBehind {
                        generation,
                        catalog,
                    }) => (generation, catalog),
                    Ok(None) => continue, // Unversioned create superseded before the transaction.
                    Ok(Some(value)) => return Ok(value),
                    Err(error) => return Err(error),
                };
            #[cfg(test)]
            {
                let waiting = state.before_writer_catch_up.lock().unwrap().take();
                if let Some(waiting) = waiting {
                    waiting.reached.notify_one();
                    waiting.release.acquire().await.unwrap().forget();
                }
            }
            let store = self
                .snapshot
                .runtime
                .managed_store()
                .ok_or(ManagedStoreError::StaleOwner)?;
            timeout_at(deadline, store.await_policy_catch_up(generation, catalog))
                .await
                .map_err(|_| timed_out())??;
            recheck = true;
        }
    }
}
