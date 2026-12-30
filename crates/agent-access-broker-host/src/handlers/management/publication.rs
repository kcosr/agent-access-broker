//! Only portal publications participate in these queues. A deferred write
//! keeps its original client conditions and audit, with no transaction or
//! publication guard held while the observer prepares its replacement.
use super::common::ManagementContext;
use crate::state::{CatalogBasis, ReloadableState, RuntimeSnapshot};
use agent_access_core::{
    BrokerRuntime, DeferredPolicyActor, DeferredPolicyWriter, ManagedStoreError,
};
use std::sync::Arc;
use tokio::time::{Instant, timeout_at};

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
            &state.portal_policy_publishers,
            move |state, snapshot, check| async move {
                state
                    .managed_policy_mutation_from_snapshot(snapshot, move |runtime| {
                        operation(runtime.with_deferred_policy_writer(check))
                    })
                    .await
            },
        )
        .await
    }

    pub(super) async fn publish_import<T, F, Fut>(
        &self,
        state: &Arc<ReloadableState>,
        basis: CatalogBasis,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = Result<(BrokerRuntime, T), ManagedStoreError>> + Send + 'static,
    {
        self.publish_intent(
            state,
            &state.portal_import_publishers,
            move |state, snapshot, check| async move {
                state
                    .publish_mutation(snapshot, basis, move |runtime| async move {
                        let (next, value) =
                            operation(runtime.with_deferred_policy_writer(check)).await?;
                        Ok((next.with_deferred_policy_writer(None), value))
                    })
                    .await
            },
        )
        .await
    }

    async fn publish_intent<T, F, Fut>(
        &self,
        state: &Arc<ReloadableState>,
        publishers: &tokio::sync::Mutex<()>,
        intent: F,
    ) -> Result<T, ManagedStoreError>
    where
        F: FnOnce(Arc<ReloadableState>, Arc<RuntimeSnapshot>, Option<DeferredPolicyWriter>) -> Fut
            + Clone,
        Fut: Future<Output = Result<T, ManagedStoreError>>,
    {
        let deadline = self.publication_deadline;
        let timed_out =
            || ManagedStoreError::Unavailable("managed publication wait expired".into());
        let mut waited = false;
        let _turn = match publishers.try_lock() {
            Ok(turn) => turn,
            Err(_) => {
                waited = true;
                timeout_at(deadline, publishers.lock())
                    .await
                    .map_err(|_| timed_out())?
            }
        };
        loop {
            let check = if waited {
                if Instant::now() >= deadline {
                    return Err(timed_out());
                }
                let actor = if self.principal_role.is_some() {
                    let source = self
                        .identity
                        .source
                        .as_ref()
                        .ok_or(ManagedStoreError::BrokerTokenNotFound)?;
                    Some(DeferredPolicyActor {
                        principal: self.identity.principal.clone(),
                        token_id: source
                            .token_id
                            .clone()
                            .ok_or(ManagedStoreError::BrokerTokenNotFound)?,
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
                    result => return result,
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
            waited = true;
        }
    }
}
