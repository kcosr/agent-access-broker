//! A portal import owns its preparation and commit even if its HTTP waiter
//! disappears. Preparation is serialized only with other imports. File reload
//! and policy edits are free to finish until the final transaction.
use super::{Arc, BrokerRuntime, ManagedStoreError, ReloadableState, RuntimeSnapshot};
use tokio::time::{Instant, timeout_at};

pub(crate) enum CatalogBasis {
    /// A create has no client-supplied service version or catalog revision.
    Current,
    /// All other writes refer to the exact admitted catalog.
    Prepared,
}

impl ReloadableState {
    pub(crate) async fn prepare_imported_service_mutation<T, P, C>(
        self: &Arc<Self>,
        admitted: Arc<RuntimeSnapshot>,
        basis: CatalogBasis,
        deadline: Instant,
        prepare: P,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        P: FnOnce(BrokerRuntime) -> Result<C, ManagedStoreError> + Send + 'static,
        C: FnOnce(BrokerRuntime) -> Result<(BrokerRuntime, T), ManagedStoreError> + Send + 'static,
    {
        let state = self.clone();
        tokio::spawn(async move {
            let expired =
                || ManagedStoreError::Unavailable("import publication wait expired".into());
            let _turn = timeout_at(deadline, state.portal_import_publishers.lock())
                .await
                .map_err(|_| expired())?;
            if Instant::now() >= deadline {
                return Err(expired());
            }
            let snapshot = state.current();
            let compatible = match basis {
                CatalogBasis::Current => snapshot.same_lifecycle(&admitted),
                CatalogBasis::Prepared => Arc::ptr_eq(&snapshot, &admitted),
            };
            if !compatible {
                return Err(ManagedStoreError::VersionConflict);
            }
            // Keep the turn until the blocking task exits, even if the deadline
            // passes while it runs. Abandoning it would admit unbounded builds.
            let commit = snapshot.spawn_store_write(prepare).await.map_err(|_| {
                ManagedStoreError::Unavailable("import preparation failed".into())
            })??;
            #[cfg(test)]
            {
                let waiting = state.before_import_commit.lock().unwrap().take();
                if let Some(waiting) = waiting {
                    waiting.reached.notify_one();
                    waiting.release.acquire().await.unwrap().forget();
                }
            }
            let _guard = timeout_at(deadline, state.policy_mutation_lock.lock())
                .await
                .map_err(|_| expired())?;
            if Instant::now() >= deadline {
                return Err(expired());
            }
            if !Arc::ptr_eq(&state.current(), &snapshot) {
                return Err(ManagedStoreError::VersionConflict);
            }
            // Ordinary grants replace the policy behind this same pointer.
            // Commit reads the current policy and rechecks it in the store.
            // Never time out a task after handing it a possible commit.
            let (runtime, result) = snapshot.spawn_store_write(commit).await.map_err(|_| {
                ManagedStoreError::Unavailable("import mutation owner failed".into())
            })??;
            if !snapshot.runtime.shares_import_catalog(&runtime) {
                let next = state.publish_managed_catalog(&snapshot, runtime);
                next.runtime.warn_aggregate_mcp_names();
            }
            Ok(result)
        })
        .await
        .map_err(|_| ManagedStoreError::Unavailable("import publication owner failed".into()))?
    }

    /// Tests which inject an already prepared transaction use the same
    /// cancellation, locking and publication path as the HTTP handlers.
    #[cfg(test)]
    pub(crate) async fn imported_service_mutation<T, F>(
        self: &Arc<Self>,
        snapshot: Arc<RuntimeSnapshot>,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Result<(BrokerRuntime, T), ManagedStoreError> + Send + 'static,
    {
        self.prepare_imported_service_mutation(
            snapshot,
            CatalogBasis::Prepared,
            Instant::now() + self.reload_timeout,
            move |_| Ok(operation),
        )
        .await
    }
}
