//! Test ownership uses the production claim, gate, renewal and shutdown
//! paths. No fake capability or bypass of deployment admission is needed.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::{sync::watch, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use super::{Lifecycle, LocalDeployment, OwnershipError, Result, Supervisor, Term};
use crate::postgresql::driver::Driver;

pub struct TestOwner {
    term: Arc<Term>,
    stop: CancellationToken,
    task: Option<JoinHandle<Result<()>>>,
}

impl TestOwner {
    pub async fn start(driver: Driver, local: LocalDeployment) -> Result<Self> {
        let stop = CancellationToken::new();
        let supervisor = Supervisor::new(
            driver,
            "test-broker".into(),
            stop.clone(),
            Duration::from_secs(10),
        )?;
        let (published, mut rx) = watch::channel(None);
        let host = Host {
            local: Arc::new(local),
            published,
        };
        let guard = stop.clone().drop_guard();
        let task = tokio::spawn(async move { supervisor.run(&host).await });
        let term = tokio::time::timeout(Duration::from_secs(15), async {
            rx.changed().await.map_err(|_| OwnershipError::Closed)?;
            let term = rx
                .borrow_and_update()
                .clone()
                .ok_or(OwnershipError::Closed)?;
            while !term.serving() {
                tokio::task::yield_now().await;
            }
            Ok::<_, OwnershipError>(term)
        })
        .await
        .map_err(|_| OwnershipError::Closed)??;
        guard.disarm();
        Ok(Self {
            term,
            stop,
            task: Some(task),
        })
    }

    pub fn term(&self) -> Arc<Term> {
        self.term.clone()
    }

    pub async fn shutdown(mut self) -> Result<()> {
        self.stop.cancel();
        self.task
            .take()
            .unwrap()
            .await
            .map_err(|_| OwnershipError::IncompleteDrain)?
    }
}

impl Drop for TestOwner {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

struct Host {
    local: Arc<LocalDeployment>,
    published: watch::Sender<Option<Arc<Term>>>,
}

#[async_trait]
impl Lifecycle for Host {
    async fn preflight(&self) -> Result<Arc<LocalDeployment>> {
        Ok(self.local.clone())
    }

    async fn activate(&self, _term: Arc<Term>) -> Result<()> {
        Ok(())
    }

    async fn recover(&self, _term: Arc<Term>) -> Result<()> {
        Ok(())
    }

    fn publish(&self, term: &Arc<Term>) -> Result<()> {
        self.published.send_replace(Some(term.clone()));
        Ok(())
    }

    async fn retire(&self, _term: Arc<Term>) -> Result<()> {
        self.published.send_replace(None);
        Ok(())
    }
}
