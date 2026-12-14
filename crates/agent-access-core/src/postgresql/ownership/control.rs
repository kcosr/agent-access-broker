//! Ordered election and renewal. There is one serial caller per process.
//! Neither standby polls nor observers can create a local capability.

use std::sync::Arc;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    Confirmation, DeploymentApproval, LocalDeployment, OwnershipError, Result, RouteObserver, Term,
    TermId, approval, offer::Offer, schema, sql,
};
use crate::postgresql::driver::{Class, Driver, Outcome};

pub(super) struct Control {
    pub driver: Driver,
    pub process_id: Uuid,
    pub node_id: String,
    pub route: Option<Arc<RouteObserver>>,
    pub stop: CancellationToken,
}

impl Control {
    /// Never repeat a possibly committed claim. Resolve it by reacquiring
    /// the exclusive guard and renewing exactly the proposed identity.
    pub async fn elect(
        &self,
        local: &LocalDeployment,
        pending: &mut Option<TermId>,
    ) -> Result<Option<Confirmation>> {
        if let Some(id) = *pending {
            return self.resolve(local, id, pending).await.map(Some);
        }
        let poll = self.driver.begin(Class::ControlRead).await?;
        schema::check_ledger(&poll).await?;
        let approved = approval(&poll, local, true).await?;
        let observed = sql::observe(&poll, self.process_id).await?;
        poll.commit().await?;
        if !observed.available {
            tracing::info!(
                event = "broker_ownership_waiting", node = %self.node_id,
                owner = ?observed.node, generation = observed.generation,
                claim_age_ms = observed.age_ms, revision = approved.configuration_revision,
                "waiting for managed ownership"
            );
            if let Some(route) = &self.route
                && let Err(error) = route
                    .offer(&self.driver, self.process_id, &observed, &approved)
                    .await
            {
                tracing::warn!(event = "broker_route_offer_failed", %error);
            }
            return Ok(None);
        }

        let id = observed.proposed(self.process_id)?;
        let started = Instant::now();
        let tx = self.driver.begin(Class::Control).await?;
        schema::admit(&tx).await?;
        approval(&tx, local, true).await?;
        if self.stop.is_cancelled() {
            tx.rollback().await?;
            return Ok(None);
        }
        let Some(remaining) = sql::acquire(&tx, id, &self.node_id, &observed).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        let proposed = Confirmation {
            id,
            started,
            remaining,
        };
        match tx.commit().await {
            Ok(()) if proposed.deadline() > Instant::now() => Ok(Some(proposed)),
            Ok(()) => self.resolve(local, id, pending).await.map(Some),
            Err(error) if error.outcome() == Outcome::Unknown => {
                tracing::warn!(
                    event = "broker_ownership_claim_uncertain",
                    generation = id.generation
                );
                self.resolve(local, id, pending).await.map(Some)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn resolve(
        &self,
        local: &LocalDeployment,
        id: TermId,
        pending: &mut Option<TermId>,
    ) -> Result<Confirmation> {
        *pending = Some(id);
        let result = self.readback(local, id).await;
        if !matches!(
            result,
            Err(OwnershipError::Driver(_) | OwnershipError::Closed)
        ) {
            *pending = None;
        }
        result
    }

    async fn readback(&self, local: &LocalDeployment, id: TermId) -> Result<Confirmation> {
        let started = Instant::now();
        let tx = self.driver.begin(Class::Control).await?;
        sql::lock_slot(&tx).await?;
        schema::admit(&tx).await?;
        approval(&tx, local, true).await?;
        let remaining = sql::extend_locked(&tx, id).await?;
        tx.commit().await?;
        let confirmation = Confirmation {
            id,
            started,
            remaining,
        };
        if confirmation.deadline() <= Instant::now() {
            return Err(OwnershipError::Closed);
        }
        Ok(confirmation)
    }

    /// After a missed renewal, repeat complete schema admission and wait
    /// for a still-live lease. No other authority decision shares this lane.
    pub async fn renew(&self, term: &Term, reconnect: bool, allow_pending: bool) -> Result<()> {
        let admission = term.admission_generation();
        if !reconnect
            && matches!(
                term.phase(),
                super::gate::Phase::Suspended | super::gate::Phase::Reconfirming
            )
        {
            return Err(OwnershipError::Closed);
        }
        let started = Instant::now();
        let tx = self.driver.begin(Class::Renewal).await?;
        sql::lock_slot(&tx).await?;
        if reconnect {
            schema::admit(&tx).await?;
        } else {
            schema::check_ledger(&tx).await?;
        }
        let approved = DeploymentApproval::read(&tx).await?;
        if !term.eligible(&approved, allow_pending) {
            return Err(OwnershipError::Ineligible);
        }
        let id = term.id();
        let remaining = sql::extend_locked(&tx, id).await?;
        tx.commit().await?;
        term.confirmed_renewal(
            admission,
            Confirmation {
                id,
                started,
                remaining,
            },
        )
    }

    /// Release only after retirement. Lost replies are safe to leave for
    /// expiry. A later election cannot claim a live lease, even our own.
    pub async fn release(&self, term: &Term, offer: Option<Offer>) -> Result<()> {
        let tx = self.driver.begin(Class::Control).await?;
        schema::check_ledger(&tx).await?;
        let approved = approval(&tx, &term.local(), true).await?;
        let offer = offer.filter(|offer| {
            !self.stop.is_cancelled()
                && !approved.pending
                && offer.admission_revision == approved.admission_revision
        });
        sql::release(&tx, term.id(), offer.as_ref()).await?;
        tx.commit().await?;
        Ok(())
    }
}
