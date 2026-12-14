//! Ordered election and renewal. There is one serial caller per process.
//! Neither standby polls nor observers can create a local capability.

use std::{sync::Arc, time::Duration};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    Confirmation, DeploymentApproval, LocalDeployment, OwnershipError, Result, RouteObserver, Term,
    TermId, approval, offer::Offer, prepare_transaction, schema, sql, transact,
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
    async fn observe(&self, local: &LocalDeployment) -> Result<(DeploymentApproval, sql::Slot)> {
        let tx = self.driver.begin(Class::ControlRead).await?;
        transact(tx, async |tx| {
            schema::check_ledger(tx).await?;
            let approved = approval(tx, local, true).await?;
            let observed = sql::observe(tx, self.process_id).await?;
            Ok((approved, observed))
        })
        .await
    }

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
        let (approved, observed) = self.observe(local).await?;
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
        let (tx, acquired) = prepare_transaction(tx, async |tx| {
            schema::admit(tx).await?;
            approval(tx, local, true).await?;
            if self.stop.is_cancelled() {
                return Ok(None);
            }
            sql::acquire(tx, id, &self.node_id, &observed).await
        })
        .await?;
        let Some(remaining) = acquired else {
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
        let (_, observed) = self.observe(local).await?;
        // A predecessor can still be visible while a COMMIT is in flight.
        // An equal or later generation held by somebody else conclusively
        // excludes us, including a free row left by a later surrender.
        if observed.generation >= id.generation && observed.owner() != Some(id) {
            return Err(OwnershipError::Replaced);
        }
        let started = Instant::now();
        let tx = self.driver.begin(Class::Control).await?;
        let remaining = transact(tx, async |tx| {
            sql::lock_slot(tx).await?;
            schema::admit(tx).await?;
            approval(tx, local, true).await?;
            sql::extend_locked(tx, id).await
        })
        .await?;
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
        let retry_until = term
            .cutoff()
            .checked_sub(Duration::from_secs(3))
            .unwrap_or_else(Instant::now);
        let mut interrupted = false;
        loop {
            let result = self
                .renew_once(
                    term,
                    reconnect || interrupted,
                    allow_pending,
                    (!reconnect).then_some(retry_until),
                )
                .await;
            if reconnect || Instant::now() >= retry_until {
                return result;
            }
            if !busy(&result) {
                // Allow one fresh check after a broken connection, even
                // if the first renewal's COMMIT reply was lost. The next
                // attempt waits for that transaction on the same row,
                // rechecks schema and approval, and can only extend our
                // exact, still-live term. No local deadline changes until
                // a positive acknowledgement. Never retry a claim here.
                if interrupted
                    || !matches!(&result, Err(OwnershipError::Driver(error))
                        if error.transient_connection_failure())
                {
                    return result;
                }
                interrupted = true;
            }
            // A confirmed lock timeout may repeat while a bounded
            // exclusive writer finishes. Leave room to close admission.
            let delay = Duration::from_millis(60 + rand::random::<u64>() % 90);
            if Instant::now() + delay >= retry_until {
                return result;
            }
            tokio::time::sleep(delay).await;
        }
    }

    async fn renew_once(
        &self,
        term: &Term,
        verify_catalog: bool,
        allow_pending: bool,
        retry_until: Option<Instant>,
    ) -> Result<()> {
        use super::gate::Phase;

        let admission = term.admission_generation();
        if matches!(
            term.phase(),
            Phase::Discarding | Phase::UnconfirmedDrain | Phase::Retired
        ) || (retry_until.is_some()
            && matches!(term.phase(), Phase::Suspended | Phase::Reconfirming))
        {
            return Err(OwnershipError::Closed);
        }
        let started = Instant::now();
        let tx = if let Some(until) = retry_until {
            self.driver.begin_until(Class::Renewal, until).await?
        } else {
            self.driver.begin(Class::Renewal).await?
        };
        let (id, remaining) = transact(tx, async |tx| {
            sql::lock_slot(tx).await?;
            if verify_catalog {
                schema::admit(tx).await?;
            } else {
                schema::check_ledger(tx).await?;
            }
            let approved = DeploymentApproval::read(tx).await?;
            if !term.eligible(&approved, allow_pending) {
                return Err(OwnershipError::Ineligible);
            }
            let id = term.id();
            let remaining = sql::extend_locked(tx, id).await?;
            if matches!(
                term.phase(),
                Phase::Discarding | Phase::UnconfirmedDrain | Phase::Retired
            ) {
                return Err(OwnershipError::Closed);
            }
            Ok((id, remaining))
        })
        .await?;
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
        transact(tx, async |tx| {
            schema::check_ledger(tx).await?;
            let approved = approval(tx, &term.local(), true).await?;
            let offer = offer.filter(|offer| {
                !self.stop.is_cancelled()
                    && !approved.pending
                    && offer.admission_revision == approved.admission_revision
            });
            sql::release(tx, term.id(), offer.as_ref()).await
        })
        .await
    }
}

pub(super) fn busy<T>(outcome: &Result<T>) -> bool {
    matches!(outcome, Err(OwnershipError::Driver(error))
        if error.outcome() == Outcome::NotApplied
        && error.code().is_some_and(|code| code.code() == "55P03"))
}
