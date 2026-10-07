//! Admission work outside the coordinator owner.

use super::{
    AdmissionFailure, AdmissionInstallResult, AdmissionJob, AdmissionReply, AdmissionReservation,
    Arc, CoordinatorCommand, CoordinatorHandle, GossipRescanPage, Lifecycle, Ordering, P2pHandle,
    Result, TxId, admission_input_charge,
};

impl CoordinatorHandle {
    pub(in crate::runtime) async fn admit_classified(
        &self,
        transactions: Vec<Vec<u8>>,
        on_admitted: impl FnOnce(&AdmissionReply) + Send + 'static,
    ) -> std::result::Result<AdmissionReply, AdmissionFailure> {
        let reservation = self.reserve_admission(&transactions)?;
        self.admit_reserved_classified(
            reservation,
            transactions.into_iter().map(Arc::from).collect(),
            on_admitted,
        )
        .await
    }

    pub(in crate::runtime) fn reserve_admission<T: AsRef<[u8]>>(
        &self,
        transactions: &[T],
    ) -> std::result::Result<AdmissionReservation, AdmissionFailure> {
        if Lifecycle::from_u8(self.lifecycle.load(Ordering::Acquire)) != Lifecycle::Awake {
            return Err(AdmissionFailure::Unavailable(
                "node lifecycle is not awake".to_owned(),
            ));
        }
        let charge = admission_input_charge(transactions, self.admission_limits)?;
        let permit = self.admission_budget.try_acquire(charge).ok_or_else(|| {
            AdmissionFailure::Overloaded("admission preparation byte budget is full".to_owned())
        })?;
        let queue_permit = self
            .admission_sender
            .clone()
            .try_reserve_owned()
            .map_err(|error| match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    AdmissionFailure::Overloaded("admission preparation queue is full".to_owned())
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => AdmissionFailure::Unavailable(
                    "admission preparation queue is closed".to_owned(),
                ),
            })?;
        Ok(AdmissionReservation {
            queue_permit,
            byte_permit: permit,
        })
    }

    pub(in crate::runtime) async fn admit_reserved_classified(
        &self,
        reservation: AdmissionReservation,
        transactions: Vec<Arc<[u8]>>,
        on_admitted: impl FnOnce(&AdmissionReply) + Send + 'static,
    ) -> std::result::Result<AdmissionReply, AdmissionFailure> {
        let (reply, response) = tokio::sync::oneshot::channel();
        reservation.queue_permit.send(AdmissionJob {
            transactions,
            reply,
            byte_permit: reservation.byte_permit,
        });
        let this = self.clone();
        tokio::spawn(async move {
            let reply = this.finish_admission(response).await?;
            // Installing a batch and notifying its consumers is one owned
            // operation, even if the HTTP/peer request stops waiting.
            on_admitted(&reply);
            Ok(reply)
        })
        .await
        .map_err(|error| AdmissionFailure::Internal(error.to_string()))?
    }

    pub(in crate::runtime) fn notify_admission(
        &self,
        reply: &AdmissionReply,
        gossip: Option<&P2pHandle>,
    ) {
        if let Some(trigger) = reply.trigger {
            // Resolve the current host's wakeup here, not when preparation
            // starts: an accepted batch may finish across a host rebuild.
            self.transaction_wakeup
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .request(trigger);
        }
        if let Some(gossip) = gossip
            && let Err(error) = gossip.gossip(&reply.gossip_items)
        {
            tracing::error!(target: "dataplane::runtime", %error, "locally accepted transaction gossip enqueue failed");
        }
    }

    pub(in crate::runtime::coordinator) async fn finish_admission(
        &self,
        mut response: tokio::sync::oneshot::Receiver<
            Result<AdmissionInstallResult, AdmissionFailure>,
        >,
    ) -> Result<AdmissionReply, AdmissionFailure> {
        let mut rechecks = 0;
        loop {
            let result = response.await.map_err(|_| {
                AdmissionFailure::Unavailable(
                    "data-plane coordinator dropped its response".to_owned(),
                )
            })??;
            match result {
                AdmissionInstallResult::Complete(reply) => return Ok(reply),
                AdmissionInstallResult::Recheck {
                    prepared,
                    mut finalized,
                    cursor,
                    state,
                    tx_ids,
                    byte_permit,
                } => {
                    if rechecks == 2 {
                        return Err(AdmissionFailure::Unavailable(
                            "finalized state kept advancing during admission; retry the batch"
                                .to_owned(),
                        ));
                    }
                    rechecks += 1;
                    finalized.extend(
                        self.ledger
                            .load_existing_transaction_ids(tx_ids)
                            .await
                            .map_err(|error| AdmissionFailure::from_ledger(&error))?,
                    );
                    let (prepared, consumed) = tokio::task::spawn_blocking(move || {
                        let mut senders = prepared
                            .iter()
                            .map(|item| item.sender())
                            .collect::<Vec<_>>();
                        senders.sort_unstable();
                        senders.dedup();
                        let accounts = state
                            .try_accounts(&senders)
                            .map_err(|error| AdmissionFailure::Internal(error.to_string()))?;
                        let consumed = prepared
                            .iter()
                            .filter_map(|item| {
                                let index = senders
                                    .binary_search(&item.sender())
                                    .expect("captured sender");
                                (item.transaction().unsigned.nonce < accounts[index].next_nonce)
                                    .then_some(item.tx_id())
                            })
                            .collect();
                        Ok::<_, AdmissionFailure>((prepared, consumed))
                    })
                    .await
                    .map_err(|error| AdmissionFailure::Internal(error.to_string()))??;
                    let check = super::super::AdmissionStateCheck { cursor, consumed };
                    let (reply, next_response) = tokio::sync::oneshot::channel();
                    self.admission_install_sender
                        .send(CoordinatorCommand::InstallAdmission {
                            prepared,
                            finalized,
                            checked_cursor: Some(check),
                            reply,
                            byte_permit,
                        })
                        .await
                        .map_err(|_| {
                            AdmissionFailure::Unavailable(
                                "data-plane coordinator is closed".to_owned(),
                            )
                        })?;
                    response = next_response;
                }
            }
        }
    }

    pub(in crate::runtime) async fn gossip_rescan(
        &self,
        peer: types::NodeId,
        first_transaction_id: TxId,
        max_items: usize,
        max_bytes: usize,
    ) -> Result<Option<GossipRescanPage>> {
        self.call_async(false, |reply| CoordinatorCommand::GossipRescan {
            peer,
            first_transaction_id,
            max_items,
            max_bytes,
            reply,
        })
        .await
    }
}
