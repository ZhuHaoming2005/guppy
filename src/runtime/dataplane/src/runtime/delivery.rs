//! Contiguous finalized delivery.

use super::{
    ActionCompletion, Arc, CompletionDisposition, CoordinatorHandle, DeliveryTask, HostError,
    HostHandle, Result, TransactionWakeup,
};

pub(super) async fn delivery_loop(
    mut receiver: tokio::sync::mpsc::Receiver<DeliveryTask>,
    host: HostHandle,
    coordinator: CoordinatorHandle,
    durable_commit_gate: Arc<tokio::sync::Mutex<()>>,
    transaction_wakeup: TransactionWakeup,
) -> Result<()> {
    // Keep the next proof ready while the single committer writes the current
    // prefix. Queued contexts retain their original host attachment leases.
    let (prepared_sender, prepared_receiver) = tokio::sync::mpsc::channel(1);
    let preparing = coordinator.clone();
    let preparation = async move {
        while let Some(task) = receiver.recv().await {
            let prepared = preparing
                .prepare_delivery(task.authority_operation_id, *task.delivery)
                .await;
            let failed = prepared.is_err();
            // Report preparation failures in delivery order, after the preceding
            // commit and host completion have finished.
            if prepared_sender
                .send((task.context, prepared))
                .await
                .is_err()
            {
                break;
            }
            if failed {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    };
    let commit = commit_deliveries(
        prepared_receiver,
        &host,
        &coordinator,
        durable_commit_gate,
        transaction_wakeup,
    );
    tokio::try_join!(preparation, commit)?;
    Ok(())
}

async fn commit_deliveries(
    mut receiver: tokio::sync::mpsc::Receiver<(
        runtime_host::ActionContext,
        Result<super::coordinator::PreparedFinalization>,
    )>,
    host: &HostHandle,
    coordinator: &CoordinatorHandle,
    durable_commit_gate: Arc<tokio::sync::Mutex<()>>,
    transaction_wakeup: TransactionWakeup,
) -> Result<()> {
    'tasks: while let Some((context, prepared)) = receiver.recv().await {
        let prepared = prepared?;
        let leased_refs = coordinator
            .acquire_content(
                context.ticket.lifecycle_generation,
                Arc::clone(&context.content_attachments),
                Arc::clone(&context.declared_object_refs),
            )
            .await?;
        context.mark_attachments_transferred();
        // Validate evidence and encode the certificate before claiming the
        // serialized ledger owner. A delivery claim orders public writes but
        // does not freeze unrelated consensus turns while storage commits.
        let durable_commit_guard = loop {
            let guard = Arc::clone(&durable_commit_gate).lock_owned().await;
            let capacity_changed = host.capacity_changed();
            match host.claim_durable_action(context.ticket).await {
                Ok(CompletionDisposition::Applied) => break guard,
                Ok(CompletionDisposition::StaleGeneration | CompletionDisposition::Retired) => {
                    drop(guard);
                    coordinator
                        .release_content(context.ticket.lifecycle_generation, leased_refs)
                        .await?;
                    continue 'tasks;
                }
                Err(HostError::Backpressured {
                    lane: "durable-commit",
                    ..
                }) => {
                    // An earlier durable action may be queued on the other
                    // worker. Release the mutex before retrying so that worker
                    // can acquire it and make progress.
                    drop(guard);
                    tokio::task::yield_now().await;
                    capacity_changed.await;
                }
                Err(error) => return Err(error.into()),
            }
        };
        let finalized = coordinator
            .finalize_prepared(context.ticket.lifecycle_generation, prepared)
            .await?;
        let completion_disposition = host
            .complete_with_backpressure(ActionCompletion::DeliveryFinalized {
                ticket: context.ticket,
                authority_operation_id: finalized.authority_operation_id,
                delivery_batch_id: finalized.delivery_batch_id,
                ledger_revision: finalized.cursor.ledger_revision,
                anchor: finalized.anchor,
                delivery_cursor: finalized.delivery_cursor,
            })
            .await?;
        drop(durable_commit_guard);
        coordinator
            .release_content(context.ticket.lifecycle_generation, leased_refs)
            .await?;
        if completion_disposition == CompletionDisposition::Applied {
            request_fresh_transaction_wakeup(coordinator, &transaction_wakeup).await?;
        }
    }
    Ok(())
}

pub(super) async fn request_fresh_transaction_wakeup(
    coordinator: &CoordinatorHandle,
    transaction_wakeup: &TransactionWakeup,
) -> Result<()> {
    if let Some(tx_id) = coordinator.next_pending().await? {
        transaction_wakeup.request(tx_id);
    }
    Ok(())
}
