//! Contiguous finalized delivery.

use super::{
    ActionCompletion, Arc, CompletionDisposition, CoordinatorHandle, DeliveryTask,
    HOST_BACKPRESSURE_RETRY_DELAY, HostError, HostHandle, Result, TransactionWakeup,
};

pub(super) async fn delivery_loop(
    mut receiver: tokio::sync::mpsc::Receiver<DeliveryTask>,
    host: HostHandle,
    coordinator: CoordinatorHandle,
    durable_commit_gate: Arc<tokio::sync::Mutex<()>>,
    transaction_wakeup: TransactionWakeup,
) -> Result<()> {
    'tasks: while let Some(task) = receiver.recv().await {
        let leased_refs = coordinator
            .acquire_content(
                task.context.ticket.lifecycle_generation,
                Arc::clone(&task.context.content_attachments),
                Arc::clone(&task.context.declared_object_refs),
            )
            .await?;
        task.context.mark_attachments_transferred();
        // Validate evidence and encode the certificate before claiming the
        // serialized ledger owner. A delivery claim orders public writes but
        // does not freeze unrelated consensus turns while storage commits.
        let prepared = coordinator
            .prepare_delivery(task.authority_operation_id, *task.delivery)
            .await?;
        let durable_commit_guard = loop {
            let guard = Arc::clone(&durable_commit_gate).lock_owned().await;
            match host.claim_durable_action(task.context.ticket).await {
                Ok(CompletionDisposition::Applied) => break guard,
                Ok(CompletionDisposition::StaleGeneration | CompletionDisposition::Retired) => {
                    drop(guard);
                    coordinator
                        .release_content(task.context.ticket.lifecycle_generation, leased_refs)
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
                    tokio::time::sleep(HOST_BACKPRESSURE_RETRY_DELAY).await;
                }
                Err(error) => return Err(error.into()),
            }
        };
        let finalized = coordinator
            .finalize_prepared(task.context.ticket.lifecycle_generation, prepared)
            .await?;
        let completion_disposition = host
            .complete_with_backpressure(ActionCompletion::DeliveryFinalized {
                ticket: task.context.ticket,
                authority_operation_id: finalized.authority_operation_id,
                delivery_batch_id: finalized.delivery_batch_id,
                ledger_revision: finalized.cursor.ledger_revision,
                anchor: finalized.anchor,
                delivery_cursor: finalized.delivery_cursor,
            })
            .await?;
        drop(durable_commit_guard);
        coordinator
            .release_content(task.context.ticket.lifecycle_generation, leased_refs)
            .await?;
        if completion_disposition == CompletionDisposition::Applied {
            request_fresh_transaction_wakeup(&coordinator, &transaction_wakeup).await?;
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
