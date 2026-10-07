use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use consensus_api::SharedContentAttachment;
use tokio::sync::mpsc;
use types::{
    ActionId, ActionObjectRef, AuthorityOperationId, DeliveryIntent, Hash32, LocalWorkBody, NodeId,
    RecoverySessionId, SyncObjectSelector, TimerOperation, TimerToken, WorkClass, WorkRequestId,
    WorkSubject,
};

/// Drains an atomic-turn action lane into its bounded worker FIFO.
/// The observer runs once at dequeue, before waiting for downstream capacity.
///
/// # Panics
/// Panics if capacity is zero, like Tokio's bounded channel constructor.
pub fn lane_spool<T: Send + 'static>(
    mut source: mpsc::Receiver<T>,
    capacity: usize,
    mut observe: impl FnMut(&T) + Send + 'static,
) -> (
    mpsc::Receiver<T>,
    impl std::future::Future<Output = Result<(), &'static str>> + Send,
) {
    let (sender, receiver) = mpsc::channel(capacity);
    let drain = async move {
        while let Some(item) = source.recv().await {
            observe(&item);
            if sender.send(item).await.is_err() {
                return Err("consensus lane spool destination is closed");
            }
        }
        Ok(())
    };
    (receiver, drain)
}

/// Returns the bytes retained by one shared attachment cohort after host
/// publication: canonical payloads, the shared attachment slice, every
/// canonical `Arc` header, and the outer slice `Arc` header.
///
/// Zero attachments have no allocation and therefore require zero canonical
/// bytes. Arithmetic overflow or an inconsistent zero-attachment request
/// returns `None`.
#[must_use]
pub fn shared_attachment_byte_bound(
    canonical_bytes: usize,
    attachment_count: usize,
) -> Option<usize> {
    if attachment_count == 0 {
        return (canonical_bytes == 0).then_some(0);
    }
    let attachment_bytes =
        std::mem::size_of::<SharedContentAttachment>().checked_mul(attachment_count)?;
    let allocation_count = attachment_count.checked_add(1)?;
    let allocation_headers = std::mem::size_of::<usize>()
        .checked_mul(2)?
        .checked_mul(allocation_count)?;
    canonical_bytes
        .checked_add(attachment_bytes)?
        .checked_add(allocation_headers)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ActionTicket {
    pub action_id: ActionId,
    pub lifecycle_generation: u64,
}

#[derive(Clone, Debug)]
pub struct ActionContext {
    pub ticket: ActionTicket,
    /// Strictly increasing sequence of the engine transition that published
    /// this action. Every action emitted by one transition shares the value.
    pub turn_sequence: u64,
    pub declared_object_refs: Arc<[ActionObjectRef]>,
    pub content_attachments: Arc<[SharedContentAttachment]>,
    /// One shared lease is cloned across every action from the same engine
    /// transition. Keeping it inside the context carries the byte charge
    /// through downstream spools and workers without changing the action ABI.
    pub(crate) attachment_lease: Option<Arc<AttachmentByteLease>>,
}

impl ActionContext {
    /// Transfers the shared attachment charge out of the host action queues.
    ///
    /// Call this only after the exact shared allocation for every canonical
    /// attachment in this context is retained and its canonical bytes are
    /// charged by another bounded owner (normally the runtime content cache),
    /// or after the worker has finished using the attachments. Equal bytes in
    /// a different allocation are not sufficient. Fixed `Arc` and slice
    /// metadata remains independently bounded by the host's attachment-count,
    /// action-lane, and pending-action limits. Sibling actions share one lease,
    /// so the first successful transfer releases the cohort's charge and later
    /// calls are idempotent.
    pub fn mark_attachments_transferred(&self) {
        if let Some(lease) = &self.attachment_lease {
            lease.release_once();
        }
    }
}

#[derive(Debug)]
pub(crate) struct AttachmentByteBudget {
    limit: usize,
    available: AtomicUsize,
    pub(crate) capacity_changed: Arc<tokio::sync::Notify>,
}

impl AttachmentByteBudget {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            available: AtomicUsize::new(limit),
            capacity_changed: Arc::default(),
        }
    }

    pub(crate) fn try_reserve(
        self: &Arc<Self>,
        bytes: usize,
        progress_headroom: usize,
    ) -> Result<AttachmentByteReservation, usize> {
        self.available
            .try_update(Ordering::AcqRel, Ordering::Acquire, |available| {
                (bytes <= available.saturating_sub(progress_headroom)).then(|| available - bytes)
            })
            .map_err(|available| available.saturating_sub(progress_headroom))?;
        Ok(AttachmentByteReservation {
            budget: Arc::clone(self),
            bytes,
        })
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let previous = self.available.fetch_add(bytes, Ordering::AcqRel);
        debug_assert!(previous <= self.limit.saturating_sub(bytes));
    }
}

pub(crate) struct AttachmentByteReservation {
    budget: Arc<AttachmentByteBudget>,
    bytes: usize,
}

impl AttachmentByteReservation {
    pub(crate) fn retain(
        mut self,
        actual_bytes: usize,
    ) -> Result<Option<Arc<AttachmentByteLease>>, usize> {
        if actual_bytes > self.bytes {
            return Err(self.bytes);
        }
        let unused = self.bytes - actual_bytes;
        self.bytes = 0;
        self.budget.release(unused);
        Ok((actual_bytes > 0).then(|| {
            Arc::new(AttachmentByteLease {
                budget: Arc::clone(&self.budget),
                bytes: AtomicUsize::new(actual_bytes),
            })
        }))
    }
}

impl Drop for AttachmentByteReservation {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

#[derive(Debug)]
pub(crate) struct AttachmentByteLease {
    budget: Arc<AttachmentByteBudget>,
    bytes: AtomicUsize,
}

impl AttachmentByteLease {
    fn release_once(&self) {
        let bytes = self.bytes.swap(0, Ordering::AcqRel);
        self.budget.release(bytes);
        if bytes > 0 {
            self.budget.capacity_changed.notify_waiters();
        }
    }
}

impl Drop for AttachmentByteLease {
    fn drop(&mut self) {
        self.release_once();
    }
}

#[derive(Clone, Debug)]
pub struct SendPeerTask {
    pub context: ActionContext,
    pub recipient: NodeId,
    pub message_id: Hash32,
    pub message_core_borsh: Arc<[u8]>,
    pub payload_borsh: Arc<[u8]>,
    pub auth_kind: u8,
}

#[derive(Clone, Debug)]
pub struct LocalWorkTask {
    pub context: ActionContext,
    pub work_request_id: WorkRequestId,
    pub work: LocalWorkBody,
}

#[derive(Clone, Debug)]
pub struct SyncTask {
    pub context: ActionContext,
    pub work_request_id: WorkRequestId,
    pub recipient: NodeId,
    pub selector: SyncObjectSelector,
    pub class: WorkClass,
    pub subject: WorkSubject,
    pub authorization_digest: Hash32,
    pub recovery_session_id: Option<RecoverySessionId>,
}

#[derive(Clone, Debug)]
pub struct TimerTask {
    pub context: ActionContext,
    /// Only schedule/replace operations produce `TimerFired`.
    pub timer_token: Option<TimerToken>,
    pub operation: TimerOperation,
}

#[derive(Clone, Debug)]
pub struct DeliveryTask {
    pub context: ActionContext,
    pub authority_operation_id: AuthorityOperationId,
    pub delivery: Box<DeliveryIntent>,
}

/// Independent bounded work lanes. Each receiver has one owning executor or
/// worker pool; the engine actor never performs the work itself.
pub struct ActionLanes {
    pub send: mpsc::Receiver<SendPeerTask>,
    pub local_work: mpsc::Receiver<LocalWorkTask>,
    pub sync: mpsc::Receiver<SyncTask>,
    pub timer: mpsc::Receiver<TimerTask>,
    pub delivery: mpsc::Receiver<DeliveryTask>,
}

pub(crate) struct LaneSenders {
    pub send: mpsc::Sender<SendPeerTask>,
    pub local_work: mpsc::Sender<LocalWorkTask>,
    pub sync: mpsc::Sender<SyncTask>,
    pub timer: mpsc::Sender<TimerTask>,
    pub delivery: mpsc::Sender<DeliveryTask>,
}

#[cfg(test)]
mod tests {
    use super::{Arc, AttachmentByteBudget, Ordering, lane_spool, mpsc};

    #[tokio::test(start_paused = true)]
    async fn only_published_attachment_release_wakes_capacity_retries() {
        let budget = Arc::new(AttachmentByteBudget::new(8));
        let reservation = budget.try_reserve(4, 0).unwrap();
        let changed = budget.capacity_changed.notified();
        drop(reservation);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1), changed)
                .await
                .is_err(),
            "rolling back a failed admission must not wake its own retry"
        );
        let lease = budget
            .try_reserve(4, 0)
            .unwrap()
            .retain(4)
            .unwrap()
            .unwrap();
        let before = tokio::time::Instant::now();
        let changed = budget.capacity_changed.notified();
        drop(lease);
        changed.await;
        assert_eq!(before, tokio::time::Instant::now());
    }

    #[tokio::test]
    async fn lane_spool_distinguishes_owner_shutdown_from_lost_worker() {
        let (source, input) = mpsc::channel::<u8>(1);
        let (_output, drain) = lane_spool(input, 1, |_| {});
        drop(source);
        assert_eq!(drain.await, Ok(()));

        let (source, input) = mpsc::channel(1);
        let (output, drain) = lane_spool(input, 1, |_| {});
        drop(output);
        source.send(1).await.unwrap();
        assert_eq!(
            drain.await,
            Err("consensus lane spool destination is closed")
        );
    }

    #[test]
    fn attachment_reservation_preserves_headroom_zero_and_exact_boundaries() {
        let budget = Arc::new(AttachmentByteBudget::new(8));
        let zero = budget.try_reserve(0, usize::MAX).unwrap();
        assert_eq!(budget.available.load(Ordering::Acquire), 8);
        assert_eq!(budget.try_reserve(7, 2).err(), Some(6));
        assert_eq!(budget.try_reserve(usize::MAX, 2).err(), Some(6));

        let ingress = budget.try_reserve(6, 2).unwrap();
        assert_eq!(budget.available.load(Ordering::Acquire), 2);
        assert_eq!(budget.try_reserve(1, 2).err(), Some(0));
        let progress = budget.try_reserve(2, 0).unwrap();
        assert_eq!(budget.available.load(Ordering::Acquire), 0);
        let empty = budget.try_reserve(0, usize::MAX).unwrap();
        assert_eq!(budget.try_reserve(1, 0).err(), Some(0));

        drop(zero);
        drop(empty);
        assert_eq!(budget.available.load(Ordering::Acquire), 0);
        drop(progress);
        assert_eq!(budget.available.load(Ordering::Acquire), 2);
        drop(ingress);
        assert_eq!(budget.available.load(Ordering::Acquire), 8);
    }
}
