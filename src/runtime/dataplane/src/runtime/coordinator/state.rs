//! Owner-thread state transitions and prepared-result installation.

#[cfg(feature = "benchmark")]
use super::Instant;
use super::{
    ActionObjectKind, ActionObjectRef, Address32, AdmissionFailure, AdmissionInstallResult,
    AdmissionReply, AdmissionResult, AdmissionStatus, Arc, AtomicU8, AvailableObject, BTreeSet,
    BlockId, BlockSyncResolvePlan, BlockValidationCapture, BlockValidationResult, BlockValue,
    BytePermit, ContentInsertError, CoordinatorState, DecisionValue, DeliveryResult, ExecutedBlock,
    FinalizationAuthorization, FinalizationPlan, FinalizationUpdate, FinalizedCursor,
    FinalizedDeliveryCursor, GenerationAdvance, GossipRescanPage, Hash32, Head, Lifecycle, Nonce,
    Ordering, ParentStamp, ParentState, PeerBlockPlan, PreparedFinalization, PreparedPeerBlocks,
    ProposalFollowup, ProposalPlan, ProposalResult, Result, RuntimeSnapshot,
    SPECULATIVE_CACHE_FULL, SharedContentAttachment, SyncObjectSelector, SyncResolvePlan, TxId,
    VerifiedTransaction, block_value, delivered_slots, finalized_anchor, regular_block_ref,
};
use super::{ParentReplayCapture, ParentReplayPlan, RetainedBlock};
use types::Validate;

impl CoordinatorState {
    pub(super) fn ensure_generation(&self, lifecycle_generation: u64) -> Result<(), String> {
        if lifecycle_generation == self.lifecycle_generation {
            Ok(())
        } else {
            Err("stale lifecycle generation".to_owned())
        }
    }

    pub(super) fn next_pending(&self) -> Option<TxId> {
        self.pool
            .iter_prepared()
            .next()
            .map(|transaction| transaction.tx_id())
    }

    pub(super) fn pending_transaction(&self, tx_id: TxId) -> bool {
        self.pool.get_prepared(&tx_id).is_some()
    }

    pub(super) fn gossip_rescan(
        &self,
        peer: types::NodeId,
        first_transaction_id: TxId,
        max_items: usize,
        max_bytes: usize,
        lifecycle: &AtomicU8,
    ) -> Option<GossipRescanPage> {
        if Lifecycle::from_u8(lifecycle.load(Ordering::Acquire)) != Lifecycle::Awake
            || max_items == 0
            || max_bytes == 0
        {
            return None;
        }
        let mut items = Vec::with_capacity(max_items.min(self.pool.len()));
        let mut bytes = 0_usize;
        let mut next = None;
        for prepared in self
            .pool
            .iter_gossip_from(first_transaction_id)
            .filter(|item| item.needs_delivery(peer))
        {
            if items.len() == max_items {
                next = Some(prepared.tx_id());
                break;
            }
            let Some(next_bytes) = bytes.checked_add(prepared.canonical_len()) else {
                next = Some(prepared.tx_id());
                break;
            };
            if next_bytes > max_bytes {
                next = Some(prepared.tx_id());
                break;
            }
            bytes = next_bytes;
            items.push(prepared.clone());
        }
        Some(GossipRescanPage { items, next })
    }

    pub(super) fn install_admission(
        &mut self,
        prepared: Vec<Arc<VerifiedTransaction>>,
        finalized: BTreeSet<TxId>,
        checked_cursor: Option<super::AdmissionStateCheck>,
        byte_permit: BytePermit,
        lifecycle: &AtomicU8,
    ) -> std::result::Result<AdmissionInstallResult, AdmissionFailure> {
        if Lifecycle::from_u8(lifecycle.load(Ordering::Acquire)) != Lifecycle::Awake {
            return Err(AdmissionFailure::Unavailable(
                "node lifecycle is not awake".to_owned(),
            ));
        }
        // Only the immutable version crosses the actor boundary; account reads
        // and ledger deduplication run in the admission worker, then recheck CAS.
        let Some(check) = checked_cursor.filter(|check| check.cursor == self.cursor) else {
            let tx_ids = prepared.iter().map(|item| item.tx_id()).collect();
            return Ok(AdmissionInstallResult::Recheck {
                prepared,
                finalized,
                cursor: self.cursor,
                state: self.finalized_parent.state.clone(),
                tx_ids,
                byte_permit,
            });
        };
        let consumed = check.consumed;
        let expired = prepared
            .iter()
            .filter_map(|prepared| {
                (prepared.transaction().unsigned.valid_until_height <= self.finalized_parent.height)
                    .then_some(prepared.tx_id())
            })
            .collect::<BTreeSet<_>>();
        let lifetime_too_long = prepared
            .iter()
            .filter_map(|prepared| {
                prepared
                    .transaction()
                    .unsigned
                    .valid_until_height
                    .checked_sub(self.finalized_parent.height)
                    .is_some_and(|remaining| remaining > prepared.config().max_tx_lifetime_blocks)
                    .then_some(prepared.tx_id())
            })
            .collect::<BTreeSet<_>>();

        // Authoritative reads and deterministic verification have completed.
        // Retiring obsolete residents is safe even if capacity rejects the new
        // batch; no newly accepted transaction can exist without a reply,
        // resident capability, gossip notification and level-triggered wakeup.
        self.retire_expired_candidates();
        let retired = finalized
            .iter()
            .chain(&consumed)
            .chain(&expired)
            .chain(&lifetime_too_long)
            .copied()
            .collect::<Vec<_>>();
        self.pool.remove_ids(&retired);
        let admission = self
            .pool
            .admit_prepared(
                prepared
                    .iter()
                    .filter(|item| {
                        !finalized.contains(&item.tx_id())
                            && !consumed.contains(&item.tx_id())
                            && !expired.contains(&item.tx_id())
                            && !lifetime_too_long.contains(&item.tx_id())
                    })
                    .cloned()
                    .collect(),
            )
            .map_err(|error| AdmissionFailure::from_pool(&error))?;
        let accepted_ids = admission
            .items
            .iter()
            .filter_map(|item| (item.status == AdmissionStatus::Accepted).then_some(item.tx_id))
            .collect::<Vec<_>>();
        let resident_ids = admission
            .items
            .iter()
            .map(|item| item.tx_id)
            .collect::<BTreeSet<_>>();
        for tx_id in resident_ids {
            let resident = self
                .pool
                .get_prepared(&tx_id)
                .expect("successful admission keeps every candidate resident");
            if let Err(error) = self.consensus_verifier.promote_verified(resident) {
                self.pool.remove_ids(&accepted_ids);
                return Err(AdmissionFailure::Internal(format!(
                    "accepted transaction could not enter the consensus verification cache: {error}"
                )));
            }
        }
        let mut admitted_items = admission.items.into_iter();
        let mut results = Vec::with_capacity(prepared.len());
        let mut gossip_items = Vec::new();
        for prepared in prepared {
            let tx_id = prepared.tx_id();
            if finalized.contains(&tx_id) {
                results.push(AdmissionResult::Duplicate(tx_id));
                continue;
            }
            if consumed.contains(&tx_id) {
                results.push(AdmissionResult::Rejected {
                    tx_id,
                    code: "SPEND_KEY_FINALIZED",
                    message: "the sender nonce was already consumed by finalized state",
                });
                continue;
            }
            if expired.contains(&tx_id) {
                results.push(AdmissionResult::Rejected {
                    tx_id,
                    code: "TRANSACTION_EXPIRED",
                    message: "the transaction lifetime ended at the finalized height",
                });
                continue;
            }
            if lifetime_too_long.contains(&tx_id) {
                results.push(AdmissionResult::Rejected {
                    tx_id,
                    code: "TRANSACTION_LIFETIME_TOO_LONG",
                    message: "the transaction lifetime exceeds the consensus horizon",
                });
                continue;
            }
            let item = admitted_items
                .next()
                .expect("each admission candidate has one atomic outcome");
            debug_assert_eq!(item.tx_id, tx_id);
            match item.status {
                AdmissionStatus::Accepted => {
                    let prepared = self
                        .pool
                        .gossip_item(&item.tx_id)
                        .cloned()
                        .expect("accepted transaction remains resident");
                    gossip_items.push(prepared);
                    results.push(AdmissionResult::Admitted(item.tx_id));
                }
                AdmissionStatus::Duplicate => {
                    let prepared = self
                        .pool
                        .gossip_item(&item.tx_id)
                        .cloned()
                        .expect("pending duplicate remains resident");
                    gossip_items.push(prepared);
                    results.push(AdmissionResult::Duplicate(item.tx_id));
                }
            }
        }
        debug_assert!(admitted_items.next().is_none());
        if !accepted_ids.is_empty() {
            self.accepted_admission_epoch = self.accepted_admission_epoch.saturating_add(1);
        }
        // TransactionAvailable is an idempotent wakeup, not ownership of one
        // particular admission edge. Return the current head after every
        // successful admission so a duplicate or a later request can repair a
        // wakeup lost to a lifecycle-generation or host boundary.
        let trigger = self.next_pending();
        Ok(AdmissionInstallResult::Complete(AdmissionReply {
            results,
            trigger,
            gossip_items,
        }))
    }

    pub(super) fn retire_consumed_senders(
        &mut self,
        senders: impl IntoIterator<Item = (Address32, Nonce)>,
    ) {
        self.pool.retire_consumed_senders(senders);
    }

    pub(super) fn retire_expired_candidates(&mut self) {
        self.pool.retire_expired(self.finalized_parent.height);
    }

    pub(super) fn capture_proposal(
        &mut self,
        lifecycle_generation: u64,
        parent_block_id: BlockId,
        target_height: u64,
        max_tx_count: u32,
        max_block_bytes: u32,
    ) -> Option<ProposalPlan> {
        let parent = self.parent(parent_block_id)?;
        if parent.height.checked_add(1) != Some(target_height) {
            return None;
        }
        #[cfg(feature = "benchmark")]
        let started_at = Instant::now();
        tracing::debug!(target: "dataplane::runtime",
            node = self.node_id.0,
            target_height,
            parent_block_id = ?parent_block_id,
            "proposal construction started"
        );
        let parent_stamp = ParentStamp::from_parent(&parent);
        let captured_pool_len = self.pool.len();
        let followup = ProposalFollowup {
            lifecycle_generation,
            finalized_cursor: self.cursor,
            admission_epoch: self.accepted_admission_epoch,
            more_resident_after_ready: false,
        };
        Some(ProposalPlan {
            _parent_execution: self.speculative.get(&parent.block_id).cloned(),
            node_id: self.node_id,
            lifecycle_generation,
            parent_stamp,
            parent,
            target_height,
            max_tx_count,
            max_block_bytes,
            allow_empty: self.allow_empty_proposals,
            execution: self.execution,
            candidates: self.pool.proposal_candidates(),
            candidate_index: self.pool.proposal_index(),
            followup,
            captured_pool_len,
            #[cfg(feature = "benchmark")]
            pending_transactions: u64::try_from(self.pool.len()).unwrap_or(u64::MAX),
            #[cfg(feature = "benchmark")]
            started_at,
        })
    }

    pub(super) fn install_proposal(
        &mut self,
        plan: &ProposalPlan,
        executed: Arc<ExecutedBlock>,
    ) -> Result<ProposalResult, String> {
        if self.lifecycle_generation != plan.lifecycle_generation {
            return Ok(ProposalResult::Unavailable(plan.followup));
        }
        let Some(current_parent) = self.parent(plan.parent_stamp.block_id) else {
            return Ok(ProposalResult::Unavailable(plan.followup));
        };
        if !plan.parent_stamp.matches(&current_parent) {
            return Ok(ProposalResult::Unavailable(plan.followup));
        }
        if ParentStamp::from_parent(&plan.parent) != plan.parent_stamp
            || executed.block().header.parent_block_id != plan.parent_stamp.block_id
            || executed.block().header.height != plan.target_height
            || executed.post_state().root() != executed.block().header.state_root
        {
            return Err("proposal execution differs from its captured parent".to_owned());
        }
        if !self.speculative.contains_key(&executed.block_id())
            && self.speculative.len() >= self.max_speculative_blocks
        {
            return Err(SPECULATIVE_CACHE_FULL.to_owned());
        }
        let block_value = block_value(&executed);
        let block_ref = regular_block_ref(executed.block_id());
        let transaction_count = executed.transactions().len();
        #[cfg(feature = "benchmark")]
        let transaction_count_u32 = executed.block().header.tx_count;
        self.install_executed(executed)?;
        #[cfg(feature = "benchmark")]
        self.performance_metrics.stage_local_proposal(
            block_value.block_id,
            plan.target_height,
            transaction_count_u32,
            Some(plan.pending_transactions),
            Some(plan.started_at),
        );
        tracing::info!(target: "dataplane::runtime",
            node = plan.node_id.0,
            block_id = ?block_value.block_id,
            transactions = transaction_count,
            "proposal construction completed"
        );
        let mut followup = plan.followup;
        followup.more_resident_after_ready =
            transaction_count > 0 && plan.captured_pool_len > transaction_count;
        Ok(ProposalResult::Ready {
            execution: Arc::clone(&self.speculative[&block_value.block_id]),
            block_value,
            block_ref,
            followup,
        })
    }

    pub(super) fn reclaim_speculative(
        &mut self,
        lifecycle_generation: u64,
        mut roots: BTreeSet<BlockId>,
        required: usize,
    ) -> Result<usize, String> {
        self.ensure_generation(lifecycle_generation)?;
        roots.extend(self.content.pinned_refs().filter_map(|object| {
            (object.object_kind == ActionObjectKind::RegularBlock)
                .then_some(BlockId(object.object_id.0))
        }));
        Ok(crate::reclaim_executed_branches(
            &mut self.speculative,
            &mut self.retained_blocks,
            roots,
            self.max_speculative_blocks.saturating_sub(required),
        ))
    }

    pub(super) fn proposal_followup(&mut self, followup: ProposalFollowup) -> Option<TxId> {
        if self.lifecycle_generation != followup.lifecycle_generation {
            return None;
        }
        // One snapshot covers all resident senders. Retry only after actual
        // admission/finalization progress or a successful build with more work.
        if self.accepted_admission_epoch != followup.admission_epoch
            || self.cursor != followup.finalized_cursor
            || followup.more_resident_after_ready
        {
            return self.next_pending();
        }
        None
    }

    pub(super) fn parent(&self, block_id: BlockId) -> Option<ParentState> {
        if block_id == self.finalized_parent.block_id {
            return Some(self.finalized_parent.clone());
        }
        if block_id == self.genesis_parent.block_id {
            return Some(self.genesis_parent.clone());
        }
        self.speculative.get(&block_id).map(|executed| ParentState {
            block_id,
            height: executed.block().header.height,
            state: executed.post_state().clone(),
        })
    }

    pub(super) fn capture_parent_replay(
        &self,
        lifecycle_generation: u64,
        block_id: BlockId,
    ) -> Result<ParentReplayCapture, String> {
        if lifecycle_generation != self.lifecycle_generation {
            return Ok(ParentReplayCapture::Unavailable);
        }
        if self.parent(block_id).is_some() {
            return Ok(ParentReplayCapture::Ready(
                self.speculative.get(&block_id).cloned(),
            ));
        }
        let mut current = block_id;
        let mut blocks = Vec::new();
        loop {
            if let Some(parent) = self.parent(current) {
                blocks.reverse();
                return Ok(ParentReplayCapture::Replay(ParentReplayPlan {
                    lifecycle_generation,
                    cursor: self.cursor,
                    _parent_execution: self.speculative.get(&current).cloned(),
                    parent,
                    blocks,
                }));
            }
            let Some(block) = self.retained_blocks.get(&current) else {
                return Ok(ParentReplayCapture::Unavailable);
            };
            if let Some(child) = blocks.last()
                && block.value.height.checked_add(1) != Some(child.value.height)
            {
                return Err("retained block ancestry has inconsistent heights".to_owned());
            }
            current = block.value.parent_block_id;
            blocks.push(block.clone());
        }
    }

    pub(super) fn install_parent_replay(
        &mut self,
        lifecycle_generation: u64,
        cursor: FinalizedCursor,
        executed: Arc<ExecutedBlock>,
    ) -> Result<bool, String> {
        if lifecycle_generation != self.lifecycle_generation
            || cursor != self.cursor
            || !self.retained_blocks.contains_key(&executed.block_id())
        {
            return Ok(false);
        }
        if !self.speculative.contains_key(&executed.block_id())
            && self.speculative.len() >= self.max_speculative_blocks
        {
            return Err(SPECULATIVE_CACHE_FULL.to_owned());
        }
        self.install_executed(executed)?;
        Ok(true)
    }

    pub(super) fn capture_block_validation(
        &self,
        lifecycle_generation: u64,
        value: &BlockValue,
    ) -> BlockValidationCapture {
        let complete = BlockValidationCapture::Complete;
        if lifecycle_generation != self.lifecycle_generation {
            return complete(BlockValidationResult::Retired);
        }
        if let Some(executed) = self.speculative.get(&value.block_id) {
            return complete(if block_value(executed) == *value {
                BlockValidationResult::Valid {
                    block_value: value.clone(),
                    execution: Some(Arc::clone(executed)),
                }
            } else {
                BlockValidationResult::Invalid
            });
        }
        let Some(parent) = self.parent(value.parent_block_id) else {
            return complete(BlockValidationResult::Unavailable);
        };
        if parent.height.checked_add(1) != Some(value.height) {
            return complete(BlockValidationResult::Invalid);
        }
        BlockValidationCapture::Execute {
            parent_execution: self.speculative.get(&parent.block_id).cloned(),
            parent,
            canonical_bytes: self
                .retained_blocks
                .get(&value.block_id)
                .and_then(|block| block.canonical_bytes.clone())
                .or_else(|| self.content.get_shared(&regular_block_ref(value.block_id))),
        }
    }

    pub(super) fn cache_peer_block_content(
        &mut self,
        prepared: Vec<execution::PreparedBlock>,
    ) -> Result<(), String> {
        let mut attachments = Vec::with_capacity(prepared.len());
        for block in prepared {
            let canonical_bytes = block.canonical_block_bytes();
            if let Some(existing) = self.speculative.get(&block.block_id())
                && existing.canonical_block_bytes() != canonical_bytes.as_ref()
            {
                return Err("one block ID resolved to a different peer block".to_owned());
            }
            let object_ref = regular_block_ref(block.block_id());
            attachments.push(SharedContentAttachment {
                object_kind: object_ref.object_kind,
                object_id: object_ref.object_id,
                canonical_bytes,
            });
        }
        match self.content.acquire(&attachments, &[]) {
            Ok(refs) => self.content.release(&refs),
            // Pages may outlive this optional cache. A later exact validation
            // refetches its one hash-bound block if this page was evicted.
            Err(ContentInsertError::Capacity) => {}
            Err(error) => return Err(error.to_string()),
        }
        Ok(())
    }

    // Proposal and peer-batch installation check capacity before mutating this owner.
    pub(super) fn install_executed(&mut self, executed: Arc<ExecutedBlock>) -> Result<(), String> {
        if let Some(existing) = self.retained_blocks.get(&executed.block_id()) {
            if !existing.matches_execution(&executed) {
                return Err("one block ID resolved to different execution".to_owned());
            }
        } else {
            self.retained_blocks
                .insert(executed.block_id(), RetainedBlock::from_executed(&executed));
        }
        self.speculative
            .entry(executed.block_id())
            .or_insert(executed);
        Ok(())
    }

    pub(super) fn acquire_content(
        &mut self,
        attachments: &[SharedContentAttachment],
        declared_refs: &[ActionObjectRef],
    ) -> Result<super::ContentAcquisition, String> {
        if attachments.iter().any(|attachment| {
            matches!(
                attachment.object_kind,
                ActionObjectKind::ExecutionSnapshot | ActionObjectKind::ExecutionSnapshotPage
            )
        }) || declared_refs.iter().any(|object| {
            matches!(
                object.object_kind,
                ActionObjectKind::ExecutionSnapshot | ActionObjectKind::ExecutionSnapshotPage
            )
        }) {
            return Err("execution snapshots are unsupported".to_owned());
        }
        match self.content.acquire(attachments, declared_refs) {
            Ok(leased_refs) => Ok(super::ContentAcquisition::Acquired(leased_refs)),
            Err(ContentInsertError::Capacity) => Ok(super::ContentAcquisition::Backpressured),
            Err(error) => Err(error.to_string()),
        }
    }

    pub(super) fn release_content(
        &mut self,
        lifecycle_generation: u64,
        leased_refs: &[ActionObjectRef],
    ) {
        if self.ensure_generation(lifecycle_generation).is_ok() {
            self.content.release(leased_refs);
        }
    }

    pub(super) fn release_acquired_content(&mut self, leased_refs: &[ActionObjectRef]) {
        self.content.release(leased_refs);
    }

    pub(super) fn cached_block_content(
        &self,
        lifecycle_generation: u64,
        block_id: BlockId,
    ) -> Result<Option<Arc<[u8]>>, String> {
        self.ensure_generation(lifecycle_generation)?;
        Ok(self
            .retained_blocks
            .get(&block_id)
            .and_then(|block| block.canonical_bytes.clone())
            .or_else(|| self.content.get_shared(&regular_block_ref(block_id))))
    }

    pub(super) fn cache_block_content(
        &mut self,
        lifecycle_generation: u64,
        prepared: &execution::PreparedBlock,
    ) -> Result<bool, String> {
        self.ensure_generation(lifecycle_generation)?;
        Ok(self
            .content
            .insert_shared_unpinned(
                regular_block_ref(prepared.block_id()),
                prepared.canonical_block_bytes(),
            )
            .is_ok())
    }

    pub(super) fn capture_sync_plan(
        &self,
        selector: SyncObjectSelector,
    ) -> Result<SyncResolvePlan, String> {
        match selector {
            selector @ (SyncObjectSelector::Block { .. }
            | SyncObjectSelector::BlockAncestry { .. }) => self
                .capture_block_sync_plan(selector)
                .map(SyncResolvePlan::Blocks),
            SyncObjectSelector::ExecutionSnapshot { .. } => {
                Err("execution snapshots are unsupported".to_owned())
            }
            SyncObjectSelector::ProtocolObject { object_id, .. } => Ok(SyncResolvePlan::Immediate(
                self.cached_object(ActionObjectKind::ProtocolObject, object_id),
            )),
            SyncObjectSelector::ContentObject {
                content_object_kind,
                object_id,
            } => {
                let kind = match content_object_kind {
                    3 => ActionObjectKind::DecisionEvidence,
                    4 => ActionObjectKind::FinalityEvidence,
                    7 => ActionObjectKind::DeliveryBatchCore,
                    8 => ActionObjectKind::DeliveryBatchEvidence,
                    _ => return Err("unsupported content object kind".to_owned()),
                };
                Ok(SyncResolvePlan::Immediate(
                    self.cached_object(kind, object_id),
                ))
            }
        }
    }

    pub(super) fn capture_block_sync_plan(
        &self,
        selector: SyncObjectSelector,
    ) -> Result<BlockSyncResolvePlan, String> {
        let (head_block_id, stop_block_id_exclusive, max_blocks) = match &selector {
            SyncObjectSelector::Block { block_id } => (*block_id, None, 1_usize),
            SyncObjectSelector::BlockAncestry {
                head_block_id,
                stop_block_id_exclusive,
                max_blocks,
            } => (
                *head_block_id,
                *stop_block_id_exclusive,
                usize::try_from(*max_blocks).map_err(|error| error.to_string())?,
            ),
            _ => return Err("block sync capture has a non-block selector".to_owned()),
        };
        let mut cursor = head_block_id;
        let mut captured_head_first = Vec::new();
        while captured_head_first.len() < max_blocks && Some(cursor) != stop_block_id_exclusive {
            let Some(block) = self.retained_blocks.get(&cursor) else {
                break;
            };
            if block.canonical_bytes.is_none() {
                break;
            }
            captured_head_first.push(block.clone());
            cursor = block.value.parent_block_id;
        }
        let durable_max_blocks = max_blocks.saturating_sub(captured_head_first.len());
        let durable_head =
            (durable_max_blocks > 0 && Some(cursor) != stop_block_id_exclusive).then_some(cursor);
        Ok(BlockSyncResolvePlan {
            selector,
            captured_head_first,
            durable_head,
            durable_max_blocks,
        })
    }

    pub(super) fn import_peer_object(
        &mut self,
        selector: &SyncObjectSelector,
        objects: Vec<AvailableObject>,
    ) -> Result<Vec<AvailableObject>, String> {
        if objects.is_empty() {
            return Err("peer sync returned no objects".to_owned());
        }
        if matches!(
            selector,
            SyncObjectSelector::Block { .. }
                | SyncObjectSelector::BlockAncestry { .. }
                | SyncObjectSelector::ExecutionSnapshot { .. }
        ) {
            return Err("block and snapshot peer sync must use staged preparation".to_owned());
        }
        if objects.len() != 1 {
            return Err("non-block peer sync returned multiple objects".to_owned());
        }
        let object = &objects[0];
        object
            .object_ref
            .validate()
            .map_err(|error| error.to_string())?;
        self.content
            .insert_unpinned(object.object_ref.clone(), object.canonical_bytes.clone())
            .map_err(|error| error.to_string())?;
        Ok(objects)
    }

    pub(super) fn capture_peer_blocks(
        &self,
        lifecycle_generation: u64,
        prepared: PreparedPeerBlocks,
    ) -> Result<PeerBlockPlan, String> {
        let PreparedPeerBlocks {
            selector,
            objects,
            decoded_head_first,
            byte_permit,
        } = prepared;
        let mut decoded_parent_first = decoded_head_first.into_iter().rev().collect::<Vec<_>>();
        let oldest = decoded_parent_first
            .first()
            .ok_or_else(|| "peer sync returned no block objects".to_owned())?;
        for (block_id, block) in &decoded_parent_first {
            if let Some(existing) = self.speculative.get(block_id)
                && existing.block() != block
            {
                return Err("one block ID resolved to a different peer block".to_owned());
            }
        }
        let reusable_prefix = decoded_parent_first
            .iter()
            .take_while(|(block_id, _)| self.speculative.contains_key(block_id))
            .count();
        let base_parent = if reusable_prefix == 0 {
            self.parent(oldest.1.header.parent_block_id)
                .ok_or_else(|| "peer block parent state is unavailable".to_owned())?
        } else {
            let existing = self
                .speculative
                .get(&decoded_parent_first[reusable_prefix - 1].0)
                .expect("reusable peer prefix remains present during capture");
            ParentState {
                block_id: existing.block_id(),
                height: existing.block().header.height,
                state: existing.post_state().clone(),
            }
        };
        let decoded_parent_first = decoded_parent_first.split_off(reusable_prefix);
        let pending_block_ids = decoded_parent_first
            .iter()
            .map(|(block_id, _)| *block_id)
            .collect();
        Ok(PeerBlockPlan {
            _parent_execution: self.speculative.get(&base_parent.block_id).cloned(),
            lifecycle_generation,
            base_stamp: ParentStamp::from_parent(&base_parent),
            base_parent,
            selector,
            objects,
            pending_block_ids,
            decoded_parent_first,
            _byte_permit: byte_permit,
        })
    }

    pub(super) fn install_peer_blocks(
        &mut self,
        plan: &PeerBlockPlan,
        staged_parent_first: Vec<Arc<ExecutedBlock>>,
    ) -> Result<Option<Arc<ExecutedBlock>>, String> {
        if plan.lifecycle_generation != self.lifecycle_generation {
            return Ok(None);
        }
        let Some(current_base) = self.parent(plan.base_stamp.block_id) else {
            return Ok(None);
        };
        if !plan.base_stamp.matches(&current_base)
            || ParentStamp::from_parent(&plan.base_parent) != plan.base_stamp
        {
            return Ok(None);
        }
        if staged_parent_first.len() != plan.pending_block_ids.len() {
            return Err("peer block execution count changed before installation".to_owned());
        }
        let expected_head = match &plan.selector {
            SyncObjectSelector::Block { block_id } => *block_id,
            SyncObjectSelector::BlockAncestry { head_block_id, .. } => *head_block_id,
            _ => return Err("peer block installation has a non-block selector".to_owned()),
        };
        let installed_head = staged_parent_first
            .last()
            .map_or(plan.base_stamp.block_id, |block| block.block_id());
        if installed_head != expected_head {
            return Err("peer block execution head differs from its selector".to_owned());
        }
        let mut expected_parent = plan.base_stamp.block_id;
        let mut expected_height = plan.base_stamp.height;
        for (executed, expected_block_id) in staged_parent_first.iter().zip(&plan.pending_block_ids)
        {
            expected_height = expected_height
                .checked_add(1)
                .ok_or_else(|| "peer block height overflow".to_owned())?;
            if executed.block_id() != *expected_block_id
                || executed.block().header.parent_block_id != expected_parent
                || executed.block().header.height != expected_height
                || executed.post_state().root() != executed.block().header.state_root
            {
                return Err("peer block execution chain changed before installation".to_owned());
            }
            expected_parent = executed.block_id();
        }
        let new_speculative = staged_parent_first
            .iter()
            .filter(|executed| !self.speculative.contains_key(&executed.block_id()))
            .count();
        if self
            .speculative
            .len()
            .checked_add(new_speculative)
            .is_none_or(|count| count > self.max_speculative_blocks)
        {
            return Err(SPECULATIVE_CACHE_FULL.to_owned());
        }
        for executed in &staged_parent_first {
            if let Some(existing) = self.retained_blocks.get(&executed.block_id())
                && !existing.matches_execution(executed)
            {
                return Err("one block ID resolved to different execution".to_owned());
            }
        }
        for executed in staged_parent_first {
            self.install_executed(executed)?;
        }
        Ok(self.speculative.get(&expected_head).cloned())
    }

    pub(super) fn cached_object(
        &self,
        object_kind: ActionObjectKind,
        object_id: Hash32,
    ) -> Vec<AvailableObject> {
        let object_ref = ActionObjectRef {
            object_kind,
            object_id,
        };
        self.content
            .get(&object_ref)
            .map(|canonical_bytes| {
                vec![AvailableObject {
                    object_ref,
                    canonical_bytes,
                }]
            })
            .unwrap_or_default()
    }

    pub(super) fn capture_finalization(
        &mut self,
        lifecycle_generation: u64,
        prepared: PreparedFinalization,
    ) -> Result<FinalizationPlan, String> {
        if self.finalization_authorization.is_some() {
            return Err("another durable commit is already in progress".to_owned());
        }
        let PreparedFinalization {
            authority_operation_id,
            delivery_batch_id,
            core,
            certificates,
            protocol_objects,
        } = prepared;
        if certificates.len() != core.deliveries.len() {
            return Err("finalization certificate count changed during preparation".to_owned());
        }
        let expected = self.cursor;
        let mut expected_parent = expected.head;
        let mut blocks = Vec::new();
        for (delivery, certificate) in core.deliveries.iter().zip(certificates) {
            match (&delivery.delivered_value, certificate) {
                (DecisionValue::Noop(_), None) => {}
                (DecisionValue::Block(value), Some(certificate)) => {
                    if value.parent_block_id != expected_parent.block_id
                        || expected_parent.height.checked_add(1) != Some(value.height)
                    {
                        return Err("delivery does not continue the finalized head".to_owned());
                    }
                    let block = self
                        .retained_blocks
                        .get(&value.block_id)
                        .cloned()
                        .ok_or_else(|| "decided block has no retained body".to_owned())?;
                    if block.value != *value {
                        return Err(
                            "decided block projection does not match retained body".to_owned()
                        );
                    }
                    expected_parent = Head {
                        height: block.value.height,
                        block_id: block.value.block_id,
                        state_root: block.state_root,
                    };
                    blocks.push(super::FinalizationBlock {
                        block,
                        execution: self.speculative.get(&value.block_id).cloned(),
                        certificate: Some(certificate),
                    });
                }
                _ => {
                    return Err(
                        "finalization certificate kind differs from its delivery".to_owned()
                    );
                }
            }
        }
        let delivered_slots = delivered_slots(&core, expected, expected_parent)?;
        let id = self.next_finalization_authorization;
        self.next_finalization_authorization = id
            .checked_add(1)
            .ok_or_else(|| "finalization authorization overflow".to_owned())?;
        let authorization = FinalizationAuthorization {
            id,
            lifecycle_generation,
            expected,
            target_head: expected_parent,
            target_last_contiguous_slot: expected
                .last_contiguous_slot
                .checked_add(delivered_slots.get())
                .ok_or_else(|| "finalized slot overflow".to_owned())?,
            delivery_batch_id,
        };
        self.finalization_authorization = Some(authorization);
        Ok(FinalizationPlan {
            authorization,
            authority_operation_id,
            expected,
            delivered_slots,
            finalized_parent: self.finalized_parent.clone(),
            blocks,
            protocol_objects,
        })
    }

    pub(super) fn complete_finalization(
        &mut self,
        update: FinalizationUpdate,
        cursor: FinalizedCursor,
    ) -> Result<DeliveryResult, String> {
        if self.finalization_authorization != Some(update.authorization) {
            return Err("finalization authorization is no longer active".to_owned());
        }
        self.finalization_authorization = None;
        let expected_revision = update
            .authorization
            .expected
            .ledger_revision
            .checked_add(1)
            .ok_or_else(|| "finalization ledger revision overflow".to_owned())?;
        if update.authorization.lifecycle_generation != self.lifecycle_generation
            || update.authorization.expected != self.cursor
            || update.authorization.delivery_batch_id != update.delivery_batch_id
            || cursor.head != update.authorization.target_head
            || cursor.last_contiguous_slot != update.authorization.target_last_contiguous_slot
            || cursor.ledger_revision != expected_revision
        {
            return Err("committed finalization differs from its authorization".to_owned());
        }
        self.pool.remove_ids(&update.finalized_ids);
        if let Some(next_finalized_parent) = update.next_finalized_parent {
            self.finalized_parent = next_finalized_parent;
        }
        self.retire_expired_candidates();
        self.retire_consumed_senders(update.consumed_senders);
        self.cursor = cursor;
        let mut committed = cursor.head.block_id;
        while let Some(block) = self.retained_blocks.get_mut(&committed) {
            if block.canonical_bytes.take().is_none() {
                break;
            }
            committed = block.value.parent_block_id;
        }
        // Confirmation does not remove public fork-choice history. Engines can
        // still request proposals and validation relative to an old parent.
        // Keep ancestry metadata for ledger replay; executions remain a bounded cache.
        self.speculative.retain(|_, block| {
            block.block().header.height > cursor.head.height || Arc::strong_count(block) > 1
        });
        #[cfg(not(feature = "performance"))]
        tracing::info!(target: "ledger_console",
            "Node {} finalized ledger (height={})",
            self.node_id.0,
            self.finalized_parent.height
        );
        let anchor = finalized_anchor(self.genesis_hash, cursor.head);
        let delivery_cursor = self
            .report_finalized_cursor
            .then(|| FinalizedDeliveryCursor {
                last_contiguous_slot: cursor.last_contiguous_slot,
                anchor: anchor.clone(),
            });
        Ok(DeliveryResult {
            delivery_batch_id: update.delivery_batch_id,
            authority_operation_id: update.authority_operation_id,
            cursor,
            anchor,
            delivery_cursor,
        })
    }

    pub(super) fn cancel_finalization(&mut self, authorization: FinalizationAuthorization) {
        if self.finalization_authorization == Some(authorization) {
            self.finalization_authorization = None;
        }
    }

    pub(super) fn runtime_snapshot(&self, lifecycle: Lifecycle) -> RuntimeSnapshot {
        RuntimeSnapshot {
            lifecycle,
            lifecycle_generation: self.lifecycle_generation,
            cursor: self.cursor,
            snapshot_accounts: self.finalized_parent.state.account_count(),
        }
    }

    pub(super) fn advance_generation(&mut self) -> Result<GenerationAdvance, String> {
        if self.finalization_authorization.is_some() {
            return Ok(GenerationAdvance::DurableCommitPending);
        }
        let generation = self
            .lifecycle_generation
            .checked_add(1)
            .ok_or_else(|| "lifecycle generation overflow".to_owned())?;
        // Every worker from the retiring generation is stopped or stale. Drop
        // its leases before the rebuilt host begins; otherwise cancellation
        // during sleep could permanently pin cache entries with no live owner.
        self.content.retire_all_leases();
        self.lifecycle_generation = generation;
        Ok(GenerationAdvance::Advanced(generation))
    }
}
