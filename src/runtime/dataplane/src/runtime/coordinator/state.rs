//! Owner-thread state transitions and prepared-result installation.

#[cfg(feature = "performance")]
use super::Instant;
use super::{
    ActionObjectKind, ActionObjectRef, Address32, AdmissionFailure, AdmissionInstallResult,
    AdmissionReply, AdmissionResult, AdmissionStatus, Arc, AtomicU8, AvailableObject, BTreeSet,
    BatchLimits, BlockId, BlockSyncResolvePlan, BlockValidationCapture, BlockValidationResult,
    BlockValue, BytePermit, ContentInsertError, CoordinatorState, DecisionValue, DeliveryResult,
    ExecutedBlock, ExecutionSnapshotResolvePlan, FinalizationAuthorization, FinalizationPlan,
    FinalizationUpdate, FinalizedCursor, FinalizedDeliveryCursor, GenerationAdvance,
    GossipRescanPage, Hash32, Head, HistoricalLedgerRange, Lifecycle, Nonce, Ordering, ParentStamp,
    ParentState, PeerBlockPlan, PendingProtocolWrite, PreparedFinalization, PreparedPeerBlocks,
    ProposalFollowup, ProposalPlan, ProposalResult, ProposalSweep, ProposalSweepKey,
    ProtocolStateMutation, ProtocolWriteAuthorization, ProtocolWritePlan, RestartReferences,
    Result, RuntimeSnapshot, SPECULATIVE_CACHE_FULL, SharedContentAttachment, SnapshotCodec,
    SnapshotExportPlan, SnapshotExportResult, SnapshotInstallAuthorization, SnapshotInstallPlan,
    SnapshotInstallStamp, StateSnapshot, SyncObjectSelector, SyncResolvePlan, TxId,
    VerifiedTransaction, WorkSubject, block_value, delivered_slots, finalized_anchor,
    regular_block_ref,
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
        if self.snapshot_install_authorization.is_some() {
            return Err(AdmissionFailure::Unavailable(
                "checkpoint installation is in progress".to_owned(),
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

        // Authoritative reads and deterministic verification have completed.
        // Retiring obsolete residents is safe even if capacity rejects the new
        // batch; no newly accepted transaction can exist without a reply,
        // resident capability, gossip notification and level-triggered wakeup.
        self.retire_expired_candidates();
        let retired = finalized
            .iter()
            .chain(&consumed)
            .chain(&expired)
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

    pub(super) fn retire_consumed_candidates(&mut self) -> Result<(), String> {
        let senders = self
            .pool
            .iter_prepared()
            .map(|prepared| prepared.sender())
            .collect::<BTreeSet<_>>();
        let senders = senders
            .into_iter()
            .map(|sender| {
                self.finalized_parent
                    .state
                    .try_account(sender)
                    .map(|account| (sender, account.next_nonce))
                    .map_err(|error| error.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.retire_consumed_senders(senders);
        Ok(())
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
    ) -> Result<Option<ProposalPlan>, String> {
        let Some(parent) = self.parent(parent_block_id) else {
            return Ok(None);
        };
        if parent.height.checked_add(1) != Some(target_height) {
            return Ok(None);
        }
        #[cfg(feature = "performance")]
        let started_at = Instant::now();
        tracing::debug!(target: "dataplane::runtime",
            node = self.node_id.0,
            target_height,
            parent_block_id = ?parent_block_id,
            "proposal construction started"
        );
        let block_limits = BatchLimits::new(
            usize::try_from(max_tx_count)
                .map_err(|_| "proposal transaction limit exceeds this host".to_owned())?,
            usize::try_from(max_block_bytes)
                .map_err(|_| "proposal byte limit exceeds this host".to_owned())?,
        );
        let parent_stamp = ParentStamp::from_parent(&parent);
        let sweep_key = ProposalSweepKey {
            lifecycle_generation,
            parent_stamp,
            target_height,
            max_tx_count,
            max_block_bytes,
            finalized_cursor: self.cursor,
        };
        if self.proposal_sweep.is_none_or(|sweep| {
            sweep.key != sweep_key || sweep.admission_epoch != self.accepted_admission_epoch
        }) {
            let sweep_id = self.next_proposal_sweep_id;
            self.next_proposal_sweep_id = self.next_proposal_sweep_id.saturating_add(1);
            self.proposal_sweep = Some(ProposalSweep {
                id: sweep_id,
                key: sweep_key,
                admission_epoch: self.accepted_admission_epoch,
                remaining: self.pool.len(),
            });
        }
        let sweep = self
            .proposal_sweep
            .expect("proposal sweep was initialized for this capture");
        let inspection_cap = sweep.remaining.min(self.pool.len());
        self.proposal_sweep
            .as_mut()
            .expect("proposal sweep remains active during capture")
            .remaining = inspection_cap;
        let selected = self
            .pool
            .select_proposal_window(block_limits, inspection_cap);
        let inspected = selected.inspected();
        self.proposal_sweep
            .as_mut()
            .expect("proposal sweep remains active during capture")
            .remaining = inspection_cap.saturating_sub(inspected);
        let captured_pool_len = self.pool.len();
        let selected = selected.into_batch();
        let followup = ProposalFollowup {
            sweep_id: sweep.id,
            key: sweep.key,
            admission_epoch: self.accepted_admission_epoch,
            continue_sweep: self
                .proposal_sweep
                .is_some_and(|active| active.id == sweep.id && active.remaining > 0),
            more_resident_after_ready: false,
        };
        Ok(Some(ProposalPlan {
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
            candidates: selected.into_items(),
            candidate_index: self.pool.proposal_index(),
            followup,
            captured_pool_len,
            #[cfg(feature = "performance")]
            pending_transactions: u64::try_from(self.pool.len()).unwrap_or(u64::MAX),
            #[cfg(feature = "performance")]
            started_at,
        }))
    }

    pub(super) fn install_proposal(
        &mut self,
        plan: &ProposalPlan,
        executed: Arc<ExecutedBlock>,
    ) -> Result<ProposalResult, String> {
        if self.lifecycle_generation != plan.lifecycle_generation {
            return Ok(ProposalResult::Unavailable(plan.followup));
        }
        if self.snapshot_install_authorization.is_some() {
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
        #[cfg(feature = "performance")]
        let transaction_count_u32 = executed.block().header.tx_count;
        self.install_executed(executed)?;
        #[cfg(feature = "performance")]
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
        self.proposal_sweep = None;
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

    pub(super) fn install_proposal_and_capture_write(
        &mut self,
        plan: &ProposalPlan,
        executed: Arc<ExecutedBlock>,
    ) -> Result<(ProposalResult, Option<ProtocolWritePlan>), String> {
        let proposal = self.install_proposal(plan, executed)?;
        let write = if matches!(&proposal, ProposalResult::Ready { .. }) {
            self.capture_referenced_blocks()?
        } else {
            None
        };
        Ok((proposal, write))
    }

    pub(super) fn reclaim_speculative(
        &mut self,
        lifecycle_generation: u64,
        mut roots: BTreeSet<BlockId>,
        required: usize,
    ) -> Result<usize, String> {
        self.ensure_generation(lifecycle_generation)?;
        roots.extend(self.restart_blocks.roots(&self.retained_blocks));
        if let Some(write) = &self.protocol_write {
            roots.extend(write.roots.iter().copied());
        }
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
        if self.lifecycle_generation != followup.key.lifecycle_generation {
            return None;
        }

        let admission_changed = self.accepted_admission_epoch != followup.admission_epoch;
        let finalized_state_changed = self.cursor != followup.key.finalized_cursor;
        if admission_changed || finalized_state_changed || followup.more_resident_after_ready {
            self.proposal_sweep = None;
            return self.next_pending();
        }
        if !followup.continue_sweep {
            return None;
        }

        let sweep = self.proposal_sweep?;
        if sweep.id != followup.sweep_id
            || sweep.key != followup.key
            || sweep.admission_epoch != followup.admission_epoch
            || sweep.remaining == 0
        {
            return None;
        }
        let block_id = followup.key.parent_stamp.block_id;
        let parent_stamp = if block_id == self.finalized_parent.block_id {
            Some(ParentStamp::from_parent(&self.finalized_parent))
        } else {
            self.retained_blocks
                .get(&block_id)
                .map(|block| ParentStamp {
                    block_id,
                    height: block.value.height,
                    state_root: block.state_root,
                })
        };
        let Some(parent_stamp) = parent_stamp else {
            self.proposal_sweep = None;
            return None;
        };
        if followup.key.parent_stamp != parent_stamp
            || parent_stamp.height.checked_add(1) != Some(followup.key.target_height)
        {
            self.proposal_sweep = None;
            return None;
        }
        self.next_pending()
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
        if self.snapshot_install_authorization.is_some() {
            return Ok(ParentReplayCapture::Retry);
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
            || self.snapshot_install_authorization.is_some()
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
        if self.snapshot_install_authorization.is_some() {
            return complete(BlockValidationResult::Unavailable);
        }
        BlockValidationCapture::Execute {
            parent_execution: self.speculative.get(&parent.block_id).cloned(),
            parent,
            canonical_bytes: self
                .retained_blocks
                .get(&value.block_id)
                .map(|block| Arc::clone(&block.canonical_bytes))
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
            if existing.canonical_bytes.as_ref() != executed.canonical_block_bytes() {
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

    pub(super) fn capture_protocol_write(
        &mut self,
        lifecycle_generation: u64,
        mutations: Vec<ProtocolStateMutation>,
        references: RestartReferences,
    ) -> Result<ProtocolWritePlan, String> {
        self.ensure_generation(lifecycle_generation)?;
        if !self.retain_protocol_state {
            return Err("selected protocol does not retain restart state".to_owned());
        }
        let blocks =
            self.restart_blocks
                .plan(&references, &self.retained_blocks, self.cursor.head.height);
        self.authorize_protocol_write(mutations, references, blocks)
    }

    // A private reference can precede its SYNC body without another private delta.
    pub(super) fn capture_referenced_blocks(
        &mut self,
    ) -> Result<Option<ProtocolWritePlan>, String> {
        if !self.retain_protocol_state {
            return Ok(None);
        }
        let references = RestartReferences::new();
        let blocks =
            self.restart_blocks
                .plan(&references, &self.retained_blocks, self.cursor.head.height);
        if blocks.inserted.is_empty() && blocks.removed.is_empty() {
            return Ok(None);
        }
        self.authorize_protocol_write(Vec::new(), references, blocks)
            .map(Some)
    }

    fn authorize_protocol_write(
        &mut self,
        mutations: Vec<ProtocolStateMutation>,
        references: RestartReferences,
        blocks: store::ProtocolBlockUpdate,
    ) -> Result<ProtocolWritePlan, String> {
        if self.protocol_write.is_some() {
            return Err("protocol-state write is already in flight".to_owned());
        }
        let authorization = ProtocolWriteAuthorization {
            id: self.next_protocol_write_authorization,
            lifecycle_generation: self.lifecycle_generation,
        };
        self.next_protocol_write_authorization = authorization
            .id
            .checked_add(1)
            .ok_or_else(|| "protocol-state write authorization overflow".to_owned())?;
        self.protocol_write = Some(PendingProtocolWrite {
            authorization,
            // Until storage confirms the new projection, GC must retain both
            // the committed roots and the newly referenced body ancestry.
            roots: references
                .values()
                .flat_map(|refs| refs.iter().flatten().copied())
                .collect(),
        });
        Ok(ProtocolWritePlan {
            authorization,
            mutations,
            references,
            blocks,
        })
    }

    pub(super) fn complete_protocol_write(
        &mut self,
        plan: ProtocolWritePlan,
        stored: Result<(), String>,
    ) -> Result<(), String> {
        if self
            .protocol_write
            .as_ref()
            .is_none_or(|pending| pending.authorization != plan.authorization)
        {
            return Err("protocol-state write authorization is no longer active".to_owned());
        }
        self.ensure_generation(plan.authorization.lifecycle_generation)?;
        self.protocol_write = None;
        stored?;
        self.restart_blocks.committed(plan.references, &plan.blocks);
        Ok(())
    }

    pub(super) fn acquire_content(
        &mut self,
        attachments: &[SharedContentAttachment],
        declared_refs: &[ActionObjectRef],
    ) -> Result<super::ContentAcquisition, String> {
        let present = attachments
            .iter()
            .map(|attachment| ActionObjectRef {
                object_kind: attachment.object_kind,
                object_id: attachment.object_id,
            })
            .collect::<BTreeSet<_>>();
        let missing = declared_refs
            .iter()
            .filter(|object_ref| {
                object_ref.object_kind == ActionObjectKind::ExecutionSnapshot
                    && !self.content.contains_key(object_ref)
                    && !present.contains(object_ref)
            })
            .cloned()
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Ok(super::ContentAcquisition::MissingSnapshots {
                codec: self.snapshot_codec()?,
                refs: missing,
            });
        }
        for attachment in attachments {
            if let Some(archive) = &self.snapshot_archive {
                archive.pin_content(
                    &ActionObjectRef {
                        object_kind: attachment.object_kind,
                        object_id: attachment.object_id,
                    },
                    &attachment.canonical_bytes,
                );
            }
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
            .map(|block| Arc::clone(&block.canonical_bytes))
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
            SyncObjectSelector::ExecutionSnapshot {
                anchor_block_id,
                height,
                state_root,
            } => {
                let captured_state = if self.cursor.head
                    == (Head {
                        height,
                        block_id: anchor_block_id,
                        state_root,
                    }) {
                    Some(self.finalized_parent.state.clone())
                } else {
                    self.recent_finalized_states
                        .get(&(anchor_block_id, height, state_root))
                        .cloned()
                };
                Ok(SyncResolvePlan::ExecutionSnapshot(
                    ExecutionSnapshotResolvePlan {
                        codec: self.snapshot_codec()?,
                        anchor_block_id,
                        height,
                        state_root,
                        captured_state,
                        max_retained_snapshots: self.max_retained_snapshots,
                    },
                ))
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
        if plan.lifecycle_generation != self.lifecycle_generation
            || self.snapshot_install_authorization.is_some()
        {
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
                && existing.canonical_bytes.as_ref() != executed.canonical_block_bytes()
            {
                return Err("one block ID resolved to different execution".to_owned());
            }
        }
        for executed in staged_parent_first {
            self.install_executed(executed)?;
        }
        Ok(self.speculative.get(&expected_head).cloned())
    }

    pub(super) fn install_peer_blocks_and_capture_write(
        &mut self,
        plan: &PeerBlockPlan,
        staged_parent_first: Vec<Arc<ExecutedBlock>>,
    ) -> Result<(Option<Arc<ExecutedBlock>>, Option<ProtocolWritePlan>), String> {
        let execution = self.install_peer_blocks(plan, staged_parent_first)?;
        let write = if execution.is_some() {
            self.capture_referenced_blocks()?
        } else {
            None
        };
        Ok((execution, write))
    }

    pub(super) fn capture_snapshot_export_plan(
        &self,
        lifecycle_generation: u64,
        range: HistoricalLedgerRange,
        expected_snapshot_id: Option<Hash32>,
    ) -> Result<SnapshotExportPlan, String> {
        range.validate().map_err(|error| error.to_string())?;
        let captured_state = if range.end_anchor.genesis_hash == self.genesis_hash {
            let current_anchor = finalized_anchor(self.genesis_hash, self.cursor.head);
            if range.end_anchor == current_anchor {
                Some(self.finalized_parent.state.clone())
            } else {
                self.recent_finalized_states
                    .get(&(
                        range.end_anchor.block_id,
                        range.end_anchor.height,
                        range.end_anchor.state_root,
                    ))
                    .cloned()
            }
        } else {
            None
        };
        Ok(SnapshotExportPlan {
            lifecycle_generation,
            range,
            expected_snapshot_id,
            codec: self.snapshot_codec()?,
            captured_state,
            max_retained_snapshots: self.max_retained_snapshots,
        })
    }

    pub(super) fn publish_snapshot_export(
        &mut self,
        object: AvailableObject,
    ) -> Result<SnapshotExportResult, String> {
        let object_ref = object.object_ref;
        let bytes: Arc<[u8]> = Arc::from(object.canonical_bytes);
        self.snapshot_archive
            .as_ref()
            .ok_or("account snapshots are disabled")?
            .pin_content(&object_ref, &bytes);
        match self
            .content
            .insert_shared_unpinned(object_ref.clone(), bytes)
        {
            Ok(()) | Err(ContentInsertError::Capacity) => {}
            Err(error) => return Err(error.to_string()),
        }
        Ok(SnapshotExportResult::Ready(object_ref))
    }

    pub(super) fn snapshot_codec(&self) -> Result<SnapshotCodec, String> {
        Ok(SnapshotCodec {
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            archive: Arc::clone(
                self.snapshot_archive
                    .as_ref()
                    .ok_or("account snapshots are disabled")?,
            ),
            storage: self.state_storage.clone(),
            max_object_bytes: self.content.max_object_bytes(),
        })
    }

    pub(super) fn capture_snapshot_install_plan(
        &self,
        lifecycle_generation: u64,
        snapshot_ref: &ActionObjectRef,
        last_contiguous_slot: u64,
        subject: &WorkSubject,
    ) -> Option<SnapshotInstallPlan> {
        let WorkSubject::Snapshot {
            anchor_block_id,
            snapshot_id,
        } = subject
        else {
            return None;
        };
        if snapshot_ref.object_kind != ActionObjectKind::ExecutionSnapshot
            || snapshot_ref.object_id != *snapshot_id
            || self.snapshot_install_authorization.is_some()
            || self.finalization_authorization.is_some()
        {
            return None;
        }
        Some(SnapshotInstallPlan {
            stamp: SnapshotInstallStamp {
                lifecycle_generation,
                cursor: self.cursor,
            },
            snapshot_ref: snapshot_ref.clone(),
            last_contiguous_slot,
            anchor_block_id: *anchor_block_id,
            codec: self.snapshot_codec().ok()?,
            cached_bytes: self.content.get_shared(snapshot_ref),
            max_retained_snapshots: self.max_retained_snapshots,
        })
    }

    pub(super) fn authorize_snapshot_install(
        &mut self,
        stamp: SnapshotInstallStamp,
        snapshot_id: Hash32,
        target: Head,
        last_contiguous_slot: u64,
        canonical_bytes: Arc<[u8]>,
    ) -> Result<Option<SnapshotInstallAuthorization>, String> {
        if self.snapshot_install_authorization.is_some()
            || self.finalization_authorization.is_some()
            || stamp.lifecycle_generation != self.lifecycle_generation
            || stamp.cursor != self.cursor
            || target.height < stamp.cursor.head.height
            || last_contiguous_slot < stamp.cursor.last_contiguous_slot
            || last_contiguous_slot < target.height
            || (target.height == stamp.cursor.head.height && target != stamp.cursor.head)
        {
            return Ok(None);
        }
        let snapshot_ref = ActionObjectRef {
            object_kind: ActionObjectKind::ExecutionSnapshot,
            object_id: snapshot_id,
        };
        match self
            .content
            .insert_shared_unpinned(snapshot_ref, canonical_bytes)
        {
            Ok(()) | Err(ContentInsertError::Capacity) => {}
            Err(error) => return Err(error.to_string()),
        }
        let id = self.next_snapshot_install_authorization;
        self.next_snapshot_install_authorization = id
            .checked_add(1)
            .ok_or_else(|| "checkpoint install authorization overflow".to_owned())?;
        let authorization = SnapshotInstallAuthorization {
            id,
            stamp,
            snapshot_id,
            target,
            last_contiguous_slot,
        };
        self.snapshot_install_authorization = Some(authorization);
        Ok(Some(authorization))
    }

    pub(super) fn complete_snapshot_install(
        &mut self,
        authorization: SnapshotInstallAuthorization,
        cursor: FinalizedCursor,
        state: StateSnapshot,
    ) -> Result<bool, String> {
        if self.snapshot_install_authorization != Some(authorization) {
            return Ok(false);
        }
        self.snapshot_install_authorization = None;
        let expected_revision = if authorization.target == authorization.stamp.cursor.head
            && authorization.last_contiguous_slot == authorization.stamp.cursor.last_contiguous_slot
        {
            authorization.stamp.cursor.ledger_revision
        } else {
            authorization
                .stamp
                .cursor
                .ledger_revision
                .checked_add(1)
                .ok_or_else(|| "checkpoint ledger revision overflow".to_owned())?
        };
        if authorization.stamp.lifecycle_generation != self.lifecycle_generation
            || authorization.stamp.cursor != self.cursor
            || cursor.head != authorization.target
            || cursor.last_contiguous_slot != authorization.last_contiguous_slot
            || cursor.ledger_revision != expected_revision
            || state.root() != authorization.target.state_root
        {
            return Ok(false);
        }
        self.speculative.clear();
        self.retained_blocks.clear();
        self.proposal_sweep = None;
        self.finalized_parent = ParentState {
            block_id: authorization.target.block_id,
            height: authorization.target.height,
            state,
        };
        self.retire_expired_candidates();
        self.retire_consumed_candidates()?;
        self.cursor = cursor;
        Ok(true)
    }

    pub(super) fn cancel_snapshot_install(&mut self, authorization: SnapshotInstallAuthorization) {
        if self.snapshot_install_authorization == Some(authorization) {
            self.snapshot_install_authorization = None;
        }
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
        if self.snapshot_install_authorization.is_some()
            || self.finalization_authorization.is_some()
        {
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
            max_cached_states: if self.snapshot_archive.is_some() {
                self.max_speculative_blocks
            } else {
                0
            },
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
        let previous_parent = self.finalized_parent.clone();
        self.remember_finalized_state(
            previous_parent.block_id,
            previous_parent.height,
            previous_parent.state.root(),
            &previous_parent.state,
        );
        for (block_id, height, state_root, state) in update.finalized_states {
            self.remember_finalized_state(block_id, height, state_root, &state);
        }
        if let Some(next_finalized_parent) = update.next_finalized_parent {
            self.finalized_parent = next_finalized_parent;
        }
        self.retire_expired_candidates();
        self.retire_consumed_senders(update.consumed_senders);
        self.cursor = cursor;
        // Confirmation does not remove public fork-choice history. Engines can
        // still request proposals and validation relative to an old parent.
        // Keep its body for replay; resident executions remain a bounded cache.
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
        if self.snapshot_install_authorization.is_some()
            || self.finalization_authorization.is_some()
            || self.protocol_write.is_some()
        {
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
        self.proposal_sweep = None;
        Ok(GenerationAdvance::Advanced(generation))
    }

    pub(super) fn remember_finalized_state(
        &mut self,
        block_id: BlockId,
        height: u64,
        state_root: Hash32,
        state: &StateSnapshot,
    ) {
        if self.snapshot_archive.is_none() {
            return;
        }
        let key = (block_id, height, state_root);
        if self
            .recent_finalized_states
            .insert(key, state.clone())
            .is_none()
        {
            self.recent_finalized_order.push_back(key);
        }
        while self.recent_finalized_states.len() > self.max_speculative_blocks {
            let Some(retired) = self.recent_finalized_order.pop_front() else {
                break;
            };
            self.recent_finalized_states.remove(&retired);
        }
    }
}
