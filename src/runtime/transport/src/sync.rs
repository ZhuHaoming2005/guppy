//! Bounded synchronization response construction and reassembly.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, Result, bail, ensure};
use consensus_api::AvailableObject;
use crypto::{
    decision_evidence_id, delivery_batch_evidence_id, delivery_batch_id, finality_evidence_id,
    sync_chunk_hash, sync_manifest_id, sync_object_hash,
};
use types::{
    ActionObjectKind, ActionObjectRef, ConsensusCriticalLimits, DecisionEvidence,
    DeliveryBatchCore, DeliveryBatchEvidence, FinalityEvidenceBundle, Hash32, NodeId, SyncChunk,
    SyncManifestCore, SyncManifestObjectKind, SyncObjectManifestEntry, SyncObjectSelector,
    SyncRequestCore, Validate,
};

/// One process-local, non-blocking budget for one direction of SYNC canonical
/// bytes. Each authenticated peer may hold one charged session in that
/// direction, so Byzantine peers cannot consume the honest recovery slot by
/// opening many sessions. Inbound and outbound use independent instances so
/// reciprocal synchronization cannot deadlock. Queueing and frame bytes remain
/// independently transport-bounded.
pub struct SyncByteBudget {
    limit: u64,
    reserved: AtomicU64,
    charged_peers: Mutex<BTreeSet<NodeId>>,
}

impl SyncByteBudget {
    /// # Errors
    /// Rejects invalid bounds, inconsistent object projections or exhausted capacity.
    pub fn new(limit: u64) -> Result<Self> {
        ensure!(limit > 0, "zero P2P sync byte budget");
        Ok(Self {
            limit,
            reserved: AtomicU64::new(0),
            charged_peers: Mutex::new(BTreeSet::new()),
        })
    }

    pub fn try_reserve(self: &Arc<Self>, peer: NodeId, bytes: u64) -> Option<SyncByteLease> {
        if bytes == 0 {
            return None;
        }
        let mut charged_peers = self
            .charged_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !charged_peers.insert(peer) {
            return None;
        }
        if self
            .reserved
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(bytes)
                    .filter(|reserved| *reserved <= self.limit)
            })
            .is_err()
        {
            charged_peers.remove(&peer);
            return None;
        }
        Some(SyncByteLease {
            budget: Arc::clone(self),
            peer,
            bytes,
        })
    }

    #[must_use]
    pub fn reserved_bytes(&self) -> u64 {
        self.reserved.load(Ordering::Acquire)
    }
}

pub struct SyncByteLease {
    budget: Arc<SyncByteBudget>,
    peer: NodeId,
    bytes: u64,
}

impl SyncByteLease {
    /// # Errors
    /// Rejects invalid bounds, inconsistent object projections or exhausted capacity.
    pub fn shrink_to(&mut self, bytes: u64) -> Result<()> {
        ensure!(bytes > 0, "empty P2P sync byte lease");
        let released = self
            .bytes
            .checked_sub(bytes)
            .context("P2P sync response exceeded its reserved byte budget")?;
        if released > 0 {
            let previous = self.budget.reserved.fetch_sub(released, Ordering::AcqRel);
            debug_assert!(previous >= released);
            self.bytes = bytes;
        }
        Ok(())
    }
}

impl Drop for SyncByteLease {
    fn drop(&mut self) {
        let previous = self.budget.reserved.fetch_sub(self.bytes, Ordering::AcqRel);
        debug_assert!(previous >= self.bytes);
        let removed = self
            .budget
            .charged_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.peer);
        debug_assert!(removed);
    }
}

#[derive(Clone, Debug)]
struct PreparedObject {
    object_id: Hash32,
    canonical_bytes: Vec<u8>,
    chunk_size: u32,
    chunk_count: u32,
}

/// Immutable, bounded manifest plus lazily materialized chunks.
pub struct SyncResponsePlan {
    manifest: SyncManifestCore,
    manifest_id: Hash32,
    objects: Vec<PreparedObject>,
    total_bytes: u64,
}

impl SyncResponsePlan {
    /// # Errors
    /// Rejects invalid bounds, inconsistent object projections or exhausted capacity.
    pub fn new(
        request: &SyncRequestCore,
        objects: Vec<AvailableObject>,
        limits: &ConsensusCriticalLimits,
    ) -> Result<Self> {
        request.validate()?;
        validate_projection(request, &objects, ProjectionTrust::LocalSource)?;
        ensure!(limits.max_sync_chunk_bytes > 0, "zero sync chunk limit");
        let mut seen = BTreeSet::new();
        let mut entries = Vec::with_capacity(objects.len());
        let mut prepared = Vec::with_capacity(objects.len());
        let mut session_bytes = 0_u64;
        for (ordinal, object) in objects.into_iter().enumerate() {
            ensure!(
                seen.insert(object.object_ref.object_id),
                "duplicate sync object ID"
            );
            let object_kind = manifest_kind(object.object_ref.object_kind)?;
            let total_bytes = u64::try_from(object.canonical_bytes.len())?;
            ensure!(total_bytes > 0, "empty sync object");
            session_bytes = session_bytes
                .checked_add(total_bytes)
                .context("sync response byte count overflow")?;
            let chunk_size =
                u32::try_from(total_bytes.min(u64::from(limits.max_sync_chunk_bytes)))?;
            let chunk_count = u32::try_from(
                total_bytes
                    .checked_add(u64::from(chunk_size) - 1)
                    .and_then(|value| value.checked_div(u64::from(chunk_size)))
                    .context("sync chunk count overflow")?,
            )?;
            entries.push(SyncObjectManifestEntry {
                ordinal: u32::try_from(ordinal)?,
                object_kind,
                object_id: object.object_ref.object_id,
                total_bytes,
                chunk_size,
                chunk_count,
                full_hash: sync_object_hash(&object.canonical_bytes)?,
            });
            prepared.push(PreparedObject {
                object_id: object.object_ref.object_id,
                canonical_bytes: object.canonical_bytes,
                chunk_size,
                chunk_count,
            });
        }
        let manifest = SyncManifestCore {
            scope: request.scope.clone(),
            selector: request.selector.clone(),
            entries,
        };
        manifest.validate_budgets(
            limits.max_recovery_manifest_entries,
            limits.max_sync_object_bytes,
            limits.max_sync_session_bytes,
            limits.max_sync_chunk_bytes,
        )?;
        let manifest_id = sync_manifest_id(&manifest)?;
        Ok(Self {
            manifest,
            manifest_id,
            objects: prepared,
            total_bytes: session_bytes,
        })
    }

    #[must_use]
    pub const fn manifest(&self) -> &SyncManifestCore {
        &self.manifest
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[cfg(test)]
    #[must_use]
    const fn manifest_id(&self) -> Hash32 {
        self.manifest_id
    }

    #[cfg(test)]
    #[must_use]
    fn object_ids(&self) -> Vec<Hash32> {
        self.objects.iter().map(|object| object.object_id).collect()
    }

    #[must_use]
    pub fn iter_chunks(&self) -> SyncChunkIter<'_> {
        SyncChunkIter {
            plan: self,
            object_index: 0,
            chunk_index: 0,
            failed: false,
        }
    }

    #[cfg(test)]
    fn chunks(&self) -> Result<Vec<SyncChunk>> {
        self.iter_chunks().collect()
    }
}

/// Produces one bounded chunk at a time without retaining a second full
/// response-sized vector while the session writer is backpressured.
pub struct SyncChunkIter<'a> {
    plan: &'a SyncResponsePlan,
    object_index: usize,
    chunk_index: u32,
    failed: bool,
}

impl Iterator for SyncChunkIter<'_> {
    type Item = Result<SyncChunk>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        loop {
            let object = self.plan.objects.get(self.object_index)?;
            if self.chunk_index >= object.chunk_count {
                self.object_index = self.object_index.saturating_add(1);
                self.chunk_index = 0;
                continue;
            }
            let chunk_index = self.chunk_index;
            self.chunk_index = self.chunk_index.saturating_add(1);
            let chunk = prepare_chunk(self.plan, object, chunk_index);
            if chunk.is_err() {
                self.failed = true;
            }
            return Some(chunk);
        }
    }
}

fn prepare_chunk(
    plan: &SyncResponsePlan,
    object: &PreparedObject,
    chunk_index: u32,
) -> Result<SyncChunk> {
    let start = usize::try_from(
        u64::from(chunk_index)
            .checked_mul(u64::from(object.chunk_size))
            .context("sync chunk offset overflow")?,
    )?;
    let end = start
        .checked_add(usize::try_from(object.chunk_size)?)
        .context("sync chunk end overflow")?
        .min(object.canonical_bytes.len());
    let chunk_bytes = object.canonical_bytes[start..end].to_vec();
    Ok(SyncChunk {
        scope: plan.manifest.scope.clone(),
        manifest_id: plan.manifest_id,
        object_id: object.object_id,
        chunk_index,
        chunk_hash: sync_chunk_hash(object.object_id, chunk_index, &chunk_bytes)?,
        chunk_bytes,
    })
}

#[derive(Debug)]
struct ReassemblyObject {
    entry: SyncObjectManifestEntry,
    canonical_bytes: Vec<u8>,
    received_chunks: Vec<bool>,
    received_chunk_count: u32,
    received_bytes: u64,
}

/// One bounded manifest/session collector. Full objects are emitted only after
/// exact chunk lengths and the full object hash have been checked.
pub struct SyncReassembler {
    manifest: SyncManifestCore,
    manifest_id: Hash32,
    objects: Vec<ReassemblyObject>,
    object_indices: BTreeMap<Hash32, usize>,
    max_session_bytes: u64,
    total_received_bytes: u64,
    byte_lease: SyncByteLease,
}

impl SyncReassembler {
    /// # Errors
    /// Rejects invalid bounds, inconsistent object projections or exhausted capacity.
    pub fn try_new(
        manifest: SyncManifestCore,
        limits: &ConsensusCriticalLimits,
        byte_budget: &Arc<SyncByteBudget>,
        peer: NodeId,
    ) -> Result<Option<Self>> {
        manifest.validate_budgets(
            limits.max_recovery_manifest_entries,
            limits.max_sync_object_bytes,
            limits.max_sync_session_bytes,
            limits.max_sync_chunk_bytes,
        )?;
        validate_manifest_shape(&manifest)?;
        let mut object_indices = BTreeMap::new();
        let mut declared_bytes = 0_u64;
        for (index, entry) in manifest.entries.iter().enumerate() {
            ensure!(
                object_indices.insert(entry.object_id, index).is_none(),
                "duplicate manifest object ID"
            );
            declared_bytes = declared_bytes
                .checked_add(entry.total_bytes)
                .context("sync manifest byte count overflow")?;
            ensure!(
                entry.chunk_size
                    == u32::try_from(
                        entry
                            .total_bytes
                            .min(u64::from(limits.max_sync_chunk_bytes)),
                    )?,
                "sync manifest uses a non-canonical chunk size"
            );
        }
        let Some(byte_lease) = byte_budget.try_reserve(peer, declared_bytes) else {
            return Ok(None);
        };
        let objects = manifest
            .entries
            .iter()
            .map(|entry| {
                let object_bytes = usize::try_from(entry.total_bytes)?;
                let chunk_count = usize::try_from(entry.chunk_count)?;
                let mut canonical_bytes = Vec::new();
                canonical_bytes
                    .try_reserve_exact(object_bytes)
                    .context("sync object allocation failed")?;
                canonical_bytes.resize(object_bytes, 0);
                let mut received_chunks = Vec::new();
                received_chunks
                    .try_reserve_exact(chunk_count)
                    .context("sync chunk bitmap allocation failed")?;
                received_chunks.resize(chunk_count, false);
                Ok(ReassemblyObject {
                    entry: entry.clone(),
                    canonical_bytes,
                    received_chunks,
                    received_chunk_count: 0,
                    received_bytes: 0,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let manifest_id = sync_manifest_id(&manifest)?;
        Ok(Some(Self {
            manifest,
            manifest_id,
            objects,
            object_indices,
            max_session_bytes: limits.max_sync_session_bytes,
            total_received_bytes: 0,
            byte_lease,
        }))
    }

    /// # Errors
    /// Rejects invalid bounds, inconsistent object projections or exhausted capacity.
    pub fn accept_chunk(&mut self, chunk: &SyncChunk) -> Result<bool> {
        chunk.validate()?;
        ensure!(
            chunk.scope == self.manifest.scope && chunk.manifest_id == self.manifest_id,
            "sync chunk scope/manifest mismatch"
        );
        let object_index = *self
            .object_indices
            .get(&chunk.object_id)
            .context("unknown sync chunk object")?;
        let object = self
            .objects
            .get_mut(object_index)
            .context("sync object index is outside manifest")?;
        let chunk_index = usize::try_from(chunk.chunk_index)?;
        ensure!(
            chunk_index < object.received_chunks.len(),
            "sync chunk index is outside manifest"
        );
        ensure!(
            sync_chunk_hash(chunk.object_id, chunk.chunk_index, &chunk.chunk_bytes)?
                == chunk.chunk_hash,
            "sync chunk hash mismatch"
        );
        ensure!(
            chunk.chunk_bytes.len() == expected_chunk_len(&object.entry, chunk.chunk_index)?,
            "sync chunk length mismatch"
        );
        let start = chunk_index
            .checked_mul(usize::try_from(object.entry.chunk_size)?)
            .context("sync chunk offset overflow")?;
        let end = start
            .checked_add(chunk.chunk_bytes.len())
            .context("sync chunk end overflow")?;
        let target = object
            .canonical_bytes
            .get_mut(start..end)
            .context("sync chunk exceeds its object")?;
        if object.received_chunks[chunk_index] {
            ensure!(
                target == chunk.chunk_bytes.as_slice(),
                "conflicting duplicate sync chunk"
            );
            return Ok(false);
        }
        let received = u64::try_from(chunk.chunk_bytes.len())?;
        let total_received_bytes = self
            .total_received_bytes
            .checked_add(received)
            .context("sync receive byte counter overflow")?;
        ensure!(
            total_received_bytes <= self.max_session_bytes,
            "sync receive session byte limit exceeded"
        );
        let object_received_bytes = object
            .received_bytes
            .checked_add(received)
            .context("sync object byte counter overflow")?;
        let received_chunk_count = object
            .received_chunk_count
            .checked_add(1)
            .context("sync received chunk count overflow")?;
        target.copy_from_slice(&chunk.chunk_bytes);
        self.total_received_bytes = total_received_bytes;
        object.received_bytes = object_received_bytes;
        object.received_chunks[chunk_index] = true;
        object.received_chunk_count = received_chunk_count;
        Ok(true)
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.objects.iter().all(|object| {
            object.received_bytes == object.entry.total_bytes
                && object.received_chunk_count == object.entry.chunk_count
        })
    }

    #[must_use]
    pub const fn declared_bytes(&self) -> u64 {
        self.byte_lease.bytes
    }

    /// # Errors
    /// Rejects invalid bounds, inconsistent object projections or exhausted capacity.
    pub fn finish(self, request: &SyncRequestCore) -> Result<ReassembledSync> {
        request.validate()?;
        ensure!(
            self.manifest.scope == request.scope && self.manifest.selector == request.selector,
            "sync manifest does not match its request"
        );
        ensure!(self.is_complete(), "sync manifest is incomplete");
        let byte_lease = self.byte_lease;
        let objects = self
            .objects
            .into_iter()
            .map(|object| reassemble_object(&self.manifest.selector, object))
            .collect::<Result<Vec<_>>>()?;
        validate_projection(request, &objects, ProjectionTrust::UntrustedRemote)?;
        Ok(ReassembledSync {
            scope: self.manifest.scope,
            manifest_id: self.manifest_id,
            objects,
            _byte_lease: byte_lease,
        })
    }
}

fn reassemble_object(
    selector: &SyncObjectSelector,
    object: ReassemblyObject,
) -> Result<AvailableObject> {
    let ReassemblyObject {
        entry,
        canonical_bytes,
        received_chunks,
        received_chunk_count,
        received_bytes,
    } = object;
    let capacity = usize::try_from(entry.total_bytes)?;
    ensure!(
        received_bytes == entry.total_bytes
            && received_chunk_count == entry.chunk_count
            && received_chunks.iter().all(|received| *received)
            && canonical_bytes.len() == capacity
            && sync_object_hash(&canonical_bytes)? == entry.full_hash,
        "sync object length/full hash mismatch"
    );
    Ok(AvailableObject {
        object_ref: object_ref(selector, &entry)?,
        canonical_bytes,
    })
}

pub struct ReassembledSync {
    pub scope: types::SyncScope,
    pub manifest_id: Hash32,
    pub objects: Vec<AvailableObject>,
    _byte_lease: SyncByteLease,
}

fn manifest_kind(kind: ActionObjectKind) -> Result<SyncManifestObjectKind> {
    Ok(match kind {
        ActionObjectKind::RegularBlock => SyncManifestObjectKind::Block,
        ActionObjectKind::ProtocolObject => SyncManifestObjectKind::ProtocolObject,
        ActionObjectKind::DecisionEvidence
        | ActionObjectKind::FinalityEvidence
        | ActionObjectKind::DeliveryBatchCore
        | ActionObjectKind::DeliveryBatchEvidence => SyncManifestObjectKind::ContentObject,
        ActionObjectKind::ExecutionSnapshot | ActionObjectKind::ExecutionSnapshotPage => {
            bail!("execution snapshots are unsupported")
        }
        ActionObjectKind::GenesisBlock => bail!("genesis block is not a sync manifest object"),
    })
}

fn object_ref(
    selector: &SyncObjectSelector,
    entry: &SyncObjectManifestEntry,
) -> Result<ActionObjectRef> {
    let object_kind = match selector {
        SyncObjectSelector::Block { .. } | SyncObjectSelector::BlockAncestry { .. } => {
            ensure!(
                entry.object_kind == SyncManifestObjectKind::Block,
                "non-block ancestry entry"
            );
            ActionObjectKind::RegularBlock
        }
        SyncObjectSelector::ExecutionSnapshot { .. } => {
            bail!("execution snapshots are unsupported")
        }
        SyncObjectSelector::ProtocolObject { .. } => {
            ensure!(
                entry.object_kind == SyncManifestObjectKind::ProtocolObject,
                "non-protocol entry"
            );
            ActionObjectKind::ProtocolObject
        }
        SyncObjectSelector::ContentObject {
            content_object_kind,
            ..
        } => {
            ensure!(
                entry.object_kind == SyncManifestObjectKind::ContentObject,
                "non-content entry"
            );
            content_action_kind(*content_object_kind)?
        }
    };
    Ok(ActionObjectRef {
        object_kind,
        object_id: entry.object_id,
    })
}

fn validate_manifest_shape(manifest: &SyncManifestCore) -> Result<()> {
    match &manifest.selector {
        SyncObjectSelector::Block { block_id } => {
            let [entry] = manifest.entries.as_slice() else {
                bail!("BLOCK manifest cardinality")
            };
            ensure!(
                entry.object_kind == SyncManifestObjectKind::Block
                    && entry.object_id == Hash32(block_id.0),
                "BLOCK manifest projection mismatch"
            );
        }
        SyncObjectSelector::BlockAncestry {
            head_block_id,
            max_blocks,
            ..
        } => ensure!(
            !manifest.entries.is_empty()
                && manifest.entries.len() <= *max_blocks as usize
                && manifest.entries[0].object_id == Hash32(head_block_id.0)
                && manifest
                    .entries
                    .iter()
                    .all(|entry| entry.object_kind == SyncManifestObjectKind::Block),
            "BLOCK_ANCESTRY manifest projection mismatch"
        ),
        SyncObjectSelector::ExecutionSnapshot { .. } => {
            bail!("execution snapshots are unsupported")
        }
        SyncObjectSelector::ProtocolObject { object_id, .. } => {
            let [entry] = manifest.entries.as_slice() else {
                bail!("PROTOCOL manifest cardinality")
            };
            ensure!(
                entry.object_kind == SyncManifestObjectKind::ProtocolObject
                    && entry.object_id == *object_id,
                "protocol manifest projection mismatch"
            );
        }
        SyncObjectSelector::ContentObject {
            object_id,
            content_object_kind,
        } => {
            content_action_kind(*content_object_kind)?;
            let [entry] = manifest.entries.as_slice() else {
                bail!("CONTENT manifest cardinality")
            };
            ensure!(
                entry.object_kind == SyncManifestObjectKind::ContentObject
                    && entry.object_id == *object_id,
                "content manifest projection mismatch"
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ProjectionTrust {
    // Runtime-owned source objects need only framing/selector correlation.
    LocalSource,
    // Peer protocol/content objects enter a cache directly and are therefore
    // checked here. Blocks are checked once by runtime import.
    UntrustedRemote,
}

fn validate_projection(
    request: &SyncRequestCore,
    objects: &[AvailableObject],
    trust: ProjectionTrust,
) -> Result<()> {
    ensure!(!objects.is_empty(), "sync source is unavailable");
    match &request.selector {
        SyncObjectSelector::Block { block_id } => {
            let [object] = objects else {
                bail!("BLOCK response cardinality")
            };
            ensure!(
                object.object_ref.object_kind == ActionObjectKind::RegularBlock
                    && object.object_ref.object_id == Hash32(block_id.0),
                "BLOCK response projection mismatch"
            );
        }
        SyncObjectSelector::BlockAncestry {
            head_block_id,
            stop_block_id_exclusive: _,
            max_blocks,
        } => ensure!(
            !objects.is_empty()
                && objects.len() <= *max_blocks as usize
                && objects[0].object_ref.object_id == Hash32(head_block_id.0)
                && objects.iter().all(|object| {
                    object.object_ref.object_kind == ActionObjectKind::RegularBlock
                }),
            "BLOCK_ANCESTRY response projection mismatch"
        ),
        SyncObjectSelector::ExecutionSnapshot { .. } => {
            bail!("execution snapshots are unsupported")
        }
        SyncObjectSelector::ProtocolObject { object_id, .. } => {
            let [object] = objects else {
                bail!("PROTOCOL response cardinality")
            };
            // Private identity is defined by ProtocolCodec. The runtime import
            // boundary checks it before admitting bytes to its content cache.
            ensure!(
                object.object_ref.object_kind == ActionObjectKind::ProtocolObject
                    && object.object_ref.object_id == *object_id,
                "PROTOCOL response projection mismatch"
            );
        }
        SyncObjectSelector::ContentObject {
            content_object_kind,
            object_id,
        } => {
            let [object] = objects else {
                bail!("CONTENT response cardinality")
            };
            let computed = match trust {
                ProjectionTrust::LocalSource => *object_id,
                ProjectionTrust::UntrustedRemote => {
                    content_object_id(*content_object_kind, &object.canonical_bytes)?
                }
            };
            ensure!(
                object.object_ref.object_kind == content_action_kind(*content_object_kind)?
                    && computed == *object_id
                    && object.object_ref.object_id == *object_id,
                "CONTENT response projection mismatch"
            );
        }
    }
    Ok(())
}

fn content_object_id(kind: u8, bytes: &[u8]) -> Result<Hash32> {
    Ok(match kind {
        3 => Hash32(
            decision_evidence_id(&types::strict_decode::<DecisionEvidence>(
                bytes,
                bytes.len(),
            )?)?
            .0,
        ),
        4 => Hash32(
            finality_evidence_id(&types::strict_decode::<FinalityEvidenceBundle>(
                bytes,
                bytes.len(),
            )?)?
            .0,
        ),
        7 => Hash32(
            delivery_batch_id(&types::strict_decode::<DeliveryBatchCore>(
                bytes,
                bytes.len(),
            )?)?
            .0,
        ),
        8 => delivery_batch_evidence_id(&types::strict_decode::<DeliveryBatchEvidence>(
            bytes,
            bytes.len(),
        )?)?,
        _ => bail!("unsupported content sync kind"),
    })
}

fn content_action_kind(kind: u8) -> Result<ActionObjectKind> {
    Ok(match kind {
        3 => ActionObjectKind::DecisionEvidence,
        4 => ActionObjectKind::FinalityEvidence,
        7 => ActionObjectKind::DeliveryBatchCore,
        8 => ActionObjectKind::DeliveryBatchEvidence,
        _ => bail!("unsupported content sync kind"),
    })
}

fn expected_chunk_len(entry: &SyncObjectManifestEntry, chunk_index: u32) -> Result<usize> {
    ensure!(
        chunk_index < entry.chunk_count,
        "sync chunk index outside manifest"
    );
    let start = u64::from(chunk_index)
        .checked_mul(u64::from(entry.chunk_size))
        .context("sync chunk start overflow")?;
    let remaining = entry
        .total_bytes
        .checked_sub(start)
        .context("sync chunk start")?;
    Ok(usize::try_from(remaining.min(u64::from(entry.chunk_size)))?)
}

#[cfg(test)]
mod tests {
    use crypto::{Ed25519KeyPair, block_id};
    use types::{
        Address32, Amount, BlockBody, BlockHeader, BlockId, ChainId, FullBlock, NodeId, Nonce,
        ProtocolId, UnsignedTransfer, WorkClass, WorkSubject,
    };

    use super::*;

    const GENESIS_BLOCK_ID: BlockId = BlockId([0x44; 32]);

    fn limits() -> ConsensusCriticalLimits {
        ConsensusCriticalLimits {
            max_tx_bytes: 231,
            max_memo_bytes: 32,
            max_transactions_per_block: 1,
            max_block_bytes: 421,
            max_tx_lifetime_blocks: 10,
            max_certificate_signers: 4,
            max_protocol_payload_bytes: 1_024,
            max_sync_object_bytes: 1_024,
            max_sync_session_bytes: 4_096,
            max_sync_chunk_bytes: 32,
            max_recovery_manifest_entries: 4,
        }
    }

    fn request(selector: SyncObjectSelector) -> SyncRequestCore {
        let target_block_id = match &selector {
            SyncObjectSelector::Block { block_id } => *block_id,
            SyncObjectSelector::BlockAncestry { head_block_id, .. } => *head_block_id,
            _ => BlockId([0x31; 32]),
        };
        SyncRequestCore {
            scope: types::SyncScope {
                chain_id: ChainId([0x11; 32]),
                genesis_hash: Hash32([0x12; 32]),
                protocol_id: ProtocolId(1),
                epoch: 7,
                membership_hash: Hash32([0x13; 32]),
                requester: NodeId(1),
                responder: NodeId(2),
                sync_request_id: Hash32([0x14; 32]),
                sync_session_id: Hash32([0x15; 32]),
            },
            selector,
            class: WorkClass::Recovery,
            subject: WorkSubject::Block {
                block_id: target_block_id,
            },
            authorization_digest: Hash32([0x16; 32]),
        }
    }

    fn block(parent_block_id: BlockId, height: u64, marker: u8) -> (BlockId, AvailableObject) {
        let body = BlockBody::default();
        let header = BlockHeader {
            chain_id: ChainId([0x11; 32]),
            genesis_hash: Hash32([0x12; 32]),
            epoch: 7,
            height,
            parent_block_id,
            tx_count: 0,
            tx_root: crypto::tx_root(&[]).expect("empty transaction root"),
            state_root: Hash32([marker; 32]),
            body_bytes: u32::try_from(types::strict_encode(&body).expect("block body").len())
                .expect("block body length"),
        };
        let full_block = FullBlock { header, body };
        let block_id = block_id(&full_block.header).expect("test block ID");
        let canonical_bytes = types::strict_encode(&full_block).expect("canonical block");
        (
            block_id,
            AvailableObject {
                object_ref: ActionObjectRef {
                    object_kind: ActionObjectKind::RegularBlock,
                    object_id: Hash32(block_id.0),
                },
                canonical_bytes,
            },
        )
    }

    fn complete_reassembler(
        plan: &SyncResponsePlan,
        limits: &ConsensusCriticalLimits,
    ) -> SyncReassembler {
        let byte_budget = Arc::new(
            SyncByteBudget::new(limits.max_sync_session_bytes * 2).expect("test byte budget"),
        );
        let mut reassembler =
            SyncReassembler::try_new(plan.manifest().clone(), limits, &byte_budget, NodeId(2))
                .expect("valid manifest")
                .expect("available byte budget");
        for chunk in plan.chunks().expect("response chunks").into_iter().rev() {
            reassembler.accept_chunk(&chunk).expect("valid chunk");
        }
        reassembler
    }

    #[test]
    fn snapshots_and_pages_are_rejected_before_reassembly_reserves_bytes() {
        let limits = limits();
        let id = Hash32([0x61; 32]);
        for (selector, object_kind, manifest_kind) in [
            (
                SyncObjectSelector::ExecutionSnapshot {
                    anchor_block_id: BlockId([0x62; 32]),
                    height: 1,
                    state_root: Hash32([0x63; 32]),
                },
                ActionObjectKind::ExecutionSnapshot,
                SyncManifestObjectKind::ExecutionSnapshot,
            ),
            (
                SyncObjectSelector::ContentObject {
                    content_object_kind: 9,
                    object_id: id,
                },
                ActionObjectKind::ExecutionSnapshotPage,
                SyncManifestObjectKind::ContentObject,
            ),
        ] {
            let request = request(selector);
            request.validate().unwrap();
            let expected_error = match object_kind {
                ActionObjectKind::ExecutionSnapshot => "execution snapshots are unsupported",
                _ => "unsupported content sync kind",
            };
            let bytes = vec![1];
            let object = AvailableObject {
                object_ref: ActionObjectRef {
                    object_kind,
                    object_id: id,
                },
                canonical_bytes: bytes.clone(),
            };
            assert_eq!(
                SyncResponsePlan::new(&request, vec![object], &limits)
                    .err()
                    .expect("unsupported outbound snapshot")
                    .to_string(),
                expected_error
            );
            let manifest = SyncManifestCore {
                scope: request.scope,
                selector: request.selector,
                entries: vec![SyncObjectManifestEntry {
                    ordinal: 0,
                    object_kind: manifest_kind,
                    object_id: id,
                    total_bytes: 1,
                    chunk_size: 1,
                    chunk_count: 1,
                    full_hash: sync_object_hash(&bytes).unwrap(),
                }],
            };
            let budget = Arc::new(SyncByteBudget::new(limits.max_sync_session_bytes).unwrap());
            assert_eq!(
                SyncReassembler::try_new(manifest, &limits, &budget, NodeId(2))
                    .err()
                    .expect("unsupported inbound snapshot")
                    .to_string(),
                expected_error
            );
            assert_eq!(budget.reserved_bytes(), 0);
        }
    }

    #[test]
    fn private_object_identity_is_deferred_to_the_protocol_codec() {
        let limits = limits();
        let id = Hash32([0x61; 32]);
        let object = AvailableObject {
            object_ref: ActionObjectRef {
                object_kind: ActionObjectKind::ProtocolObject,
                object_id: id,
            },
            canonical_bytes: vec![0x62; 200],
        };
        let request = request(SyncObjectSelector::ProtocolObject {
            protocol_object_kind: 4,
            object_id: id,
        });
        let plan = SyncResponsePlan::new(&request, vec![object.clone()], &limits).unwrap();
        let response = complete_reassembler(&plan, &limits)
            .finish(&request)
            .unwrap();
        assert_eq!(response.objects, vec![object]);
        let mut wrong = response.objects[0].clone();
        wrong.object_ref.object_id = Hash32([0x63; 32]);
        assert!(SyncResponsePlan::new(&request, vec![wrong], &limits).is_err());
    }

    #[test]
    fn block_response_round_trips_out_of_order_chunks() {
        let limits = limits();
        let (block_id, object) = block(GENESIS_BLOCK_ID, 1, 0x21);
        let request = request(SyncObjectSelector::Block { block_id });
        let plan =
            SyncResponsePlan::new(&request, vec![object.clone()], &limits).expect("response plan");

        assert!(plan.chunks().expect("chunks").len() > 1);
        let reassembler = complete_reassembler(&plan, &limits);
        assert!(reassembler.is_complete());
        let response = reassembler.finish(&request).expect("reassembled response");

        assert_eq!(response.scope, request.scope);
        assert_eq!(response.manifest_id, plan.manifest_id());
        assert_eq!(response.objects, vec![object]);
        assert_eq!(plan.object_ids(), vec![Hash32(block_id.0)]);
    }

    #[test]
    fn duplicate_chunk_is_idempotent_but_not_receive_progress() {
        let limits = limits();
        let (block_id, object) = block(GENESIS_BLOCK_ID, 1, 0x24);
        let request = request(SyncObjectSelector::Block { block_id });
        let plan = SyncResponsePlan::new(&request, vec![object], &limits).expect("response plan");
        let first = plan
            .iter_chunks()
            .next()
            .expect("first chunk")
            .expect("valid first chunk");
        let byte_budget = Arc::new(
            SyncByteBudget::new(limits.max_sync_session_bytes * 2).expect("test byte budget"),
        );
        let mut reassembler =
            SyncReassembler::try_new(plan.manifest().clone(), &limits, &byte_budget, NodeId(2))
                .expect("valid manifest")
                .expect("available byte budget");
        assert_eq!(byte_budget.reserved_bytes(), plan.total_bytes());

        assert!(reassembler.accept_chunk(&first).expect("new chunk"));
        assert!(!reassembler.accept_chunk(&first).expect("duplicate chunk"));
        assert_eq!(
            byte_budget.reserved_bytes(),
            plan.total_bytes(),
            "a replay must neither extend nor reserve the session again"
        );
        drop(reassembler);
        assert_eq!(byte_budget.reserved_bytes(), 0);
    }

    #[test]
    fn sync_byte_budget_allows_two_sessions_then_recovers_on_drop() {
        let mut limits = limits();
        let (block_id, object) = block(GENESIS_BLOCK_ID, 1, 0x27);
        let request = request(SyncObjectSelector::Block { block_id });
        let plan = SyncResponsePlan::new(&request, vec![object], &limits).expect("response plan");
        let per_session = plan.total_bytes();
        limits.max_sync_session_bytes = per_session;
        let budget = Arc::new(
            SyncByteBudget::new(per_session.checked_mul(2).expect("budget product"))
                .expect("test byte budget"),
        );

        let first = SyncReassembler::try_new(plan.manifest().clone(), &limits, &budget, NodeId(2))
            .expect("first valid manifest")
            .expect("first session reservation");
        assert!(
            SyncReassembler::try_new(plan.manifest().clone(), &limits, &budget, NodeId(2))
                .expect("duplicate-peer valid manifest")
                .is_none(),
            "one peer cannot occupy more than one charged session"
        );
        let second = SyncReassembler::try_new(plan.manifest().clone(), &limits, &budget, NodeId(3))
            .expect("second valid manifest")
            .expect("second session reservation");
        assert!(
            SyncReassembler::try_new(plan.manifest().clone(), &limits, &budget, NodeId(4))
                .expect("third valid manifest")
                .is_none(),
            "third session must shed without waiting"
        );
        assert_eq!(budget.reserved_bytes(), per_session * 2);

        drop(first);
        let replacement =
            SyncReassembler::try_new(plan.manifest().clone(), &limits, &budget, NodeId(2))
                .expect("replacement valid manifest")
                .expect("released capacity must be reusable");
        assert_eq!(budget.reserved_bytes(), per_session * 2);

        drop(replacement);
        drop(second);
        assert_eq!(budget.reserved_bytes(), 0);
    }

    #[test]
    fn outbound_byte_lease_releases_unused_maximum() {
        let budget = Arc::new(SyncByteBudget::new(8_192).expect("test byte budget"));
        let mut lease = budget
            .try_reserve(NodeId(2), 4_096)
            .expect("maximum reservation");

        lease.shrink_to(1_024).expect("actual response size");
        assert_eq!(budget.reserved_bytes(), 1_024);

        drop(lease);
        assert_eq!(budget.reserved_bytes(), 0);
    }

    #[test]
    fn block_signature_verification_is_deferred_to_the_runtime_import_boundary() {
        let limits = limits();
        let key = Ed25519KeyPair::from_seed([0x41; 32]).expect("transaction key");
        let mut transaction = key
            .sign_transfer(UnsignedTransfer {
                chain_id: ChainId([0x11; 32]),
                sender_public_key: key.public_key(),
                recipient: Address32([0x42; 32]),
                amount: Amount(1),
                nonce: Nonce(0),
                valid_until_height: 2,
                memo: Vec::new(),
            })
            .expect("signed transaction");
        transaction.signature.0[0] ^= 0xff;
        let transaction_id = crypto::transaction_id(&transaction).expect("transaction ID");
        let body = BlockBody(vec![transaction]);
        let header = BlockHeader {
            chain_id: ChainId([0x11; 32]),
            genesis_hash: Hash32([0x12; 32]),
            epoch: 7,
            height: 1,
            parent_block_id: GENESIS_BLOCK_ID,
            tx_count: 1,
            tx_root: crypto::tx_root(&[transaction_id]).expect("transaction root"),
            state_root: Hash32([0x43; 32]),
            body_bytes: u32::try_from(types::strict_encode(&body).expect("block body").len())
                .expect("block body length"),
        };
        let block_id = block_id(&header).expect("block ID");
        let object = AvailableObject {
            object_ref: ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32(block_id.0),
            },
            canonical_bytes: types::strict_encode(&FullBlock { header, body }).expect("full block"),
        };
        let request = request(SyncObjectSelector::Block { block_id });
        let plan = SyncResponsePlan::new(&request, vec![object], &limits)
            .expect("trusted local source plan");
        let reassembler = complete_reassembler(&plan, &limits);

        let response = reassembler
            .finish(&request)
            .expect("framing layer defers block execution validation");
        assert_eq!(response.objects.len(), 1);
    }

    #[test]
    fn reassembler_rejects_rehashed_tampering_and_noncanonical_tiny_chunks() {
        let limits = limits();
        let (block_id, object) = block(GENESIS_BLOCK_ID, 1, 0x22);
        let request = request(SyncObjectSelector::Block { block_id });
        let plan = SyncResponsePlan::new(&request, vec![object], &limits).expect("response plan");

        let mut tampered_chunks = plan.chunks().expect("response chunks");
        tampered_chunks[0].chunk_bytes[0] ^= 0xff;
        tampered_chunks[0].chunk_hash = sync_chunk_hash(
            tampered_chunks[0].object_id,
            tampered_chunks[0].chunk_index,
            &tampered_chunks[0].chunk_bytes,
        )
        .expect("tampered chunk hash");
        let byte_budget = Arc::new(
            SyncByteBudget::new(limits.max_sync_session_bytes * 2).expect("test byte budget"),
        );
        let mut reassembler =
            SyncReassembler::try_new(plan.manifest().clone(), &limits, &byte_budget, NodeId(2))
                .expect("valid manifest")
                .expect("available byte budget");
        for chunk in tampered_chunks {
            reassembler
                .accept_chunk(&chunk)
                .expect("per-chunk hashes remain valid");
        }
        let rejection = reassembler
            .finish(&request)
            .err()
            .expect("full-object tampering must be rejected");
        assert!(rejection.to_string().contains("length/full hash mismatch"));

        let mut tiny_chunk_manifest = plan.manifest().clone();
        let entry = &mut tiny_chunk_manifest.entries[0];
        entry.chunk_size = 1;
        entry.chunk_count = u32::try_from(entry.total_bytes).expect("test object length");
        let rejection =
            SyncReassembler::try_new(tiny_chunk_manifest, &limits, &byte_budget, NodeId(2))
                .err()
                .expect("noncanonical tiny chunks must be rejected");
        assert!(rejection.to_string().contains("non-canonical chunk size"));
    }

    #[test]
    fn response_plan_rejects_objects_outside_the_requested_projection() {
        let limits = limits();
        let (requested_id, _) = block(GENESIS_BLOCK_ID, 1, 0x23);
        let (_, different_object) = block(GENESIS_BLOCK_ID, 1, 0x24);
        let request = request(SyncObjectSelector::Block {
            block_id: requested_id,
        });

        let rejection = SyncResponsePlan::new(&request, vec![different_object], &limits)
            .err()
            .expect("mismatched source projection must be rejected");
        assert!(
            rejection
                .to_string()
                .contains("BLOCK response projection mismatch")
        );
    }

    #[test]
    fn finish_binds_manifest_scope_and_selector_to_the_original_request() {
        let limits = limits();
        let (block_id, object) = block(GENESIS_BLOCK_ID, 1, 0x25);
        let request = request(SyncObjectSelector::Block { block_id });
        let plan = SyncResponsePlan::new(&request, vec![object], &limits).expect("response plan");

        let mut different_scope = request.clone();
        different_scope.scope.sync_session_id = Hash32([0x26; 32]);
        let rejection = complete_reassembler(&plan, &limits)
            .finish(&different_scope)
            .err()
            .expect("request scope mismatch must be rejected");
        assert!(rejection.to_string().contains("does not match its request"));

        let mut different_selector = request.clone();
        different_selector.selector = SyncObjectSelector::BlockAncestry {
            head_block_id: block_id,
            stop_block_id_exclusive: Some(GENESIS_BLOCK_ID),
            max_blocks: 1,
        };
        let rejection = complete_reassembler(&plan, &limits)
            .finish(&different_selector)
            .err()
            .expect("request selector mismatch must be rejected");
        assert!(rejection.to_string().contains("does not match its request"));
    }
}
