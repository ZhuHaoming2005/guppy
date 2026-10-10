//! Established authenticated sessions, batching, ordering and backpressure.

mod established;
mod outbound;

pub(crate) use outbound::QueuedBody;
pub use outbound::{
    CanonicalTransactionBatch, PeerOutboundReceiver, PeerOutboundSender, control_body,
    peer_outbound_queue, transaction_batch_body, transaction_result_batch_body,
};
use outbound::{member, sync_scope, validate_protocol_payload};

use std::sync::Arc;

use borsh::{BorshDeserialize, BorshSerialize};
use consensus_api::ProtocolCodec;
use crypto::{
    Ed25519KeyPair, MessageAuthenticator, PairwiseDomain, PairwiseMacKey, X25519Secret,
    derive_pairwise_hmac_key, message_id_from_canonical_core_bytes, payload_hash, sync_chunk_hash,
    validate_genesis_context, verify_protocol_authentication,
};
use prost::encoding;
use tokio::sync::mpsc::{self, Receiver, Sender, error::TryRecvError, error::TrySendError};
use types::{
    ActionObjectKind, ActionObjectRef, AuthKind, Close, ConsensusCriticalLimits,
    ConsensusPositionKind, GenesisContext, Hash32, MessageAck, MessageId, NodeId, Ping, Pong,
    ProtocolMessage, ProtocolMessageCore, SyncCancel, SyncChunk, SyncComplete, SyncError,
    SyncManifestCore, SyncRequestCore, SyncScope, TransportError as DomainTransportError,
    TxGossipResult, Validate, ValidationError, strict_decode, strict_encode,
};
use wire::{
    ConnectionBody, ConnectionFrame, ConnectionPhase, ProtocolFrame, SessionBody, SessionFrame,
    SyncFrame, TransactionFrame, TransportControl,
};

use crate::{EstablishedHandshake, FrameLimits, TransportError};

const MAX_PROTOCOL_CORE_BYTES: usize = 4 * 1024;
const MAX_CONTROL_BODY_BYTES: usize = 64 * 1024;
const SYNC_CONTROL_BASE_BYTES: usize = 64 * 1024;
const SYNC_MANIFEST_ENTRY_HEADROOM: usize = 128;

/// Maximum canonical SYNC control bytes for the trusted manifest-entry bound.
///
/// # Errors
///
/// Rejects bounds that cannot be represented by this platform.
pub fn sync_control_max_bytes(limits: &ConsensusCriticalLimits) -> Result<usize, TransportError> {
    usize::try_from(limits.max_recovery_manifest_entries)
        .ok()
        .and_then(|entries| entries.checked_mul(SYNC_MANIFEST_ENTRY_HEADROOM))
        .and_then(|bytes| bytes.checked_add(SYNC_CONTROL_BASE_BYTES))
        .ok_or(TransportError::Limit("sync control bytes"))
}

/// Canonical coalesced transaction gossip body carried in transaction kind 1.
#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct TransactionBatch {
    /// Canonical signed-transfer encodings in producer order.
    pub transactions_borsh: Vec<Vec<u8>>,
}

impl Validate for TransactionBatch {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.transactions_borsh.is_empty() {
            return Err(ValidationError::Required {
                field: "TransactionBatch.transactions_borsh",
            });
        }
        if self.transactions_borsh.iter().any(Vec::is_empty) {
            return Err(ValidationError::Required {
                field: "TransactionBatch.transaction_borsh",
            });
        }
        Ok(())
    }
}

/// Canonical coalesced acknowledgement for one received transaction batch.
/// One kind-2 body consumes exactly one outbound queue slot and is acknowledged
/// atomically at the transport boundary.
#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct TransactionResultBatch {
    /// Results in the same order as the received candidate batch.
    pub results: Vec<TxGossipResult>,
}

impl Validate for TransactionResultBatch {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.results.is_empty() {
            return Err(ValidationError::Required {
                field: "TransactionResultBatch.results",
            });
        }
        for result in &self.results {
            result.validate()?;
        }
        Ok(())
    }
}

/// Local bounds for one coalesced transaction frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionBatchLimits {
    /// Maximum number of transactions in one frame.
    pub max_transactions: usize,
    /// Maximum sum of canonical signed-transfer bytes.
    pub max_transaction_bytes: usize,
}

/// One authenticated protocol input safe to hand to the consensus host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedProtocol {
    /// Recomputed message ID.
    pub message_id: MessageId,
    /// Fully verified common core, private bytes and auth tag.
    pub message: ProtocolMessage,
    /// Optional proposal-block sidecar verified after session authentication.
    pub sidecar: Option<ProtocolContentSidecar>,
    /// Codec-authorized forwarding can omit a return of this same payload.
    pub relay_payload: bool,
}

/// Host/transport proposal-block sidecar bound to one authenticated SEND.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolContentSidecar {
    /// Declared content object identity.
    pub object_ref: ActionObjectRef,
    /// Canonical object bytes. The receiver hashes these before caching.
    pub canonical_bytes: Arc<[u8]>,
}

/// Immutable outbound bytes whose core, payload hash and codec projection were checked once.
#[derive(Clone, Debug)]
pub struct CanonicalProtocolSend {
    core: ProtocolMessageCore,
    message_id: MessageId,
    core_bytes: Arc<[u8]>,
    payload: Arc<[u8]>,
    sidecar: Option<ProtocolContentSidecar>,
    sidecar_policy: consensus_api::SidecarPolicy,
    priority: bool,
    relay_payload: bool,
    ed25519_tag: Arc<std::sync::OnceLock<Vec<u8>>>,
    frame_content: Arc<crate::multiplex::SharedFrameContent>,
}

impl CanonicalProtocolSend {
    /// # Errors
    /// Rejects oversized, noncanonical or inconsistent core/payload pairs.
    pub fn new(
        core_bytes: Arc<[u8]>,
        payload: Arc<[u8]>,
        codec: &dyn ProtocolCodec,
        max_payload_bytes: usize,
    ) -> Result<Self, TransportError> {
        if payload.len() > max_payload_bytes {
            return Err(TransportError::Limit("protocol payload bytes"));
        }
        let core: ProtocolMessageCore = strict_decode(&core_bytes, MAX_PROTOCOL_CORE_BYTES)?;
        validate_protocol_payload(&core, &payload, false, codec)?;
        let message_id = message_id_from_canonical_core_bytes(&core_bytes)?;
        let sidecar_policy = codec.sidecar_policy(&core, &payload)?;
        let relay_payload = core.recipient.is_none() && codec.is_relay_payload(core.payload_kind);
        let priority = matches!(
            core.consensus_position.position_kind,
            ConsensusPositionKind::Control
        ) || codec.is_priority_payload(core.payload_kind);
        Ok(Self {
            core,
            message_id,
            core_bytes,
            payload,
            sidecar: None,
            sidecar_policy,
            priority,
            relay_payload,
            ed25519_tag: Arc::new(std::sync::OnceLock::new()),
            frame_content: Arc::default(),
        })
    }

    /// Attaches one `RegularBlock` sidecar that rides with this SEND.
    #[must_use]
    pub fn with_sidecar(mut self, sidecar: ProtocolContentSidecar) -> Self {
        self.frame_content = Arc::default();
        self.sidecar = Some(sidecar);
        self
    }

    #[must_use]
    pub fn without_sidecar(mut self) -> Self {
        if self.sidecar.take().is_some() {
            self.frame_content = Arc::default();
        }
        self
    }

    pub(crate) fn shared_frame_content(&self) -> Option<Arc<crate::multiplex::SharedFrameContent>> {
        // A pairwise MAC is recipient-specific. Only common Ed25519 bodies
        // share this encoding; session sequences and delta histories stay local.
        (self.core.auth_kind == AuthKind::Ed25519).then(|| Arc::clone(&self.frame_content))
    }

    #[must_use]
    pub fn sidecar(&self) -> Option<&ProtocolContentSidecar> {
        self.sidecar.as_ref()
    }

    pub(crate) fn is_large(&self) -> bool {
        use crate::multiplex::encoded_length_delimited_field_len;
        // Classify the complete protobuf body before queue admission or signing.
        let bytes_field = |tag, len| {
            if len == 0 {
                0
            } else {
                encoded_length_delimited_field_len(tag, len)
            }
        };
        let auth_tag_bytes = match self.core.auth_kind {
            AuthKind::Ed25519 => 64,
            AuthKind::PairwiseHmacSha256 => 32,
            AuthKind::AuthenticatedChannel => 0,
        };
        let sidecar_bytes = self.sidecar.as_ref().map_or(0, |sidecar| {
            bytes_field(4, sidecar.canonical_bytes.len())
                + encoding::uint32::encoded_len(5, &u32::from(sidecar.object_ref.object_kind as u8))
                + bytes_field(6, sidecar.object_ref.object_id.0.len())
        });
        let frame_bytes = bytes_field(1, self.core_bytes.len())
            + bytes_field(2, self.payload.len())
            + bytes_field(3, auth_tag_bytes)
            + sidecar_bytes;
        encoded_length_delimited_field_len(10, frame_bytes) > crate::multiplex::MESSAGE_QUANTUM
    }

    pub(crate) fn use_delta(&self) -> bool {
        // Small evidence partitions also repeat; votes and tiny blocks stay eager.
        !self.priority && self.payload.len() >= 1024
    }

    #[must_use]
    pub fn sidecar_policy(&self) -> &consensus_api::SidecarPolicy {
        &self.sidecar_policy
    }

    #[must_use]
    pub const fn core(&self) -> &ProtocolMessageCore {
        &self.core
    }

    #[must_use]
    pub const fn message_id(&self) -> MessageId {
        self.message_id
    }

    /// Scheduling priority is independent of the signed consensus coordinate.
    #[must_use]
    pub const fn is_priority(&self) -> bool {
        self.priority
    }

    /// A sidecar remains necessary even when the peer already owns the statement.
    #[must_use]
    pub fn relay_payload_hash(&self) -> Option<Hash32> {
        (self.relay_payload && self.sidecar.is_none()).then_some(self.core.payload_hash)
    }

    /// Pointer identity is sufficient because the checked bytes are immutable.
    #[must_use]
    pub fn shares_bytes(&self, core: &Arc<[u8]>, payload: &Arc<[u8]>) -> bool {
        Arc::ptr_eq(&self.core_bytes, core) && Arc::ptr_eq(&self.payload, payload)
    }
}

/// One strict synchronization object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyncEvent {
    /// Requester asks for one selector.
    Request(SyncRequestCore),
    /// Responder advertises bounded objects.
    Manifest(SyncManifestCore),
    /// Responder sends one hash-checked chunk.
    Chunk(SyncChunk),
    /// Requester confirms object validation.
    Complete(SyncComplete),
    /// Requester cancels.
    Cancel(SyncCancel),
    /// Responder reports an error.
    Error(SyncError),
}

/// One strict transport-only control.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlEvent {
    /// Protocol-message acknowledgement.
    MessageAck(MessageAck),
    /// Liveness probe.
    Ping(Ping),
    /// Liveness response.
    Pong(Pong),
    /// Graceful close.
    Close(Close),
    /// Explicit stable transport error.
    Error(DomainTransportError),
}

/// Output of inbound framing, identity, sequence and authentication checks.
/// A synchronization chunk's declared hash is verified exactly once by the
/// bounded reassembler when it consumes the chunk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InboundEvent {
    /// Consensus protocol message.
    Protocol(AuthenticatedProtocol),
    /// Bounded canonical-byte candidates for the admission verifier/cache.
    TransactionCandidates(Vec<Vec<u8>>),
    /// One atomic, bounded transaction-gossip result batch.
    TransactionResults(Vec<TxGossipResult>),
    /// Necessary sync control or data. Chunk bytes are outer-authenticated and
    /// budget-checked here; their declared content hash remains untrusted until
    /// bounded reassembly.
    Sync(SyncEvent),
    /// Transport control.
    Control(ControlEvent),
}

/// One outer-validated inbound frame whose transaction-candidate body may be
/// decoded by the dedicated admission worker. Deferring only kind-1
/// transaction frames lets the ordered session reader continue servicing
/// consensus/control traffic when that worker is saturated.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum AcceptedInbound {
    Pending,
    Event(InboundEvent),
    TransactionCandidates(DeferredTransactionCandidates),
}

/// Session-bound raw transaction-candidate body accepted after wire, session,
/// and sequence validation but before its inner Borsh batch is allocated.
#[derive(Debug)]
pub(crate) struct DeferredTransactionCandidates {
    frame: TransactionFrame,
    max_item_bytes: usize,
    batch_limits: TransactionBatchLimits,
}

impl DeferredTransactionCandidates {
    /// Strictly decodes the already outer-validated candidate batch.
    pub(crate) fn decode(self) -> Result<InboundEvent, TransportError> {
        decode_transaction_candidates(&self.frame, self.max_item_bytes, self.batch_limits)
    }
}

/// Immutable chain/peer authenticator for protocol messages.
#[derive(Clone)]
pub struct SessionAuthenticator {
    genesis: Arc<GenesisContext>,
    genesis_hash: Hash32,
    local_node_id: NodeId,
    remote_node_id: NodeId,
    remote_signing_key: types::Ed25519PublicKey,
    signing_key: Arc<Ed25519KeyPair>,
    outbound_pairwise_key: Arc<PairwiseMacKey>,
    inbound_pairwise_key: Arc<PairwiseMacKey>,
}

impl core::fmt::Debug for SessionAuthenticator {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SessionAuthenticator")
            .field("local_node_id", &self.local_node_id)
            .field("remote_node_id", &self.remote_node_id)
            .finish_non_exhaustive()
    }
}

impl SessionAuthenticator {
    /// Binds both local private keys and the remote member to trusted genesis.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid genesis, unknown/self peers or key mismatch.
    pub fn new(
        genesis: Arc<GenesisContext>,
        local_node_id: NodeId,
        remote_node_id: NodeId,
        signing_key: Arc<Ed25519KeyPair>,
        agreement_secret: &X25519Secret,
    ) -> Result<Self, TransportError> {
        Self::new_with_derivation_observer(
            genesis,
            local_node_id,
            remote_node_id,
            signing_key,
            agreement_secret,
            || {},
        )
    }

    fn new_with_derivation_observer(
        genesis: Arc<GenesisContext>,
        local_node_id: NodeId,
        remote_node_id: NodeId,
        signing_key: Arc<Ed25519KeyPair>,
        agreement_secret: &X25519Secret,
        mut on_pairwise_derivation: impl FnMut(),
    ) -> Result<Self, TransportError> {
        let genesis_hash = validate_genesis_context(&genesis)?;
        if local_node_id == remote_node_id {
            return Err(TransportError::Domain("self session"));
        }
        let local = member(&genesis, local_node_id)
            .ok_or(TransportError::Domain("local committee member"))?;
        let remote = member(&genesis, remote_node_id)
            .ok_or(TransportError::Domain("remote committee member"))?;
        if local.ed25519_public_key != signing_key.public_key()
            || local.x25519_public_key != agreement_secret.public_key()
        {
            return Err(TransportError::Domain("local session keys"));
        }
        let remote_signing_key = remote.ed25519_public_key;
        let pairwise_domain = |sender, recipient| PairwiseDomain {
            genesis_hash,
            membership_hash: genesis.genesis.membership_hash,
            epoch: genesis.manifest.epoch,
            protocol_id: genesis.manifest.protocol_id,
            sender,
            recipient,
        };
        on_pairwise_derivation();
        let outbound_pairwise_key = Arc::new(derive_pairwise_hmac_key(
            agreement_secret,
            &remote.x25519_public_key,
            pairwise_domain(local_node_id, remote_node_id),
        )?);
        on_pairwise_derivation();
        let inbound_pairwise_key = Arc::new(derive_pairwise_hmac_key(
            agreement_secret,
            &remote.x25519_public_key,
            pairwise_domain(remote_node_id, local_node_id),
        )?);
        Ok(Self {
            genesis,
            genesis_hash,
            local_node_id,
            remote_node_id,
            remote_signing_key,
            signing_key,
            outbound_pairwise_key,
            inbound_pairwise_key,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_counting_pairwise_derivations(
        genesis: Arc<GenesisContext>,
        local_node_id: NodeId,
        remote_node_id: NodeId,
        signing_key: Arc<Ed25519KeyPair>,
        agreement_secret: &X25519Secret,
        on_pairwise_derivation: impl FnMut(),
    ) -> Result<Self, TransportError> {
        Self::new_with_derivation_observer(
            genesis,
            local_node_id,
            remote_node_id,
            signing_key,
            agreement_secret,
            on_pairwise_derivation,
        )
    }

    /// Builds and authenticates one outbound protocol frame after strict codec
    /// projection.
    ///
    /// # Errors
    ///
    /// Returns an error for a foreign domain/direction, non-canonical payload,
    /// codec rejection, or cryptographic failure.
    pub fn protocol_body(
        &self,
        send: &CanonicalProtocolSend,
    ) -> Result<SessionBody, TransportError> {
        let core = send.core();
        self.validate_protocol_domain(core, true)?;
        let id = send.message_id();
        let auth_tag = match core.auth_kind {
            AuthKind::Ed25519 => send
                .ed25519_tag
                .get_or_init(|| self.signing_key.sign(id.as_bytes()).0.to_vec())
                .clone(),
            AuthKind::PairwiseHmacSha256 => self.outbound_pairwise_key.sign(&id).to_vec(),
            AuthKind::AuthenticatedChannel => Vec::new(),
        };
        let (content_attachment, content_object_kind, content_object_id) = match send.sidecar() {
            Some(sidecar) => (
                prost::bytes::Bytes::from_owner(Arc::clone(&sidecar.canonical_bytes)),
                Some(u32::from(sidecar.object_ref.object_kind as u8)),
                sidecar.object_ref.object_id.0.to_vec(),
            ),
            None => (prost::bytes::Bytes::new(), None, Vec::new()),
        };
        Ok(SessionBody::Protocol(ProtocolFrame {
            message_core_borsh: prost::bytes::Bytes::from_owner(Arc::clone(&send.core_bytes)),
            payload_borsh: prost::bytes::Bytes::from_owner(Arc::clone(&send.payload)),
            auth_tag,
            content_attachment,
            content_object_kind,
            content_object_id,
        }))
    }

    fn verify_protocol(
        &self,
        frame: ProtocolFrame,
        codec: &dyn ProtocolCodec,
        max_payload_bytes: usize,
    ) -> Result<AuthenticatedProtocol, TransportError> {
        let core: ProtocolMessageCore =
            strict_decode(&frame.message_core_borsh, MAX_PROTOCOL_CORE_BYTES)?;
        self.validate_protocol_domain(&core, false)?;
        if frame.payload_borsh.len() > max_payload_bytes {
            return Err(TransportError::Limit("protocol payload bytes"));
        }
        let computed = message_id_from_canonical_core_bytes(&frame.message_core_borsh)?;
        let authenticator = match core.auth_kind {
            AuthKind::Ed25519 => MessageAuthenticator::Ed25519(&self.remote_signing_key),
            AuthKind::PairwiseHmacSha256 => {
                MessageAuthenticator::Pairwise(&self.inbound_pairwise_key)
            }
            AuthKind::AuthenticatedChannel => MessageAuthenticator::AuthenticatedChannel,
        };
        let signature = verify_protocol_authentication(
            core.auth_kind,
            computed,
            &frame.auth_tag,
            authenticator,
        )?;
        let sidecar_ref = usize::try_from(
            self.genesis
                .genesis
                .consensus_critical_limits
                .max_sync_object_bytes,
        )
        .ok()
        .and_then(|max_object_bytes| protocol_sidecar_ref(&frame, max_object_bytes));
        // Authenticate the signed declared payload hash before asking a
        // protocol codec to allocate or walk the private payload tree.
        let payload = crypto::HashedProtocolPayload::new(&frame.payload_borsh)?;
        if payload.hash() != core.payload_hash {
            return Err(TransportError::Domain("protocol payload hash"));
        }
        let (message, object_refs) = codec.validate_received_message(
            core,
            &payload,
            frame.auth_tag,
            signature.as_ref(),
            sidecar_ref.is_some(),
        )?;
        let sidecar = sidecar_ref
            .filter(|object_ref| object_refs.contains(object_ref))
            .map(|object_ref| ProtocolContentSidecar {
                object_ref,
                canonical_bytes: Arc::from(frame.content_attachment.as_ref()),
            });
        Ok(AuthenticatedProtocol {
            message_id: computed,
            relay_payload: message.core.recipient.is_none()
                && codec.is_relay_payload(message.core.payload_kind),
            message,
            sidecar,
        })
    }

    fn validate_protocol_domain(
        &self,
        core: &ProtocolMessageCore,
        outbound: bool,
    ) -> Result<(), TransportError> {
        let (sender, recipient) = if outbound {
            (self.local_node_id, self.remote_node_id)
        } else {
            (self.remote_node_id, self.local_node_id)
        };
        if core.chain_id != self.genesis.genesis.chain_id
            || core.genesis_hash != self.genesis_hash
            || core.protocol_id != self.genesis.manifest.protocol_id
            || core.epoch != self.genesis.manifest.epoch
            || core.membership_hash != self.genesis.genesis.membership_hash
            || core.sender != sender
        {
            return Err(TransportError::Domain("protocol common core"));
        }
        match core.auth_kind {
            AuthKind::Ed25519 if core.recipient.is_none() => Ok(()),
            AuthKind::PairwiseHmacSha256 | AuthKind::AuthenticatedChannel
                if core.recipient == Some(recipient) =>
            {
                Ok(())
            }
            _ => Err(TransportError::Domain("protocol recipient")),
        }
    }
}

/// Authenticates a validator's protocol SEND back to itself without inventing
/// a remote connection. Chain/domain, canonical codec and cryptographic checks
/// are the same as the remote path.
pub struct LocalProtocolAuthenticator {
    genesis: Arc<GenesisContext>,
    genesis_hash: Hash32,
    local_node_id: NodeId,
    signing_key: Arc<Ed25519KeyPair>,
    self_pairwise_key: Arc<PairwiseMacKey>,
}

/// Immutable chain/direction validator for synchronization frames. Inbound
/// chunk content hashes are deliberately left to bounded reassembly so the hot
/// path never hashes the same bytes twice.
#[derive(Clone, Debug)]
pub struct SyncAuthenticator {
    genesis: Arc<GenesisContext>,
    genesis_hash: Hash32,
    handshake: EstablishedHandshake,
}

impl SyncAuthenticator {
    /// Binds synchronization to one trusted established peer direction.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid genesis or foreign/self handshake members.
    pub fn new(
        genesis: Arc<GenesisContext>,
        handshake: EstablishedHandshake,
    ) -> Result<Self, TransportError> {
        let genesis_hash = validate_genesis_context(&genesis)?;
        if handshake.local_node_id == handshake.remote_node_id
            || member(&genesis, handshake.local_node_id).is_none()
            || member(&genesis, handshake.remote_node_id).is_none()
        {
            return Err(TransportError::Domain("sync peer members"));
        }
        Ok(Self {
            genesis,
            genesis_hash,
            handshake,
        })
    }

    /// Encodes one strictly directed outbound synchronization event.
    ///
    /// # Errors
    ///
    /// Returns an error for a foreign domain/direction, invalid hash, or
    /// trusted genesis budget violation.
    pub fn outbound_body(&self, event: &SyncEvent) -> Result<SessionBody, TransportError> {
        self.validate(event, false)?;
        let (kind, body_borsh) = match event {
            SyncEvent::Request(value) => (1, strict_encode(value)?),
            SyncEvent::Manifest(value) => (2, strict_encode(value)?),
            SyncEvent::Chunk(value) => (3, strict_encode(value)?),
            SyncEvent::Complete(value) => (4, strict_encode(value)?),
            SyncEvent::Cancel(value) => (5, strict_encode(value)?),
            SyncEvent::Error(value) => (6, strict_encode(value)?),
        };
        Ok(SessionBody::Sync(SyncFrame {
            kind: Some(kind),
            body_borsh,
        }))
    }

    fn validate(&self, event: &SyncEvent, inbound: bool) -> Result<(), TransportError> {
        let scope = sync_scope(event);
        if scope.chain_id != self.genesis.genesis.chain_id
            || scope.genesis_hash != self.genesis_hash
            || scope.protocol_id != self.genesis.manifest.protocol_id
            || scope.epoch != self.genesis.manifest.epoch.0
            || scope.membership_hash != self.genesis.genesis.membership_hash
        {
            return Err(TransportError::Domain("sync chain/protocol"));
        }
        let requester_to_responder = matches!(
            event,
            SyncEvent::Request(_) | SyncEvent::Complete(_) | SyncEvent::Cancel(_)
        );
        let (actual_sender, actual_recipient) = if requester_to_responder {
            (scope.requester, scope.responder)
        } else {
            (scope.responder, scope.requester)
        };
        let (expected_sender, expected_recipient) = if inbound {
            (self.handshake.remote_node_id, self.handshake.local_node_id)
        } else {
            (self.handshake.local_node_id, self.handshake.remote_node_id)
        };
        if actual_sender != expected_sender || actual_recipient != expected_recipient {
            return Err(TransportError::Domain("sync direction"));
        }
        let limits = &self.genesis.genesis.consensus_critical_limits;
        match event {
            SyncEvent::Manifest(manifest) => manifest.validate_budgets(
                limits.max_recovery_manifest_entries,
                limits.max_sync_object_bytes,
                limits.max_sync_session_bytes,
                limits.max_sync_chunk_bytes,
            )?,
            SyncEvent::Chunk(chunk) => {
                if chunk.chunk_bytes.len() > limits.max_sync_chunk_bytes as usize
                    || (!inbound
                        && sync_chunk_hash(chunk.object_id, chunk.chunk_index, &chunk.chunk_bytes)?
                            != chunk.chunk_hash)
                {
                    return Err(TransportError::Domain("sync chunk hash/budget"));
                }
            }
            SyncEvent::Request(_)
            | SyncEvent::Complete(_)
            | SyncEvent::Cancel(_)
            | SyncEvent::Error(_) => {}
        }
        Ok(())
    }
}

impl core::fmt::Debug for LocalProtocolAuthenticator {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("LocalProtocolAuthenticator")
            .field("local_node_id", &self.local_node_id)
            .finish_non_exhaustive()
    }
}

impl LocalProtocolAuthenticator {
    /// Checks one host SEND before fanout; the result owns its shared canonical bytes.
    /// # Errors
    /// Rejects invalid codec projections or genesis payload-budget violations.
    pub fn prepare(
        &self,
        core: Arc<[u8]>,
        payload: Arc<[u8]>,
        codec: &dyn ProtocolCodec,
    ) -> Result<CanonicalProtocolSend, TransportError> {
        CanonicalProtocolSend::new(
            core,
            payload,
            codec,
            self.genesis
                .genesis
                .consensus_critical_limits
                .max_protocol_payload_bytes as usize,
        )
    }

    /// Binds a validator's private signing and agreement keys to its trusted
    /// committee entry.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid genesis, a non-member, or a key mismatch.
    pub fn new(
        genesis: Arc<GenesisContext>,
        local_node_id: NodeId,
        signing_key: Arc<Ed25519KeyPair>,
        agreement_secret: &X25519Secret,
    ) -> Result<Self, TransportError> {
        Self::new_with_derivation_observer(
            genesis,
            local_node_id,
            signing_key,
            agreement_secret,
            || {},
        )
    }

    fn new_with_derivation_observer(
        genesis: Arc<GenesisContext>,
        local_node_id: NodeId,
        signing_key: Arc<Ed25519KeyPair>,
        agreement_secret: &X25519Secret,
        mut on_pairwise_derivation: impl FnMut(),
    ) -> Result<Self, TransportError> {
        let genesis_hash = validate_genesis_context(&genesis)?;
        let local = member(&genesis, local_node_id)
            .ok_or(TransportError::Domain("local committee member"))?;
        if local.ed25519_public_key != signing_key.public_key()
            || local.x25519_public_key != agreement_secret.public_key()
        {
            return Err(TransportError::Domain("local protocol keys"));
        }
        on_pairwise_derivation();
        let self_pairwise_key = Arc::new(derive_pairwise_hmac_key(
            agreement_secret,
            &local.x25519_public_key,
            PairwiseDomain {
                genesis_hash,
                membership_hash: genesis.genesis.membership_hash,
                epoch: genesis.manifest.epoch,
                protocol_id: genesis.manifest.protocol_id,
                sender: local_node_id,
                recipient: local_node_id,
            },
        )?);
        Ok(Self {
            genesis,
            genesis_hash,
            local_node_id,
            signing_key,
            self_pairwise_key,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_counting_pairwise_derivations(
        genesis: Arc<GenesisContext>,
        local_node_id: NodeId,
        signing_key: Arc<Ed25519KeyPair>,
        agreement_secret: &X25519Secret,
        on_pairwise_derivation: impl FnMut(),
    ) -> Result<Self, TransportError> {
        Self::new_with_derivation_observer(
            genesis,
            local_node_id,
            signing_key,
            agreement_secret,
            on_pairwise_derivation,
        )
    }

    /// Validates and signs/MACs one local protocol SEND, returning the same
    /// capability type as authenticated remote input.
    ///
    /// Ed25519 broadcast keeps `recipient=None`. Pairwise HMAC and
    /// authenticated-channel SEND require `recipient=Some(local_node_id)`.
    ///
    /// # Errors
    ///
    /// Returns an error for foreign domain/direction, an oversized or
    /// non-canonical payload, codec rejection, or authentication failure.
    pub fn authenticate(
        &self,
        send: &CanonicalProtocolSend,
    ) -> Result<AuthenticatedProtocol, TransportError> {
        let core = send.core();
        if core.chain_id != self.genesis.genesis.chain_id
            || core.genesis_hash != self.genesis_hash
            || core.protocol_id != self.genesis.manifest.protocol_id
            || core.epoch != self.genesis.manifest.epoch
            || core.membership_hash != self.genesis.genesis.membership_hash
            || core.sender != self.local_node_id
        {
            return Err(TransportError::Domain("local protocol common core"));
        }
        match core.auth_kind {
            AuthKind::Ed25519 if core.recipient.is_none() => {}
            AuthKind::PairwiseHmacSha256 | AuthKind::AuthenticatedChannel
                if core.recipient == Some(self.local_node_id) => {}
            _ => return Err(TransportError::Domain("local protocol recipient")),
        }
        if send.payload.len()
            > self
                .genesis
                .genesis
                .consensus_critical_limits
                .max_protocol_payload_bytes as usize
        {
            return Err(TransportError::Limit("protocol payload bytes"));
        }
        let computed = send.message_id();
        let auth_tag = match core.auth_kind {
            AuthKind::Ed25519 => send
                .ed25519_tag
                .get_or_init(|| self.signing_key.sign(computed.as_bytes()).0.to_vec())
                .clone(),
            AuthKind::PairwiseHmacSha256 => self.self_pairwise_key.sign(&computed).to_vec(),
            AuthKind::AuthenticatedChannel => Vec::new(),
        };
        let message = ProtocolMessage {
            message_id: computed,
            core: core.clone(),
            payload_borsh: Arc::clone(&send.payload),
            auth_tag,
        };
        Ok(AuthenticatedProtocol {
            message_id: computed,
            message,
            sidecar: send.sidecar.clone(),
            relay_payload: send.relay_payload,
        })
    }
}

fn protocol_sidecar_ref(frame: &ProtocolFrame, max_object_bytes: usize) -> Option<ActionObjectRef> {
    if frame.content_attachment.is_empty() {
        return None;
    }
    if frame.content_attachment.len() > max_object_bytes {
        return None;
    }
    let kind = u8::try_from(frame.content_object_kind?).ok()?;
    if kind != ActionObjectKind::RegularBlock as u8 {
        return None;
    }
    let object_id: [u8; 32] = frame.content_object_id.as_slice().try_into().ok()?;
    Some(ActionObjectRef {
        object_kind: ActionObjectKind::RegularBlock,
        object_id: Hash32(object_id),
    })
}

#[cfg(test)]
mod sidecar_tests {
    use super::{ActionObjectKind, protocol_sidecar_ref};
    use wire::ProtocolFrame;

    fn sidecar_frame(bytes: usize) -> ProtocolFrame {
        ProtocolFrame {
            message_core_borsh: prost::bytes::Bytes::new(),
            payload_borsh: prost::bytes::Bytes::new(),
            auth_tag: Vec::new(),
            content_attachment: vec![7_u8; bytes].into(),
            content_object_kind: Some(u32::from(ActionObjectKind::RegularBlock as u8)),
            content_object_id: vec![0x11; 32],
        }
    }

    #[test]
    fn oversized_or_foreign_sidecar_is_dropped() {
        let frame = sidecar_frame(8);
        assert!(protocol_sidecar_ref(&frame, 4).is_none());
        assert!(protocol_sidecar_ref(&frame, 8).is_some());
        let mut foreign = sidecar_frame(4);
        foreign.content_object_kind = Some(99);
        assert!(protocol_sidecar_ref(&foreign, 4).is_none());
        let empty = ProtocolFrame {
            content_attachment: prost::bytes::Bytes::new(),
            ..sidecar_frame(4)
        };
        assert!(protocol_sidecar_ref(&empty, 4).is_none());
    }
}

/// Stateful established-session receiver. Any rejection is terminal for the
/// candidate session, so the sequence is consumed before semantic decoding.
pub struct EstablishedSession {
    genesis: Arc<GenesisContext>,
    handshake: EstablishedHandshake,
    authenticator: SessionAuthenticator,
    sync_authenticator: SyncAuthenticator,
    batch_limits: TransactionBatchLimits,
    frame_limits: FrameLimits,
    next_inbound_sequence: u64,
    fragments: crate::multiplex::InboundFragments,
}

impl core::fmt::Debug for EstablishedSession {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("EstablishedSession")
            .field("handshake", &self.handshake)
            .field("next_inbound_sequence", &self.next_inbound_sequence)
            .finish_non_exhaustive()
    }
}

fn decode_transaction_candidates(
    frame: &TransactionFrame,
    max_item_bytes: usize,
    batch_limits: TransactionBatchLimits,
) -> Result<InboundEvent, TransportError> {
    let maximum = batch_limits
        .max_transaction_bytes
        .checked_add(8 * batch_limits.max_transactions)
        .and_then(|value| value.checked_add(16))
        .ok_or(TransportError::Limit("transaction batch bytes"))?;
    let batch: TransactionBatch = strict_decode(&frame.body_borsh, maximum)?;
    if batch.transactions_borsh.len() > batch_limits.max_transactions {
        return Err(TransportError::Limit("transaction batch count"));
    }
    let mut total = 0_usize;
    for bytes in &batch.transactions_borsh {
        if bytes.len() > max_item_bytes {
            return Err(TransportError::Limit("transaction candidate bytes"));
        }
        total = total
            .checked_add(bytes.len())
            .ok_or(TransportError::Limit("transaction batch bytes"))?;
        if total > batch_limits.max_transaction_bytes {
            return Err(TransportError::Limit("transaction batch bytes"));
        }
    }
    Ok(InboundEvent::TransactionCandidates(
        batch.transactions_borsh,
    ))
}

#[cfg(test)]
#[test]
fn deferred_candidates_keep_structural_and_trusted_batch_limits() {
    for (transactions_borsh, valid) in [
        (vec![], false),
        (vec![vec![]], false),
        (vec![vec![1]; 3], false),
        (vec![vec![1; 4]], false),
        (vec![vec![1; 3]; 2], false),
        (vec![vec![1, 2, 3], vec![4, 5]], true),
    ] {
        let batch = TransactionBatch { transactions_borsh };
        let result = DeferredTransactionCandidates {
            frame: TransactionFrame {
                kind: Some(1),
                // Bypass encoding validation to exercise the deferred worker.
                body_borsh: (borsh::to_vec(&batch).unwrap()).into(),
            },
            max_item_bytes: 3,
            batch_limits: TransactionBatchLimits {
                max_transactions: 2,
                max_transaction_bytes: 5,
            },
        }
        .decode();
        if valid {
            assert_eq!(
                result.expect("exact item, count and byte limits are inclusive"),
                InboundEvent::TransactionCandidates(batch.transactions_borsh)
            );
        } else {
            assert!(
                result.is_err(),
                "invalid candidate batch accepted: {batch:?}"
            );
        }
    }
}

#[cfg(test)]
mod outbound_encoding_tests {
    use prost::Message as _;
    use types::{NodeId, SessionId};

    use super::outbound::{build_outbound_frame, outbound_frame_encoded_len};
    use super::*;

    #[test]
    fn borrowed_frame_lengths_match_prost_for_every_body_and_varint_boundary() {
        let handshake = EstablishedHandshake {
            local_node_id: NodeId(1),
            remote_node_id: NodeId(2),
            session_id: SessionId([7; 32]),
        };
        for length in [0, 1, 127, 128, 16_383, 16_384] {
            let bodies = [
                SessionBody::Protocol(ProtocolFrame::default()),
                SessionBody::Protocol(ProtocolFrame {
                    message_core_borsh: vec![7; length].into(),
                    payload_borsh: vec![8; length].into(),
                    auth_tag: vec![9; 64],
                    content_attachment: vec![10; length].into(),
                    content_object_kind: Some(1),
                    content_object_id: vec![11; 32],
                }),
                SessionBody::Transaction(TransactionFrame {
                    kind: Some(1),
                    body_borsh: (vec![9; length]).into(),
                }),
                SessionBody::Sync(SyncFrame {
                    kind: Some(3),
                    body_borsh: vec![9; length],
                }),
                SessionBody::Control(TransportControl {
                    kind: Some(1),
                    body_borsh: vec![9; length],
                }),
            ];
            for body in bodies {
                for sequence in [0, 127, 128, 16_383, 16_384, u64::MAX] {
                    let frame = build_outbound_frame(handshake, sequence, body.clone());
                    assert_eq!(
                        outbound_frame_encoded_len(handshake, sequence, &body),
                        frame.encode_to_vec().len(),
                        "body length {length}, sequence {sequence}"
                    );
                }
            }
        }
    }

    #[test]
    fn outbound_sequence_exhaustion_does_not_wrap() {
        let handshake = EstablishedHandshake {
            local_node_id: NodeId(1),
            remote_node_id: NodeId(2),
            session_id: SessionId([7; 32]),
        };
        let limits = FrameLimits {
            max_frame_bytes: 1024,
            wire: wire::WireAllocationLimits {
                max_protocol_payload_bytes: 1024,
                max_transaction_batch_bytes: 1024,
                max_transaction_result_batch_bytes: 1024,
                max_sync_chunk_bytes: 1024,
            },
        };
        let (sender, mut receiver) = peer_outbound_queue(handshake, limits, 3).unwrap();
        receiver.next_sequence = u64::MAX - 1;
        let ping = control_body(&ControlEvent::Ping(Ping { nonce: 7 })).unwrap();
        sender.try_send(ping.clone()).unwrap();
        let frame = receiver.try_recv().unwrap().unwrap();
        let Some(ConnectionBody::Session(frame)) = frame.body else {
            panic!("session frame")
        };
        assert_eq!(frame.frame_seq, Some(u64::MAX - 1));
        sender.try_send(ping).unwrap();
        assert!(matches!(
            receiver.try_recv(),
            Err(TransportError::SequenceExhausted)
        ));
    }
}
