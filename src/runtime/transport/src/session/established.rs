use super::outbound::{decode_control, transaction_batch_body, transaction_result_batch_max_bytes};
use super::{
    AcceptedInbound, Arc, ConnectionBody, ConnectionFrame, ConnectionPhase,
    DeferredTransactionCandidates, EstablishedHandshake, EstablishedSession, FrameLimits,
    GenesisContext, InboundEvent, ProtocolCodec, SessionAuthenticator, SessionBody,
    SyncAuthenticator, SyncEvent, SyncFrame, TransactionBatchLimits, TransactionFrame,
    TransactionResultBatch, TransportError, strict_decode, sync_control_max_bytes,
    validate_genesis_context,
};

impl EstablishedSession {
    /// Creates an inbound verifier only after the signed handshake completes.
    ///
    /// # Errors
    ///
    /// Returns an error for mismatched handshake/authenticator identity or
    /// invalid local batch/frame bounds.
    pub fn new(
        genesis: Arc<GenesisContext>,
        handshake: EstablishedHandshake,
        authenticator: SessionAuthenticator,
        batch_limits: TransactionBatchLimits,
        max_frame_bytes: usize,
    ) -> Result<Self, TransportError> {
        let genesis_hash = validate_genesis_context(&genesis)?;
        if authenticator.local_node_id != handshake.local_node_id
            || authenticator.remote_node_id != handshake.remote_node_id
            || authenticator.genesis_hash != genesis_hash
            || batch_limits.max_transactions == 0
            || batch_limits.max_transaction_bytes == 0
            || batch_limits.max_transactions
                > genesis
                    .genesis
                    .consensus_critical_limits
                    .max_transactions_per_block as usize
            || batch_limits.max_transaction_bytes
                > genesis.genesis.consensus_critical_limits.max_block_bytes as usize
            || max_frame_bytes == 0
        {
            return Err(TransportError::Domain("established session configuration"));
        }
        let mut frame_limits = FrameLimits::from_genesis(&genesis, max_frame_bytes);
        frame_limits.wire.max_transaction_batch_bytes = batch_limits
            .max_transaction_bytes
            .checked_add(8_usize.saturating_mul(batch_limits.max_transactions))
            .and_then(|value| value.checked_add(16))
            .ok_or(TransportError::Limit("transaction batch bytes"))?;
        frame_limits.wire.max_transaction_result_batch_bytes =
            transaction_result_batch_max_bytes(batch_limits.max_transactions)?;
        let sync_authenticator = SyncAuthenticator {
            genesis: Arc::clone(&genesis),
            genesis_hash,
            handshake,
        };
        Ok(Self {
            genesis,
            handshake,
            authenticator,
            sync_authenticator,
            batch_limits,
            frame_limits,
            next_inbound_sequence: 0,
            fragments: crate::multiplex::InboundFragments::default(),
        })
    }

    /// Returns frame limits for the associated byte-I/O adapter.
    #[must_use]
    pub const fn frame_limits(&self) -> FrameLimits {
        self.frame_limits
    }

    /// Accepts and authenticates one exact next frame.
    ///
    /// Synchronization chunk bytes have authenticated transport origin and
    /// trusted size bounds at this boundary, but the chunk's declared content
    /// hash is verified by the bounded reassembler that consumes the event.
    ///
    /// # Errors
    ///
    /// Returns an error for structural/allocation, session, sequence, strict
    /// decoding, identity, direction, signature/MAC, or codec failure. SYNC
    /// chunk content-hash mismatch is reported later by bounded reassembly.
    /// Treat every error here as terminal for this session.
    /// Returns `None` while a bounded fragmented body is incomplete.
    pub fn accept_inbound(
        &mut self,
        frame: ConnectionFrame,
        codec: &dyn ProtocolCodec,
    ) -> Result<Option<InboundEvent>, TransportError> {
        match self.accept_inbound_deferred_candidates(frame, codec)? {
            AcceptedInbound::Pending => Ok(None),
            AcceptedInbound::Event(event) => Ok(Some(event)),
            AcceptedInbound::TransactionCandidates(candidates) => candidates.decode().map(Some),
        }
    }

    /// Accepts one exact next frame while leaving a kind-1 transaction body
    /// opaque for the dedicated admission worker. Inbound SYNC chunk hashes
    /// remain deferred to bounded reassembly; other traffic is fully decoded
    /// and authenticated here.
    pub(crate) fn accept_inbound_deferred_candidates(
        &mut self,
        frame: ConnectionFrame,
        codec: &dyn ProtocolCodec,
    ) -> Result<AcceptedInbound, TransportError> {
        let Some(body) = self.accept_inbound_frame(frame)? else {
            return Ok(AcceptedInbound::Pending);
        };
        match body {
            SessionBody::Fragment(_) => unreachable!("nested fragments rejected by reassembly"),
            SessionBody::Protocol(frame) => Ok(AcceptedInbound::Event(InboundEvent::Protocol(
                self.authenticator.verify_protocol(
                    frame,
                    codec,
                    self.genesis
                        .genesis
                        .consensus_critical_limits
                        .max_protocol_payload_bytes as usize,
                )?,
            ))),
            SessionBody::Transaction(frame) if frame.kind == Some(1) => Ok(
                AcceptedInbound::TransactionCandidates(DeferredTransactionCandidates {
                    frame,
                    max_item_bytes: self.genesis.genesis.consensus_critical_limits.max_tx_bytes
                        as usize,
                    batch_limits: self.batch_limits,
                }),
            ),
            SessionBody::Transaction(frame) => {
                Ok(AcceptedInbound::Event(self.decode_transaction(&frame)?))
            }
            SessionBody::Sync(frame) => Ok(AcceptedInbound::Event(InboundEvent::Sync(
                self.decode_sync(&frame)?,
            ))),
            SessionBody::Control(frame) => Ok(AcceptedInbound::Event(InboundEvent::Control(
                decode_control(&frame)?,
            ))),
        }
    }

    pub(crate) fn accept_inbound_frame(
        &mut self,
        frame: ConnectionFrame,
    ) -> Result<Option<SessionBody>, TransportError> {
        frame.validate(ConnectionPhase::Established, self.frame_limits.wire)?;
        let Some(ConnectionBody::Session(session)) = frame.body else {
            return Err(TransportError::Domain(
                "handshake frame after establishment",
            ));
        };
        if session.session_id.as_slice() != self.handshake.session_id.as_bytes() {
            return Err(TransportError::Domain("session framing"));
        }
        let received = session
            .frame_seq
            .ok_or(TransportError::Domain("missing frame sequence"))?;
        if received != self.next_inbound_sequence {
            return Err(TransportError::Sequence {
                expected: self.next_inbound_sequence,
                received,
            });
        }
        self.next_inbound_sequence = self
            .next_inbound_sequence
            .checked_add(1)
            .ok_or(TransportError::SequenceExhausted)?;
        self.fragments.accept(
            session
                .body
                .ok_or(TransportError::Domain("missing session body"))?,
            self.frame_limits,
        )
    }

    /// Coalesces admission-prepared canonical transaction byte slices into one
    /// bounded gossip body. It deliberately performs no typed decoding or
    /// signature verification.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty/oversized batch or item. Canonicality and
    /// signatures remain the admission pool's single verification step.
    pub fn transaction_batch_body(
        &self,
        canonical_transactions: &[&[u8]],
    ) -> Result<SessionBody, TransportError> {
        transaction_batch_body(
            canonical_transactions,
            self.genesis.genesis.consensus_critical_limits.max_tx_bytes as usize,
            self.batch_limits,
        )
    }

    /// Returns a cloneable outbound synchronization authenticator bound to
    /// this exact established peer.
    #[must_use]
    pub fn sync_authenticator(&self) -> SyncAuthenticator {
        self.sync_authenticator.clone()
    }

    fn decode_transaction(&self, frame: &TransactionFrame) -> Result<InboundEvent, TransportError> {
        match frame.kind {
            Some(2) => {
                let maximum =
                    transaction_result_batch_max_bytes(self.batch_limits.max_transactions)?;
                let batch: TransactionResultBatch = strict_decode(&frame.body_borsh, maximum)?;
                if batch.results.len() > self.batch_limits.max_transactions {
                    return Err(TransportError::Limit("transaction result batch count"));
                }
                Ok(InboundEvent::TransactionResults(batch.results))
            }
            _ => Err(TransportError::Domain("transaction kind")),
        }
    }

    fn decode_sync(&self, frame: &SyncFrame) -> Result<SyncEvent, TransportError> {
        let maximum = sync_control_max_bytes(&self.genesis.genesis.consensus_critical_limits)?;
        let event = match frame.kind {
            Some(1) => SyncEvent::Request(strict_decode(&frame.body_borsh, maximum)?),
            Some(2) => SyncEvent::Manifest(strict_decode(&frame.body_borsh, maximum)?),
            Some(3) => SyncEvent::Chunk(strict_decode(
                &frame.body_borsh,
                maximum
                    .checked_add(
                        self.genesis
                            .genesis
                            .consensus_critical_limits
                            .max_sync_chunk_bytes as usize,
                    )
                    .ok_or(TransportError::Limit("sync chunk bytes"))?,
            )?),
            Some(4) => SyncEvent::Complete(strict_decode(&frame.body_borsh, maximum)?),
            Some(5) => SyncEvent::Cancel(strict_decode(&frame.body_borsh, maximum)?),
            Some(6) => SyncEvent::Error(strict_decode(&frame.body_borsh, maximum)?),
            _ => return Err(TransportError::Domain("sync kind")),
        };
        self.sync_authenticator.validate(&event, true)?;
        Ok(event)
    }
}
