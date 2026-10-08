use super::{
    ActionObjectRef, ConnectionBody, ConnectionFrame, ControlEvent, EstablishedHandshake,
    FrameLimits, GenesisContext, MAX_CONTROL_BODY_BYTES, NodeId, ProtocolCodec,
    ProtocolMessageCore, Receiver, Sender, SessionBody, SessionFrame, SyncEvent, SyncScope,
    TransactionBatchLimits, TransactionFrame, TransactionResultBatch, TransportControl,
    TransportError, TryRecvError, TrySendError, TxGossipResult, encoded_len_varint, encoding,
    key_len, mpsc, payload_hash, strict_decode, strict_encode,
};
use crate::multiplex::{MESSAGE_QUANTUM, OutboundFragments, WriteCompletion};

#[derive(Debug)]
pub(crate) struct QueuedBody {
    pub(crate) body: SessionBody,
    pub(crate) content: Option<std::sync::Arc<std::sync::OnceLock<prost::bytes::Bytes>>>,
}

impl From<SessionBody> for QueuedBody {
    fn from(body: SessionBody) -> Self {
        Self {
            body,
            content: None,
        }
    }
}

/// Creates independently bounded priority, synchronization, and bulk lanes.
///
/// # Errors
/// Returns [`TransportError::Limit`] when fewer than three queue slots are supplied.
pub fn peer_outbound_queue(
    handshake: EstablishedHandshake,
    frame_limits: FrameLimits,
    bound: usize,
) -> Result<(PeerOutboundSender, PeerOutboundReceiver), TransportError> {
    if bound < 3 {
        return Err(TransportError::Limit("peer outbound queue"));
    }
    let (priority_bound, sync_bound, bulk_bound) = outbound_lane_bounds(bound);
    let (priority_sender, priority_receiver) = mpsc::channel(priority_bound);
    let (sync_sender, sync_receiver) = mpsc::channel(sync_bound);
    let (bulk_sender, bulk_receiver) = mpsc::channel(bulk_bound);
    Ok((
        PeerOutboundSender {
            priority_sender,
            sync_sender,
            bulk_sender,
            handshake,
            frame_limits,
        },
        PeerOutboundReceiver {
            priority_receiver,
            sync_receiver,
            bulk_receiver,
            handshake,
            next_sequence: 0,
            schedule_cursor: 0,
            pending: [None, None, None],
            byte_deficit: [0; 3],
            fragments: [None, None, None],
            encoders: std::array::from_fn(|_| crate::delta::Encoder::default()),
            frame_limits,
            completed: None,
            record_deadline: None,
        },
    ))
}

/// Cloneable producer for one peer's independently bounded priority, sync and
/// transaction-data lanes.
#[derive(Clone, Debug)]
pub struct PeerOutboundSender {
    priority_sender: Sender<QueuedBody>,
    sync_sender: Sender<QueuedBody>,
    bulk_sender: Sender<QueuedBody>,
    handshake: EstablishedHandshake,
    frame_limits: FrameLimits,
}

/// Unique consumer for one peer writer adapter. It selects a bounded weighted
/// lane before assigning the exact next wire sequence, so priority scheduling
/// cannot create sequence gaps or reorder an already-numbered stream.
#[derive(Debug)]
pub struct PeerOutboundReceiver {
    priority_receiver: Receiver<QueuedBody>,
    sync_receiver: Receiver<QueuedBody>,
    bulk_receiver: Receiver<QueuedBody>,
    handshake: EstablishedHandshake,
    pub(super) next_sequence: u64,
    schedule_cursor: usize,
    pending: [Option<QueuedBody>; 3],
    byte_deficit: [usize; 3],
    fragments: [Option<OutboundFragments>; 3],
    encoders: [crate::delta::Encoder; 3],
    frame_limits: FrameLimits,
    completed: Option<WriteCompletion>,
    record_deadline: Option<tokio::time::Instant>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutboundLane {
    Priority,
    Sync,
    Bulk,
}

impl OutboundLane {
    const fn index(self) -> usize {
        match self {
            Self::Priority => 0,
            Self::Sync => 1,
            Self::Bulk => 2,
        }
    }

    const fn quantum(self) -> usize {
        let shares = match self {
            Self::Priority => 4,
            Self::Sync => 2,
            Self::Bulk => 1,
        };
        OUTBOUND_BYTE_QUANTUM * shares
    }
}

const OUTBOUND_LANES: [OutboundLane; 3] = [
    OutboundLane::Priority,
    OutboundLane::Sync,
    OutboundLane::Bulk,
];

// Deficit round robin charges encoded bytes rather than frames. Consensus and
// control receive four byte shares, synchronization two, and transaction
// availability one. A small quantum bounds priority bursts while the deficit
// lets legal large frames make progress without starving smaller sync chunks.
const OUTBOUND_BYTE_QUANTUM: usize = 4 * 1024;

impl PeerOutboundSender {
    /// Returns currently available slots in the transaction-data lane.
    #[must_use]
    pub fn transaction_data_capacity(&self) -> usize {
        self.bulk_sender.capacity()
    }

    pub(crate) async fn reserve_protocol(
        &self,
        large: bool,
    ) -> Result<mpsc::Permit<'_, QueuedBody>, TransportError> {
        (if large {
            &self.sync_sender
        } else {
            &self.priority_sender
        })
        .reserve()
        .await
        .map_err(|_| TransportError::QueueClosed)
    }

    pub(crate) fn validate_protocol(&self, body: &SessionBody) -> Result<(), TransportError> {
        if !matches!(body, SessionBody::Protocol(_)) {
            return Err(TransportError::Domain("reserved protocol body"));
        }
        self.validate_body(body)
    }

    /// Reserves one bounded protocol slot before invoking the body builder.
    /// Queue saturation therefore performs no codec, hashing, signing, or MAC
    /// work and consumes no wire sequence.
    #[cfg(test)]
    pub(crate) fn try_send_protocol_with(
        &self,
        large: bool,
        build: impl FnOnce() -> Result<SessionBody, TransportError>,
    ) -> Result<(), TransportError> {
        let sender = if large {
            &self.sync_sender
        } else {
            &self.priority_sender
        };
        let permit = sender.try_reserve().map_err(|error| match error {
            TrySendError::Full(()) => TransportError::QueueFull,
            TrySendError::Closed(()) => TransportError::QueueClosed,
        })?;
        let body = build()?;
        if !matches!(body, SessionBody::Protocol(_)) {
            return Err(TransportError::Domain("reserved protocol body"));
        }
        self.validate_body(&body)?;
        if sender.is_closed() {
            return Err(TransportError::QueueClosed);
        }
        // The receiver can still close immediately after this check, just as
        // it can close immediately after an ordinary successful enqueue.
        permit.send(body.into());
        Ok(())
    }

    /// Reserves synchronization-lane capacity before building a body.
    /// Saturation therefore performs no strict encoding or chunk hashing.
    pub(crate) fn try_send_sync_with(
        &self,
        build: impl FnOnce() -> Result<SessionBody, TransportError>,
    ) -> Result<(), TransportError> {
        let permit = self
            .sync_sender
            .try_reserve()
            .map_err(|error| match error {
                TrySendError::Full(()) => TransportError::QueueFull,
                TrySendError::Closed(()) => TransportError::QueueClosed,
            })?;
        let body = build()?;
        if !matches!(body, SessionBody::Sync(_)) {
            return Err(TransportError::Domain("reserved sync body"));
        }
        self.validate_body(&body)?;
        if self.sync_sender.is_closed() {
            return Err(TransportError::QueueClosed);
        }
        permit.send(body.into());
        Ok(())
    }

    /// Attempts admission to the body's independently bounded traffic lane.
    /// Full/closed rejection does not consume a wire sequence.
    ///
    /// # Errors
    ///
    /// Returns an explicit full/closed error or a framing/sequence error.
    pub fn try_send(&self, body: SessionBody) -> Result<(), TransportError> {
        self.validate_body(&body)?;
        self.sender(outbound_lane(&body))
            .try_send(body.into())
            .map_err(|error| match error {
                TrySendError::Full(_) => TransportError::QueueFull,
                TrySendError::Closed(_) => TransportError::QueueClosed,
            })
    }

    /// Waits for bounded lane capacity without treating ordinary queue
    /// saturation as a session failure.
    ///
    /// # Errors
    ///
    /// Returns a framing error or `QueueClosed` when the unique writer ended.
    pub async fn send(&self, body: SessionBody) -> Result<(), TransportError> {
        self.validate_body(&body)?;
        self.sender(outbound_lane(&body))
            .send(body.into())
            .await
            .map_err(|_| TransportError::QueueClosed)
    }

    fn sender(&self, lane: OutboundLane) -> &Sender<QueuedBody> {
        match lane {
            OutboundLane::Priority => &self.priority_sender,
            OutboundLane::Sync => &self.sync_sender,
            OutboundLane::Bulk => &self.bulk_sender,
        }
    }

    fn validate_body(&self, body: &SessionBody) -> Result<(), TransportError> {
        if matches!(body, SessionBody::Fragment(_)) {
            return Err(TransportError::Domain("caller supplied transport fragment"));
        }
        body.validate(self.frame_limits.wire)?;
        // Queueing can reorder lanes and cross a protobuf varint boundary
        // before dequeue. Reserving the worst possible sequence width makes
        // admission a one-time capability check with no later size failure.
        if outbound_frame_encoded_len(self.handshake, u64::MAX, body)
            > self.frame_limits.max_frame_bytes
        {
            return Err(TransportError::Limit("connection frame bytes"));
        }
        Ok(())
    }
}

impl PeerOutboundReceiver {
    #[cfg(test)]
    pub(crate) fn prepared_lane_count(&self) -> usize {
        self.fragments
            .iter()
            .filter(|fragment| fragment.is_some())
            .count()
    }
    pub(crate) fn write_deadline(&self) -> Option<tokio::time::Instant> {
        self.record_deadline
    }
    pub(crate) fn take_write_completion(&mut self) -> Option<WriteCompletion> {
        self.completed.take()
    }
    pub(crate) fn close(&mut self) {
        self.priority_receiver.close();
        self.sync_receiver.close();
        self.bulk_receiver.close();
    }

    /// Non-blockingly receives the next weighted-byte-fair frame.
    ///
    /// # Errors
    ///
    /// Returns `QueueClosed` once all producer handles are gone.
    pub fn try_recv(&mut self) -> Result<Option<ConnectionFrame>, TransportError> {
        self.fill_pending();
        if self.pending.iter().all(Option::is_none) {
            return if self.all_receivers_closed() {
                Err(TransportError::QueueClosed)
            } else {
                Ok(None)
            };
        }

        let body = self.select_pending_body()?;
        self.frame(body).map(Some)
    }

    /// Waits asynchronously for the next weighted-byte-fair frame.
    ///
    /// # Errors
    ///
    /// Returns a terminal framing or sequence-exhaustion error.
    pub async fn recv(&mut self) -> Result<Option<ConnectionFrame>, TransportError> {
        loop {
            match self.try_recv() {
                Ok(Some(frame)) => return Ok(Some(frame)),
                Err(TransportError::QueueClosed) => return Ok(None),
                Err(error) => return Err(error),
                Ok(None) => {}
            }

            let received = tokio::select! {
                body = self.priority_receiver.recv(), if !self.priority_receiver.is_closed() => {
                    body.map(|body| (OutboundLane::Priority, body))
                }
                body = self.sync_receiver.recv(), if !self.sync_receiver.is_closed() => {
                    body.map(|body| (OutboundLane::Sync, body))
                }
                body = self.bulk_receiver.recv(), if !self.bulk_receiver.is_closed() => {
                    body.map(|body| (OutboundLane::Bulk, body))
                }
                else => None,
            };
            if let Some((lane, body)) = received {
                self.pending[lane.index()] = Some(body);
            }
        }
    }

    fn receiver(&mut self, lane: OutboundLane) -> &mut Receiver<QueuedBody> {
        match lane {
            OutboundLane::Priority => &mut self.priority_receiver,
            OutboundLane::Sync => &mut self.sync_receiver,
            OutboundLane::Bulk => &mut self.bulk_receiver,
        }
    }

    fn fill_pending(&mut self) {
        for lane in OUTBOUND_LANES {
            let index = lane.index();
            if self.pending[index].is_none() && self.fragments[index].is_none() {
                match self.receiver(lane).try_recv() {
                    Ok(body) => self.pending[index] = Some(body),
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => {
                        // An idle lane must not accumulate credit which could turn
                        // into an unbounded burst when traffic resumes.
                        self.byte_deficit[index] = 0;
                    }
                }
            }
            if self.pending[index].is_none()
                && let Some(fragments) = &mut self.fragments[index]
            {
                self.pending[index] = Some(fragments.next(index).into());
            }
        }
    }

    fn select_pending_body(&mut self) -> Result<SessionBody, TransportError> {
        'select: loop {
            for offset in 0..OUTBOUND_LANES.len() {
                let index = (self.schedule_cursor + offset) % OUTBOUND_LANES.len();
                let Some(body) = self.pending[index].as_ref() else {
                    continue;
                };
                let encoded_bytes = self.pending_frame_bytes(index, &body.body);
                if encoded_bytes <= self.byte_deficit[index] {
                    // Prepare only the selected lane. A ready vote/ACK must not
                    // wait for serialization or compression in another lane.
                    if self.fragments[index].is_none() && body.body.encoded_len() > MESSAGE_QUANTUM
                    {
                        let body = self.pending[index].take().expect("selected body");
                        let mut fragments = OutboundFragments::with_encoder(
                            body.body,
                            body.content,
                            self.frame_limits,
                            &mut self.encoders[index],
                        )?;
                        self.pending[index] = Some(fragments.next(index).into());
                        self.fragments[index] = Some(fragments);
                        continue 'select;
                    }
                    self.byte_deficit[index] -= encoded_bytes;
                    // Keep serving this lane while its byte share can pay for
                    // the next frame. Once it cannot, the scan advances to the
                    // other lanes before adding another round of credit.
                    self.schedule_cursor = index;
                    let body = self.pending[index]
                        .take()
                        .expect("selected pending outbound body");
                    self.record_deadline = self.fragments[index]
                        .as_ref()
                        .map(|fragment| fragment.deadline);
                    self.completed = match self.fragments[index].as_ref() {
                        Some(fragment) if fragment.complete() => self.fragments[index]
                            .take()
                            .and_then(|fragment| fragment.completion),
                        Some(_) => None,
                        None => WriteCompletion::for_body(&body.body),
                    };
                    return Ok(body.body);
                }
            }

            let rounds = self.rounds_until_progress();
            for (index, lane) in OUTBOUND_LANES.into_iter().enumerate() {
                if self.pending[index].is_some() {
                    self.byte_deficit[index] = self.byte_deficit[index]
                        .saturating_add(lane.quantum().saturating_mul(rounds));
                }
            }
        }
    }

    fn pending_frame_bytes(&self, index: usize, body: &SessionBody) -> usize {
        if self.fragments[index].is_none() && body.encoded_len() > MESSAGE_QUANTUM {
            // Reserve the first fragment's quantum before preparing a large body;
            // the exact encoded frame is charged after preparation.
            MESSAGE_QUANTUM.min(self.frame_limits.wire.max_sync_chunk_bytes) + 128
        } else {
            outbound_frame_encoded_len(self.handshake, u64::MAX, body)
        }
    }

    fn rounds_until_progress(&self) -> usize {
        OUTBOUND_LANES
            .into_iter()
            .enumerate()
            .filter_map(|(index, lane)| {
                let body = self.pending[index].as_ref()?;
                let encoded_bytes = self.pending_frame_bytes(index, &body.body);
                let missing = encoded_bytes.saturating_sub(self.byte_deficit[index]);
                Some(missing.div_ceil(lane.quantum()).max(1))
            })
            .min()
            .expect("at least one pending outbound body")
    }

    fn all_receivers_closed(&self) -> bool {
        self.priority_receiver.is_closed()
            && self.sync_receiver.is_closed()
            && self.bulk_receiver.is_closed()
    }

    fn frame(&mut self, body: SessionBody) -> Result<ConnectionFrame, TransportError> {
        let sequence = self.next_sequence;
        let next = sequence
            .checked_add(1)
            .ok_or(TransportError::SequenceExhausted)?;
        let frame = build_outbound_frame(self.handshake, sequence, body);
        self.next_sequence = next;
        Ok(frame)
    }
}

fn outbound_lane(body: &SessionBody) -> OutboundLane {
    match crate::multiplex::lane(body) {
        0 => OutboundLane::Priority,
        1 => OutboundLane::Sync,
        _ => OutboundLane::Bulk,
    }
}

pub(super) fn outbound_lane_bounds(bound: usize) -> (usize, usize, usize) {
    debug_assert!(bound >= 3);
    let priority = (bound / 2).max(1);
    let remaining = bound - priority;
    let sync = (remaining / 2).max(1);
    let bulk = (remaining - sync).max(1);
    (priority, sync, bulk)
}

pub(super) fn build_outbound_frame(
    handshake: EstablishedHandshake,
    sequence: u64,
    body: SessionBody,
) -> ConnectionFrame {
    ConnectionFrame {
        body: Some(ConnectionBody::Session(SessionFrame {
            session_id: handshake.session_id.0.to_vec(),
            frame_seq: Some(sequence),
            body: Some(body),
        })),
    }
}

pub(super) fn outbound_frame_encoded_len(
    handshake: EstablishedHandshake,
    sequence: u64,
    body: &SessionBody,
) -> usize {
    let session_len = encoded_length_delimited_field_len(3, handshake.session_id.0.len())
        .saturating_add(encoding::uint64::encoded_len(4, &sequence))
        .saturating_add(body.encoded_len());
    encoded_length_delimited_field_len(2, session_len)
}

pub(super) fn encoded_length_delimited_field_len(field_number: u32, bytes: usize) -> usize {
    key_len(field_number)
        .saturating_add(encoded_len_varint(u64::try_from(bytes).unwrap_or(u64::MAX)))
        .saturating_add(bytes)
}

/// Coalesces admission-prepared candidate bytes without decoding or verifying
/// transaction bodies. This is shared by established sessions and peer
/// writers so admission remains the sole transaction verifier.
///
/// # Errors
///
/// Returns an error for an empty/oversized item, count, aggregate, or encoded
/// batch.
pub fn transaction_batch_body(
    canonical_transactions: &[&[u8]],
    max_item_bytes: usize,
    limits: TransactionBatchLimits,
) -> Result<SessionBody, TransportError> {
    if max_item_bytes == 0
        || limits.max_transactions == 0
        || limits.max_transaction_bytes == 0
        || canonical_transactions.is_empty()
        || canonical_transactions.len() > limits.max_transactions
    {
        return Err(TransportError::Limit("transaction batch count"));
    }
    let mut total = 0_usize;
    for bytes in canonical_transactions {
        if bytes.is_empty() || bytes.len() > max_item_bytes {
            return Err(TransportError::Limit("transaction candidate bytes"));
        }
        total = total
            .checked_add(bytes.len())
            .ok_or(TransportError::Limit("transaction batch bytes"))?;
        if total > limits.max_transaction_bytes {
            return Err(TransportError::Limit("transaction batch bytes"));
        }
    }
    // These checks cover TransactionBatch::validate; serialize the same fields
    // from borrowed slices instead of copying each candidate.
    let body_borsh =
        borsh::to_vec(canonical_transactions).map_err(types::StrictBorshError::Encode)?;
    let envelope_limit = limits
        .max_transaction_bytes
        .checked_add(8_usize.saturating_mul(limits.max_transactions))
        .and_then(|value| value.checked_add(16))
        .ok_or(TransportError::Limit("transaction batch bytes"))?;
    if body_borsh.len() > envelope_limit {
        return Err(TransportError::Limit("transaction batch bytes"));
    }
    Ok(SessionBody::Transaction(TransactionFrame {
        kind: Some(1),
        body_borsh,
    }))
}

/// Encodes one bounded, atomic transaction-gossip result batch.
///
/// # Errors
///
/// Returns an error for an empty/oversized batch or invalid result code.
pub fn transaction_result_batch_body(
    results: &[TxGossipResult],
    max_results: usize,
) -> Result<SessionBody, TransportError> {
    if max_results == 0 || results.is_empty() || results.len() > max_results {
        return Err(TransportError::Limit("transaction result batch count"));
    }
    let batch = TransactionResultBatch {
        results: results.to_vec(),
    };
    let body_borsh = strict_encode(&batch)?;
    if body_borsh.len() > transaction_result_batch_max_bytes(max_results)? {
        return Err(TransportError::Limit("transaction result batch bytes"));
    }
    Ok(SessionBody::Transaction(TransactionFrame {
        kind: Some(2),
        body_borsh,
    }))
}

pub(super) fn transaction_result_batch_max_bytes(
    max_results: usize,
) -> Result<usize, TransportError> {
    max_results
        .checked_mul(40)
        .and_then(|value| value.checked_add(16))
        .ok_or(TransportError::Limit("transaction result batch bytes"))
}

/// Encodes one strict control event.
///
/// # Errors
///
/// Returns an error for an invalid stable control code.
pub fn control_body(event: &ControlEvent) -> Result<SessionBody, TransportError> {
    let (kind, body_borsh) = match event {
        ControlEvent::MessageAck(value) => (1, strict_encode(value)?),
        ControlEvent::Ping(value) => (2, strict_encode(value)?),
        ControlEvent::Pong(value) => (3, strict_encode(value)?),
        ControlEvent::Close(value) => (4, strict_encode(value)?),
        ControlEvent::Error(value) => (5, strict_encode(value)?),
    };
    Ok(SessionBody::Control(TransportControl {
        kind: Some(kind),
        body_borsh,
    }))
}

pub(super) fn decode_control(frame: &TransportControl) -> Result<ControlEvent, TransportError> {
    Ok(match frame.kind {
        Some(1) => {
            ControlEvent::MessageAck(strict_decode(&frame.body_borsh, MAX_CONTROL_BODY_BYTES)?)
        }
        Some(2) => ControlEvent::Ping(strict_decode(&frame.body_borsh, MAX_CONTROL_BODY_BYTES)?),
        Some(3) => ControlEvent::Pong(strict_decode(&frame.body_borsh, MAX_CONTROL_BODY_BYTES)?),
        Some(4) => ControlEvent::Close(strict_decode(&frame.body_borsh, MAX_CONTROL_BODY_BYTES)?),
        Some(5) => ControlEvent::Error(strict_decode(&frame.body_borsh, MAX_CONTROL_BODY_BYTES)?),
        _ => return Err(TransportError::Domain("control kind")),
    })
}

pub(super) fn validate_protocol_payload(
    core: &ProtocolMessageCore,
    payload: &[u8],
    extract_object_refs: bool,
    codec: &dyn ProtocolCodec,
) -> Result<Vec<ActionObjectRef>, TransportError> {
    if payload_hash(payload)? != core.payload_hash {
        return Err(TransportError::Domain("protocol payload hash"));
    }
    codec
        .validate_authenticated_payload(core, payload, extract_object_refs)
        .map_err(Into::into)
}

pub(super) fn sync_scope(event: &SyncEvent) -> &SyncScope {
    match event {
        SyncEvent::Request(value) => &value.scope,
        SyncEvent::Manifest(value) => &value.scope,
        SyncEvent::Chunk(value) => &value.scope,
        SyncEvent::Complete(value) => &value.scope,
        SyncEvent::Cancel(value) => &value.scope,
        SyncEvent::Error(value) => &value.scope,
    }
}

pub(super) fn member(genesis: &GenesisContext, node_id: NodeId) -> Option<&types::Member> {
    genesis
        .committee
        .members
        .binary_search_by_key(&node_id, |entry| entry.node_id)
        .ok()
        .map(|index| &genesis.committee.members[index])
}
