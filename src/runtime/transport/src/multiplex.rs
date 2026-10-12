//! Bounded message fragmentation on the existing authenticated, sequenced stream.

use prost::{
    Message,
    bytes::Bytes,
    encoding::{encoded_len_varint, key_len},
};
use wire::{FrameContent, FrameFragment, SessionBody};

use crate::{FrameLimits, TransportError};

pub(crate) const MESSAGE_QUANTUM: usize = 16 * 1024;

#[derive(Debug, Default)]
pub(crate) struct SharedFrameContent {
    bytes: std::sync::OnceLock<std::sync::Arc<Bytes>>,
    delta: std::sync::OnceLock<crate::delta::DeltaTemplate>,
}

impl SharedFrameContent {
    #[cfg(test)]
    pub(crate) fn get(&self) -> Option<&std::sync::Arc<Bytes>> {
        self.bytes.get()
    }

    fn get_or_init(&self, encode: impl FnOnce() -> Bytes) -> std::sync::Arc<Bytes> {
        self.bytes
            .get_or_init(|| std::sync::Arc::new(encode()))
            .clone()
    }
}

pub(crate) fn small_protocol_payload(body: &SessionBody) -> Option<&Bytes> {
    match body {
        SessionBody::Protocol(frame)
            if frame.payload_borsh.len() >= 1024 && body.encoded_len() <= MESSAGE_QUANTUM =>
        {
            Some(&frame.payload_borsh)
        }
        _ => None,
    }
}

pub(crate) fn large_protocol(frame: &wire::ProtocolFrame) -> bool {
    encoded_length_delimited_field_len(10, frame.encoded_len()) > MESSAGE_QUANTUM
}

pub(crate) fn encoded_length_delimited_field_len(field_number: u32, bytes: usize) -> usize {
    key_len(field_number)
        .saturating_add(encoded_len_varint(u64::try_from(bytes).unwrap_or(u64::MAX)))
        .saturating_add(bytes)
}

pub(crate) fn lane(body: &SessionBody) -> usize {
    match body {
        SessionBody::Protocol(frame) if large_protocol(frame) => 1,
        SessionBody::Sync(_) => 1,
        SessionBody::Transaction(frame) if frame.kind == Some(1) => 2,
        SessionBody::Transaction(frame) if frame.body_borsh.len() > MESSAGE_QUANTUM => 1,
        SessionBody::Fragment(frame) => frame.lane as usize,
        _ => 0,
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum WriteCompletion {
    Protocol,
    ProtocolData,
    Candidates,
    Sync,
}

impl WriteCompletion {
    pub(crate) fn for_body(body: &SessionBody) -> Option<Self> {
        match body {
            SessionBody::Protocol(frame) if large_protocol(frame) => Some(Self::ProtocolData),
            SessionBody::Protocol(_) => Some(Self::Protocol),
            SessionBody::Transaction(frame) if frame.kind == Some(1) => Some(Self::Candidates),
            SessionBody::Sync(_) => Some(Self::Sync),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct OutboundFragments {
    bytes: Bytes,
    offset: usize,
    chunk_bytes: usize,
    decoded_bytes: u32,
    pub(crate) completion: Option<WriteCompletion>,
    pub(crate) deadline: tokio::time::Instant,
}

impl OutboundFragments {
    pub(crate) fn repeated_small(
        body: &SessionBody,
        content: Option<&std::sync::Arc<SharedFrameContent>>,
        limits: FrameLimits,
        encoder: &mut crate::delta::Encoder,
    ) -> Result<Option<Self>, TransportError> {
        let Some(payload) = small_protocol_payload(body) else {
            return Ok(None);
        };
        let Some(id) = encoder.small_reference(payload) else {
            return Ok(None);
        };
        let SessionBody::Protocol(frame) = body else {
            unreachable!("small protocol body");
        };
        let encode = || {
            Bytes::from(
                FrameContent {
                    body: Some(body.clone()),
                }
                .encode_to_vec(),
            )
        };
        let bytes = content.map_or_else(
            || std::sync::Arc::new(encode()),
            |content| content.get_or_init(encode),
        );
        let offset = body.encoded_len() - frame.encoded_len()
            + prost::encoding::bytes::encoded_len(1, &frame.message_core_borsh)
            + prost::encoding::key_len(2)
            + prost::encoding::encoded_len_varint(payload.len() as u64);
        let mut packed = Vec::new();
        crate::delta::write_literal(&mut packed, &bytes[..offset]);
        crate::delta::write_copy(&mut packed, id, 0, payload.len());
        crate::delta::write_literal(&mut packed, &bytes[offset + payload.len()..]);
        if packed.len().saturating_add(32) >= bytes.len() {
            return Ok(None);
        }
        let chunk_bytes = limits
            .wire
            .max_sync_chunk_bytes
            .min(MESSAGE_QUANTUM)
            .min(limits.max_frame_bytes.saturating_sub(128));
        if chunk_bytes == 0 {
            return Err(TransportError::Limit("fragment frame capacity"));
        }
        let decoded_bytes =
            u32::try_from(bytes.len()).map_err(|_| TransportError::Limit("fragment body bytes"))?;
        encoder.remember_small(payload.clone(), limits.max_frame_bytes)?;
        Ok(Some(Self {
            bytes: Bytes::from(packed),
            offset: 0,
            chunk_bytes,
            decoded_bytes,
            completion: WriteCompletion::for_body(body),
            deadline: tokio::time::Instant::now() + crate::bridge::frame_write_timeout(bytes.len()),
        }))
    }

    pub(crate) fn with_encoder(
        body: SessionBody,
        content: Option<&std::sync::Arc<SharedFrameContent>>,
        limits: FrameLimits,
        encoder: &mut crate::delta::Encoder,
    ) -> Result<Self, TransportError> {
        let reuse_history = matches!(body, SessionBody::Protocol(_));
        let completion = WriteCompletion::for_body(&body);
        let chunk_bytes = limits
            .wire
            .max_sync_chunk_bytes
            .min(MESSAGE_QUANTUM)
            .min(limits.max_frame_bytes.saturating_sub(128));
        if chunk_bytes == 0 {
            return Err(TransportError::Limit("fragment frame capacity"));
        }
        let encode = || Bytes::from(FrameContent { body: Some(body) }.encode_to_vec());
        let bytes = match content {
            Some(content) => content.get_or_init(encode),
            None => std::sync::Arc::new(encode()),
        };
        if bytes.len() > limits.max_frame_bytes || bytes.len() > u32::MAX as usize {
            return Err(TransportError::Limit("fragment body bytes"));
        }
        let deadline =
            tokio::time::Instant::now() + crate::bridge::frame_write_timeout(bytes.len());
        let (bytes, decoded_bytes) = if reuse_history {
            encoder.encode_shared(
                &bytes,
                limits.max_frame_bytes,
                content.as_ref().map(|content| &content.delta),
            )?
        } else {
            encoder.literal_shared(&bytes, limits.max_frame_bytes)?
        };
        Ok(Self {
            deadline,
            bytes,
            decoded_bytes,
            offset: 0,
            chunk_bytes,
            completion,
        })
    }

    pub(crate) fn next(&mut self, lane: usize) -> SessionBody {
        let end = self.bytes.len().min(self.offset + self.chunk_bytes);
        let frame = FrameFragment {
            lane: u32::try_from(lane).expect("three traffic lanes"),
            total_bytes: u32::try_from(self.bytes.len()).expect("bounded fragment body"),
            offset: u32::try_from(self.offset).expect("bounded fragment offset"),
            body_bytes: self.bytes.slice(self.offset..end),
            decoded_bytes: self.decoded_bytes,
        };
        self.offset = end;
        SessionBody::Fragment(frame)
    }

    pub(crate) fn complete(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

#[derive(Debug, Default)]
pub(crate) struct InboundFragments {
    lanes: [Option<IncomingBody>; 3],
    dictionaries: [crate::delta::Dictionary; 3],
}

#[derive(Debug)]
struct IncomingBody {
    total: usize,
    decoded_bytes: usize,
    bytes: Vec<u8>,
}

impl InboundFragments {
    pub(crate) fn accept(
        &mut self,
        body: SessionBody,
        limits: FrameLimits,
    ) -> Result<Option<SessionBody>, TransportError> {
        body.validate(limits.wire)?;
        let SessionBody::Fragment(fragment) = body else {
            if self.lanes[lane(&body)].is_some() {
                return Err(TransportError::Domain(
                    "interleaved body within traffic lane",
                ));
            }
            if let Some(payload) = small_protocol_payload(&body) {
                // A decoded payload can alias a larger wire buffer; retain only its bounded bytes.
                self.dictionaries[lane(&body)]
                    .remember(Bytes::copy_from_slice(payload), limits.max_frame_bytes)?;
            }
            return Ok(Some(body));
        };
        // Structural bounds run before this method; keep the allocation gate local too.
        let index =
            usize::try_from(fragment.lane).map_err(|_| TransportError::Limit("fragment lane"))?;
        let slot = self
            .lanes
            .get_mut(index)
            .ok_or(TransportError::Limit("fragment lane"))?;
        let total = fragment.total_bytes as usize;
        let decoded_bytes = fragment.decoded_bytes as usize;
        if total == 0
            || total > limits.max_frame_bytes
            || decoded_bytes > limits.max_frame_bytes
            || (decoded_bytes != 0 && decoded_bytes <= total)
        {
            return Err(TransportError::Limit("fragment body bytes"));
        }
        if slot.is_none() {
            if fragment.offset != 0 {
                return Err(TransportError::Domain("fragment start"));
            }
            *slot = Some(IncomingBody {
                total,
                decoded_bytes,
                bytes: Vec::with_capacity(total),
            });
        }
        let incoming = slot.as_mut().expect("initialized fragment body");
        if incoming.total != total
            || incoming.decoded_bytes != decoded_bytes
            || incoming.bytes.len() != fragment.offset as usize
            || incoming
                .bytes
                .len()
                .checked_add(fragment.body_bytes.len())
                .is_none_or(|end| end > total)
        {
            return Err(TransportError::Domain("fragment continuity"));
        }
        incoming.bytes.extend_from_slice(&fragment.body_bytes);
        if incoming.bytes.len() != total {
            return Ok(None);
        }
        let incoming = slot.take().expect("completed fragment body");
        let bytes = if decoded_bytes == 0 {
            Bytes::from(incoming.bytes)
        } else {
            self.dictionaries[index].decode(&incoming.bytes, decoded_bytes)?
        };
        let decoded = FrameContent::decode(bytes.clone())
            .map_err(|_| TransportError::Domain("fragment protobuf"))?;
        let body = decoded
            .body
            .ok_or(TransportError::Domain("fragment body"))?;
        if matches!(body, SessionBody::Fragment(_)) || lane(&body) != index {
            return Err(TransportError::Domain("fragment traffic lane"));
        }
        body.validate(limits.wire)?;
        self.dictionaries[index].remember(
            small_protocol_payload(&body).map_or(bytes, |payload| Bytes::copy_from_slice(payload)),
            limits.max_frame_bytes,
        )?;
        Ok(Some(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_repeats_compress_after_literal_sync_on_the_same_lane() {
        let sync = SessionBody::Sync(wire::SyncFrame {
            kind: Some(6),
            body_borsh: vec![2; 32768],
        });
        let protocol = SessionBody::Protocol(wire::ProtocolFrame {
            message_core_borsh: Bytes::from(vec![3; 128]),
            payload_borsh: Bytes::from(vec![7; 32768]),
            auth_tag: vec![9; 64],
            ..Default::default()
        });
        let mut encoder = crate::delta::Encoder::default();
        let mut incoming = InboundFragments::default();
        for (round, body) in [sync.clone(), protocol.clone(), sync, protocol]
            .into_iter()
            .enumerate()
        {
            let mut fragments =
                OutboundFragments::with_encoder(body.clone(), None, limits(), &mut encoder)
                    .unwrap();
            if matches!(body, SessionBody::Sync(_)) {
                assert_eq!(fragments.decoded_bytes, 0);
            }
            if round == 3 {
                assert_ne!(fragments.decoded_bytes, 0);
            }
            let mut restored = None;
            while !fragments.complete() {
                restored = incoming.accept(fragments.next(1), limits()).unwrap();
            }
            assert_eq!(restored, Some(body));
        }
    }

    #[test]
    fn small_references_survive_mixed_history_and_protobuf_length_boundaries() {
        for core_bytes in [127, 128, 256] {
            for payload_bytes in [1024, 3072, 15000] {
                let mut encoder = crate::delta::Encoder::default();
                let mut incoming = InboundFragments::default();
                let payload = Bytes::from(vec![7; payload_bytes]);
                let body = SessionBody::Protocol(wire::ProtocolFrame {
                    message_core_borsh: Bytes::from(vec![3; core_bytes]),
                    payload_borsh: payload.clone(),
                    auth_tag: vec![9; 64],
                    content_attachment: Bytes::from(vec![5; 128]),
                    content_object_kind: Some(1),
                    content_object_id: vec![6; 32],
                });
                encoder
                    .remember_small(payload.clone(), limits().max_frame_bytes)
                    .unwrap();
                assert_eq!(
                    incoming.accept(body.clone(), limits()).unwrap(),
                    Some(body.clone())
                );
                let large = SessionBody::Control(wire::TransportControl {
                    kind: Some(1),
                    body_borsh: vec![4; 32768],
                });
                let mut fragments =
                    OutboundFragments::with_encoder(large.clone(), None, limits(), &mut encoder)
                        .unwrap();
                let mut restored = None;
                while !fragments.complete() {
                    restored = incoming.accept(fragments.next(0), limits()).unwrap();
                }
                assert_eq!(restored, Some(large));
                let mut repeated = body.clone();
                let SessionBody::Protocol(frame) = &mut repeated else {
                    unreachable!();
                };
                frame.message_core_borsh = Bytes::from(vec![8; core_bytes + 1]);
                frame.auth_tag = vec![2; 32];
                let mut fragments =
                    OutboundFragments::repeated_small(&repeated, None, limits(), &mut encoder)
                        .unwrap()
                        .unwrap();
                let mut restored = None;
                while !fragments.complete() {
                    restored = incoming.accept(fragments.next(0), limits()).unwrap();
                }
                assert_eq!(restored, Some(repeated.clone()));
                assert_eq!(encoder.small_reference(&payload), Some(2));
                let mut fragments =
                    OutboundFragments::repeated_small(&repeated, None, limits(), &mut encoder)
                        .unwrap()
                        .unwrap();
                let mut restored = None;
                while !fragments.complete() {
                    restored = incoming.accept(fragments.next(0), limits()).unwrap();
                }
                assert_eq!(restored, Some(repeated));
            }
        }
    }

    fn limits() -> FrameLimits {
        FrameLimits {
            max_frame_bytes: 64 * 1024,
            wire: wire::WireAllocationLimits {
                max_protocol_payload_bytes: 64 * 1024,
                max_transaction_batch_bytes: 64 * 1024,
                max_transaction_result_batch_bytes: 64 * 1024,
                max_sync_chunk_bytes: 4096,
            },
        }
    }

    fn fragment(lane: u32, total_bytes: u32, offset: u32, bytes: &[u8]) -> SessionBody {
        SessionBody::Fragment(FrameFragment {
            lane,
            total_bytes,
            offset,
            body_bytes: Bytes::copy_from_slice(bytes),
            decoded_bytes: 0,
        })
    }

    #[test]
    fn lane_histories_survive_interleaving_and_reject_corrupt_expansion() {
        let bodies = [
            SessionBody::Control(wire::TransportControl {
                kind: Some(1),
                body_borsh: vec![1; 32 * 1024],
            }),
            SessionBody::Sync(wire::SyncFrame {
                kind: Some(6),
                body_borsh: vec![2; 32 * 1024],
            }),
            SessionBody::Transaction(wire::TransactionFrame {
                kind: Some(1),
                body_borsh: (vec![3; 32 * 1024]).into(),
            }),
        ];
        let mut encoders: [crate::delta::Encoder; 3] =
            std::array::from_fn(|_| crate::delta::Encoder::default());
        let mut incoming = InboundFragments::default();
        for round in 0..20 {
            let mut outgoing = std::array::from_fn::<_, 3, _>(|index| {
                OutboundFragments::with_encoder(
                    bodies[index].clone(),
                    None,
                    limits(),
                    &mut encoders[index],
                )
                .unwrap()
            });
            assert!(outgoing.iter().all(|body| body.decoded_bytes == 0));
            let mut completed = [false; 3];
            while !completed.into_iter().all(|value| value) {
                for index in 0..3 {
                    if completed[index] {
                        continue;
                    }
                    let fragment = outgoing[index].next(index);
                    if round > 0 {
                        let SessionBody::Fragment(mut corrupt) = fragment.clone() else {
                            unreachable!()
                        };
                        corrupt.decoded_bytes += 1;
                        assert!(
                            incoming.dictionaries[index]
                                .decode(&corrupt.body_bytes, corrupt.decoded_bytes as usize)
                                .is_err()
                        );
                        assert!(
                            InboundFragments::default()
                                .accept(SessionBody::Fragment(corrupt), limits())
                                .is_err()
                        );
                    }
                    if let Some(decoded) = incoming.accept(fragment, limits()).unwrap() {
                        assert_eq!(decoded, bodies[index]);
                        completed[index] = true;
                    }
                }
            }
        }
    }

    #[test]
    fn reassembly_rejects_bounds_discontinuity_interleaving_and_nested_fragments() {
        for body in [
            fragment(3, 4, 0, &[1]),
            fragment(0, 4, 1, &[1]),
            fragment(0, 65537, 0, &[1]),
            fragment(0, 1, 0, &[]),
            fragment(0, 1, 0, &[1, 2]),
        ] {
            assert!(InboundFragments::default().accept(body, limits()).is_err());
        }
        for continuation in [
            fragment(1, 4, 0, &[1]),
            fragment(1, 5, 1, &[1]),
            fragment(1, 4, 2, &[1]),
            SessionBody::Sync(wire::SyncFrame {
                kind: Some(6),
                body_borsh: vec![1],
            }),
        ] {
            let mut inbound = InboundFragments::default();
            assert!(
                inbound
                    .accept(fragment(1, 4, 0, &[1]), limits())
                    .unwrap()
                    .is_none()
            );
            assert!(inbound.accept(continuation, limits()).is_err());
        }
        let nested = FrameContent {
            body: Some(fragment(0, 4, 0, &[1])),
        }
        .encode_to_vec();
        assert!(
            InboundFragments::default()
                .accept(
                    fragment(0, u32::try_from(nested.len()).unwrap(), 0, &nested),
                    limits()
                )
                .is_err()
        );
        let wrong_lane = FrameContent {
            body: Some(SessionBody::Control(wire::TransportControl {
                kind: Some(2),
                body_borsh: vec![1],
            })),
        }
        .encode_to_vec();
        assert!(
            InboundFragments::default()
                .accept(
                    fragment(1, u32::try_from(wrong_lane.len()).unwrap(), 0, &wrong_lane),
                    limits()
                )
                .is_err()
        );
    }
}
