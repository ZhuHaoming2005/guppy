//! Bounded message fragmentation on the existing authenticated, sequenced stream.

use prost::{Message, bytes::Bytes};
use wire::{FrameContent, FrameFragment, SessionBody};

use crate::{FrameLimits, TransportError};

pub(crate) const MESSAGE_QUANTUM: usize = 16 * 1024;

pub(crate) fn large_protocol(frame: &wire::ProtocolFrame) -> bool {
    frame
        .payload_borsh
        .len()
        .saturating_add(frame.content_attachment.len())
        > MESSAGE_QUANTUM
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
    pub(crate) fn with_encoder(
        body: SessionBody,
        content: Option<std::sync::Arc<std::sync::OnceLock<Bytes>>>,
        limits: FrameLimits,
        encoder: &mut crate::delta::Encoder,
    ) -> Result<Self, TransportError> {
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
            Some(content) => content.get_or_init(encode).clone(),
            None => encode(),
        };
        if bytes.len() > limits.max_frame_bytes || bytes.len() > u32::MAX as usize {
            return Err(TransportError::Limit("fragment body bytes"));
        }
        let deadline =
            tokio::time::Instant::now() + crate::bridge::frame_write_timeout(bytes.len());
        let (bytes, decoded_bytes) = encoder.encode(bytes, limits.max_frame_bytes)?;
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
        self.dictionaries[index].remember(bytes, limits.max_frame_bytes)?;
        Ok(Some(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                body_borsh: vec![3; 32 * 1024],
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
                                .accept(fragment.clone(), limits())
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
