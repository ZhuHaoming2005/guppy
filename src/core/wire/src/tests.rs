use super::*;
use prost::Message;

fn limits() -> WireAllocationLimits {
    WireAllocationLimits {
        max_protocol_payload_bytes: 1024,
        max_transaction_batch_bytes: 1024,
        max_transaction_result_batch_bytes: 512,
        max_sync_chunk_bytes: 1024,
    }
}

#[test]
fn rejects_frame_phase_mixing() {
    let frame = ConnectionFrame {
        body: Some(ConnectionBody::Session(SessionFrame {
            session_id: vec![1; 32],
            frame_seq: Some(0),
            body: Some(SessionBody::Control(TransportControl {
                kind: Some(2),
                body_borsh: vec![0; 8],
            })),
        })),
    };
    assert_eq!(
        frame.validate(ConnectionPhase::Handshaking, limits()),
        Err(WireValidationError::WrongPhase)
    );
}

#[test]
fn accepts_protocol_auth_tag_lengths_only() {
    let mut frame = ProtocolFrame {
        message_core_borsh: vec![1].into(),
        payload_borsh: vec![2].into(),
        auth_tag: vec![3; 32],
        ..Default::default()
    };
    assert_eq!(frame.validate(limits()), Ok(()));
    frame.auth_tag = vec![3; 64];
    assert_eq!(frame.validate(limits()), Ok(()));
    frame.auth_tag.clear();
    assert_eq!(frame.validate(limits()), Ok(()));
    frame.auth_tag = vec![3; 31];
    assert!(matches!(
        frame.validate(limits()),
        Err(WireValidationError::InvalidLength { .. })
    ));
}

#[test]
fn prost_round_trip_preserves_required_optional_presence() {
    let frame = ConnectionFrame {
        body: Some(ConnectionBody::Handshake(HandshakeFrame {
            step: Some(4),
            core_borsh: vec![1, 2, 3],
            signature: vec![7; 64],
        })),
    };
    let encoded = frame.encode_to_vec();
    let decoded = ConnectionFrame::decode(encoded.as_slice()).expect("valid protobuf");
    assert_eq!(decoded, frame);
    decoded
        .validate(ConnectionPhase::Handshaking, limits())
        .expect("valid structural contract");
}

#[test]
fn owned_fragment_encoding_preserves_wire_tag_and_shares_payload() {
    let content = FrameContent {
        body: Some(SessionBody::Fragment(FrameFragment {
            lane: 1,
            total_bytes: 4,
            offset: 0,
            body_bytes: prost::bytes::Bytes::from_static(b"body"),
            decoded_bytes: 0,
        })),
    };
    let encoded = prost::bytes::Bytes::from(content.encode_to_vec());
    assert_eq!(encoded[0], 14 << 3 | 2);
    let decoded = FrameContent::decode(encoded.clone()).unwrap();
    assert_eq!(decoded, content);
    let SessionBody::Fragment(fragment) = decoded.body.unwrap() else {
        panic!("fragment tag");
    };
    let start = encoded.as_ptr().addr();
    assert!((start..start + encoded.len()).contains(&fragment.body_bytes.as_ptr().addr()));
}

#[test]
fn coalesced_transaction_results_use_their_explicit_allocation_bound() {
    let limits = limits();
    let accepted = TransactionFrame {
        kind: Some(2),
        body_borsh: (vec![1; limits.max_transaction_result_batch_bytes]).into(),
    };
    assert_eq!(accepted.validate(limits), Ok(()));
    let rejected = TransactionFrame {
        kind: Some(2),
        body_borsh: (vec![1; limits.max_transaction_result_batch_bytes + 1]).into(),
    };
    assert!(matches!(
        rejected.validate(limits),
        Err(WireValidationError::AllocationLimitExceeded(
            "transaction.body_borsh"
        ))
    ));
}
