#![forbid(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use proptest::prelude::*;
use prost::Message;
use wire::{
    ConnectionBody, ConnectionFrame, ConnectionPhase, ProtocolFrame, SessionBody, SessionFrame,
    SyncFrame, TransactionFrame, TransportControl, WireAllocationLimits, WireValidationError,
};

fn limits() -> WireAllocationLimits {
    WireAllocationLimits {
        max_protocol_payload_bytes: 1024,
        max_transaction_batch_bytes: 1024,
        max_transaction_result_batch_bytes: 512,
        max_sync_chunk_bytes: 1024,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_protobuf_never_panics_and_successful_decodes_round_trip(
        bytes in prop::collection::vec(any::<u8>(), 0..8192),
        established in any::<bool>(),
    ) {
        let decoded = catch_unwind(AssertUnwindSafe(|| ConnectionFrame::decode(bytes.as_slice())));
        prop_assert!(decoded.is_ok(), "prost frame decoding panicked");
        if let Ok(frame) = decoded.expect("checked above") {
            let phase = if established {
                ConnectionPhase::Established
            } else {
                ConnectionPhase::Handshaking
            };
            let validated = catch_unwind(AssertUnwindSafe(|| frame.validate(phase, limits())));
            prop_assert!(validated.is_ok(), "wire validation panicked");
            let canonical_protobuf = frame.encode_to_vec();
            let decoded_again = ConnectionFrame::decode(canonical_protobuf.as_slice())
                .expect("an encoded in-memory frame must decode");
            prop_assert_eq!(decoded_again, frame);
        }
    }
}

#[test]
fn hostile_length_prefix_is_rejected_without_constructing_a_frame() {
    // Field 1 with a length-delimited body whose varint length cannot fit a
    // platform allocation. No corresponding bytes follow the prefix.
    let hostile = [0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
    assert!(ConnectionFrame::decode(hostile.as_slice()).is_err());
}

fn established(body: SessionBody) -> ConnectionFrame {
    ConnectionFrame {
        body: Some(ConnectionBody::Session(SessionFrame {
            session_id: vec![1; 32],
            frame_seq: Some(0),
            body: Some(body),
        })),
    }
}

#[test]
fn unknown_oneof_and_transport_kinds_fail_closed() {
    // Length-delimited field 3 is not a declared ConnectionFrame oneof arm.
    // Prost ignores unknown fields, leaving the required oneof absent; the
    // structural validator must reject that representation.
    let unknown_oneof = ConnectionFrame::decode([0x1a, 0x00].as_slice())
        .expect("unknown protobuf fields are skippable");
    assert_eq!(
        unknown_oneof.validate(ConnectionPhase::Handshaking, limits()),
        Err(WireValidationError::MissingField("connection.body"))
    );

    for frame in [
        established(SessionBody::Transaction(TransactionFrame {
            kind: Some(3),
            body_borsh: (vec![1]).into(),
        })),
        established(SessionBody::Sync(SyncFrame {
            kind: Some(7),
            body_borsh: vec![1],
        })),
        established(SessionBody::Control(TransportControl {
            kind: Some(6),
            body_borsh: vec![1],
        })),
    ] {
        assert!(matches!(
            frame.validate(ConnectionPhase::Established, limits()),
            Err(WireValidationError::UnknownKind(_, _))
        ));
    }
}

#[test]
fn semantic_body_limits_reject_oversized_material() {
    let configured = limits();
    let protocol = established(SessionBody::Protocol(ProtocolFrame {
        message_core_borsh: vec![1].into(),
        payload_borsh: vec![2; configured.max_protocol_payload_bytes + 1].into(),
        auth_tag: vec![3; 64],
        ..Default::default()
    }));
    assert!(matches!(
        protocol.validate(ConnectionPhase::Established, configured),
        Err(WireValidationError::AllocationLimitExceeded(
            "protocol.payload_borsh"
        ))
    ));

    let transaction = established(SessionBody::Transaction(TransactionFrame {
        kind: Some(1),
        body_borsh: (vec![4; configured.max_transaction_batch_bytes + 1]).into(),
    }));
    assert!(matches!(
        transaction.validate(ConnectionPhase::Established, configured),
        Err(WireValidationError::AllocationLimitExceeded(
            "transaction.body_borsh"
        ))
    ));

    let transaction_results = established(SessionBody::Transaction(TransactionFrame {
        kind: Some(2),
        body_borsh: (vec![4; configured.max_transaction_result_batch_bytes + 1]).into(),
    }));
    assert!(matches!(
        transaction_results.validate(ConnectionPhase::Established, configured),
        Err(WireValidationError::AllocationLimitExceeded(
            "transaction.body_borsh"
        ))
    ));

    let sync = established(SessionBody::Sync(SyncFrame {
        kind: Some(3),
        body_borsh: vec![5; configured.max_sync_chunk_bytes + 4097],
    }));
    assert!(matches!(
        sync.validate(ConnectionPhase::Established, configured),
        Err(WireValidationError::AllocationLimitExceeded(
            "sync.body_borsh"
        ))
    ));
}
