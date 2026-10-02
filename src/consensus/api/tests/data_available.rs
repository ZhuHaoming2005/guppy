use consensus_api::{AvailableObject, EngineEvent, EngineEventBody};
use types::{
    ActionId, ActionObjectKind, ActionObjectRef, BlockId, Hash32, RecoverySessionId,
    SyncObjectSelector, WorkRequestId, strict_decode, strict_encode,
};

#[test]
fn shared_data_available_preserves_the_complete_owned_event_encoding() {
    for count in 0_u8..=2 {
        for (source_kind, recovery_session_id) in [
            (1_u8, Some(RecoverySessionId([0x41; 32]))),
            (2, None),
            (3, None),
        ] {
            let work_request_id = WorkRequestId([0x31; 32]);
            let source_action_id = ActionId([0x32; 32]);
            let selector = SyncObjectSelector::Block {
                block_id: BlockId([0x33; 32]),
            };
            let objects = (1..=count)
                .map(|marker| AvailableObject {
                    object_ref: ActionObjectRef {
                        object_kind: ActionObjectKind::RegularBlock,
                        object_id: Hash32([marker; 32]),
                    },
                    canonical_bytes: vec![marker; usize::from(marker) * 17],
                })
                .collect::<Vec<_>>();
            // The frozen owned event is these fields in order, including the
            // enum's byte discriminant and the Vec's u32 item count.
            let owned_encoding = borsh::to_vec(&(
                7_u64,
                6_u8,
                work_request_id,
                source_action_id,
                selector.clone(),
                source_kind,
                recovery_session_id,
                objects.clone(),
            ))
            .expect("owned DataAvailable encoding");
            let event = EngineEvent {
                lifecycle_generation: 7,
                body: EngineEventBody::DataAvailable {
                    work_request_id,
                    source_action_id,
                    selector,
                    source_kind,
                    recovery_session_id,
                    objects: objects.into(),
                },
            };
            let encoded = strict_encode(&event).expect("shared DataAvailable encoding");
            assert_eq!(encoded, owned_encoding);
            assert_eq!(
                strict_decode::<EngineEvent>(&encoded, encoded.len()).expect("strict roundtrip"),
                event
            );
            assert!(strict_decode::<EngineEvent>(&encoded, encoded.len() - 1).is_err());
            let mut trailing = encoded;
            trailing.push(0);
            assert!(strict_decode::<EngineEvent>(&trailing, trailing.len()).is_err());
        }
    }
}
