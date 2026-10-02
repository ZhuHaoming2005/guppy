use borsh::{from_slice, to_vec};
use consensus_api::{EngineEvent, EngineEventBody};
use types::{ActionId, Validate, WorkRequestId};

#[test]
fn proposal_unavailable_has_the_current_discriminant_and_validates() {
    let body = EngineEventBody::ProposalUnavailable {
        work_request_id: WorkRequestId([0x31; 32]),
        source_action_id: ActionId([0x32; 32]),
    };
    let event = EngineEvent {
        lifecycle_generation: 7,
        body: body.clone(),
    };
    event.validate().expect("valid completion event");

    let encoded = to_vec(&body).expect("canonical event body");
    assert_eq!(encoded.first(), Some(&12));
    assert_eq!(
        from_slice::<EngineEventBody>(&encoded).expect("strict enum decoding"),
        body
    );
}
