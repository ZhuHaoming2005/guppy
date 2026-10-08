use super::*;
use std::collections::BTreeSet;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

struct ClockEngine {
    engine: Box<dyn ConsensusEngine>,
    now: Arc<AtomicU64>,
}
impl ConsensusEngine for ClockEngine {
    fn observes_validation_availability(&self) -> bool {
        true
    }
    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        self.engine.active_work_authorizations()
    }
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, consensus_api::EngineError> {
        self.engine
            .on_event_with_timing(event, timing(self.now.load(Ordering::Relaxed)), admit)
    }
}
fn body(
    bundle: &VerifierBundle,
    keys: &[crypto::ThresholdSecretShare],
    tag: u8,
) -> EngineEventBody {
    let block = bundle
        .codec
        .authentication
        .sign_block(
            &keys[1],
            NodeId(2),
            1,
            Hash32(bundle.codec.genesis_block.0),
            BlockValue {
                block_id: BlockId([tag; 32]),
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            },
        )
        .unwrap();
    peer_payload(bundle, WirePayload::Block(block), 2)
}
#[tokio::test]
async fn missing_bodies_beyond_host_capacity_do_not_block_fresh_input_or_later_retries() {
    tokio::time::timeout(std::time::Duration::from_secs(10), exercise_capacity())
        .await
        .expect("all queued validations progress");
}
async fn exercise_capacity() {
    use runtime_host::*;
    let (mut engine, bundle, keys) = setup(1 << 20);
    wake(&mut *engine);
    tick(&mut *engine, 1000);
    tick(&mut *engine, 1001);
    apply(
        &mut *engine,
        EngineEventBody::ProposalUnavailable {
            work_request_id: WorkRequestId([1; 32]),
            source_action_id: ActionId([1; 32]),
        },
        1002,
    );
    let now = Arc::new(AtomicU64::new(1050));
    let mut running = spawn_host(
        HostConfig {
            mode: RunMode::Debug,
            node_id: NodeId(1),
            boot_id: types::BootId([77; 32]),
            lifecycle_generation: 1,
            retain_protocol_state: false,
            engine_mailbox_capacity: 8,
            max_pending_actions: 64,
            lanes: LaneCapacities::uniform(16),
            ingress_action_reserve: LaneCapacities::uniform(4),
            max_inflight_attachment_bytes: 2048,
            ingress_attachment_byte_reserve: 1024,
        },
        Box::new(ClockEngine {
            engine,
            now: now.clone(),
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    let host = running.handle.clone();
    // More unavailable bodies than the whole host budget, with a real host and
    // engine. Only the observed clock and external validation are controlled.
    for tag in 1..=96 {
        host.submit_external(event(body(&bundle, &keys, tag)))
            .await
            .unwrap();
    }
    assert_eq!(host.status().await.unwrap().pending_actions, 8);
    host.submit_external(event(body(&bundle, &keys, 200)))
        .await
        .unwrap();
    let mut retired = Vec::new();
    for _ in 0..96 {
        let task = running.lanes.local_work.recv().await.unwrap();
        host.validation_availability(task.context.ticket, false)
            .await
            .unwrap();
        host.complete(ActionCompletion::Validation {
            ticket: task.context.ticket,
            completion: ValidationCompletion::Unavailable,
        })
        .await
        .unwrap();
        assert!(!host.validation_is_live(task.context.ticket).await.unwrap());
        retired.push(task.context.ticket);
        assert!(host.status().await.unwrap().pending_actions <= 9);
    }
    assert_eq!(
        host.status().await.unwrap().pending_actions,
        2,
        "retry timer and fresh validation remain"
    );
    let fresh = running.lanes.local_work.recv().await.unwrap();
    host.complete(ActionCompletion::Validation {
        ticket: fresh.context.ticket,
        completion: ValidationCompletion::Valid {
            block_value: Some(BlockValue {
                block_id: BlockId([200; 32]),
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            }),
        },
    })
    .await
    .unwrap();
    assert!(!host.validation_is_live(fresh.context.ticket).await.unwrap());
    assert_eq!(
        host.complete(ActionCompletion::Validation {
            ticket: retired[0],
            completion: ValidationCompletion::Invalid
        })
        .await
        .unwrap(),
        CompletionDisposition::Retired
    );
    for at in [1101, 1201, 1254] {
        now.store(at, Ordering::Relaxed);
        host.submit_local_shared(Arc::new(event(EngineEventBody::TransactionAvailable {
            tx_id: TxId([1; 32]),
        })))
        .await
        .unwrap();
    }
    let mut retried = BTreeSet::new();
    while retried.len() < 96 {
        let task = running.lanes.local_work.recv().await.unwrap();
        let LocalWorkBody::ValidateBlock { block_id, .. } = task.work else {
            host.complete(ActionCompletion::Proposal {
                ticket: task.context.ticket,
                completion: ProposalCompletion::Unavailable,
            })
            .await
            .unwrap();
            continue;
        };
        assert!(!retired.contains(&task.context.ticket));
        assert!(retried.insert(block_id));
        host.complete(ActionCompletion::Validation {
            ticket: task.context.ticket,
            completion: ValidationCompletion::Unavailable,
        })
        .await
        .unwrap();
    }
    host.shutdown().await.unwrap();
    running.task.await.unwrap().unwrap();
}
#[test]
fn deferred_validation_rolls_back_and_preserves_the_block_for_a_fresh_authorization() {
    let (mut engine, bundle, keys) = setup(1 << 20);
    wake(&mut *engine);
    tick(&mut *engine, 1000);
    apply(&mut *engine, body(&bundle, &keys, 99), 1050);
    let old = engine.active_work_authorizations()[0].clone();
    let completion = |outcome, authorization: &WorkAuthorization| {
        event(EngineEventBody::ValidationCompleted {
            work_request_id: WorkRequestId([2; 32]),
            source_action_id: ActionId([2; 32]),
            class: authorization.class,
            subject: authorization.subject.clone(),
            authorization_digest: authorization.authorization_digest,
            outcome,
            block_value: (outcome == 1).then_some(BlockValue {
                block_id: BlockId([99; 32]),
                parent_block_id: bundle.codec.genesis_block,
                height: 1,
            }),
        })
    };
    assert!(
        engine
            .on_event_with_timing(completion(3, &old), timing(1051), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        engine.active_work_authorizations(),
        std::slice::from_ref(&old)
    );
    engine
        .on_event_with_timing(completion(3, &old), timing(1051), &mut |_, _| true)
        .unwrap();
    assert_eq!(
        engine.active_work_authorizations(),
        [] as [consensus_api::WorkAuthorization; 0]
    );
    for at in [1101, 1201, 1255] {
        tick(&mut *engine, at);
    }
    let new = engine.active_work_authorizations()[0].clone();
    assert_ne!(old.authorization_digest, new.authorization_digest);
    engine
        .on_event_with_timing(completion(2, &old), timing(1256), &mut |_, _| true)
        .unwrap();
    assert_eq!(
        engine.active_work_authorizations(),
        std::slice::from_ref(&new)
    );
    let completed = engine
        .on_event_with_timing(completion(1, &new), timing(1257), &mut |_, _| true)
        .unwrap()
        .unwrap();
    assert!(super::proposal_parts::frames(&completed).iter().any(
        |frame| matches!(frame, WirePayload::Block(b) if b.value.block_id == BlockId([99;32]))
    ));
}
