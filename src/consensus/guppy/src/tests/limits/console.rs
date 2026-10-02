use super::*;
use std::{
    io,
    sync::{Arc, Mutex},
};
use tracing_subscriber::{Layer as _, layer::SubscriberExt as _};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}

impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn console_reports_only_admitted_messages_and_completed_wake_entry() {
    let capture = Capture::default();
    let writer = capture.clone();
    let thread = std::thread::current().id();
    let layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_writer(move || writer.clone())
        .with_filter(tracing_subscriber::filter::dynamic_filter_fn(
            move |metadata, _| {
                metadata.target() == "consensus_console" && std::thread::current().id() == thread
            },
        ));
    // A global dispatcher keeps callsite registration consistent with parallel
    // engine tests; only this thread's observations enter the capture.
    tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer)).unwrap();
    let (mut engine, bundle, keys) = setup(1001);
    wake(&mut *engine);
    assert!(
        capture
            .text()
            .contains("scheduled wake (view=-, slot=1, boundary_unix_ms=1000)")
    );
    assert!(!capture.text().contains("awake"));
    capture.clear();
    let turn = event(EngineEventBody::TransactionAvailable {
        tx_id: TxId([1; 32]),
    });
    assert!(
        engine
            .on_event_with_timing(turn.clone(), timing(1000), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert!(capture.text().is_empty());
    tick(&mut *engine, 1000);
    assert_eq!(capture.text().matches("awake (view=-, slot=1)").count(), 1);
    assert_eq!(
        capture
            .text()
            .matches("entered slot (view=-, slot=1)")
            .count(),
        1
    );

    capture.clear();
    let vote = peer_vote(&bundle, &keys, 2, 1, Hash32(bundle.codec.genesis_block.0));
    let mut forged = vote.clone();
    if let EngineEventBody::PeerMessage {
        verified_auth_tag, ..
    } = &mut forged
    {
        verified_auth_tag[0] ^= 1;
    }
    assert!(
        engine
            .on_event_with_timing(event(forged), timing(1001), &mut |_, _| true)
            .is_err()
    );
    assert!(
        engine
            .on_event_with_timing(event(vote.clone()), timing(1001), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert!(capture.text().is_empty());
    apply(&mut *engine, vote.clone(), 1001);
    apply(&mut *engine, vote, 1002);
    assert_eq!(
        capture
            .text()
            .matches("GUPPY node 1 received VOTE from node 2 (view=-, slot=1)")
            .count(),
        1
    );

    capture.clear();
    let value = BlockValue {
        block_id: BlockId([11; 32]),
        parent_block_id: bundle.codec.genesis_block,
        height: 1,
    };
    let completion = event(EngineEventBody::ProposalReady {
        work_request_id: WorkRequestId([1; 32]),
        source_action_id: ActionId([1; 32]),
        block_ref: ActionObjectRef {
            object_kind: ActionObjectKind::RegularBlock,
            object_id: Hash32(value.block_id.0),
        },
        block_value: value.clone(),
    });
    assert!(
        engine
            .on_event_with_timing(completion, timing(1003), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert!(capture.text().is_empty());
    build(&mut *engine, value, 1003);
    assert_eq!(
        capture
            .text()
            .matches("GUPPY node 1 broadcast PROPOSE (view=-, slot=1)")
            .count(),
        1
    );
    assert!(!capture.text().contains("sending"));
    tick(&mut *engine, 1101);
    capture.clear();
    assert!(
        engine
            .on_event_with_timing(turn, timing(1201), &mut |_, _| false)
            .unwrap()
            .is_none()
    );
    assert!(capture.text().is_empty());
    tick(&mut *engine, 1201);
    assert_eq!(capture.text().matches("broadcast READY").count(), 1);
    assert!(capture.text().contains("entered slot (view=-, slot=2)"));
    build(
        &mut *engine,
        BlockValue {
            block_id: BlockId([12; 32]),
            parent_block_id: BlockId([11; 32]),
            height: 2,
        },
        1203,
    );
    capture.clear();
    tick(&mut *engine, 1301);
    assert_eq!(capture.text().matches("broadcast VOTE").count(), 1);

    apply(
        &mut *engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 1,
            recovery_session_id: None,
        },
        1320,
    );
    assert!(capture.text().contains("sleeping (view=-, slot=2)"));
    capture.clear();
    let sleeping_vote = peer_vote(&bundle, &keys, 2, 2, Hash32(bundle.codec.genesis_block.0));
    apply(&mut *engine, sleeping_vote.clone(), 1321);
    apply(&mut *engine, sleeping_vote.clone(), 1322);
    assert_eq!(
        capture
            .text()
            .matches("received VOTE from node 2 (view=-, slot=2)")
            .count(),
        1
    );
    assert!(!capture.text().contains("sending"));
    capture.clear();
    apply(
        &mut *engine,
        EngineEventBody::Lifecycle {
            lifecycle_kind: 2,
            recovery_session_id: None,
        },
        1330,
    );
    assert!(
        capture
            .text()
            .contains("scheduled wake (view=-, slot=3, boundary_unix_ms=1400)")
    );
    capture.clear();
    let mut open_ingress = timing(1400);
    open_ingress.ingress_closed_through_unix_ms = None;
    engine
        .on_event_with_timing(
            event(EngineEventBody::TransactionAvailable {
                tx_id: TxId([1; 32]),
            }),
            open_ingress,
            &mut |_, _| true,
        )
        .unwrap();
    assert!(
        capture
            .text()
            .contains("processing wake inbox (view=-, slot=3)")
    );
    assert!(!capture.text().contains("awake"));
    assert!(!capture.text().contains("entered slot"));
    capture.clear();
    tick(&mut *engine, 1401);
    assert_eq!(capture.text().matches("awake (view=-, slot=3)").count(), 1);
    assert_eq!(
        capture
            .text()
            .matches("entered slot (view=-, slot=3)")
            .count(),
        1
    );
    capture.clear();
    apply(&mut *engine, sleeping_vote, 1402);
    assert!(!capture.text().contains("received VOTE"));
}
