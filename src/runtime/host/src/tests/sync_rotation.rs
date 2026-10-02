use super::*;

#[derive(Clone, Default)]
struct RotatingSyncEngine {
    authorization: Option<WorkAuthorization>,
    received: Arc<AtomicUsize>,
    projections: Arc<AtomicUsize>,
}

impl ConsensusEngine for RotatingSyncEngine {
    fn on_event_with_admission(
        &mut self,
        event: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[consensus_api::WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let mut candidate = self.clone();
        let mut transition = EngineTransition::empty();
        if let EngineEventBody::TransactionAvailable { tx_id } = &event.body {
            let authorization = WorkAuthorization {
                authorization_digest: Hash32(tx_id.0),
                ..sync_active_authorization()
            };
            transition.action_intents.push(EngineActionIntent::Direct {
                declared_object_refs: Vec::new(),
                body: CanonicalActionBody::Sync {
                    recipient: NodeId(2 + u32::from(tx_id.0[0] % 2)),
                    selector: types::SyncObjectSelector::Block {
                        block_id: BlockId([5; 32]),
                    },
                    class: authorization.class,
                    subject: authorization.subject.clone(),
                    authorization_digest: authorization.authorization_digest,
                },
            });
            candidate.authorization = Some(authorization);
        }
        let received = matches!(event.body, EngineEventBody::DataAvailable { .. });
        if received {
            candidate.authorization = None;
        }
        if !admit(&transition, &candidate.active_work_authorizations()) {
            return Ok(None);
        }
        if received {
            candidate.received.fetch_add(1, Ordering::SeqCst);
        }
        *self = candidate;
        Ok(Some(transition))
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        self.projections.fetch_add(1, Ordering::SeqCst);
        self.authorization.iter().cloned().collect()
    }
}

#[tokio::test]
async fn replacing_sync_authorization_retires_old_tickets_even_after_returning_to_same_peer() {
    let engine = RotatingSyncEngine::default();
    let received = engine.received.clone();
    let projections = engine.projections.clone();
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = spawn_host(
        host_config(RunMode::Debug, false),
        Box::new(engine),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    let mut tickets = Vec::new();
    for serial in 0..3 {
        handle
            .submit_external(EngineEvent {
                lifecycle_generation: 7,
                body: EngineEventBody::TransactionAvailable {
                    tx_id: TxId([serial + 1; 32]),
                },
            })
            .await
            .unwrap();
        let sync = lanes.sync.recv().await.unwrap();
        assert_eq!(sync.recipient, NodeId(3 - u32::from(serial % 2)));
        let live = handle.sync_actions().borrow().clone();
        assert_eq!(live.len(), 1);
        assert!(live.contains(&sync.context.ticket));
        for old in &tickets {
            assert!(!live.contains(old));
        }
        tickets.push(sync.context.ticket);
    }
    let completion = |ticket| ActionCompletion::Sync {
        ticket,
        source: DataSource::PublicLedger,
        objects: vec![consensus_api::AvailableObject {
            object_ref: types::ActionObjectRef {
                object_kind: ActionObjectKind::RegularBlock,
                object_id: Hash32([5; 32]),
            },
            canonical_bytes: vec![1],
        }]
        .into(),
    };
    for old in &tickets[..2] {
        assert_eq!(
            handle.complete(completion(*old)).await.unwrap(),
            CompletionDisposition::Retired
        );
    }
    assert_eq!(received.load(Ordering::SeqCst), 0);
    assert_eq!(
        handle.complete(completion(tickets[2])).await.unwrap(),
        CompletionDisposition::Applied
    );
    assert_eq!(received.load(Ordering::SeqCst), 1);
    assert!(handle.sync_actions().borrow().is_empty());
    // Initial state plus one projection per admitted event; publication and
    // stale completions do not ask the engine to generate another projection.
    assert_eq!(projections.load(Ordering::SeqCst), 5);
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[derive(Clone, Default)]
struct SaturatedSyncEngine {
    phase: u8,
    live: Vec<WorkAuthorization>,
    retain_old: bool,
}

impl SaturatedSyncEngine {
    fn fetch(&mut self, serial: u8, actions: &mut Vec<EngineActionIntent>) {
        let object = if serial == 10 { 1 } else { serial };
        let authorization = WorkAuthorization {
            class: WorkClass::Normal,
            subject: WorkSubject::Object {
                object_id: Hash32([object; 32]),
            },
            authorization_digest: Hash32([serial; 32]),
        };
        self.live.push(authorization.clone());
        actions.push(EngineActionIntent::Direct {
            declared_object_refs: vec![],
            body: CanonicalActionBody::Sync {
                recipient: NodeId(if serial == 10 { 3 } else { 2 }),
                selector: types::SyncObjectSelector::ProtocolObject {
                    protocol_object_kind: 1,
                    object_id: Hash32([object; 32]),
                },
                class: authorization.class,
                subject: authorization.subject,
                authorization_digest: authorization.authorization_digest,
            },
        });
    }
}

impl ConsensusEngine for SaturatedSyncEngine {
    fn on_event_with_admission(
        &mut self,
        _: EngineEvent,
        admit: &mut dyn FnMut(&EngineTransition, &[WorkAuthorization]) -> bool,
    ) -> Result<Option<EngineTransition>, EngineError> {
        let mut candidate = self.clone();
        let mut transition = EngineTransition::empty();
        match candidate.phase {
            0 => {
                for serial in 1..=4 {
                    candidate.fetch(serial, &mut transition.action_intents);
                }
            }
            1 => {
                for serial in 5..=9 {
                    candidate.fetch(serial, &mut transition.action_intents);
                }
            }
            _ => {
                if !candidate.retain_old {
                    candidate.live.remove(0);
                }
                candidate.fetch(10, &mut transition.action_intents);
            }
        }
        transition.action_intents.push(EngineActionIntent::Direct {
            declared_object_refs: vec![],
            body: CanonicalActionBody::Timer {
                timer: TimerOperation::Schedule {
                    timer_kind: 5,
                    timer_scope_borsh: vec![candidate.phase],
                    deadline_kind: types::DeadlineKind::Relative,
                    deadline_value_ms: 500,
                },
            },
        });
        candidate.phase += 1;
        if !admit(&transition, &candidate.active_work_authorizations()) {
            return Ok(None);
        }
        *self = candidate;
        Ok(Some(transition))
    }

    fn active_work_authorizations(&self) -> Vec<WorkAuthorization> {
        self.live.clone()
    }
}

async fn exercise_saturated_sync_rotation(block_lane: bool, retain_old: bool) {
    let mut config = host_config(RunMode::Debug, false);
    config.max_pending_actions = 10;
    config.ingress_action_reserve = LaneCapacities::uniform(1);
    config.lanes.sync = 5;
    let crate::RunningHost {
        handle,
        mut lanes,
        task,
    } = spawn_host(
        config,
        Box::new(SaturatedSyncEngine {
            retain_old,
            ..Default::default()
        }),
        Arc::new(DisabledProtocolStateJournal),
    )
    .unwrap();
    handle.submit_external(transaction_event(7)).await.unwrap();
    let mut requests = Vec::new();
    for _ in 0..4 {
        requests.push(lanes.sync.recv().await.unwrap());
    }
    let first = lanes.timer.recv().await.unwrap();
    handle
        .complete(ActionCompletion::TimerFired {
            ticket: first.context.ticket,
        })
        .await
        .unwrap();
    let retry = lanes.timer.recv().await.unwrap();
    assert_eq!(handle.status().await.unwrap().pending_actions, 10);
    let original_live = handle.sync_actions().borrow().clone();
    assert_eq!(original_live.len(), 9);
    if block_lane {
        for _ in 0..3 {
            assert!(matches!(
                handle
                    .complete(ActionCompletion::TimerFired {
                        ticket: retry.context.ticket
                    })
                    .await,
                Err(HostError::Backpressured { .. })
            ));
            assert_eq!(*handle.sync_actions().borrow(), original_live);
            assert_eq!(handle.status().await.unwrap().pending_actions, 10);
        }
    }
    for _ in 0..5 {
        requests.push(lanes.sync.recv().await.unwrap());
    }
    let result = handle
        .complete(ActionCompletion::TimerFired {
            ticket: retry.context.ticket,
        })
        .await;
    if retain_old {
        // A second still-authorized request for the same object needs a real slot.
        assert!(matches!(
            result,
            Err(HostError::PendingBackpressured {
                required: 2,
                available: 1
            })
        ));
        assert_eq!(*handle.sync_actions().borrow(), original_live);
        assert_eq!(handle.status().await.unwrap().pending_actions, 10);
        assert!(lanes.sync.try_recv().is_err());
    } else {
        assert_eq!(result.unwrap(), CompletionDisposition::Applied);
        let replacement = lanes.sync.recv().await.unwrap();
        assert_eq!(replacement.selector, requests[0].selector);
        assert_eq!(replacement.recipient, NodeId(3));
        let live = handle.sync_actions().borrow().clone();
        assert_eq!(live.len(), 9);
        assert!(!live.contains(&requests[0].context.ticket));
        assert!(
            requests[1..]
                .iter()
                .all(|request| live.contains(&request.context.ticket))
        );
        assert!(live.contains(&replacement.context.ticket));
        assert_eq!(handle.status().await.unwrap().pending_actions, 10);
        assert_eq!(
            handle
                .complete(ActionCompletion::Sync {
                    ticket: requests[0].context.ticket,
                    source: DataSource::PublicLedger,
                    objects: Vec::new().into(),
                })
                .await
                .unwrap(),
            CompletionDisposition::Retired
        );
        assert_eq!(
            handle
                .complete(ActionCompletion::TimerFired {
                    ticket: retry.context.ticket,
                })
                .await
                .unwrap(),
            CompletionDisposition::Retired
        );
    }
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn sync_rotation_fits_a_saturated_pending_budget() {
    exercise_saturated_sync_rotation(false, false).await;
}

#[tokio::test]
async fn declined_sync_rotation_preserves_old_work_until_lane_capacity_returns() {
    exercise_saturated_sync_rotation(true, false).await;
}

#[tokio::test]
async fn still_authorized_sync_cannot_be_discounted_as_a_replacement() {
    exercise_saturated_sync_rotation(false, true).await;
}
