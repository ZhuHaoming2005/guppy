use super::{
    ActionCompletion, ActionContext, ActionId, ActionObjectKind, ActionObjectRef, ActionTicket,
    Arc, AttachmentByteBudget, AttachmentByteReservation, AuthorityOperationId,
    AuthorityOperationKind, BTreeMap, BTreeSet, BlockCacheGuard, BlockId, CanonicalActionBody,
    CanonicalActionPayload, CompletionDisposition, ConsensusEngine, DeliveryTask,
    EngineActionIntent, EngineEvent, EngineEventBody, EngineTransition, EventDisposition,
    ExternalCommand, Hash32, HostActor, HostConfig, HostError, HostStatus, LanePermits,
    LaneSenders, LocalWorkBody, LocalWorkTask, MAX_CONSECUTIVE_PRIORITY_COMMANDS, MessageId,
    PendingAction, PendingKind, PlannedTask, PriorityCommand, ProposalCompletion,
    ProtocolStateJournal, SNAPSHOT_EXPORT_OVERLOADED, SNAPSHOT_EXPORT_READY,
    SNAPSHOT_EXPORT_SOURCE_UNAVAILABLE, SNAPSHOT_INSTALL_INVALID, SNAPSHOT_INSTALL_VALID,
    SendPeerTask, SharedContentAttachment, SnapshotExportCompletion, SnapshotInstallCompletion,
    SyncObjectSelector, SyncTask, TaskCounts, TimerKey, TimerOperation, TimerTask, TimerToken,
    Validate, ValidationCompletion, WorkAuthorization, authority_operation_id, completion_name,
    durable_claim_backpressure, hash_borsh, map_engine_error, mpsc, next_turn_sequence, oneshot,
    pending_local_work, require_active_timer, reserve_admitted_transition,
    retained_attachment_bytes, timer_token, validate_data_source, watch, work_request_id,
};

impl HostActor {
    pub(super) fn new(
        config: HostConfig,
        engine: Box<dyn ConsensusEngine>,
        journal: Arc<dyn ProtocolStateJournal>,
    ) -> Self {
        let attachment_budget = Arc::new(AttachmentByteBudget::new(
            config.max_inflight_attachment_bytes,
        ));
        let active_work = engine.active_work_authorizations().into_iter().collect();
        Self {
            config,
            engine_recovery_complete: Arc::new(super::AtomicBool::new(
                engine.status().recovery_complete,
            )),
            engine,
            journal,
            turn_sequence: 0,
            authority_counter: 0,
            pending: BTreeMap::new(),
            pending_sync: BTreeMap::new(),
            active_work,
            active_timers: BTreeMap::new(),
            durable_claim: None,
            attachment_budget,
            sync_actions: watch::channel(BTreeSet::new()).0,
            safety_fault: Arc::default(),
            ingress: Arc::default(),
        }
    }

    pub(super) async fn run(
        mut self,
        mut external_commands: mpsc::Receiver<ExternalCommand>,
        mut priority_commands: mpsc::Receiver<PriorityCommand>,
        lanes: LaneSenders,
    ) -> Result<(), HostError> {
        let mut external_open = true;
        let mut priority_open = true;
        let mut consecutive_priority_commands = 0usize;
        loop {
            if external_open && consecutive_priority_commands >= MAX_CONSECUTIVE_PRIORITY_COMMANDS {
                match external_commands.try_recv() {
                    Ok(command) => {
                        self.dispatch_input(command, &lanes, false).await?;
                        consecutive_priority_commands = 0;
                        continue;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => external_open = false,
                    Err(mpsc::error::TryRecvError::Empty) => {
                        // There is no fairness debt without queued ingress. A
                        // later arrival still waits for at most one new streak.
                        consecutive_priority_commands = 0;
                    }
                }
            }

            tokio::select! {
                biased;
                command = priority_commands.recv(), if priority_open => {
                    let Some(command) = command else {
                        priority_open = false;
                        continue;
                    };
                    if self.dispatch_priority(command, &lanes).await? {
                        return Ok(());
                    }
                    consecutive_priority_commands =
                        consecutive_priority_commands.saturating_add(1);
                }
                command = external_commands.recv(), if external_open => {
                    let Some(command) = command else {
                        external_open = false;
                        continue;
                    };
                    self.dispatch_input(command, &lanes, false).await?;
                    consecutive_priority_commands = 0;
                }
                else => return Ok(()),
            }
        }
    }

    async fn dispatch_priority(
        &mut self,
        command: PriorityCommand,
        lanes: &LaneSenders,
    ) -> Result<bool, HostError> {
        match command {
            PriorityCommand::PublicProtocolObject {
                lifecycle_generation,
                kind,
                object_id,
                max_bytes,
                reply,
            } => {
                let result = if lifecycle_generation == self.config.lifecycle_generation {
                    self.engine
                        .public_protocol_object(kind, object_id)
                        .map_err(|error| HostError::EngineRejected(error.to_string()))
                        .and_then(|bytes| {
                            if bytes
                                .as_ref()
                                .is_some_and(|bytes| bytes.is_empty() || bytes.len() > max_bytes)
                            {
                                Err(HostError::EngineRejected(
                                    "public protocol object exceeds its bound".into(),
                                ))
                            } else {
                                Ok(bytes)
                            }
                        })
                } else {
                    Ok(None)
                };
                let _ = reply.send(result);
                Ok(false)
            }
            PriorityCommand::BlockCache { reply } => {
                let mut roots = match self.engine.block_cache_roots() {
                    Ok(roots) => roots,
                    Err(error) => {
                        let _ = reply.send(Err(HostError::EngineRejected(error.to_string())));
                        return Ok(false);
                    }
                };
                for pending in self.pending.values() {
                    roots.extend(pending.object_refs.iter().filter_map(|object| {
                        (object.object_kind == ActionObjectKind::RegularBlock)
                            .then_some(BlockId(object.object_id.0))
                    }));
                    match &pending.kind {
                        PendingKind::Proposal {
                            parent_block_id, ..
                        } => {
                            roots.insert(*parent_block_id);
                        }
                        PendingKind::Validation { subject, .. } => {
                            roots.extend(subject.block_cache_root());
                        }
                        PendingKind::Sync { selector, .. } => match selector {
                            SyncObjectSelector::Block { block_id } => {
                                roots.insert(*block_id);
                            }
                            SyncObjectSelector::BlockAncestry {
                                head_block_id,
                                stop_block_id_exclusive,
                                ..
                            } => {
                                roots.insert(*head_block_id);
                                roots.extend(*stop_block_id_exclusive);
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                }
                roots.extend(
                    self.active_work
                        .iter()
                        .filter_map(|authorization| authorization.subject.block_cache_root()),
                );
                let (release, released) = oneshot::channel();
                if reply
                    .send(Ok(BlockCacheGuard {
                        lifecycle_generation: self.config.lifecycle_generation,
                        roots,
                        _release: release,
                    }))
                    .is_ok()
                {
                    let _ = released.await;
                }
                Ok(false)
            }
            PriorityCommand::Local(command) => {
                let local = match &command.event.body {
                    EngineEventBody::TransactionAvailable { .. }
                    | EngineEventBody::Lifecycle { .. } => true,
                    EngineEventBody::PeerMessage { sender, core, .. } => {
                        *sender == self.config.node_id && core.sender == self.config.node_id
                    }
                    _ => false,
                };
                if local {
                    self.dispatch_input(command, lanes, true).await?;
                } else {
                    let _ = command.reply.send(Err(HostError::InvalidExternalEvent(
                        "only host events and local loopback may use the local lane".into(),
                    )));
                }
                Ok(false)
            }
            PriorityCommand::Complete {
                completion,
                ingress,
                reply,
            } => {
                let ticket = completion.ticket();
                let result = if self.snapshot_claimed()
                    && self.durable_claim.is_some_and(|claimed| claimed != ticket)
                {
                    Err(durable_claim_backpressure())
                } else {
                    let received = ingress
                        .as_ref()
                        .map_or_else(super::event_unix_ms, |i| Ok(i.received_unix_ms()))?;
                    self.handle_completion(*completion, lanes, received).await
                };
                if self.durable_claim == Some(ticket)
                    && !matches!(
                        result,
                        Err(HostError::Backpressured { .. }
                            | HostError::PendingBackpressured { .. }
                            | HostError::AttachmentBackpressured { .. })
                    )
                {
                    self.durable_claim = None;
                }
                let fatal_error = result
                    .as_ref()
                    .err()
                    .filter(|error| error.is_fatal())
                    .cloned();
                let _ = reply.send(result);
                if let Some(error) = fatal_error {
                    return Err(error);
                }
                Ok(false)
            }
            PriorityCommand::RetireSync { ticket, reply } => {
                let _ = reply.send(self.handle_sync_retirement(ticket));
                Ok(false)
            }
            PriorityCommand::ValidationIsLive { ticket, reply } => {
                let _ = reply.send(self.validation_is_live(ticket));
                Ok(false)
            }
            PriorityCommand::ClaimDurable { ticket, reply } => {
                let result = self.handle_durable_claim(ticket, lanes);
                let _ = reply.send(result);
                Ok(false)
            }
            PriorityCommand::Status { reply } => {
                let _ = reply.send(HostStatus {
                    lifecycle_generation: self.config.lifecycle_generation,
                    pending_actions: self.pending.len(),
                    engine: self.engine.status(),
                });
                Ok(false)
            }
            PriorityCommand::Shutdown { reply } => {
                // The priority mailbox is FIFO, so every completion accepted
                // before this shutdown request has already been applied or
                // rejected explicitly.
                let _ = reply.send(());
                Ok(true)
            }
        }
    }

    async fn dispatch_input(
        &mut self,
        ExternalCommand {
            event,
            reply,
            received_unix_ms,
            _ingress,
        }: ExternalCommand,
        lanes: &LaneSenders,
        local: bool,
    ) -> Result<(), HostError> {
        let result = if self.snapshot_claimed()
            || (self.durable_claim.is_some()
                && matches!(event.body, EngineEventBody::Lifecycle { .. }))
        {
            Err(durable_claim_backpressure())
        } else {
            self.handle_input(event, lanes, local, received_unix_ms)
                .await
        };
        let fatal_error = result
            .as_ref()
            .err()
            .filter(|error| error.is_fatal())
            .cloned();
        let _ = reply.send(result);
        if let Some(error) = fatal_error {
            return Err(error);
        }
        Ok(())
    }

    async fn handle_input(
        &mut self,
        event: Arc<EngineEvent>,
        lanes: &LaneSenders,
        local: bool,
        received_unix_ms: u64,
    ) -> Result<EventDisposition, HostError> {
        if event.lifecycle_generation != self.config.lifecycle_generation {
            return Ok(EventDisposition::StaleGeneration);
        }
        if !matches!(
            event.body,
            EngineEventBody::PeerMessage { .. }
                | EngineEventBody::TransactionAvailable { .. }
                | EngineEventBody::Lifecycle { .. }
        ) {
            return Err(HostError::InvalidExternalEvent(
                "completion events must use HostHandle::complete".into(),
            ));
        }
        event
            .validate()
            .map_err(|error| HostError::InvalidExternalEvent(error.to_string()))?;
        // A loopback SEND cannot complete until its local input runs, so only
        // remote ingress leaves the configured completion progress reserve.
        let event = Arc::try_unwrap(event).unwrap_or_else(|shared| shared.as_ref().clone());
        self.apply_admitted_event(event, lanes, !local, received_unix_ms)
            .await?;
        Ok(EventDisposition::Applied)
    }

    async fn handle_completion(
        &mut self,
        completion: ActionCompletion,
        lanes: &LaneSenders,
        received_unix_ms: u64,
    ) -> Result<CompletionDisposition, HostError> {
        let ticket = completion.ticket();
        let nonterminal = matches!(completion, ActionCompletion::ValidationAvailability { .. });
        let valid_snapshot_install = matches!(
            &completion,
            ActionCompletion::SnapshotInstall {
                completion: SnapshotInstallCompletion::Valid,
                ..
            }
        );
        if ticket.lifecycle_generation != self.config.lifecycle_generation {
            return Ok(CompletionDisposition::StaleGeneration);
        }
        let Some(pending) = self.pending.get(&ticket.action_id).cloned() else {
            return Ok(CompletionDisposition::Retired);
        };
        if pending.lifecycle_generation != ticket.lifecycle_generation {
            return Ok(CompletionDisposition::StaleGeneration);
        }

        let body = self.completion_event_body(&pending, completion)?;
        let event = EngineEvent {
            lifecycle_generation: self.config.lifecycle_generation,
            body,
        };
        event
            .validate()
            .map_err(|error| HostError::CompletionMismatch(error.to_string()))?;

        // A sleepy snapshot authorization may coexist briefly with a
        // later delivery emitted from a safe old-view commit. A successful
        // snapshot install covers those already-published later deliveries.
        // Snapshot their exact IDs before applying the completion so a new
        // delivery emitted by the completion turn is never retired.
        let covered_deliveries = if valid_snapshot_install
            && matches!(pending.kind, PendingKind::SnapshotInstall { .. })
        {
            self.pending
                .iter()
                .filter_map(|(action_id, candidate)| {
                    (candidate.lifecycle_generation == pending.lifecycle_generation
                        && (candidate.turn_sequence, candidate.action_index)
                            > (pending.turn_sequence, pending.action_index)
                        && matches!(candidate.kind, PendingKind::Delivery { .. }))
                    .then_some(*action_id)
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        if !nonterminal {
            self.retire(ticket.action_id, &pending);
        }
        let result = self
            .apply_admitted_event(event, lanes, false, received_unix_ms)
            .await;
        if !nonterminal && result.as_ref().is_err_and(|error| !error.is_fatal()) {
            self.restore(ticket.action_id, pending);
        }
        result?;
        for action_id in covered_deliveries {
            if let Some(covered) = self.pending.get(&action_id).cloned() {
                self.retire(action_id, &covered);
            }
        }
        Ok(CompletionDisposition::Applied)
    }

    fn handle_sync_retirement(
        &mut self,
        ticket: ActionTicket,
    ) -> Result<CompletionDisposition, HostError> {
        if ticket.lifecycle_generation != self.config.lifecycle_generation {
            return Ok(CompletionDisposition::StaleGeneration);
        }
        let Some(pending) = self.pending.get(&ticket.action_id).cloned() else {
            return Ok(CompletionDisposition::Retired);
        };
        if pending.lifecycle_generation != ticket.lifecycle_generation {
            return Ok(CompletionDisposition::StaleGeneration);
        }
        if !matches!(pending.kind, PendingKind::Sync { .. }) {
            return Err(HostError::CompletionMismatch(
                "only a live SYNC action may be retired without an engine event".into(),
            ));
        }
        self.retire(ticket.action_id, &pending);
        self.publish_sync_actions();
        Ok(CompletionDisposition::Applied)
    }

    fn publish_sync_actions(&self) {
        let live = self
            .pending_sync
            .keys()
            .map(|action_id| ActionTicket {
                action_id: *action_id,
                lifecycle_generation: self.config.lifecycle_generation,
            })
            .collect();
        self.sync_actions.send_if_modified(|current| {
            if *current == live {
                false
            } else {
                *current = live;
                true
            }
        });
    }

    fn handle_durable_claim(
        &mut self,
        ticket: ActionTicket,
        lanes: &LaneSenders,
    ) -> Result<CompletionDisposition, HostError> {
        if ticket.lifecycle_generation != self.config.lifecycle_generation {
            return Ok(CompletionDisposition::StaleGeneration);
        }
        if let Some(claimed) = self.durable_claim {
            if claimed == ticket {
                return Ok(CompletionDisposition::Applied);
            }
            return Err(durable_claim_backpressure());
        }
        let stale_snapshots = self
            .pending
            .iter()
            .filter_map(|(action_id, pending)| match &pending.kind {
                PendingKind::SnapshotInstall {
                    class,
                    subject,
                    authorization_digest,
                    ..
                } if !self.active_work.contains(&WorkAuthorization {
                    class: *class,
                    subject: subject.clone(),
                    authorization_digest: *authorization_digest,
                }) =>
                {
                    Some(*action_id)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        for action_id in stale_snapshots {
            if let Some(pending) = self.pending.get(&action_id).cloned() {
                self.retire(action_id, &pending);
            }
        }
        let Some(pending) = self.pending.get(&ticket.action_id).cloned() else {
            return Ok(CompletionDisposition::Retired);
        };
        if pending.lifecycle_generation != ticket.lifecycle_generation {
            return Ok(CompletionDisposition::StaleGeneration);
        }
        let earliest_durable = self
            .pending
            .values()
            .filter(|pending| {
                matches!(
                    pending.kind,
                    PendingKind::SnapshotInstall { .. } | PendingKind::Delivery { .. }
                )
            })
            .map(|pending| (pending.turn_sequence, pending.action_index))
            .min();
        if earliest_durable != Some((pending.turn_sequence, pending.action_index)) {
            return Err(durable_claim_backpressure());
        }
        match &pending.kind {
            PendingKind::SnapshotInstall { .. } => {
                // Once claimed, no other turn can publish actions. Receivers
                // can only free capacity, so checking actual completion output
                // now avoids freezing the workers needed to drain that output.
                self.retire(ticket.action_id, &pending);
                let result = self.check_snapshot_completion_capacity(&pending, lanes);
                self.restore(ticket.action_id, pending);
                result?;
            }
            PendingKind::Delivery { .. } => {}
            _ => {
                return Err(HostError::CompletionMismatch(
                    "only SNAPSHOT_INSTALL or DELIVERY may claim the durable commit gate".into(),
                ));
            }
        }
        self.durable_claim = Some(ticket);
        Ok(CompletionDisposition::Applied)
    }

    fn check_snapshot_completion_capacity(
        &mut self,
        pending: &PendingAction,
        lanes: &LaneSenders,
    ) -> Result<(), HostError> {
        for completion in [
            SnapshotInstallCompletion::Valid,
            SnapshotInstallCompletion::Invalid,
        ] {
            let event = EngineEvent {
                lifecycle_generation: self.config.lifecycle_generation,
                body: self.completion_event_body(
                    pending,
                    ActionCompletion::SnapshotInstall {
                        ticket: ActionTicket {
                            action_id: pending.action_id,
                            lifecycle_generation: pending.lifecycle_generation,
                        },
                        completion,
                    },
                )?,
            };
            let mut admission = None;
            let transition =
                self.engine
                    .on_event_with_admission(event, &mut |candidate, active| {
                        admission = Some(
                            Self::validate_transition(self.config.retain_protocol_state, candidate)
                                .and_then(|()| {
                                    reserve_admitted_transition(
                                        &self.config,
                                        &self.pending,
                                        &self.pending_sync,
                                        &self.attachment_budget,
                                        lanes,
                                        candidate,
                                        &active.iter().cloned().collect(),
                                        false,
                                    )
                                    .map(drop)
                                }),
                        );
                        false
                    });
            match transition {
                // An error has no output to reserve. It remains an error if
                // the worker later reports this outcome; preflight must not
                // turn a rejected invalid install into a valid transition.
                Err(_) => continue,
                Ok(None) => {}
                Ok(Some(_)) => {
                    return Err(HostError::InvalidTransition(
                        "engine committed a snapshot capacity probe".into(),
                    ));
                }
            }
            match admission.unwrap_or_else(|| {
                Err(HostError::InvalidTransition(
                    "engine skipped snapshot capacity admission".into(),
                ))
            }) {
                Err(
                    HostError::Backpressured { .. }
                    | HostError::PendingBackpressured { .. }
                    | HostError::AttachmentBackpressured { .. },
                ) => return Err(durable_claim_backpressure()),
                result => result?,
            }
        }
        Ok(())
    }

    fn validation_is_live(&mut self, ticket: ActionTicket) -> Result<bool, HostError> {
        if ticket.lifecycle_generation != self.config.lifecycle_generation {
            return Ok(false);
        }
        let Some(pending) = self.pending.get(&ticket.action_id).cloned() else {
            return Ok(false);
        };
        if pending.lifecycle_generation != ticket.lifecycle_generation {
            return Ok(false);
        }
        let PendingKind::Validation {
            class,
            subject,
            authorization_digest,
            ..
        } = &pending.kind
        else {
            return Err(HostError::CompletionMismatch(
                "only a validation ticket may check its live authorization".into(),
            ));
        };
        let live = self.active_work.contains(&WorkAuthorization {
            class: *class,
            subject: subject.clone(),
            authorization_digest: *authorization_digest,
        });
        if !live {
            self.retire(ticket.action_id, &pending);
        }
        Ok(live)
    }

    fn snapshot_claimed(&self) -> bool {
        // Snapshot installation consumes a revocable engine authorization.
        // Delivery is already decided: its FIFO claim serializes ledger writes,
        // but must not stop unrelated voting, timers, or SEND completions.
        self.durable_claim.is_some_and(|ticket| {
            self.pending
                .get(&ticket.action_id)
                .is_some_and(|pending| matches!(pending.kind, PendingKind::SnapshotInstall { .. }))
        })
    }

    fn completion_event_body(
        &self,
        pending: &PendingAction,
        completion: ActionCompletion,
    ) -> Result<EngineEventBody, HostError> {
        let actual_completion_name = completion_name(&completion);
        match (&pending.kind, completion) {
            (
                PendingKind::SendPeer {
                    recipient,
                    message_id,
                },
                ActionCompletion::SendPeer { outcome, .. },
            ) => Ok(EngineEventBody::TransportFeedback {
                source_action_id: pending.action_id,
                recipient: *recipient,
                message_id: Some(MessageId(message_id.0)),
                outcome: outcome.get(),
            }),
            (
                PendingKind::Proposal {
                    work_request_id, ..
                },
                ActionCompletion::Proposal { completion, .. },
            ) => match completion {
                ProposalCompletion::Ready {
                    block_value,
                    block_ref,
                } => Ok(EngineEventBody::ProposalReady {
                    work_request_id: *work_request_id,
                    source_action_id: pending.action_id,
                    block_value,
                    block_ref,
                }),
                ProposalCompletion::Unavailable => Ok(EngineEventBody::ProposalUnavailable {
                    work_request_id: *work_request_id,
                    source_action_id: pending.action_id,
                }),
            },
            (
                PendingKind::Validation {
                    work_request_id,
                    class,
                    subject,
                    authorization_digest,
                    permits_block_value,
                },
                ActionCompletion::ValidationAvailability { available, .. },
            ) if *permits_block_value => Ok(EngineEventBody::ValidationAvailability {
                work_request_id: *work_request_id,
                source_action_id: pending.action_id,
                class: *class,
                subject: subject.clone(),
                authorization_digest: *authorization_digest,
                available,
            }),
            (
                PendingKind::Validation {
                    work_request_id,
                    class,
                    subject,
                    authorization_digest,
                    permits_block_value,
                },
                ActionCompletion::Validation { completion, .. },
            ) => {
                let (outcome, block_value) = match completion {
                    ValidationCompletion::Valid { block_value } => {
                        if !permits_block_value && block_value.is_some() {
                            return Err(HostError::CompletionMismatch(
                                "proof verification cannot return a block value".into(),
                            ));
                        }
                        (1, block_value)
                    }
                    ValidationCompletion::Invalid => (2, None),
                    ValidationCompletion::Unavailable => {
                        if !permits_block_value || !self.engine.observes_validation_availability() {
                            return Err(HostError::CompletionMismatch(
                                "engine does not defer unavailable block validation".into(),
                            ));
                        }
                        (3, None)
                    }
                };
                Ok(EngineEventBody::ValidationCompleted {
                    work_request_id: *work_request_id,
                    source_action_id: pending.action_id,
                    class: *class,
                    subject: subject.clone(),
                    authorization_digest: *authorization_digest,
                    outcome,
                    block_value,
                })
            }
            (
                PendingKind::Sync {
                    work_request_id,
                    recipient,
                    selector,
                    recovery_session_id,
                    ..
                },
                ActionCompletion::Sync {
                    source, objects, ..
                },
            ) => {
                validate_data_source(
                    self.config.node_id,
                    *recipient,
                    *recovery_session_id,
                    source,
                )?;
                let (source_kind, recovery_session_id) = source.event_fields();
                Ok(EngineEventBody::DataAvailable {
                    work_request_id: *work_request_id,
                    source_action_id: pending.action_id,
                    selector: selector.clone(),
                    source_kind,
                    recovery_session_id,
                    objects,
                })
            }
            (
                PendingKind::Timer {
                    timer_token,
                    timer_kind,
                    timer_scope_borsh,
                },
                ActionCompletion::TimerFired { .. },
            ) => Ok(EngineEventBody::TimerFired {
                timer_token: *timer_token,
                source_action_id: pending.action_id,
                timer_kind: *timer_kind,
                timer_scope_borsh: timer_scope_borsh.clone(),
            }),
            (
                PendingKind::SnapshotExport {
                    work_request_id,
                    requester,
                    operation_id,
                    request_digest,
                },
                ActionCompletion::SnapshotExport { completion, .. },
            ) => {
                let (outcome, snapshot_ref) = match completion {
                    SnapshotExportCompletion::Ready { snapshot_ref } => {
                        (SNAPSHOT_EXPORT_READY, Some(snapshot_ref))
                    }
                    SnapshotExportCompletion::SourceUnavailable => {
                        (SNAPSHOT_EXPORT_SOURCE_UNAVAILABLE, None)
                    }
                    SnapshotExportCompletion::Overloaded => (SNAPSHOT_EXPORT_OVERLOADED, None),
                };
                Ok(EngineEventBody::SnapshotExported {
                    work_request_id: *work_request_id,
                    source_action_id: pending.action_id,
                    requester: *requester,
                    operation_id: *operation_id,
                    request_digest: *request_digest,
                    outcome,
                    snapshot_ref,
                })
            }
            (
                PendingKind::SnapshotInstall {
                    work_request_id,
                    source,
                    operation_id,
                    request_digest,
                    snapshot_ref,
                    class,
                    subject,
                    authorization_digest,
                },
                ActionCompletion::SnapshotInstall { completion, .. },
            ) => Ok(EngineEventBody::SnapshotInstalled {
                work_request_id: *work_request_id,
                source_action_id: pending.action_id,
                source: *source,
                operation_id: *operation_id,
                request_digest: *request_digest,
                snapshot_ref: snapshot_ref.clone(),
                class: *class,
                subject: subject.clone(),
                authorization_digest: *authorization_digest,
                outcome: match completion {
                    SnapshotInstallCompletion::Valid => SNAPSHOT_INSTALL_VALID,
                    SnapshotInstallCompletion::Invalid => SNAPSHOT_INSTALL_INVALID,
                },
            }),
            (
                PendingKind::Delivery {
                    authority_operation_id,
                },
                ActionCompletion::DeliveryFinalized {
                    authority_operation_id: completed_authority_operation_id,
                    delivery_batch_id,
                    ledger_revision,
                    anchor,
                    delivery_cursor,
                    ..
                },
            ) => {
                if *authority_operation_id != completed_authority_operation_id {
                    return Err(HostError::CompletionMismatch(
                        "delivery authority operation ID changed".into(),
                    ));
                }
                Ok(EngineEventBody::LedgerFinalized {
                    authority_operation_id: *authority_operation_id,
                    delivery_batch_id,
                    ledger_revision,
                    anchor,
                    delivery_cursor,
                })
            }
            _ => Err(HostError::CompletionMismatch(format!(
                "expected {}, received {actual_completion_name}",
                pending.kind.name(),
            ))),
        }
    }

    async fn apply_admitted_event(
        &mut self,
        event: EngineEvent,
        lanes: &LaneSenders,
        preserve_progress: bool,
        received_unix_ms: u64,
    ) -> Result<(), HostError> {
        let mut reservation = None;
        let mut admission_error = None;
        let (observed_unix_ms, ingress_closed_through_unix_ms) = self.ingress.observe()?;
        let transition = self
            .engine
            .on_event_with_timing(
                event,
                consensus_api::EngineEventTiming {
                    received_unix_ms,
                    observed_unix_ms,
                    ingress_closed_through_unix_ms,
                },
                &mut |transition, active| {
                    let active = active.iter().cloned().collect();
                    match reserve_admitted_transition(
                        &self.config,
                        &self.pending,
                        &self.pending_sync,
                        &self.attachment_budget,
                        lanes,
                        transition,
                        &active,
                        preserve_progress,
                    ) {
                        Ok(resources) => {
                            reservation = Some((resources, active));
                            true
                        }
                        Err(error) => {
                            admission_error = Some(error);
                            false
                        }
                    }
                },
            )
            .map_err(|error| {
                let error = map_engine_error(error);
                if let HostError::ProtocolSafetyEvidence(fault) = &error {
                    // Publish before a reply or closed lane can wake the supervisor.
                    let _ = self.safety_fault.set(Arc::clone(fault));
                }
                error
            })?;
        let transition = transition.ok_or_else(|| {
            admission_error.unwrap_or_else(|| {
                HostError::InvalidTransition("engine skipped transition admission".into())
            })
        })?;
        let ((permits, attachments), active) = reservation.ok_or_else(|| {
            HostError::InvalidTransition("engine bypassed transition admission".into())
        })?;
        Self::validate_transition(self.config.retain_protocol_state, &transition)?;
        self.publish_transition(transition, lanes, permits, attachments, active)
            .await?;
        self.engine_recovery_complete.store(
            self.engine.status().recovery_complete,
            super::Ordering::Release,
        );
        Ok(())
    }

    fn validate_transition(
        retain_protocol_state: bool,
        transition: &EngineTransition,
    ) -> Result<(), HostError> {
        transition
            .validate()
            .map_err(|error| HostError::InvalidTransition(error.to_string()))?;
        if !retain_protocol_state && !transition.stable_delta.operations.is_empty() {
            return Err(HostError::InvalidTransition(
                "stateless engine emitted protocol-state mutations".into(),
            ));
        }
        if !transition.content_attachments.is_empty() && transition.action_intents.is_empty() {
            return Err(HostError::InvalidTransition(
                "content attachments require at least one consuming action".into(),
            ));
        }
        for attachment in &transition.content_attachments {
            attachment
                .validate()
                .map_err(|error| HostError::InvalidTransition(error.to_string()))?;
        }
        for intent in &transition.action_intents {
            match intent {
                EngineActionIntent::Direct {
                    declared_object_refs,
                    body,
                } => CanonicalActionPayload::validate_parts(declared_object_refs, body)
                    .map_err(|error| HostError::InvalidTransition(error.to_string()))?,
                EngineActionIntent::DeliveryLogical { delivery } => delivery
                    .validate()
                    .map_err(|error| HostError::InvalidTransition(error.to_string()))?,
            }
        }
        Ok(())
    }

    async fn publish_transition(
        &mut self,
        transition: EngineTransition,
        lanes: &LaneSenders,
        permits: LanePermits<'_>,
        attachment_reservation: AttachmentByteReservation,
        active: BTreeSet<WorkAuthorization>,
    ) -> Result<(), HostError> {
        self.turn_sequence = next_turn_sequence(self.turn_sequence)?;
        let turn_sequence = self.turn_sequence;
        let attachment_bytes = retained_attachment_bytes(&transition.content_attachments)?;
        let attachment_lease = attachment_reservation
            .retain(attachment_bytes)
            .map_err(|available| {
                HostError::InvalidTransition(format!(
                    "content attachments retain {attachment_bytes} bytes, exceeding the admitted reservation of {available} bytes"
                ))
            })?;
        let attachments: Arc<[SharedContentAttachment]> = transition
            .content_attachments
            .into_iter()
            .map(SharedContentAttachment::from)
            .collect::<Vec<_>>()
            .into();
        let mut next_timers = self.active_timers.clone();
        let mut retire = Vec::new();
        let mut pending = Vec::new();
        let mut tasks = Vec::with_capacity(transition.action_intents.len());
        for (index, intent) in transition.action_intents.into_iter().enumerate() {
            let action_index = u32::try_from(index)
                .map_err(|_| HostError::Identity("action index overflow".into()))?;
            let action_id = self.allocate_action_id(action_index, &intent)?;
            if self.pending.contains_key(&action_id)
                || pending
                    .iter()
                    .any(|item: &PendingAction| item.action_id == action_id)
            {
                return Err(HostError::Identity("action ID collision".into()));
            }
            match intent {
                EngineActionIntent::Direct {
                    declared_object_refs,
                    body,
                } => {
                    let context = ActionContext {
                        ticket: ActionTicket {
                            action_id,
                            lifecycle_generation: self.config.lifecycle_generation,
                        },
                        turn_sequence,
                        declared_object_refs: Arc::from(declared_object_refs),
                        content_attachments: Arc::clone(&attachments),
                        attachment_lease: attachment_lease.clone(),
                    };
                    self.plan_direct(
                        context,
                        action_index,
                        body,
                        &mut next_timers,
                        &mut retire,
                        &mut pending,
                        &mut tasks,
                    )?;
                }
                EngineActionIntent::DeliveryLogical { delivery } => {
                    let block_refs = delivery
                        .logical_deliveries
                        .iter()
                        .filter_map(|entry| {
                            let types::DecisionValue::Block(block) = &entry.delivered_value else {
                                return None;
                            };
                            Some(ActionObjectRef {
                                object_kind: ActionObjectKind::RegularBlock,
                                object_id: Hash32(block.block_id.0),
                            })
                        })
                        .collect::<Vec<_>>();
                    let context = ActionContext {
                        ticket: ActionTicket {
                            action_id,
                            lifecycle_generation: self.config.lifecycle_generation,
                        },
                        turn_sequence,
                        declared_object_refs: Arc::from(block_refs),
                        content_attachments: Arc::clone(&attachments),
                        attachment_lease: attachment_lease.clone(),
                    };
                    let authority_operation_id =
                        self.allocate_delivery_authority(action_id, &delivery)?;
                    pending.push(PendingAction {
                        action_id,
                        lifecycle_generation: self.config.lifecycle_generation,
                        turn_sequence: context.turn_sequence,
                        action_index,
                        object_refs: Arc::clone(&context.declared_object_refs),
                        kind: PendingKind::Delivery {
                            authority_operation_id,
                        },
                    });
                    tasks.push(PlannedTask::Delivery(DeliveryTask {
                        context,
                        authority_operation_id,
                        delivery: Box::new(delivery),
                    }));
                }
            }
        }

        // Use the same committed projection as candidate admission. Do not
        // remove old requests until the admitted transition is published.
        retire.extend(
            self.pending_sync
                .iter()
                .filter_map(|(id, authorization)| (!active.contains(authorization)).then_some(*id)),
        );
        let retire = retire.into_iter().collect::<BTreeSet<_>>();
        pending.retain(|action| {
            !retire.contains(&action.action_id) && !action.kind.sync_is_revoked(&active)
        });

        let counts = TaskCounts::from_tasks(&tasks);
        let retiring = retire
            .iter()
            .filter(|action_id| self.pending.contains_key(action_id))
            .count();
        let retained_pending = self
            .pending
            .len()
            .checked_sub(retiring)
            .ok_or_else(|| HostError::Identity("pending action count underflowed".into()))?;
        let available_pending = self
            .config
            .max_pending_actions
            .saturating_sub(retained_pending);
        if pending.len() > available_pending {
            return Err(HostError::Identity(
                "pending action count changed after candidate admission".into(),
            ));
        }
        lanes.ensure_open()?;
        // The actor is the only producer for these lanes. Once preflight has
        // proven the actual turn fits, dropping the borrowed permits before durable
        // I/O is safe: while this serialized turn awaits, receivers can only
        // increase capacity. This also keeps the actor future Send.
        drop(permits);
        Self::apply_journal(
            Arc::clone(&self.journal),
            self.config.lifecycle_generation,
            &transition.stable_delta,
        )
        .await?;
        let mut permits = LanePermits::try_reserve_committed_turn(lanes, counts.lanes())?;

        for action_id in retire {
            self.pending.remove(&action_id);
            self.pending_sync.remove(&action_id);
        }
        self.active_work = active;
        self.active_timers = next_timers;
        for action in pending {
            self.restore(action.action_id, action);
        }
        // Publish ticket liveness before a worker can dequeue a newly emitted
        // SYNC. Failed admission never reaches this point and cannot revoke work.
        if counts.sync > 0 || !self.sync_actions.borrow().is_empty() {
            self.publish_sync_actions();
        }
        for task in tasks {
            task.send(&mut permits);
        }
        lanes.ensure_open()?;
        self.attachment_budget.capacity_changed.notify_waiters();
        Ok(())
    }

    async fn apply_journal(
        journal: Arc<dyn ProtocolStateJournal>,
        lifecycle_generation: u64,
        stable_delta: &consensus_api::StableDelta,
    ) -> Result<(), HostError> {
        if stable_delta.operations.is_empty() {
            return Ok(());
        }
        journal
            .apply(lifecycle_generation, stable_delta)
            .await
            .map_err(|error| HostError::Journal(error.to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_direct(
        &mut self,
        context: ActionContext,
        action_index: u32,
        body: CanonicalActionBody,
        next_timers: &mut BTreeMap<TimerKey, ActionId>,
        retire: &mut Vec<ActionId>,
        pending: &mut Vec<PendingAction>,
        tasks: &mut Vec<PlannedTask>,
    ) -> Result<(), HostError> {
        let action_id = context.ticket.action_id;
        match body {
            CanonicalActionBody::SendPeer {
                recipient,
                message_id,
                message_core_borsh,
                payload_borsh,
                auth_kind,
            } => {
                pending.push(PendingAction {
                    action_id,
                    lifecycle_generation: self.config.lifecycle_generation,
                    turn_sequence: context.turn_sequence,
                    action_index,
                    object_refs: Arc::clone(&context.declared_object_refs),
                    kind: PendingKind::SendPeer {
                        recipient,
                        message_id,
                    },
                });
                tasks.push(PlannedTask::Send(SendPeerTask {
                    context,
                    recipient,
                    message_id,
                    message_core_borsh,
                    payload_borsh,
                    auth_kind,
                }));
            }
            CanonicalActionBody::LocalWork { work } => {
                let superseded: Option<fn(&PendingKind) -> bool> =
                    if matches!(&work, LocalWorkBody::BuildProposal { .. }) {
                        Some(|kind: &PendingKind| matches!(kind, PendingKind::Proposal { .. }))
                    } else if matches!(&work, LocalWorkBody::InstallSnapshot { .. }) {
                        Some(|kind: &PendingKind| {
                            matches!(
                                kind,
                                PendingKind::Proposal { .. } | PendingKind::SnapshotInstall { .. }
                            )
                        })
                    } else {
                        None
                    };
                if let Some(is_superseded) = superseded {
                    // A protocol may abandon an in-flight build after a view,
                    // parent, or finalized-ledger transition and immediately
                    // request its replacement. A snapshot installation also
                    // supersedes older proposal and snapshot I/O. Delivery
                    // retains FIFO ownership of the contiguous public cursor.
                    // The old worker cannot be cancelled here, but exact host
                    // correlation prevents it from committing after retirement.
                    for action_id in self.pending.iter().filter_map(|(action_id, pending)| {
                        is_superseded(&pending.kind).then_some(*action_id)
                    }) {
                        if !retire.contains(&action_id) {
                            retire.push(action_id);
                        }
                    }
                    for action_id in pending
                        .iter()
                        .filter_map(|pending| {
                            is_superseded(&pending.kind).then_some(pending.action_id)
                        })
                        .collect::<Vec<_>>()
                    {
                        if !retire.contains(&action_id) {
                            retire.push(action_id);
                        }
                    }
                }
                let work_request_id = work_request_id(
                    self.config.node_id,
                    self.config.boot_id,
                    self.config.lifecycle_generation,
                    action_id,
                    0,
                )
                .map_err(|error| HostError::Identity(error.to_string()))?;
                let kind = pending_local_work(work_request_id, &work);
                pending.push(PendingAction {
                    action_id,
                    lifecycle_generation: self.config.lifecycle_generation,
                    turn_sequence: context.turn_sequence,
                    action_index,
                    object_refs: Arc::clone(&context.declared_object_refs),
                    kind,
                });
                tasks.push(PlannedTask::LocalWork(LocalWorkTask {
                    context,
                    work_request_id,
                    work,
                }));
            }
            CanonicalActionBody::Sync {
                recipient,
                selector,
                class,
                subject,
                authorization_digest,
            } => {
                let work_request_id = work_request_id(
                    self.config.node_id,
                    self.config.boot_id,
                    self.config.lifecycle_generation,
                    action_id,
                    0,
                )
                .map_err(|error| HostError::Identity(error.to_string()))?;
                let recovery_session_id = self.engine.action_recovery_session(
                    recipient,
                    class,
                    &subject,
                    authorization_digest,
                );
                pending.push(PendingAction {
                    action_id,
                    lifecycle_generation: self.config.lifecycle_generation,
                    turn_sequence: context.turn_sequence,
                    action_index,
                    object_refs: Arc::clone(&context.declared_object_refs),
                    kind: PendingKind::Sync {
                        work_request_id,
                        recipient,
                        selector: selector.clone(),
                        recovery_session_id,
                        authorization: WorkAuthorization {
                            class,
                            subject: subject.clone(),
                            authorization_digest,
                        },
                    },
                });
                tasks.push(PlannedTask::Sync(SyncTask {
                    context,
                    work_request_id,
                    recipient,
                    selector,
                    class,
                    subject,
                    authorization_digest,
                    recovery_session_id,
                }));
            }
            CanonicalActionBody::Timer { timer } => {
                self.plan_timer(
                    context,
                    action_index,
                    timer,
                    next_timers,
                    retire,
                    pending,
                    tasks,
                )?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_timer(
        &self,
        context: ActionContext,
        action_index: u32,
        timer: TimerOperation,
        next_timers: &mut BTreeMap<TimerKey, ActionId>,
        retire: &mut Vec<ActionId>,
        pending: &mut Vec<PendingAction>,
        tasks: &mut Vec<PlannedTask>,
    ) -> Result<(), HostError> {
        let action_id = context.ticket.action_id;
        let (key, timer_token) = match &timer {
            TimerOperation::Schedule {
                timer_kind,
                timer_scope_borsh,
                ..
            } => {
                let key = TimerKey::new(*timer_kind, timer_scope_borsh.clone());
                if next_timers.contains_key(&key) {
                    return Err(HostError::InvalidTransition(
                        "timer schedule collides with an active timer".into(),
                    ));
                }
                let token = self.allocate_timer_token(action_id)?;
                next_timers.insert(key.clone(), action_id);
                pending.push(PendingAction {
                    action_id,
                    lifecycle_generation: self.config.lifecycle_generation,
                    turn_sequence: context.turn_sequence,
                    action_index,
                    object_refs: Arc::clone(&context.declared_object_refs),
                    kind: PendingKind::Timer {
                        timer_token: token,
                        timer_kind: *timer_kind,
                        timer_scope_borsh: timer_scope_borsh.clone(),
                    },
                });
                (key, Some(token))
            }
            TimerOperation::Cancel {
                timer_kind,
                timer_scope_borsh,
                expected_active_action_id,
            } => {
                let key = TimerKey::new(*timer_kind, timer_scope_borsh.clone());
                require_active_timer(next_timers, &key, *expected_active_action_id)?;
                next_timers.remove(&key);
                retire.push(*expected_active_action_id);
                (key, None)
            }
            TimerOperation::Replace {
                timer_kind,
                timer_scope_borsh,
                expected_active_action_id,
                ..
            } => {
                let key = TimerKey::new(*timer_kind, timer_scope_borsh.clone());
                require_active_timer(next_timers, &key, *expected_active_action_id)?;
                retire.push(*expected_active_action_id);
                let token = self.allocate_timer_token(action_id)?;
                next_timers.insert(key.clone(), action_id);
                pending.push(PendingAction {
                    action_id,
                    lifecycle_generation: self.config.lifecycle_generation,
                    turn_sequence: context.turn_sequence,
                    action_index,
                    object_refs: Arc::clone(&context.declared_object_refs),
                    kind: PendingKind::Timer {
                        timer_token: token,
                        timer_kind: *timer_kind,
                        timer_scope_borsh: timer_scope_borsh.clone(),
                    },
                });
                (key, Some(token))
            }
        };
        let _ = key;
        tasks.push(PlannedTask::Timer(TimerTask {
            context,
            timer_token,
            operation: timer,
        }));
        Ok(())
    }

    fn allocate_action_id(
        &self,
        action_index: u32,
        intent: &EngineActionIntent,
    ) -> Result<ActionId, HostError> {
        let digest = hash_borsh(
            "runtime/host-action",
            &(
                self.config.node_id,
                self.config.boot_id,
                self.config.lifecycle_generation,
                self.turn_sequence,
                action_index,
                intent,
            ),
        )
        .map_err(|error| HostError::Identity(error.to_string()))?;
        Ok(ActionId(digest.0))
    }

    fn allocate_timer_token(&self, action_id: ActionId) -> Result<TimerToken, HostError> {
        timer_token(
            self.config.node_id,
            self.config.boot_id,
            self.config.lifecycle_generation,
            action_id,
            0,
        )
        .map_err(|error| HostError::Identity(error.to_string()))
    }

    fn allocate_delivery_authority<T: borsh::BorshSerialize>(
        &mut self,
        action_id: ActionId,
        payload: &T,
    ) -> Result<AuthorityOperationId, HostError> {
        let digest = hash_borsh("runtime/delivery-logical", &(action_id, payload))
            .map_err(|error| HostError::Identity(error.to_string()))?;
        self.allocate_authority_from_digest(digest)
    }

    fn allocate_authority_from_digest(
        &mut self,
        durable_identity: Hash32,
    ) -> Result<AuthorityOperationId, HostError> {
        self.authority_counter = self
            .authority_counter
            .checked_add(1)
            .ok_or_else(|| HostError::Identity("authority counter overflow".into()))?;
        authority_operation_id(
            self.config.node_id,
            self.config.boot_id,
            self.authority_counter,
            AuthorityOperationKind::LedgerFinalization,
            durable_identity,
        )
        .map_err(|error| HostError::Identity(error.to_string()))
    }

    fn retire(&mut self, action_id: ActionId, pending: &PendingAction) {
        self.pending.remove(&action_id);
        self.pending_sync.remove(&action_id);
        if let PendingKind::Timer {
            timer_kind,
            timer_scope_borsh,
            ..
        } = &pending.kind
        {
            let key = TimerKey::new(*timer_kind, timer_scope_borsh.clone());
            if self.active_timers.get(&key) == Some(&action_id) {
                self.active_timers.remove(&key);
            }
        }
    }

    fn restore(&mut self, action_id: ActionId, pending: PendingAction) {
        if let PendingKind::Timer {
            timer_kind,
            timer_scope_borsh,
            ..
        } = &pending.kind
        {
            self.active_timers.insert(
                TimerKey::new(*timer_kind, timer_scope_borsh.clone()),
                action_id,
            );
        }
        if let PendingKind::Sync { authorization, .. } = &pending.kind {
            self.pending_sync.insert(action_id, authorization.clone());
        }
        self.pending.insert(action_id, pending);
    }
}
