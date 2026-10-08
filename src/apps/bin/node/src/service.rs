//! `node-api` adapter over the bounded validator runtime.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use crypto::{Ed25519KeyPair, X25519Secret};
use node_api::{
    AccountSnapshot, AdmissionOutcome, CompactTransaction, DecisionEvidenceSnapshot,
    FinalizedBlock, FinalizedChain, LifecycleCommand, LifecycleSnapshot, NodeHealth, NodeService,
    NodeSummary, ReplicaReceiptSnapshot, ResolvedReceiptSetSnapshot, ServiceError,
    TransactionSnapshot, TransactionState,
};
use tokio::{sync::watch, task::JoinHandle};
use types::{Address32, GenesisContext, NodeId, TxId};

use dataplane::{
    config::{LoadedP2pConfig, NodeRunMode, ResourceLimits},
    peers::{P2pHandle, P2pNetwork},
    runtime::{
        AdmissionFailure, AdmissionResult, Lifecycle, TransactionLookup, ValidatorRuntime,
        bindings::{AbsoluteTiming, ProtocolBindings},
    },
};

const SERVICE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const SHUTDOWN_SNAPSHOT_TIMEOUT: Duration = Duration::from_millis(250);

#[cfg(feature = "benchmark")]
use crate::performance::PerformanceSnapshotSource;
#[cfg(feature = "benchmark")]
use dataplane::performance::{PerformanceMetrics, PerformanceSnapshot};

pub(crate) struct DataPlaneService {
    node_id: u32,
    mode: NodeRunMode,
    genesis: Arc<GenesisContext>,
    genesis_hash: types::Hash32,
    allow_lifecycle: bool,
    _p2p: P2pNetwork,
    runtime: Arc<ValidatorRuntime>,
    #[cfg(feature = "benchmark")]
    performance_metrics: Arc<PerformanceMetrics>,
    shutdown: watch::Sender<bool>,
    shutdown_lock: Arc<tokio::sync::Mutex<()>>,
    fatal_monitor: Option<JoinHandle<()>>,
    timing_monitor: Option<JoinHandle<()>>,
}

impl DataPlaneService {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open(
        node_id: u32,
        mode: NodeRunMode,
        genesis: Arc<GenesisContext>,
        genesis_hash: types::Hash32,
        signing_key: Arc<Ed25519KeyPair>,
        agreement_secret: Arc<X25519Secret>,
        threshold_share: Option<crypto::ThresholdSecretShare>,
        data_dir: &std::path::Path,
        resources: &ResourceLimits,
        absolute_timing: Option<Arc<crate::timing::AbsoluteTimingGate>>,
        p2p_config: LoadedP2pConfig,
        allow_lifecycle: bool,
        ignore_reconnect_messages: bool,
    ) -> anyhow::Result<Self> {
        let local_node_id = NodeId(node_id);
        let mut factory =
            consensus_registry::create_protocol_factory(local_node_id, genesis.as_ref().clone())?;
        if let Some(share) = threshold_share {
            factory.bind_threshold_share(share)?;
        }
        let factory: Arc<dyn consensus_api::ProtocolFactory> = Arc::from(factory);
        let verifier = factory.verifier_bundle();
        let protocol = ProtocolBindings {
            factory,
            absolute_scheduler_contract: consensus_registry::absolute_scheduler_contract(&genesis)?,
        };
        let peers = P2pHandle::new(&genesis, resources)?;
        #[cfg(feature = "benchmark")]
        let performance_metrics = Arc::new(PerformanceMetrics::default());
        let runtime = Arc::new(
            ValidatorRuntime::open(
                local_node_id,
                mode,
                Arc::clone(&genesis),
                genesis_hash,
                Arc::clone(&signing_key),
                Arc::clone(&agreement_secret),
                data_dir,
                resources,
                absolute_timing
                    .clone()
                    .map(|gate| gate as Arc<dyn AbsoluteTiming>),
                #[cfg(feature = "benchmark")]
                Arc::clone(&performance_metrics),
                peers.clone(),
                protocol.clone(),
            )
            .await?,
        );
        let (shutdown, timing_shutdown) = watch::channel(false);
        let timing_monitor = absolute_timing.map(|gate| {
            let runtime = Arc::clone(&runtime);
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                if let Err(error) = crate::timing::monitor_absolute_timing(
                    gate,
                    Arc::clone(&runtime),
                    timing_shutdown,
                )
                .await
                {
                    runtime.fail_stop();
                    shutdown.send_replace(true);
                    tracing::error!(
                        fault_code = crate::timing::CLOCK_ASSUMPTION_FAULT_CODE,
                        ?error,
                        "absolute timing gate failed closed"
                    );
                }
            })
        });
        let p2p = match P2pNetwork::start(
            p2p_config,
            local_node_id,
            Arc::clone(&genesis),
            signing_key,
            agreement_secret,
            resources,
            ignore_reconnect_messages,
            peers,
            Arc::downgrade(&runtime),
            Arc::clone(&verifier),
        )
        .await
        {
            Ok(p2p) => p2p,
            Err(error) => {
                shutdown.send_replace(true);
                if let Some(task) = &timing_monitor {
                    task.abort();
                }
                let _ = runtime.transition(Lifecycle::ShuttingDown).await;
                return Err(error);
            }
        };
        let fatal_monitor = {
            let runtime = Arc::clone(&runtime);
            let evidence_directory = data_dir.to_path_buf();
            let shutdown = shutdown.clone();
            let mut service_shutdown = shutdown.subscribe();
            tokio::spawn(async move {
                tokio::select! {
                    () = runtime.wait_for_failure() => {
                        runtime.fail_stop();
                        if let Some(fault) = runtime.protocol_safety_fault() {
                            let exported = tokio::task::spawn_blocking(move || {
                                match fault.verify(verifier.as_ref()) {
                                    Ok(summary) => tracing::error!(
                                        evidence_digest = %hex::encode(summary.evidence_digest.as_bytes()),
                                        "protocol safety evidence independently verified"
                                    ),
                                    Err(error) => tracing::error!(%error, "protocol safety evidence remains unverified"),
                                }
                                crate::safety::write_evidence(&evidence_directory, &fault.evidence)
                            }).await;
                            match exported {
                                Ok(Ok(path)) => tracing::error!(path = %path.display(), "protocol safety evidence saved"),
                                other => tracing::error!(error = ?other, "could not save protocol safety evidence"),
                            }
                        }
                        shutdown.send_replace(true);
                        tracing::error!("validator runtime supervisor failed closed");
                    }
                    () = wait_for_shutdown(&mut service_shutdown) => {}
                }
            })
        };
        Ok(Self {
            node_id,
            mode,
            genesis,
            genesis_hash,
            allow_lifecycle,
            _p2p: p2p,
            runtime,
            #[cfg(feature = "benchmark")]
            performance_metrics,
            shutdown,
            shutdown_lock: Arc::new(tokio::sync::Mutex::new(())),
            fatal_monitor: Some(fatal_monitor),
            timing_monitor,
        })
    }

    pub(crate) async fn wait_for_shutdown(&self) {
        let mut shutdown = self.shutdown.subscribe();
        wait_for_shutdown(&mut shutdown).await;
    }

    pub(crate) fn has_failed(&self) -> bool {
        self.runtime.has_failed()
    }

    pub(crate) async fn shutdown(&self) {
        if let Err(error) = self.shutdown_runtime().await {
            tracing::error!(%error, "validator runtime did not shut down cleanly");
        }
    }

    async fn shutdown_runtime(&self) -> anyhow::Result<dataplane::runtime::RuntimeSnapshot> {
        let shutdown_guard = Arc::clone(&self.shutdown_lock).lock_owned().await;
        let runtime = Arc::clone(&self.runtime);
        let shutdown = self.shutdown.clone();
        let deadline = tokio::time::Instant::now() + SERVICE_SHUTDOWN_TIMEOUT;
        // Once admitted, shutdown owns its deadline and exit notification even
        // if the HTTP request or process-signal waiter is cancelled.
        tokio::spawn(async move {
            let _shutdown = shutdown_guard;
            if *shutdown.borrow() {
                return tokio::time::timeout(SHUTDOWN_SNAPSHOT_TIMEOUT, runtime.snapshot())
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("timed out reading the stopped runtime snapshot")
                    })?;
            }

            let result = match tokio::time::timeout_at(
                deadline,
                runtime.transition(Lifecycle::ShuttingDown),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!(
                    "runtime shutdown exceeded the {SERVICE_SHUTDOWN_TIMEOUT:?} deadline"
                )),
            };
            if result.is_err() {
                runtime.fail_stop();
            }
            shutdown.send_replace(true);
            result
        })
        .await
        .map_err(|error| anyhow::anyhow!("join service shutdown: {error}"))?
    }
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow() && shutdown.changed().await.is_ok() {}
}

impl Drop for DataPlaneService {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        if let Some(task) = &self.timing_monitor {
            task.abort();
        }
        if let Some(task) = &self.fatal_monitor {
            task.abort();
        }
    }
}

#[cfg(feature = "benchmark")]
#[async_trait]
impl PerformanceSnapshotSource for DataPlaneService {
    async fn performance_snapshot(&self, after_sequence: u64, limit: usize) -> PerformanceSnapshot {
        let runtime_ready = self.runtime.ready();
        let established_peer_count = self.runtime.established_peer_count();
        let expected_peer_count = self.genesis.committee.members.len().saturating_sub(1);
        let ready = runtime_ready && established_peer_count == expected_peer_count;
        self.performance_metrics.snapshot(
            after_sequence,
            limit,
            self.runtime.pending_transactions(),
            ready,
            Some(established_peer_count),
        )
    }
}

#[async_trait]
impl NodeService for DataPlaneService {
    fn health(&self) -> NodeHealth {
        tracing::trace!(
            established_peer_count = self.runtime.established_peer_count(),
            "sampled authenticated peer connectivity"
        );
        let (lifecycle, ready) = self.runtime.cached_health();
        let live = !*self.shutdown.borrow()
            && !self.runtime.has_failed()
            && lifecycle != Lifecycle::ShuttingDown;
        NodeHealth {
            live,
            ready: live && ready,
        }
    }

    async fn node_summary(&self) -> Result<NodeSummary, ServiceError> {
        let snapshot = self
            .runtime
            .snapshot()
            .await
            .map_err(|_| ServiceError::Internal)?;
        let ready = self.runtime.ready();
        Ok(NodeSummary {
            node_id: self.node_id,
            mode: self.mode.label().to_owned(),
            lifecycle: snapshot.lifecycle.label().to_owned(),
            ready,
            chain_id: self.genesis.genesis.chain_id.0,
            genesis_hash: self.genesis_hash.0,
            membership_hash: self.genesis.genesis.membership_hash.0,
            protocol_id: self.genesis.manifest.protocol_id.0,
            epoch: self.genesis.manifest.epoch.0,
            current_view: self.runtime.current_view().await,
            finalized_height: Some(snapshot.cursor.head.height),
            snapshot_accounts: u64::try_from(snapshot.snapshot_accounts).unwrap_or(u64::MAX),
        })
    }

    async fn lifecycle(&self) -> Result<LifecycleSnapshot, ServiceError> {
        let snapshot = self
            .runtime
            .snapshot()
            .await
            .map_err(|_| ServiceError::Internal)?;
        Ok(LifecycleSnapshot {
            state: snapshot.lifecycle.label().to_owned(),
            generation: snapshot.lifecycle_generation,
            ready: self.runtime.ready(),
        })
    }

    async fn transition_lifecycle(
        &self,
        command: LifecycleCommand,
    ) -> Result<LifecycleSnapshot, ServiceError> {
        if !self.allow_lifecycle {
            return Err(ServiceError::unavailable(
                "lifecycle management is disabled",
            ));
        }
        let current = self
            .runtime
            .snapshot()
            .await
            .map_err(|_| ServiceError::Internal)?
            .lifecycle;
        let target = match (current, command) {
            (Lifecycle::Awake, LifecycleCommand::Sleep) => Lifecycle::Asleep,
            (Lifecycle::Recovering, LifecycleCommand::Sleep) if self.runtime.timing_suspended() => {
                Lifecycle::Asleep
            }
            (Lifecycle::Asleep, LifecycleCommand::Wake) => Lifecycle::Awake,
            (
                Lifecycle::Awake | Lifecycle::Asleep | Lifecycle::Recovering,
                LifecycleCommand::Shutdown,
            ) => Lifecycle::ShuttingDown,
            _ => return Err(ServiceError::conflict("invalid lifecycle transition")),
        };
        let snapshot = if target == Lifecycle::ShuttingDown {
            self.shutdown_runtime().await
        } else {
            self.runtime.transition(target).await
        }
        .map_err(|_| ServiceError::unavailable("consensus lifecycle transition failed"))?;
        let response = LifecycleSnapshot {
            state: snapshot.lifecycle.label().to_owned(),
            generation: snapshot.lifecycle_generation,
            ready: self.runtime.ready(),
        };
        Ok(response)
    }

    async fn admit_batch(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> Result<Vec<AdmissionOutcome>, ServiceError> {
        self.runtime
            .admit_local(transactions)
            .await
            .map(|reply| {
                reply
                    .results
                    .into_iter()
                    .map(|result| match result {
                        AdmissionResult::Admitted(tx_id) => {
                            AdmissionOutcome::Admitted { tx_id: tx_id.0 }
                        }
                        AdmissionResult::Duplicate(tx_id) => {
                            AdmissionOutcome::Duplicate { tx_id: tx_id.0 }
                        }
                        AdmissionResult::Rejected { code, message, .. } => {
                            AdmissionOutcome::Rejected {
                                code: code.to_owned(),
                                message: message.to_owned(),
                            }
                        }
                    })
                    .collect()
            })
            .map_err(|error| {
                tracing::debug!(%error, "transaction batch admission failed");
                map_admission_failure(&error)
            })
    }

    async fn transaction(
        &self,
        tx_id: [u8; 32],
    ) -> Result<Option<TransactionSnapshot>, ServiceError> {
        let tx_id = TxId(tx_id);
        let Some(lookup) = self
            .runtime
            .transaction(tx_id)
            .await
            .map_err(|error| map_read_failure(&error))?
        else {
            return Ok(None);
        };
        let snapshot = match lookup {
            TransactionLookup::Pending => TransactionSnapshot {
                tx_id: tx_id.0,
                state: TransactionState::Pending,
                finalized_height: None,
                resolved_receipt_set: ResolvedReceiptSetSnapshot::default(),
            },
            TransactionLookup::Finalized {
                height,
                resolved_receipt_set,
            } => TransactionSnapshot {
                tx_id: tx_id.0,
                state: TransactionState::Finalized,
                finalized_height: Some(height),
                resolved_receipt_set: project_resolved_receipts(resolved_receipt_set)
                    .map_err(|_| ServiceError::Internal)?,
            },
        };
        Ok(Some(snapshot))
    }

    async fn account(&self, address: [u8; 32]) -> Result<Option<AccountSnapshot>, ServiceError> {
        self.runtime
            .account(Address32(address))
            .await
            .map(|account| {
                account.map(|account| AccountSnapshot {
                    address: account.address.0,
                    balance: account.balance.0,
                    next_nonce: account.next_nonce.0,
                    updated_height: account.updated_height,
                })
            })
            .map_err(|error| map_read_failure(&error))
    }

    async fn finalized_chain(&self, limit: usize) -> Result<FinalizedChain, ServiceError> {
        let snapshot = self
            .runtime
            .snapshot()
            .await
            .map_err(|error| map_read_failure(&error))?;
        let stored = self
            .runtime
            .recent_chain_at(snapshot.cursor.head.height, limit)
            .await
            .map_err(|error| map_read_failure(&error))?;
        let blocks = project_finalized_blocks(
            snapshot.cursor.head.height,
            snapshot.cursor.head.block_id.0,
            stored,
            limit,
        );
        Ok(FinalizedChain {
            node_id: self.node_id,
            finalized_height: snapshot.cursor.head.height,
            finalized_block_id: snapshot.cursor.head.block_id.0,
            blocks,
        })
    }
}

fn project_finalized_blocks(
    finalized_height: u64,
    finalized_block_id: [u8; 32],
    stored: Vec<dataplane::runtime::CompactChainBlock>,
    limit: usize,
) -> Vec<FinalizedBlock> {
    let mut blocks = Vec::with_capacity(stored.len().max(1));
    if finalized_height == 0 && limit > 0 {
        blocks.push(FinalizedBlock {
            block_id: finalized_block_id,
            parent_block_id: None,
            height: 0,
            spends: Vec::new(),
        });
    } else if !stored.is_empty() {
        if stored.first().is_some_and(|block| block.height == 1) && stored.len() < limit {
            blocks.push(FinalizedBlock {
                block_id: stored[0].parent_block_id.0,
                parent_block_id: None,
                height: 0,
                spends: Vec::new(),
            });
        }
        for stored_block in stored {
            let spends = stored_block
                .spends
                .into_iter()
                .map(|spend| CompactTransaction {
                    tx_id: spend.tx_id.0,
                    sender: spend.sender.0,
                    nonce: spend.nonce,
                })
                .collect();
            blocks.push(FinalizedBlock {
                block_id: stored_block.block_id.0,
                parent_block_id: Some(stored_block.parent_block_id.0),
                height: stored_block.height,
                spends,
            });
        }
    }
    blocks
}

fn project_resolved_receipts(
    resolved: types::ResolvedReceiptSet,
) -> anyhow::Result<ResolvedReceiptSetSnapshot> {
    let receipts = resolved
        .receipts
        .into_iter()
        .map(|receipt| {
            let receipt_match_digest = crypto::receipt_match_digest(&receipt.match_core)?;
            Ok(ReplicaReceiptSnapshot {
                match_core_borsh: types::strict_encode(&receipt.match_core)?,
                receipt_match_digest: receipt_match_digest.0,
                finality_reference_borsh: types::strict_encode(&receipt.finality_reference)?,
                signer: receipt.signer.0,
                signature: receipt.signature.0,
                evidence_bundle_borsh: types::strict_encode(&receipt.evidence_bundle)?,
                diagnostic_ledger_revision: receipt.diagnostic_ledger_revision,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let decision_evidence_objects = resolved
        .decision_evidence_objects
        .into_iter()
        .map(|evidence| {
            let decision_evidence_id = crypto::decision_evidence_id(&evidence)?;
            Ok(DecisionEvidenceSnapshot {
                decision_evidence_id: decision_evidence_id.0,
                canonical_borsh: types::strict_encode(&evidence)?,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(ResolvedReceiptSetSnapshot {
        receipts,
        decision_evidence_objects,
    })
}

fn map_read_failure(_error: &anyhow::Error) -> ServiceError {
    // Read-side storage, coordinator and projection failures are not client
    // transaction validation failures. Keep the public classification honest
    // until those internal boundaries expose a typed availability error.
    ServiceError::Internal
}

fn map_admission_failure(error: &AdmissionFailure) -> ServiceError {
    match error {
        AdmissionFailure::Overloaded(_) => ServiceError::QueueFull {
            retry_after_seconds: 1,
        },
        AdmissionFailure::Unavailable(_) => {
            ServiceError::unavailable("validator consensus is not ready")
        }
        AdmissionFailure::Rejected(_) => ServiceError::invalid("transaction batch is invalid"),
        AdmissionFailure::Internal(_) => ServiceError::Internal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_failures_map_without_inspecting_messages() {
        assert!(matches!(
            map_admission_failure(&AdmissionFailure::Overloaded(
                "message contains neither full nor overloaded".to_owned(),
            )),
            ServiceError::QueueFull {
                retry_after_seconds: 1
            }
        ));
        assert!(matches!(
            map_admission_failure(&AdmissionFailure::Unavailable(
                "message deliberately says validation".to_owned(),
            )),
            ServiceError::Unavailable(_)
        ));
        assert!(matches!(
            map_admission_failure(&AdmissionFailure::Rejected(
                "message deliberately says queue full".to_owned(),
            )),
            ServiceError::Invalid(_)
        ));
        assert_eq!(
            map_admission_failure(&AdmissionFailure::Internal(
                "message deliberately says overloaded".to_owned(),
            )),
            ServiceError::Internal
        );
    }

    #[test]
    fn read_failures_are_never_classified_from_message_text() {
        for message in [
            "validation failed",
            "batch queue full",
            "lifecycle not ready",
        ] {
            assert_eq!(
                map_read_failure(&anyhow::anyhow!(message)),
                ServiceError::Internal
            );
        }
    }

    #[test]
    fn checkpoint_only_chain_keeps_the_cursor_without_inventing_a_block() {
        let blocks = project_finalized_blocks(9, [9; 32], Vec::new(), 64);
        assert_eq!(blocks, [] as [node_api::FinalizedBlock; 0]);

        let genesis = project_finalized_blocks(0, [7; 32], Vec::new(), 64);
        assert_eq!(genesis.len(), 1);
        assert_eq!(genesis[0].block_id, [7; 32]);
        assert_eq!(genesis[0].height, 0);
        assert_eq!(genesis[0].parent_block_id, None);
    }
}
