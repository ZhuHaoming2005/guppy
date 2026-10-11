use super::*;
use crate::cli::{TransactionQuery, WaitTransaction};
use axum::{
    Json, Router,
    extract::Query,
    routing::{get, post},
};
use client_sdk::domain::{
    self, Balance, BlockHeader, BlockId, BlockValue, ChainId, Committee, ConsensusCriticalLimits,
    ConsensusManifest, ConsensusPosition, ConsensusPositionKind, DecisionEvidence, DecisionValue,
    DeliveryCore, Epoch, FinalityEvidenceBundle, FinalityReferenceCore, FinalityReferenceKind,
    GenesisContext, GenesisCore, Hash32, InitialAccount, Member, NodeId, Nonce, ProtocolConfig,
    ProtocolId, ReceiptMatchCore, ReplicaFinalizedReceipt, TxId, X25519PublicKey,
};
use client_sdk::{ClientSafetyMode, TrustedGenesis};
use consensus_guppy::Params;
use crypto::{
    Ed25519KeyPair, ancestry_path_digest, block_id, decision_evidence_id, decision_identity,
    delivery_id, membership_hash, protocol_manifest_hash, receipt_match_digest,
    receipt_signature_digest, state_root,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::{collections::BTreeMap, future::pending, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Barrier,
    task::JoinHandle,
};

const TEST_EPOCH: Epoch = Epoch(1);

#[test]
fn adapter_policy_preserves_matching_groups_and_ambiguous_evidence_rejection() {
    use client_sdk::{ClientAcceptanceResult, ResolvedReceiptSet};

    let fixture = NetworkFixture::new();
    let bundle =
        consensus_registry::create_verifier_bundle(fixture.trust.context().clone()).unwrap();
    let policy = bundle.client_acceptance_policy();
    let committee = &fixture.trust.context().committee;
    let (evidence, receipts) = fixture.finalized_receipts();
    let mut set = ResolvedReceiptSet {
        receipts,
        decision_evidence_objects: vec![evidence.clone()],
    };
    let accepted = policy.evaluate(committee, &set);
    assert!(matches!(
        accepted,
        ClientAcceptanceResult::Accepted {
            distinct_signers: 2,
            ..
        }
    ));

    set.receipts.push(set.receipts[0].clone());
    assert_eq!(policy.evaluate(committee, &set), accepted);
    set.receipts[1].signature.0[0] ^= 1;
    assert!(matches!(
        policy.evaluate(committee, &set),
        ClientAcceptanceResult::Pending {
            distinct_valid_signers: 1,
            required: 2,
        }
    ));
    set.receipts[1].signature.0[0] ^= 1;

    set.decision_evidence_objects.push(evidence.clone());
    assert!(matches!(
        policy.evaluate(committee, &set),
        ClientAcceptanceResult::Rejected { .. }
    ));
    set.decision_evidence_objects.pop();
    let mut unreferenced = evidence;
    unreferenced.verified_decision_core.consensus_position.index += 1;
    let mut invalid_unreferenced = unreferenced.clone();
    invalid_unreferenced.logical_ancestry_headers[0].chain_id = ChainId([0x55; 32]);
    set.decision_evidence_objects.extend([
        unreferenced.clone(),
        unreferenced,
        invalid_unreferenced,
    ]);
    assert_eq!(policy.evaluate(committee, &set), accepted);

    let mut conflicting = set.receipts[..2].to_vec();
    for (receipt, key) in conflicting.iter_mut().zip(&fixture.validator_keys) {
        receipt.match_core.execution_result_digest = Hash32([0x66; 32]);
        let digest = receipt_signature_digest(
            receipt_match_digest(&receipt.match_core).unwrap(),
            &receipt.finality_reference,
        )
        .unwrap();
        receipt.signature = key.sign(digest.as_bytes());
    }
    set.receipts.extend(conflicting);
    assert!(matches!(
        policy.evaluate(committee, &set),
        ClientAcceptanceResult::Rejected { .. }
    ));
}

#[test]
fn sdk_and_bundle_enforce_the_same_trusted_receipt_constraints() {
    use client_sdk::{ClientAcceptanceResult, ResolvedReceiptSet};

    for protocol_id in [
        consensus_guppy::PROTOCOL_ID,
        consensus_goldfish::PROTOCOL_ID,
    ] {
        let fixture = NetworkFixture::for_protocol(protocol_id);
        let bundle =
            consensus_registry::create_verifier_bundle(fixture.trust.context().clone()).unwrap();
        let policy = bundle.client_acceptance_policy();
        let sdk = client_sdk::TrustedReceiptPolicy::new(
            fixture.trust.as_ref().clone(),
            ClientSafetyMode::Verified,
            bundle.as_ref(),
        )
        .unwrap();
        let committee = &fixture.trust.context().committee;
        let (evidence, receipts) = fixture.finalized_receipts();
        let valid = ResolvedReceiptSet {
            receipts,
            decision_evidence_objects: vec![evidence],
        };
        assert_eq!(
            sdk.evaluate_detailed_with_verifier(&valid, Some(bundle.as_ref()))
                .unwrap()
                .result,
            policy.evaluate(committee, &valid),
        );
        assert!(matches!(
            policy.evaluate(committee, &valid),
            ClientAcceptanceResult::Accepted { .. }
        ));
        for case in 0..5 {
            let (mut evidence, mut receipts) = fixture.finalized_receipts();
            match case {
                0 => {
                    evidence
                        .verified_decision_core
                        .consensus_position
                        .position_kind = ConsensusPositionKind::Chain;
                    evidence.verified_decision_core.consensus_position.index = 0;
                }
                1 => evidence.verified_decision_core.consensus_position.index += 1,
                4 => evidence.verified_decision_core.protocol_id = ProtocolId(9),
                _ => {}
            }
            let evidence_id = decision_evidence_id(&evidence).unwrap();
            let decision = &evidence.verified_decision_core;
            for (receipt, key) in receipts.iter_mut().zip(&fixture.validator_keys) {
                if case == 2 {
                    receipt.finality_reference.reference_kind = FinalityReferenceKind::Direct;
                } else if case == 3 {
                    receipt.match_core.tx_index = 1;
                }
                let delivery = &mut receipt.evidence_bundle.delivery_core;
                delivery.consensus_position = decision.consensus_position.clone();
                delivery.protocol_id = decision.protocol_id;
                delivery.decision_identity = decision_identity(decision).unwrap();
                receipt.match_core.protocol_id = decision.protocol_id;
                receipt.evidence_bundle.decision_evidence_id = evidence_id;
                let reference = &mut receipt.finality_reference;
                reference.consensus_position = decision.consensus_position.clone();
                reference.decision_identity = delivery.decision_identity;
                reference.delivery_id = delivery_id(delivery).unwrap();
                reference.decision_evidence_id = evidence_id;
                let digest = receipt_signature_digest(
                    receipt_match_digest(&receipt.match_core).unwrap(),
                    reference,
                )
                .unwrap();
                receipt.signature = key.sign(digest.as_bytes());
                let signer = &committee.members[usize::try_from(receipt.signer.0 - 1).unwrap()];
                let common = crypto::validate_replica_receipt_structure(receipt, &evidence, signer);
                if case == 3 {
                    assert!(common.is_err(), "out-of-range transaction index");
                } else {
                    common.unwrap();
                }
            }
            let set = ResolvedReceiptSet {
                receipts,
                decision_evidence_objects: vec![evidence],
            };
            let report = sdk
                .evaluate_detailed_with_verifier(&set, Some(bundle.as_ref()))
                .unwrap();
            assert_eq!(
                report.valid_receipts, 0,
                "protocol {protocol_id:?}, case {case}"
            );
            assert_eq!(report.invalid_receipts, 2);
            assert!(
                matches!(
                    policy.evaluate(committee, &set),
                    ClientAcceptanceResult::Rejected { .. }
                ),
                "case {case}"
            );
        }
    }
}

struct NetworkFixture {
    trust: Arc<TrustedGenesis>,
    validator_keys: Vec<Ed25519KeyPair>,
    tx_id: TxId,
}

impl NetworkFixture {
    fn new() -> Self {
        Self::for_protocol(consensus_guppy::PROTOCOL_ID)
    }

    fn for_protocol(protocol_id: ProtocolId) -> Self {
        let chain_id = ChainId([0x11; 32]);
        let validator_keys = (1_u8..=4)
            .map(|seed| Ed25519KeyPair::from_seed([seed; 32]).expect("validator key"))
            .collect::<Vec<_>>();
        let committee = Committee {
            chain_id,
            epoch: TEST_EPOCH,
            members: validator_keys
                .iter()
                .enumerate()
                .map(|(index, key)| Member {
                    node_id: NodeId(u32::try_from(index + 1).expect("node ID")),
                    ed25519_public_key: key.public_key(),
                    x25519_public_key: X25519PublicKey(
                        [0x80_u8.saturating_add(u8::try_from(index).expect("member index")); 32],
                    ),
                })
                .collect(),
        };
        let sender_key = Ed25519KeyPair::from_seed([0x51; 32]).expect("sender key");
        let initial_accounts = vec![InitialAccount {
            address: crypto::address_from_public_key(&sender_key.public_key()),
            balance: Balance(1_000),
            next_nonce: Nonce(0),
        }];
        let mut context = GenesisContext {
            genesis: GenesisCore {
                chain_id,
                membership_hash: membership_hash(&committee).expect("membership hash"),
                protocol_manifest_hash: Hash32::ZERO,
                initial_state_root: state_root(&initial_accounts).expect("state root"),
                initial_accounts,
                consensus_critical_limits: ConsensusCriticalLimits {
                    max_tx_bytes: 4_096,
                    max_memo_bytes: 256,
                    max_transactions_per_block: 100,
                    max_block_bytes: 1_048_576,
                    max_tx_lifetime_blocks: 1_000,
                    max_certificate_signers: 4,
                    max_protocol_payload_bytes: 16 * 1_024 * 1_024,
                    max_sync_object_bytes: 64 * 1_024 * 1_024,
                    max_sync_session_bytes: 128 * 1_024 * 1_024,
                    max_sync_chunk_bytes: 1_048_576,
                    max_recovery_manifest_entries: 128,
                },
            },
            committee,
            manifest: ConsensusManifest {
                protocol_id,
                epoch: TEST_EPOCH,
                expected_n: 4,
                fault_bound_f: 1,
                sleep_bound_s: 0,
                payload_catalog_hash: Hash32::ZERO,
                native_proof_catalog_hash: Hash32::ZERO,
                protocol_config: if protocol_id == consensus_guppy::PROTOCOL_ID {
                    ProtocolConfig::from_params(&Params {
                        delta_ms: 500,
                        confirmation_depth: 4,
                        schedule_origin_unix_ms: 1,
                        threshold_public_keys: crypto::generate_threshold_keys(4, 3).unwrap().0,
                    })
                    .expect("Guppy protocol config")
                } else {
                    ProtocolConfig::from_params(&consensus_goldfish::Params {
                        delta_ms: 500,
                        confirmation_depth: 16,
                        schedule_origin_unix_ms: 1,
                        epsilon_ppm: 100_000,
                        proposal_probability_ppm: 1_000_000,
                        vote_probability_ppm: 1_000_000,
                        min_awake: 3,
                        analysis_horizon_slots: 10_000,
                        threshold_public_keys: crypto::generate_threshold_keys(4, 2).unwrap().0,
                    })
                    .expect("Goldfish protocol config")
                },
            },
        };
        let (payload_catalog_hash, native_proof_catalog_hash) =
            consensus_registry::derive_genesis_catalog_hashes(&context)
                .expect("protocol catalog hashes");
        context.manifest.payload_catalog_hash = payload_catalog_hash;
        context.manifest.native_proof_catalog_hash = native_proof_catalog_hash;
        context.genesis.protocol_manifest_hash =
            protocol_manifest_hash(&context.manifest).expect("protocol manifest hash");
        let trust = Arc::new(TrustedGenesis::new(context).expect("trusted genesis"));
        Self {
            trust,
            validator_keys,
            tx_id: TxId([0x55; 32]),
        }
    }

    fn identity_response(&self, node_id: u32) -> Value {
        let context = self.trust.context();
        json!({
            "request_id": format!("node-{node_id}"),
            "node_id": node_id,
            "mode": "DEBUG",
            "chain_id": hex::encode(context.genesis.chain_id.0),
            "genesis_hash": hex::encode(self.trust.genesis_hash().0),
            "membership_hash": hex::encode(context.genesis.membership_hash.0),
            "protocol_id": context.manifest.protocol_id.0,
            "epoch": context.manifest.epoch.0.to_string(),
            "lifecycle": "AWAKE",
            "ready": true,
            "current_view": "1",
            "finalized_height": "1",
            "snapshot_accounts": "4",
        })
    }

    fn finalized_receipts(&self) -> (DecisionEvidence, Vec<ReplicaFinalizedReceipt>) {
        let state_root = Hash32([0x33; 32]);
        let header = BlockHeader {
            chain_id: self.trust.context().genesis.chain_id,
            genesis_hash: self.trust.genesis_hash(),
            epoch: TEST_EPOCH.0,
            height: 1,
            parent_block_id: BlockId([0x34; 32]),
            tx_count: 1,
            tx_root: Hash32([0x35; 32]),
            state_root,
            body_bytes: 1,
        };
        let finalized_block_id = block_id(&header).expect("block ID");
        let position = ConsensusPosition {
            position_kind: ConsensusPositionKind::Slot,
            instance: 0,
            index: 1,
        };
        let decision = domain::VerifiedDecisionCore {
            chain_id: self.trust.context().genesis.chain_id,
            genesis_hash: self.trust.genesis_hash(),
            protocol_id: self.trust.context().manifest.protocol_id,
            epoch: TEST_EPOCH,
            membership_hash: self.trust.context().genesis.membership_hash,
            consensus_position: position.clone(),
            decision_value: DecisionValue::Block(BlockValue {
                block_id: finalized_block_id,
                parent_block_id: header.parent_block_id,
                height: header.height,
            }),
        };
        let evidence = DecisionEvidence {
            verified_decision_core: decision.clone(),
            logical_ancestry_headers: vec![header],
            native_proof_evidence: None,
        };
        let evidence_id = decision_evidence_id(&evidence).expect("decision evidence ID");
        let decision_identity = decision_identity(&decision).expect("decision identity");
        let delivery = DeliveryCore {
            chain_id: self.trust.context().genesis.chain_id,
            genesis_hash: self.trust.genesis_hash(),
            protocol_id: self.trust.context().manifest.protocol_id,
            epoch: TEST_EPOCH,
            membership_hash: self.trust.context().genesis.membership_hash,
            consensus_position: position.clone(),
            decision_identity,
            decision_offset: 0,
            delivered_value: decision.decision_value,
        };
        let reference = FinalityReferenceCore {
            reference_kind: FinalityReferenceKind::AdapterOnly,
            consensus_position: position,
            decision_identity,
            delivery_id: delivery_id(&delivery).expect("delivery ID"),
            decision_evidence_id: evidence_id,
            ancestry_path_digest: ancestry_path_digest(&[finalized_block_id])
                .expect("ancestry digest"),
            native_proof: None,
        };
        let evidence_bundle = FinalityEvidenceBundle {
            delivery_core: delivery,
            decision_evidence_id: evidence_id,
            delivery_ancestry_index: Some(0),
        };
        let receipts = self
            .validator_keys
            .iter()
            .take(2)
            .enumerate()
            .map(|(index, key)| {
                let match_core = ReceiptMatchCore {
                    chain_id: self.trust.context().genesis.chain_id,
                    genesis_hash: self.trust.genesis_hash(),
                    membership_hash: self.trust.context().genesis.membership_hash,
                    tx_id: self.tx_id,
                    block_id: finalized_block_id,
                    block_height: 1,
                    tx_index: 0,
                    execution_result_code: 0,
                    execution_result_digest: Hash32([0x44; 32]),
                    state_root,
                    protocol_id: self.trust.context().manifest.protocol_id,
                    epoch: TEST_EPOCH,
                };
                let signature_digest = receipt_signature_digest(
                    receipt_match_digest(&match_core).expect("receipt match digest"),
                    &reference,
                )
                .expect("receipt signature digest");
                ReplicaFinalizedReceipt {
                    match_core,
                    finality_reference: reference.clone(),
                    signer: NodeId(u32::try_from(index + 1).expect("signer ID")),
                    signature: key.sign(signature_digest.as_bytes()),
                    evidence_bundle: evidence_bundle.clone(),
                    diagnostic_ledger_revision: 2,
                }
            })
            .collect();
        (evidence, receipts)
    }

    fn transaction_response(&self) -> Value {
        let (evidence, receipts) = self.finalized_receipts();
        let evidence_id = decision_evidence_id(&evidence).expect("decision evidence ID");
        json!({
            "request_id": "transaction",
            "tx_id": hex::encode(self.tx_id.0),
            "state": "FINALIZED",
            "finalized_height": "1",
            "resolved_receipt_set": {
                "receipts": receipts.into_iter().map(|receipt| {
                    let digest = receipt_match_digest(&receipt.match_core)
                        .expect("receipt match digest");
                    json!({
                        "match_core_borsh": hex::encode(domain::strict_encode(&receipt.match_core)
                            .expect("match core")),
                        "receipt_match_digest": hex::encode(digest.0),
                        "finality_reference_borsh": hex::encode(domain::strict_encode(
                            &receipt.finality_reference).expect("finality reference")),
                        "signer": receipt.signer.0,
                        "signature": hex::encode(receipt.signature.0),
                        "evidence_bundle_borsh": hex::encode(domain::strict_encode(
                            &receipt.evidence_bundle).expect("evidence bundle")),
                        "diagnostic_ledger_revision": receipt.diagnostic_ledger_revision.to_string(),
                    })
                }).collect::<Vec<_>>(),
                "decision_evidence_objects": [{
                    "decision_evidence_id": hex::encode(evidence_id.0),
                    "canonical_borsh": hex::encode(domain::strict_encode(&evidence)
                        .expect("decision evidence")),
                }],
            },
        })
    }

    fn chain_response(node_id: u32) -> Value {
        let genesis_block_id = hex::encode([0x71; 32]);
        json!({
            "node_id": node_id,
            "finalized_height": "0",
            "finalized_block_id": genesis_block_id,
            "blocks": [{
                "block_id": genesis_block_id,
                "parent_block_id": null,
                "height": "0",
                "finalized": true,
                "spends": [],
            }],
        })
    }
}

struct TestServer {
    endpoint: String,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_router(router: Router) -> TestServer {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind HTTP fixture");
    let address = listener.local_addr().expect("HTTP fixture address");
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("serve HTTP fixture");
    });
    TestServer {
        endpoint: format!("http://{address}"),
        task,
    }
}

async fn spawn_silent_server() -> TestServer {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind silent HTTP fixture");
    let address = listener.local_addr().expect("silent HTTP fixture address");
    let task = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.expect("accept silent HTTP client");
        pending::<()>().await;
    });
    TestServer {
        endpoint: format!("http://{address}"),
        task,
    }
}

async fn spawn_chunked_json_server(payload_bytes: usize) -> TestServer {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind chunked HTTP fixture");
    let address = listener.local_addr().expect("chunked HTTP fixture address");
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept HTTP client");
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1_024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).await.expect("read HTTP request");
            if read == 0 {
                return;
            }
            request.extend_from_slice(&chunk[..read]);
        }
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
            )
            .await
            .expect("write chunked response headers");
        let body = serde_json::to_vec(&json!({"payload": "x".repeat(payload_bytes)}))
            .expect("encode chunked fixture JSON");
        for chunk in body.chunks(64) {
            if stream
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await
                .is_err()
            {
                return;
            }
            if stream.write_all(chunk).await.is_err() || stream.write_all(b"\r\n").await.is_err() {
                return;
            }
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
    });
    TestServer {
        endpoint: format!("http://{address}"),
        task,
    }
}

fn fixture_router(
    fixture: &NetworkFixture,
    node_id: u32,
    identity_barrier: Option<Arc<Barrier>>,
) -> Router {
    let identity = fixture.identity_response(node_id);
    let transaction = fixture.transaction_response();
    let chain = NetworkFixture::chain_response(node_id);
    let batch = json!({
        "request_id": format!("batch-{node_id}"),
        "results": [{
            "index": 0,
            "http_status": 202,
            "result": {
                "result": "ADMITTED",
                "tx_id": hex::encode(fixture.tx_id.0),
            },
        }],
    });
    Router::new()
        .route(
            "/node",
            get(move || {
                let identity = identity.clone();
                let barrier = identity_barrier.clone();
                async move {
                    if let Some(barrier) = barrier {
                        barrier.wait().await;
                    }
                    Json(identity)
                }
            }),
        )
        .route(
            "/transactions/{tx_id}",
            get(move || {
                let transaction = transaction.clone();
                async move { Json(transaction) }
            }),
        )
        .route(
            "/transactions/batch",
            post(move || {
                let batch = batch.clone();
                async move { Json(batch) }
            }),
        )
        .route(
            "/chain",
            get(move |Query(parameters): Query<BTreeMap<String, String>>| {
                assert_eq!(
                    parameters,
                    BTreeMap::from([("limit".to_owned(), "8".to_owned())])
                );
                let chain = chain.clone();
                async move { Json(chain) }
            }),
        )
}

#[tokio::test]
async fn transaction_query_does_not_downgrade_a_missing_verifier() {
    let mut context = NetworkFixture::new().trust.context().clone();
    context.manifest.protocol_id = ProtocolId(u16::MAX);
    context.manifest.protocol_config = ProtocolConfig::from_params(&0_u8).unwrap();
    context.genesis.protocol_manifest_hash =
        protocol_manifest_hash(&context.manifest).expect("unknown protocol manifest hash");
    let directory = tempfile::tempdir().expect("temporary trusted-genesis directory");
    let genesis_path = directory.path().join("unknown-genesis.borsh");
    std::fs::write(
        &genesis_path,
        domain::strict_encode(&context).expect("canonical unknown protocol genesis"),
    )
    .expect("write trusted unknown protocol genesis");
    let trust = Arc::new(
        required_trust(Some(&genesis_path))
            .expect("loading trusted genesis does not require a compiled verifier"),
    );
    let query = TransactionQuery {
        node: Vec::new(),
        tx_id: hex::encode([0x55; 32]),
    };
    let client = build_http_client_with_timeouts(Duration::from_secs(1), Duration::from_secs(1))
        .expect("HTTP client with Ring provider");
    for mode in [
        ClientSafetyMode::Verified,
        ClientSafetyMode::UnsafeSingleNode,
    ] {
        let error = query_transaction(&client, &trust, mode, &query)
            .await
            .expect_err("receipt query requires the exact compiled verifier");
        assert!(matches!(
            error.downcast_ref::<consensus_registry::RegistryError>(),
            Some(consensus_registry::RegistryError::VerifierNotCompiled {
                protocol_id: u16::MAX
            })
        ));
    }
}

#[test]
fn http_client_installs_a_crypto_provider() {
    build_http_client_with_timeouts(Duration::from_secs(1), Duration::from_secs(1))
        .expect("HTTP client with Ring provider");
    assert!(rustls::crypto::CryptoProvider::get_default().is_some());
}

#[test]
fn fixed_hex_rejects_uppercase_prefix_and_wrong_length() {
    assert!(parse_fixed::<2>("00ff", "test").is_ok());
    assert!(parse_fixed::<2>("00FF", "test").is_err());
    assert!(parse_fixed::<2>("0x00", "test").is_err());
    assert!(parse_fixed::<2>("00", "test").is_err());
}

#[test]
fn endpoints_do_not_duplicate_slashes() {
    assert_eq!(
        endpoint("http://127.0.0.1:8080/", "/node"),
        "http://127.0.0.1:8080/node"
    );
}

#[test]
fn node_response_has_one_closed_shape() {
    let fixture = NetworkFixture::new();
    let exact = fixture.identity_response(1);
    let response: crate::model::NodeResponse =
        serde_json::from_value(exact.clone()).expect("exact node response");
    assert!(response.ready);

    let mut with_unknown = exact.clone();
    with_unknown
        .as_object_mut()
        .expect("node response object")
        .insert("future_field".to_owned(), json!(true));
    assert!(serde_json::from_value::<crate::model::NodeResponse>(with_unknown).is_err());

    let mut without_ready = exact;
    without_ready
        .as_object_mut()
        .expect("node response object")
        .remove("ready");
    assert!(serde_json::from_value::<crate::model::NodeResponse>(without_ready).is_err());
}

#[test]
fn chain_command_keeps_the_demo_facing_shape() {
    let graph = Cli::try_parse_from([
        "guppy-client",
        "chain",
        "graph",
        "--node",
        "http://127.0.0.1:8080",
        "--node",
        "http://127.0.0.1:8081",
        "--format",
        "dot",
        "--limit",
        "64",
    ])
    .expect("chain graph command");
    assert!(matches!(
        graph.command,
        Command::Chain {
            command: ChainCommand::Graph(ChainGraphQuery { format, node, limit })
        } if format == "dot" && node.len() == 2 && limit == 64
    ));
}

#[tokio::test]
async fn admin_commands_preserve_methods_paths_and_identity_gate() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let fixture = NetworkFixture::new();
    let client =
        build_http_client_with_timeouts(Duration::from_secs(1), Duration::from_secs(1)).unwrap();
    for trusted in [true, false] {
        let mut identity = fixture.identity_response(1);
        if !trusted {
            identity["genesis_hash"] = json!(hex::encode([0xff; 32]));
        }
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&requests);
        let server = spawn_router(
            Router::new()
                .route("/node", get(move || async move { Json(identity) }))
                .fallback(move |method: Method, uri: axum::http::Uri| {
                    observed.fetch_add(1, Ordering::Relaxed);
                    async move { Json(json!({"method": method.as_str(), "path": uri.path()})) }
                }),
        )
        .await;
        for (name, method, path) in [
            ("status", "GET", "/admin/lifecycle"),
            ("sleep", "POST", "/admin/lifecycle/sleep"),
            ("wake", "POST", "/admin/lifecycle/wake"),
            ("shutdown", "POST", "/admin/shutdown"),
        ] {
            let arguments = ["guppy-client", "admin", name, "--node", &server.endpoint];
            let Command::Admin { command } = Cli::try_parse_from(arguments).unwrap().command else {
                panic!("expected admin command");
            };
            assert!(
                Cli::try_parse_from(arguments.into_iter().chain(["--unexpected-option"])).is_err()
            );
            let result = admin(command, &client, &fixture.trust).await;
            if trusted {
                assert_eq!(result.unwrap(), json!({"method": method, "path": path}));
            } else {
                assert!(result.is_err(), "{name} accepted an untrusted node");
            }
        }
        assert_eq!(
            requests.load(Ordering::Relaxed),
            if trusted { 4 } else { 0 }
        );
    }
}

#[test]
fn transaction_status_accepts_one_receipt_source() {
    let cli = Cli::try_parse_from([
        "guppy-client",
        "tx",
        "status",
        "--node",
        "http://127.0.0.1:8080",
        "--tx-id",
        &hex::encode([7_u8; 32]),
    ])
    .expect("transaction status command");
    assert!(matches!(
        cli.command,
        Command::Tx {
            command: TxCommand::Status(_)
        }
    ));
}

#[test]
fn transaction_status_and_wait_keep_repeatable_demo_nodes() {
    let tx_id = hex::encode([7_u8; 32]);
    for operation in ["status", "wait"] {
        let cli = Cli::try_parse_from([
            "guppy-client",
            "tx",
            operation,
            "--node",
            "http://127.0.0.1:8080",
            "--node",
            "http://127.0.0.1:8081",
            "--tx-id",
            &tx_id,
        ])
        .expect("multi-node transaction query command");
        let node_count = match cli.command {
            Command::Tx {
                command: TxCommand::Status(query),
            } => query.node.len(),
            Command::Tx {
                command: TxCommand::Wait(options),
            } => options.query.node.len(),
            _ => panic!("unexpected transaction command"),
        };
        assert_eq!(node_count, 2);
    }
}

#[test]
fn submission_request_always_batches_and_preserves_order() {
    let body = submission_request(&["aa".to_owned(), "bb".to_owned(), "aa".to_owned()])
        .expect("mixed batch submission");
    assert_eq!(
        body,
        serde_json::json!({
            "transactions": [
                {"transaction_borsh": "aa"},
                {"transaction_borsh": "bb"},
                {"transaction_borsh": "aa"},
            ],
        })
    );
}

#[test]
fn batch_submission_rejects_per_item_errors_even_when_outer_http_succeeded() {
    let response = serde_json::json!({
        "results": [{
            "index": 0,
            "http_status": 422,
            "error": {
                "code": "SPEND_KEY_FINALIZED",
                "message": "the sender nonce was already consumed by finalized state"
            }
        }]
    });
    let error = validate_submission_response(&response, 1)
        .expect_err("per-item rejection must fail the CLI submission");
    assert!(error.to_string().contains("SPEND_KEY_FINALIZED"));
}

#[test]
fn batch_submission_accepts_only_ordered_admitted_or_duplicate_items() {
    let response = serde_json::json!({
        "results": [
            {
                "index": 0,
                "http_status": 202,
                "result": { "result": "ADMITTED" }
            },
            {
                "index": 1,
                "http_status": 200,
                "result": { "result": "DUPLICATE" }
            }
        ]
    });
    validate_submission_response(&response, 2).expect("successful batch items are accepted");
}

#[test]
fn submit_accepts_repeatable_nodes_and_signed_batch_items() {
    let cli = Cli::try_parse_from([
        "guppy-client",
        "tx",
        "submit",
        "--node",
        "http://127.0.0.1:8080",
        "--node",
        "http://127.0.0.1:8081",
        "--signed",
        "first.json",
        "--signed",
        "second.json",
    ])
    .expect("fan-out batch submission command");
    assert!(matches!(
        cli.command,
        Command::Tx {
            command: TxCommand::Submit(SubmitTransfer { node, signed })
        } if node.len() == 2 && signed == [PathBuf::from("first.json"), PathBuf::from("second.json")]
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_http_client_times_out_a_silent_endpoint() {
    let silent = spawn_silent_server().await;
    let client =
        build_http_client_with_timeouts(Duration::from_millis(50), Duration::from_millis(100))
            .expect("HTTP client");

    let result = tokio::time::timeout(
        Duration::from_secs(1),
        request_json(
            &client,
            Method::GET,
            &endpoint(&silent.endpoint, "/node"),
            None,
        ),
    )
    .await
    .expect("configured request timeout must fire before the test guard");
    assert!(result.is_err(), "silent endpoint unexpectedly responded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_reader_rejects_a_chunked_body_beyond_its_byte_limit() {
    let server = spawn_chunked_json_server(4_096).await;
    let client =
        build_http_client_with_timeouts(Duration::from_millis(100), Duration::from_secs(2))
            .expect("HTTP client");

    let error =
        crate::transport::request_json_bounded(&client, Method::GET, &server.endpoint, None, 128)
            .await
            .expect_err("oversized JSON response");
    assert!(
        error.to_string().contains("128-byte limit"),
        "unexpected bounded-reader error: {error:#}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_and_chain_graph_fanout_run_concurrently_and_keep_output_order() {
    let fixture = NetworkFixture::new();
    let barrier = Arc::new(Barrier::new(2));
    let first = spawn_router(fixture_router(&fixture, 1, Some(Arc::clone(&barrier)))).await;
    let second = spawn_router(fixture_router(&fixture, 2, Some(barrier))).await;
    let client =
        build_http_client_with_timeouts(Duration::from_millis(100), Duration::from_secs(2))
            .expect("HTTP client");
    let nodes = vec![second.endpoint.clone(), first.endpoint.clone()];
    let body = submission_request(&["00".to_owned()]).expect("submission body");

    let submission = tokio::time::timeout(
        Duration::from_secs(1),
        submit_to_nodes(&client, &fixture.trust, &nodes, &body),
    )
    .await
    .expect("sequential identity requests would deadlock at the barrier")
    .expect("concurrent submission");
    assert_eq!(submission["successful_nodes"], 2);
    assert_eq!(submission["total_nodes"], 2);
    let result_nodes = submission["results"]
        .as_array()
        .expect("fanout results")
        .iter()
        .map(|result| result["node"].as_str().expect("result node"))
        .collect::<Vec<_>>();
    assert_eq!(
        result_nodes,
        nodes.iter().map(String::as_str).collect::<Vec<_>>()
    );

    for format in ["json", "text", "dot"] {
        let graph = tokio::time::timeout(
            Duration::from_secs(1),
            chain_graph::query_chain_graph(&client, &fixture.trust, &nodes, format, 8),
        )
        .await
        .expect("sequential graph identity requests would deadlock at the barrier")
        .expect("concurrent chain graph query")
        .into_value()
        .expect("serialize chain graph query");
        match format {
            "json" => {
                assert_eq!(
                    graph["nodes"][0]["source_states"].as_array().map(Vec::len),
                    Some(2)
                );
            }
            "text" => assert!(
                graph
                    .as_str()
                    .expect("text graph")
                    .contains("h=0 parent=- FINALIZED")
            ),
            "dot" => assert!(
                graph
                    .as_str()
                    .expect("DOT graph")
                    .starts_with("digraph guppy_chain")
            ),
            _ => unreachable!(),
        }
    }
    for invalid_limit in [0, 10_001] {
        assert!(
            chain_graph::query_chain_graph(&client, &fixture.trust, &nodes, "json", invalid_limit)
                .await
                .is_err()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_receipts_return_before_an_unresponsive_node() {
    let fixture = NetworkFixture::new();
    let healthy = spawn_router(fixture_router(&fixture, 1, None)).await;
    let silent = spawn_silent_server().await;
    let client =
        build_http_client_with_timeouts(Duration::from_millis(100), Duration::from_secs(5))
            .expect("HTTP client");
    let query = TransactionQuery {
        node: vec![silent.endpoint.clone(), healthy.endpoint.clone()],
        tx_id: hex::encode(fixture.tx_id.0),
    };

    let result = tokio::time::timeout(
        Duration::from_secs(1),
        query_transaction(&client, &fixture.trust, ClientSafetyMode::Verified, &query),
    )
    .await
    .expect("f+1 receipts must cancel the silent request")
    .expect("verified receipt result");
    assert_eq!(result["acceptance"]["state"], "ACCEPTED");
    assert_eq!(result["acceptance"]["distinct_signers"], 2);
    assert_eq!(result["node_snapshots"].as_array().map(Vec::len), Some(1));
    assert_eq!(result["node_errors"], json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transaction_query_deduplicates_candidates_without_hiding_valid_signatures() {
    let fixture = NetworkFixture::new();
    let client =
        build_http_client_with_timeouts(Duration::from_millis(100), Duration::from_secs(2))
            .expect("HTTP client");
    for (include_valid_copy, reverse) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let identity = fixture.identity_response(1);
        let mut transaction = fixture.transaction_response();
        let receipts = transaction["resolved_receipt_set"]["receipts"]
            .as_array_mut()
            .unwrap();
        let first = receipts[0].clone();
        let second = receipts[1].clone();
        let mut bad_signature = first.clone();
        bad_signature["signature"] = json!(hex::encode([0_u8; 64]));
        *receipts = vec![bad_signature.clone(), bad_signature, second];
        if include_valid_copy {
            receipts.extend([first.clone(), first]);
        }
        if reverse {
            receipts.reverse();
        }
        let router = Router::new()
            .route("/node", get(move || async move { Json(identity) }))
            .route(
                "/transactions/{tx_id}",
                get(move || async move { Json(transaction) }),
            );
        let server = spawn_router(router).await;
        let query = TransactionQuery {
            node: vec![server.endpoint.clone()],
            tx_id: hex::encode(fixture.tx_id.0),
        };
        let result = query_transaction(&client, &fixture.trust, ClientSafetyMode::Verified, &query)
            .await
            .expect("candidate aggregation");
        assert_eq!(result["node_errors"], json!([]));
        if include_valid_copy {
            assert_eq!(result["acceptance"]["state"], "ACCEPTED");
            assert_eq!(result["acceptance"]["distinct_signers"], 2);
            assert_eq!(result["valid_receipts"], 2);
            assert_eq!(result["invalid_receipts"], 0);
        } else {
            assert_eq!(result["acceptance"]["state"], "PENDING");
            assert_eq!(result["valid_receipts"], 1);
            assert_eq!(result["invalid_receipts"], 1);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transaction_query_rejects_mismatched_resolved_digest_keys() {
    let fixture = NetworkFixture::new();
    let client =
        build_http_client_with_timeouts(Duration::from_millis(100), Duration::from_secs(2))
            .expect("HTTP client");
    for (objects, field, expected_error) in [
        (
            "receipts",
            "receipt_match_digest",
            "receipt match digest mismatch",
        ),
        (
            "decision_evidence_objects",
            "decision_evidence_id",
            "decision evidence ID mismatch",
        ),
    ] {
        let identity = fixture.identity_response(1);
        let mut transaction = fixture.transaction_response();
        transaction["resolved_receipt_set"][objects][0][field] = json!(hex::encode([0; 32]));
        let router = Router::new()
            .route("/node", get(move || async move { Json(identity) }))
            .route(
                "/transactions/{tx_id}",
                get(move || async move { Json(transaction) }),
            );
        let server = spawn_router(router).await;
        let query = TransactionQuery {
            node: vec![server.endpoint.clone()],
            tx_id: hex::encode(fixture.tx_id.0),
        };
        let error = query_transaction(&client, &fixture.trust, ClientSafetyMode::Verified, &query)
            .await
            .expect_err("unverified digest keys must not reach receipt aggregation");
        assert!(error.to_string().contains(expected_error), "{error:#}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transaction_query_isolates_bad_evidence_before_collecting_delayed_receipts() {
    let fixture = NetworkFixture::new();
    let (mut evidence, _) = fixture.finalized_receipts();
    let DecisionValue::Block(head) = &mut evidence.verified_decision_core.decision_value else {
        panic!("fixture must decide a block");
    };
    head.block_id.0[0] ^= 1;
    let evidence_bytes = domain::strict_encode(&evidence).expect("canonically encodable evidence");
    let evidence_id = decision_evidence_id(&evidence).expect("recomputed evidence ID");
    assert!(crypto::validate_decision_evidence_structure(&evidence).is_err());

    let identity = fixture.identity_response(3);
    let mut transaction = fixture.transaction_response();
    transaction["resolved_receipt_set"]["receipts"] = json!([]);
    transaction["resolved_receipt_set"]["decision_evidence_objects"] = json!([{
        "decision_evidence_id": hex::encode(evidence_id.0),
        "canonical_borsh": hex::encode(evidence_bytes),
    }]);
    let bad = spawn_router(
        Router::new()
            .route("/node", get(move || async move { Json(identity) }))
            .route(
                "/transactions/{tx_id}",
                get(move || async move { Json(transaction) }),
            ),
    )
    .await;
    let healthy = spawn_router(fixture_router(&fixture, 1, None)).await;

    // A bad response must be handled before the healthy request leaves the
    // bounded fanout queue; response ordering does not depend on a timer.
    let mut nodes = vec![bad.endpoint.clone(); MAX_CONCURRENT_NODE_REQUESTS];
    nodes.push(healthy.endpoint.clone());
    let query = TransactionQuery {
        node: nodes,
        tx_id: hex::encode(fixture.tx_id.0),
    };
    let client = build_http_client_with_timeouts(Duration::from_secs(1), Duration::from_secs(5))
        .expect("HTTP client");
    let result = query_transaction(&client, &fixture.trust, ClientSafetyMode::Verified, &query)
        .await
        .expect("bad evidence must not abort collection of honest receipts");
    assert_eq!(result["acceptance"]["state"], "ACCEPTED");
    assert_eq!(result["acceptance"]["distinct_signers"], 2);
    assert_eq!(result["valid_receipts"], 2);
    assert_eq!(result["node_snapshots"].as_array().map(Vec::len), Some(1));
    let errors = result["node_errors"].as_array().expect("node errors");
    assert_ne!(errors.as_slice(), [] as [serde_json::Value; 0]);
    assert!(errors.iter().all(|error| {
        error["node"] == bad.endpoint
            && error["error"]
                .as_str()
                .is_some_and(|reason| reason.contains("projection"))
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transaction_query_preserves_candidate_preference_before_native_proof_policy() {
    let fixture = NetworkFixture::new();
    let (mut evidence, receipts) = fixture.finalized_receipts();
    let proof_bytes = vec![1];
    let mut proof_digest =
        crypto::native_proof_digest(ProtocolId(7), TEST_EPOCH, 1, &proof_bytes).unwrap();
    // Native-proof failures belong to policy diagnostics, not node_errors.
    proof_digest.0[0] ^= 1;
    evidence.native_proof_evidence = Some(domain::NativeProofEvidence {
        native_proof_kind: 1,
        native_proof_digest: proof_digest,
        canonical_proof_bytes: Some(proof_bytes),
    });
    assert!(crypto::validate_decision_evidence_structure(&evidence).is_ok());
    assert!(crypto::validate_decision_evidence(&evidence).is_err());
    let evidence_id = decision_evidence_id(&evidence).unwrap();
    let mut preferred = receipts[0].clone();
    preferred.finality_reference.reference_kind = FinalityReferenceKind::Prefix;
    preferred.finality_reference.native_proof = Some(domain::NativeProofRef {
        native_proof_kind: 1,
        native_proof_digest: proof_digest,
    });
    preferred.finality_reference.decision_evidence_id = evidence_id;
    preferred.evidence_bundle.decision_evidence_id = evidence_id;
    let signature_digest = receipt_signature_digest(
        receipt_match_digest(&preferred.match_core).unwrap(),
        &preferred.finality_reference,
    )
    .unwrap();
    preferred.signature = fixture.validator_keys[0].sign(signature_digest.as_bytes());
    assert!(
        crypto::validate_replica_receipt_structure(
            &preferred,
            &evidence,
            &fixture.trust.committee().members[0],
        )
        .is_ok()
    );
    assert!(borsh::to_vec(&preferred).unwrap() < borsh::to_vec(&receipts[0]).unwrap());

    let identity = fixture.identity_response(1);
    let mut transaction = fixture.transaction_response();
    let resolved = &mut transaction["resolved_receipt_set"];
    let mut preferred_json = resolved["receipts"][0].clone();
    preferred_json["finality_reference_borsh"] = json!(hex::encode(
        domain::strict_encode(&preferred.finality_reference).unwrap(),
    ));
    preferred_json["evidence_bundle_borsh"] = json!(hex::encode(
        domain::strict_encode(&preferred.evidence_bundle).unwrap(),
    ));
    preferred_json["signature"] = json!(hex::encode(preferred.signature.0));
    // Arrival order is deliberately opposite to the canonical preference.
    resolved["receipts"]
        .as_array_mut()
        .unwrap()
        .push(preferred_json);
    resolved["decision_evidence_objects"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "decision_evidence_id": hex::encode(evidence_id.0),
            "canonical_borsh": hex::encode(domain::strict_encode(&evidence).unwrap()),
        }));
    let router = Router::new()
        .route("/node", get(move || async move { Json(identity) }))
        .route(
            "/transactions/{tx_id}",
            get(move || async move { Json(transaction) }),
        );
    let server = spawn_router(router).await;
    let client =
        build_http_client_with_timeouts(Duration::from_millis(100), Duration::from_secs(2))
            .expect("HTTP client");
    let query = TransactionQuery {
        node: vec![server.endpoint.clone()],
        tx_id: hex::encode(fixture.tx_id.0),
    };
    let result = query_transaction(&client, &fixture.trust, ClientSafetyMode::Verified, &query)
        .await
        .expect("candidate aggregation");
    // Guppy forbids the selected candidate's proof. A later base-valid copy
    // must not silently replace the canonical choice after the policy check.
    assert_eq!(result["node_errors"], json!([]));
    assert_eq!(result["acceptance"]["state"], "PENDING");
    assert_eq!(result["valid_receipts"], 1);
    assert_eq!(result["invalid_receipts"], 1);
    assert!(
        result["native_proofs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|proof| proof["status"] == "INVALID")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transaction_wait_rechecks_identity_and_signatures_on_each_poll() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let fixture = NetworkFixture::new();
    let polls = Arc::new(AtomicUsize::new(0));
    let snapshots = Arc::new(AtomicUsize::new(0));
    let identity = fixture.identity_response(1);
    let mut wrong_identity = identity.clone();
    wrong_identity["genesis_hash"] = json!(hex::encode([0_u8; 32]));
    let accepted = fixture.transaction_response();
    let mut pending = accepted.clone();
    pending["resolved_receipt_set"]["receipts"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    let mut invalid = accepted.clone();
    for receipt in invalid["resolved_receipt_set"]["receipts"]
        .as_array_mut()
        .unwrap()
    {
        receipt["signature"] = json!(hex::encode([0_u8; 64]));
    }
    let router = Router::new()
        .route(
            "/node",
            get({
                let polls = Arc::clone(&polls);
                move || {
                    let response = if polls.fetch_add(1, Ordering::SeqCst) == 1 {
                        wrong_identity.clone()
                    } else {
                        identity.clone()
                    };
                    async move { Json(response) }
                }
            }),
        )
        .route(
            "/transactions/{tx_id}",
            get({
                let polls = Arc::clone(&polls);
                let snapshots = Arc::clone(&snapshots);
                move || {
                    snapshots.fetch_add(1, Ordering::SeqCst);
                    let response = match polls.load(Ordering::SeqCst) {
                        1 => pending.clone(),
                        3 => invalid.clone(),
                        _ => accepted.clone(),
                    };
                    async move { Json(response) }
                }
            }),
        );
    let server = spawn_router(router).await;
    let client = build_http_client_with_timeouts(Duration::from_secs(1), Duration::from_secs(2))
        .expect("HTTP client");
    let result = wait_for_transaction(
        &client,
        &fixture.trust,
        ClientSafetyMode::Verified,
        &WaitTransaction {
            query: TransactionQuery {
                node: vec![server.endpoint.clone()],
                tx_id: hex::encode(fixture.tx_id.0),
            },
            timeout_ms: 5000,
            poll_ms: 1,
        },
    )
    .await
    .expect("valid receipts on the fourth poll must be accepted");
    assert_eq!(result["acceptance"]["state"], "ACCEPTED");
    assert_eq!(result["acceptance"]["distinct_signers"], 2);
    assert_eq!(polls.load(Ordering::SeqCst), 4);
    assert_eq!(snapshots.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transaction_wait_deadline_preempts_the_http_request_timeout() {
    let fixture = NetworkFixture::new();
    let silent = spawn_silent_server().await;
    let client =
        build_http_client_with_timeouts(Duration::from_millis(100), Duration::from_secs(5))
            .expect("HTTP client");
    let options = WaitTransaction {
        query: TransactionQuery {
            node: vec![silent.endpoint.clone()],
            tx_id: hex::encode(fixture.tx_id.0),
        },
        timeout_ms: 100,
        poll_ms: 10,
    };

    let error = tokio::time::timeout(
        Duration::from_secs(1),
        wait_for_transaction(
            &client,
            &fixture.trust,
            ClientSafetyMode::Verified,
            &options,
        ),
    )
    .await
    .expect("tx wait total deadline must preempt the five-second HTTP timeout")
    .expect_err("silent endpoint must not produce an accepted receipt");
    assert!(
        error
            .to_string()
            .contains("transaction wait timed out before receipt acceptance")
    );
}
