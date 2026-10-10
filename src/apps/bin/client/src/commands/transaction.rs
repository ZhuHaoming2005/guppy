//! Transaction construction, submission, receipt aggregation, and verification.

use crate::{
    MAX_CONCURRENT_NODE_REQUESTS,
    cli::{TransactionQuery, TxCommand, WaitTransaction},
    files::{
        parse_fixed, parse_hex, parse_public_key, read_account_key, read_json, required_trust,
        write_json_create_new,
    },
    identity::verify_node_identity,
    model::{CanonicalObjectFile, ResolvedReceiptJson},
    output::acceptance_json,
    transport::{endpoint, request_json},
};
use anyhow::{Context, Result, bail};
use borsh::to_vec;
use client_sdk::{
    ClientAcceptanceResult, ClientSafetyMode, ProtocolVerifierBundle, ReceiptAcceptanceReport,
    TrustedGenesis, TrustedReceiptPolicy,
    crypto::{Ed25519KeyPair, receipt_match_digest, transaction_id},
    domain::{
        Address32, Amount, DecisionEvidence, DecisionEvidenceId, Ed25519Signature, Hash32, NodeId,
        Nonce, ReceiptMatchCore, ReplicaFinalizedReceipt, SignedTransfer, TxId, UnsignedTransfer,
        strict_decode,
    },
    validate_decision_evidence_structure,
};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{task::JoinSet, time::Instant};

struct DecodedReceiptSet {
    receipts: Vec<((Hash32, NodeId), ReplicaFinalizedReceipt)>,
    decision_evidence_objects: Vec<(DecisionEvidenceId, DecisionEvidence)>,
}

type TransactionQueryTask = (usize, String, Result<(Value, DecodedReceiptSet)>);

pub(crate) async fn transaction(
    command: TxCommand,
    genesis_path: Option<&PathBuf>,
    mode: ClientSafetyMode,
    client: &Client,
) -> Result<Value> {
    match command {
        TxCommand::Build(options) => {
            tracing::debug!(
                amount = options.amount,
                nonce = options.nonce,
                valid_until_height = options.valid_until_height,
                output = %options.output.display(),
                "building unsigned transfer"
            );
            let trust = required_trust(genesis_path)?;
            let key = read_account_key(&options.sender_key)?;
            let unsigned = UnsignedTransfer {
                chain_id: trust.context().genesis.chain_id,
                sender_public_key: parse_public_key(&key.public_key)?,
                recipient: Address32(parse_fixed::<32>(&options.recipient, "recipient")?),
                amount: Amount(options.amount),
                nonce: Nonce(options.nonce),
                valid_until_height: options.valid_until_height,
                memo: options.memo.into_bytes(),
            };
            unsigned.validate_with_memo_limit(
                trust
                    .context()
                    .genesis
                    .consensus_critical_limits
                    .max_memo_bytes,
            )?;
            let file = CanonicalObjectFile {
                kind: "UNSIGNED_TRANSFER".to_owned(),
                canonical_borsh: hex::encode(to_vec(&unsigned)?),
                object_id: None,
            };
            write_json_create_new(&options.output, &file)?;
            tracing::info!(output = %options.output.display(), "unsigned transfer written");
            serde_json::to_value(file).map_err(Into::into)
        }
        TxCommand::Sign(options) => {
            let trust = required_trust(genesis_path)?;
            let key_file = read_account_key(&options.key)?;
            let pair = Ed25519KeyPair::from_seed(parse_fixed::<32>(&key_file.seed_hex, "seed")?)?;
            let input: CanonicalObjectFile = read_json(&options.unsigned)?;
            if input.kind != "UNSIGNED_TRANSFER" {
                bail!("unsupported unsigned transfer file");
            }
            let bytes = parse_hex(&input.canonical_borsh, "unsigned transfer")?;
            let unsigned: UnsignedTransfer = strict_decode(&bytes, bytes.len())?;
            if unsigned.chain_id != trust.context().genesis.chain_id {
                bail!("unsigned transfer has the wrong chain ID");
            }
            let signed = pair.sign_transfer(unsigned)?;
            signed.validate_with_limits(
                trust
                    .context()
                    .genesis
                    .consensus_critical_limits
                    .max_memo_bytes,
                trust
                    .context()
                    .genesis
                    .consensus_critical_limits
                    .max_tx_bytes,
            )?;
            let id = transaction_id(&signed)?;
            let file = CanonicalObjectFile {
                kind: "SIGNED_TRANSFER".to_owned(),
                canonical_borsh: hex::encode(to_vec(&signed)?),
                object_id: Some(hex::encode(id.0)),
            };
            write_json_create_new(&options.output, &file)?;
            tracing::info!(
                tx_id = %hex::encode(id.0),
                output = %options.output.display(),
                "signed transfer written"
            );
            serde_json::to_value(file).map_err(Into::into)
        }
        TxCommand::Submit(options) => {
            let trust = Arc::new(required_trust(genesis_path)?);
            let transactions = options
                .signed
                .iter()
                .map(|path| read_signed_transfer(path))
                .collect::<Result<Vec<_>>>()?;
            let body = submission_request(&transactions)?;
            tracing::info!(
                transactions = transactions.len(),
                nodes = options.node.len(),
                "submitting transaction data"
            );
            submit_to_nodes(client, &trust, &options.node, &body).await
        }
        TxCommand::Status(query) => {
            let trust = Arc::new(required_trust(genesis_path)?);
            query_transaction(client, &trust, mode, &query).await
        }
        TxCommand::Wait(options) => {
            let trust = Arc::new(required_trust(genesis_path)?);
            wait_for_transaction(client, &trust, mode, &options).await
        }
    }
}

pub(crate) async fn wait_for_transaction(
    client: &Client,
    trust: &Arc<TrustedGenesis>,
    mode: ClientSafetyMode,
    options: &WaitTransaction,
) -> Result<Value> {
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(options.timeout_ms))
        .context("wait timeout overflow")?;
    let verifier = verifier_bundle_for_trust(trust)?;
    let policy = TrustedReceiptPolicy::new(trust.as_ref().clone(), mode, verifier.as_ref())?;
    let mut poll = 0_u64;
    loop {
        poll = poll.saturating_add(1);
        tracing::debug!(
            tx_id = %options.query.tx_id,
            poll,
            "polling transaction acceptance"
        );
        let query = tokio::time::timeout_at(
            deadline,
            query_transaction_with_policy(
                client,
                trust,
                mode,
                &options.query,
                verifier.as_ref(),
                &policy,
            ),
        )
        .await;
        let poll_error = match query {
            Ok(Ok(value)) => {
                if value["acceptance"]["state"] == "ACCEPTED" {
                    tracing::info!(
                        tx_id = %options.query.tx_id,
                        polls = poll,
                        "transaction accepted"
                    );
                    return Ok(value);
                }
                None
            }
            Ok(Err(error)) => Some(error.to_string()),
            Err(_) => bail!("transaction wait timed out before receipt acceptance"),
        };
        if Instant::now() >= deadline {
            bail!(wait_timeout_message(poll_error.as_deref()));
        }
        let wake = Instant::now()
            .checked_add(Duration::from_millis(options.poll_ms))
            .unwrap_or(deadline)
            .min(deadline);
        tokio::time::sleep_until(wake).await;
        if Instant::now() >= deadline {
            bail!(wait_timeout_message(poll_error.as_deref()));
        }
    }
}

fn wait_timeout_message(poll_error: Option<&str>) -> String {
    format!(
        "transaction wait timed out before receipt acceptance{}",
        poll_error.map_or_else(String::new, |error| format!(": {error}"))
    )
}

fn read_signed_transfer(path: &Path) -> Result<String> {
    let file: CanonicalObjectFile = read_json(path)?;
    if file.kind != "SIGNED_TRANSFER" {
        bail!("unsupported signed transfer file {}", path.display());
    }
    let bytes = parse_hex(&file.canonical_borsh, "signed transfer")?;
    let signed: SignedTransfer = strict_decode(&bytes, bytes.len())?;
    if transaction_id(&signed).map(|id| hex::encode(id.0))? != file.object_id.unwrap_or_default() {
        bail!(
            "signed transfer ID does not match its file {}",
            path.display()
        );
    }
    Ok(file.canonical_borsh)
}

pub(crate) fn submission_request(transactions: &[String]) -> Result<Value> {
    if transactions.is_empty() {
        bail!("transaction submission requires at least one signed transfer");
    }
    Ok(json!({
        "transactions": transactions.iter().map(|transaction| json!({
            "transaction_borsh": transaction,
        })).collect::<Vec<_>>(),
    }))
}

pub(crate) async fn submit_to_nodes(
    client: &Client,
    trust: &Arc<TrustedGenesis>,
    nodes: &[String],
    body: &Value,
) -> Result<Value> {
    let expected_items = body
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::len)
        .context("transaction submission body omitted transactions")?;
    let mut queued = nodes.iter().cloned().enumerate();
    let mut in_flight = JoinSet::new();
    for (index, node) in queued.by_ref().take(MAX_CONCURRENT_NODE_REQUESTS) {
        spawn_submission_attempt(
            &mut in_flight,
            client.clone(),
            Arc::clone(trust),
            index,
            node,
            body.clone(),
            expected_items,
        );
    }
    let mut attempts = Vec::with_capacity(nodes.len());
    while let Some(joined) = in_flight.join_next().await {
        attempts.push(joined.context("transaction submission task failed")?);
        if let Some((index, node)) = queued.next() {
            spawn_submission_attempt(
                &mut in_flight,
                client.clone(),
                Arc::clone(trust),
                index,
                node,
                body.clone(),
                expected_items,
            );
        }
    }
    attempts.sort_by_key(|(index, _, _)| *index);

    let mut results = Vec::with_capacity(nodes.len());
    let mut successful_nodes = 0_usize;
    for (_, node, attempt) in attempts {
        match attempt {
            Ok(response) => {
                tracing::info!(node, "transaction submission succeeded");
                successful_nodes += 1;
                results.push(json!({
                    "node": node,
                    "status": "SUCCEEDED",
                    "response": response,
                }));
            }
            Err(error) => {
                tracing::warn!(node, reason = %error, "transaction submission failed");
                results.push(json!({
                    "node": node,
                    "status": "FAILED",
                    "error": error.to_string(),
                }));
            }
        }
    }
    let response = json!({
        "submission_mode": if nodes.len() == 1 { "DIRECT" } else { "FANOUT" },
        "successful_nodes": successful_nodes,
        "total_nodes": nodes.len(),
        "results": results,
    });
    if successful_nodes == 0 {
        bail!("transaction submission failed on every node: {response}");
    }
    Ok(response)
}

fn spawn_submission_attempt(
    in_flight: &mut JoinSet<(usize, String, Result<Value>)>,
    client: Client,
    trust: Arc<TrustedGenesis>,
    index: usize,
    node: String,
    body: Value,
    expected_items: usize,
) {
    in_flight.spawn(async move {
        tracing::debug!(node, "transaction submission attempt started");
        let attempt = async {
            verify_node_identity(&client, &node, &trust).await?;
            request_json(
                &client,
                Method::POST,
                &endpoint(&node, "/transactions/batch"),
                Some(body),
            )
            .await
            .and_then(|response| {
                validate_submission_response(&response, expected_items)?;
                Ok(response)
            })
        }
        .await;
        (index, node, attempt)
    });
}

pub(crate) fn validate_submission_response(response: &Value, expected_items: usize) -> Result<()> {
    let results = response
        .get("results")
        .and_then(Value::as_array)
        .context("transaction batch response omitted results")?;
    if results.len() != expected_items {
        bail!(
            "transaction batch response item count mismatch: expected {expected_items}, received {}",
            results.len()
        );
    }
    for (expected_index, item) in results.iter().enumerate() {
        let index = item
            .get("index")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .context("transaction batch item omitted a valid index")?;
        if index != expected_index {
            bail!("transaction batch response order mismatch at item {expected_index}");
        }
        let status = item
            .get("http_status")
            .and_then(Value::as_u64)
            .context("transaction batch item omitted http_status")?;
        if matches!(status, 200 | 202) {
            let result = item
                .pointer("/result/result")
                .and_then(Value::as_str)
                .context("successful transaction batch item omitted result")?;
            if !matches!(result, "ADMITTED" | "DUPLICATE") {
                bail!("transaction batch item {expected_index} returned unknown result {result}");
            }
            continue;
        }
        let code = item
            .pointer("/error/code")
            .and_then(Value::as_str)
            .unwrap_or("TRANSACTION_REJECTED");
        let message = item
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or("node rejected the transaction");
        bail!("transaction batch item {expected_index} failed with {code}: {message}");
    }
    Ok(())
}

pub(crate) async fn query_transaction(
    client: &Client,
    trust: &Arc<TrustedGenesis>,
    mode: ClientSafetyMode,
    query: &TransactionQuery,
) -> Result<Value> {
    let verifier = verifier_bundle_for_trust(trust)?;
    let policy = TrustedReceiptPolicy::new(trust.as_ref().clone(), mode, verifier.as_ref())?;
    query_transaction_with_policy(client, trust, mode, query, verifier.as_ref(), &policy).await
}

async fn query_transaction_with_policy(
    client: &Client,
    trust: &Arc<TrustedGenesis>,
    mode: ClientSafetyMode,
    query: &TransactionQuery,
    verifier: &dyn ProtocolVerifierBundle,
    policy: &TrustedReceiptPolicy,
) -> Result<Value> {
    let requested_tx = TxId(parse_fixed::<32>(&query.tx_id, "transaction ID")?);
    let mut receipt_map: BTreeMap<(Hash32, NodeId), Vec<ReplicaFinalizedReceipt>> = BTreeMap::new();
    let mut evidence_map: BTreeMap<DecisionEvidenceId, DecisionEvidence> = BTreeMap::new();
    let mut node_snapshots = Vec::new();
    let mut node_errors = Vec::new();
    let mut report = None;

    let mut queued = query.node.iter().cloned().enumerate();
    let mut in_flight = JoinSet::new();
    for (index, node) in queued.by_ref().take(MAX_CONCURRENT_NODE_REQUESTS) {
        spawn_transaction_query(
            &mut in_flight,
            client.clone(),
            Arc::clone(trust),
            index,
            node,
            query.tx_id.clone(),
        );
    }

    while let Some(joined) = in_flight.join_next().await {
        let (index, node, response) = joined.context("transaction query task failed")?;
        let mut accepted = false;
        match response {
            Ok((snapshot, resolved)) => {
                for (id, evidence) in resolved.decision_evidence_objects {
                    if let Some(previous) = evidence_map.insert(id, evidence.clone())
                        && previous != evidence
                    {
                        bail!("same DecisionEvidenceId resolved to different bytes");
                    }
                }
                for (key, receipt) in resolved.receipts {
                    if receipt.match_core.tx_id != requested_tx {
                        node_errors.push((
                            index,
                            json!({
                                "node": node,
                                "error": "resolved receipt is for a different transaction",
                            }),
                        ));
                        continue;
                    }
                    receipt_map.entry(key).or_default().push(receipt);
                }
                node_snapshots.push((index, snapshot));
                tracing::debug!(node, tx_id = %query.tx_id, "transaction snapshot accepted");

                let candidate =
                    evaluate_collected_receipts(policy, verifier, &mut receipt_map, &evidence_map)?;
                accepted = matches!(&candidate.result, ClientAcceptanceResult::Accepted { .. });
                report = Some(candidate);
            }
            Err(error) => {
                tracing::warn!(node, tx_id = %query.tx_id, reason = %error, "transaction snapshot query failed");
                node_errors.push((index, json!({"node": node, "error": error.to_string()})));
            }
        }
        if accepted {
            in_flight.abort_all();
            break;
        }
        if let Some((index, node)) = queued.next() {
            spawn_transaction_query(
                &mut in_flight,
                client.clone(),
                Arc::clone(trust),
                index,
                node,
                query.tx_id.clone(),
            );
        }
    }

    if node_snapshots.is_empty() {
        let errors = node_errors
            .into_iter()
            .map(|(_, error)| error)
            .collect::<Vec<_>>();
        bail!("no trusted node returned a valid transaction snapshot: {errors:?}");
    }
    let report = report.context("trusted transaction snapshot omitted its acceptance report")?;
    node_snapshots.sort_by_key(|(index, _)| *index);
    node_errors.sort_by_key(|(index, _)| *index);
    let node_snapshots = node_snapshots
        .into_iter()
        .map(|(_, snapshot)| snapshot)
        .collect::<Vec<_>>();
    let node_errors = node_errors
        .into_iter()
        .map(|(_, error)| error)
        .collect::<Vec<_>>();

    Ok(json!({
        "tx_id": query.tx_id,
        "safety_mode": mode.diagnostic_label(),
        "acceptance": acceptance_json(&report.result),
        "valid_receipts": report.valid_receipts,
        "invalid_receipts": report.invalid_receipts,
        "strongest_match_digest": report.strongest_match_digest.map(|digest| hex::encode(digest.0)),
        "native_proofs": report.native_proofs.iter().map(|diagnostic| json!({
            "decision_evidence_id": hex::encode(diagnostic.decision_evidence_id.0),
            "status": diagnostic.status.diagnostic_label(),
            "reason": diagnostic.reason,
        })).collect::<Vec<_>>(),
        "node_snapshots": node_snapshots,
        "node_errors": node_errors,
    }))
}

fn spawn_transaction_query(
    in_flight: &mut JoinSet<TransactionQueryTask>,
    client: Client,
    trust: Arc<TrustedGenesis>,
    index: usize,
    node: String,
    tx_id: String,
) {
    in_flight.spawn(async move {
        tracing::debug!(node, tx_id, "transaction snapshot query started");
        let response = query_node_transaction(&client, &trust, &node, &tx_id).await;
        (index, node, response)
    });
}

async fn query_node_transaction(
    client: &Client,
    trust: &TrustedGenesis,
    node: &str,
    tx_id: &str,
) -> Result<(Value, DecodedReceiptSet)> {
    verify_node_identity(client, node, trust).await?;
    let snapshot = request_json(
        client,
        Method::GET,
        &endpoint(node, &format!("/transactions/{tx_id}")),
        None,
    )
    .await?;
    if snapshot["tx_id"].as_str() != Some(tx_id) {
        bail!("node returned a transaction snapshot for a different ID");
    }
    let projected: ResolvedReceiptJson = serde_json::from_value(
        snapshot
            .get("resolved_receipt_set")
            .cloned()
            .context("transaction snapshot omitted resolved_receipt_set")?,
    )?;
    Ok((snapshot, decode_resolved(projected)?))
}

fn evaluate_collected_receipts(
    policy: &TrustedReceiptPolicy,
    verifier: &dyn ProtocolVerifierBundle,
    receipt_map: &mut BTreeMap<(Hash32, NodeId), Vec<ReplicaFinalizedReceipt>>,
    evidence_map: &BTreeMap<DecisionEvidenceId, DecisionEvidence>,
) -> Result<ReceiptAcceptanceReport> {
    for candidates in receipt_map.values_mut() {
        candidates.sort_by_cached_key(|candidate| to_vec(candidate).unwrap_or_default());
    }
    policy
        .evaluate_candidate_groups_with_verifier(
            receipt_map.values().map(Vec::as_slice),
            evidence_map.values(),
            Some(verifier),
        )
        .map_err(Into::into)
}

fn verifier_bundle_for_trust(trust: &TrustedGenesis) -> Result<Box<dyn ProtocolVerifierBundle>> {
    consensus_registry::create_verifier_bundle(trust.context().clone()).map_err(Into::into)
}

fn decode_resolved(value: ResolvedReceiptJson) -> Result<DecodedReceiptSet> {
    let mut evidence = Vec::with_capacity(value.decision_evidence_objects.len());
    for object in value.decision_evidence_objects {
        let bytes = parse_hex(&object.canonical_borsh, "decision evidence")?;
        let decoded: DecisionEvidence = strict_decode(&bytes, bytes.len())?;
        let advertised = DecisionEvidenceId(parse_fixed::<32>(
            &object.decision_evidence_id,
            "decision evidence ID",
        )?);
        // Isolate common projection failures per node, not optional proof failures.
        let computed = validate_decision_evidence_structure(&decoded)?;
        if computed != advertised {
            bail!("decision evidence ID mismatch");
        }
        evidence.push((computed, decoded));
    }
    let mut receipts = Vec::with_capacity(value.receipts.len());
    for receipt in value.receipts {
        let match_bytes = parse_hex(&receipt.match_core_borsh, "receipt match core")?;
        let match_core: ReceiptMatchCore = strict_decode(&match_bytes, match_bytes.len())?;
        let computed_match_digest = receipt_match_digest(&match_core)?;
        if computed_match_digest
            != Hash32(parse_fixed::<32>(
                &receipt.receipt_match_digest,
                "receipt match digest",
            )?)
        {
            bail!("receipt match digest mismatch");
        }
        let reference_bytes = parse_hex(&receipt.finality_reference_borsh, "finality reference")?;
        let bundle_bytes = parse_hex(&receipt.evidence_bundle_borsh, "finality evidence bundle")?;
        let signer = NodeId(receipt.signer);
        receipts.push((
            (computed_match_digest, signer),
            ReplicaFinalizedReceipt {
                match_core,
                finality_reference: strict_decode(&reference_bytes, reference_bytes.len())?,
                signer,
                signature: Ed25519Signature(parse_fixed::<64>(&receipt.signature, "signature")?),
                evidence_bundle: strict_decode(&bundle_bytes, bundle_bytes.len())?,
                diagnostic_ledger_revision: receipt.diagnostic_ledger_revision.parse()?,
            },
        ));
    }
    Ok(DecodedReceiptSet {
        receipts,
        decision_evidence_objects: evidence,
    })
}
