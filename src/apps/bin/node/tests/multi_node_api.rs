#![cfg(all(feature = "all-protocols", not(feature = "performance")))]

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs::{self, File},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use crypto::{
    Ed25519KeyPair, X25519Secret, address_from_public_key, decision_evidence_id,
    receipt_match_digest, transaction_id, validate_resolved_receipt_set,
};
use runtime_transport::test_support::{TestMtlsPki, generate_localhost_mtls_pki};
use serde_json::{Value, json};
use types::{
    ChainId, Committee, DecisionEvidence, Ed25519Signature, Epoch, Member, NodeId,
    ReceiptMatchCore, ReplicaFinalizedReceipt, ResolvedReceiptSet, UnsignedTransfer, strict_decode,
};

const NODE_COUNT: usize = 4;
const PROCESS_DEADLINE: Duration = Duration::from_secs(30);

struct ReservedPorts {
    public: TcpListener,
    admin: TcpListener,
    p2p: TcpListener,
}

impl ReservedPorts {
    fn reserve() -> Self {
        Self {
            public: TcpListener::bind("127.0.0.1:0").expect("reserve public port"),
            admin: TcpListener::bind("127.0.0.1:0").expect("reserve admin port"),
            p2p: TcpListener::bind("127.0.0.1:0").expect("reserve P2P port"),
        }
    }

    fn addresses(&self) -> NodeAddresses {
        NodeAddresses {
            public: self.public.local_addr().expect("public address"),
            admin: self.admin.local_addr().expect("admin address"),
            p2p: self.p2p.local_addr().expect("P2P address"),
        }
    }
}

#[derive(Clone, Copy)]
struct NodeAddresses {
    public: SocketAddr,
    admin: SocketAddr,
    p2p: SocketAddr,
}

struct NodeProcess {
    node_id: u32,
    child: Child,
    directory: PathBuf,
    stderr_path: PathBuf,
    stdout_path: PathBuf,
}

impl NodeProcess {
    fn assert_running(&mut self) {
        match self.child.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => panic!(
                "node {} exited early with {status}\n{}",
                self.node_id,
                self.diagnostics()
            ),
            Err(error) => panic!("inspect node {} process: {error}", self.node_id),
        }
    }

    fn has_full_mesh_trace(&self, peer_count: usize) -> bool {
        fs::read_to_string(self.directory.join("logs/node.log")).is_ok_and(|log| {
            log.lines().any(|line| {
                line.contains("sampled authenticated peer connectivity")
                    && line.contains(&format!("established_peer_count={peer_count}"))
            })
        })
    }

    fn diagnostics(&self) -> String {
        [
            self.directory.join("logs/node.log"),
            self.stderr_path.clone(),
            self.stdout_path.clone(),
        ]
        .into_iter()
        .map(|path| {
            let body = fs::read_to_string(&path).map_or_else(
                |error| format!("<unavailable: {error}>"),
                |body| tail_lines(&body, 40),
            );
            format!("{}:\n{body}", path.display())
        })
        .collect::<Vec<_>>()
        .join("\n")
    }
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        if self.child.try_wait().is_ok_and(|status| status.is_none()) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

async fn submit_batch_before(
    client: &reqwest::Client,
    address: SocketAddr,
    batch: &Value,
    deadline: tokio::time::Instant,
) -> anyhow::Result<Value> {
    use anyhow::{Context, ensure};
    tokio::time::timeout_at(deadline, async {
        loop {
            ensure!(
                tokio::time::Instant::now() < deadline,
                "admission exhausted the shared transfer deadline"
            );
            let response = client
                .post(format!("http://{address}/transactions/batch"))
                .json(batch)
                .send()
                .await?;
            let status = response.status();
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .cloned();
            let body = response.text().await?;
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                let error: Value = serde_json::from_str(&body)?;
                ensure!(
                    matches!(
                        error["error"]["code"].as_str(),
                        Some("QUEUE_FULL" | "REQUEST_LIMIT")
                    ),
                    "unexpected overload response: {body}"
                );
                let seconds = retry_after
                    .context("429 response has no Retry-After")?
                    .to_str()?
                    .parse::<u64>()?;
                ensure!(seconds > 0, "Retry-After must be positive");
                let delay = Duration::from_secs(seconds);
                ensure!(
                    delay < deadline.saturating_duration_since(tokio::time::Instant::now()),
                    "Retry-After exceeds the shared transfer deadline"
                );
                tokio::time::sleep(delay).await;
                continue;
            }
            ensure!(status.is_success(), "admission failed: {status} {body}");
            return serde_json::from_str(&body).context("admission JSON");
        }
    })
    .await
    .context("admission exhausted the shared transfer deadline")?
}

#[tokio::test]
async fn admission_backpressure_obeys_retry_after_and_the_shared_deadline() {
    use axum::{Router, http::StatusCode, response::IntoResponse, routing::post};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let _ = rustls::crypto::ring::default_provider().install_default();
    for (status, code, retry_after, budget_ms, expected_attempts, succeeds) in [
        (
            StatusCode::TOO_MANY_REQUESTS,
            "QUEUE_FULL",
            "1",
            3_000,
            2,
            true,
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "REQUEST_LIMIT",
            "30",
            50,
            1,
            false,
        ),
        (
            StatusCode::BAD_REQUEST,
            "INVALID_TRANSACTION",
            "1",
            1_000,
            1,
            false,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            "1",
            1_000,
            1,
            false,
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "UNKNOWN",
            "1",
            1_000,
            1,
            false,
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "QUEUE_FULL",
            "0",
            1_000,
            1,
            false,
        ),
    ] {
        let attempts = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&attempts);
        let app = Router::new().route(
            "/transactions/batch",
            post(move || {
                let call = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if call == 0 {
                        (
                            status,
                            [(axum::http::header::RETRY_AFTER, retry_after)],
                            axum::Json(json!({"error": {"code": code}})),
                        )
                            .into_response()
                    } else {
                        axum::Json(json!({"results": [{"http_status": 202}]})).into_response()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let started = tokio::time::Instant::now();
        let result = submit_batch_before(
            &reqwest::Client::new(),
            address,
            &json!({}),
            started + Duration::from_millis(budget_ms),
        )
        .await;
        server.abort();
        let _ = server.await;
        assert_eq!(result.is_ok(), succeeds, "{status} {code}: {result:?}");
        assert_eq!(attempts.load(Ordering::SeqCst), expected_attempts);
        if succeeds {
            assert!(started.elapsed() >= Duration::from_secs(1));
        }
        if retry_after == "30" {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("shared transfer deadline")
            );
            assert!(started.elapsed() < Duration::from_secs(2));
        }
    }
}

fn validator_identity(node_id: u32) -> (Value, Member) {
    let node_byte = u8::try_from(node_id).expect("small node ID");
    let ed25519_seed = [node_byte; 32];
    let x25519_seed = [0x20 + node_byte; 32];
    let signing = Ed25519KeyPair::from_seed(ed25519_seed).expect("validator signing key");
    let agreement = X25519Secret::from_bytes(x25519_seed);
    let member = Member {
        node_id: NodeId(node_id),
        ed25519_public_key: signing.public_key(),
        x25519_public_key: agreement.public_key(),
    };
    (
        json!({
            "kind": "VALIDATOR_IDENTITY",
            "node_id": node_id,
            "ed25519_seed_hex": hex::encode(ed25519_seed),
            "ed25519_public_key": hex::encode(member.ed25519_public_key.0),
            "x25519_seed_hex": hex::encode(x25519_seed),
            "x25519_public_key": hex::encode(member.x25519_public_key.0),
        }),
        member,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guppy_processes_finalize_and_rejoin_with_retained_sleep_messages() {
    retained_sleep_cluster(7, 2, 0, false).await;
    retained_sleep_cluster(7, 4, 1, false).await;
    retained_sleep_cluster(7, 4, 1, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn goldfish_processes_finalize_and_rejoin_with_retained_sleep_messages() {
    retained_sleep_cluster(8, 2, 0, false).await;
    retained_sleep_cluster(8, 4, 1, false).await;
}

async fn retained_sleep_cluster(protocol: u16, n: usize, f: usize, paused_console: bool) {
    let name = if protocol == 8 { "GOLDFISH" } else { "GUPPY" };
    // Unoptimized cryptographic verification must also fit the declared wake
    // processing budget, including the retained multi-peer inbox.
    let delta_ms = if paused_console { 500 } else { 1500 };
    let path_budget_ms = (delta_ms - 30) / 2;
    let root = tempfile::tempdir().unwrap();
    let tls = generate_localhost_mtls_pki(n).unwrap();
    let signing = Ed25519KeyPair::from_seed([0x59; 32]).unwrap();
    let (mut identities, members): (Vec<_>, Vec<_>) = (1..=n)
        .map(|id| validator_identity(u32::try_from(id).unwrap()))
        .unzip();
    let committee = Committee {
        chain_id: ChainId([7; 32]),
        epoch: Epoch(1),
        members,
    };
    let (public, shares) = crypto::generate_threshold_keys(
        n,
        if protocol == 8 {
            f + 1
        } else {
            (n + f + 1).div_ceil(2)
        },
    )
    .unwrap();
    for (identity, share) in identities.iter_mut().zip(shares) {
        identity["threshold_secret_share"] = json!(hex::encode(share.to_bytes()));
    }
    let mut genesis = genesis_envelope(
        &identities,
        address_from_public_key(&signing.public_key()).0,
    );
    genesis["manifest"] = json!({"protocol_id":protocol,"epoch":"1","fault_bound_f":f,"sleep_bound_s":1,
        "protocol_params":{"delta_ms":delta_ms.to_string(),"confirmation_depth":if paused_console {"64"} else {"4"},"schedule_origin_unix_ms":"1","threshold_public_keys":hex::encode(public)}});
    if protocol == 8 {
        let params = genesis["manifest"]["protocol_params"]
            .as_object_mut()
            .unwrap();
        params.extend(
            json!({"epsilon_ppm":"100000", "proposal_probability_ppm":"1000000",
            "vote_probability_ppm":"1000000", "analysis_horizon_slots":"10000",
            "min_awake":(n-1).to_string(), "confirmation_depth":"2"})
            .as_object()
            .unwrap()
            .clone(),
        );
    }
    genesis["consensus_critical_limits"]["max_certificate_signers"] = json!(n);
    // Exercise multipart proposals through real authentication and transport.
    if !paused_console {
        genesis["consensus_critical_limits"]["max_protocol_payload_bytes"] =
            json!(if protocol == 8 { 822 } else { 589 });
    }
    fs::write(
        root.path().join("genesis.json"),
        serde_json::to_vec(&genesis).unwrap(),
    )
    .unwrap();
    let canonical = root.path().join("genesis.borsh");
    let built = Command::new(env!("CARGO_BIN_EXE_guppy-node"))
        .arg("--build-genesis")
        .arg(root.path().join("genesis.json"))
        .arg("--genesis-output")
        .arg(&canonical)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let context: types::GenesisContext =
        strict_decode(&fs::read(canonical).unwrap(), 1 << 20).unwrap();
    let verifier = consensus_registry::create_verifier_bundle(context).unwrap();
    let reservations = (0..n).map(|_| ReservedPorts::reserve()).collect::<Vec<_>>();
    let addresses = reservations
        .iter()
        .map(ReservedPorts::addresses)
        .collect::<Vec<_>>();
    let now = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let timing = json!({"observed_unix_ms":now,"valid_for_ms":120_000,"max_clock_error_ms":0,
        "measurement_uncertainty_ms":0,"timer_resolution_ms":1,"max_network_delay_ms":path_budget_ms,"max_local_path_delay_ms":path_budget_ms});
    for (index, identity) in identities.iter().enumerate() {
        prepare_node(root.path(), index + 1, identity, &addresses, &tls);
        let directory = root.path().join(format!("node-{}", index + 1));
        let config_path = directory.join("node.toml");
        let mut config = fs::read_to_string(&config_path).unwrap();
        config
            .push_str("\n[absolute_timing]\nreport = \"timing.json\"\nmonitor_interval_ms = 100\n");
        fs::write(config_path, config).unwrap();
        fs::write(
            directory.join("timing.json"),
            serde_json::to_vec(&timing).unwrap(),
        )
        .unwrap();
    }
    drop(reservations);
    let mut nodes = (1..=n)
        .map(|id| start_node_with_options(root.path(), id, true, paused_console))
        .collect::<Vec<_>>();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    wait_for_full_mesh(&client, &addresses, &mut nodes).await;
    if paused_console {
        // All four stderr pipes remain unread while consensus fills them.
        tokio::time::sleep(Duration::from_secs(8)).await;
    }
    let mut readers = Vec::new();
    for nonce in 0..3 {
        if nonce == 1 && !paused_console {
            client
                .post(format!(
                    "http://{}/admin/lifecycle/sleep",
                    addresses[n - 1].admin
                ))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }
        let transaction = signing
            .sign_transfer(UnsignedTransfer {
                chain_id: committee.chain_id,
                sender_public_key: signing.public_key(),
                recipient: types::Address32([0xba; 32]),
                amount: types::Amount(1),
                nonce: types::Nonce(nonce),
                valid_until_height: 1000,
                memo: Vec::new(),
            })
            .unwrap();
        let tx_id = transaction_id(&transaction).unwrap();
        let active = if nonce == 1 && !paused_console {
            &addresses[..n - 1]
        } else {
            &addresses[..]
        };
        for address in active {
            submit_batch_before(&client,address.public,&json!({"transactions":[{"transaction_borsh":hex::encode(borsh::to_vec(&transaction).unwrap())}]}),
                tokio::time::Instant::now()+PROCESS_DEADLINE).await.unwrap();
        }
        if nonce == 1 && !paused_console {
            wait_for_finalized_on_all(&client, &addresses[..n - 1], &mut nodes[..n - 1], tx_id.0)
                .await;
            let report_path = root.path().join(format!("node-{n}/timing.json"));
            fs::write(&report_path, b"{}").unwrap();
            assert!(
                !client
                    .post(format!(
                        "http://{}/admin/lifecycle/wake",
                        addresses[n - 1].admin
                    ))
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .is_success()
            );
            fs::write(&report_path, serde_json::to_vec(&timing).unwrap()).unwrap();
            // Choose the first quarter of the odd-slot period so the response
            // has ample time to arrive before the next permitted wake boundary.
            let wake_boundary = loop {
                let now = u64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis(),
                )
                .unwrap();
                let phase = (now - 1) % (4 * delta_ms);
                if (100..400).contains(&phase) {
                    break now - phase
                        + if protocol == 8 {
                            3 * delta_ms
                        } else {
                            4 * delta_ms
                        };
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };
            let response: Value = client
                .post(format!(
                    "http://{}/admin/lifecycle/wake",
                    addresses[n - 1].admin
                ))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(
                response["ready"], false,
                "wake scheduling is not protocol readiness: {response}"
            );
            let deadline = tokio::time::Instant::now() + PROCESS_DEADLINE;
            loop {
                let ready = client
                    .get(format!("http://{}/health/ready", addresses[n - 1].public))
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .is_success();
                let observed = u64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis(),
                )
                .unwrap();
                if ready {
                    assert!(
                        observed >= wake_boundary,
                        "node became ready before its rejoin boundary"
                    );
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "retained engine did not finish rejoin\n{}",
                    cluster_diagnostics(&nodes)
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        let statuses = wait_for_finalized_on_all(&client, &addresses, &mut nodes, tx_id.0).await;
        let receipts = aggregate_receipts(&statuses, tx_id);
        validate_resolved_receipt_set(&receipts, &committee).unwrap();
        assert!(matches!(
            verifier
                .client_acceptance_policy()
                .evaluate(&committee, &receipts),
            consensus_api::ClientAcceptanceResult::Accepted { .. }
        ));
        assert!(
            receipts
                .decision_evidence_objects
                .iter()
                .all(|e| e.native_proof_evidence.is_none())
        );
        if paused_console && nonce == 1 {
            // Two transfers were accepted with blocked output; the third must
            // also finalize after readers resume and buffered logs drain.
            for node in &mut nodes {
                let mut pipe = node.child.stderr.take().unwrap();
                let mut file = File::create(&node.stderr_path).unwrap();
                readers.push(std::thread::spawn(move || {
                    std::io::copy(&mut pipe, &mut file)
                }));
            }
        }
    }
    if paused_console {
        for node in &mut nodes {
            node.assert_running();
            node.child.kill().unwrap();
            node.child.wait().unwrap();
        }
        for reader in readers {
            assert!(reader.join().unwrap().unwrap() > 4096);
        }
    }
    let mut console_output = String::new();
    for node in &nodes {
        let output = fs::read_to_string(&node.stderr_path).unwrap();
        console_output.push_str(&output);
        let kinds = if protocol == 8 {
            vec!["PROPOSE", "VOTE", "BLOCK"]
        } else {
            vec!["PROPOSE", "VOTE", "READY", "BLOCK"]
        };
        for kind in kinds {
            for event in [
                format!("broadcast {kind}"),
                format!("received {kind} from node"),
            ] {
                assert!(
                    output.contains(&format!("{name} node {} {event}", node.node_id)),
                    "missing {name} {event} output for n={n}: {output}"
                );
            }
            assert!(
                !output.contains(&format!("sending {kind} to node")),
                "{output}"
            );
        }
        assert!(output.contains("entered slot (view=-, slot="), "{output}");
        assert!(output.contains("confirmed block"), "{output}");
        assert!(output.contains("rule="), "{output}");
        assert!(
            output.contains(&format!("Node {} finalized ledger (height=", node.node_id))
                && !output.contains("revision="),
            "{output}"
        );
        if node.node_id as usize == n && !paused_console {
            let sleep = output
                .find("sleeping (view=-, slot=")
                .expect("sleep output");
            let resumed = &output[sleep..];
            let scheduled = resumed
                .find(if protocol == 8 {
                    "dreamy"
                } else {
                    "scheduled wake"
                })
                .expect("wake scheduling output");
            let awake = resumed
                .find("awake (view=-, slot=")
                .expect("completed wake output");
            assert!(scheduled < awake, "{output}");
        }
    }
    // Four-vote Goldfish references fit the 822-byte frame; larger/inline views
    // exercise partitions in its adapter tests. Guppy's larger awake set partitions.
    if protocol != 8 && n > 2 && !paused_console {
        for event in [
            "broadcast PROPOSAL_PART",
            "received PROPOSAL_PART from node",
        ] {
            assert!(console_output.contains(event), "{console_output}");
        }
    }
}

fn genesis_envelope(identities: &[Value], sender: [u8; 32]) -> Value {
    json!({
        "chain_id": hex::encode([7; 32]),
        "members": identities.iter().map(|identity| json!({
            "node_id": identity["node_id"],
            "ed25519_public_key": identity["ed25519_public_key"],
            "x25519_public_key": identity["x25519_public_key"],
        })).collect::<Vec<_>>(),
        "initial_accounts": [{
            "address": hex::encode(sender),
            "balance": "1000000",
            "next_nonce": "0",
        }],
        "consensus_critical_limits": {
            "max_tx_bytes": 4096,
            "max_memo_bytes": 256,
            "max_transactions_per_block": 100,
            "max_block_bytes": 1_000_000,
            "max_tx_lifetime_blocks": "1000",
            "max_certificate_signers": NODE_COUNT,
            "max_protocol_payload_bytes": 1_048_576,
            "max_sync_object_bytes": "4194304",
            "max_sync_session_bytes": "8388608",
            "max_sync_chunk_bytes": 65536,
            "max_recovery_manifest_entries": 128,
        },
        "manifest": {},
    })
}

fn prepare_node(
    root: &Path,
    node_id: usize,
    identity: &Value,
    addresses: &[NodeAddresses],
    tls: &TestMtlsPki,
) {
    let directory = root.join(format!("node-{node_id}"));
    let tls_directory = directory.join("tls");
    fs::create_dir_all(&tls_directory).expect("create node TLS directory");
    fs::write(
        directory.join("identity.json"),
        serde_json::to_vec_pretty(identity).expect("serialize identity"),
    )
    .expect("write node identity");
    let local_tls = &tls.leaves[node_id - 1];
    fs::write(tls_directory.join("ca.pem"), &tls.trust_anchor_pem).expect("write node CA");
    fs::write(
        tls_directory.join("cert.pem"),
        &local_tls.certificate_chain_pem,
    )
    .expect("write node certificate");
    fs::write(tls_directory.join("key.pem"), &local_tls.private_key_pem)
        .expect("write node private key");

    let mut config = format!(
        r#"mode = "validator"
node_id = {node_id}
genesis = "../genesis.json"
data_dir = "data"
identity_key = "identity.json"
public_listen = "{}"
admin_listen = "{}"
p2p_listen = "{}"

[transport]
trust_anchor = "tls/ca.pem"
certificate_chain = "tls/cert.pem"
private_key = "tls/key.pem"
"#,
        addresses[node_id - 1].public,
        addresses[node_id - 1].admin,
        addresses[node_id - 1].p2p,
    );
    for peer_id in 1..=addresses.len() {
        if peer_id == node_id {
            continue;
        }
        let peer_tls = &tls.leaves[peer_id - 1];
        write!(
            config,
            r#"
[[peers]]
node_id = {peer_id}
endpoint = "https://{}"
tls_server_name = "localhost"
tls_leaf_sha256 = "{}"
"#,
            addresses[peer_id - 1].p2p,
            hex::encode(peer_tls.leaf_sha256),
        )
        .expect("write peer config");
    }
    config.push_str(
        r"
[resources]
execution_workers = 2
runtime_workers = 1
max_pending_transactions = 100
max_candidates_per_spend_key = 4
max_delivery_items_per_batch = 8
max_pending_protocol_sends_per_peer = 128
p2p_outbound_queue_bound = 128
p2p_inbound_connection_limit = 128
p2p_inbound_connection_limit_per_peer = 4
max_chain_items = 100
api_concurrency_limit = 32

[development]
allow_lifecycle_management = true
",
    );
    fs::write(directory.join("node.toml"), config).expect("write node config");
}

fn start_node_with_options(
    root: &Path,
    node_id: usize,
    console: bool,
    paused_console: bool,
) -> NodeProcess {
    let directory = root.join(format!("node-{node_id}"));
    let stdout_path = directory.join("stdout.log");
    let stderr_path = directory.join("stderr.log");
    let child = Command::new(env!("CARGO_BIN_EXE_guppy-node"))
        .arg("--config")
        .arg(directory.join("node.toml"))
        .arg("--debug")
        .current_dir(&directory)
        .env(
            "GUPPY_CONSOLE_LOG",
            if console {
                "off,consensus_console=info,ledger_console=info"
            } else {
                "off"
            },
        )
        .env("GUPPY_FILE_LOG", "guppy_node=trace,dataplane=trace")
        .stdin(Stdio::null())
        .stdout(Stdio::from(
            File::create(&stdout_path).expect("create node stdout log"),
        ))
        .stderr(if paused_console {
            Stdio::piped()
        } else {
            Stdio::from(File::create(&stderr_path).expect("create node stderr log"))
        })
        .spawn()
        .expect("start guppy-node process");
    NodeProcess {
        node_id: u32::try_from(node_id).expect("small node ID"),
        child,
        directory,
        stderr_path,
        stdout_path,
    }
}

async fn wait_for_full_mesh(
    client: &reqwest::Client,
    addresses: &[NodeAddresses],
    nodes: &mut [NodeProcess],
) {
    let deadline = Instant::now() + PROCESS_DEADLINE;
    loop {
        for node in &mut *nodes {
            node.assert_running();
        }
        let mut all_ready = true;
        for address in addresses {
            let ready = client
                .get(format!("http://{}/health/ready", address.public))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success());
            all_ready &= ready;
        }
        if all_ready
            && nodes
                .iter()
                .all(|node| node.has_full_mesh_trace(addresses.len() - 1))
        {
            #[cfg(feature = "benchmark")]
            for address in addresses {
                let response = client
                    .get(format!(
                        "http://{}/performance/samples?after_sequence=0&limit=0",
                        address.public
                    ))
                    .send()
                    .await
                    .expect("Debug benchmark metrics request");
                assert!(
                    response.status().is_success(),
                    "Debug benchmark metrics unavailable"
                );
                let snapshot: Value = response.json().await.expect("Debug benchmark snapshot");
                snapshot["now_ns"]
                    .as_str()
                    .expect("benchmark timestamp uses decimal strings")
                    .parse::<u64>()
                    .expect("Debug benchmark timestamp");
            }
            return;
        }
        assert!(
            Instant::now() < deadline,
            "authenticated full mesh was not ready before the deadline\n{}",
            cluster_diagnostics(nodes)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_finalized_on_all(
    client: &reqwest::Client,
    addresses: &[NodeAddresses],
    nodes: &mut [NodeProcess],
    tx_id: [u8; 32],
) -> Vec<Value> {
    let deadline = Instant::now() + PROCESS_DEADLINE;
    loop {
        for node in &mut *nodes {
            node.assert_running();
        }
        let mut statuses = Vec::with_capacity(addresses.len());
        for address in addresses {
            let Ok(response) = client
                .get(format!(
                    "http://{}/transactions/{}",
                    address.public,
                    hex::encode(tx_id)
                ))
                .send()
                .await
            else {
                statuses.clear();
                break;
            };
            if response.status() != reqwest::StatusCode::OK {
                statuses.clear();
                break;
            }
            let status: Value = response.json().await.expect("transaction status JSON");
            if status["state"] != "FINALIZED" {
                statuses.clear();
                break;
            }
            statuses.push(status);
        }
        if statuses.len() == addresses.len() {
            return statuses;
        }
        assert!(
            Instant::now() < deadline,
            "transaction was not finalized by every selected process before the deadline\n{}",
            cluster_diagnostics(nodes)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn aggregate_receipts(statuses: &[Value], tx_id: types::TxId) -> ResolvedReceiptSet {
    let mut receipts = BTreeMap::new();
    let mut evidence = BTreeMap::new();
    for status in statuses {
        let resolved = &status["resolved_receipt_set"];
        for value in resolved["decision_evidence_objects"]
            .as_array()
            .expect("decision evidence array")
        {
            let bytes = decode_hex_field(value, "canonical_borsh");
            let object: DecisionEvidence =
                strict_decode(&bytes, bytes.len()).expect("strict decision evidence");
            let id = decision_evidence_id(&object).expect("decision evidence ID");
            assert_eq!(value["decision_evidence_id"], hex::encode(id.0));
            evidence.entry(id).or_insert(object);
        }
        for value in resolved["receipts"].as_array().expect("receipt array") {
            let match_bytes = decode_hex_field(value, "match_core_borsh");
            let match_core: ReceiptMatchCore =
                strict_decode(&match_bytes, match_bytes.len()).expect("strict receipt match core");
            assert_eq!(match_core.tx_id, tx_id);
            let reference_bytes = decode_hex_field(value, "finality_reference_borsh");
            let bundle_bytes = decode_hex_field(value, "evidence_bundle_borsh");
            let signer = NodeId(
                value["signer"]
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .expect("receipt signer"),
            );
            let receipt = ReplicaFinalizedReceipt {
                match_core,
                finality_reference: strict_decode(&reference_bytes, reference_bytes.len())
                    .expect("strict finality reference"),
                signer,
                signature: Ed25519Signature(parse_fixed(
                    value["signature"].as_str().expect("receipt signature"),
                )),
                evidence_bundle: strict_decode(&bundle_bytes, bundle_bytes.len())
                    .expect("strict evidence bundle"),
                diagnostic_ledger_revision: value["diagnostic_ledger_revision"]
                    .as_str()
                    .expect("ledger revision")
                    .parse()
                    .expect("decimal ledger revision"),
            };
            let key = (
                receipt_match_digest(&receipt.match_core).expect("receipt match digest"),
                signer,
            );
            assert!(
                receipts.insert(key, receipt).is_none(),
                "duplicate receipt signer"
            );
        }
    }
    ResolvedReceiptSet {
        receipts: receipts.into_values().collect(),
        decision_evidence_objects: evidence.into_values().collect(),
    }
}

fn decode_hex_field(value: &Value, field: &str) -> Vec<u8> {
    hex::decode(value[field].as_str().expect("hex field")).expect("valid hexadecimal")
}

fn parse_fixed<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value)
        .expect("hex")
        .try_into()
        .expect("fixed-length hex")
}

fn cluster_diagnostics(nodes: &[NodeProcess]) -> String {
    nodes
        .iter()
        .map(|node| format!("node {}:\n{}", node.node_id, node.diagnostics()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn tail_lines(body: &str, maximum: usize) -> String {
    let mut lines = body.lines().rev().take(maximum).collect::<Vec<_>>();
    lines.reverse();
    lines.join("\n")
}
