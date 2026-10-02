#![forbid(unsafe_code)]

use std::{fs, path::Path, process::Command};

use runtime_transport::test_support::generate_localhost_mtls_pki;

fn executable() -> &'static str {
    env!("CARGO_BIN_EXE_guppy-node")
}

fn human_genesis() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../tests/fixtures/genesis/guppy-single-validator.json"
    ))
}

fn validator_identity() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../tests/fixtures/config/validator-identity-test-only.json"
    ))
}

fn guppy_verifier_is_compiled() -> bool {
    consensus_registry::compiled_verifier_protocol_ids()
        .binary_search(&7)
        .is_ok()
}

fn assert_guppy_omission(output: &std::process::Output) {
    assert!(
        !output.status.success(),
        "Guppy omission unexpectedly accepted a Guppy configuration"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("PROTOCOL_VERIFIER_NOT_COMPILED: protocol 7"),
        "unexpected Guppy omission error: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn build_genesis_is_canonical_and_never_overwrites() {
    let directory = tempfile::tempdir().expect("tempdir");
    let output_path = directory.path().join("genesis.borsh");
    let first = Command::new(executable())
        .args(["--build-genesis"])
        .arg(human_genesis())
        .args(["--genesis-output"])
        .arg(&output_path)
        .output()
        .expect("run genesis builder");
    if !guppy_verifier_is_compiled() {
        assert_guppy_omission(&first);
        assert!(
            !output_path.exists(),
            "failed Guppy genesis build created output"
        );
        return;
    }
    assert!(
        first.status.success(),
        "genesis builder failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let canonical = fs::read(&output_path).expect("canonical genesis output");
    let decoded: types::GenesisContext = types::strict_decode(&canonical, 1 << 20).unwrap();
    assert_eq!(decoded.manifest.protocol_id, types::ProtocolId(7));
    assert!(String::from_utf8_lossy(&first.stdout).starts_with("BUILT genesis_hash="));

    let second = Command::new(executable())
        .args(["--build-genesis"])
        .arg(human_genesis())
        .args(["--genesis-output"])
        .arg(&output_path)
        .output()
        .expect("rerun genesis builder");
    assert!(!second.status.success(), "existing output was overwritten");
    assert_eq!(
        fs::read(&output_path).expect("unchanged canonical genesis"),
        canonical
    );
}

#[test]
fn check_config_finalizes_human_catalogs_without_opening_storage() {
    let directory = tempfile::tempdir().expect("tempdir");
    fs::copy(human_genesis(), directory.path().join("genesis.json")).expect("copy human genesis");
    fs::copy(validator_identity(), directory.path().join("identity.json"))
        .expect("copy validator identity");
    let tls = generate_localhost_mtls_pki(1).expect("generate ephemeral test mTLS PKI");
    let leaf = tls.leaves.first().expect("generated mTLS leaf");
    fs::write(directory.path().join("ca.pem"), &tls.trust_anchor_pem)
        .expect("write ephemeral test CA");
    fs::write(
        directory.path().join("node1-cert.pem"),
        &leaf.certificate_chain_pem,
    )
    .expect("write ephemeral test certificate");
    fs::write(
        directory.path().join("node1-key.pem"),
        &leaf.private_key_pem,
    )
    .expect("write ephemeral test private key");
    let now = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    fs::write(
        directory.path().join("timing.json"),
        serde_json::to_vec(&serde_json::json!({
            "observed_unix_ms": now, "valid_for_ms": 60_000,
            "max_clock_error_ms": 1, "measurement_uncertainty_ms": 0,
            "timer_resolution_ms": 1, "max_network_delay_ms": 100,
            "max_local_path_delay_ms": 100,
        }))
        .unwrap(),
    )
    .unwrap();
    let config = r#"mode = "validator"
node_id = 1
genesis = "genesis.json"
data_dir = "data"
identity_key = "identity.json"
public_listen = "127.0.0.1:18080"
p2p_listen = "127.0.0.1:19080"

[transport]
trust_anchor = "ca.pem"
certificate_chain = "node1-cert.pem"
private_key = "node1-key.pem"

[resources]
max_pending_transactions = 100
max_candidates_per_spend_key = 4
max_delivery_items_per_batch = 8
max_pending_protocol_sends_per_peer = 64
p2p_outbound_queue_bound = 16
p2p_inbound_connection_limit = 16
p2p_inbound_connection_limit_per_peer = 2
api_concurrency_limit = 16

[absolute_timing]
report = "timing.json"
monitor_interval_ms = 100

[development]
allow_lifecycle_management = false
"#;
    let config_path = directory.path().join("node.toml");
    fs::write(&config_path, config).expect("write node config");
    let checked = Command::new(executable())
        .args(["--config"])
        .arg(&config_path)
        .arg("--check-config")
        .output()
        .expect("run config check");
    if !guppy_verifier_is_compiled() {
        assert_guppy_omission(&checked);
        assert!(
            !directory.path().join("data").exists(),
            "failed Guppy config check created storage"
        );
        return;
    }
    assert!(
        checked.status.success(),
        "config check failed: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let stdout = String::from_utf8(checked.stdout).expect("UTF-8 config output");
    assert!(stdout.starts_with("VALID node_id=1 mode=Validator protocol=7 genesis_hash="));
    assert!(
        !directory.path().join("data").exists(),
        "--check-config opened or created storage"
    );
}

#[test]
fn unknown_node_mode_is_rejected() {
    let directory = tempfile::tempdir().expect("tempdir");
    fs::copy(human_genesis(), directory.path().join("genesis.json")).expect("copy human genesis");
    let config = r#"mode = "unsupported"
node_id = 99
genesis = "genesis.json"
data_dir = "data"
public_listen = "127.0.0.1:18080"

[resources]
max_pending_transactions = 100
max_candidates_per_spend_key = 4
max_delivery_items_per_batch = 8
max_pending_protocol_sends_per_peer = 64
p2p_outbound_queue_bound = 16
p2p_inbound_connection_limit = 16
p2p_inbound_connection_limit_per_peer = 2
api_concurrency_limit = 16
"#;
    let config_path = directory.path().join("node.toml");
    fs::write(&config_path, config).expect("write node config");
    let checked = Command::new(executable())
        .arg("--config")
        .arg(&config_path)
        .arg("--check-config")
        .output()
        .expect("run unknown mode config check");
    assert!(!checked.status.success(), "unknown node mode was accepted");
    assert!(
        String::from_utf8_lossy(&checked.stderr).contains("unsupported"),
        "unexpected mode rejection: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert!(!directory.path().join("data").exists());
}
