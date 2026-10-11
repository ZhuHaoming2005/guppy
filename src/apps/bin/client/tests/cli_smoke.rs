#![forbid(unsafe_code)]

use crypto::{Ed25519KeyPair, address_from_public_key};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn help_lists_lightweight_data_plane_commands() {
    let output = Command::new(env!("CARGO_BIN_EXE_guppy-client"))
        .arg("--help")
        .output()
        .expect("run guppy-client help");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("help is UTF-8");
    for command in [
        "account", "tx", "balance", "node", "chain", "admin", "keygen",
    ] {
        assert!(stdout.contains(command), "help omitted {command}");
    }
    assert!(stdout.contains("--unsafe-single-node"));
}

#[test]
fn client_queries_fall_back_when_log_paths_are_unavailable() {
    let directory = std::env::temp_dir().join(format!(
        "guppy-client-logging-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir(&directory).expect("test directory");
    let key_path = directory.join("account.json");
    let key = Ed25519KeyPair::from_seed([7; 32]).expect("test account");
    let address = hex::encode(address_from_public_key(&key.public_key()).0);
    fs::write(
        &key_path,
        serde_json::to_vec(&json!({
            "kind": "ACCOUNT_ED25519_SEED",
            "seed_hex": hex::encode([7; 32]),
            "public_key": hex::encode(key.public_key().0),
            "address": address,
        }))
        .expect("account JSON"),
    )
    .expect("write test account");

    // A local read-only query isolates startup logging from networking.
    let query = |base: &Path, compact: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_guppy-client"));
        command.arg("--genesis").arg(base.join("genesis.borsh"));
        if compact {
            command.arg("--json");
        }
        let output = command
            .args(["account", "show", "--key"])
            .arg(&key_path)
            .env("GUPPY_CLIENT_CONSOLE_LOG", "warn")
            .env("GUPPY_CLIENT_FILE_LOG", "warn")
            .output()
            .expect("run read-only client query");
        let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
        assert!(output.status.success(), "query failed: {stderr}");
        let value: Value = serde_json::from_slice(&output.stdout).expect("query JSON");
        assert_eq!(value["address"], address);
        let expected = if compact {
            serde_json::to_string(&value).unwrap()
        } else {
            serde_json::to_string_pretty(&value).unwrap()
        };
        assert_eq!(output.stdout, format!("{expected}\n").as_bytes());
        stderr
    };

    let blocked_directory = directory.join("blocked-directory");
    fs::create_dir(&blocked_directory).expect("blocked directory fixture");
    fs::write(blocked_directory.join("logs"), b"not a directory").expect("log directory blocker");
    let warning = query(&blocked_directory, true);
    assert!(warning.contains("create client log directory"));
    assert!(warning.contains("continuing with stderr logging only"));

    let blocked_file = directory.join("blocked-file");
    fs::create_dir_all(blocked_file.join("logs/client.log")).expect("log file blocker");
    let warning = query(&blocked_file, true);
    assert!(warning.contains("open client log file"));
    assert!(warning.contains("continuing with stderr logging only"));

    let writable = directory.join("writable");
    assert_eq!(query(&writable, false), "");
    let log_file = writable.join("logs/client.log");
    assert!(log_file.is_file());
    fs::write(&log_file, "existing diagnostic\n").expect("existing log content");
    assert_eq!(query(&writable, true), "");
    assert_eq!(
        fs::read_to_string(log_file).expect("client log"),
        "existing diagnostic\n"
    );
    fs::remove_dir_all(directory).expect("remove test directory");
}
