#![cfg(not(feature = "performance"))]

use std::process::Command;

#[test]
fn ordinary_binary_exposes_current_debug_controls() {
    let output = Command::new(env!("CARGO_BIN_EXE_guppy-node"))
        .arg("--help")
        .output()
        .expect("query ordinary node help");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--debug"));
    assert!(!stdout.contains("--start-in-recovery"));
    assert!(stdout.contains("--ignore-reconnect-messages"));
    assert!(!stdout.contains("--performance"));
}
