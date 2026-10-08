use std::process::Command;

#[test]
fn help_reports_the_compiled_measurement_interface() {
    let output = Command::new(env!("CARGO_BIN_EXE_guppy-node"))
        .arg("--help")
        .output()
        .expect("query node build capabilities");
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        help.contains("/performance/samples"),
        cfg!(feature = "benchmark")
    );
    assert_eq!(
        help.contains("--performance"),
        cfg!(feature = "performance")
    );
    assert_eq!(help.contains("--debug"), !cfg!(feature = "performance"));
}

#[test]
fn catalog_reports_exact_compiled_registrations_without_startup_inputs() {
    let output = Command::new(env!("CARGO_BIN_EXE_guppy-node"))
        .arg("--protocol-catalog")
        .output()
        .expect("run catalog command");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let catalog: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    let registrations = consensus_registry::compiled_registrations();
    assert_eq!(catalog.len(), registrations.len());
    for (entry, registration) in catalog.iter().zip(registrations) {
        let manifest: serde_json::Value = serde_json::from_str(registration.manifest_json).unwrap();
        assert_eq!(entry["manifest"], manifest);
        assert_eq!(entry["engine"], registration.create_factory.is_some());
        let preset = registration
            .experiment_json
            .map(|value| serde_json::from_str::<serde_json::Value>(value).unwrap());
        assert_eq!(entry["experiment"], preset.clone().unwrap_or_default());
        if let Some(preset) = preset {
            assert_eq!(preset["protocol_id"], manifest["protocol_id"]);
            assert!(preset["parameters"].is_object());
        }
    }
}
