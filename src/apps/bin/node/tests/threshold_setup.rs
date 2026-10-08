use std::{fs, process::Command};

#[test]
fn dealer_cli_generates_private_shares_and_refuses_overwrite() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("keys");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_guppy-node"))
            .args([
                "--generate-threshold-keys",
                path.to_str().unwrap(),
                "--threshold-members",
                "4",
                "--threshold-quorum",
                "3",
            ])
            .output()
            .unwrap()
    };
    let result = run();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, [] as [u8; 0]);
    let public: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join("public.json")).unwrap()).unwrap();
    let keys = crypto::ThresholdPublicKeys::from_bytes(
        &hex::decode(public["threshold_public_keys"].as_str().unwrap()).unwrap(),
        4,
        3,
    )
    .unwrap();
    for index in 0..4 {
        let bytes =
            hex::decode(fs::read_to_string(path.join(format!("share-{index}.hex"))).unwrap())
                .unwrap();
        let secret = crypto::ThresholdSecretShare::from_bytes(bytes.try_into().unwrap()).unwrap();
        keys.check_secret(index, &secret).unwrap();
    }
    let before = fs::read(path.join("public.json")).unwrap();
    assert!(!run().status.success());
    assert_eq!(fs::read(path.join("public.json")).unwrap(), before);
}
