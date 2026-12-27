//! Validate the detached signature before parsing, running diagnostics, or
//! permitting a mutable admin interface. All files and keys are local fixtures.

#![cfg(feature = "experimental-pq")]

use mirage_crypto::ed25519_dalek::SigningKey;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const CONFIG: &str = "private-deployment.json";
const SIGN: &str = env!("CARGO_BIN_EXE_mirage-sign");
const BRIDGE: &str = env!("CARGO_BIN_EXE_mirage-bridge");

fn run(dir: &Path, exe: &str, args: &[&str]) -> Output {
    Command::new(exe)
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn fixture(admin: bool) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let public = |seed| {
        hex::encode(
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
        )
    };
    let mut cfg = serde_json::json!({
        "bind": "127.0.0.1:0",
        "bridge_x25519_sk_hex": "ab".repeat(32),
        "bridge_ed25519_sk_hex": "22".repeat(32),
        "bridge_ed25519_pk_hex": public(0x22),
        "operator_ed25519_pk_hex": public(0x33),
    });
    if admin {
        cfg["admin_bind"] = "127.0.0.1:0".into();
    }
    fs::write(dir.path().join(CONFIG), cfg.to_string()).unwrap();
    for args in [
        &["keygen", "secret"][..],
        &["public", "secret", "trusted"],
        &["sign", "bridge-config", "secret", CONFIG, "bridge.sig"],
    ] {
        assert!(run(dir.path(), SIGN, args).status.success());
    }
    dir
}

fn rejected(result: Output, expected: &str) {
    assert!(!result.status.success());
    let err = String::from_utf8_lossy(&result.stderr);
    assert!(err.contains(expected));
    for log in [&result.stdout, &result.stderr] {
        let text = String::from_utf8_lossy(log);
        assert!(!text.contains("config OK"));
        assert!(!text.contains("bind port:"));
        assert!(!text.contains(CONFIG));
        assert!(!text.contains(&"ab".repeat(8)));
    }
}

#[test]
fn check_and_doctor_verify_exact_bytes_and_role_before_parsing() {
    let dir = fixture(false);
    let dir = dir.path();
    let signed = |mode, sig| {
        run(
            dir,
            BRIDGE,
            &[mode, "--signed-config", "trusted", sig, CONFIG],
        )
    };
    for mode in ["--check-config", "--doctor"] {
        assert!(signed(mode, "bridge.sig").status.success());
    }
    assert!(run(
        dir,
        SIGN,
        &["sign", "client-config", "secret", CONFIG, "client.sig"]
    )
    .status
    .success());
    let error = "signed bridge config verification failed";
    rejected(signed("--check-config", "client.sig"), error);
    rejected(signed("--doctor", "missing.sig"), error);

    // Appending whitespace preserves the parsed JSON but changes the signature input.
    let path = dir.join(CONFIG);
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(b'\n');
    fs::write(&path, bytes).unwrap();
    assert!(run(dir, BRIDGE, &[CONFIG, "--check-config"])
        .status
        .success());
    rejected(signed("--check-config", "bridge.sig"), error);
    fs::write(&path, b"malformed JSON").unwrap();
    rejected(signed("--doctor", "bridge.sig"), error);
}

#[test]
fn signed_config_disallows_mutable_admin_even_when_signed_by_the_operator() {
    let dir = fixture(true);
    let dir = dir.path();
    assert!(run(dir, BRIDGE, &[CONFIG, "--check-config"])
        .status
        .success());
    rejected(
        run(
            dir,
            BRIDGE,
            &[
                CONFIG,
                "--signed-config",
                "trusted",
                "bridge.sig",
                "--check-config",
            ],
        ),
        "admin_bind",
    );
}
