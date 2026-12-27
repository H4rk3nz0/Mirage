//! Exercise the offline signing tool with ephemeral test keys and synthetic files.

#![cfg(feature = "experimental-pq")]

use mirage_crypto::signing::{MAX_DOCUMENT_BYTES, PUBLIC_LEN, SECRET_LEN, SIGNATURE_LEN};
use std::fs;
use std::path::Path;
use std::process::Command;

const SECRET: &str = "test-key-path-private";

fn invoke(dir: &Path, args: &[&str], expect_success: bool) {
    let out = Command::new(env!("CARGO_BIN_EXE_mirage-sign"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    // Never dump key material to the test harness on unexpected output.
    assert_eq!(out.status.success(), expect_success, "command {}", args[0]);
    for bytes in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(SECRET));
        assert!(!text.contains("mirage://private-fixture"));
    }
    if !expect_success {
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
}

fn keys() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    invoke(dir.path(), &["keygen", SECRET], true);
    invoke(dir.path(), &["public", SECRET, "trusted.pub"], true);
    dir
}

#[test]
fn config_signatures_bind_purpose_and_exact_bytes_and_never_clobber() {
    let root = keys();
    let dir = root.path();
    let size = |name: &str| fs::metadata(dir.join(name)).unwrap().len() as usize;
    assert_eq!(size(SECRET), SECRET_LEN);
    assert_eq!(size("trusted.pub"), PUBLIC_LEN);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.join(SECRET)).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    invoke(dir, &["keygen", SECRET], false);
    invoke(dir, &["public", SECRET, "trusted.pub"], false);
    let doc = br#"{"invite":"mirage://private-fixture"}"#;
    fs::write(dir.join("client.json"), doc).unwrap();
    let sign = ["sign", "client-config", SECRET, "client.json", "client.sig"];
    let verify = [
        "verify",
        "client-config",
        "trusted.pub",
        "client.json",
        "client.sig",
    ];
    invoke(dir, &sign, true);
    assert_eq!(size("client.sig"), SIGNATURE_LEN);
    invoke(dir, &verify, true);
    let mut wrong = verify;
    wrong[1] = "bridge-config";
    invoke(dir, &wrong, false);
    fs::write(dir.join("client.json"), [doc.as_slice(), b"\n"].concat()).unwrap();
    invoke(dir, &sign, false);
    invoke(dir, &verify, false);
    fs::write(dir.join("client.json"), doc).unwrap();
    invoke(dir, &verify, true);
    fs::File::create(dir.join("client.json"))
        .unwrap()
        .set_len(MAX_DOCUMENT_BYTES as u64 + 1)
        .unwrap();
    invoke(
        dir,
        &[
            "sign",
            "client-config",
            SECRET,
            "client.json",
            "oversize.sig",
        ],
        false,
    );
    assert!(!dir.join("oversize.sig").exists());
}

#[test]
fn artifact_requires_authentic_manifest_exact_name_and_matching_bytes() {
    let root = keys();
    let dir = root.path();
    fs::write(dir.join("sample.zip"), b"abc").unwrap();
    let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let manifest = format!("{digest}  absent.zip\n{digest}  sample.zip\n");
    fs::write(dir.join("SHA256SUMS.txt"), &manifest).unwrap();
    invoke(
        dir,
        &[
            "sign",
            "release-manifest",
            SECRET,
            "SHA256SUMS.txt",
            "manifest.sig",
        ],
        true,
    );
    let check = [
        "verify-artifact",
        "trusted.pub",
        "SHA256SUMS.txt",
        "manifest.sig",
        "sample.zip",
    ];
    invoke(dir, &check, true);
    fs::write(dir.join("sample.zip"), b"edited").unwrap();
    invoke(dir, &check, false);
    fs::write(dir.join("renamed.zip"), b"abc").unwrap();
    let mut renamed = check;
    renamed[4] = "renamed.zip";
    invoke(dir, &renamed, false);
    // Even a matching digest is insufficient if the list itself was edited.
    fs::write(
        dir.join("SHA256SUMS.txt"),
        format!("{digest}  renamed.zip\n"),
    )
    .unwrap();
    invoke(dir, &renamed, false);
}
