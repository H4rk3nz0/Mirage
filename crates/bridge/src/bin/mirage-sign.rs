//! Offline detached signatures for exact document bytes and release manifests.

use mirage_common::process_hardening::harden_process;
use mirage_crypto::sha2::{Digest, Sha256};
use mirage_crypto::signing::{self, Purpose};
use mirage_crypto::zeroize::Zeroizing;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "mirage-sign keygen SECRET
mirage-sign public SECRET PUBLIC
mirage-sign sign PURPOSE SECRET FILE SIGNATURE
mirage-sign verify PURPOSE PUBLIC FILE SIGNATURE
mirage-sign verify-artifact PUBLIC MANIFEST SIGNATURE ARTIFACT

PURPOSE is client-config, bridge-config or release-manifest.
Supply a trusted public key obtained independently. Documents are signed byte for byte.
All outputs must be new files. Keep SECRET in a private directory.
On Windows, the file inherits its parent directory's access permissions.";

const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024 * 1024;
type Result<T> = std::result::Result<T, &'static str>;

fn purpose(value: &OsStr) -> Result<Purpose> {
    match value.to_str() {
        Some("client-config") => Ok(Purpose::ClientConfig),
        Some("bridge-config") => Ok(Purpose::BridgeConfig),
        Some("release-manifest") => Ok(Purpose::ReleaseManifest),
        _ => Err("unknown purpose. See mirage-sign --help"),
    }
}

fn open_regular(path: &Path, limit: u64) -> Result<(File, u64)> {
    let info = path
        .symlink_metadata()
        .map_err(|_| "cannot inspect input")?;
    if !info.is_file() {
        return Err("input must be a regular file");
    }
    let file = File::open(path).map_err(|_| "cannot open input")?;
    let info = file.metadata().map_err(|_| "cannot inspect open input")?;
    if !info.is_file() || info.len() > limit {
        return Err("invalid or oversized input");
    }
    Ok((file, info.len()))
}

fn read(path: &OsStr, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    signing::read_bounded(Path::new(path), limit)
}

fn write_new(path: &OsStr, bytes: &[u8]) -> Result<()> {
    let path = Path::new(path);
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp =
        tempfile::NamedTempFile::new_in(dir).map_err(|_| "cannot create private temporary file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "cannot restrict file permissions")?;
    }
    temp.write_all(bytes)
        .and_then(|_| temp.as_file().sync_all())
        .map_err(|_| "cannot write output")?;
    temp.persist_noclobber(path)
        .map_err(|e| match e.error.kind() {
            io::ErrorKind::AlreadyExists => "output already exists",
            _ => "cannot publish output. Choose a new file in a writable directory",
        })?;
    Ok(())
}

fn verified_document(
    purpose: Purpose,
    public: &OsStr,
    file: &OsStr,
    signature: &OsStr,
) -> Result<Zeroizing<Vec<u8>>> {
    let key = read(public, signing::PUBLIC_LEN)?;
    let sig = read(signature, signing::SIGNATURE_LEN)?;
    let document = read(file, signing::MAX_DOCUMENT_BYTES)?;
    signing::verify(purpose, &key, &document, &sig)?;
    Ok(document)
}

// Accept a strict portable subset of GNU sha256sum. Every record must use a
// plain basename, including records unrelated to the selected artifact.
fn expected_hash(manifest: &[u8], basename: &str) -> Result<[u8; 32]> {
    const INVALID: &str = "invalid SHA256SUMS record";
    let text = std::str::from_utf8(manifest).map_err(|_| INVALID)?;
    let mut names = HashSet::new();
    let mut matched = None;
    for line in text.lines() {
        let bytes = line.as_bytes();
        if !matches!(bytes.get(64..66), Some(b"  " | b" *")) {
            return Err(INVALID);
        }
        let mut digest = [0; 32];
        hex::decode_to_slice(&bytes[..64], &mut digest).map_err(|_| INVALID)?;
        let name = line.get(66..).ok_or(INVALID)?;
        if !(1..=255).contains(&name.len())
            || !name.as_bytes()[0].is_ascii_alphanumeric()
            || name.ends_with('.')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
        {
            return Err("manifest requires plain ASCII release filenames");
        }
        if !names.insert(name.to_ascii_lowercase()) {
            return Err("duplicate filename in manifest");
        }
        if name == basename {
            matched = Some(digest);
        }
    }
    matched.ok_or("artifact filename missing from manifest")
}

fn verify_artifact(manifest: &[u8], artifact: &Path) -> Result<()> {
    let basename = artifact
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or("invalid artifact name")?;
    let expected = expected_hash(manifest, basename)?;
    // Only the user-supplied path is opened. Manifest entries never become paths.
    let (file, len) = open_regular(artifact, MAX_ARTIFACT_BYTES)?;
    let mut hash = Sha256::new();
    let count = io::copy(&mut file.take(len + 1), &mut hash).map_err(|_| "cannot read artifact")?;
    if count != len || hash.finalize()[..] != expected {
        return Err("artifact checksum mismatch");
    }
    Ok(())
}

fn run(args: &[OsString]) -> Result<()> {
    match args {
        [cmd] if cmd == "--help" || cmd == "-h" => println!("{USAGE}"),
        [cmd] if cmd == "--version" || cmd == "-V" => {
            println!("mirage-sign {}", env!("CARGO_PKG_VERSION"))
        }
        [cmd, secret] if cmd == "keygen" => {
            write_new(secret, &signing::generate()?)?;
            println!("Private signing key created. Restrict access to the file and its directory.");
        }
        [cmd, secret, public] if cmd == "public" => {
            let key = signing::public_key(&read(secret, signing::SECRET_LEN)?)?;
            write_new(public, &key)?;
            println!("Public key written.");
        }
        [cmd, label, secret, file, signature] if cmd == "sign" => {
            let purpose = purpose(label)?;
            let document = read(file, signing::MAX_DOCUMENT_BYTES)?;
            let sig = signing::sign(purpose, &read(secret, signing::SECRET_LEN)?, &document)?;
            write_new(signature, &sig)?;
            println!("Detached signature written.");
        }
        [cmd, label, public, file, signature] if cmd == "verify" => {
            verified_document(purpose(label)?, public, file, signature)?;
            println!("Document signature verified.");
        }
        [cmd, public, manifest, signature, artifact] if cmd == "verify-artifact" => {
            let manifest =
                verified_document(Purpose::ReleaseManifest, public, manifest, signature)?;
            verify_artifact(&manifest, Path::new(artifact))?;
            println!("Manifest signature and artifact SHA-256 verified.");
        }
        _ => return Err(USAGE),
    }
    Ok(())
}

fn main() -> ExitCode {
    if harden_process().is_err() {
        eprintln!("mirage-sign: process hardening failed");
        return ExitCode::FAILURE;
    }
    match run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mirage-sign: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::expected_hash;

    #[test]
    fn checksum_records_require_unambiguous_basenames_and_valid_syntax() {
        let digest = "ab".repeat(32);
        let valid = format!("{digest} *App-1.2.3+4.zip\r\n");
        let check = |list: &str| expected_hash(list.as_bytes(), "App-1.2.3+4.zip");
        assert_eq!(check(&valid), Ok([0xab; 32]));
        for name in [
            "App-1.2.3+4.zip",
            "app-1.2.3+4.zip",
            "../other",
            "dir/other",
            "dir\\other",
            "other:stream",
            "other.",
            "other name",
            ".",
            "..",
            "",
        ] {
            assert!(check(&format!("{valid}{digest}  {name}\n")).is_err());
        }
        assert!(check(&format!("{valid}{digest}  other\n{digest}  other\n")).is_err());
        assert!(check(&format!("{valid}{}  other\n", "zz".repeat(32))).is_err());
        assert!(check(&format!("{valid}{digest} ?other\n")).is_err());
        assert!(check(&format!("{digest}  app-1.2.3+4.zip\n")).is_err());
        assert!(check("").is_err());
    }
}
