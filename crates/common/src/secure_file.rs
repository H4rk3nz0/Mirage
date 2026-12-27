//! Atomic replacement for files containing private keys, tokens, or invites.
//!
//! The new content is written to a randomly named file in the same directory,
//! then renamed into place. On Unix the temporary file has mode `0600` before
//! any bytes are written. Existing Unix readers continue to see the old file;
//! they cannot observe a partial or newly written secret.
//! The caller must choose a trusted parent directory.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn reject_unsafe_destination(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret destination must be a regular file",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Write `contents` to `path` as a secret.
///
/// * **Unix:** a new file is created with mode `0600` and `O_NOFOLLOW`, written
///   and synced, then renamed over the old file. A symlink destination is
///   rejected. A hard-link destination is replaced without changing the other
///   link's content.
/// * **Windows:** the temporary file inherits its parent directory's ACL.
///   Store secrets only in a directory whose ACL restricts other users. An
///   existing destination may need to be closed before Windows can replace it.
///
/// If a write fails before rename, the old destination remains untouched.
/// The rename is atomic for readers on the same filesystem; this does not
/// promise durability across a power loss.
pub fn write_secret(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    write_secret_with(path.as_ref(), |file| file.write_all(contents.as_ref()))
}

fn write_secret_with(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret destination has no parent",
        )
    })?;
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret destination has no file name",
        ));
    }

    reject_unsafe_destination(path)?;

    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|err| io::Error::other(err.to_string()))?;
    let temp_path = parent.join(format!(
        ".mirage-secret-{}-{:032x}.tmp",
        std::process::id(),
        u128::from_le_bytes(random)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    // Declare the guard first so the handle closes before cleanup on errors.
    // Arm it only after create_new succeeds, to preserve any preexisting file.
    let mut temp = TempFile {
        path: temp_path,
        armed: false,
    };
    let mut file = options.open(&temp.path)?;
    temp.armed = true;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // umask can only remove permissions. Set exactly 0600 before writing.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    write(&mut file)?;
    file.sync_all()?;
    drop(file);

    // A race after this check is safe: rename replaces a link itself, never
    // follows it. The check preserves the public refusal of known symlinks.
    reject_unsafe_destination(path)?;
    std::fs::rename(&temp.path, path)?;
    temp.armed = false;
    Ok(())
}

/// Pretty-print JSON directly to the private temporary file, avoiding an
/// additional in-memory string containing every key and token. File replacement
/// and permissions follow [`write_secret`].
pub fn write_secret_json(path: impl AsRef<Path>, value: &serde_json::Value) -> io::Result<()> {
    write_secret_with(path.as_ref(), |file| {
        serde_json::to_writer_pretty(file, value).map_err(io::Error::from)
    })
}

#[cfg(test)]
mod portable_tests {
    use super::{write_secret, write_secret_json, write_secret_with};
    use std::io::{self, Write as _};

    fn fresh_directory() -> std::path::PathBuf {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).unwrap();
        let suffix = u128::from_le_bytes(bytes);
        let dir = std::env::temp_dir().join(format!("mirage-secfile-{suffix:032x}"));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn streamed_json_matches_previous_format_and_loads_through_cli() {
        let dir = fresh_directory();
        let path = dir.join("secret.json");
        let value = serde_json::json!({"invite": "mirage://test", "nested": ["a\nb", "\u{fc}"]});
        write_secret_json(&path, &value).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            serde_json::to_vec_pretty(&value).unwrap()
        );
        let path = path.to_str().unwrap();
        let loaded: serde_json::Value = crate::cli::read_config(path).unwrap();
        assert_eq!(loaded, value);
        let error =
            crate::cli::read_config::<std::collections::HashMap<String, u32>>(path).unwrap_err();
        assert!(error.contains("line 2"));
        assert!(!error.contains("mirage://test"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failed_stream_preserves_destination_and_removes_partial_output() {
        let dir = fresh_directory();
        let path = dir.join("secret.json");
        write_secret(&path, b"original").unwrap();
        let err = write_secret_with(&path, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::from(io::ErrorKind::WriteZero))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn replaces_file_and_leaves_no_temporary_file() {
        let dir = fresh_directory();
        let path = dir.join("secret");
        write_secret(&path, b"old").unwrap();
        write_secret(&path, b"new").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn creates_file_0600() {
        let dir = std::env::temp_dir().join(format!("mirage-secfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("secret.json");
        write_secret(&p, b"top secret").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "secret must be created owner-only");
        assert_eq!(std::fs::read(&p).unwrap(), b"top secret");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn tightens_preexisting_loose_file() {
        let dir = std::env::temp_dir().join(format!("mirage-secfile2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("loose.json");
        std::fs::write(&p, b"old").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_secret(&p, b"new").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "overwrite must re-tighten a loosely-created file"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn refuses_symlink_target() {
        let dir = std::env::temp_dir().join(format!("mirage-secfile3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        let link = dir.join("link.json");
        std::fs::write(&victim, b"").unwrap();
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        // Writing through the symlink must fail (O_NOFOLLOW), leaving victim intact.
        assert!(write_secret(&link, b"redirected").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn existing_reader_keeps_old_content() {
        use std::io::Read as _;

        let dir = std::env::temp_dir().join(format!("mirage-secfile4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret");
        write_secret(&path, b"old").unwrap();
        let mut reader = std::fs::File::open(&path).unwrap();

        write_secret(&path, b"new secret").unwrap();
        let mut old = String::new();
        reader.read_to_string(&mut old).unwrap();
        assert_eq!(old, "old");
        assert_eq!(std::fs::read(&path).unwrap(), b"new secret");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hard_link_target_is_replaced_without_changing_other_link() {
        let dir = std::env::temp_dir().join(format!("mirage-secfile5-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let original = dir.join("original");
        let link = dir.join("link");
        std::fs::write(&original, b"old").unwrap();
        std::fs::hard_link(&original, &link).unwrap();

        write_secret(&link, b"new").unwrap();
        assert_eq!(std::fs::read(&original).unwrap(), b"old");
        assert_eq!(std::fs::read(&link).unwrap(), b"new");
        std::fs::remove_dir_all(&dir).ok();
    }
}
