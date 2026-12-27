//! Batch output planning for the setup wizard and key generator.
//! Use trusted output directories. On Windows files inherit their directory's ACL.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

/// Prepare every file, including optional service files, before touching any
/// destination. Never print the contents during review: they may hold secrets.
pub(super) struct Output {
    pub(super) path: PathBuf,
    pub(super) contents: String,
}

impl Output {
    pub(super) fn new(path: impl AsRef<Path>, contents: impl Into<String>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
            contents: contents.into(),
        }
    }

    pub(super) fn json(path: &str, value: &serde_json::Value) -> Self {
        Self::new(
            path,
            serde_json::to_string_pretty(value).expect("JSON value"),
        )
    }
}

/// Resolve aliases in the parent even for files that do not exist yet. Never
/// follow a symlink at the destination, including a dangling one.
fn output_target(path: &Path) -> io::Result<(PathBuf, bool)> {
    let invalid = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidInput, msg);
    let name = path
        .file_name()
        .ok_or_else(|| invalid("expected a file name"))?;
    if !path
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(name.as_encoded_bytes())
    {
        return Err(invalid("expected a file name"));
    }
    #[cfg(windows)]
    if name.to_string_lossy().ends_with(['.', ' ']) || name.to_string_lossy().contains(':') {
        return Err(invalid("invalid Windows file name"));
    }
    let (target, exists) = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => (path.canonicalize()?, true),
        Ok(_) => return Err(invalid("destination must be a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()?;
            if !parent.is_dir() {
                return Err(invalid("parent is not a directory"));
            }
            (parent.join(name), false)
        }
        Err(e) => return Err(e),
    };
    // Catch different spellings of a new filename on case-insensitive volumes.
    #[cfg(any(windows, target_os = "macos"))]
    let target = PathBuf::from(target.to_string_lossy().to_lowercase());
    Ok((target, exists))
}

fn check_outputs(outputs: &[Output]) -> Result<Vec<(PathBuf, bool)>, String> {
    let mut seen = std::collections::HashMap::new();
    let mut targets = Vec::new();
    for output in outputs {
        let path = &output.path;
        let (target, exists) = output_target(path)
            .map_err(|e| format!("{}: {e}. Nothing written.", path.display()))?;
        if let Some(other) = seen.insert(target.clone(), path) {
            return Err(format!(
                "{} and {} refer to the same output. Nothing written.",
                other.display(),
                path.display()
            ));
        }
        targets.push((target, exists));
    }
    Ok(targets)
}

/// Write and sync the entire batch in its destination directories before
/// committing even the first file. Dropping a staged file removes it.
fn stage(output: &Output) -> io::Result<NamedTempFile> {
    let parent = output
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    temp.write_all(output.contents.as_bytes())?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

pub(super) fn write_outputs(
    outputs: &[Output],
    mut approve: impl FnMut(&Path) -> bool,
) -> Result<(), String> {
    let targets = check_outputs(outputs)?;
    for (output, (_, exists)) in outputs.iter().zip(&targets) {
        if *exists && !approve(&output.path) {
            return Err(format!("Kept {}. Nothing written.", output.path.display()));
        }
    }
    let mut staged = Vec::with_capacity(outputs.len());
    for output in outputs {
        staged.push(stage(output).map_err(|e| {
            format!(
                "could not stage {}: {e}. Nothing written.",
                output.path.display()
            )
        })?);
    }

    // A new file may have appeared while the operator was reading the prompts.
    if check_outputs(outputs)? != targets {
        return Err("Output paths changed during review. Nothing written.".to_string());
    }

    // Each replacement is atomic. A filesystem failure during the batch can
    // leave earlier files committed, so report those paths explicitly.
    let mut written = Vec::new();
    for ((output, (_, exists)), temp) in outputs.iter().zip(targets).zip(staged) {
        let path = output.path.display();
        let result = if exists {
            temp.persist(&output.path)
        } else {
            // No approval was given to replace a file that arrived after review.
            temp.persist_noclobber(&output.path)
        };
        if let Err(e) = result {
            let status = if written.is_empty() {
                "Nothing written.".to_string()
            } else {
                format!("Already written: {}", written.join(", "))
            };
            return Err(format!("could not write {path}: {e}. {status}"));
        }
        written.push(path.to_string());
    }
    Ok(())
}
