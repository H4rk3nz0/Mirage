//! Desktop connection forms and the local profile store. Never include raw
//! profile values or serde diagnostics in user-facing errors.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use mirage_common::secure_file::write_secret;

pub(super) fn profiles_path() -> io::Result<PathBuf> {
    profiles_path_from(|key| std::env::var_os(key))
}

// A launch directory may be shared or synced. Missing or relative user
// directories disable the saved-profile store, leaving one-off launches alone.
fn profiles_path_from(env: impl Fn(&str) -> Option<std::ffi::OsString>) -> io::Result<PathBuf> {
    let absolute = |key: &str| env(key).map(PathBuf::from).filter(|p| p.is_absolute());
    #[cfg(windows)]
    let (base, hint) = (absolute("APPDATA"), "Set APPDATA to an absolute folder.");
    #[cfg(target_os = "macos")]
    let (base, hint) = (
        absolute("HOME").map(|h| h.join("Library/Application Support")),
        "Set HOME to an absolute folder.",
    );
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let (base, hint) = (
        absolute("XDG_CONFIG_HOME").or_else(|| absolute("HOME").map(|h| h.join(".config"))),
        "Set XDG_CONFIG_HOME or HOME to an absolute folder.",
    );
    base.map(|dir| dir.join("mirage").join("gui-profiles.json"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, hint))
}

// Saving any row serializes the entire list. Reject an unsupported store
// before an edit can strip fields added by a more recent desktop.
#[derive(Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub invite: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reality_sni: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub config_path: String,
}

impl Profile {
    /// An empty name denotes a one-off connection. The GUI only requires a
    /// name when saving the profile.
    pub fn from_fields(
        name: &str,
        invite: &str,
        sni: &str,
        path: &str,
    ) -> Result<Self, &'static str> {
        let (invite, sni, path) = (invite.trim(), sni.trim(), path.trim());
        // A file path becomes a command-line argument and a visible subtitle.
        if path.starts_with("mirage://") {
            return Err("Paste the invite into the invite field above.");
        }
        match (invite.is_empty(), path.is_empty()) {
            (true, true) => return Err("Paste an invite or choose a client.json file."),
            (false, false) => return Err("Choose either an invite or a client.json file."),
            (true, false) => {
                return Ok(Self {
                    name: name.trim().into(),
                    config_path: path.into(),
                    ..Self::default()
                });
            }
            (false, true) => {}
        }
        if invite.contains(char::is_whitespace) {
            return Err("Paste one invite on a single line.");
        }
        if !mirage_common::cli::valid_hostname(sni) {
            return Err("Enter the Reality SNI hostname from your operator or use client.json.");
        }
        Ok(Self {
            name: name.trim().into(),
            invite: invite.into(),
            reality_sni: sni.into(),
            config_path: String::new(),
        })
    }

    /// A shortcut can start the GUI in a different directory next time.
    /// Resolve only the row being saved, without opening the configuration.
    pub fn resolve_file_for_save(&mut self) -> Result<(), &'static str> {
        const ERROR: &str = "Cannot resolve the file path. Use Browse to choose the configuration.";
        let path = Path::new(&self.config_path);
        if self.config_path.contains('\0') {
            return Err(ERROR);
        }
        if !self.config_path.is_empty() && !path.is_absolute() {
            self.config_path = std::path::absolute(path)
                .map_err(|_| ERROR)?
                .into_os_string()
                .into_string()
                .map_err(|_| ERROR)?;
        }
        Ok(())
    }

    /// Older versions could save both fields but always launched the file.
    /// Preserve that behavior without rewriting unrelated records on disk.
    pub fn select(&self) -> Result<Self, &'static str> {
        if self.config_path.trim().is_empty() {
            Self::from_fields(&self.name, &self.invite, &self.reality_sni, "")
        } else {
            Self::from_fields(&self.name, "", "", &self.config_path)
        }
    }

    pub fn subtitle(&self) -> String {
        if self.config_path.trim_start().starts_with("mirage://") {
            return "Invalid file path".into();
        }
        if !self.config_path.trim().is_empty() {
            return Path::new(&self.config_path)
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Configuration file".into());
        }
        if self.reality_sni.trim().is_empty() {
            "Invite needs Reality SNI".into()
        } else {
            "Reality invite".into()
        }
    }
}

// Picker actions identify rows by exact name. Loading picks one match, but
// replacing or removing a name would affect every match.
fn check_unique_names(list: &[Profile]) -> io::Result<()> {
    let mut names = HashSet::with_capacity(list.len());
    for profile in list {
        if !names.insert(profile.name.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Duplicate profile names. Give each profile a unique name or restore a backup.",
            ));
        }
    }
    Ok(())
}

/// Only an absent store is equivalent to an empty one. In particular, a
/// truncated file must never turn the next save into a destructive reset.
pub(super) fn load_profiles(path: &Path) -> io::Result<Vec<Profile>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a regular profile file.",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    }
    let bytes = std::fs::read(path)?;
    let list: Vec<Profile> = serde_json::from_slice(&bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Invalid or unsupported data at line {}, column {}. Use the original app or restore a backup.",
                e.line(),
                e.column()
            ),
        )
    })?;
    check_unique_names(&list)?;
    Ok(list)
}

/// Only return the new list for display after atomic replacement succeeds.
pub(super) fn update_profiles(
    path: &Path,
    edit: impl FnOnce(&mut Vec<Profile>),
) -> io::Result<Vec<Profile>> {
    let mut list = load_profiles(path)?;
    edit(&mut list);
    check_unique_names(&list)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    write_secret(path, serde_json::to_vec_pretty(&list)?)?;
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn form_requires_one_source_and_an_operator_hostname_for_invites() {
        assert!(Profile::from_fields("", " ", "", " ").is_err());
        assert!(Profile::from_fields("", "", "", " mirage://token ").is_err());
        assert!(Profile::from_fields("", "mirage://token", "a.example", "client.json").is_err());
        for sni in ["", "  ", "https://a.example", "host:443", "mirage://token"] {
            let error = Profile::from_fields("", "mirage://token", sni, "")
                .err()
                .unwrap();
            assert!(!error.contains("token"));
        }
        let profile =
            Profile::from_fields(" Trip ", " mirage://token ", " a.example ", "").unwrap();
        assert_eq!(profile.name, "Trip");
        assert_eq!(profile.invite, "mirage://token");
        assert_eq!(profile.reality_sni, "a.example");
        assert_eq!(profile.subtitle(), "Reality invite");
        let file = Profile::from_fields("File", "", "stale.example", " path/client.json ").unwrap();
        assert_eq!(file.subtitle(), "client.json");
        assert!(file.reality_sni.is_empty());
        assert!(file.invite.is_empty());
    }

    #[test]
    fn saving_anchors_only_the_new_file_profile_to_the_launch_directory() {
        let other = tempfile::tempdir().unwrap();
        let store = other.path().join("gui-profiles.json");
        fs::write(&store, br#"[{"name":"Old","config_path":"old.json"}]"#).unwrap();

        let relative = "my configs/client.json";
        let mut draft = Profile::from_fields("New", "", "", relative).unwrap();
        assert_eq!(draft.config_path, relative);
        draft.resolve_file_for_save().unwrap();
        update_profiles(&store, |list| list.push(draft)).unwrap();

        let rows = load_profiles(&store).unwrap();
        assert_eq!(rows[0].select().unwrap().config_path, "old.json");
        let saved = rows[1].select().unwrap();
        let original = std::env::current_dir().unwrap().join(relative);
        assert_eq!(other.path().join(&saved.config_path), original);
        assert_eq!(saved.subtitle(), "client.json");
    }

    #[test]
    fn saving_preserves_absolute_paths_and_invites() {
        let path = std::env::current_dir()
            .unwrap()
            .join("draft/../client.json");
        let file = Profile::from_fields("Home", "", "", path.to_str().unwrap()).unwrap();
        let invite = Profile::from_fields("Trip", "mirage://token", "a.example", "").unwrap();
        for original in [file, invite] {
            let mut saved = original.clone();
            saved.resolve_file_for_save().unwrap();
            assert!(saved == original);
        }
    }

    #[test]
    fn invalid_save_path_keeps_the_draft_and_offers_a_correction() {
        let path = "private-canary\0client.json";
        let mut draft = Profile::from_fields("Home", "", "", path).unwrap();
        let error = draft.resolve_file_for_save().unwrap_err();
        assert!(error.contains("Browse"));
        assert!(!error.contains("private-canary"));
        assert_eq!(draft.config_path, path);
    }

    #[test]
    fn invites_cannot_inject_a_second_line() {
        for separator in ["\r", "\n", "\r\n"] {
            let text = format!("mirage://first{separator}mirage://second");
            assert!(Profile::from_fields("", &text, "one.example", "").is_err());
        }
    }

    #[test]
    fn legacy_profiles_keep_file_precedence_and_prompt_for_missing_sni() {
        let old: Profile = serde_json::from_str(
            r#"{"name":"old","invite":"mirage://secret","config_path":"client.json"}"#,
        )
        .unwrap();
        let selected = old.select().unwrap();
        assert_eq!(selected.config_path, "client.json");
        assert!(selected.invite.is_empty());
        let old: Profile =
            serde_json::from_str(r#"{"name":"old","invite":"mirage://secret"}"#).unwrap();
        assert!(old.select().err().unwrap().contains("Reality SNI"));
        assert!(!old.subtitle().contains("secret"));
    }

    #[test]
    fn no_profile_store_in_the_launch_directory_when_user_paths_are_invalid() {
        for value in [None, Some(""), Some("."), Some("private-folder")] {
            let error = profiles_path_from(|_| value.map(Into::into)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(!error.to_string().contains("private-folder"));
        }
        let file = Profile::from_fields("", "", "", "relative/client.json").unwrap();
        assert_eq!(file.config_path, "relative/client.json");
    }

    #[test]
    fn profile_stores_stay_inside_separate_user_directories() {
        let one = tempfile::tempdir().unwrap();
        let two = tempfile::tempdir().unwrap();
        let profile_path = |dir: &Path| profiles_path_from(|_| Some(dir.into())).unwrap();
        let first = profile_path(one.path());
        let second = profile_path(two.path());
        assert!(first.starts_with(one.path()));
        assert!(second.starts_with(two.path()));
        let saved = Profile::from_fields("Trip", "mirage://token", "a.example", "").unwrap();
        update_profiles(&first, |list| list.push(saved.clone())).unwrap();
        assert!(load_profiles(&first).unwrap() == [saved]);
        assert!(load_profiles(&second).unwrap().is_empty());
        assert!(!second.exists());
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    #[test]
    fn invalid_xdg_uses_an_absolute_home() {
        let dir = tempfile::tempdir().unwrap();
        let path = profiles_path_from(|key| match key {
            "XDG_CONFIG_HOME" => Some("relative".into()),
            "HOME" => Some(dir.path().into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(path, dir.path().join(".config/mirage/gui-profiles.json"));
    }

    #[test]
    fn profile_store_round_trips_and_allows_deleting_the_last_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mirage/gui-profiles.json");
        assert!(load_profiles(&path).unwrap().is_empty());
        let saved = Profile::from_fields("One", "mirage://token", "one.example", "").unwrap();
        update_profiles(&path, |list| list.push(saved.clone())).unwrap();
        assert!(load_profiles(&path).unwrap() == [saved]);
        update_profiles(&path, Vec::clear).unwrap();
        assert!(load_profiles(&path).unwrap().is_empty());
    }

    #[test]
    fn duplicate_profile_names_block_reads_and_edits_without_disclosing_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private-store.json");
        let original = br#"[{"name":"secret-name","config_path":"first.json"},
            {"name":"other","config_path":"other.json"},
            {"name":"secret\u002dname","config_path":"second.json"}]"#;
        fs::write(&path, original).unwrap();
        for result in [
            load_profiles(&path),
            update_profiles(&path, |_| panic!("ambiguous store reached edit")),
        ] {
            let error = result.err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                error.to_string(),
                "Duplicate profile names. Give each profile a unique name or restore a backup."
            );
        }
        assert_eq!(fs::read(path).unwrap(), original);
    }

    #[test]
    fn profile_names_are_case_sensitive_and_edits_must_keep_them_unique() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let original = br#"[{"name":"Trip","config_path":"first.json"},
            {"name":"trip","config_path":"second.json"}]"#;
        fs::write(&path, original).unwrap();
        let rows = load_profiles(&path).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "Trip");
        assert_eq!(rows[1].name, "trip");
        let result = update_profiles(&path, |list| list[1].name = "Trip".into());
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(path).unwrap(), original);
    }

    #[test]
    fn malformed_profile_data_is_never_overwritten_or_quoted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui-profiles.json");
        let malformed = r#"[{"name":"one","invite":["mirage://secret"]}]"#;
        fs::write(&path, malformed).unwrap();
        let error = update_profiles(&path, Vec::clear).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("secret"));
        assert_eq!(fs::read_to_string(&path).unwrap(), malformed);
    }

    #[test]
    fn unreadable_store_is_not_treated_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_profiles(dir.path()).is_err());
        assert!(update_profiles(dir.path(), Vec::clear).is_err());
        assert!(dir.path().is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn updating_a_symlink_does_not_replace_or_modify_the_target() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui-profiles.json");
        let target = dir.path().join("other.json");
        let original = r#"[{"name":"client","config_path":"client.json"}]"#;
        fs::write(&target, original).unwrap();
        symlink(&target, &path).unwrap();
        assert!(load_profiles(&path).is_err());
        assert!(update_profiles(&path, Vec::clear).is_err());
        assert!(path.is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), original);
    }
}
