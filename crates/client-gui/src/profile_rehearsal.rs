//! Rehearse the profile picker in a fresh process, with a private home and
//! production Slint callbacks. No daemon, native desktop or clipboard is used.

use super::{
    install_profile_actions, load_profiles,
    previews::{keyboard::press, Headless},
    profiles_path, AppWindow, Shared,
};
use slint::platform::{self, Key, WindowEvent};
use slint::{ComponentHandle, LogicalSize, Model};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

const HOME_MARKER: &str = "MIRAGE_TEST_PROFILE_HOME";
const NAME: &str = "Commute";
// 0.1.8-alpha.1 serialized the empty invite and had no reality_sni field.
const LEGACY: &[u8] = br#"[{"name":"Commute","invite":"","config_path":"user/old client.json"}]"#;

#[test]
fn profile_import_and_recovery() {
    if let Some(home) = env::var_os(HOME_MARKER) {
        let home = PathBuf::from(home);
        let store = profiles_path().unwrap();
        // Fail before installing callbacks if any platform resolves outside
        // this new home. Never accept a pre-existing directory or store.
        assert!(home.is_absolute() && store.starts_with(&home));
        assert_eq!(home.file_name().unwrap(), "user");
        assert_eq!(
            home.parent().unwrap().canonicalize().unwrap(),
            fs::canonicalize(".").unwrap()
        );
        fs::create_dir(&home).unwrap();
        rehearse(&store);
        fs::write(home.join("completed"), b"ok").unwrap();
        return;
    }

    let sandbox = tempfile::tempdir().unwrap();
    let home = sandbox.path().join("user");
    let mut command = Command::new(env::current_exe().unwrap());
    command
        .args(["--exact", "profile_rehearsal::profile_import_and_recovery"])
        .current_dir(sandbox.path())
        .stdin(Stdio::null());
    for key in [
        HOME_MARKER,
        "APPDATA",
        "HOME",
        "XDG_CONFIG_HOME",
        "USERPROFILE",
    ] {
        command.env(key, &home);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            // An obsolete --exact selector must never silently pass.
            assert_eq!(fs::read(home.join("completed")).unwrap(), b"ok");
            sandbox.close().unwrap();
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("profile rehearsal exceeded its deadline");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn launch(shared: &Arc<Shared>) -> AppWindow {
    let ui = AppWindow::new().unwrap();
    install_profile_actions(&ui, shared);
    ui.show().unwrap();
    ui.window().dispatch_event(WindowEvent::Resized {
        size: LogicalSize::new(520.0, 1200.0),
    });
    platform::update_timers_and_animations();
    ui
}

fn check_row(ui: &AppWindow, filename: &str) {
    let rows = ui.get_profiles();
    assert_eq!(rows.row_count(), 1);
    let row = rows.row_data(0).unwrap();
    assert_eq!(row.name, NAME);
    assert_eq!(row.subtitle, filename);
    assert!(!row.active);
}

fn rehearse(store: &Path) {
    platform::set_platform(Box::new(Headless::default())).unwrap();
    let shared = Arc::new(Shared::new());
    let first = launch(&shared);
    assert_eq!(first.get_profiles().row_count(), 0);
    assert!(first.get_profile_error().is_empty());
    assert!(!store.exists());
    first.hide().unwrap();

    fs::create_dir_all(store.parent().unwrap()).unwrap();
    fs::write("user/old client.json", b"old fixture").unwrap();
    fs::write("user/new client.json", b"new fixture").unwrap();
    fs::write(store, LEGACY).unwrap();
    let imported = launch(&shared);
    check_row(&imported, "old client.json");
    imported.invoke_load_profile(NAME.into(), true); // Edit, never Connect.
    assert!(imported.get_file_mode() && imported.get_save_form());
    assert_eq!(imported.get_config_path(), "user/old client.json");
    assert_eq!(imported.get_profile_name(), NAME);
    assert_eq!(fs::read(store).unwrap(), LEGACY);
    imported.hide().unwrap();

    let ui = launch(&shared);
    ui.set_config_path("user/new client.json".into());
    // Open Save as profile exactly as in the keyboard preview. The disabled
    // Save button is skipped while Keep existing and Replace are displayed.
    for _ in 0..10 {
        press(&ui, Key::Tab);
    }
    press(&ui, Key::Return);
    assert!(ui.get_save_form());
    ui.set_profile_name(NAME.into());
    press(&ui, Key::Return);
    assert!(ui.get_replace_pending());
    press(&ui, Key::Tab);
    press(&ui, Key::Return);
    assert!(!ui.get_replace_pending());
    assert_eq!(ui.get_config_path(), "user/new client.json");
    check_row(&ui, "old client.json");
    assert_eq!(fs::read(store).unwrap(), LEGACY);

    ui.invoke_save_profile(false);
    assert!(ui.get_replace_pending());

    // Another copy of the store arrives while confirmation is open. A
    // single confirmation cannot identify which of two rows to replace.
    let duplicate = br#"[{"name":"Commute","config_path":"user/old client.json"},
        {"name":"Commute","config_path":"private-canary.json"}]"#;
    fs::write(store, duplicate).unwrap();
    ui.invoke_save_profile(true);
    assert!(ui.get_profile_error().starts_with("Cannot read"));
    assert_eq!(fs::read(store).unwrap(), duplicate);
    ui.invoke_delete_profile(NAME.into());
    assert!(ui.get_profile_error().starts_with("Cannot update"));
    assert_eq!(fs::read(store).unwrap(), duplicate);
    ui.invoke_load_profile(NAME.into(), true);
    let error = ui.get_profile_error();
    assert!(error.contains("Duplicate profile names"));
    assert!(!error.contains(NAME) && !error.contains("private-canary"));
    assert!(ui.get_save_form() && ui.get_replace_pending());
    assert_eq!(ui.get_profile_name(), NAME);
    assert_eq!(ui.get_config_path(), "user/new client.json");
    check_row(&ui, "old client.json");
    assert_eq!(fs::read(store).unwrap(), duplicate);

    fs::write(store, LEGACY).unwrap();
    ui.invoke_save_profile(true);
    assert!(ui.get_profile_error().is_empty());
    assert!(!ui.get_save_form() && !ui.get_replace_pending());
    check_row(&ui, "new client.json");
    let replacement = fs::read(store).unwrap();
    assert_ne!(replacement, LEGACY);
    let saved = load_profiles(store).unwrap().remove(0);
    let saved_path = Path::new(&saved.config_path);
    assert!(saved_path.is_absolute());
    let other = Path::new("other");
    fs::create_dir_all(other.join("user")).unwrap();
    fs::write(other.join("user/new client.json"), b"different fixture").unwrap();
    assert_eq!(fs::read(other.join(saved_path)).unwrap(), b"new fixture");

    // A later desktop added a field. Even an edit to another row would
    // otherwise silently discard the new data when rewriting the list.
    let newer = br#"[{"name":"Commute","config_path":"user/new client.json"},
        {"name":"Another","config_path":"other.json","future-canary":{"mode":2}}]"#;
    fs::write(store, newer).unwrap();
    ui.invoke_load_profile(NAME.into(), true);
    assert!(ui.get_profile_error().starts_with("Cannot read"));
    assert!(!ui.get_profile_error().contains("future-canary"));
    assert!(!ui.get_save_form());
    ui.invoke_delete_profile(NAME.into());
    assert!(ui.get_profile_error().starts_with("Cannot update"));
    assert_eq!(fs::read(store).unwrap(), newer);
    ui.set_profile_name("Draft".into());
    ui.set_save_form(true);
    ui.invoke_save_profile(false);
    assert!(ui.get_profile_error().starts_with("Cannot read"));
    assert_eq!(ui.get_profile_name(), "Draft");
    assert_eq!(fs::read(store).unwrap(), newer);
    check_row(&ui, "new client.json");

    // Neither a stale row's Remove action nor saving a new draft may reset
    // unreadable data. Retain the last visible row and the unsaved draft.
    let broken = br#"[{"name":"private-canary""#;
    fs::write(store, broken).unwrap();
    ui.invoke_delete_profile(NAME.into());
    assert!(ui.get_profile_error().starts_with("Cannot update"));
    assert_eq!(fs::read(store).unwrap(), broken);
    ui.set_profile_name("Unsaved".into());
    ui.set_save_form(true);
    ui.invoke_save_profile(false);
    assert!(ui.get_profile_error().starts_with("Cannot read"));
    assert!(!ui.get_profile_error().contains("private-canary"));
    assert_eq!(ui.get_profile_name(), "Unsaved");
    assert_eq!(fs::read(store).unwrap(), broken);
    check_row(&ui, "new client.json");
    ui.hide().unwrap();

    let damaged = launch(&shared);
    assert!(damaged.get_profile_error().starts_with("Cannot read"));
    assert_eq!(damaged.get_profiles().row_count(), 0);
    assert_eq!(fs::read(store).unwrap(), broken);
    damaged.hide().unwrap();

    fs::write(store, replacement).unwrap();
    let recovered = launch(&shared);
    check_row(&recovered, "new client.json");
    recovered.invoke_delete_profile(NAME.into());
    assert_eq!(recovered.get_profiles().row_count(), 0);
    assert!(load_profiles(store).unwrap().is_empty());
    assert_eq!(fs::read("user/new client.json").unwrap(), b"new fixture");
    recovered.hide().unwrap();

    fs::write(store, LEGACY).unwrap();
    let restored = launch(&shared);
    check_row(&restored, "old client.json");
    assert_eq!(fs::read(store).unwrap(), LEGACY);
    assert_eq!(fs::read("user/old client.json").unwrap(), b"old fixture");
    assert_eq!(shared.generation.load(Ordering::Relaxed), 0);
    assert!(shared.child.lock().unwrap().is_none());
    restored.hide().unwrap();
}
