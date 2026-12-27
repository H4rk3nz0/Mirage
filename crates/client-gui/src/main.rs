#![allow(missing_docs)]
// The Linux pre_exec hook has a local exception for PR_SET_PDEATHSIG.
#![deny(unsafe_code)]
#![windows_subsystem = "windows"]

//! The desktop supervises the matching `mirage-client` process and polls its
//! loopback management API. Invites go to stdin via `connect -`. File profiles
//! use `--config`. The desktop stops the child on exit.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use slint::ComponentHandle;

mod activity;
#[cfg(test)]
mod lifecycle;
mod management;
mod preflight;
#[cfg(test)]
mod previews;
#[cfg(test)]
mod profile_rehearsal;
mod profiles;
mod support;
mod telemetry;
use management::{http_get, parse_status, Fault, InstanceId, Monitor, Status, INSTANCE_ENV};
use profiles::{load_profiles, profiles_path, update_profiles, Profile};

slint::include_modules!();

const MGMT_ADDR: &str = "127.0.0.1:19443";
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Refresh the bridge list, Activity and discovery every third poll.
const FULL_SNAPSHOT_TICKS: u32 = 3;
const CHECK_TIMEOUT: Duration = Duration::from_secs(12);
const CHECK_TIMED_OUT: &str =
    "The file check did not finish. Try a local copy of the configuration.";
#[derive(Clone, PartialEq)]
enum DaemonState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Error(String),
}

/// The launch settings belong to the running child, independently of any
/// changes in the new-connection form.
struct RunningClient {
    child: std::process::Child,
    instance: InstanceId,
    profile: Profile,
}

/// State shared by the UI callbacks and the background poller.
struct Shared {
    generation: AtomicU64,
    #[cfg(test)]
    stopped_child: lifecycle::Reaped,
    // Validation has its own lifetime. Cancelling a switch must leave the
    // running daemon, telemetry generation and current profile alone.
    file_check: Mutex<Option<Arc<FileCheck>>>,
    child: Mutex<Option<RunningClient>>,
    support: Mutex<support::Snapshots>,
    activity: Arc<activity::Activity>,
    state: Mutex<DaemonState>,
    /// Whether to launch the daemon with `--paranoid` (the GUI's Paranoid
    /// switch). The daemon echoes its actual posture back in /api/status.
    paranoid: Mutex<bool>,
    /// Last time a re-discover was fired, to debounce rapid clicks (the button
    /// gate has poll-lag, so this prevents a POST flurry in that window).
    last_rediscover: Mutex<Option<std::time::Instant>>,
}

impl Shared {
    fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            #[cfg(test)]
            stopped_child: lifecycle::Reaped::default(),
            file_check: Mutex::new(None),
            child: Mutex::new(None),
            support: Mutex::new(support::Snapshots::default()),
            activity: Arc::default(),
            state: Mutex::new(DaemonState::Stopped),
            paranoid: Mutex::new(false),
            last_rediscover: Mutex::new(None),
        }
    }

    fn set_state(&self, s: DaemonState) {
        *self.state.lock().expect("state lock") = s;
    }

    fn is_current(&self, generation: u64) -> bool {
        self.generation.load(Ordering::Acquire) == generation
    }

    // Probe the owned process before and after a potentially slow poll. If
    // the process exited, retire its generation before exposing any response.
    fn poll_child(&self, generation: u64) -> Option<(u64, Option<InstanceId>)> {
        let mut running = self.child.lock().expect("child lock");
        if !self.is_current(generation) {
            return None;
        }
        let Some(client) = running.as_mut() else {
            return Some((generation, None));
        };
        match client.child.try_wait() {
            Ok(None) => Some((generation, Some(client.instance))),
            Ok(Some(_)) => {
                *running = None;
                // Preserve final diagnostics until an explicit stop or another launch.
                let mut state = self.state.lock().expect("state lock");
                if !self.is_current(generation) || *state == DaemonState::Stopping {
                    return None;
                }
                *state = DaemonState::Error(
                    "The client stopped. Check the settings and review Activity for details."
                        .into(),
                );
                let next = self
                    .generation
                    .fetch_add(1, Ordering::Release)
                    .wrapping_add(1);
                drop(state);
                *self.support.lock().expect("support lock") = Default::default();
                Some((next, None))
            }
            // A transient wait error does not establish that a process exited.
            // Leave ownership intact, but do not publish a successful sample.
            Err(_) => Some((generation, None)),
        }
    }

    fn begin_stop(&self) {
        self.cancel_check();
        self.activity.retire();
        self.set_state(DaemonState::Stopping);
        self.generation.fetch_add(1, Ordering::Release);
        *self.support.lock().expect("support lock") = Default::default();
    }

    // Check the generation under the state lock before promoting a process.
    // The UI checks it again after fetching bridges and posting the callback.
    fn after_status(&self, generation: u64, valid: bool) -> Option<DaemonState> {
        let mut state = self.state.lock().expect("state lock");
        if !self.is_current(generation) || *state == DaemonState::Stopping {
            return None;
        }
        if valid && *state == DaemonState::Starting {
            *state = DaemonState::Running;
        }
        Some(state.clone())
    }

    // A completed check may already have queued its UI callback when the
    // user cancels and retries. Only one callback can claim this exact job.
    fn finish_check(&self, job: &Arc<FileCheck>) -> bool {
        let mut pending = self.file_check.lock().expect("check lock");
        pending
            .take_if(|current| Arc::ptr_eq(current, job))
            .is_some()
    }

    fn cancel_check(&self) -> bool {
        let current = self.file_check.lock().expect("check lock").take();
        if let Some(job) = current {
            job.cancel();
            return true;
        }
        false
    }

    fn paranoid(&self) -> bool {
        *self.paranoid.lock().expect("paranoid lock")
    }

    fn active_profile(&self) -> String {
        self.child
            .lock()
            .expect("child lock")
            .as_ref()
            .map(|client| client.profile.name.clone())
            .unwrap_or_default()
    }
}

/// One row rendered by /api/bridges, deserialized straight from the daemon JSON.
#[derive(Clone, Default, serde::Deserialize)]
struct BridgeStat {
    #[allow(dead_code)]
    idx: usize,
    addr: String,
    transport: String,
    #[serde(default)]
    latency_ms: Option<u64>,
    healthy: bool,
    #[serde(default)]
    #[allow(dead_code)]
    bridge_pk_fp: String,
    #[serde(default)]
    fresh_tokens_remaining: usize,
    #[serde(default)]
    port_hop_active: bool,
    #[serde(default)]
    current_derived_port: Option<u16>,
    #[serde(default)]
    mux_carriers: usize,
    #[serde(default)]
    mux_streams: u32,
}

/// The daemon requires the control header for state changes.
fn http_post_control(addr: &str, path: &str) {
    use std::io::Write;
    use std::net::TcpStream;

    let Ok(addr) = addr.parse() else { return };
    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let req = format!(
            "POST {path} HTTP/1.0\r\nHost: {addr}\r\nX-Mirage-Control: 1\r\nContent-Length: 0\r\n\r\n"
        );
        let _ = stream.write_all(req.as_bytes());
    }
}

// Binary / launch helpers

fn find_client_binary() -> Option<PathBuf> {
    #[cfg(unix)]
    let installed = [Path::new("/usr/local/bin"), Path::new("/usr/bin")];
    #[cfg(not(unix))]
    let installed = [];
    locate_client(std::env::current_exe().ok().as_deref(), &installed)
}

// The child receives a private invite. Resolve it beside the GUI (including
// Cargo's debug and release output directories) or in a fixed installation
// directory. Never search the launch directory or PATH.
fn locate_client(gui: Option<&Path>, installed: &[&Path]) -> Option<PathBuf> {
    let name = format!("mirage-client{}", std::env::consts::EXE_SUFFIX);
    gui.and_then(Path::parent)
        .into_iter()
        .chain(installed.iter().copied())
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&name))
        .find(|file| file.is_file())
}

/// Keep the single-line invite separate from the process arguments. Only
/// explicitly saved profiles persist it. File mode has no stdin payload.
fn client_command(
    binary: &Path,
    profile: &Profile,
    paranoid: bool,
) -> (std::process::Command, Option<String>) {
    use std::process::{Command, Stdio};

    let mut command = Command::new(binary);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW keeps the CLI from popping up during a file check.
        command.creation_flags(0x08000000);
    }
    let input = if profile.config_path.is_empty() {
        command
            .args(["connect", "-", "--reality-sni", &profile.reality_sni])
            .stdin(Stdio::piped());
        Some(format!("{}\n", profile.invite))
    } else {
        command
            .arg("--config")
            .arg(&profile.config_path)
            .stdin(Stdio::null());
        None
    };
    command
        .args(["--management-bind", MGMT_ADDR])
        .env_remove("MIRAGE_INVITE")
        .env_remove(INSTANCE_ENV)
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if paranoid {
        command.arg("--paranoid");
    }
    (command, input)
}

#[derive(Default)]
struct FileCheck {
    cancelled: std::sync::atomic::AtomicBool,
    child: Mutex<Option<std::process::Child>>,
    #[cfg(test)]
    finished_child: lifecycle::Reaped,
}

impl FileCheck {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        // Wake the worker's child even when the OS is slow to read a file.
        // The worker reaps it, so the UI never blocks waiting for an exit.
        if let Some(child) = self.child.lock().expect("check child lock").as_mut() {
            let _ = child.kill();
        }
    }

    fn wait(&self, child: std::process::Child, deadline: Instant) -> Result<(), &'static str> {
        *self.child.lock().expect("check child lock") = Some(child);
        while !self.cancelled.load(Ordering::Acquire) && Instant::now() < deadline {
            let mut slot = self.child.lock().expect("check child lock");
            match slot.as_mut().expect("worker owns the child").try_wait() {
                Ok(Some(status)) => {
                    #[cfg(test)]
                    self.finished_child
                        .record(slot.as_ref().expect("worker owns the child").id(), status);
                    let stdout = slot.take().and_then(|child| child.stdout);
                    drop(slot);
                    return preflight::interpret(
                        status.code(),
                        stdout.ok_or(preflight::INCOMPATIBLE)?,
                    );
                }
                Ok(None) => {}
                Err(_) => break,
            }
            drop(slot);
            std::thread::sleep(Duration::from_millis(30));
        }
        let mut child = self
            .child
            .lock()
            .expect("check child lock")
            .take()
            .expect("worker owns the child");
        let _ = child.kill();
        let _status = child.wait();
        #[cfg(test)]
        if let Ok(status) = _status {
            self.finished_child.record(child.id(), status);
        }
        Err(CHECK_TIMED_OUT)
    }
}

// A file is checked by the matching daemon without contacting the network.
// Show a fixed message because stderr may contain private data.
fn check_file(
    job: &FileCheck,
    binary: &Path,
    profile: &Profile,
    paranoid: bool,
    deadline: Instant,
) -> Result<(), &'static str> {
    use std::process::Stdio;
    if !Path::new(&profile.config_path).is_file() {
        return Err("File not found. Browse to the client configuration and try again.");
    }
    if job.cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
        return Err(CHECK_TIMED_OUT);
    }
    let (mut command, _) = client_command(binary, profile, paranoid);
    let child = command
        .args(["--check-config", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Could not open mirage-client. Check the desktop installation.")?;
    job.wait(child, deadline)
}

fn begin_connection(
    ui: &AppWindow,
    shared: &Arc<Shared>,
    profile: Profile,
    check_only: bool,
    paranoid: bool,
) {
    if ui.get_checking() || ui.get_daemon_state() == "stopping" {
        return;
    }
    ui.set_scroll_offset(0.0);
    ui.set_profile_error("".into());
    ui.set_notice("".into());
    let Some(binary) = find_client_binary() else {
        ui.set_profile_error("Install the matching mirage-client alongside this app.".into());
        return;
    };
    if profile.config_path.is_empty() {
        if !check_only {
            start_now(ui, shared, &binary, profile, paranoid);
        }
        return;
    }
    ui.set_checking(true);
    let job = Arc::new(FileCheck::default());
    *shared.file_check.lock().expect("check lock") = Some(Arc::clone(&job));
    // The timeout covers metadata lookup and process creation as well as
    // validation. A slow filesystem cannot leave every tab disabled.
    let deadline = Instant::now() + CHECK_TIMEOUT;
    {
        let job = Arc::downgrade(&job);
        let ui = ui.as_weak();
        let shared = Arc::clone(shared);
        slint::Timer::single_shot(CHECK_TIMEOUT, move || {
            if let (Some(ui), Some(job)) = (ui.upgrade(), job.upgrade()) {
                if shared.finish_check(&job) {
                    job.cancel();
                    ui.set_checking(false);
                    ui.set_profile_error(CHECK_TIMED_OUT.into());
                }
            }
        });
    }
    let ui = ui.as_weak();
    let shared = Arc::clone(shared);
    std::thread::spawn(move || {
        let result = check_file(&job, &binary, &profile, paranoid, deadline);
        let _ = ui.upgrade_in_event_loop(move |ui| {
            if !shared.finish_check(&job) {
                return;
            }
            ui.set_checking(false);
            if Instant::now() >= deadline {
                ui.set_profile_error(CHECK_TIMED_OUT.into());
                return;
            }
            match result {
                Err(message) => ui.set_profile_error(message.into()),
                Ok(()) if check_only => ui.set_notice(
                    "File passed the offline check. Bridge reachability is checked when you connect.".into()
                ),
                Ok(()) => start_now(&ui, &shared, &binary, profile, paranoid),
            }
        });
    });
}

fn start_now(
    ui: &AppWindow,
    shared: &Arc<Shared>,
    binary: &Path,
    profile: Profile,
    paranoid: bool,
) {
    // Pick a new label before touching a working client or the current UI.
    let Ok(instance) = InstanceId::generate() else {
        ui.set_profile_error("Could not prepare a new client launch. Please try again.".into());
        return;
    };
    ui.set_show_connect(false);
    ui.set_page(0);
    ui.set_scroll_offset(0.0);
    reset_status(ui);
    ui.set_notice("".into());
    ui.set_profile_error("".into());
    launch_client(shared, binary, profile, paranoid, instance);
    let state = shared.state.lock().expect("state lock").clone();
    apply_fast(ui, &state, &shared.active_profile(), true);
}

fn restart_client(ui: &AppWindow, shared: &Arc<Shared>, paranoid: bool) {
    let profile = shared
        .child
        .lock()
        .expect("child lock")
        .as_ref()
        .map(|client| client.profile.clone());
    if let Some(profile) = profile {
        begin_connection(ui, shared, profile, false, paranoid);
    }
}

fn launch_client(
    shared: &Arc<Shared>,
    binary: &Path,
    profile: Profile,
    paranoid: bool,
    instance: InstanceId,
) {
    // Release the old SOCKS/management ports before relaunching.
    stop_client(shared);

    let (mut command, input) = client_command(binary, &profile, paranoid);
    command.env(INSTANCE_ENV, instance.to_string());

    // Linux: SIGKILL this child if the GUI dies (covers hard-kills that skip Drop).
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: runs in the forked child between fork and exec.
        // prctl(PR_SET_PDEATHSIG) is async-signal-safe and allocates nothing.
        // The one audited `unsafe` in this crate; denied everywhere else.
        #[allow(unsafe_code)]
        unsafe {
            command.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
    }

    match command.spawn() {
        Ok(mut child) => {
            // Drain both output pipes before writing an invite that may be
            // larger than the OS pipe buffer. Taking stdin closes it after
            // the one write, including on failure.
            shared
                .activity
                .attach(instance, child.stdout.take(), child.stderr.take());
            if let Some(line) = input {
                use std::io::Write;
                let sent = child
                    .stdin
                    .take()
                    .is_some_and(|mut pipe| pipe.write_all(line.as_bytes()).is_ok());
                if !sent {
                    shared.activity.retire();
                    let _ = child.kill();
                    let _ = child.wait();
                    shared.set_state(DaemonState::Error(
                        "Could not send the invite. Check that mirage-client and the GUI are from the same release.".into(),
                    ));
                    return;
                }
            }
            *shared.paranoid.lock().expect("paranoid lock") = paranoid;
            let mut running = shared.child.lock().expect("child lock");
            *running = Some(RunningClient {
                child,
                profile,
                instance,
            });
            shared.set_state(DaemonState::Starting);
            shared.generation.fetch_add(1, Ordering::Release);
        }
        Err(e) => shared.set_state(DaemonState::Error(format!(
            "failed to launch mirage-client: {e}"
        ))),
    }
}

/// Open the file browser at home, falling back to the working directory.
fn start_dir() -> std::path::PathBuf {
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME");
    home.map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| std::path::PathBuf::from("/"))
}

/// List `dir`'s sub-directories and `.json` files (dot-files hidden), directories
/// first then alphabetical, with a leading `..` entry. Returns the resolved path
/// string and the entries `(name, is_dir)`.
fn list_dir(dir: &std::path::Path) -> (String, Vec<(String, bool)>, bool) {
    let mut items: Vec<(String, bool)> = Vec::new();
    let listing = std::fs::read_dir(dir);
    let failed = listing.is_err();
    if let Ok(rd) = listing {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir || name.to_ascii_lowercase().ends_with(".json") {
                items.push((name, is_dir));
            }
        }
    }
    items.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()))
    });
    let mut entries = vec![("..".to_string(), true)];
    entries.extend(items);
    (dir.display().to_string(), entries, failed)
}

/// Build the Slint model for the browser list.
fn entries_model(entries: Vec<(String, bool)>) -> slint::ModelRc<BrowserEntry> {
    let rows: Vec<BrowserEntry> = entries
        .into_iter()
        .map(|(name, is_dir)| BrowserEntry {
            name: name.into(),
            is_dir,
        })
        .collect();
    slint::ModelRc::new(slint::VecModel::from(rows))
}

/// Populate the browser UI for `dir` and show it.
fn open_browser_at(ui: &AppWindow, dir: &std::path::Path) {
    let (path, entries, failed) = list_dir(dir);
    ui.set_browser_error(failed);
    ui.set_browser_index(0);
    ui.set_browser_offset(0.0);
    ui.set_browser_path(path.into());
    ui.set_browser_entries(entries_model(entries));
    ui.set_show_browser(true);
}

fn stop_client(shared: &Arc<Shared>) -> u64 {
    shared.cancel_check();
    let mut running = shared.child.lock().expect("child lock");
    shared.activity.retire();
    if let Some(mut client) = running.take() {
        let _ = client.child.kill();
        let _status = client.child.wait();
        #[cfg(test)]
        if let Ok(status) = _status {
            shared.stopped_child.record(client.child.id(), status);
        }
    }
    shared.set_state(DaemonState::Stopped);
    *shared.support.lock().expect("support lock") = Default::default();
    shared
        .generation
        .fetch_add(1, Ordering::Release)
        .wrapping_add(1)
}

// Saved connection profiles

fn form_profile(ui: &AppWindow, name: &str) -> Option<Profile> {
    // Switching tabs preserves both drafts. Only the visible source is used.
    let result = if ui.get_file_mode() {
        Profile::from_fields(name, "", "", ui.get_config_path().as_str())
    } else {
        Profile::from_fields(
            name,
            ui.get_invite().as_str(),
            ui.get_reality_sni().as_str(),
            "",
        )
    };
    match result {
        Ok(profile) => Some(profile),
        Err(message) => {
            ui.set_scroll_offset(0.0);
            ui.set_profile_error(message.into());
            None
        }
    }
}

// A switch is a request to launch the selected profile. Only an explicit
// edit should replace the user's two drafts, source choice or unsaved name.
fn choose_saved_profile(ui: &AppWindow, saved: Profile, edit: bool) -> Option<Profile> {
    ui.set_notice("".into());
    ui.set_profile_error("".into());
    if edit {
        ui.set_file_mode(!saved.config_path.is_empty());
        ui.set_save_form(true);
        ui.set_replace_pending(false);
        ui.set_invite(saved.invite.into());
        ui.set_reality_sni(saved.reality_sni.into());
        ui.set_config_path(saved.config_path.into());
        ui.set_profile_name(saved.name.into());
        ui.set_page(0);
        ui.set_scroll_offset(0.0);
        ui.set_show_connect(true);
        return None;
    }
    match saved.select() {
        Ok(profile) => Some(profile),
        Err(message) => {
            ui.set_scroll_offset(0.0);
            ui.set_profile_error(format!("{message} Select Edit to update this profile.").into());
            None
        }
    }
}

// Profile errors are separate from the daemon's regularly refreshed status.
// Keep the last displayed rows on read failure and the form on write failure.
fn refresh_profiles(ui: &AppWindow, active: &str) -> Option<Vec<Profile>> {
    match profiles_path().and_then(|path| load_profiles(&path)) {
        Ok(list) => {
            ui.set_profiles(profiles_model(&list, active));
            Some(list)
        }
        Err(error) => {
            ui.set_profile_error(format!("Cannot read gui-profiles.json. {error}").into());
            None
        }
    }
}

fn edit_profiles(ui: &AppWindow, shared: &Shared, edit: impl FnOnce(&mut Vec<Profile>)) -> bool {
    match profiles_path().and_then(|path| update_profiles(&path, edit)) {
        Ok(list) => {
            // Removing or replacing the active profile does not disconnect it,
            // but the running connection can no longer claim that saved name.
            if let Some(client) = shared.child.lock().expect("child lock").as_mut() {
                let still_saved = list.iter().any(|p| {
                    p.name == client.profile.name && p.select().as_ref() == Ok(&client.profile)
                });
                if !still_saved {
                    client.profile.name.clear();
                }
            }
            let active = shared.active_profile();
            if ui.get_active_profile().as_str() != active {
                *shared.support.lock().expect("support lock") = Default::default();
                clear_preview(ui);
            }
            ui.set_active_profile(active.clone().into());
            ui.set_profiles(profiles_model(&list, &active));
            ui.set_profile_error("".into());
            true
        }
        Err(error) => {
            ui.set_profile_error(format!("Cannot update gui-profiles.json. {error}").into());
            false
        }
    }
}

fn profiles_model(list: &[Profile], active: &str) -> slint::ModelRc<ProfileRow> {
    let rows: Vec<ProfileRow> = list
        .iter()
        .map(|p| ProfileRow {
            name: p.name.clone().into(),
            subtitle: p.subtitle().into(),
            active: !active.is_empty() && p.name == active,
        })
        .collect();
    slint::ModelRc::new(slint::VecModel::from(rows))
}

fn format_uptime(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

fn transport_color(t: &str) -> slint::Color {
    let (r, g, b) = if t.contains("reality") {
        (50, 100, 200)
    } else if t.contains("hysteria") {
        (30, 160, 70)
    } else if t.contains("ss2022") || t.contains("shadow") {
        (120, 80, 190)
    } else if t.contains("doh") || t.contains("dnstt") {
        (20, 150, 180)
    } else if t.contains("ws") || t.contains("websocket") {
        (30, 160, 150)
    } else {
        (90, 100, 115)
    };
    slint::Color::from_rgb_u8(r, g, b)
}

fn latency_color(ms: u64) -> slint::Color {
    let (r, g, b) = if ms < 100 {
        (80, 200, 120)
    } else if ms < 300 {
        (220, 180, 60)
    } else {
        (220, 90, 70)
    };
    slint::Color::from_rgb_u8(r, g, b)
}

// Background poll thread -> UI

fn spawn_poll_thread(ui: slint::Weak<AppWindow>, shared: Arc<Shared>) {
    let mut monitor = Monitor::default();
    let mut tick = 0u32;
    let mut next = Instant::now() + POLL_INTERVAL;
    let mut bridge_read: Option<std::thread::JoinHandle<(u64, Vec<BridgeStat>)>> = None;
    std::thread::spawn(move || loop {
        // Avoid adding the last request's latency to every poll. Never
        // replay skipped ticks in a burst after a timeout or sleep.
        std::thread::sleep(next.saturating_duration_since(Instant::now()));
        shared.activity.collect_finished();
        next = Instant::now() + POLL_INTERVAL;
        tick = tick.wrapping_add(1);
        let generation = shared.generation.load(Ordering::Acquire);
        let Some((current, instance)) = shared.poll_child(generation) else {
            continue;
        };
        let sample = instance.map(|id| {
            let body = http_get(MGMT_ADDR, "/api/status", id)?;
            parse_status(&body)
        });
        let sampled = Instant::now();
        let mut observation = monitor.observe(current, sample, sampled);
        let full = observation.refresh || tick % FULL_SNAPSHOT_TICKS == 0;
        // A large bridge list must not hold up the much smaller rate
        // samples. Only one bounded request may be in flight at a time.
        let bridges = bridge_read
            .take_if(|task| task.is_finished())
            .and_then(|task| task.join().ok())
            .filter(|(generation, _)| *generation == current)
            .map(|(_, rows)| rows);
        if let Some(id) = instance.filter(|_| {
            full && bridge_read.is_none()
                && observation.data.is_some()
                && shared.is_current(current)
        }) {
            bridge_read = std::thread::Builder::new()
                .spawn(move || {
                    let rows = http_get(MGMT_ADDR, "/api/bridges", id)
                        .ok()
                        .and_then(|body| serde_json::from_str::<Vec<BridgeStat>>(&body).ok())
                        .unwrap_or_default();
                    (current, rows)
                })
                .ok();
        }
        // A process can exit while either response is being read. Recheck
        // ownership before promoting Starting or refreshing the support cache.
        let Some((current, confirmed)) = shared.poll_child(current) else {
            continue;
        };
        if confirmed.is_none() || confirmed != instance {
            observation = monitor.observe(current, None, sampled);
        }
        let Some(state) = shared.after_status(current, observation.data.is_some()) else {
            continue;
        };
        {
            let mut cache = shared.support.lock().expect("support lock");
            if !shared.is_current(current) {
                continue;
            }
            cache.record(
                current,
                observation.data.as_ref().map(|(status, _)| status),
                sampled,
            );
        }
        let source = Arc::clone(&shared);
        if ui
            .upgrade_in_event_loop(move |ui| {
                // If a launch or stop happened during the HTTP requests, discard
                // the entire old response, including its profile and byte counters.
                if !source.is_current(current) {
                    return;
                }
                // The result may also have waited for a busy UI thread.
                // Never render a sample from an already exited child.
                let Some((generation, alive)) = source.poll_child(current) else {
                    return;
                };
                if alive.is_none() || alive != confirmed || confirmed != instance {
                    let Some(state) = source.after_status(generation, false) else {
                        return;
                    };
                    let active = source.active_profile();
                    let changed = ui.get_active_profile().as_str() != active;
                    apply_fast(&ui, &state, &active, changed);
                    if !ui.get_bind_addr().is_empty() || ui.get_status_hidden() {
                        reset_status(&ui);
                    }
                    ui.set_status_stale(matches!(
                        state,
                        DaemonState::Starting | DaemonState::Running
                    ));
                    if full {
                        refresh_log(&ui, &source);
                    }
                    return;
                }
                let active = source.active_profile();
                let profiles_changed = ui.get_active_profile().as_str() != active;
                apply_fast(&ui, &state, &active, profiles_changed);
                if observation.fault.is_some() && !ui.get_bind_addr().is_empty() {
                    reset_status(&ui);
                }
                ui.set_status_stale(observation.fault == Some(Fault::Unavailable));
                ui.set_status_incompatible(observation.fault == Some(Fault::Incompatible));
                ui.set_status_unverified(observation.fault == Some(Fault::Unverified));
                if ui.get_show_support()
                    && !ui.get_support_text().is_empty()
                    && reviewed_snapshot(&ui, &source).is_none()
                {
                    expire_preview(&ui);
                }
                if let Some((v, [up, down])) = observation.data {
                    ui.set_egress_verified(v.egress_verified);
                    display_listener(&ui, &v.local_bind);
                    ui.set_uptime(format_uptime(v.uptime_secs).into());
                    if full {
                        apply_snapshot(&ui, v);
                    }
                    if let Some(rows) = bridges {
                        apply_bridges(&ui, rows);
                    }
                    display_rates(&ui, [up, down]);
                } else {
                    // Do not show the last good rate as current during retries.
                    ui.set_rate_window("Waiting for status".into());
                    ui.set_throughput_up("—".into());
                    ui.set_throughput_down("—".into());
                    ui.set_bits_up("—".into());
                    ui.set_bits_down("—".into());
                }
                if full {
                    refresh_log(&ui, &source);
                }
            })
            .is_err()
        {
            break;
        }
    });
}

// Keep forms, the profile and Activity intact when the process changes or
// status becomes unreadable. No previous samples belong to a new daemon.
fn display_rates(ui: &AppWindow, [up, down]: [telemetry::Transfer; 2]) {
    let label = up
        .interval
        .map(|d| format!("Average over {:.3} s", d.as_secs_f64()))
        .unwrap_or_default();
    ui.set_rate_window(label.into());
    ui.set_throughput_up(up.rate.into());
    ui.set_throughput_down(down.rate.into());
    ui.set_bits_up(up.bits.into());
    ui.set_bits_down(down.bits.into());
    ui.set_total_up(up.total.into());
    ui.set_total_down(down.total.into());
    ui.set_history_up(slint::ModelRc::new(slint::VecModel::from(up.history)));
    ui.set_history_down(slint::ModelRc::new(slint::VecModel::from(down.history)));
}

// A listener is not always a usable destination. Keep wildcards, port zero
// and malformed management values out of the copy action.
fn display_listener(ui: &AppWindow, bind: &str) {
    use mirage_common::cli::{listener_scope, valid_bind, valid_destination};
    let scope = if valid_bind(bind) {
        listener_scope(bind)
    } else {
        "invalid"
    };
    let dest = if valid_destination(bind) { bind } else { "" };
    let note = match scope {
        "wildcard" => {
            "Listening on all interfaces. Use a loopback address for access from this device only."
        }
        _ if dest.is_empty() => {
            "No usable proxy address yet. Check the listener and port in your configuration."
        }
        "specific address" => "This address is outside loopback. Check who can reach this proxy.",
        "hostname" => "The listener uses a hostname. Check which interface it resolves to.",
        _ => "",
    };
    if ui.get_bind_addr().as_str() != dest {
        ui.set_copied(false);
        ui.set_bind_addr(dest.into());
    }
    ui.set_listener_note(note.into());
}

fn reset_status(ui: &AppWindow) {
    clear_preview(ui);
    ui.set_status_stale(false);
    ui.set_status_incompatible(false);
    ui.set_status_unverified(false);
    ui.set_egress_verified(false);
    ui.set_copied(false);
    ui.set_bind_addr("".into());
    ui.set_listener_note("".into());
    ui.set_version("".into());
    ui.set_uptime("".into());
    ui.set_via_carrier("".into());
    ui.set_via_bridge("".into());
    ui.set_sessions("".into());
    ui.set_session_streams("".into());
    ui.set_mux("".into());
    ui.set_paranoid(false);
    ui.set_discovery_active(false);
    ui.set_discovered_count(0);
    ui.set_bridges(Default::default());
    ui.set_channels(Default::default());
    ui.set_throughput_up("".into());
    ui.set_rate_window("".into());
    ui.set_throughput_down("".into());
    ui.set_bits_up("".into());
    ui.set_bits_down("".into());
    ui.set_total_up("".into());
    ui.set_total_down("".into());
    ui.set_history_up(Default::default());
    ui.set_history_down(Default::default());
}

fn refresh_log(ui: &AppWindow, shared: &Shared) {
    if ui.get_page() != 2 || ui.get_log_paused() || ui.get_show_support() {
        return;
    }
    let text = shared.activity.text(ui.get_filter_log());
    if ui.get_log_text().as_str() != text {
        ui.set_log_text(text.into());
    }
}

fn clear_preview(ui: &AppWindow) {
    ui.set_support_text("".into());
    ui.set_support_feedback("".into());
}

fn expire_preview(ui: &AppWindow) {
    ui.set_support_text("".into());
    ui.set_support_feedback(
        "Status changed or the preview expired. Refresh to review a new snapshot.".into(),
    );
}

// Keep the cache locked from the UI-state comparison through preview or copy.
// A poll may have advanced the handshake state while awaiting the UI callback.
fn support_generation<'a>(
    ui: &AppWindow,
    shared: &'a Shared,
) -> Option<(u64, std::sync::MutexGuard<'a, support::Snapshots>)> {
    if ui.get_page() != 2
        || !ui.get_show_support()
        || ui.get_daemon_state() != "running"
        || ui.get_status_hidden()
        || *shared.state.lock().expect("state lock") != DaemonState::Running
    {
        return None;
    }
    let generation = shared.generation.load(Ordering::Acquire);
    let cache = shared.support.lock().expect("support lock");
    if !cache.matches_display(generation, ui.get_egress_verified()) {
        return None;
    }
    Some((generation, cache))
}

fn preview_snapshot(ui: &AppWindow, shared: &Shared) {
    clear_preview(ui);
    let text = support_generation(ui, shared).and_then(|(generation, mut cache)| {
        let text = cache.preview(generation, Instant::now())?;
        shared.is_current(generation).then_some(text)
    });
    if let Some(text) = text {
        ui.set_support_text(text.into());
    } else {
        ui.set_support_feedback(
            "No current status. Refresh after the local client replies.".into(),
        );
    }
}

fn reviewed_snapshot(ui: &AppWindow, shared: &Shared) -> Option<String> {
    let (generation, cache) = support_generation(ui, shared)?;
    let visible = ui.get_support_text();
    let text = cache
        .reviewed(generation, Instant::now(), visible.as_str())?
        .to_owned();
    shared.is_current(generation).then_some(text)
}

fn copy_snapshot(ui: &AppWindow, shared: &Shared, copy: impl FnOnce(String) -> bool) {
    let Some(text) = reviewed_snapshot(ui, shared) else {
        expire_preview(ui);
        return;
    };
    let message = if copy(text) {
        "Snapshot copied. Nothing was uploaded."
    } else {
        "Clipboard unavailable. Select the preview text and copy it manually."
    };
    ui.set_support_feedback(message.into());
}

// Retain one clipboard owner for both actions on selection-based desktops.
fn copy_text(clipboard: &std::cell::RefCell<Option<arboard::Clipboard>>, text: String) -> bool {
    let mut holder = clipboard.borrow_mut();
    if holder.is_none() {
        *holder = arboard::Clipboard::new().ok();
    }
    if holder.as_mut().is_some_and(|cb| cb.set_text(text).is_ok()) {
        return true;
    }
    *holder = None;
    false
}

/// Prettify a wire transport name for display ("reality" -> "Reality").
fn prettify_carrier(t: &str) -> String {
    match t.to_ascii_lowercase().as_str() {
        "reality" => "Reality".into(),
        "hysteria2" => "Hysteria2".into(),
        "ss2022" | "shadowsocks" => "Shadowsocks".into(),
        "meek" => "meek".into(),
        "websocket" | "ws" => "WebSocket".into(),
        "vless" => "VLESS".into(),
        "doh" => "DoH".into(),
        "dnstt" | "dns" => "dnstt".into(),
        "webrtc" => "WebRTC".into(),
        "h3" | "masque" => "MASQUE".into(),
        "obfs" => "obfs".into(),
        "raw" => "Raw".into(),
        other if !other.is_empty() => {
            let mut c = other.chars();
            c.next()
                .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                .unwrap_or_default()
        }
        _ => "-".into(),
    }
}

/// Prettify a discovery channel name ("dht" -> "DHT").
fn prettify_channel(c: &str) -> String {
    match c.to_ascii_lowercase().as_str() {
        "dht" => "DHT".into(),
        "nostr" => "Nostr".into(),
        "dns" => "DNS TXT".into(),
        other => other.to_uppercase(),
    }
}

/// The fast-changing bits pushed every (500ms) tick: connection state, error
/// text, and the active-profile highlight. Cheap - no bridge/log/discovery work.
fn apply_fast(ui: &AppWindow, state: &DaemonState, active_profile: &str, profiles_changed: bool) {
    let (state_str, err) = match state {
        DaemonState::Stopped => ("stopped", String::new()),
        DaemonState::Starting => ("starting", String::new()),
        DaemonState::Running => ("running", String::new()),
        DaemonState::Stopping => ("stopping", String::new()),
        DaemonState::Error(e) => ("error", e.clone()),
    };
    ui.set_daemon_state(state_str.into());
    ui.set_error_text(err.into());
    ui.set_active_profile(active_profile.into());
    // Only rebuild the picker when the active profile changed (see poll thread):
    // per-tick rebuilds re-read disk and reset row hover. Add/remove still refresh
    // immediately from their callbacks.
    if profiles_changed {
        refresh_profiles(ui, active_profile);
    }
}

fn apply_snapshot(ui: &AppWindow, v: Status) {
    ui.set_version(v.version.into());
    let active = v.active_sessions;
    let total = v.total_sessions;
    ui.set_sessions(format!("{active} / {total}").into());
    let carriers = v.mux_carriers;
    let streams = v.mux_streams;
    ui.set_mux(format!("{carriers} x {streams}").into());
    ui.set_session_streams(streams.to_string().into());

    // Discovery status + strong-posture flag.
    ui.set_paranoid(v.paranoid);
    ui.set_discovery_active(v.discovery_active);
    ui.set_discovered_count(v.discovered_count.try_into().unwrap_or(i32::MAX));
    let chans: Vec<ChannelRow> = v
        .discovery_channels
        .iter()
        .map(|c| ChannelRow {
            name: prettify_channel(c).into(),
            // The daemon reports configured channels, not individual liveness.
            healthy: true,
        })
        .collect();
    ui.set_channels(slint::ModelRc::new(slint::VecModel::from(chans)));
}

fn apply_bridges(ui: &AppWindow, bridges: Vec<BridgeStat>) {
    // Derive the "via <carrier> - bridge <fp>" line from the primary bridge:
    // prefer one actively carrying traffic, else the first healthy, else first.
    if let Some(primary) = bridges
        .iter()
        .find(|b| b.healthy && b.mux_carriers > 0)
        .or_else(|| bridges.iter().find(|b| b.healthy))
        .or_else(|| bridges.first())
    {
        ui.set_via_carrier(prettify_carrier(&primary.transport).into());
        ui.set_via_bridge(primary.bridge_pk_fp.clone().into());
    } else {
        ui.set_via_carrier("".into());
        ui.set_via_bridge("".into());
    }

    let rows: Vec<BridgeRow> = bridges
        .iter()
        .map(|b| {
            let lat = b
                .latency_ms
                .map(|m| format!("{m}ms"))
                .unwrap_or_else(|| "-".into());
            let lat_col = latency_color(b.latency_ms.unwrap_or(9999));
            let port = if b.port_hop_active {
                b.current_derived_port
                    .map(|p| p.to_string())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let mux = if b.mux_carriers > 0 {
                format!("{}x{}", b.mux_carriers, b.mux_streams)
            } else {
                String::new()
            };
            BridgeRow {
                addr: b.addr.clone().into(),
                transport: b.transport.clone().into(),
                transport_color: transport_color(&b.transport),
                latency: lat.into(),
                latency_color: lat_col,
                tokens: b.fresh_tokens_remaining.to_string().into(),
                mux: mux.into(),
                healthy: b.healthy,
                port: port.into(),
                // Stable identity colour derived from the bridge's pubkey fp (or
                // address) - same bridge always gets the same swatch.
                id_color: identity_color(if b.bridge_pk_fp.is_empty() {
                    &b.addr
                } else {
                    &b.bridge_pk_fp
                }),
            }
        })
        .collect();
    ui.set_bridges(slint::ModelRc::new(slint::VecModel::from(rows)));
}

/// Deterministic, readable colour from an arbitrary id string (bridge pubkey/
/// address). Uses a stable FNV-1a hash -> HSV with fixed saturation/value so every
/// swatch is distinct but legible on the dark panel.
fn identity_color(id: &str) -> slint::Color {
    let mut h: u64 = 0xcbf29ce484222325;
    for byte in id.bytes() {
        h ^= u64::from(byte);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    // Constrain the hue to the brand arc (teal -> azure -> violet, ~160-280 deg)
    // so per-bridge swatches stay distinct yet cohesive with the palette instead
    // of landing on a jarring green/yellow/red.
    let hue = 160.0 + (h % 120) as f64;
    // HSV(hue, 0.55, 0.85) -> RGB.
    let (s, v) = (0.55_f64, 0.85_f64);
    let c = v * s;
    let x = c * (1.0 - ((hue / 60.0) % 2.0 - 1.0).abs());
    let m = v - c;
    let (r, g, b) = match (hue / 60.0) as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    slint::Color::from_rgb_u8(
        ((r + m) * 255.0) as u8,
        ((g + m) * 255.0) as u8,
        ((b + m) * 255.0) as u8,
    )
}

fn install_clipboard_actions(ui: &AppWindow, shared: &Arc<Shared>) {
    let clipboard = std::cell::RefCell::new(None);
    bind_copy_actions(ui, shared, move |text| copy_text(&clipboard, text));
}

fn bind_copy_actions(
    ui: &AppWindow,
    shared: &Arc<Shared>,
    write: impl Fn(String) -> bool + 'static,
) {
    let write = std::rc::Rc::new(write);
    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(shared);
        ui.on_preview_support(move || {
            if let Some(ui) = ui_weak.upgrade() {
                preview_snapshot(&ui, &shared);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(shared);
        let write = std::rc::Rc::clone(&write);
        ui.on_copy_support(move || {
            if let Some(ui) = ui_weak.upgrade() {
                copy_snapshot(&ui, &shared, &*write);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_copy_bind(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let addr = ui.get_bind_addr().to_string();
                // Copy the full socks5h:// URL shown in the UI: pasteable straight
                // into `curl -x` or an app's proxy field, with remote DNS (the h).
                let url = format!("socks5h://{addr}");
                if !mirage_common::cli::valid_destination(&addr)
                    || ui.get_daemon_state() != "running"
                    || ui.get_status_hidden()
                {
                    ui.set_copied(false);
                    ui.set_profile_error("Wait for a current proxy address before copying.".into());
                    return;
                }
                if write(url) {
                    ui.set_profile_error("".into());
                    ui.set_copied(true);
                    let w = ui.as_weak();
                    // Clear the "copied!" flash after a moment.
                    slint::Timer::single_shot(Duration::from_millis(1500), move || {
                        if let Some(ui) = w.upgrade() {
                            ui.set_copied(false);
                        }
                    });
                } else {
                    ui.set_profile_error(
                        "Could not access the clipboard. Enter the proxy address manually.".into(),
                    );
                }
            }
        });
    }
}

fn install_profile_actions(ui: &AppWindow, shared: &Arc<Shared>) {
    refresh_profiles(ui, "");
    // Save the current form as a named profile (replacing any of the same name).
    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(shared);
        ui.on_save_profile(move |overwrite| {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_scroll_offset(0.0);
                let name = ui.get_profile_name().to_string().trim().to_string();
                if name.is_empty() {
                    ui.set_profile_error("Enter a name to save this profile.".into());
                    return;
                }
                let Some(mut profile) = form_profile(&ui, &name) else {
                    return;
                };
                if let Err(message) = profile.resolve_file_for_save() {
                    ui.set_profile_error(message.into());
                    return;
                }
                let Some(list) = refresh_profiles(&ui, &shared.active_profile()) else {
                    return;
                };
                if !overwrite && list.iter().any(|p| p.name == name) {
                    ui.set_replace_pending(true);
                    return;
                }
                if edit_profiles(&ui, &shared, |list| {
                    list.retain(|p| p.name != name);
                    list.push(profile);
                    list.sort_by_key(|p| p.name.to_lowercase());
                }) {
                    ui.set_profile_name("".into());
                    ui.set_replace_pending(false);
                    ui.set_save_form(false);
                    ui.set_notice("Profile saved. Open Profiles to use it again.".into());
                }
            }
        });
    }
    // Connect directly from a saved profile without editing the form.
    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(shared);
        ui.on_load_profile(move |name, edit| {
            if let Some(ui) = ui_weak.upgrade() {
                let Some(list) = refresh_profiles(&ui, &shared.active_profile()) else {
                    return;
                };
                let Some(saved) = list.into_iter().find(|p| p.name == name.as_str()) else {
                    ui.set_profile_error("This profile is no longer saved.".into());
                    return;
                };
                if let Some(profile) = choose_saved_profile(&ui, saved, edit) {
                    begin_connection(&ui, &shared, profile, false, shared.paranoid());
                }
            }
        });
    }
    // Forget a saved profile.
    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(shared);
        ui.on_delete_profile(move |name| {
            if let Some(ui) = ui_weak.upgrade() {
                if edit_profiles(&ui, &shared, |list| {
                    list.retain(|p| p.name != name.as_str());
                }) {
                    ui.set_notice("Profile removed from this device.".into());
                }
            }
        });
    }
}

// main

fn main() -> Result<(), slint::PlatformError> {
    prefer_xwayland();

    // Answer --version / --help WITHOUT opening a window (so the binary is usable
    // and smoke-testable on a headless machine, and behaves like the CLIs).
    if let Some(flag) = std::env::args().nth(1) {
        match flag.as_str() {
            "--version" | "-V" => {
                println!("mirage-client-gui {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "mirage-client-gui {}\n\n\
                     A desktop UI that supervises the mirage-client daemon.\n\
                     Run with no arguments to open the window, or pass a client.json to open\n\
                     already connecting to it. Use mirage-client from the same release\n\
                     alongside this GUI, as in the desktop bundles.\n\n\
                     Usage: mirage-client-gui [client.json]\n\n\
                     Options:\n  \
                       --version, -V   Print version and exit.\n  \
                       --help, -h      Print this help and exit.",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            }
            _ => {}
        }
    }

    // An optional config-path argument opens the GUI already connecting to it.
    let autostart_config = std::env::args().nth(1).filter(|a| !a.starts_with('-'));

    let ui = AppWindow::new()?;
    let shared = Arc::new(Shared::new());

    install_profile_actions(&ui, &shared);

    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(&shared);
        ui.on_start(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if let Some(profile) = form_profile(&ui, "") {
                    begin_connection(&ui, &shared, profile, false, shared.paranoid());
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(&shared);
        ui.on_check_file(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if let Some(profile) = form_profile(&ui, "") {
                    begin_connection(&ui, &shared, profile, true, shared.paranoid());
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(&shared);
        ui.on_cancel_check(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if shared.cancel_check() {
                    ui.set_checking(false);
                    ui.set_notice("File check cancelled.".into());
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(&shared);
        ui.on_stop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                if ui.get_daemon_state() == "stopping" {
                    return;
                }
                // Invalidate pending results before yielding to the event loop.
                // Reaping can block, particularly during a slow process exit.
                shared.begin_stop();
                ui.set_checking(false);
                reset_status(&ui);
                ui.set_show_connect(false);
                ui.set_notice("".into());
                ui.set_profile_error("".into());
                apply_fast(&ui, &DaemonState::Stopping, &ui.get_active_profile(), false);
                let shared = Arc::clone(&shared);
                let ui = ui.as_weak();
                std::thread::spawn(move || {
                    let generation = stop_client(&shared);
                    let _ = ui.upgrade_in_event_loop(move |ui| {
                        if shared.is_current(generation) {
                            apply_fast(&ui, &DaemonState::Stopped, "", true);
                        }
                    });
                });
            }
        });
    }
    // Reconnect = restart the daemon with the same invite/config. This re-walks
    // discovery and renegotiates carriers; the active profile is preserved.
    {
        let shared = Arc::clone(&shared);
        let ui_weak = ui.as_weak();
        ui.on_reconnect(move || {
            if let Some(ui) = ui_weak.upgrade() {
                restart_client(&ui, &shared, shared.paranoid());
            }
        });
    }
    // Re-discover: ask the running daemon to walk the rendezvous channels now
    // via its launch-specific POST route. The poll loop reflects the result.
    // Debounced to match the daemon's own 5s rate limit, so a click that passes
    // here always fires rather than getting silently throttled server-side.
    {
        let shared = Arc::clone(&shared);
        let ui_weak = ui.as_weak();
        ui.on_rediscover(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if ui.get_daemon_state() != "running" || ui.get_status_hidden() {
                return;
            }
            let generation = shared.generation.load(Ordering::Acquire);
            let Some((_, Some(id))) = shared.poll_child(generation) else {
                return;
            };
            let now = std::time::Instant::now();
            let mut last = shared.last_rediscover.lock().expect("rediscover lock");
            let fire = last.is_none_or(|t| now.duration_since(t) > Duration::from_secs(5));
            if fire {
                *last = Some(now);
                drop(last);
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    if shared.is_current(generation) {
                        http_post_control(MGMT_ADDR, &id.rediscover_path());
                    }
                });
            }
        });
    }
    // Only commit the override after its file check and launch succeed.
    {
        let shared = Arc::clone(&shared);
        let ui_weak = ui.as_weak();
        ui.on_toggle_paranoid(move || {
            if let Some(ui) = ui_weak.upgrade() {
                restart_client(&ui, &shared, !ui.get_paranoid());
            }
        });
    }
    // Built-in file browser - open, navigate, pick, cancel. All handlers run on
    // the UI thread; directory listing is a fast synchronous fs read.
    {
        let ui_weak = ui.as_weak();
        ui.on_browse(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let current = PathBuf::from(ui.get_config_path().to_string());
                let dir = current
                    .parent()
                    .filter(|p| p.is_dir())
                    .map(Path::to_owned)
                    .unwrap_or_else(start_dir);
                open_browser_at(&ui, &dir);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_browser_enter(move |name| {
            if let Some(ui) = ui_weak.upgrade() {
                let cur = std::path::PathBuf::from(ui.get_browser_path().to_string());
                let target = if name == ".." {
                    cur.parent().map(|p| p.to_path_buf()).unwrap_or(cur)
                } else {
                    cur.join(name.as_str())
                };
                open_browser_at(&ui, &target);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_browser_pick(move |name| {
            if let Some(ui) = ui_weak.upgrade() {
                let full =
                    std::path::PathBuf::from(ui.get_browser_path().to_string()).join(name.as_str());
                ui.set_file_mode(true);
                ui.set_profile_error("".into());
                ui.set_replace_pending(false);
                ui.set_notice("".into());
                ui.set_config_path(full.to_string_lossy().to_string().into());
                ui.set_show_browser(false);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_browser_cancel(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_show_browser(false);
            }
        });
    }
    install_clipboard_actions(&ui, &shared);
    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(&shared);
        ui.on_clear_log(move || {
            shared.activity.clear();
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_log_text("".into());
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let shared = Arc::clone(&shared);
        ui.on_refresh_log(move || {
            if let Some(ui) = ui_weak.upgrade() {
                refresh_log(&ui, &shared);
            }
        });
    }

    // Kill the daemon when the window closes.
    {
        let shared = Arc::clone(&shared);
        ui.window().on_close_requested(move || {
            stop_client(&shared);
            slint::CloseRequestResponse::HideWindow
        });
    }

    spawn_poll_thread(ui.as_weak(), Arc::clone(&shared));

    // Push the app icon to the winit window once the loop has created it (see
    // schedule_window_icon). Slint's declarative `icon:` is a no-op under the
    // software renderer, verified: `_NET_WM_ICON` stays empty without this.
    schedule_window_icon(ui.as_weak());

    // Auto-connect from a config-path argument once the loop is up.
    if let Some(cfg) = autostart_config {
        let ui_weak = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(80), move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_config_path(cfg.into());
                ui.invoke_start();
            }
        });
    }

    let run = ui.run();
    // Reap the child even on a clean event-loop exit.
    stop_client(&shared);
    run
}

/// Prefer XWayland when both display variables are set on Linux.
///
/// On KDE/KWin, Slint 1.9.2's software renderer displayed the native Wayland
/// window but dropped pointer events before they reached `TouchArea`. Both
/// mouse and `/dev/uinput` clicks worked under X11 with the same binary.
/// Recheck native input when upgrading Slint.
///
/// Setting `MIRAGE_FORCE_WAYLAND` keeps the native surface. Leave
/// `WAYLAND_DISPLAY` intact when `DISPLAY` is absent so the window can open.
fn prefer_xwayland() {
    if !cfg!(target_os = "linux") {
        return;
    }
    if std::env::var_os("MIRAGE_FORCE_WAYLAND").is_some() {
        return;
    }
    let on_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
    let has_x11 = std::env::var_os("DISPLAY").is_some();
    if on_wayland && has_x11 {
        std::env::remove_var("WAYLAND_DISPLAY");
    }
}

/// Set the window icon directly on winit, since Slint's `Window::icon` is not
/// applied by the software-renderer backend. The backing winit window is created
/// lazily when the event loop starts, so this is scheduled on a short timer and
/// re-arms until the window exists. The icon ships as raw pre-decoded RGBA so no
/// PNG decoder is linked at runtime. A no-op on backends without a winit window
/// (e.g. Wayland, which takes the icon from the desktop entry).
fn schedule_window_icon(ui_weak: slint::Weak<AppWindow>) {
    slint::Timer::single_shot(Duration::from_millis(30), move || {
        use i_slint_backend_winit::winit::window::Icon;
        use i_slint_backend_winit::WinitWindowAccessor;
        const ICON_RGBA: &[u8] = include_bytes!("../assets/icon-128.rgba");
        let Some(ui) = ui_weak.upgrade() else {
            return;
        };
        let applied = ui
            .window()
            .with_winit_window(|w| {
                if let Ok(icon) = Icon::from_rgba(ICON_RGBA.to_vec(), 128, 128) {
                    w.set_window_icon(Some(icon));
                }
            })
            .is_some();
        if !applied {
            schedule_window_icon(ui_weak.clone());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{
        client_command, identity_color, list_dir, prettify_carrier, prettify_channel, Profile,
    };

    const STATUS_V1: &str = include_str!("../../../.github/fixtures/status-v1.json");

    #[test]
    fn thousand_simulated_restarts_reject_late_results_and_recover() {
        use super::{
            Arc, DaemonState, Duration, Fault, FileCheck, Instant, Monitor, Ordering, Shared,
        };

        // Deterministic process and poll events. No executable, window, socket
        // or wall-clock sleep participates in the 1,000 simulated cycles.
        let shared = Arc::new(Shared::new());
        let mut monitor = Monitor::default();
        let origin = Instant::now();
        let mut previous = 0;
        for cycle in 0..1_000 {
            let now = origin + Duration::from_secs(cycle * 10);
            shared.set_state(DaemonState::Starting);
            let current = shared.generation.fetch_add(1, Ordering::Release) + 1;
            assert!(shared.after_status(previous, true).is_none());
            assert!(matches!(
                shared.after_status(current, false),
                Some(DaemonState::Starting)
            ));
            let mut ready = super::parse_status(STATUS_V1).unwrap();
            ready.egress_verified = false;
            ready.total_bytes_up += cycle * 1_000_000;
            let first = monitor.observe(current, Some(Ok(ready)), now);
            assert!(matches!(
                shared.after_status(current, first.data.is_some()),
                Some(DaemonState::Running)
            ));
            let (snapshot, [up, _]) = first.data.unwrap();
            assert!(!snapshot.egress_verified);
            assert_eq!(up.rate, "—");

            let cancelled = Arc::new(FileCheck::default());
            *shared.file_check.lock().unwrap() = Some(Arc::clone(&cancelled));
            assert!(shared.cancel_check());
            let retry = Arc::new(FileCheck::default());
            *shared.file_check.lock().unwrap() = Some(Arc::clone(&retry));
            assert!(!shared.finish_check(&cancelled));
            assert!(shared.is_current(current));
            for miss in 1..=3 {
                let observation = monitor.observe(
                    current,
                    Some(Err(Fault::Unavailable)),
                    now + Duration::from_secs(miss),
                );
                assert_eq!(observation.fault, (miss == 3).then_some(Fault::Unavailable));
            }
            let recovered = monitor.observe(
                current,
                Some(super::parse_status(STATUS_V1)),
                now + Duration::from_secs(4),
            );
            assert_eq!(recovered.fault, None);
            assert!(recovered.data.unwrap().0.egress_verified);

            shared.begin_stop();
            assert!(shared.after_status(current, true).is_none());
            assert!(!shared.finish_check(&retry));
            assert_eq!(Arc::strong_count(&cancelled), 1);
            assert_eq!(Arc::strong_count(&retry), 1);
            assert!(shared.file_check.lock().unwrap().is_none());
            let stopped = super::stop_client(&shared);
            assert!(shared.is_current(stopped));
            assert!(matches!(
                shared.after_status(stopped, false),
                Some(DaemonState::Stopped)
            ));
            assert_eq!(Arc::strong_count(&shared), 1);
            previous = current;
        }
    }

    #[test]
    fn child_exit_during_a_poll_retires_the_sample_and_support_cache() {
        use super::{DaemonState, Instant, RunningClient, Shared};
        use std::process::{Command, Stdio};

        let shared = Shared::new();
        let profile = Profile::from_fields("Local", "", "", "fixture.json").unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        *shared.child.lock().unwrap() = Some(RunningClient {
            child,
            profile,
            instance: super::InstanceId::generate().unwrap(),
        });
        shared.set_state(DaemonState::Running);
        let status = super::parse_status(STATUS_V1).unwrap();
        shared
            .support
            .lock()
            .unwrap()
            .record(0, Some(&status), Instant::now());
        // Model a buffered successful response arriving after the process
        // exited. Waiting on the listing fixture avoids a timing assumption.
        shared
            .child
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .child
            .wait()
            .unwrap();
        let (retired, alive) = shared.poll_child(0).unwrap();
        assert!(alive.is_none());
        assert_ne!(retired, 0);
        assert!(shared.poll_child(0).is_none());
        assert!(shared.after_status(0, true).is_none());
        assert!(matches!(
            shared.after_status(retired, false),
            Some(DaemonState::Error(_))
        ));
        assert!(shared.active_profile().is_empty());
        assert!(shared
            .support
            .lock()
            .unwrap()
            .preview(0, Instant::now())
            .is_none());
    }

    #[test]
    fn stop_releases_short_lived_local_fixture_processes() {
        use super::{Arc, DaemonState, Ordering, RunningClient, Shared};
        use std::process::{Command, Stdio};

        // Exercise real child handles separately. The test binary's listing
        // mode never starts the GUI, a daemon or another test run.
        let shared = Arc::new(Shared::new());
        for _ in 0..4 {
            let profile = Profile::from_fields("Local", "", "", "fixture.json").unwrap();
            let child = Command::new(std::env::current_exe().unwrap())
                .arg("--list")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            *shared.child.lock().unwrap() = Some(RunningClient {
                child,
                profile,
                instance: super::InstanceId::generate().unwrap(),
            });
            shared.set_state(DaemonState::Running);
            let active = shared.generation.fetch_add(1, Ordering::Release) + 1;
            assert_eq!(shared.active_profile(), "Local");
            shared.begin_stop();
            super::stop_client(&shared);
            assert!(shared.child.lock().unwrap().is_none());
            assert!(shared.active_profile().is_empty());
            assert!(!shared.is_current(active));
        }
    }

    #[test]
    fn cancelled_check_cannot_complete_or_replace_a_retry() {
        use super::{Arc, DaemonState, FileCheck, Ordering, Shared};
        let shared = Shared::new();
        shared.set_state(DaemonState::Running);
        let first = Arc::new(FileCheck::default());
        *shared.file_check.lock().unwrap() = Some(Arc::clone(&first));
        assert!(shared.cancel_check());
        assert!(!shared.cancel_check());
        assert!(first.cancelled.load(Ordering::Acquire));
        assert!(*shared.state.lock().unwrap() == DaemonState::Running);
        assert_eq!(shared.generation.load(Ordering::Acquire), 0);

        let retry = Arc::new(FileCheck::default());
        *shared.file_check.lock().unwrap() = Some(Arc::clone(&retry));
        assert!(!shared.finish_check(&first));
        assert!(shared.finish_check(&retry));
        assert!(!shared.finish_check(&retry));
        assert!(!retry.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn stopping_invalidates_a_queued_file_check() {
        use super::{Arc, FileCheck, Ordering, Shared};
        let shared = Arc::new(Shared::new());
        let job = Arc::new(FileCheck::default());
        *shared.file_check.lock().unwrap() = Some(Arc::clone(&job));
        super::stop_client(&shared);
        assert!(job.cancelled.load(Ordering::Acquire));
        assert!(!shared.finish_check(&job));
    }

    #[test]
    fn expired_or_cancelled_file_checks_reap_the_child() {
        use super::{FileCheck, Instant, CHECK_TIMED_OUT, CHECK_TIMEOUT};
        use std::process::{Command, Stdio};
        // The test harness lists tests and exits without opening a window.
        for (cancelled, deadline) in [
            (false, Instant::now()),
            (true, Instant::now() + CHECK_TIMEOUT),
        ] {
            let job = FileCheck::default();
            if cancelled {
                job.cancel();
            }
            let child = Command::new(std::env::current_exe().unwrap())
                .arg("--list")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            assert_eq!(job.wait(child, deadline), Err(CHECK_TIMED_OUT));
            assert!(job.child.lock().unwrap().is_none());
        }
    }

    #[test]
    fn reads_the_shared_schema_one_fixture_and_legacy_reply() {
        let input = STATUS_V1;
        let mut legacy: serde_json::Value = serde_json::from_str(input).unwrap();
        legacy.as_object_mut().unwrap().remove("schema_version");
        legacy["future_counter"] = 18.into();
        for reply in [input, &legacy.to_string()] {
            let status = super::parse_status(reply).unwrap();
            assert_eq!(status.local_bind, "127.0.0.1:1080");
            assert_eq!(
                [status.total_bytes_up, status.total_bytes_down],
                [1024, 2048]
            );
            assert!(status.egress_verified);
            assert_eq!(status.uptime_secs, 73);
        }
    }

    #[test]
    fn status_must_include_live_counters_and_the_explicit_egress_flag() {
        let mut sample = serde_json::json!({"local_bind": "127.0.0.1:1080",
            "total_bytes_up": 100, "total_bytes_down": 200});
        assert!(super::parse_status(&sample.to_string()).is_err());
        for verified in [false, true] {
            sample["egress_verified"] = verified.into();
            let status = super::parse_status(&sample.to_string()).unwrap();
            assert_eq!(status.egress_verified, verified);
        }
        sample["total_bytes_down"] = "unknown".into();
        assert!(super::parse_status(&sample.to_string()).is_err());
    }

    #[test]
    fn desktop_state_and_private_drafts_are_independent() {
        use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
        use slint::platform::{self, Platform, WindowAdapter};
        use std::rc::Rc;

        struct Headless;
        impl Platform for Headless {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
            }
        }
        platform::set_platform(Box::new(Headless)).unwrap();
        let ui = super::AppWindow::new().unwrap();
        for addr in ["127.0.0.1:1080", "[::1]:1080"] {
            super::display_listener(&ui, addr);
            assert_eq!(ui.get_bind_addr(), addr);
            assert!(ui.get_listener_note().is_empty());
        }
        for addr in [
            "0.0.0.0:1080",
            "[::]:1080",
            "localhost:0",
            "host/path:80",
            "bad\nvalue",
        ] {
            super::display_listener(&ui, addr);
            assert!(ui.get_bind_addr().is_empty());
            assert!(!ui.get_listener_note().is_empty());
            assert!(!ui.get_listener_note().contains(addr));
        }
        for addr in ["192.0.2.3:1080", "proxy.example:1080"] {
            super::display_listener(&ui, addr);
            assert_eq!(ui.get_bind_addr(), addr);
            assert!(!ui.get_listener_note().is_empty());
        }
        super::reset_status(&ui);
        assert!(ui.get_listener_note().is_empty());
        ui.set_config_path("client.json".into());
        ui.set_invite("mirage://test".into());
        ui.set_reality_sni("test.example".into());
        let file = super::form_profile(&ui, "").unwrap();
        assert_eq!(file.config_path, "client.json");
        assert!(file.invite.is_empty());
        ui.set_file_mode(false);
        let invite = super::form_profile(&ui, "").unwrap();
        assert!(invite.config_path.is_empty());
        assert_eq!(invite.invite, "mirage://test");

        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing.json");
        let saved = Profile::from_fields("Saved", "", "", missing.to_str().unwrap()).unwrap();
        let legacy = Profile {
            name: "Legacy".into(),
            invite: "mirage://legacy".into(),
            ..Profile::default()
        };
        ui.set_profile_name("Unfinished".into());
        ui.set_save_form(true);
        for file_mode in [true, false] {
            ui.set_file_mode(file_mode);
            let assert_drafts = || {
                assert_eq!(ui.get_config_path(), "client.json");
                assert_eq!(ui.get_invite(), "mirage://test");
                assert_eq!(ui.get_reality_sni(), "test.example");
                assert_eq!(ui.get_profile_name(), "Unfinished");
                assert_eq!(ui.get_file_mode(), file_mode);
                assert!(ui.get_save_form());
            };
            assert!(super::choose_saved_profile(&ui, legacy.clone(), false).is_none());
            assert_drafts();
            let selected = super::choose_saved_profile(&ui, saved.clone(), false).unwrap();
            assert!(super::check_file(
                &super::FileCheck::default(),
                temp.path(),
                &selected,
                false,
                super::Instant::now() + super::CHECK_TIMEOUT,
            )
            .is_err());
            assert_drafts();
            let shared = super::Shared::new();
            let job = super::Arc::new(super::FileCheck::default());
            *shared.file_check.lock().unwrap() = Some(super::Arc::clone(&job));
            assert!(shared.cancel_check());
            assert!(!shared.finish_check(&job));
            assert_drafts();
        }
        assert!(super::choose_saved_profile(&ui, saved, true).is_none());
        assert_eq!(ui.get_profile_name(), "Saved");
        assert_eq!(ui.get_config_path(), missing.to_str().unwrap());
        ui.set_config_path("client.json".into());
        ui.set_invite("mirage://test".into());
        ui.set_reality_sni("test.example".into());
        ui.set_daemon_state("running".into());
        assert_eq!(ui.get_state_label(), "Proxy ready");
        ui.set_egress_verified(true);
        assert_eq!(ui.get_state_label(), "Connected");
        ui.set_status_stale(true);
        assert!(!ui.get_connected());
        assert_eq!(ui.get_state_label(), "Status unavailable");
        ui.set_status_stale(false);
        ui.set_status_incompatible(true);
        assert!(!ui.get_connected());
        assert_eq!(ui.get_state_label(), "Incompatible status");
        ui.set_status_incompatible(false);
        ui.set_status_unverified(true);
        assert!(!ui.get_connected());
        assert!(ui.get_status_hidden());
        assert_eq!(ui.get_state_label(), "Client not verified");
        ui.set_status_unverified(false);
        assert!(ui.get_connected());

        ui.set_total_up("123 KiB".into());
        ui.set_bind_addr("127.0.0.1:1080".into());
        ui.set_version("old".into());
        ui.set_active_profile("Home".into());
        super::reset_status(&ui);
        assert!(ui.get_total_up().is_empty());
        assert!(ui.get_bind_addr().is_empty());
        assert!(ui.get_version().is_empty());
        assert!(!ui.get_egress_verified());
        assert_eq!(ui.get_active_profile(), "Home");
        assert_eq!(ui.get_config_path(), "client.json");
        super::apply_fast(&ui, &super::DaemonState::Stopping, "Home", false);
        assert_eq!(ui.get_state_label(), "Stopping");
        super::apply_fast(&ui, &super::DaemonState::Stopped, "", false);
        assert_eq!(ui.get_state_label(), "Offline");
        super::apply_fast(&ui, &super::DaemonState::Starting, "Home", false);
        assert_eq!(ui.get_state_label(), "Starting");
        ui.set_status_incompatible(true);
        assert_eq!(ui.get_state_label(), "Incompatible status");
        super::reset_status(&ui);
        super::apply_fast(&ui, &super::DaemonState::Running, "Home", false);
        assert_eq!(ui.get_state_label(), "Proxy ready");

        let shared = super::Shared::new();
        shared.activity.push("INFO first".into());
        shared.activity.push("WARN second".into());
        super::refresh_log(&ui, &shared);
        assert!(ui.get_log_text().is_empty());
        ui.set_page(2);
        super::refresh_log(&ui, &shared);
        assert_eq!(ui.get_log_text(), "WARN second\nINFO first");
        ui.set_filter_log(true);
        super::refresh_log(&ui, &shared);
        assert_eq!(ui.get_log_text(), "WARN second");
        ui.set_log_paused(true);
        shared.activity.push("ERROR third".into());
        super::refresh_log(&ui, &shared);
        assert_eq!(ui.get_log_text(), "WARN second");

        // Preview and copy are independent actions. Test the clipboard through
        // a local closure, so this never reads or changes a real clipboard.
        ui.set_show_support(true);
        ui.set_active_profile("private-profile".into());
        super::preview_snapshot(&ui, &shared);
        assert!(ui.get_support_text().is_empty());
        shared.set_state(super::DaemonState::Running);
        let status = super::parse_status(STATUS_V1).unwrap();
        shared
            .support
            .lock()
            .unwrap()
            .record(0, Some(&status), super::Instant::now());
        // The worker has advanced the handshake, but the UI has not yet
        // consumed the matching callback. Do not preview the newer state.
        ui.set_egress_verified(false);
        super::preview_snapshot(&ui, &shared);
        assert!(ui.get_support_text().is_empty());
        ui.set_egress_verified(true);
        super::preview_snapshot(&ui, &shared);
        let shown = ui.get_support_text().to_string();
        assert!(!shown.is_empty());
        for forbidden in [
            "private-profile",
            "127.0.0.1",
            "WARN second",
            "client.json",
            "mirage://",
        ] {
            assert!(!shown.contains(forbidden));
        }
        super::copy_snapshot(&ui, &shared, |_| false);
        assert!(ui.get_support_feedback().contains("Clipboard unavailable"));
        let mut copied = String::new();
        super::copy_snapshot(&ui, &shared, |text| {
            copied = text;
            true
        });
        assert_eq!(copied, shown);
        ui.set_egress_verified(false);
        super::copy_snapshot(&ui, &shared, |_| {
            panic!("copied a different handshake state")
        });
        assert!(ui.get_support_text().is_empty());
        ui.set_egress_verified(true);
        super::preview_snapshot(&ui, &shared);
        ui.set_status_stale(true);
        super::copy_snapshot(&ui, &shared, |_| panic!("copied a stale snapshot"));
        assert!(ui.get_support_text().is_empty());
        ui.set_status_stale(false);
        super::preview_snapshot(&ui, &shared);
        shared.begin_stop();
        super::copy_snapshot(&ui, &shared, |_| panic!("copied after stop"));
        assert!(ui.get_support_text().is_empty());
        assert!(ui.get_log_paused());
        assert_eq!(ui.get_log_text(), "WARN second");
    }

    #[test]
    fn prettify_carrier_and_channel_map_known_names() {
        assert_eq!(prettify_carrier("reality"), "Reality");
        assert_eq!(prettify_carrier("ss2022"), "Shadowsocks");
        assert_eq!(prettify_carrier("h3"), "MASQUE");
        assert_eq!(prettify_carrier(""), "-");
        assert_eq!(prettify_carrier("mystery"), "Mystery"); // capitalized fallback
        assert_eq!(prettify_channel("dht"), "DHT");
        assert_eq!(prettify_channel("nostr"), "Nostr");
        assert_eq!(prettify_channel("dns"), "DNS TXT");
    }

    #[test]
    fn daemon_lookup_uses_absolute_install_dirs_and_prefers_the_gui_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let gui = dir.path().join("target/debug/mirage-client-gui");
        let installed = dir.path().join("bin");
        std::fs::create_dir_all(gui.parent().unwrap()).unwrap();
        std::fs::create_dir(&installed).unwrap();
        let name = format!("mirage-client{}", std::env::consts::EXE_SUFFIX);
        let sibling = gui.with_file_name(&name);
        let system = installed.join(&name);
        std::fs::write(&system, b"system").unwrap();
        let lookup = || super::locate_client(Some(&gui), &[&installed]);
        assert_eq!(lookup().as_deref(), Some(system.as_path()));
        std::fs::write(&sibling, b"sibling").unwrap();
        assert_eq!(lookup().as_deref(), Some(sibling.as_path()));
    }

    #[test]
    fn daemon_lookup_rejects_relative_search_paths_and_non_files() {
        use std::path::Path;
        let relative = [
            Path::new("."),
            Path::new("target/debug"),
            Path::new("target/release"),
        ];
        assert!(super::locate_client(None, &relative).is_none());
        assert!(super::locate_client(Some(Path::new("./gui")), &relative).is_none());
        let dir = tempfile::tempdir().unwrap();
        let gui = dir.path().join("gui");
        let name = format!("mirage-client{}", std::env::consts::EXE_SUFFIX);
        std::fs::create_dir(dir.path().join(name)).unwrap();
        assert!(super::locate_client(Some(&gui), &[]).is_none());
    }

    #[test]
    fn invite_launch_passes_one_line_only_over_stdin() {
        let profile =
            Profile::from_fields("Trip", " mirage://secret\r\n", "one.example", "").unwrap();
        let (command, input) = client_command("mirage-client".as_ref(), &profile, true);
        let args: Vec<_> = command.get_args().map(|s| s.to_str().unwrap()).collect();
        assert_eq!(
            args,
            [
                "connect",
                "-",
                "--reality-sni",
                "one.example",
                "--management-bind",
                super::MGMT_ADDR,
                "--paranoid"
            ]
        );
        assert_eq!(input.as_deref(), Some("mirage://secret\n"));
        assert!(command
            .get_envs()
            .any(|(name, value)| name == "MIRAGE_INVITE" && value.is_none()));
    }

    #[test]
    fn file_launch_preserves_the_path_and_has_no_stdin_payload() {
        let profile = Profile::from_fields("Home", "", "", "my config/client.json").unwrap();
        let (command, input) = client_command("mirage-client".as_ref(), &profile, false);
        let args: Vec<_> = command.get_args().map(|s| s.to_str().unwrap()).collect();
        assert_eq!(
            args,
            [
                "--config",
                "my config/client.json",
                "--management-bind",
                super::MGMT_ADDR
            ]
        );
        assert!(input.is_none());
    }

    #[test]
    fn identity_color_stays_on_the_brand_arc() {
        // Every swatch hue is constrained to teal->azure->violet (160-280 deg), so
        // blue is always a strong channel and never warm/red-leaning - no jarring
        // green/yellow/orange/red swatch escapes across many ids.
        for i in 0..500u32 {
            let c = identity_color(&format!("bridge-{i}"));
            let (r, g, b) = (c.red(), c.green(), c.blue());
            assert!(
                b >= 140 && b >= r,
                "id {i} left the brand arc: rgb({r},{g},{b})"
            );
        }
    }

    #[test]
    fn list_dir_shows_dirs_and_json_only_dirs_first() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("client.json"), "{}").unwrap();
        std::fs::write(base.join("notes.txt"), "x").unwrap();
        std::fs::write(base.join(".hidden.json"), "{}").unwrap();

        let (path, entries, failed) = list_dir(base);
        assert!(!failed);
        assert!(list_dir(&base.join("missing")).2);
        assert_eq!(path, base.display().to_string());
        assert_eq!(entries[0], ("..".to_string(), true), "'..' is always first");
        // 'sub' (dir) before 'client.json' (file); dot-file and .txt excluded.
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["..", "sub", "client.json"],
            "dirs first, json only, dotfiles hidden"
        );
        assert!(entries[1].1, "'sub' is a directory");
        assert!(!entries[2].1, "'client.json' is a file");
    }
}
