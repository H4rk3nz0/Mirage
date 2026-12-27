//! Opt-in desktop checks with a synthetic client and a headless Slint platform.
//! Rendering never touches the clipboard. The separate Windows clipboard test
//! requires explicit opt-in on a disposable desktop.

use super::{AppWindow, BridgeStat, DaemonState, Profile, Shared};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{self, Platform, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalSize, PhysicalSize, Rgb8Pixel, SharedPixelBuffer};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

#[derive(Clone, Default)]
pub(super) struct Headless {
    window: Rc<RefCell<Option<Rc<MinimalSoftwareWindow>>>>,
}

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        self.window.replace(Some(Rc::clone(&window)));
        Ok(window)
    }

    // Freeze the UI animation clock across all renders.
    fn duration_since_start(&self) -> Duration {
        Duration::ZERO
    }
}

// Drive the actual Slint focus chain and key handlers. No native clipboard,
// saved profile, daemon or external window is involved.
pub(super) mod keyboard {
    use super::*;
    use slint::platform::Key;
    use std::cell::Cell;

    fn window() -> (AppWindow, Rc<MinimalSoftwareWindow>) {
        let backend = Headless::default();
        platform::set_platform(Box::new(backend.clone())).unwrap();
        let ui = AppWindow::new().unwrap();
        ui.show().unwrap();
        let window = backend.window.take().unwrap();
        window.set_size(PhysicalSize::new(420, 550));
        ui.window().dispatch_event(WindowEvent::Resized {
            size: LogicalSize::new(420.0, 550.0),
        });
        platform::update_timers_and_animations();
        (ui, window)
    }

    pub(crate) fn press(ui: &AppWindow, key: impl Into<slint::SharedString>) {
        let text = key.into();
        ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text });
        platform::update_timers_and_animations();
    }

    pub(super) fn tabs(ui: &AppWindow, count: usize) {
        for _ in 0..count {
            press(ui, Key::Tab);
        }
    }

    #[test]
    fn status_recovery_supports_reverse_tab_and_ignores_held_keys() {
        let (ui, _) = window();
        populate(&ui, Screen::Unverified);
        let reconnects = Rc::new(Cell::new(0));
        let stops = Rc::new(Cell::new(0));
        let counted = Rc::clone(&reconnects);
        ui.on_reconnect(move || counted.set(counted.get() + 1));
        let counted = Rc::clone(&stops);
        ui.on_stop(move || counted.set(counted.get() + 1));
        // Three tabs in the header, then Review activity, Reconnect and Disconnect.
        tabs(&ui, 6);
        press(&ui, Key::Backtab);
        press(&ui, Key::Return);
        ui.window().dispatch_event(WindowEvent::KeyPressRepeated {
            text: Key::Return.into(),
        });
        assert_eq!(reconnects.get(), 1);
        assert_eq!(stops.get(), 0);
        tabs(&ui, 1);
        press(&ui, " ");
        assert_eq!(stops.get(), 1);
        press(&ui, Key::Backtab);
        press(&ui, Key::Backtab);
        press(&ui, Key::Return);
        assert_eq!(ui.get_page(), 2);
        ui.hide().unwrap();
    }

    #[test]
    fn file_check_can_be_cancelled_without_launching_a_client() {
        let (ui, _) = window();
        ui.set_config_path("synthetic.json".into());
        let checks = Rc::new(Cell::new(0));
        let counted = Rc::clone(&checks);
        let weak = ui.as_weak();
        ui.on_check_file(move || {
            counted.set(counted.get() + 1);
            weak.unwrap().set_scroll_offset(0.0);
            weak.unwrap().set_checking(true);
        });
        let weak = ui.as_weak();
        ui.on_cancel_check(move || weak.unwrap().set_checking(false));
        let started = Rc::new(Cell::new(false));
        let flag = Rc::clone(&started);
        ui.on_start(move || flag.set(true));
        // Header, source selectors, path, Browse, Check file.
        tabs(&ui, 8);
        press(&ui, Key::Return);
        assert_eq!(checks.get(), 1);
        assert!(ui.get_checking());
        press(&ui, Key::Escape);
        assert!(!ui.get_checking());
        assert_eq!(ui.get_config_path(), "synthetic.json");
        assert!(!started.get());
        ui.hide().unwrap();
    }

    #[test]
    fn file_browser_handles_boundaries_selection_and_escape() {
        let (ui, window) = window();
        let entries: Vec<_> = (0..24).map(|i| (format!("file-{i}.json"), false)).collect();
        ui.set_browser_entries(crate::entries_model(entries));
        let chosen = Rc::new(RefCell::new(String::new()));
        let current = Rc::clone(&chosen);
        ui.on_browser_pick(move |name| *current.borrow_mut() = name.to_string());
        let weak = ui.as_weak();
        ui.on_browser_cancel(move || weak.unwrap().set_show_browser(false));
        ui.set_show_browser(true);
        // Instantiating the conditional file list gives its key handler
        // focus. A native platform performs this step on the next frame.
        ui.window().request_redraw();
        let mut pixels = SharedPixelBuffer::<Rgb8Pixel>::new(420, 550);
        assert!(window.draw_if_needed(|renderer| {
            renderer.render(pixels.make_mut_slice(), 420);
        }));
        platform::update_timers_and_animations();
        press(&ui, Key::End);
        assert_eq!(ui.get_browser_index(), 23);
        assert!(ui.get_browser_offset() < 0.0);
        press(&ui, Key::Home);
        assert_eq!(ui.get_browser_index(), 0);
        assert_eq!(ui.get_browser_offset(), 0.0);
        press(&ui, Key::DownArrow);
        ui.window().dispatch_event(WindowEvent::KeyPressRepeated {
            text: Key::Return.into(),
        });
        assert!(chosen.borrow().is_empty());
        press(&ui, Key::Return);
        assert_eq!(chosen.borrow().as_str(), "file-1.json");
        press(&ui, Key::Escape);
        assert!(!ui.get_show_browser());
        ui.hide().unwrap();
    }

    #[test]
    fn save_form_reveals_and_focuses_the_name_without_saving_an_empty_row() {
        let (ui, _) = window();
        ui.set_config_path("synthetic.json".into());
        let saves = Rc::new(Cell::new(0));
        let counted = Rc::clone(&saves);
        ui.on_save_profile(move |_| counted.set(counted.get() + 1));
        tabs(&ui, 10);
        press(&ui, Key::Return);
        assert!(ui.get_save_form());
        press(&ui, Key::Return);
        assert_eq!(saves.get(), 0);
        press(&ui, "x");
        assert_eq!(ui.get_profile_name(), "x");
        assert!(ui.get_scroll_offset() < 0.0);
        press(&ui, Key::Return);
        assert_eq!(saves.get(), 1);
        ui.hide().unwrap();
    }

    #[test]
    fn keyboard_recovers_the_full_profile_name_at_double_scale() {
        let (ui, window) = window();
        window.set_size(PhysicalSize::new(840, 1100));
        ui.window()
            .dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor: 2.0 });
        ui.window().dispatch_event(WindowEvent::Resized {
            size: LogicalSize::new(420.0, 550.0),
        });
        platform::update_timers_and_animations();

        // Long names differ only beyond the visible end of the label.
        let prefix = "Bibliothèque — São Paulo · Αθήνα · ".repeat(4);
        let profiles: Vec<_> = (0..12)
            .map(|i| {
                let name = format!("{prefix}{i}");
                Profile::from_fields(&name, "", "", &format!("file-{i}.json")).unwrap()
            })
            .collect();
        ui.set_profiles(crate::profiles_model(&profiles, ""));
        let weak = ui.as_weak();
        ui.on_load_profile(move |name, edit| {
            let row = profiles.iter().find(|p| p.name == name.as_str()).unwrap();
            let _ = crate::choose_saved_profile(&weak.unwrap(), row.clone(), edit);
        });

        tabs(&ui, 2);
        press(&ui, Key::Return); // Profiles
        assert_eq!(ui.get_page(), 1);
        let mut pixels = SharedPixelBuffer::<Rgb8Pixel>::new(840, 1100);
        let mut draw = || {
            ui.window().request_redraw();
            assert!(window.draw_if_needed(|renderer| {
                renderer.render(pixels.make_mut_slice(), 840);
            }));
            platform::update_timers_and_animations();
        };
        draw();
        // Back through Connection and the final Remove to the final Edit.
        for _ in 0..3 {
            press(&ui, Key::Backtab);
        }
        assert!(ui.get_scroll_offset() < -550.0);
        draw();
        press(&ui, Key::Return);
        assert_eq!(ui.get_page(), 0);
        draw();
        assert!(ui.get_save_form() && ui.get_file_mode());
        assert_eq!(ui.get_profile_name().as_str(), format!("{prefix}11"));
        assert_eq!(ui.get_config_path(), "file-11.json");
        // The form reveals and focuses the name field after changing pages.
        press(&ui, "z");
        assert!(ui.get_profile_name().contains('z'));
        assert!(ui.get_scroll_offset() < 0.0);
        ui.hide().unwrap();
    }

    #[test]
    fn tab_reaches_the_last_profile_below_the_viewport() {
        let (ui, _) = window();
        ui.set_page(1);
        let profiles: Vec<_> = (0..12)
            .map(|i| Profile::from_fields(&format!("Local {i}"), "", "", "example.json").unwrap())
            .collect();
        ui.set_profiles(crate::profiles_model(&profiles, ""));
        let selected = Rc::new(RefCell::new((String::new(), true)));
        let current = Rc::clone(&selected);
        ui.on_load_profile(move |name, edit| *current.borrow_mut() = (name.to_string(), edit));
        // Each saved profile has Connect, Edit and Remove. Backtab wraps
        // from the first header tab to the last Remove action.
        tabs(&ui, 1);
        for _ in 0..3 {
            press(&ui, Key::Backtab);
        }
        assert!(ui.get_scroll_offset() < -550.0);
        // Simulate scrolling away with the wheel without moving focus.
        ui.set_scroll_offset(0.0);
        press(&ui, Key::Return);
        assert!(selected.borrow().0.is_empty());
        assert!(ui.get_scroll_offset() < -550.0);
        press(&ui, Key::Return);
        assert_eq!(*selected.borrow(), ("Local 11".to_owned(), false));
        assert!(ui.get_scroll_offset() < -550.0);
        ui.hide().unwrap();
    }
}

fn check_clipboard_actions(
    install: impl FnOnce(&AppWindow, &super::Arc<Shared>),
    mut read: impl FnMut() -> String,
) {
    platform::set_platform(Box::new(Headless::default())).unwrap();
    let ui = AppWindow::new().unwrap();
    let shared = super::Arc::new(Shared::new());
    shared.set_state(DaemonState::Running);
    install(&ui, &shared);
    let mut status =
        super::parse_status(include_str!("../../../.github/fixtures/status-v1.json")).unwrap();
    ui.set_daemon_state("running".into());
    ui.set_egress_verified(status.egress_verified);
    super::display_listener(&ui, &status.local_bind);
    let record = |sample: &super::Status| {
        shared
            .support
            .lock()
            .unwrap()
            .record(0, Some(sample), std::time::Instant::now());
    };
    record(&status);
    ui.set_page(2);
    ui.set_show_support(true);
    ui.invoke_preview_support();
    let reviewed = ui.get_support_text();
    assert!(!reviewed.is_empty());

    // An ordinary counter update must not replace the reviewed JSON.
    status.total_bytes_up += 1;
    record(&status);
    ui.invoke_copy_support();
    assert!(ui.get_support_feedback().starts_with("Snapshot copied"));
    // Read only after a successful write. Never log clipboard contents.
    assert!(read() == reviewed.as_str());

    ui.set_show_support(false);
    ui.set_page(0);
    ui.invoke_copy_bind();
    assert!(ui.get_copied());
    let proxy = "socks5h://127.0.0.1:1080";
    assert!(read() == proxy);

    // A stale copy action must leave the previously copied URL untouched.
    ui.set_page(2);
    ui.set_show_support(true);
    ui.invoke_preview_support();
    assert!(!ui.get_support_text().is_empty());
    ui.set_status_stale(true);
    ui.invoke_copy_support();
    assert!(ui.get_support_text().is_empty());
    assert!(read() == proxy);
    ui.set_status_stale(false);
    ui.invoke_preview_support();
    assert!(!ui.get_support_text().is_empty());
    ui.set_status_unverified(true);
    ui.invoke_copy_support();
    assert!(ui.get_support_text().is_empty());
    ui.set_page(0);
    ui.invoke_copy_bind();
    assert!(!ui.get_copied());
    assert!(read() == proxy);
}

#[test]
fn clipboard_callbacks_only_write_reviewed_and_current_data() {
    let writes = Rc::new(RefCell::new(Vec::<String>::new()));
    let writer = Rc::clone(&writes);
    check_clipboard_actions(
        |ui, shared| {
            super::bind_copy_actions(ui, shared, move |text| {
                writer.borrow_mut().push(text);
                true
            })
        },
        || writes.borrow().last().unwrap().clone(),
    );
    assert_eq!(writes.borrow().len(), 2);
}

#[cfg(windows)]
#[test]
#[ignore = "overwrites the Windows clipboard, for disposable test desktops only"]
fn windows_clipboard_round_trip() {
    assert!(
        std::env::var("MIRAGE_TEST_CLIPBOARD").as_deref() == Ok("disposable"),
        "this test replaces clipboard contents and requires a disposable Windows desktop"
    );
    check_clipboard_actions(super::install_clipboard_actions, || {
        arboard::Clipboard::new().unwrap().get_text().unwrap()
    });
}

#[derive(Clone, Copy, PartialEq)]
enum Screen {
    Offline,
    Ready,
    Wildcard,
    Connected,
    Stale,
    Unverified,
    Profiles,
    Activity,
    Support,
}

fn populate(ui: &AppWindow, screen: Screen) {
    if screen == Screen::Offline {
        return;
    }
    let shared = Shared::new();
    shared.set_state(DaemonState::Running);
    ui.set_daemon_state("running".into());
    let profiles = ["Studio", "Travel"]
        .map(|name| Profile::from_fields(name, "", "", &format!("{name}.json")).unwrap());
    let active = if screen == Screen::Profiles {
        "Studio"
    } else {
        ""
    };
    ui.set_profiles(super::profiles_model(&profiles, active));
    ui.set_active_profile(active.into());
    if screen == Screen::Unverified {
        ui.set_daemon_state("starting".into());
        ui.set_status_unverified(true);
        return;
    }
    if screen == Screen::Stale {
        ui.set_status_stale(true);
        return;
    }

    let mut status =
        super::parse_status(include_str!("../../../.github/fixtures/status-v1.json")).unwrap();
    status.egress_verified = !matches!(screen, Screen::Ready | Screen::Wildcard);
    if screen == Screen::Wildcard {
        status.local_bind = "0.0.0.0:1080".into();
    }
    status.uptime_secs = if status.egress_verified { 754 } else { 4 };
    if !status.egress_verified {
        status.active_sessions = 0;
        status.total_sessions = 0;
        status.mux_carriers = 0;
        status.mux_streams = 0;
    }
    ui.set_egress_verified(status.egress_verified);
    super::display_listener(ui, &status.local_bind);
    ui.set_uptime(super::format_uptime(status.uptime_secs).into());

    // Feed synthetic 500 ms samples into the production rate calculator.
    let mut meter = crate::telemetry::Meter::default();
    let now = std::time::Instant::now();
    let mut totals = if status.egress_verified {
        [20 << 20, 330 << 20]
    } else {
        [0, 0]
    };
    let mut rates = meter.sample(now, Some(0), totals);
    for tick in 1..=32 {
        if status.egress_verified {
            totals[0] += (80 + tick * 137 % 420) * 1024;
            totals[1] += (540 + tick * 1139 % 2700) * 1024;
        }
        rates = meter.sample(
            now + Duration::from_millis(500 * tick),
            Some(500_000 * tick),
            totals,
        );
    }
    [status.total_bytes_up, status.total_bytes_down] = totals;
    super::display_rates(ui, rates);

    match screen {
        Screen::Profiles => ui.set_page(1),
        Screen::Activity => {
            ui.set_page(2);
            shared
                .activity
                .push("09:00:00 INFO Local proxy ready".into());
            shared
                .activity
                .push("09:00:02 INFO Tunnel handshake verified".into());
            shared
                .activity
                .push("09:12:34 WARN Status update delayed".into());
            super::refresh_log(ui, &shared);
        }
        Screen::Support => {
            ui.set_page(2);
            ui.set_show_support(true);
            shared
                .support
                .lock()
                .unwrap()
                .record(0, Some(&status), std::time::Instant::now());
            super::preview_snapshot(ui, &shared);
            assert!(!ui.get_support_text().is_empty());
        }
        _ => {}
    }
    let bridge = BridgeStat {
        addr: "203.0.113.12:443".into(),
        transport: "reality".into(),
        latency_ms: Some(34),
        healthy: true,
        fresh_tokens_remaining: 24,
        mux_carriers: usize::from(status.egress_verified),
        mux_streams: status.mux_streams as u32,
        ..Default::default()
    };
    super::apply_snapshot(ui, status);
    super::apply_bridges(ui, vec![bridge]);
}

// Simple bottom-up, uncompressed 24-bit BMP. Pad each row to a DWORD.
fn write_bmp(path: &Path, pixels: &SharedPixelBuffer<Rgb8Pixel>) {
    let width = pixels.width();
    let height = pixels.height();
    let row_bytes = (width * 3).next_multiple_of(4);
    let len = 54 + row_bytes * height;
    let mut bmp = vec![0; len as usize];
    bmp[..2].copy_from_slice(b"BM");
    for (offset, value) in [(2, len), (10, 54), (14, 40), (18, width), (22, height)] {
        bmp[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bmp[26] = 1;
    bmp[28] = 24;
    let rows = pixels.as_slice().chunks_exact(width as usize).rev();
    for (source, target) in rows.zip(bmp[54..].chunks_exact_mut(row_bytes as usize)) {
        for (rgb, bgr) in source.iter().zip(target.chunks_exact_mut(3)) {
            bgr.copy_from_slice(&[rgb.b, rgb.g, rgb.r]);
        }
    }
    std::fs::write(path, bmp).unwrap();
}

#[test]
#[ignore = "set MIRAGE_PREVIEW_DIR to a dedicated output directory for synthetic desktop previews"]
fn render_desktop_previews() {
    let dir = std::env::var_os("MIRAGE_PREVIEW_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .expect("set MIRAGE_PREVIEW_DIR to the preview output directory");
    std::fs::create_dir_all(&dir).unwrap();
    let backend = Headless::default();
    platform::set_platform(Box::new(backend.clone())).unwrap();

    use Screen::*;
    for (name, screen, width, height, scale) in [
        ("offline", Offline, 520, 780, 1),
        ("ready", Ready, 520, 780, 1),
        ("wildcard", Wildcard, 420, 700, 1),
        ("connected", Connected, 520, 780, 1),
        ("connected-full", Connected, 520, 1120, 1),
        ("stale", Stale, 520, 780, 1),
        ("unverified", Unverified, 520, 780, 1),
        ("unverified-420", Unverified, 420, 620, 1),
        ("recovery-keyboard-420", Unverified, 420, 550, 1),
        ("profiles", Profiles, 520, 780, 1),
        ("activity", Activity, 520, 780, 1),
        ("support", Support, 520, 780, 1),
        ("offline-420", Offline, 420, 620, 1),
        ("connected-420", Connected, 420, 620, 1),
        ("support-420", Support, 420, 620, 1),
        ("offline-2x", Offline, 520, 780, 2),
        ("connected-2x", Connected, 520, 780, 2),
        ("support-420-2x", Support, 420, 620, 2),
    ] {
        let ui = AppWindow::new().unwrap();
        populate(&ui, screen);
        ui.show().unwrap();
        let window = backend.window.take().unwrap();
        let size = PhysicalSize::new(width * scale, height * scale);
        // MinimalSoftwareWindow initially treats physical size as 1x. Send
        // both events to reproduce a real scaled backend's logical viewport.
        window.set_size(size);
        ui.window().dispatch_event(WindowEvent::ScaleFactorChanged {
            scale_factor: scale as f32,
        });
        ui.window().dispatch_event(WindowEvent::Resized {
            size: LogicalSize::new(width as f32, height as f32),
        });
        platform::update_timers_and_animations();
        if name == "recovery-keyboard-420" {
            keyboard::tabs(&ui, 5);
        }
        ui.window().request_redraw();
        let mut pixels = SharedPixelBuffer::<Rgb8Pixel>::new(size.width, size.height);
        assert!(window.draw_if_needed(|renderer| {
            renderer.render(pixels.make_mut_slice(), size.width as usize);
        }));
        assert!(
            pixels.as_slice().iter().any(|p| *p != pixels.as_slice()[0]),
            "{name} rendered a blank frame"
        );
        write_bmp(&dir.join(format!("{name}.bmp")), &pixels);
        ui.hide().unwrap();
    }
}
