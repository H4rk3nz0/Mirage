//! Interactive setup for a bridge, a client or both.
//! Bridge-only setup writes a private invite. Client-only setup reads one.

use mirage_common::cli::{valid_bind, valid_destination};
use mirage_common::process_hardening::harden_process;
use mirage_cover::CoverBudget;
use mirage_crypto::ed25519_dalek::{Signer, SigningKey};
use mirage_crypto::x25519_dalek::{PublicKey, StaticSecret};
use mirage_discovery::invite::{MasterInvite, MAX_BOOTSTRAP_TOKENS};
use mirage_discovery::token::sign_token_jittered;
use mirage_discovery::wire::{transport_caps, Announcement, Endpoint, SIG_LEN};
use serde_json::json;
use std::io::{self, BufRead, Write};

#[path = "shared/outputs.rs"]
mod outputs;
use outputs::{write_outputs, Output};

// -- CSPRNG helpers ------------------------------------------------------------

fn rand_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    getrandom::fill(&mut s).expect("OS CSPRNG failed");
    s
}

fn hex_of(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as FmtWrite;
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

// -- Terminal prompt helpers ---------------------------------------------------

fn flush() {
    std::io::stdout().flush().expect("stdout flush");
}

fn colour_on() -> bool {
    use std::io::IsTerminal;
    let stdout = io::stdout();
    if !stdout.is_terminal()
        || std::env::var_os("NO_COLOR").is_some()
        || std::env::var_os("TERM").as_deref() == Some(std::ffi::OsStr::new("dumb"))
    {
        return false;
    }

    // A Windows console can be interactive yet print escape sequences literally.
    #[cfg(windows)]
    return winapi_util::console::mode(stdout).is_ok_and(console_supports_colour);
    #[cfg(not(windows))]
    true
}

#[cfg(windows)]
fn console_supports_colour(mode: u32) -> bool {
    const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    let required = ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    mode & required == required
}

fn paint(s: &str, code: &str) -> String {
    if colour_on() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

const C_AZURE: &str = "38;5;75";
const C_VIOLET: &str = "38;5;141";
const C_CREST: &str = "38;5;111";
const C_TEAL: &str = "38;5;43";
const C_AMBER: &str = "38;5;179";
const C_SLATE: &str = "38;5;103";
const C_TITLE: &str = "1;38;5;189";

fn banner() {
    println!();
    println!("      {}", paint("/\\", C_CREST));
    println!("     {}", paint("/  \\", C_CREST));
    println!(
        "    {}      {}",
        paint("/____\\", C_VIOLET),
        paint("M I R A G E", C_TITLE)
    );
    println!(
        "   {}    {}",
        paint("~~~~~~~~", C_AZURE),
        paint("censorship-resistance framework", C_SLATE)
    );
    println!("    {}", paint("\\    /", "38;5;60"));
    println!(
        "     {}     {}",
        paint("\\  /", "38;5;60"),
        paint("Don't be invisible. Be uninteresting.", C_SLATE)
    );
    println!("      {}", paint("\\/", "38;5;60"));
}

/// Print `question [default]: `, read a line.  Returns default if blank.
/// On EOF prints "\nAborted." and exits 1.
fn prompt_str(question: &str, default: &str) -> String {
    let stdin = io::stdin();
    let mut line = String::new();
    if default.is_empty() {
        print!("{question}: ");
    } else {
        print!("{question} [{default}]: ");
    }
    flush();
    match stdin.lock().read_line(&mut line) {
        Ok(0) => {
            println!("\nAborted.");
            std::process::exit(1);
        }
        Ok(_) => {
            let trimmed = line.trim().to_string();
            if trimmed.is_empty() {
                return default.to_string();
            }
            trimmed
        }
        Err(e) => {
            eprintln!("stdin error: {e}");
            std::process::exit(1);
        }
    }
}

/// Print `question [Y/n]:` or `[y/N]:`, parse y/n.  Re-prompts on junk.
fn prompt_yn(question: &str, default_yes: bool) -> bool {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    let stdin = io::stdin();
    loop {
        print!("{question} [{hint}]: ");
        flush();
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => {
                println!("\nAborted.");
                std::process::exit(1);
            }
            Ok(_) => {
                let t = line.trim().to_lowercase();
                if t.is_empty() {
                    return default_yes;
                }
                if t == "y" || t == "yes" {
                    return true;
                }
                if t == "n" || t == "no" {
                    return false;
                }
                println!("  Invalid - try again.");
            }
            Err(e) => {
                eprintln!("stdin error: {e}");
                std::process::exit(1);
            }
        }
    }
}

/// Print `question [default]: `, parse u64.  Re-prompts on invalid.
fn prompt_u64(question: &str, default: u64) -> u64 {
    let default_str = default.to_string();
    loop {
        let raw = prompt_str(question, &default_str);
        match raw.parse::<u64>() {
            Ok(v) => return v,
            Err(_) => println!("  Invalid - try again."),
        }
    }
}

fn prompt_positive(question: &str, default: u64, max: u64) -> u64 {
    loop {
        let value = prompt_u64(question, default);
        if (1..=max).contains(&value) {
            return value;
        }
        println!("  Enter a number from 1 to {max}.");
    }
}

/// Display one-based choices and return a zero-based index.
fn prompt_choice(title: &str, items: &[(&str, &str)], default_ix: usize) -> usize {
    println!();
    println!("{title}");
    for (i, (label, blurb)) in items.iter().enumerate() {
        println!("  {}. {:<16} {}", i + 1, label, blurb);
    }
    loop {
        let raw = prompt_str("Choice", &(default_ix + 1).to_string());
        match raw.trim().parse::<usize>() {
            Ok(v) if v >= 1 && v <= items.len() => return v - 1,
            _ => println!("  Pick 1-{}.", items.len()),
        }
    }
}

// -- Presentation -------------------------------------------------------------

const RULE: &str = "------------------------------------------------------------";

/// A numbered step header, so the operator always knows where they are.
fn section(step: u8, total: u8, title: &str) {
    println!();
    println!("{}", paint(RULE, C_SLATE));
    println!(
        "  {}  {}",
        paint(&format!("Step {step}/{total}"), C_AZURE),
        paint(title, C_TITLE)
    );
    println!("{}", paint(RULE, C_SLATE));
}

/// An indented explanatory line. Used to say WHY a question is being asked.
fn note(msg: &str) {
    println!("  {} {msg}", paint("*", C_SLATE));
}

fn warn_line(msg: &str) {
    println!("  {} {msg}", paint("!", C_AMBER));
}

/// Setup validates names offline. Only a deliberate diagnostic should contact
/// another host or send a DNS query from the operator's workstation.
fn prompt_hostname(question: &str) -> String {
    loop {
        let host = prompt_str(question, "");
        if mirage_common::cli::valid_hostname(&host) {
            return host;
        }
        warn_line("Enter a DNS hostname without a scheme, port or path.");
    }
}

fn prompt_optional_hostname(question: &str) -> Option<String> {
    loop {
        let host = prompt_str(question, "");
        if host.is_empty() {
            return None;
        }
        if mirage_common::cli::valid_hostname(&host) {
            return Some(host);
        }
        warn_line("Enter a DNS hostname without a scheme, port or path, or leave blank to skip.");
    }
}

// Match the checked Mbps-to-bps conversion in the client.
fn prompt_hysteria2_rate() -> u64 {
    prompt_positive("  Hysteria2 send rate (Mbps)", 100, u64::MAX / 1_000_000)
}

fn prompt_endpoint(question: &str, numeric_only: bool) -> String {
    loop {
        let endpoint = prompt_str(question, "");
        if valid_destination(&endpoint)
            && (!numeric_only || endpoint.parse::<std::net::SocketAddr>().is_ok())
        {
            return endpoint;
        }
        warn_line("Enter a reachable address with a nonzero port. Bracket IPv6 literals.");
    }
}

fn ok_line(msg: &str) {
    println!("  {} {msg}", paint("(ok)", C_TEAL));
}

// -- Deployment profiles ------------------------------------------------------

/// Presets determine which questions to ask.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Balanced,
    MaxReach,
    Stealth,
    BehindCdn,
    Custom,
}

/// What Proteus will cost, and whether to switch it on.
///
/// Asked as its own step because it is the single decision with the largest
/// effect on what users experience, and because its cost is invisible unless
/// somebody says it out loud: cover runs around the clock whether or not anyone
/// is using the tunnel, so the daily budget is ALSO the ceiling on throughput.
///
/// The default follows the profile the operator already chose - Stealth means
/// they asked for the lowest profile and should get it - rather than a blanket
/// yes or no. Turning it on silently would hand every user a tunnel two orders
/// of magnitude slower than they expect; leaving it off silently would withhold
/// the defence the tool is built around.
fn ask_proteus(profile: Profile) -> ProteusChoice {
    println!();
    note("Proteus schedules records while the session is open. Padding consumes bandwidth even when idle.");
    note("Both peers need matching settings. Scheduling does not guarantee anonymity or a particular throughput.");
    let want = prompt_yn(
        "Enable Proteus (traffic-shape cover)?",
        matches!(profile, Profile::Stealth),
    );
    if !want {
        return ProteusChoice {
            enabled: false,
            max_gb_day: None,
        };
    }
    note("The per-session budget is expressed as an average rate. At 5 Mbit/s the budget is 54 GB per connected day.");
    note("Payload capacity depends on the schedule, overhead and network. Unlimited removes the configured budget.");
    loop {
        let raw = prompt_str(
            "  Per-session bandwidth limit (Mbit/s, or 'unlimited')",
            "5",
        );
        let t = raw.trim().to_ascii_lowercase();
        if matches!(t.as_str(), "unlimited" | "none" | "off" | "uncapped") {
            println!("  -> unlimited: each session runs at whatever the captured cover carries.");
            return ProteusChoice {
                enabled: true,
                max_gb_day: Some(CoverBudget::Named("unlimited".to_string())),
            };
        }
        match t.parse::<f64>() {
            Ok(mbit) if mbit > 0.0 && mirage_cover::gb_day_from_mbit(mbit).is_finite() => {
                let gb = mirage_cover::gb_day_from_mbit(mbit);
                println!(
                    "  -> {mbit} Mbit/s per session = {gb:.1} GB per session-day \
                     ({:.2} GB/hour connected).",
                    gb / 24.0
                );
                if gb > 200.0 {
                    println!(
                        "     That is a large continuous bill. Multiply by your client count."
                    );
                }
                return ProteusChoice {
                    enabled: true,
                    max_gb_day: Some(CoverBudget::GbPerDay(gb)),
                };
            }
            _ => println!("  Enter a positive number of Mbit/s, or the word 'unlimited'."),
        }
    }
}

/// The operator's Proteus answer.
struct ProteusChoice {
    enabled: bool,
    max_gb_day: Option<CoverBudget>,
}

/// An invite can require matching framing. It cannot authorize networking
/// on the recipient's behalf. Obtain a separate answer for each machine.
fn ask_proteus_profile(role: &str) -> Option<String> {
    note("Automatic recording contacts external HTTPS sites directly at runtime.");
    note("Those sites can see this machine's public IP. A local trace library disables automatic recording.");
    if prompt_yn(&format!("Allow automatic recording on the {role}"), false) {
        return None;
    }
    loop {
        let path = prompt_str(&format!("  Local trace library path on the {role}"), "");
        if !path.is_empty() {
            return Some(path);
        }
        warn_line(
            "Provide the path on the destination machine. It must contain traces before startup.",
        );
    }
}

fn ask_profile() -> Profile {
    let ix = prompt_choice(
        "How should this bridge be tuned?",
        &[
            ("Balanced", "Reality + Hysteria2."),
            (
                "Max reach",
                "Multiple carriers, including optional DNS and CDN endpoints.",
            ),
            (
                "Stealth",
                "Reality only, with padding and a Proteus prompt.",
            ),
            (
                "Behind a CDN",
                "WebSocket + meek, for nginx / Cloudflare fronting.",
            ),
            ("Custom", "Ask me about every carrier individually."),
        ],
        0,
    );
    match ix {
        0 => Profile::Balanced,
        1 => Profile::MaxReach,
        2 => Profile::Stealth,
        3 => Profile::BehindCdn,
        _ => Profile::Custom,
    }
}

// -- Preflight ----------------------------------------------------------------

/// Check the things that otherwise fail *after* the operator has answered every
/// question and copied files to a server. Cheap here, expensive later.
fn preflight(bind: &str) {
    println!();
    println!("Preflight:");

    // Port actually bindable on this host?
    let Ok(addr) = bind.parse::<std::net::SocketAddr>() else {
        note("Hostnames are left unresolved during setup. Skipping the local port check.");
        return;
    };
    match std::net::TcpListener::bind(addr) {
        Ok(l) => {
            drop(l);
            ok_line("The local TCP port is available");
        }
        Err(e) => {
            let k = e.kind();
            if k == std::io::ErrorKind::AddrInUse {
                warn_line("The local TCP port is already in use.");
            } else if k == std::io::ErrorKind::PermissionDenied {
                warn_line("Permission denied when checking the local TCP port.");
            } else {
                warn_line(&format!("Could not open the local TCP listener ({k:?})."));
            }
        }
    }

    // Privileged port reminder even when the bind succeeded (e.g. running as root).
    if (1..1024).contains(&addr.port()) {
        note("A privileged port may need additional permissions on the server.");
    }
}

// -- Key generation ------------------------------------------------------------

struct BridgeKeys {
    op_sk: SigningKey,
    op_pk: [u8; 32],
    bridge_id_sk: SigningKey,
    bridge_ed_pk: [u8; 32],
    bridge_x_sk: [u8; 32],
    bridge_x_pk: [u8; 32],
    ss2022_psk_hex: Option<String>,
    /// Per-bridge secret QUIC-obfs key: embedded in the invite (ext 0x06) and
    /// written to the bridge config (`quic_obfs_secret_hex`), so QUIC
    /// obfuscation is secret-grade by default (invite holders only).
    obfs_secret: [u8; 32],
}

fn generate_bridge_keys(enable_ss2022: bool) -> BridgeKeys {
    let op_sk = SigningKey::from_bytes(&rand_seed());
    let op_pk = op_sk.verifying_key().to_bytes();

    let bridge_id_sk = SigningKey::from_bytes(&rand_seed());
    let bridge_ed_pk = bridge_id_sk.verifying_key().to_bytes();

    let bridge_x_sk_raw = StaticSecret::from(rand_seed());
    let bridge_x_pk = *PublicKey::from(&bridge_x_sk_raw).as_bytes();
    let bridge_x_sk = bridge_x_sk_raw.to_bytes();

    // NOTE: no Reality CertVerify signing key here. The bridge config this tool
    // writes runs Reality in the DEFAULT ephemeral mode: the bridge mints a
    // fresh per-boot cert and signs CertVerify with THAT cert's key, and the
    // client verifies against the cert SPKI on the wire. Baking a fixed pubkey
    // into the invite would orphan it (the ephemeral bridge never signs with
    // it), so every reality handshake would fail `CertVerify signature invalid`.
    // (mirage-keygen already learned this - see its invite comment.) A pinned
    // deployment is a separate opt-in that also writes reality_tls_mode=pinned +
    // reality_tls_signing_sk_hex to the bridge config.
    let ss2022_psk_hex = if enable_ss2022 {
        let mut psk = [0u8; 32];
        getrandom::fill(&mut psk).expect("OS CSPRNG failed");
        Some(hex_of(&psk))
    } else {
        None
    };

    BridgeKeys {
        op_sk,
        op_pk,
        bridge_id_sk,
        bridge_ed_pk,
        bridge_x_sk,
        bridge_x_pk,
        ss2022_psk_hex,
        obfs_secret: rand_seed(),
    }
}

// -- Bridge transport questions ------------------------------------------------

#[derive(Default)]
struct TransportChoices {
    reality: bool,
    reality_cover: String,
    hysteria2: bool,
    hysteria2_mbps: u64,
    ss2022: bool,
    ws: bool,
    /// CDN front domain for the meek carrier (client fronts through it). `Some`
    /// advertises the MEEK cap in the invite; the bridge serves meek on any
    /// authenticated HTTP POST, so no bridge flag is needed.
    meek_front_domain: Option<String>,
    /// WebRTC data-channel carrier (needs an HTTPS signaling broker).
    webrtc: bool,
    webrtc_signaling_host: String,
    webrtc_ice_servers: Vec<String>,
    /// MASQUE / HTTP-3 carrier - the session rides inside HTTP/3 DATA frames.
    masque: bool,
    masque_hostname: String,
    /// DNS-over-HTTPS carrier (client fronts through a public DoH provider).
    doh_front_domain: Option<String>,
    /// Full DNS tunnel. Last-resort carrier for networks where only DNS escapes.
    /// Needs a delegated domain whose NS record points at this bridge.
    dnstt_domain: Option<String>,
    /// VLESS framing (UUID auth) for interop with existing infrastructure.
    vless: bool,
    /// Multiplex many streams over one carrier connection.
    stream_mux: bool,
    shadow_target: Option<String>,
    pad_enabled: bool,
    pad_cbr: bool,
    pad_cbr_frame_bytes: usize,
    pad_cbr_interval_ms: u64,
}

/// Ask only what the chosen profile cannot infer.
///
/// A profile fixes the carrier *set*; anything that is deployment-specific and
/// genuinely unguessable (a cover domain, a CDN front, a delegated DNS zone) is
/// still asked, because a wrong default there is worse than a question.
fn ask_bridge_transports(profile: Profile) -> TransportChoices {
    let custom = profile == Profile::Custom;

    // Carrier set implied by the profile.
    let (mut reality, mut hysteria2, mut ss2022, mut ws, mut webrtc, mut masque, mut vless) =
        match profile {
            Profile::Balanced => (true, true, false, false, false, false, false),
            Profile::MaxReach => (true, true, true, true, true, true, false),
            Profile::Stealth => (true, false, false, false, false, false, false),
            Profile::BehindCdn => (false, false, false, true, false, false, false),
            Profile::Custom => (true, true, false, false, false, false, false),
        };
    let mut want_meek = matches!(profile, Profile::MaxReach | Profile::BehindCdn);
    let mut want_doh = profile == Profile::MaxReach;
    let mut want_dnstt = profile == Profile::MaxReach;
    // Preserve both daemons' effective defaults. Explicit custom choices,
    // including "no", must be written on both sides.
    let mut pad_enabled = true;
    let mut stream_mux = true;

    if custom {
        println!();
        println!("Carriers - each one is a different wire shape. More carriers = more");
        println!("ways through a hostile network, at the cost of a larger attack surface.");
        reality = prompt_yn("Reality TLS (looks like real HTTPS - recommended)", true);
        hysteria2 = prompt_yn(
            "Hysteria2 QUIC (same UDP port as TCP; looks like HTTP/3)",
            true,
        );
        masque = prompt_yn("MASQUE / HTTP-3 (session inside HTTP/3 DATA frames)", false);
        ss2022 = prompt_yn("Shadowsocks-2022 (opaque, fast)", false);
        ws = prompt_yn("WebSocket (HTTP upgrade - CDN/nginx friendly)", false);
        vless = prompt_yn(
            "VLESS framing (UUID auth; interop with existing setups)",
            false,
        );
        webrtc = prompt_yn("WebRTC data channel (looks like a video call)", false);
        want_meek = prompt_yn("meek (domain-fronted HTTP long-poll via a CDN)", false);
        want_doh = prompt_yn("DoH (carrier hidden in DNS-over-HTTPS)", false);
        want_dnstt = prompt_yn("dnstt (full DNS tunnel - last resort, slow)", false);
        stream_mux = prompt_yn("Stream multiplexing (many streams per connection)", true);
    } else {
        println!();
        note("Carrier set chosen by profile; you can edit bridge.json afterwards.");
    }

    // Deployment-specific values the profile cannot guess.
    let reality_cover = if reality {
        println!();
        note("Supply the hostname approved for this deployment. Setup does not contact it.");
        prompt_hostname("  Reality cover domain")
    } else {
        String::new()
    };

    let hysteria2_mbps = if hysteria2 && custom {
        prompt_hysteria2_rate()
    } else {
        100
    };

    let masque_hostname = if masque {
        prompt_hostname("  HTTP/3 hostname for this deployment")
    } else {
        String::new()
    };

    let meek_front_domain = if want_meek {
        println!();
        note("meek fronts through a CDN: clients connect to the CDN's domain, which");
        note("forwards to your bridge. Blocking it means blocking the whole CDN.");
        prompt_optional_hostname("  Operator-provided CDN domain (blank to skip)")
    } else {
        None
    };

    let doh_front_domain = if want_doh {
        prompt_optional_hostname("  Operator-provided DoH domain (blank to skip)")
    } else {
        None
    };

    let dnstt_domain = if want_dnstt {
        println!();
        note("dnstt needs a domain you control, with an NS record delegating a");
        note("subdomain to this bridge's IP. Leave blank to skip.");
        prompt_optional_hostname("  Delegated DNS zone (e.g. t.example.com)")
    } else {
        None
    };

    let (webrtc_signaling_host, webrtc_ice_servers) = if webrtc {
        let host = prompt_hostname("  WebRTC signaling host");
        let ice = prompt_str(
            "  STUN/TURN servers (comma-separated, blank for host candidates only)",
            "",
        );
        let ice_servers: Vec<String> = ice
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        (host, ice_servers)
    } else {
        (String::new(), Vec::new())
    };

    println!();
    note("A separate forwarding destination receives unrecognized connections.");
    note("When omitted, the bridge can still use the configured Reality endpoint.");
    let shadow_target = prompt_yn("Configure a separate forwarding destination", false)
        .then(|| prompt_endpoint("  Authorized destination (host:port)", false));

    // Traffic-shape concealment.
    if custom {
        println!();
        note("Padding and jitter change record sizes and timing and cost bandwidth.");
        note("Both peers must agree on padding. It offers no guarantee against identification.");
        pad_enabled = prompt_yn("Enable frame padding + timing jitter", pad_enabled);
    } else {
        note("Padding enabled by profile (clients must set pad_enabled too).");
    }
    let (pad_cbr, pad_cbr_frame_bytes, pad_cbr_interval_ms) = if pad_enabled && custom {
        if prompt_yn("  Constant-bitrate mode? (high bandwidth cost)", false) {
            let frame = prompt_u64("  CBR frame size (bytes)", 1024) as usize;
            let interval = prompt_u64("  CBR interval (ms)", 10);
            (true, frame, interval)
        } else {
            (false, 0, 0)
        }
    } else {
        (false, 0, 0)
    };

    TransportChoices {
        reality,
        reality_cover,
        hysteria2,
        hysteria2_mbps,
        ss2022,
        ws,
        meek_front_domain,
        webrtc,
        webrtc_signaling_host,
        webrtc_ice_servers,
        masque,
        masque_hostname,
        doh_front_domain,
        dnstt_domain,
        vless,
        stream_mux,
        shadow_target,
        pad_enabled,
        pad_cbr,
        pad_cbr_frame_bytes,
        pad_cbr_interval_ms,
    }
}

/// Human-readable list of the carriers this deployment actually turned on.
/// Single source of truth for both the pre-write review and the final summary.
fn active_transport_names(t: &TransportChoices) -> Vec<&'static str> {
    let mut active: Vec<&str> = Vec::new();
    if t.reality {
        active.push("reality");
    }
    if t.hysteria2 {
        active.push("hysteria2");
    }
    if t.masque {
        active.push("masque/h3");
    }
    if t.ss2022 {
        active.push("shadowsocks-2022");
    }
    if t.ws {
        active.push("websocket");
    }
    if t.vless {
        active.push("vless");
    }
    if t.meek_front_domain.is_some() {
        active.push("meek");
    }
    if t.doh_front_domain.is_some() {
        active.push("doh");
    }
    if t.dnstt_domain.is_some() {
        active.push("dnstt");
    }
    if t.webrtc {
        active.push("webrtc");
    }
    active
}

// -- Bridge config JSON builder ------------------------------------------------

fn build_bridge_config(
    bind: &str,
    keys: &BridgeKeys,
    transports: &TransportChoices,
    max_sessions: u64,
) -> serde_json::Value {
    let mut cfg = json!({
        "bind": bind,
        "bridge_x25519_sk_hex": hex_of(&keys.bridge_x_sk),
        "bridge_ed25519_pk_hex": hex_of(&keys.bridge_ed_pk),
        "bridge_ed25519_sk_hex": hex_of(&keys.bridge_id_sk.to_bytes()),
        "operator_ed25519_pk_hex": hex_of(&keys.op_pk),
        // Matches the obfs_secret embedded in the invite (ext 0x06): QUIC
        // obfuscation is secret-grade by default, synced across both outputs.
        "quic_obfs_secret_hex": hex_of(&keys.obfs_secret),
        "replay_capacity": 65536,
        "handshake_timeout_secs": 10,
        "max_concurrent_sessions": max_sessions,
        "socks5_connect_timeout_secs": 10,
        "allow_private_network_targets": false,
        "allow_loopback_targets": false,
    });

    let m = cfg.as_object_mut().unwrap();

    if transports.reality {
        m.insert("reality_enabled".to_string(), json!(true));
        m.insert(
            "reality_cover_addr".to_string(),
            json!(format!("{}:443", transports.reality_cover)),
        );
        m.insert(
            "reality_client_hello_timeout_secs".to_string(),
            json!(10u64),
        );
        m.insert("reality_cover_duration_cap_secs".to_string(), json!(30u64));
        // Fresh deployment: every invite this tool mints carries a probe_root, so
        // NO legacy-probe clients can exist for this brand-new bridge key. Reject
        // legacy probes from the start to close pubkey-only enumeration (the
        // daemon's rollover-safe default is the permissive `true`).
        m.insert("reality_probe_accept_legacy".to_string(), json!(false));
    }

    if transports.hysteria2 {
        m.insert("hysteria2_enabled".to_string(), json!(true));
        m.insert(
            "hysteria2_send_rate_mbps".to_string(),
            json!(transports.hysteria2_mbps),
        );
    }

    if let Some(ref psk) = keys.ss2022_psk_hex {
        m.insert("ss2022_psk_hex".to_string(), json!(psk));
    }

    if transports.ws {
        m.insert("ws_enabled".to_string(), json!(true));
    }

    // meek needs no bridge flag: the bridge serves it on any authenticated HTTP
    // POST that isn't WebSocket/DoH. The client's meek_front_domain + the invite
    // MEEK cap are what enable it end to end.

    if transports.webrtc {
        m.insert("webrtc_enabled".to_string(), json!(true));
        if !transports.webrtc_ice_servers.is_empty() {
            m.insert(
                "webrtc_ice_servers".to_string(),
                json!(transports.webrtc_ice_servers),
            );
        }
    }

    if transports.masque {
        m.insert("h3_enabled".to_string(), json!(true));
        if !transports.masque_hostname.is_empty() {
            m.insert("h3_hostname".to_string(), json!(transports.masque_hostname));
        }
    }

    if let Some(ref zone) = transports.dnstt_domain {
        m.insert("dnstt_enabled".to_string(), json!(true));
        m.insert("dnstt_domain".to_string(), json!(zone));
    }

    if transports.vless {
        // UUID-shaped auth token for the VLESS framing layer.
        m.insert(
            "vless_uuid_hex".to_string(),
            json!(hex_of(&rand_seed()[..16])),
        );
    }

    m.insert(
        "stream_mux_enabled".to_string(),
        json!(transports.stream_mux),
    );

    if let Some(ref tgt) = transports.shadow_target {
        m.insert("shadow_target".to_string(), json!(tgt));
    }

    m.insert("pad_enabled".to_string(), json!(transports.pad_enabled));
    if transports.pad_enabled && transports.pad_cbr {
        m.insert(
            "pad_cbr_frame_bytes".to_string(),
            json!(transports.pad_cbr_frame_bytes),
        );
        m.insert(
            "pad_cbr_interval_ms".to_string(),
            json!(transports.pad_cbr_interval_ms),
        );
    }

    cfg
}

// -- Invite / token minting ----------------------------------------------------

struct InviteParams {
    bootstrap_tokens: usize,
    token_ttl_hours: u64,
    invite_ttl_hours: u64,
}

fn announcement_caps(
    t: &TransportChoices,
    proteus: bool,
    relay: bool,
) -> Result<u32, &'static str> {
    use transport_caps::*;
    let mut caps = 0;
    for (enabled, bit) in [
        (t.reality, REALITY_V2),
        (t.hysteria2, HYSTERIA2),
        (t.masque, QUIC_MASQUE),
        (t.ss2022, SHADOWSOCKS_2022),
        (t.ws, WS_TUNNEL),
        (t.meek_front_domain.is_some(), MEEK),
        (t.doh_front_domain.is_some(), DOH_TUNNEL),
        (t.webrtc, WEBRTC),
        (t.vless, VLESS),
        (proteus, PROTEUS_REQUIRED),
        (relay, CIRCUIT_RELAY),
    ] {
        if enabled {
            caps |= bit;
        }
    }
    if caps & MASK_CARRIERS == 0 {
        return Err("An invite needs at least one carrier with an assigned capability bit. DNS tunnel alone has no bit in this wire version.");
    }
    if t.vless
        && (t.ws
            || t.meek_front_domain.is_some()
            || t.doh_front_domain.is_some()
            || t.dnstt_domain.is_some())
    {
        return Err("This combination could disclose the VLESS credential. The wizard does not configure an encrypted outer connection for every selected carrier.");
    }
    Ok(caps)
}

fn mint_invite(
    keys: &BridgeKeys,
    endpoint: Endpoint,
    params: &InviteParams,
    t_caps: u32,
) -> String {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let token_expires_at = now_unix + params.token_ttl_hours * 3600;
    let invite_expires_at = now_unix + params.invite_ttl_hours * 3600;

    let mut announcement = Announcement {
        issued_at: now_unix,
        expires_at: invite_expires_at,
        bridge_ed25519_pk: keys.bridge_ed_pk,
        bridge_x25519_pk: keys.bridge_x_pk,
        transport_caps: t_caps,
        endpoint,
        extra_endpoints: Vec::new(),
        signature: [0u8; SIG_LEN],
    };
    let mut ann_prefix = Vec::new();
    announcement.encode_signed_prefix(&mut ann_prefix);
    announcement.signature = keys.op_sk.sign(&ann_prefix).to_bytes();

    let n_tokens = params.bootstrap_tokens.min(MAX_BOOTSTRAP_TOKENS);
    let token_jitter = (params.token_ttl_hours * 3600) / 2;
    let tokens: Vec<_> = (0..n_tokens)
        .map(|_| {
            let tid = rand_seed();
            sign_token_jittered(
                tid,
                keys.bridge_ed_pk,
                token_expires_at,
                token_jitter,
                &keys.op_sk,
            )
        })
        .collect();

    // Forward-secure bootstrap tokens, minted automatically alongside the legacy
    // ones (dual-mint): a capable client presents an FS token, an older client
    // ignores the extension and uses the legacy tokens. cert_valid_until =
    // invite expiry so the epoch subkey lives exactly as long as the invite.
    let fs_tokens = mirage_discovery::token_fs::mint_fs_tokens(
        &keys.op_sk,
        keys.bridge_ed_pk,
        now_unix,
        invite_expires_at,
        token_expires_at,
        token_jitter,
        n_tokens,
    )
    .unwrap_or_else(|e| {
        eprintln!("fatal: fs token mint: {e}");
        std::process::exit(1);
    });

    let shared_salt = rand_seed();
    let claim_id = rand_seed();

    let invite = MasterInvite::new_with_extensions(
        keys.op_pk,
        shared_salt,
        now_unix,
        invite_expires_at,
        Vec::new(),
        tokens,
        Some(announcement),
        // tls_cert_verify_pk = None: ephemeral reality mode (see generate_bridge_keys).
        // The client verifies CertVerify against the bridge's per-boot cert SPKI.
        None,
        Some(claim_id),
        None,
        None,
        None, // port_hop - use mirage-keygen --port-base/--port-range to enable
    )
    .unwrap_or_else(|e| {
        eprintln!("fatal: invite build: {e}");
        std::process::exit(1);
    })
    .with_obfs_secret(keys.obfs_secret)
    // Reality anti-probe root, derived from the bridge's X25519 static secret so
    // the bridge re-derives the SAME value at runtime with no extra config.
    .with_probe_root(mirage_transport_reality::derive_probe_root(
        &keys.bridge_x_sk,
    ))
    .with_fs_bootstrap_tokens(fs_tokens);

    format!("mirage://{}", invite.encode_text())
}

// -- Client config JSON builder ------------------------------------------------

// Internal single-call helper: each parameter is a distinct CLI flag mapped 1:1
// into the client-config JSON. A params struct would add indirection without
// reducing the essential arity.
#[allow(clippy::too_many_arguments)]
fn build_client_config(
    local_bind: &str,
    invite_url: &str,
    reality: bool,
    reality_sni: &str,
    hysteria2: bool,
    hysteria2_mbps: u64,
    ss2022_psk_hex: Option<&str>,
    ws: bool,
    ws_path: &str,
    meek_front_domain: Option<&str>,
    webrtc_signaling_host: Option<&str>,
    webrtc_ice_servers: &[String],
    pad_enabled: bool,
    pad_cbr: bool,
    pad_cbr_frame_bytes: usize,
    pad_cbr_interval_ms: u64,
    nostr_relays: &[String],
    dns_discovery_apexes: &[String],
    dht_enabled: bool,
) -> serde_json::Value {
    let mut cfg = json!({
        "local_bind": local_bind,
        "invite": invite_url,
        "handshake_timeout_secs": 10,
    });

    let m = cfg.as_object_mut().unwrap();

    if reality {
        m.insert("reality_enabled".to_string(), json!(true));
        m.insert("reality_sni".to_string(), json!(reality_sni));
    }

    if hysteria2 {
        m.insert("hysteria2_enabled".to_string(), json!(true));
        m.insert(
            "hysteria2_send_rate_mbps".to_string(),
            json!(hysteria2_mbps),
        );
    }

    if let Some(psk) = ss2022_psk_hex {
        m.insert("ss2022_psk_hex".to_string(), json!(psk));
    }

    if ws {
        m.insert("ws_enabled".to_string(), json!(true));
        m.insert("ws_path".to_string(), json!(ws_path));
    }

    if let Some(front) = meek_front_domain {
        m.insert("meek_front_domain".to_string(), json!(front));
        m.insert("meek_path".to_string(), json!("/"));
    }

    if let Some(host) = webrtc_signaling_host {
        m.insert("webrtc_signaling_host".to_string(), json!(host));
        m.insert("webrtc_path".to_string(), json!("/webrtc/offer"));
        if !webrtc_ice_servers.is_empty() {
            m.insert("webrtc_ice_servers".to_string(), json!(webrtc_ice_servers));
        }
    }

    m.insert("pad_enabled".to_string(), json!(pad_enabled));
    if pad_enabled && pad_cbr {
        m.insert(
            "pad_cbr_frame_bytes".to_string(),
            json!(pad_cbr_frame_bytes),
        );
        m.insert(
            "pad_cbr_interval_ms".to_string(),
            json!(pad_cbr_interval_ms),
        );
    }

    if !nostr_relays.is_empty() {
        m.insert("nostr_relays".to_string(), json!(nostr_relays));
    }
    if !dns_discovery_apexes.is_empty() {
        m.insert(
            "dns_discovery_apexes".to_string(),
            json!(dns_discovery_apexes),
        );
    }
    if dht_enabled {
        // Fetch bridge announcements from the BitTorrent mainline DHT (BEP-44).
        // Empty bootstrap list = the mainline crate's built-in bootstrap nodes.
        m.insert("dht_enabled".to_string(), json!(true));
    }
    if !nostr_relays.is_empty() || !dns_discovery_apexes.is_empty() || dht_enabled {
        m.insert("discovery_interval_secs".to_string(), json!(300u64));
    }

    cfg
}

// -- Post-write summary printer ------------------------------------------------

fn print_summary(
    transports: &[&str],
    bridge_path: &str,
    client_path: Option<&str>,
    invite_path: Option<&str>,
    params: &InviteParams,
) {
    let sep = "-".repeat(57);
    println!();
    println!("{}", paint(&sep, C_SLATE));
    println!("  {}", paint("Mirage deployment configured.", "1;38;5;43"));
    println!();
    println!("  Transports: {}", transports.join(", "));
    println!("  Bridge configuration: {bridge_path}");
    if let Some(cp) = client_path {
        println!("  The private invite is stored in {cp}.");
    }
    if let Some(path) = invite_path {
        println!("  Private invite file: {path}");
    }
    println!(
        "  Tokens: {} x {} h validity (invite valid {} h from now)",
        params.bootstrap_tokens, params.token_ttl_hours, params.invite_ttl_hours
    );
    println!();
    println!("  Publishing requires a matching keygen.json. This wizard does not write it.");
    println!("  Running mirage-keygen separately creates a different identity.");

    println!();
    println!("  {}", paint("Next steps:", C_TITLE));
    println!("  1. Keep {bridge_path} private. Copy it to your server.");
    println!("     Check it offline with mirage-bridge {bridge_path} --check-config.");
    if let Some(cp) = client_path {
        println!("  2. Check the client file with mirage-client {cp} --check-config.");
        println!("     Send it privately to its intended user.");
    } else {
        println!("  2. Send the invite file and matching client settings privately.");
    }
    println!("{}", paint(&sep, C_SLATE));
}

// -- Output planning -----------------------------------------------------------

fn save_outputs(outputs: &[Output]) {
    let result = write_outputs(outputs, |path| {
        println!();
        warn_line(&format!("{} already exists.", path.display()));
        note("Replacing a bridge config invalidates its existing invites.");
        prompt_yn(&format!("  Overwrite {}?", path.display()), false)
    });
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

/// The operator can choose local filenames. Installed names stay fixed so
/// neither systemd nor the shell interprets the wizard's paths as directives.
fn install_command(source: &str, destination: &str, mode: u32) -> String {
    let quoted = source.replace('\'', "'\\''");
    format!("  sudo install -Dm{mode:o} -- '{quoted}' {destination}")
}

/// PID 1 reads the root-owned files on each start and supplies read-only
/// copies to the dynamic service user. Only the bridge gets the bridge config.
fn systemd_unit(bind: &str) -> String {
    let privileged = bind
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .is_some_and(|p| p < 1024);
    let caps = if privileged {
        "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE"
    } else {
        "CapabilityBoundingSet="
    };
    format!(
        "[Unit]\n\
         Description=Mirage bridge\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         # Requires systemd 251+ for the %d credentials directory.\n\
         LoadCredential=bridge.json:/etc/mirage/bridge.json\n\
         ExecStart=/usr/local/bin/mirage-bridge %d/bridge.json\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         DynamicUser=yes\n\
         StateDirectory=mirage\n\
         {caps}\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         PrivateDevices=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectControlGroups=yes\n\
         RestrictAddressFamilies=AF_INET AF_INET6\n\
         RestrictNamespaces=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        caps = caps,
    )
}

/// What `mirage-publish` needs to push TXT records with RFC 2136.
struct DnsUpdateCfg {
    server: String,
    zone: String,
    key_name: String,
    secret_b64: String,
}

/// Emit the epoch-rotated publishing timer, so announcements keep themselves
/// fresh instead of depending on an operator remembering to re-run a command.
///
/// A one-shot plus a timer rather than `mirage-publish --daemon`: the operator
/// SECRET key is then resident only for the seconds a publish takes, instead of
/// for the life of a long-running process. Whoever holds that key can forge
/// future announcements and redirect every client that discovers this bridge,
/// which is why the bridge daemon does not hold it and why this is a separate
/// unit an operator can place on a different host.
fn publish_units(
    relay_urls: &[String],
    dht_enabled: bool,
    dns: Option<&DnsUpdateCfg>,
) -> (String, &'static str) {
    let relay_flags: String = relay_urls.iter().map(|u| format!(" --relay {u}")).collect();
    let dht_flag = if dht_enabled { " --dht" } else { "" };
    // The secret goes in a 0600 file, NOT in ExecStart. A unit under
    // /etc/systemd/system is world-readable, and `--tsig-secret` would also put
    // the key in argv, where /proc/<pid>/cmdline exposes it (mode 444) to every
    // local user for the life of the process - hourly, under this timer.
    let (tsig_credential, dns_flags) = match dns {
        Some(d) => (
            "LoadCredential=tsig.key:/etc/mirage/tsig.key\n",
            format!(
                " --dns-server {} --dns-zone {} --tsig-name {} --tsig-secret-file %d/tsig.key",
                d.server, d.zone, d.key_name
            ),
        ),
        None => ("", String::new()),
    };
    let service = format!(
        "[Unit]\n\
         Description=Publish Mirage bridge announcement for the current epoch\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         # Requires systemd 251+ and a matching keygen.json supplied separately.\n\
         LoadCredential=keygen.json:/etc/mirage/keygen.json\n\
         {tsig_credential}\
         # --epochs defaults to 0,1 (current + next), so a late or skipped run\n\
         # still leaves a valid announcement covering the following hour.\n\
         ExecStart=/usr/local/bin/mirage-publish --from %d/keygen.json{dht}{relays}{dns}\n\
         DynamicUser=yes\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         PrivateDevices=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectControlGroups=yes\n\
         RestrictAddressFamilies=AF_INET AF_INET6\n\
         RestrictNamespaces=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         CapabilityBoundingSet=\n",
        dht = dht_flag,
        relays = relay_flags,
        dns = dns_flags,
    );
    // An epoch is unix_secs/3600, so boundaries land on the hour in UTC. The
    // `UTC` suffix is load-bearing: on a host at +05:30 an unqualified *:01:00
    // would fire 31 minutes into each epoch, and DST would shift it twice a year.
    // Built line by line rather than as one indented literal: a multi-line
    // string literal carries its own source indentation into the file, and
    // systemd treats a leading-whitespace line as a parse error.
    let timer = concat!(
        "[Unit]\n",
        "Description=Publish Mirage bridge announcement every discovery epoch (hourly)\n",
        "\n",
        "[Timer]\n",
        "OnCalendar=*-*-* *:01:00 UTC\n",
        "Persistent=true\n",
        "# Spread a fleet out so a relay does not see every bridge in a cohort\n",
        "# publish in the same second - itself a correlatable pattern.\n",
        "RandomizedDelaySec=90\n",
        "Unit=mirage-publish.service\n",
        "\n",
        "[Install]\n",
        "WantedBy=timers.target\n",
    );
    (service, timer)
}

fn setup_bridge_and_client(generate_client: bool) {
    let total_steps = 4;

    section(1, total_steps, "Where the bridge listens");
    note("The bind address is what the bridge opens locally. 0.0.0.0 means");
    note("'every interface', which is usually what you want on a server.");
    let bind = loop {
        let v = prompt_str("Bridge bind address (all interfaces)", "0.0.0.0:443");
        if valid_bind(&v) {
            break v;
        }
        println!("  Invalid - try again.");
    };
    preflight(&bind);

    // 2. Public address clients dial. Baked verbatim into the invite, so it MUST
    // be a routable destination - never the wildcard bind address (0.0.0.0 / ::).
    // The wildcard is a bind-only placeholder no client can connect to: hysteria2
    // refuses it ("invalid remote address"), and reality only limps through by the
    // OS routing 0.0.0.0 -> localhost on the same machine. Re-prompt until valid.
    let endpoint = loop {
        let public_raw = prompt_str("Public address clients will connect to", "same as bind");
        let candidate = if public_raw == "same as bind" || public_raw.is_empty() {
            bind.clone()
        } else {
            public_raw
        };
        if let Ok(endpoint) = Endpoint::parse_destination(&candidate) {
            break endpoint;
        }
        println!("  Enter a reachable hostname or IP address with a nonzero port. Wildcards are for listeners only.");
    };

    section(2, total_steps, "Transport settings");
    let profile = ask_profile();
    let transports = ask_bridge_transports(profile);

    if (transports.masque || transports.hysteria2) && bind.parse::<std::net::SocketAddr>().is_err()
    {
        eprintln!(
            "HTTP/3 and Hysteria2 require a numeric bridge bind address. Nothing was written."
        );
        std::process::exit(1);
    }
    section(3, total_steps, "Session bandwidth");
    let proteus = ask_proteus(profile);
    let bridge_profile = proteus
        .enabled
        .then(|| ask_proteus_profile("bridge"))
        .flatten();
    let client_profile = (proteus.enabled && generate_client)
        .then(|| ask_proteus_profile("client"))
        .flatten();

    section(4, total_steps, "Capacity and invite lifetime");
    let max_sessions = prompt_positive(
        "Max concurrent sessions",
        4096,
        tokio::sync::Semaphore::MAX_PERMITS as u64,
    );
    let n_tokens = prompt_positive(
        "Bootstrap tokens (client uses one per session until invite expires)",
        16,
        MAX_BOOTSTRAP_TOKENS as u64,
    ) as usize;
    // Leave room for conversion to seconds, the current epoch and expiry jitter.
    let max_hours = u64::MAX / 7200;
    let token_ttl_hours = prompt_positive("Token validity in hours", 24, max_hours);
    let invite_ttl_hours = prompt_positive("Invite validity in hours", 168, max_hours);

    // 4b. Announcement relay URLs - used only in the setup summary to
    //     generate the `mirage-publish --daemon` command for operators.
    //     The bridge itself never connects to Nostr; publishing stays on
    //     the operator's workstation where the signing key lives.
    println!();
    let publish_nostr = prompt_yn(
        "Configure Nostr relay URLs for auto-announcement publishing?",
        false,
    );
    let publish_relay_urls: Vec<String> = if publish_nostr {
        let raw = prompt_str("  Nostr relay WebSocket URLs (comma-separated)", "");
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        Vec::new()
    };

    // Mainline DHT (BEP-44): censorship-resistant discovery with no relay list to
    // block. Announcements are stored across the global BitTorrent DHT under the
    // per-epoch info-hash and fetched by clients with the operator pubkey. When
    // enabled, the client fetches from the DHT and the printed mirage-publish
    // command gets `--dht`. Public discovery requires an explicit choice.
    let dht_enabled = prompt_yn(
        "Use the public mainline DHT for publishing and discovery",
        false,
    );

    // 5. Output paths
    println!();
    let bridge_path = prompt_str("Write bridge config to", "bridge.json");
    let client_path = if generate_client {
        Some(prompt_str("Write client config to", "client.json"))
    } else {
        None
    };

    let invite_path = (!generate_client).then(|| {
        note("The invite grants access. Keep the file private.");
        prompt_str("Write the private invite to", "invite.txt")
    });

    // Multi-hop: does this bridge also relay circuits for other bridges? A relay
    // forwards an onion-wrapped cell to the next hop without being able to read
    // it, so no single bridge sees both who the user is and where they are going.
    println!();
    note("A relay-enabled bridge can act as a middle hop in a 3-hop circuit,");
    note("which requires the operator to configure and authorize its peers.");
    let relay_enabled = prompt_yn("Allow this bridge to relay circuits for others", false);

    let caps = announcement_caps(&transports, proteus.enabled, relay_enabled).unwrap_or_else(|e| {
        eprintln!("error: {e} Nothing was written.");
        std::process::exit(1)
    });
    if generate_client
        && caps & transport_caps::MASK_CARRIERS == transport_caps::SHADOWSOCKS_2022
        && transports.dnstt_domain.is_none()
    {
        eprintln!(
            "error: the client refuses SS-2022 as its only carrier by default. Nothing written."
        );
        std::process::exit(1);
    }

    // Generate key material
    let keys = generate_bridge_keys(transports.ss2022);

    // Mint invite
    let invite_params = InviteParams {
        bootstrap_tokens: n_tokens,
        token_ttl_hours,
        invite_ttl_hours,
    };
    let invite_url = mint_invite(&keys, endpoint, &invite_params, caps);

    // Build bridge config
    let mut bridge_cfg = build_bridge_config(&bind, &keys, &transports, max_sessions);
    if proteus.enabled {
        let m = bridge_cfg
            .as_object_mut()
            .expect("bridge config is an object");
        m.insert("proteus".to_string(), json!(true));
        if let Some(path) = &bridge_profile {
            m.insert("proteus_profile".into(), json!(path));
        }
        if let Some(b) = proteus.max_gb_day.as_ref() {
            m.insert(
                "proteus_max_gb_day".to_string(),
                serde_json::to_value(b).expect("cover budget serialises"),
            );
        }
    }
    if relay_enabled {
        bridge_cfg
            .as_object_mut()
            .expect("bridge config is an object")
            .insert("circuit_relay_enabled".to_string(), json!(true));
    }

    let mut outputs = Vec::new();
    if let Some(path) = &invite_path {
        outputs.push(Output::new(path, format!("{invite_url}\n")));
    }
    if let Some(cp) = &client_path {
        let client_cfg = build_client_config(
            "127.0.0.1:1080",
            &invite_url,
            transports.reality,
            &transports.reality_cover,
            transports.hysteria2,
            transports.hysteria2_mbps,
            keys.ss2022_psk_hex.as_deref(),
            transports.ws,
            "/",
            transports.meek_front_domain.as_deref(),
            if transports.webrtc_signaling_host.is_empty() {
                None
            } else {
                Some(transports.webrtc_signaling_host.as_str())
            },
            &transports.webrtc_ice_servers,
            transports.pad_enabled,
            transports.pad_cbr,
            transports.pad_cbr_frame_bytes,
            transports.pad_cbr_interval_ms,
            &[], // nostr_relays: operator fills in after deployment
            &[], // dns_discovery_apexes: operator fills in after deployment
            dht_enabled,
        );
        let mut client_cfg = client_cfg;
        {
            let m = client_cfg
                .as_object_mut()
                .expect("client config is an object");
            m.insert(
                "stream_mux_enabled".to_string(),
                json!(transports.stream_mux),
            );
            // Copy only paired settings, never the bridge's private identity.
            for key in ["h3_enabled", "h3_hostname", "vless_uuid_hex"] {
                if let Some(value) = bridge_cfg.get(key) {
                    m.insert(key.into(), value.clone());
                }
            }
            if let Some(ref doh) = transports.doh_front_domain {
                m.insert("doh_front_domain".to_string(), json!(doh));
            }
            if let Some(ref zone) = transports.dnstt_domain {
                m.insert("dnstt_enabled".to_string(), json!(true));
                m.insert("dnstt_domain".to_string(), json!(zone));
                let resolver = prompt_endpoint("DNS resolver for the client (IP:port)", true);
                m.insert("dnstt_resolver".to_string(), json!(resolver));
            }
            // Proteus is a PER-CONNECTION property both ends must agree on: the
            // session handshake runs inside the pacer, so a client without it
            // sends an unframed handshake to a peer reading frame headers and
            // the session dies with zero bytes. Writing it into the generated
            // client config is what stops the operator shipping a pair that
            // cannot talk to each other.
            if proteus.enabled {
                m.insert("proteus".to_string(), json!(true));
                if let Some(path) = &client_profile {
                    m.insert("proteus_profile".into(), json!(path));
                }
                if let Some(b) = proteus.max_gb_day.as_ref() {
                    m.insert(
                        "proteus_max_gb_day".to_string(),
                        serde_json::to_value(b).expect("cover budget serialises"),
                    );
                }
            }
            // Whole-device VPN. Always compiled into the client; this only flips
            // the runtime switch (it additionally needs CAP_NET_ADMIN, or
            // Administrator on Windows).
            println!();
            note("TUN mode routes the WHOLE device through Mirage - no per-app proxy");
            note("setup. It needs CAP_NET_ADMIN (Linux/macOS) or Administrator (Windows).");
            if prompt_yn("Enable whole-device VPN (TUN) in the client config", false) {
                m.insert("tun_enabled".to_string(), json!(true));
            }
        }
        outputs.push(Output::json(cp, &client_cfg));
    }

    println!();
    let unit_path = if prompt_yn("Also write a hardened systemd unit for this bridge", true) {
        let path = prompt_str("  Write unit to", "mirage-bridge.service");
        outputs.push(Output::new(&path, systemd_unit(&bind)));
        Some(path)
    } else {
        None
    };

    // The announcement is epoch-rotated: it expires every hour. Publishing it
    // once by hand is therefore a deployment that stops being discoverable
    // within the hour, which is the single easiest way to get this wrong. Offer
    // the timer here, while the operator's channel choices are still in hand.
    // DNS TXT can now ROTATE rather than being a hand-maintained static anchor,
    // but only against a server that accepts RFC 2136 updates - which is a
    // property of the operator's DNS, not something setup can detect.
    println!();
    note("DNS TXT discovery can publish itself if your DNS accepts RFC 2136");
    note("dynamic updates (BIND, Knot, PowerDNS, deSEC). Needs a TSIG key.");
    let dns_cfg = if prompt_yn("Publish announcements into a DNS zone you control", false) {
        let server = prompt_endpoint("  Authoritative server (host:port)", false);
        let zone = prompt_hostname("  Zone to update");
        let key_name = loop {
            let name = prompt_str("  TSIG key name", "");
            if mirage_common::cli::valid_hostname(&name.replace('_', "x")) {
                break name;
            }
            warn_line("Enter the TSIG key name as DNS labels.");
        };
        let secret_b64 = prompt_str("  TSIG secret (base64, hmac-sha256)", "");
        if secret_b64.trim().is_empty() {
            warn_line("no TSIG secret given - skipping DNS publishing");
            None
        } else {
            Some(DnsUpdateCfg {
                server,
                zone,
                key_name,
                secret_b64,
            })
        }
    } else {
        None
    };

    let mut publish_paths = None;
    if !publish_relay_urls.is_empty() || dht_enabled || dns_cfg.is_some() {
        println!();
        note("Publishing requires a matching keygen.json. This wizard does not write it.");
        note("The service and timer are templates for deployments that already have one.");
        if prompt_yn("Also write publisher templates for systemd 251+", false) {
            let svc_path = prompt_str("  Write publish unit to", "mirage-publish.service");
            let tmr_path = prompt_str("  Write publish timer to", "mirage-publish.timer");
            let (service, timer) =
                publish_units(&publish_relay_urls, dht_enabled, dns_cfg.as_ref());
            outputs.push(Output::new(&svc_path, service));
            outputs.push(Output::new(&tmr_path, timer));
            if let Some(d) = &dns_cfg {
                outputs.push(Output::new("tsig.key", format!("{}\n", d.secret_b64)));
            }
            publish_paths = Some((svc_path, tmr_path));
        }
    }

    // Replace the bridge identity last, so an earlier I/O failure cannot
    // invalidate existing invites.
    outputs.push(Output::json(&bridge_path, &bridge_cfg));

    // Review before anything touches the disk.
    println!();
    println!("{RULE}");
    println!("  Review");
    println!("{RULE}");
    println!(
        "  Listener       {}",
        mirage_common::cli::listener_scope(&bind)
    );
    println!(
        "  Carriers       {}",
        active_transport_names(&transports).join(", ")
    );
    println!(
        "  Separate forwarding destination   {}",
        if transports.shadow_target.is_some() {
            "yes"
        } else {
            "no"
        }
    );
    println!(
        "  Public DHT discovery              {}",
        if dht_enabled { "yes" } else { "no" }
    );
    if proteus.enabled {
        println!(
            "  Bridge automatic recording        {}",
            if bridge_profile.is_none() {
                "yes"
            } else {
                "no"
            }
        );
        if generate_client {
            println!(
                "  Client automatic recording        {}",
                if client_profile.is_none() {
                    "yes"
                } else {
                    "no"
                }
            );
        }
    }
    println!(
        "  Padding        {}",
        if transports.pad_enabled { "on" } else { "off" }
    );
    println!(
        "  Stream mux     {}",
        if transports.stream_mux { "on" } else { "off" }
    );
    println!(
        "  Relays circuits {}",
        if relay_enabled { "yes" } else { "no" }
    );
    for output in &outputs {
        println!("  Writing        {}", output.path.display());
    }
    println!();
    if !prompt_yn("Write these files?", true) {
        println!("Nothing written. Re-run mirage-setup to start over.");
        std::process::exit(0);
    }

    save_outputs(&outputs);

    if let Some(unit_path) = unit_path {
        ok_line(&format!("{unit_path} written"));
        note("Install on a host with systemd 251 or newer:");
        note(&install_command(
            &bridge_path,
            "/etc/mirage/bridge.json",
            0o600,
        ));
        note(&install_command(
            &unit_path,
            "/etc/systemd/system/mirage-bridge.service",
            0o644,
        ));
        note("  sudo systemctl daemon-reload && sudo systemctl enable --now mirage-bridge");
        note("The service reads a read-only snapshot. Edit /etc/mirage/bridge.json");
        note("and restart mirage-bridge to apply changes.");
    }

    if let Some((svc_path, tmr_path)) = &publish_paths {
        ok_line(&format!("{svc_path} + {tmr_path} templates written"));
        if dns_cfg.is_some() {
            note("tsig.key written. Keep this secret file private.");
        }
        note("Only install these templates for a deployment with an existing matching");
        note("keygen.json containing the operator secret. This wizard does not write it.");
        note("Use a separate operator host with systemd 251 or newer.");
        note(&install_command(
            "keygen.json",
            "/etc/mirage/keygen.json",
            0o600,
        ));
        if dns_cfg.is_some() {
            note(&install_command("tsig.key", "/etc/mirage/tsig.key", 0o600));
        }
        note(&install_command(
            svc_path,
            "/etc/systemd/system/mirage-publish.service",
            0o644,
        ));
        note(&install_command(
            tmr_path,
            "/etc/systemd/system/mirage-publish.timer",
            0o644,
        ));
        note("Verify the deployment matches keygen.json before enabling the timer.");
    }

    // Collect active transport names for summary
    let active = active_transport_names(&transports);

    print_summary(
        &active,
        &bridge_path,
        client_path.as_deref(),
        invite_path.as_deref(),
        &invite_params,
    );
}

/// Match the client's offline checks before requesting any further details.
/// Keep diagnostics independent of the pasted invite, which contains secrets.
fn import_capabilities(url: &str, now: u64) -> Result<u32, &'static str> {
    let invite = url
        .strip_prefix("mirage://")
        .and_then(|text| MasterInvite::decode_text(text).ok())
        .ok_or("Cannot decode this invite. Paste the complete mirage:// URL.")?;
    if !invite.is_valid_at(now) {
        return Err("Invite expired or not yet valid. Check your clock and the invite lifetime.");
    }
    let ann = invite
        .bootstrap_announcement
        .ok_or("Invite has no bootstrap announcement.")?;
    ann.verify(&invite.operator_ed25519_pk)
        .map_err(|_| "Cannot verify the bootstrap announcement signature.")?;
    if invite.bootstrap_tokens.is_empty() && invite.fs_bootstrap_tokens.is_empty() {
        return Err("Invite has no bootstrap tokens.");
    }
    Ok(ann.transport_caps)
}

fn setup_client_from_invite() {
    // 1. Invite URL
    let (invite_url, requires_proteus) = loop {
        let v = prompt_str("Paste invite URL (mirage://...)", "");
        if v.is_empty() {
            eprintln!("error: invite URL is required");
            std::process::exit(1);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        match import_capabilities(&v, now) {
            Ok(caps) => break (v, caps & transport_caps::PROTEUS_REQUIRED != 0),
            Err(message) => warn_line(message),
        }
    };

    // 2. Local bind
    let local_bind = loop {
        let v = prompt_str("Local SOCKS5 bind address", "127.0.0.1:1080");
        if valid_bind(&v) {
            break v;
        }
        println!("  Invalid - try again.");
    };

    // 3. Transport questions
    println!();
    let reality = prompt_yn("Enable Reality TLS", true);
    let reality_sni = if reality {
        prompt_hostname("  Reality hostname from the bridge operator")
    } else {
        String::new()
    };

    let hysteria2 = prompt_yn("Enable Hysteria2 QUIC", false);
    let hysteria2_mbps = if hysteria2 {
        prompt_hysteria2_rate()
    } else {
        100
    };

    let ss2022 = prompt_yn("Enable Shadowsocks-2022", false);
    let ss2022_psk_hex: Option<String> = if ss2022 {
        let psk = prompt_str("  SS-2022 PSK hex (from bridge operator)", "");
        if psk.len() != 64 || !psk.bytes().all(|b| b.is_ascii_hexdigit()) {
            eprintln!("error: SS-2022 requires a 32-byte hex key");
            std::process::exit(1);
        }
        Some(psk)
    } else {
        None
    };

    let ws = prompt_yn("Enable WebSocket", false);
    let ws_path = if ws {
        prompt_str("  WebSocket path", "/")
    } else {
        "/".to_string()
    };

    let meek_front_domain = if prompt_yn("Enable meek (CDN-fronted HTTP long-poll)", false) {
        prompt_optional_hostname("  CDN front domain (Host header, from bridge operator)")
    } else {
        None
    };

    let webrtc_signaling_host = if prompt_yn("Enable WebRTC (DTLS-SCTP data channel)", false) {
        prompt_optional_hostname("  Signaling broker host (from bridge operator)")
    } else {
        None
    };
    let webrtc_ice_servers: Vec<String> = if webrtc_signaling_host.is_some() {
        prompt_str(
            "  STUN/TURN servers (comma-separated, blank for host candidates only)",
            "",
        )
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
    } else {
        Vec::new()
    };

    if !reality
        && !hysteria2
        && !ws
        && meek_front_domain.is_none()
        && webrtc_signaling_host.is_none()
    {
        if ss2022_psk_hex.is_some() {
            eprintln!("error: the client refuses SS-2022 as its only carrier by default. Nothing written.");
        } else {
            eprintln!("error: select at least one carrier for the client. Nothing written.");
        }
        std::process::exit(1);
    }

    let pad_enabled = prompt_yn(
        "Enable frame-padding (must match bridge's pad_enabled setting)",
        true,
    );
    let (pad_cbr, pad_cbr_frame_bytes, pad_cbr_interval_ms) = if pad_enabled {
        let cbr = prompt_yn(
            "  Use CBR mode? (constant bitrate - must match bridge)",
            false,
        );
        if cbr {
            let frame = prompt_u64("  CBR frame size in bytes", 1024) as usize;
            let interval = prompt_u64("  CBR interval in ms", 10);
            (true, frame, interval)
        } else {
            (false, 0, 0)
        }
    } else {
        (false, 0, 0)
    };

    // Dynamic discovery: lets the client find new bridge IPs without manual config.
    // Nostr is the primary channel; DNS TXT is the channel of last resort (works
    // even when WebSocket/Nostr connections are blocked by the censor).
    let nostr_enabled = prompt_yn(
        "Enable Nostr discovery? (auto-fetches new bridge addresses from Nostr relays)",
        false,
    );
    let nostr_relays: Vec<String> = if nostr_enabled {
        let raw = prompt_str("  Nostr relay WebSocket URLs (comma-separated)", "");
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        Vec::new()
    };
    let dns_enabled = prompt_yn(
        "Enable DNS TXT discovery? (channel of last resort - works even when Nostr is blocked)",
        false,
    );
    let dns_discovery_apexes: Vec<String> = if dns_enabled {
        let raw = prompt_str(
            "  DNS apex zones (comma-separated, e.g. bridges.example.com)",
            "",
        );
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        Vec::new()
    };
    let dht_enabled = prompt_yn("Enable discovery through the public mainline DHT", false);

    // 4. Output path
    println!();
    let client_path = prompt_str("Write client config to", "client.json");

    // Build and write
    let mut client_cfg = build_client_config(
        &local_bind,
        &invite_url,
        reality,
        &reality_sni,
        hysteria2,
        hysteria2_mbps,
        ss2022_psk_hex.as_deref(),
        ws,
        &ws_path,
        meek_front_domain.as_deref(),
        webrtc_signaling_host.as_deref(),
        &webrtc_ice_servers,
        pad_enabled,
        pad_cbr,
        pad_cbr_frame_bytes,
        pad_cbr_interval_ms,
        &nostr_relays,
        &dns_discovery_apexes,
        dht_enabled,
    );
    if requires_proteus {
        note("The invite requires Proteus. Confirm its settings with the bridge operator.");
        client_cfg["proteus"] = json!(true);
        if let Some(path) = ask_proteus_profile("client") {
            client_cfg["proteus_profile"] = json!(path);
        }
    }
    save_outputs(&[Output::json(&client_path, &client_cfg)]);

    println!("\nDone. Written: {client_path}");
    println!();
    println!("  To connect: mirage-client {client_path}");
    println!(
        "  SOCKS5 listener scope: {}",
        mirage_common::cli::listener_scope(&local_bind)
    );
}

// -- Entry point ---------------------------------------------------------------

fn main() {
    // Handle non-interactive requests before prompting or preparing outputs.
    // A misplaced command argument may contain a private invite.
    let mut args = std::env::args_os().skip(1);
    if let Some(flag) = args.next() {
        match (flag.to_str(), args.next()) {
            (Some("--version" | "-V"), None) => {
                println!("mirage-setup {}", env!("CARGO_PKG_VERSION"));
            }
            (Some("--help" | "-h"), None) => {
                println!(
                    "mirage-setup {}\n\nUsage: mirage-setup [--help | --version]\n\n\
                     Run without arguments for the interactive setup wizard.\n\
                     Choose a new deployment, bridge only, or client from invite.\n\
                     Review output paths before saving. Keep the generated files private.",
                    env!("CARGO_PKG_VERSION")
                );
            }
            _ => {
                eprintln!("Unexpected arguments. Run mirage-setup --help for usage.");
                std::process::exit(2);
            }
        }
        return;
    }

    if let Err(e) = harden_process() {
        eprintln!("fatal: harden_process: {e}");
        std::process::exit(2);
    }

    banner();
    println!();
    println!("  Create configuration files and print the commands to run them.");
    println!("  {}", paint("Press Ctrl+C to cancel.", C_SLATE));
    println!();
    println!("  {}", paint("What are you setting up?", C_TITLE));
    println!("  1. New deployment  - generate bridge.json + client.json");
    println!("  2. Bridge only     - generate bridge.json and a private invite file");
    println!("  3. Client only     - generate client.json (you have an invite URL)");

    let choice = loop {
        let v = prompt_str("Choice", "1");
        match v.trim() {
            "1" => break 1u8,
            "2" => break 2u8,
            "3" => break 3u8,
            _ => println!("  Invalid - try again."),
        }
    };

    match choice {
        1 => setup_bridge_and_client(true),
        2 => setup_bridge_and_client(false),
        3 => setup_client_from_invite(),
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn console_colour_requires_processed_output_and_vt() {
        for mode in [0, 1, 3, 4, 6] {
            assert!(!console_supports_colour(mode));
        }
        for mode in [5, 7, 15] {
            assert!(console_supports_colour(mode));
        }
    }

    #[test]
    fn invite_flags_describe_the_selected_carriers_without_inventing_one() {
        use transport_caps::*;
        let mut t = TransportChoices {
            dnstt_domain: Some("zone.example".into()),
            ..Default::default()
        };
        assert!(announcement_caps(&t, true, true).is_err());
        t.masque = true;
        assert_eq!(
            announcement_caps(&t, true, true),
            Ok(QUIC_MASQUE | PROTEUS_REQUIRED | CIRCUIT_RELAY)
        );
        t.vless = true;
        assert!(announcement_caps(&t, false, false).is_err());
        t.dnstt_domain = None;
        assert_eq!(announcement_caps(&t, false, false), Ok(QUIC_MASQUE | VLESS));
        t.ws = true;
        assert!(announcement_caps(&t, false, false).is_err());
    }

    #[test]
    fn declining_last_overwrite_preserves_all_files() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = dir.path().join("bridge.json");
        let client = dir.path().join("client.json");
        let unit = dir.path().join("mirage-bridge.service");
        std::fs::write(&bridge, "old identity").unwrap();
        std::fs::write(&client, "old invite").unwrap();
        let outputs = [
            Output::new(&bridge, "new identity"),
            Output::new(&unit, "new unit"),
            Output::new(&client, "new invite"),
        ];
        let mut prompts = Vec::new();
        let result = write_outputs(&outputs, |path| {
            prompts.push(path.to_owned());
            path != client.as_path()
        });
        assert!(result.unwrap_err().contains("Nothing written"));
        assert_eq!(prompts, [bridge.clone(), client.clone()]);
        assert_eq!(std::fs::read_to_string(&bridge).unwrap(), "old identity");
        assert_eq!(std::fs::read_to_string(&client).unwrap(), "old invite");
        assert!(!unit.exists());
    }

    #[test]
    fn rejects_aliased_or_invalid_destinations_before_any_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = dir.path().join("bridge.json");
        std::fs::write(&bridge, "old identity").unwrap();
        let client = dir.path().join("client.json");
        let nested = dir.path().join("nested");
        std::fs::create_dir(&nested).unwrap();
        for invalid in [
            bridge.clone(),
            nested.join("../client.json"),
            nested,
            dir.path().join("missing/timer"),
        ] {
            let outputs = [
                Output::new(&bridge, "new identity"),
                Output::new(&client, "new invite"),
                Output::new(invalid, "service"),
            ];
            let result = write_outputs(&outputs, |_| panic!("must validate all paths first"));
            assert!(result.unwrap_err().contains("Nothing written"));
            assert!(!client.exists());
            assert_eq!(std::fs::read_to_string(&bridge).unwrap(), "old identity");
        }
    }

    #[test]
    fn staging_failure_keeps_existing_files_and_removes_temporary_files() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = dir.path().join("bridge.json");
        let nested = dir.path().join("client");
        std::fs::write(&bridge, "old identity").unwrap();
        std::fs::create_dir(&nested).unwrap();
        let outputs = [
            Output::new(&bridge, "new identity"),
            Output::new(nested.join("client.json"), "new invite"),
        ];
        let result = write_outputs(&outputs, |_| {
            // Simulate a second destination becoming unavailable during review.
            std::fs::remove_dir(&nested).unwrap();
            true
        });
        assert!(result.unwrap_err().contains("Nothing written"));
        assert_eq!(std::fs::read_to_string(bridge).unwrap(), "old identity");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn newly_created_destination_during_review_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = dir.path().join("bridge.json");
        let key = dir.path().join("tsig.key");
        std::fs::write(&bridge, "old identity").unwrap();
        let outputs = [
            Output::new(&bridge, "new identity"),
            Output::new(&key, "new key"),
        ];
        let result = write_outputs(&outputs, |_| {
            std::fs::write(&key, "other key").unwrap();
            true
        });
        assert!(result.unwrap_err().contains("Nothing written"));
        assert_eq!(std::fs::read_to_string(&bridge).unwrap(), "old identity");
        assert_eq!(std::fs::read_to_string(&key).unwrap(), "other key");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_dangling_links_and_symlinked_parent_aliases() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let unit = dir.path().join("bridge.service");
        let link = dir.path().join("link");
        let dangling = dir.path().join("tsig.key");
        symlink(dir.path(), &link).unwrap();
        symlink(&unit, &dangling).unwrap();
        for invalid in [dangling, link.join("bridge.service")] {
            let outputs = [Output::new(&unit, "service"), Output::new(invalid, "key")];
            assert!(write_outputs(&outputs, |_| true).is_err());
            assert!(!unit.exists());
        }
    }

    #[test]
    fn approved_outputs_replace_existing_files_and_create_new_ones() {
        let dir = tempfile::tempdir().unwrap();
        let unit = dir.path().join("bridge.service");
        let config = dir.path().join("bridge.json");
        std::fs::write(&unit, "old unit").unwrap();
        let cfg = json!({ "bind": "127.0.0.1:8181" });
        let outputs = [
            Output::new(&unit, systemd_unit("127.0.0.1:8181")),
            Output::json(config.to_str().unwrap(), &cfg),
        ];
        let mut prompts = Vec::new();
        write_outputs(&outputs, |path| {
            prompts.push(path.to_owned());
            true
        })
        .unwrap();
        assert_eq!(prompts, [unit.clone()]);
        assert_eq!(std::fs::read_to_string(unit).unwrap(), outputs[0].contents);
        assert_eq!(
            std::fs::read_to_string(config).unwrap(),
            serde_json::to_string_pretty(&cfg).unwrap()
        );
    }

    #[test]
    fn bridge_unit_uses_private_config_and_fixed_install_names() {
        let unit = systemd_unit("0.0.0.0:443");
        for line in [
            "LoadCredential=bridge.json:/etc/mirage/bridge.json",
            "ExecStart=/usr/local/bin/mirage-bridge %d/bridge.json",
            "DynamicUser=yes",
            "StateDirectory=mirage",
            "ProtectSystem=strict",
            "AmbientCapabilities=CAP_NET_BIND_SERVICE",
        ] {
            assert!(unit.lines().any(|l| l == line), "missing {line} in {unit}");
        }
        assert!(!unit.contains("keygen.json"));
        assert!(!unit.contains("tsig.key"));
        assert!(!systemd_unit("0.0.0.0:8443").contains("CAP_NET_BIND_SERVICE"));
        assert_eq!(
            install_command(
                "deploy/Chris's bridge.json",
                "/etc/mirage/bridge.json",
                0o600
            ),
            "  sudo install -Dm600 -- 'deploy/Chris'\\''s bridge.json' /etc/mirage/bridge.json"
        );
    }

    /// The units are the whole automation: if the channel flags or the calendar
    /// are wrong, announcements silently stop rotating and the bridge quietly
    /// stops being discoverable an hour later. Nothing else catches that.
    #[test]
    fn publish_units_carry_the_operators_channels_and_a_utc_calendar() {
        let (s, t) = publish_units(
            &[
                "wss://relay.damus.io".to_string(),
                "wss://nos.lol".to_string(),
            ],
            true,
            None,
        );

        // Every channel the operator chose has to reach the command line, or the
        // timer runs forever publishing to somewhere they did not ask for.
        assert!(
            s.lines()
                .any(|line| line == "LoadCredential=keygen.json:/etc/mirage/keygen.json"),
            "{s}"
        );
        assert!(
            s.contains("ExecStart=/usr/local/bin/mirage-publish --from %d/keygen.json"),
            "{s}"
        );
        assert!(s.contains("DynamicUser=yes"), "{s}");
        assert!(!s.contains("bridge.json"), "{s}");
        assert!(!s.contains("tsig.key"), "{s}");
        assert!(s.contains(" --dht"), "DHT flag missing: {s}");
        assert!(s.contains("--relay wss://relay.damus.io"), "{s}");
        assert!(
            s.contains("--relay wss://nos.lol"),
            "second relay dropped: {s}"
        );

        // One-shot, not a daemon: the operator secret is then resident for the
        // seconds a publish takes rather than the life of a process.
        assert!(s.contains("Type=oneshot"), "{s}");
        assert!(
            !s.contains("--daemon"),
            "a timer must not also daemonise: {s}"
        );

        // An epoch is unix_secs/3600, so boundaries are on the UTC hour. Without
        // the suffix a +05:30 host fires 31 minutes into the epoch, and a DST
        // host drifts by an hour twice a year.
        assert!(
            t.contains("OnCalendar=*-*-* *:01:00 UTC"),
            "calendar must be UTC-qualified: {t}"
        );
        assert!(
            t.contains("Persistent=true"),
            "must catch up after downtime: {t}"
        );
        assert!(t.contains("Unit=mirage-publish.service"), "{t}");

        // STRUCTURE, not just substrings. A multi-line Rust literal drags its own
        // source indentation into the file, and systemd rejects a line that starts
        // with whitespace - which a `contains` check waves straight through. This
        // shipped broken once for exactly that reason.
        for (label, body) in [("service", s.as_str()), ("timer", t)] {
            for (n, line) in body.lines().enumerate() {
                assert!(
                    line.is_empty() || !line.starts_with(char::is_whitespace),
                    "{label} line {} starts with whitespace - systemd will not parse it: {line:?}",
                    n + 1
                );
            }
            assert!(
                body.starts_with("[Unit]\n"),
                "{label} must open with a section header: {body}"
            );
        }

        // A bridge with no Nostr relays must not get an empty --relay.
        let (s, _) = publish_units(&[], true, None);
        assert!(!s.contains("--relay"), "no relays configured: {s}");
        assert!(s.contains(" --dht"), "{s}");

        // DNS TXT rotates only if every flag reaches the command line. A missing
        // --tsig-secret makes mirage-publish exit fatally, so the timer would run
        // hourly and never publish anything.
        let (s, _) = publish_units(
            &[],
            false,
            Some(&DnsUpdateCfg {
                server: "127.0.0.1:53".to_string(),
                zone: "example.org".to_string(),
                key_name: "mirage-key.".to_string(),
                secret_b64: "c2VjcmV0".to_string(),
            }),
        );
        for want in [
            "--dns-server 127.0.0.1:53",
            "--dns-zone example.org",
            "--tsig-name mirage-key.",
            "LoadCredential=tsig.key:/etc/mirage/tsig.key\n",
            "--tsig-secret-file %d/tsig.key",
        ] {
            assert!(s.contains(want), "missing {want} in: {s}");
        }
        // The secret itself must NEVER reach the unit: a unit under
        // /etc/systemd/system is world-readable, and `--tsig-secret` would also
        // put it in argv where /proc/<pid>/cmdline (mode 444) exposes it.
        assert!(
            !s.contains("c2VjcmV0"),
            "the TSIG secret leaked into the unit file: {s}"
        );
        assert!(
            !s.contains("--tsig-secret "),
            "argv form must not be used: {s}"
        );

        // And the key file itself must be 0600 from the moment it exists - a
        // write-then-chmod leaves a world-readable window that is all a local
        // attacker watching the directory needs.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempfile::tempdir().unwrap();
            let keyfile = dir.path().join("tsig.key");
            std::fs::write(&keyfile, "old secret").unwrap();
            std::fs::set_permissions(&keyfile, std::fs::Permissions::from_mode(0o644)).unwrap();
            write_outputs(&[Output::new(&keyfile, "c2VjcmV0\n")], |_| true).unwrap();
            let mode = std::fs::metadata(&keyfile)
                .expect("key file written")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "TSIG key file must be 0600, got {mode:o}");
            let body = std::fs::read_to_string(&keyfile).expect("readable");
            assert_eq!(body.trim(), "c2VjcmV0");
        }
    }
}
