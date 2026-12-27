//! Exercise the wizard and the bridge as shipped. All inputs are temporary
//! and the only listener is on loopback.

use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use base64::Engine as _;
use mirage_discovery::invite::{MasterInvite, MAX_ECH_CONFIG_BYTES};
use mirage_discovery::wire::{transport_caps, Endpoint};

#[test]
fn redirected_setup_prompts_are_plain_text() {
    let dir = tempfile::tempdir().unwrap();
    let mut wizard = Command::new(env!("CARGO_BIN_EXE_mirage-setup"))
        .current_dir(dir.path())
        .env_remove("NO_COLOR")
        .env("TERM", "xterm-256color")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Select the first option, then close input at the address prompt.
    wizard.stdin.take().unwrap().write_all(b"1\n").unwrap();
    let result = wizard.wait_with_output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("What are you setting up?"));
    assert!(text.contains("Bridge bind address"));
    assert!(!text.contains('\x1b'));
    assert!(result.stderr.is_empty());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn setup_information_never_prompts_writes_or_echoes_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_mirage-setup"))
            .current_dir(dir.path())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    for flag in ["--version", "-V"] {
        let result = invoke(&[flag]);
        assert!(result.status.success());
        assert_eq!(
            String::from_utf8(result.stdout).unwrap().trim(),
            concat!("mirage-setup ", env!("CARGO_PKG_VERSION"))
        );
    }
    for flag in ["--help", "-h"] {
        let result = invoke(&[flag]);
        assert!(result.status.success());
        assert!(String::from_utf8_lossy(&result.stdout).contains("Usage: mirage-setup"));
    }
    for args in [
        &["mirage://private-canary"][..],
        &["--help", "private-canary"],
    ] {
        let result = invoke(args);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("private-canary"));
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

fn setup(dir: &Path, address: &str, approvals: &[&str]) -> Output {
    // A custom profile with only Hysteria2 and explicit mux/padding opt-outs.
    let answers = [
        "1",
        address,
        "",
        "5", // new pair, same public address, custom
        "n",
        "y",
        "n",
        "n",
        "n",
        "n",
        "n",
        "n",
        "n",
        "n", // carriers
        "n",
        "100",
        "n",
        "n",
        "n", // mux, rate, decoy, padding, Proteus
        "64",
        "2",
        "24",
        "168", // session count, tokens and lifetimes
        "n",
        "n",
        "bridge.json",
        "client.json", // discovery and destinations
        "n",
        "n",
        "n",
        "n",
        "y", // relay, TUN, unit, DNS publishing, review
    ];
    run_wizard(dir, &answers, approvals)
}

fn run_wizard(dir: &Path, answers: &[&str], approvals: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mirage-setup"))
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for answer in answers.iter().chain(approvals) {
        writeln!(stdin, "{answer}").unwrap();
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

fn assert_private(file: &Path) {
    assert!(file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
}

fn check_invite(output: &Output, url: &str, expected: u32) {
    let payload = url.strip_prefix("mirage://").unwrap();
    let invite = MasterInvite::decode_text(payload).unwrap();
    assert_eq!(
        invite.bootstrap_announcement.unwrap().transport_caps,
        expected
    );
    for text in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(text);
        assert!(!text.contains(&payload[..20]));
        assert!(!text.contains("mirage://"));
    }
}

#[test]
fn bridge_only_writes_a_private_invite_and_includes_it_in_overwrite_review() {
    let dir = tempfile::tempdir().unwrap();
    let answers = [
        "2",
        "127.0.0.1:0",
        "operator.example:8443",
        "1",
        "service.example",
        "",
        "", // no extra forwarding destination or Proteus
        "",
        "",
        "",
        "", // default capacity and lifetimes
        "",
        "",
        "",
        "", // no Nostr or DHT, default file names
        "",
        "n",
        "",
        "y", // relay, systemd, DNS, review
    ];
    let result = run_wizard(dir.path(), &answers, &[]);
    assert!(result.status.success());
    let invite = dir.path().join("invite.txt");
    let bridge = dir.path().join("bridge.json");
    assert_private(&bridge);
    assert_private(&invite);
    assert!(!dir.path().join("client.json").exists());
    let url = std::fs::read_to_string(&invite).unwrap();
    check_invite(
        &result,
        url.trim(),
        transport_caps::REALITY_V2 | transport_caps::HYSTERIA2,
    );
    let transcript = String::from_utf8_lossy(&result.stdout);
    assert!(!transcript.contains("operator.example"));
    assert!(!transcript.contains("service.example"));
    let before = std::fs::read(&bridge).unwrap();
    let declined = run_wizard(dir.path(), &answers, &["n"]);
    assert!(!declined.status.success());
    assert!(before == std::fs::read(&bridge).unwrap());
    assert!(url == std::fs::read_to_string(&invite).unwrap());
}

#[test]
fn proteus_profiles_are_private_to_each_machine_and_recording_requires_consent() {
    let dir = tempfile::tempdir().unwrap();
    let answers = [
        "1",
        "127.0.0.1:0",
        "192.0.2.1:8443",
        "1",
        "service.example",
        "",
        "y",
        "", // forwarding, Proteus, bandwidth
        "",
        "server-library",
        "",
        "client-library", // decline automatic recording
        "",
        "",
        "",
        "", // capacity and lifetimes
        "",
        "",
        "",
        "", // discovery and destinations
        "",
        "",
        "n",
        "",
        "y", // relay, TUN, systemd, DNS, review
    ];
    let result = run_wizard(dir.path(), &answers, &[]);
    assert!(result.status.success());
    let read = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(dir.path().join(name)).unwrap()).unwrap()
    };
    let bridge = read("bridge.json");
    let client = read("client.json");
    assert_eq!(bridge["proteus_profile"], "server-library");
    assert_eq!(client["proteus_profile"], "client-library");
    assert!(client.get("bridge_x25519_sk_hex").is_none());
    assert!(client.get("bridge_ed25519_sk_hex").is_none());
    let url = client["invite"].as_str().unwrap();
    check_invite(
        &result,
        url,
        transport_caps::REALITY_V2 | transport_caps::HYSTERIA2 | transport_caps::PROTEUS_REQUIRED,
    );
    let import = [
        "3",
        url,
        "",
        "",
        "service.example", // invite, local bind, Reality
        "",
        "",
        "",
        "",
        "", // other transports
        "",
        "", // padding, CBR
        "",
        "",
        "",
        "import.json", // discovery and path
        "",
        "recipient-library",
    ];
    let imported = run_wizard(dir.path(), &import, &[]);
    assert!(imported.status.success());
    assert!(!String::from_utf8_lossy(&imported.stdout).contains(url));
    let recipient = read("import.json");
    assert_eq!(recipient["proteus"], true);
    assert_eq!(recipient["proteus_profile"], "recipient-library");
    assert!(recipient.get("dht_enabled").is_none());
}

#[test]
fn keygen_rejects_unsafe_or_unusable_inputs_before_writing_any_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let too_big =
        base64::engine::general_purpose::STANDARD.encode(vec![0; MAX_ECH_CONFIG_BYTES + 1]);
    for flags in [
        ["--ws", "--vless"],
        ["--bridge-endpoint", "0.0.0.0:443"],
        ["--bridge-bind", "invalid"],
        ["--meek", "https://example.org"],
        ["--doh", "--ws"],
        ["--ech-config", ""],
        ["--ech-config", too_big.as_str()],
        ["--write-client-config", "other.json"],
        ["--write-bridge-config", "other.json"],
        ["--token-ttl-hours", "18446744073709551615"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_mirage-keygen"))
            .current_dir(dir.path())
            .args([
                "--write-bridge-config",
                "bridge.json",
                "--write-client-config",
                "client.json",
            ])
            .args(flags)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }
}

fn keygen(dir: &Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mirage-keygen"))
        .current_dir(dir)
        .args(flags)
        .output()
        .unwrap()
}

#[test]
fn keygen_reviews_the_whole_batch_before_replacing_either_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("nested")).unwrap();
    let bridge = dir.path().join("bridge.json");
    let client = dir.path().join("client.json");
    std::fs::write(&bridge, "old identity").unwrap();
    std::fs::write(&client, "old invite").unwrap();
    for (path, expected) in [
        ("nested/../bridge.json", "same output"),
        ("nested", "regular file"),
        ("missing/client.json", "Nothing written"),
        ("--ws", "needs a path"),
    ] {
        let result = keygen(
            dir.path(),
            &[
                "--force",
                "--write-bridge-config",
                "bridge.json",
                "--write-client-config",
                path,
            ],
        );
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains(expected));
        assert!(result.stdout.is_empty());
        assert!(std::fs::read(&bridge).unwrap() == b"old identity");
        assert!(std::fs::read(&client).unwrap() == b"old invite");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }
    let result = keygen(
        dir.path(),
        &[
            "--write-bridge-config",
            "new.json",
            "--write-client-config",
            "client.json",
        ],
    );
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--force"));
    assert!(!dir.path().join("new.json").exists());
    assert!(std::fs::read(&client).unwrap() == b"old invite");
}

#[test]
fn keygen_keeps_the_public_endpoint_separate_from_the_udp_listener() {
    let dir = tempfile::tempdir().unwrap();
    let bridge = dir.path().join("bridge.json");
    let client = dir.path().join("client.json");
    let flags = [
        "--bridge-endpoint",
        "public.example:443",
        "--hysteria2",
        "--write-bridge-config",
        "bridge.json",
        "--write-client-config",
        "client.json",
    ];
    let result = keygen(dir.path(), &flags);
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--bridge-bind"));
    assert!(!bridge.exists() && !client.exists());

    std::fs::write(&bridge, "old identity").unwrap();
    std::fs::write(&client, "old invite").unwrap();
    let mut flags = flags.to_vec();
    flags.extend(["--force", "--bridge-bind", "127.0.0.1:8443"]);
    let result = keygen(dir.path(), &flags);
    assert!(result.status.success());
    assert_private(&bridge);
    assert_private(&client);
    let summary: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let bridge: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&bridge).unwrap()).unwrap();
    let client: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&client).unwrap()).unwrap();
    assert_eq!(bridge["bind"], "127.0.0.1:8443");
    assert_eq!(summary["sample_bridge_config"]["bind"], bridge["bind"]);
    assert_eq!(summary["bridge"]["endpoint"], "public.example:443");
    assert!(client["invite"] == summary["invite"]["url"]);
    let url = client["invite"].as_str().unwrap();
    let invite = MasterInvite::decode_text(url.strip_prefix("mirage://").unwrap()).unwrap();
    let ann = invite.bootstrap_announcement.unwrap();
    ann.verify(&invite.operator_ed25519_pk).unwrap();
    assert_eq!(
        ann.endpoint,
        Endpoint::parse_destination("public.example:443").unwrap()
    );
    assert!(bridge["bridge_ed25519_pk_hex"] == hex::encode(ann.bridge_ed25519_pk));
    assert!(bridge["operator_ed25519_pk_hex"] == hex::encode(invite.operator_ed25519_pk));
    assert!(client.get("bridge_ed25519_sk_hex").is_none());
    assert!(!String::from_utf8_lossy(&result.stderr).contains(url));
    let checked = Command::new(env!("CARGO_BIN_EXE_mirage-bridge"))
        .current_dir(dir.path())
        .args(["--check-config", "--config", "bridge.json"])
        .output()
        .unwrap();
    assert!(checked.status.success());
}

#[test]
fn wizard_checks_imported_invites_before_collecting_or_writing_client_settings() {
    let dir = tempfile::tempdir().unwrap();
    let output = keygen(dir.path(), &[]);
    assert!(output.status.success());
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let url = summary["invite"]["url"].as_str().unwrap();
    let decode = || MasterInvite::decode_text(url.strip_prefix("mirage://").unwrap()).unwrap();
    let client = dir.path().join("client.json");
    std::fs::write(&client, "old client").unwrap();
    let mut expired = decode();
    expired.issued_at = 1;
    expired.expires_at = 2;
    let mut unsigned = decode();
    unsigned.bootstrap_announcement.as_mut().unwrap().signature = [0; 64];
    let mut missing = decode();
    missing.bootstrap_announcement = None;
    let mut empty = decode();
    empty.bootstrap_tokens.clear();
    empty.fs_bootstrap_tokens.clear();
    for (invalid, message) in [
        (expired, "expired"),
        (unsigned, "signature"),
        (missing, "no bootstrap announcement"),
        (empty, "no bootstrap tokens"),
    ] {
        let url = format!("mirage://{}", invalid.encode_text());
        let result = run_wizard(dir.path(), &["3", &url], &[]);
        assert!(!result.status.success());
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(stdout.contains(message), "missing diagnostic for {message}");
        assert!(!stdout.contains("Local SOCKS5"));
        assert!(!stdout.contains(&url));
        assert!(!String::from_utf8_lossy(&result.stderr).contains(&url));
        assert!(std::fs::read(&client).unwrap() == b"old client");
    }
    let no_carrier = run_wizard(
        dir.path(),
        &["3", url, "", "n", "n", "n", "n", "n", "n"],
        &[],
    );
    assert!(!no_carrier.status.success());
    assert!(String::from_utf8_lossy(&no_carrier.stderr).contains("at least one carrier"));
    assert!(std::fs::read(&client).unwrap() == b"old client");
}

#[test]
fn generated_pair_obeys_review_and_preflight_leaves_an_occupied_port_alone() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let generated = setup(dir.path(), &address, &[]);
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let read_pair =
        || ["bridge.json", "client.json"].map(|name| std::fs::read(dir.path().join(name)).unwrap());
    let original = read_pair();
    let client: serde_json::Value = serde_json::from_slice(&original[1]).unwrap();
    check_invite(
        &generated,
        client["invite"].as_str().unwrap(),
        transport_caps::HYSTERIA2,
    );
    for field in [
        "dht_enabled",
        "nostr_relays",
        "dns_discovery_apexes",
        "webrtc_ice_servers",
    ] {
        assert!(client.get(field).is_none());
    }
    assert_private(&dir.path().join("client.json"));
    for file in &original {
        let value: serde_json::Value = serde_json::from_slice(file).unwrap();
        assert_eq!(value["pad_enabled"], false);
        assert_eq!(value["stream_mux_enabled"], false);
    }
    let result = Command::new(env!("CARGO_BIN_EXE_mirage-bridge"))
        .current_dir(dir.path())
        .args(["--check-config", "--config", "bridge.json"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let output = String::from_utf8_lossy(&result.stdout);
    assert!(output.contains("config OK"));
    assert!(!output.contains("bind port:"));
    assert!(!output.contains(&address));
    let doctor = Command::new(env!("CARGO_BIN_EXE_mirage-bridge"))
        .current_dir(dir.path())
        .args(["--doctor", "bridge.json"])
        .output()
        .unwrap();
    assert!(doctor.status.success());
    assert!(String::from_utf8_lossy(&doctor.stdout).contains("skipped (set doctor_upstream"));

    let declined = setup(dir.path(), &address, &["y", "n"]);
    assert!(!declined.status.success());
    assert!(String::from_utf8_lossy(&declined.stderr).contains("Nothing written"));
    // Avoid dumping credentials into a test failure.
    assert!(read_pair() == original);
}
