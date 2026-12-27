//! Offline argument and configuration checks shared by the two daemons.
//! No DNS, sockets, or writes. Never quote arbitrary argv or JSON values in an
//! error: a misplaced argument or a wrong-typed field can be a credential.

use serde::de::DeserializeOwned;
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

/// Select which options the daemon accepts.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Local proxy client.
    Client,
    /// Operator's bridge.
    Bridge,
}

/// What to do after reading the configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Start the daemon.
    #[default]
    Run,
    /// Report the configuration without opening sockets.
    Check,
    /// Also run active diagnostics on the bridge.
    Doctor,
}

/// Arguments for file-based invocation, after handling help and subcommands.
pub struct ConfigArgs {
    /// The single, required config path.
    pub path: String,
    /// Require authentication against these files before parsing the JSON.
    pub signed_config: Option<ConfigSignature>,
    /// Requested action.
    pub mode: Mode,
    /// Request machine-readable output. Accepted only for an offline check.
    pub json: bool,
    /// Client-only management listener.
    pub management_bind: Option<String>,
    /// Client-only preset override.
    pub paranoid: bool,
    /// Bridge-only admin listener override, including the bare flag's default.
    pub admin_bind: Option<String>,
}

/// Detached signature and independently trusted public key supplied by the caller.
pub struct ConfigSignature {
    /// Path to the operator's trusted config verification key.
    pub public_key: String,
    /// Path to the detached signature for the exact config file bytes.
    pub signature: String,
}

impl ConfigArgs {
    /// Parse arguments after the program name. Consume every option once so a
    /// mistyped check flag cannot accidentally turn into a daemon start.
    pub fn parse(role: Role, args: &[String]) -> Result<Self, &'static str> {
        let mut path = None;
        let mut signed_config = None;
        let mut mode = Mode::Run;
        let mut json = false;
        let mut management_bind = None;
        let mut paranoid = false;
        let mut admin_bind = None;
        let mut args = args.iter().map(String::as_str).peekable();
        while let Some(arg) = args.next() {
            match arg {
                "--check-config" if mode == Mode::Run => mode = Mode::Check,
                "--json" if !json => json = true,
                "--doctor" if role == Role::Bridge && mode == Mode::Run => mode = Mode::Doctor,
                "--signed-config" if signed_config.is_none() => {
                    let mut next_path = || {
                        args.next()
                            .filter(|s| {
                                !s.starts_with('-')
                                    && !s.trim().is_empty()
                                    && !s.trim_start().starts_with("mirage://")
                            })
                            .map(str::to_owned)
                            .ok_or("--signed-config requires public key and signature file paths")
                    };
                    signed_config = Some(ConfigSignature {
                        public_key: next_path()?,
                        signature: next_path()?,
                    });
                }
                "--paranoid" if role == Role::Client && !paranoid => paranoid = true,
                "--management-bind" if role == Role::Client && management_bind.is_none() => {
                    let value = args
                        .next()
                        .filter(|s| valid_bind(s))
                        .ok_or("--management-bind requires a host:port address")?;
                    management_bind = Some(value.to_owned());
                }
                "--admin-ui" if role == Role::Bridge && admin_bind.is_none() => {
                    let value = args
                        .next_if(|s| !s.starts_with('-') && (path.is_some() || valid_bind(s)))
                        .unwrap_or("127.0.0.1:3825");
                    if !valid_bind(value) {
                        return Err("--admin-ui expects an optional host:port address");
                    }
                    admin_bind = Some(value.to_owned());
                }
                "--config" => {
                    let value = args
                        .next()
                        .filter(|s| !s.starts_with('-'))
                        .ok_or("--config requires a file path")?;
                    if path.replace(value).is_some() {
                        return Err("supply exactly one config file");
                    }
                }
                s if s.starts_with('-') => return Err("unknown, repeated or conflicting option"),
                s => {
                    if path.replace(s).is_some() {
                        return Err("supply exactly one config file");
                    }
                }
            }
        }
        if json && mode != Mode::Check {
            return Err("--json requires --check-config");
        }
        let path = path
            .filter(|s| !s.trim().is_empty())
            .ok_or("missing config file")?;
        if path.trim_start().starts_with("mirage://") {
            return Err("expected a config file, got an invite");
        }
        if signed_config.is_some()
            && (paranoid || management_bind.is_some() || admin_bind.is_some())
        {
            return Err(
                "--signed-config cannot be combined with configuration overrides or --admin-ui",
            );
        }
        Ok(Self {
            path: path.to_owned(),
            signed_config,
            mode,
            json,
            management_bind,
            paranoid,
            admin_bind,
        })
    }
}

/// Validate a DNS hostname in ASCII form (use Punycode for international names).
pub fn valid_hostname(name: &str) -> bool {
    let host = name.strip_suffix('.').unwrap_or(name);
    host.len() <= 253
        && host.parse::<IpAddr>().is_err()
        && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Check a TCP bind address without trying to resolve it. Port 0 lets the OS
/// choose a free port. IPv6 literals must use the usual bracketed form.
pub fn valid_bind(value: &str) -> bool {
    value.parse::<SocketAddr>().is_ok()
        || value.rsplit_once(':').is_some_and(|(host, port)| {
            port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok()
                && valid_hostname(host)
        })
}

/// Validate the syntax of a remote endpoint without issuing a DNS lookup.
/// Wildcards and ephemeral ports only make sense for local listeners.
pub fn valid_destination(value: &str) -> bool {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return addr.port() != 0 && !addr.ip().to_canonical().is_unspecified();
    }
    valid_bind(value)
        && value
            .rsplit_once(':')
            .is_some_and(|(_, port)| port.parse::<u16>().is_ok_and(|n| n != 0))
}

/// Describe a listener without disclosing its hostname, IP address or port.
/// Hostnames are deliberately left unresolved for offline checks.
pub fn listener_scope(value: &str) -> &'static str {
    let Ok(addr) = value.parse::<SocketAddr>() else {
        return "hostname";
    };
    let ip = addr.ip().to_canonical();
    if ip.is_loopback() {
        "loopback"
    } else if ip.is_unspecified() {
        "wildcard"
    } else {
        "specific address"
    }
}

/// Read JSON with a useful source location and without echoing secret values.
/// The raw file buffer is wiped on drop, including on partial reads and parse
/// errors. The caller owns the lifetime of values in the decoded configuration.
pub fn read_config<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let mut contents = Zeroizing::new(Vec::new());
    std::fs::File::open(path)
        .and_then(|mut file| file.read_to_end(&mut contents))
        .map_err(|e| format!("cannot read config file: {e}"))?;
    serde_json::from_slice(&contents).map_err(config_error)
}

/// Preserve schema field names and positions. Serde's default type errors can
/// include the entire offending value, even for a key or invite.
pub fn config_error(error: serde_json::Error) -> String {
    use serde_json::error::Category;
    let reason = match error.classify() {
        Category::Eof => "incomplete JSON",
        Category::Syntax => "invalid JSON syntax",
        Category::Io => "cannot read JSON",
        Category::Data => {
            let message = Zeroizing::new(error.to_string());
            if message.starts_with("missing field `") || message.starts_with("duplicate field `") {
                return message.as_str().to_owned();
            }
            "invalid config value or type"
        }
    };
    if error.line() == 0 {
        return reason.to_owned();
    }
    format!(
        "{reason} at line {} column {}",
        error.line(),
        error.column()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_syntax_excludes_listener_only_addresses() {
        for s in [
            "[::]:443",
            "0.0.0.0:443",
            "[::ffff:0.0.0.0]:80",
            "host:000",
            "bad name:80",
            "127.0.0.1:0",
        ] {
            assert!(!valid_destination(s));
        }
        for s in ["[::1]:8443", "127.0.0.1:443", "operator.example:65535"] {
            assert!(valid_destination(s));
        }
    }

    #[test]
    fn listener_summaries_reveal_only_the_scope() {
        for (input, expected) in [
            ("[::1]:1", "loopback"),
            ("[::ffff:127.0.0.1]:9000", "loopback"),
            ("127.0.0.2:1080", "loopback"),
            ("0.0.0.0:99", "wildcard"),
            ("[::]:80", "wildcard"),
            ("192.0.2.100:8443", "specific address"),
            ("private-name.example:22", "hostname"),
        ] {
            assert_eq!(listener_scope(input), expected);
        }
    }

    fn parse(role: Role, args: &[&str]) -> Result<ConfigArgs, &'static str> {
        ConfigArgs::parse(
            role,
            &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
    }

    #[test]
    fn accepts_both_path_forms_and_options_on_either_side() {
        for role in [Role::Client, Role::Bridge] {
            for args in [
                &["one.json", "--check-config"][..],
                &["--check-config", "--config", "one.json"],
                &["--config", "one.json", "--check-config"],
            ] {
                let parsed = parse(role, args).unwrap();
                assert_eq!(parsed.path, "one.json");
                assert_eq!(parsed.mode, Mode::Check);
            }
        }
        let client = parse(
            Role::Client,
            &["--paranoid", "one.json", "--management-bind", "[::1]:0"],
        )
        .unwrap();
        assert!(client.paranoid);
        assert_eq!(client.management_bind.as_deref(), Some("[::1]:0"));
        let bridge = parse(Role::Bridge, &["one.json", "--admin-ui", "--doctor"]).unwrap();
        assert_eq!(bridge.admin_bind.as_deref(), Some("127.0.0.1:3825"));
        assert_eq!(bridge.mode, Mode::Doctor);
        let bridge = parse(Role::Bridge, &["--admin-ui", "localhost:9000", "one.json"]).unwrap();
        assert_eq!(bridge.admin_bind.as_deref(), Some("localhost:9000"));
    }

    #[test]
    fn json_is_only_accepted_for_a_single_offline_check() {
        for role in [Role::Client, Role::Bridge] {
            for args in [
                &["one", "--check-config", "--json"][..],
                &["--json", "--check-config", "--config", "one"],
                &[
                    "--signed-config",
                    "key",
                    "sig",
                    "--json",
                    "one",
                    "--check-config",
                ],
            ] {
                let parsed = parse(role, args).unwrap();
                assert!(parsed.json);
                assert_eq!(parsed.mode, Mode::Check);
            }
            for args in [
                &["one", "--json"][..],
                &["--json", "one", "--doctor"],
                &["one", "--check-config", "--json", "--json"],
                &["one", "--json", "--check-config", "--doctor"],
                &["one", "--signed-config", "key", "--json", "--check-config"],
            ] {
                assert!(parse(role, args).is_err());
            }
        }
    }

    #[test]
    fn signed_config_requires_two_files_and_disallows_overrides() {
        for role in [Role::Client, Role::Bridge] {
            for args in [
                &["file", "--signed-config", "key", "sig", "--check-config"][..],
                &[
                    "--signed-config",
                    "key",
                    "sig",
                    "--check-config",
                    "--config",
                    "file",
                ],
            ] {
                let parsed = parse(role, args).unwrap();
                assert_eq!(parsed.path, "file");
                assert_eq!(parsed.mode, Mode::Check);
                let pair = parsed.signed_config.unwrap();
                assert_eq!(pair.public_key, "key");
                assert_eq!(pair.signature, "sig");
            }
            for args in [
                &["file", "--signed-config"][..],
                &["file", "--signed-config", "key"],
                &["file", "--signed-config", "key", "--check-config"],
                &["file", "--signed-config", "", "sig"],
                &["file", "--signed-config", "key", "mirage://credential"],
                &["--signed-config", "key", "sig"],
                &[
                    "file",
                    "--signed-config",
                    "key",
                    "sig",
                    "--signed-config",
                    "key",
                    "sig",
                ],
                &["file", "--signed-config", "key", "sig", "--paranoid"],
                &[
                    "file",
                    "--signed-config",
                    "key",
                    "sig",
                    "--management-bind",
                    "127.0.0.1:0",
                ],
                &["file", "--admin-ui", "--signed-config", "key", "sig"],
            ] {
                let error = parse(role, args).err().expect("invalid arguments accepted");
                assert!(!error.contains("credential"));
            }
        }
        let doctor = parse(
            Role::Bridge,
            &["--doctor", "file", "--signed-config", "key", "sig"],
        )
        .unwrap();
        assert!(doctor.signed_config.is_some());
        assert_eq!(doctor.mode, Mode::Doctor);
    }

    #[test]
    fn invalid_invocations_never_fall_through_to_run() {
        for role in [Role::Client, Role::Bridge] {
            for args in [
                &[][..],
                &["--config"],
                &["--check-config"],
                &["--config", "--check-config"],
                &["one", "--check-confg"],
                &["one", "--check-config", "--check-config"],
                &["one", "two"],
                &["one", "--config", "two"],
                &["--config", "one", "two"],
                &["one", "--check-config", "--doctor"],
                &["mirage://secret"],
            ] {
                assert!(parse(role, args).is_err(), "{args:?}");
            }
        }
        assert!(parse(
            Role::Client,
            &["one", "--management-bind", "--check-config"]
        )
        .is_err());
        assert!(parse(Role::Client, &["one", "--admin-ui"]).is_err());
        assert!(parse(Role::Bridge, &["one", "--paranoid"]).is_err());
        assert!(parse(Role::Bridge, &["one", "--admin-ui", "malformed"]).is_err());
    }

    #[test]
    fn checks_address_syntax_offline() {
        for value in [
            "127.0.0.1:0",
            "[::]:65535",
            "localhost:80",
            "a-b.example.:5",
        ] {
            assert!(valid_bind(value), "{value}");
        }
        for value in [
            "",
            ":80",
            "x",
            "x:65536",
            "x:-1",
            "x:",
            "999.0.0.1:1",
            "::1:80",
            "http://x:80",
            "a b:80",
            "a..b:80",
            "-bad:1",
            "x\n:80",
        ] {
            assert!(!valid_bind(value), "{value}");
        }
        assert!(!valid_hostname("127.0.0.1"));
        assert!(!valid_hostname(&"x".repeat(64)));
    }

    #[test]
    fn keeps_locations_and_schema_errors_but_omits_values() {
        #[derive(serde::Deserialize)]
        struct Example {
            #[serde(rename = "count")]
            _count: u32,
        }
        let error = |json: &str| config_error(serde_json::from_str::<Example>(json).err().unwrap());
        let message = error("{\n\"count\":\"mirage://secret\"}");
        assert!(message.contains("line 2"));
        assert!(!message.contains("secret"));
        assert!(error("{}").contains("missing field `count`"));
        assert!(error(r#"{"count":1,"count":2}"#).contains("duplicate field `count`"));
        assert!(error("{").contains("incomplete JSON"));
    }
}
