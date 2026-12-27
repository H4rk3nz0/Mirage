//! Invite input shared by `connect` and `doctor`. A positional input always
//! wins over an inherited MIRAGE_INVITE, including an explicit stdin request.

use super::{connect_config_json, ClientConfig, MasterInvite};
use mirage_common::cli::{valid_bind, valid_hostname};
use mirage_discovery::invite::MAX_INVITE_BYTES;
use std::io::BufRead;

/// Leave config files to the normal loader. A missing positional argument
/// allows an environment invite with flags starting immediately after doctor.
pub(super) fn doctor_config_path(args: &[String]) -> Option<&str> {
    let first = args.first()?.as_str();
    if first.starts_with('-')
        || first.trim().starts_with("mirage://")
        || MasterInvite::decode_text(first.trim()).is_ok()
    {
        return None;
    }
    Some(first)
}

pub(super) fn build_connect_config(argv: &[String]) -> (ClientConfig, Option<String>) {
    let doctor = argv[1] == "doctor";
    let args = &argv[2..];
    if args.first().is_some_and(|arg| !arg.starts_with('-')) {
        eprintln!(
            "warning: a command-line invite can appear in the process list and shell history. \
             Use `-` to read it from stdin or set MIRAGE_INVITE and omit the invite argument."
        );
    }
    parse(
        doctor,
        args.iter().map(String::as_str),
        std::env::var("MIRAGE_INVITE").ok().as_deref(),
        std::io::stdin().lock(),
    )
    .unwrap_or_else(|message| {
        let command = if doctor { "doctor" } else { "connect" };
        eprintln!("mirage-client {command}: {message}");
        std::process::exit(2);
    })
}

// Keep errors static. Even an extra argument or malformed option can contain
// the credential, so never include arbitrary command-line text in diagnostics.
fn parse<'a>(
    doctor: bool,
    args: impl IntoIterator<Item = &'a str>,
    env_invite: Option<&str>,
    stdin: impl BufRead,
) -> Result<(ClientConfig, Option<String>), &'static str> {
    let mut args = args.into_iter().peekable();
    let input = args.next_if(|s| *s == "-" || !s.starts_with('-'));
    let mut socks = None;
    let mut reality_sni = None;
    let mut hysteria2 = false;
    let mut management = None;
    let mut paranoid = false;
    while let Some(flag) = args.next() {
        match flag {
            "--socks" if socks.is_none() => {
                socks = Some(
                    args.next()
                        .filter(|v| valid_bind(v))
                        .ok_or("--socks requires a host:port")?,
                );
            }
            "--reality-sni" if reality_sni.is_none() => {
                reality_sni = Some(
                    args.next()
                        .filter(|v| valid_hostname(v))
                        .ok_or("--reality-sni requires a hostname")?,
                );
            }
            "--hysteria2" if !hysteria2 => hysteria2 = true,
            "--paranoid" if !paranoid => paranoid = true,
            "--management-bind" if !doctor && management.is_none() => {
                management = Some(
                    args.next()
                        .filter(|v| valid_bind(v))
                        .ok_or("--management-bind requires a host:port")?,
                );
            }
            _ => return Err("unexpected or repeated argument. Try --help."),
        }
    }

    if paranoid && reality_sni.is_none() {
        return Err("--paranoid requires --reality-sni <hostname> for an invite");
    }
    let mut line = String::new();
    let invite = match input {
        Some("-") => {
            // Allow URL framing and whitespace around a maximum-size invite,
            // while bounding an unterminated input line from a pipe.
            const LIMIT: usize = MAX_INVITE_BYTES.div_ceil(3) * 4 + 64;
            std::io::Read::take(stdin, (LIMIT + 1) as u64)
                .read_line(&mut line)
                .map_err(|_| "could not read invite from stdin")?;
            if line.len() > LIMIT {
                return Err("invite on stdin is too long");
            }
            if line.trim().is_empty() {
                return Err("no invite on stdin");
            }
            line.trim()
        }
        Some(value) => value.trim(),
        None => env_invite
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or("missing invite. Use `-` to read from stdin or set MIRAGE_INVITE.")?,
    };
    MasterInvite::decode_text(invite.strip_prefix("mirage://").unwrap_or(invite))
        .map_err(|_| "invalid invite (could not decode)")?;
    if reality_sni.is_none() && !hysteria2 {
        return Err("an invite needs the bridge operator's transport settings. \
             Supply --reality-sni <hostname> or --hysteria2, or use a client config file.");
    }
    let json = connect_config_json(
        invite,
        socks.unwrap_or("127.0.0.1:1080"),
        reality_sni,
        hysteria2,
    );
    let mut config: ClientConfig =
        serde_json::from_value(json).map_err(|_| "invalid connection settings")?;
    config.paranoid = paranoid;
    Ok((config, management.map(str::to_owned)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite() -> String {
        let bare = MasterInvite::new([1; 32], [2; 32], 1, 2, vec![], vec![], None)
            .unwrap()
            .encode_text();
        format!("mirage://{bare}")
    }

    #[test]
    fn environment_invite_keeps_the_first_option() {
        let url = invite();
        let (cfg, mgmt) = parse(
            false,
            [
                "--socks",
                "[::1]:1111",
                "--hysteria2",
                "--management-bind",
                "127.0.0.1:19443",
            ],
            Some(&url),
            &[][..],
        )
        .unwrap();
        assert_eq!(cfg.local_bind, "[::1]:1111");
        assert_eq!(cfg.hysteria2_enabled, Some(true));
        assert_eq!(mgmt.as_deref(), Some("127.0.0.1:19443"));
        let (cfg, _) = parse(true, ["--hysteria2"], Some(&url), &[][..]).unwrap();
        assert_eq!(cfg.hysteria2_enabled, Some(true));
        assert_eq!(cfg.local_bind, "127.0.0.1:1080");
    }

    #[test]
    fn gui_invocation_preserves_the_preset_and_ignores_an_inherited_invite() {
        let url = invite();
        let (config, management) = parse(
            false,
            [
                "-",
                "--reality-sni",
                "example.org",
                "--management-bind",
                "127.0.0.1:19443",
                "--paranoid",
            ],
            Some("invalid inherited invite"),
            url.as_bytes(),
        )
        .unwrap();
        assert_eq!(config.invite.as_deref(), Some(url.as_str()));
        assert_eq!(config.reality_sni.as_deref(), Some("example.org"));
        assert_eq!(management.as_deref(), Some("127.0.0.1:19443"));
        assert!(config.paranoid);
        assert!(parse(false, ["--paranoid", "--hysteria2"], Some(&url), &[][..]).is_err());
    }

    #[test]
    fn explicit_input_wins_and_stdin_reads_one_line() {
        let url = invite();
        let line = format!(" {url}\r\nignored\n");
        for doctor in [false, true] {
            for (input, stdin) in [("-", line.as_bytes()), (url.as_str(), &[][..])] {
                let (cfg, _) = parse(
                    doctor,
                    [input, "--reality-sni", "example.com"],
                    Some("invalid inherited invite"),
                    stdin,
                )
                .unwrap();
                assert_eq!(cfg.invite.as_deref(), Some(url.as_str()));
                assert_eq!(cfg.reality_sni.as_deref(), Some("example.com"));
            }
            assert!(parse(doctor, ["-", "--hysteria2"], Some(&url), &[][..]).is_err());
        }
    }

    #[test]
    fn stdin_is_bounded_even_without_a_newline() {
        let input = vec![b'x'; MAX_INVITE_BYTES * 2];
        let mut stdin = input.as_slice();
        assert!(parse(true, ["-", "--hysteria2"], None, &mut stdin).is_err());
        assert!(!stdin.is_empty());
    }

    #[test]
    fn doctor_distinguishes_files_from_all_invite_forms() {
        let url = invite();
        let bare = url.strip_prefix("mirage://").unwrap();
        for first in [url.as_str(), bare, "-", "--hysteria2", "mirage://invalid"] {
            assert!(doctor_config_path(&[first.to_owned()]).is_none());
        }
        assert!(doctor_config_path(&[]).is_none());
        assert_eq!(doctor_config_path(&["c.json".into()]), Some("c.json"));
    }

    #[test]
    fn errors_never_include_the_credential() {
        let url = invite();
        let secret = "mirage://sensitive-value";
        for args in [
            vec![secret, "--hysteria2"],
            vec!["--hysteria2", secret],
            vec!["--hysteria2", "--socks", secret],
            vec!["--hysteria2", "--reality-sni", secret],
            vec!["--hysteria2", "--management-bind", secret],
        ] {
            let Err(err) = parse(false, args, Some(&url), &[][..]) else {
                panic!("invalid or misplaced invite was accepted");
            };
            assert!(!err.contains(secret));
        }
    }

    #[test]
    fn bad_options_and_missing_transport_are_rejected() {
        let url = invite();
        for args in [
            vec![],
            vec!["--hysteria2", "--socks"],
            vec!["--hysteria2", "--socks", "--reality-sni", "example.com"],
            vec!["--hysteria2", "--management-bind"],
            vec!["--hysteria2", "--reality-sni"],
            vec!["--reality-sni", "--hysteria2"],
            vec!["--hysteria2", "--hysteria2"],
            vec!["--unknown", "--hysteria2"],
        ] {
            assert!(parse(false, args, Some(&url), &[][..]).is_err());
        }
        assert!(parse(true, ["--hysteria2"], Some(" "), &[][..]).is_err());
        assert!(parse(
            true,
            ["--hysteria2", "--management-bind", "127.0.0.1:1080"],
            Some(&url),
            &[][..],
        )
        .is_err());
    }
}
