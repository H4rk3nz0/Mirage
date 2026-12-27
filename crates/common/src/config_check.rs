//! Machine-readable, offline configuration preflight for both daemons.
//!
//! Only a fixed set of fields can cross this boundary. Do not serialize a
//! config, arbitrary error text, argument, path or user-provided mode name.

use crate::cli::{listener_scope, ConfigArgs, Mode, Role};
use serde::Serialize;
use std::io::{self, Write};

/// Configuration processing stage at which the offline check stopped.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    /// Missing input, conflicting command, or invalid combination of options.
    Arguments,
    /// Unable to read, authenticate or decode the file.
    Config,
    /// File decoded but its settings, credentials or entries were rejected.
    Settings,
}

/// The three effective framing switches and the primary listener's scope.
#[derive(Serialize)]
pub struct Summary {
    listener_scope: &'static str,
    padding: bool,
    stream_mux: bool,
    proteus: bool,
}

impl Summary {
    /// Reduce the bind address to a fixed label. No hostname resolution.
    pub fn new(bind: &str, padding: bool, stream_mux: bool, proteus: bool) -> Self {
        Self {
            listener_scope: listener_scope(bind),
            padding,
            stream_mux,
            proteus,
        }
    }
}

#[derive(Serialize)]
struct Report {
    schema_version: u8,
    role: Role,
    ok: bool,
    signature_verified: bool,
    summary: Option<Summary>,
    error: Option<Failure>,
}

/// Intercept JSON check requests before logging or any live command dispatch.
/// Returns the command's exit status, or None for ordinary CLI handling.
/// The protocol map and client status commands have separate JSON formats.
pub fn run(
    role: Role,
    args: &[String],
    validate: impl FnOnce(&ConfigArgs) -> Result<Summary, Failure>,
) -> Option<i32> {
    let first = args.first().map(String::as_str);
    if first == Some("--protocol-map")
        || !args.iter().any(|s| s == "--json")
        || (role == Role::Client
            && first == Some("status")
            && !args.iter().any(|s| s == "--check-config"))
    {
        return None;
    }
    let report = check(role, args, validate);
    let mut out = io::stdout().lock();
    if serde_json::to_writer(&mut out, &report).is_err()
        || out.write_all(b"\n").and_then(|()| out.flush()).is_err()
    {
        return Some(2);
    }
    Some(if report.ok { 0 } else { 2 })
}

fn check(
    role: Role,
    args: &[String],
    validate: impl FnOnce(&ConfigArgs) -> Result<Summary, Failure>,
) -> Report {
    let mut report = Report {
        schema_version: 1,
        role,
        ok: false,
        signature_verified: false,
        summary: None,
        error: None,
    };
    // Preserve the client's reserved first-position verbs, even when an
    // unrelated file has the same name. --config status remains unambiguous.
    if role == Role::Client
        && matches!(
            args.first().map(String::as_str),
            Some("connect" | "doctor" | "status")
        )
    {
        report.error = Some(Failure::Arguments);
        return report;
    }
    let result = ConfigArgs::parse(role, args)
        .map_err(|_| Failure::Arguments)
        .and_then(|args| {
            if args.mode != Mode::Check || !args.json {
                return Err(Failure::Arguments);
            }
            let summary = validate(&args)?;
            report.signature_verified = args.signed_config.is_some();
            Ok(summary)
        });
    match result {
        Ok(summary) => {
            report.ok = true;
            report.summary = Some(summary);
        }
        Err(failure) => report.error = Some(failure),
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(input: &str) -> Vec<String> {
        input.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn output_is_allowlisted_even_for_valid_inputs() {
        let input = args("--config private.json --check-config --signed-config key sig --json");
        let report = check(Role::Client, &input, |_| {
            Ok(Summary::new("private.example:9443", false, true, false))
        });
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            json!({
                "schema_version": 1, "role": "client", "ok": true,
                "signature_verified": true, "error": null,
                "summary": {"listener_scope": "hostname", "padding": false,
                            "stream_mux": true, "proteus": false}
            })
        );
    }

    #[test]
    fn rejected_checks_never_claim_a_signature_or_echo_an_input() {
        let input = args("private.json --check-config --signed-config key sig --json");
        let report = check(Role::Bridge, &input, |_| Err(Failure::Config));
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            json!({
                "schema_version": 1, "role": "bridge", "ok": false,
                "signature_verified": false, "error": "config", "summary": null
            })
        );
        for input in ["--doctor private --json", "--json --check-config --bad"] {
            let report = check(Role::Bridge, &args(input), |_| panic!("validation started"));
            assert!(matches!(report.error, Some(Failure::Arguments)));
        }
    }

    #[test]
    fn reserved_verbs_never_launch_or_validate_an_unrelated_file() {
        for verb in ["connect", "doctor", "status"] {
            let input = args(&format!("{verb} --check-config --json"));
            let report = check(Role::Client, &input, |_| panic!("validation started"));
            assert!(matches!(report.error, Some(Failure::Arguments)));
            let input = args(&format!("--config {verb} --check-config --json"));
            let report = check(Role::Client, &input, |_| Err(Failure::Config));
            assert!(matches!(report.error, Some(Failure::Config)));
        }
    }

    #[test]
    fn non_check_commands_remain_separate() {
        assert_eq!(
            run(Role::Client, &args("status --json"), |_| panic!()),
            None
        );
        for input in ["--protocol-map --json", "file --check-config", "file"] {
            assert_eq!(run(Role::Bridge, &args(input), |_| panic!()), None);
        }
    }
}
