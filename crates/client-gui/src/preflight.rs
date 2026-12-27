//! Translate the matching client's offline validation report into corrective
//! guidance. Never render values, paths, stderr or JSON parser diagnostics.

use std::io::Read;

const MAX_REPORT: usize = 4096;
pub(super) const INCOMPATIBLE: &str =
    "Cannot verify this file. Install the desktop app and mirage-client from the same release.";
const ARGUMENTS: &str =
    "The client rejected the check command. Use the matching client and select the file again.";
const CONFIG: &str =
    "Cannot read the configuration. Check file permissions and JSON, or request a new client file.";
const SETTINGS: &str =
    "The file opened, but its settings failed validation. Check invite expiry and required files with your operator.";

#[derive(serde::Deserialize)]
struct Report {
    schema_version: u8,
    role: String,
    ok: bool,
    signature_verified: bool,
    summary: Summary,
    error: serde_json::Value,
}

// Deserialize the fields directly. Converting a nested object to Value first
// would silently keep the last value of a duplicated switch.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Summary {
    Complete {
        listener_scope: String,
        #[serde(rename = "padding")]
        _padding: bool,
        #[serde(rename = "stream_mux")]
        _stream_mux: bool,
        #[serde(rename = "proteus")]
        _proteus: bool,
    },
    Empty(()),
}

// Version one reports are smaller than one KiB. The size bound also applies
// to an unexpected executable that returns a much larger payload.
pub(super) fn interpret(code: Option<i32>, output: impl Read) -> Result<(), &'static str> {
    let mut bytes = Vec::new();
    output
        .take((MAX_REPORT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| INCOMPATIBLE)?;
    if bytes.len() > MAX_REPORT || bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(INCOMPATIBLE);
    }
    let report: Report = serde_json::from_slice(&bytes).map_err(|_| INCOMPATIBLE)?;
    if report.schema_version != 1 || report.role != "client" || report.signature_verified {
        return Err(INCOMPATIBLE);
    }
    if code == Some(0)
        && report.ok
        && report.error.is_null()
        && matches!(
            &report.summary,
            Summary::Complete { listener_scope, .. }
                if matches!(listener_scope.as_str(), "loopback" | "wildcard" | "specific address" | "hostname")
        )
    {
        return Ok(());
    }
    if code == Some(2) && !report.ok && matches!(report.summary, Summary::Empty(())) {
        return Err(match report.error.as_str() {
            Some("arguments") => ARGUMENTS,
            Some("config") => CONFIG,
            Some("settings") => SETTINGS,
            _ => INCOMPATIBLE,
        });
    }
    Err(INCOMPATIBLE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid() -> serde_json::Value {
        json!({
            "schema_version": 1, "role": "client", "ok": true,
            "signature_verified": false, "error": null,
            "summary": {"listener_scope": "loopback", "padding": false,
                        "stream_mux": true, "proteus": false}
        })
    }

    #[test]
    fn explains_only_known_preflight_stages() {
        for (stage, expected) in [
            ("arguments", ARGUMENTS),
            ("config", CONFIG),
            ("settings", SETTINGS),
            ("private-value", INCOMPATIBLE),
        ] {
            let mut report = valid();
            report["ok"] = json!(false);
            report["summary"] = json!(null);
            report["error"] = json!(stage);
            let bytes = serde_json::to_vec(&report).unwrap();
            assert_eq!(interpret(Some(2), &bytes[..]), Err(expected));
            assert_eq!(interpret(Some(0), &bytes[..]), Err(INCOMPATIBLE));
            assert!(!expected.contains("private-value"));
        }
    }

    #[test]
    fn duplicate_switches_are_not_a_valid_report() {
        let duplicate = valid()
            .to_string()
            .replace(r#""padding":false"#, r#""padding":true,"padding":false"#);
        assert_eq!(interpret(Some(0), duplicate.as_bytes()), Err(INCOMPATIBLE));
    }

    #[test]
    fn only_a_matching_success_report_can_start_a_client() {
        let bytes = serde_json::to_vec(&valid()).unwrap();
        assert_eq!(interpret(Some(0), &bytes[..]), Ok(()));
        for code in [Some(1), Some(2), None] {
            assert_eq!(interpret(code, &bytes[..]), Err(INCOMPATIBLE));
        }
        for (key, value) in [
            ("schema_version", json!(2)),
            ("role", json!("bridge")),
            ("signature_verified", json!(true)),
            ("error", json!("settings")),
            ("summary", json!(null)),
            ("summary", json!(["loopback", false, false, false])),
            ("summary", json!({"listener_scope": "loopback"})),
        ] {
            let mut bad = valid();
            bad[key] = value;
            assert_eq!(
                interpret(Some(0), bad.to_string().as_bytes()),
                Err(INCOMPATIBLE)
            );
        }
        for bytes in [
            vec![],
            b"private-value".to_vec(),
            vec![b' '; MAX_REPORT + 1],
        ] {
            assert_eq!(interpret(Some(0), &bytes[..]), Err(INCOMPATIBLE));
        }
    }
}
