//! Read-only CLI status. The support snapshot is constructed from typed
//! counters and coarse labels. It never forwards raw management responses.

use mirage_common::cli;
use mirage_common::management::{
    parse_status, response_body, support_snapshot as snapshot, Fault, MAX_BRIDGES, MAX_STATUS,
    STATUS_SCHEMA as SCHEMA,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const USAGE: &str = "usage: mirage-client status [--json] [--management-bind <host:port>]";

fn arguments(args: &[String]) -> Option<(&str, bool)> {
    let mut args = args.iter().map(String::as_str);
    let mut addr = None;
    let mut machine = false;
    while let Some(arg) = args.next() {
        match arg {
            "--json" if !machine => machine = true,
            "--management-bind" if addr.is_none() => {
                addr = Some(args.next().filter(|s| cli::valid_bind(s))?);
            }
            _ => return None,
        }
    }
    Some((addr.unwrap_or("127.0.0.1:19443"), machine))
}

pub(super) async fn query(args: &[String]) -> i32 {
    let Some((addr, machine)) = arguments(args) else {
        eprintln!("{USAGE}");
        return 2;
    };
    let raw = get(addr, "/api/status", MAX_STATUS).await;
    let result = raw
        .as_deref()
        .ok_or(Fault::Unavailable)
        .and_then(parse_status);
    let status = match result {
        Ok(status) => status,
        Err(fault) => {
            if machine {
                let error = match fault {
                    Fault::Incompatible => "incompatible_status",
                    Fault::Unavailable => "unavailable",
                    Fault::Unverified => "unverified_instance",
                };
                println!(
                    "{}",
                    json!({"schema_version": SCHEMA, "ok": false, "error": error})
                );
            } else if fault == Fault::Incompatible {
                eprintln!("Incompatible status response. Check that the client and its CLI are from the same build.");
            } else {
                eprintln!("Management API unavailable. Check that the daemon is running with the correct --management-bind.");
            }
            return 1;
        }
    };
    if machine {
        println!("{}", snapshot(&status));
        return 0;
    }
    // Only the human-readable command needs per-bridge information.
    let Ok(value) = serde_json::to_value(status) else {
        eprintln!("Cannot display the status response.");
        return 1;
    };
    let bridges = get(addr, "/api/bridges", MAX_BRIDGES)
        .await
        .and_then(|body| serde_json::from_str::<Value>(&body).ok())
        .unwrap_or_else(|| Value::Array(Vec::new()));
    print!("{}", super::format_status(&value, &bridges));
    0
}

async fn get(addr: &str, path: &str, limit: usize) -> Option<String> {
    // One deadline covers connect, write and read, including a slow peer.
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut sock = TcpStream::connect(addr).await.ok()?;
        let (host, _) = addr.rsplit_once(':')?;
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        sock.write_all(request.as_bytes()).await.ok()?;
        let mut response = Vec::new();
        sock.take((limit + 1) as u64)
            .read_to_end(&mut response)
            .await
            .ok()?;
        if response.len() > limit {
            return None;
        }
        response_body(&response).map(str::to_owned)
    })
    .await
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../.github/fixtures/status-v1.json");

    #[test]
    fn supports_legacy_and_current_status_without_private_strings() {
        let mut fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        fixture["local_bind"] = json!("private-host.example:9000");
        fixture["version"] = json!("private-version");
        fixture["arbitrary"] = json!("private-path");
        for schema in [Some(SCHEMA), None] {
            if schema.is_none() {
                fixture.as_object_mut().unwrap().remove("schema_version");
                fixture["egress_verified"] = json!(false);
            }
            let summary = snapshot(&parse_status(&fixture.to_string()).unwrap());
            assert_eq!(summary["source_schema"], json!(schema));
            assert_eq!(
                summary["state"],
                if schema.is_some() {
                    "connected"
                } else {
                    "proxy_ready"
                }
            );
            assert_eq!(summary["listener_scope"], "hostname");
            assert_eq!(summary["total_bytes_up"], 1024);
            assert_eq!(summary["total_bytes_down"], 2048);
            assert!(!summary.to_string().contains("private"));
            assert!(summary.get("discovery_channels").is_none());
        }
    }

    #[test]
    fn rejects_future_versions_duplicates_and_malformed_counters() {
        assert!(parse_status(r#"[1,"local",2,3,true,4,5,6]"#).is_err());
        for (key, value) in [
            ("schema_version", json!(2)),
            ("schema_version", json!(0)),
            ("schema_version", Value::Null),
            ("schema_version", json!("1")),
            ("egress_verified", json!(1)),
            ("local_bind", json!(" ")),
            ("total_bytes_up", json!(-1)),
            ("total_bytes_down", json!(1.5)),
        ] {
            let mut fixture: Value = serde_json::from_str(FIXTURE).unwrap();
            fixture[key] = value;
            assert!(parse_status(&fixture.to_string()).is_err());
        }
        let duplicate = FIXTURE.replacen('{', "{\"schema_version\":1,", 1);
        assert!(parse_status(&duplicate).is_err());
    }

    #[test]
    fn accepts_only_known_options_once() {
        let args = |text: &str| {
            text.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            arguments(&args("--json --management-bind [::1]:100")),
            Some(("[::1]:100", true))
        );
        for text in [
            "--json --json",
            "--management-bind",
            "--json --check-config",
            "file",
        ] {
            assert!(arguments(&args(text)).is_none());
        }
    }
}
