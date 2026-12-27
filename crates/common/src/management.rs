//! Contract shared by the local client management endpoint, CLI and desktop.
//! Only local status uses this schema. No session or carrier bytes are involved.

use serde::{Deserialize, Deserializer, Serialize};

/// Current /api/status schema. Absence of a version means a legacy response.
pub const STATUS_SCHEMA: u64 = 1;

/// Bound the complete status response including its HTTP headers.
pub const MAX_STATUS: usize = 64 * 1024;

/// Bound the larger per-bridge response including its HTTP headers.
pub const MAX_BRIDGES: usize = 4 * 1024 * 1024;

/// Passed to a single supervised child, never stored with a profile.
pub const INSTANCE_ENV: &str = "MIRAGE_DESKTOP_INSTANCE";

/// Correlates a desktop launch with its management replies. This is a
/// public label for avoiding accidental mix-ups, not an access credential.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InstanceId(u128);

impl InstanceId {
    /// Pick a different label for each launch, including restarts.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)?;
        Ok(Self(u128::from_be_bytes(bytes)))
    }

    /// Accept only the canonical representation for environment and HTTP use.
    pub fn parse(value: &str) -> Option<Self> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        u128::from_str_radix(value, 16).ok().map(Self)
    }

    /// A distinct path keeps older daemons from acting on a delayed POST.
    pub fn rediscover_path(self) -> String {
        format!("/api/instances/{self}/rediscover")
    }

    /// Check the response independently on every connection. GET requests
    /// never supply the expected label for the listener to reflect.
    pub fn response_body(self, bytes: &[u8]) -> Result<&str, Fault> {
        let (headers, body) = response_parts(bytes).ok_or(Fault::Unavailable)?;
        let mut labels = headers.split("\r\n").skip(1).filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("X-Mirage-Instance")
                .then_some(value.trim_matches([' ', '\t']))
        });
        if labels.next().and_then(Self::parse) != Some(self) || labels.next().is_some() {
            return Err(Fault::Unverified);
        }
        Ok(body)
    }
}

impl std::fmt::Display for InstanceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

/// Decode the daemon's single, length-delimited UTF-8 HTTP response.
/// Reject non-success, ambiguous framing and truncated bodies.
pub fn response_body(bytes: &[u8]) -> Option<&str> {
    response_parts(bytes).map(|(_, body)| body)
}

fn response_parts(bytes: &[u8]) -> Option<(&str, &str)> {
    let (headers, body) = std::str::from_utf8(bytes).ok()?.split_once("\r\n\r\n")?;
    let mut lines = headers.split("\r\n");
    let mut status = lines.next()?.split_ascii_whitespace();
    if !matches!(status.next()?, "HTTP/1.0" | "HTTP/1.1") || status.next()? != "200" {
        return None;
    }
    let mut length = None;
    for line in lines {
        let (key, value) = line.split_once(':')?;
        if key.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if key.eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            if length.is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            length = Some(value.parse::<usize>().ok()?);
        }
    }
    (length? == body.len()).then_some((headers, body))
}

fn schema<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let value = u64::deserialize(d)?;
    if value != STATUS_SCHEMA {
        return Err(serde::de::Error::custom("unsupported status schema"));
    }
    Ok(Some(value))
}

/// Local operational data. This includes an address. For export, build an
/// explicit subset of aggregate fields rather than serializing this object.
#[derive(Debug, Deserialize, Serialize)]
pub struct Status {
    /// Present in versioned responses, absent from legacy daemon output.
    #[serde(
        default,
        deserialize_with = "schema",
        skip_serializing_if = "Option::is_none"
    )]
    pub schema_version: Option<u64>,
    /// Local listener address used by applications.
    pub local_bind: String,
    /// Application bytes read by the client, across streams.
    pub total_bytes_up: u64,
    /// Bytes written back to applications, across streams.
    pub total_bytes_down: u64,
    /// Bytes read from applications and abandoned by finished copies before
    /// the corresponding session write. Older daemons omit this counter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_discarded_bytes_up: Option<u64>,
    /// Bytes read from sessions and abandoned by finished copies before
    /// the corresponding application write. Excluded from total_bytes_down.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_discarded_bytes_down: Option<u64>,
    /// The current session handshake gate.
    pub egress_verified: bool,
    /// Unix seconds when the current verified period started, or zero.
    #[serde(default)]
    pub egress_verified_since_unix: u64,
    /// Whole seconds elapsed since the management service started.
    #[serde(default)]
    pub uptime_secs: u64,
    /// Monotonic microseconds since daemon startup at the byte counter read.
    /// Older daemons omit this, so readers can fall back to their own clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_elapsed_us: Option<u64>,
    /// Daemon package version, independent of this schema version.
    #[serde(default)]
    pub version: String,
    /// Currently active application sessions.
    #[serde(default)]
    pub active_sessions: u64,
    /// Sessions seen since the daemon started.
    #[serde(default)]
    pub total_sessions: u64,
    /// Multiplexed carriers currently tracked.
    #[serde(default)]
    pub mux_carriers: u64,
    /// Streams on the active multiplexed carriers.
    #[serde(default)]
    pub mux_streams: u64,
    /// Whether the client preset is enabled.
    #[serde(default)]
    pub paranoid: bool,
    /// Whether a discovery pass is in progress.
    #[serde(default)]
    pub discovery_active: bool,
    /// Number of discovered entries.
    #[serde(default)]
    pub discovered_count: u64,
    /// Configured discovery channels.
    #[serde(default)]
    pub discovery_channels: Vec<String>,
}

/// Build the shared CLI and desktop support preview from an explicit allowlist.
/// Never forward strings provided by the daemon, such as addresses, channel
/// names or its self-reported version. `cli_version` is the local build.
pub fn support_snapshot(status: &Status) -> serde_json::Value {
    serde_json::json!({
        "schema_version": STATUS_SCHEMA,
        "ok": true,
        "source_schema": status.schema_version,
        "cli_version": env!("CARGO_PKG_VERSION"),
        "state": if status.egress_verified { "connected" } else { "proxy_ready" },
        "listener_scope": crate::cli::listener_scope(&status.local_bind),
        "total_bytes_up": status.total_bytes_up,
        "total_bytes_down": status.total_bytes_down,
        "uptime_secs": status.uptime_secs,
        "active_sessions": status.active_sessions,
        "total_sessions": status.total_sessions,
    })
}

/// Distinguish a failed request from an incompatible management response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// No usable reply arrived. Retry with a bounded deadline.
    Unavailable,
    /// The running process returned a different contract.
    Incompatible,
    /// A supervised response could not be attributed to this launch.
    Unverified,
}

/// Accept the legacy object and schema 1. Reject malformed known fields,
/// ambiguous duplicates and unsupported revisions before using any counters.
pub fn parse_status(body: &str) -> Result<Status, Fault> {
    let status: Status = serde_json::from_str(body).map_err(|err| {
        if err.is_data() {
            Fault::Incompatible
        } else {
            Fault::Unavailable
        }
    })?;
    if !body.trim_start().starts_with('{') || status.local_bind.trim().is_empty() {
        return Err(Fault::Incompatible);
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervised_replies_require_exactly_one_matching_label() {
        let tag = "000000000000000000000000000000af";
        let id = InstanceId::parse(tag).unwrap();
        assert_eq!(id.to_string(), tag);
        assert_eq!(
            id.rediscover_path(),
            format!("/api/instances/{tag}/rediscover")
        );
        let reply = |extra: &str| format!("HTTP/1.0 200 OK\r\n{extra}Content-Length: 2\r\n\r\n[]");
        let header = format!("x-Mirage-INSTANCE:\t{tag} \r\n");
        assert_eq!(id.response_body(reply(&header).as_bytes()), Ok("[]"));
        for extra in [
            String::new(),
            header.replace("af", "ae"),
            header.replace("af", "AF"),
            header.replace("af", "+f"),
            header.replace("af", "f"),
            header.repeat(2),
            format!("{header}X-Mirage-Instance: wrong\r\n"),
        ] {
            let wire = reply(&extra);
            assert_eq!(id.response_body(wire.as_bytes()), Err(Fault::Unverified));
            assert_eq!(response_body(wire.as_bytes()), Some("[]"));
        }
        assert_eq!(id.response_body(&[]), Err(Fault::Unavailable));
        assert!(InstanceId::parse(&format!("{tag}\r\n")).is_none());
    }

    #[test]
    fn copy_discard_counters_are_optional_and_local_only() {
        let mut status =
            parse_status(include_str!("../../../.github/fixtures/status-v1.json")).unwrap();
        assert_eq!(status.copy_discarded_bytes_up, None);
        assert_eq!(status.copy_discarded_bytes_down, None);
        let preview = support_snapshot(&status);
        status.copy_discarded_bytes_up = Some(0);
        status.copy_discarded_bytes_down = Some(29);
        let raw = serde_json::to_string(&status).unwrap();
        let parsed = parse_status(&raw).unwrap();
        assert_eq!(parsed.copy_discarded_bytes_up, Some(0));
        assert_eq!(parsed.copy_discarded_bytes_down, Some(29));
        assert_eq!(support_snapshot(&parsed), preview);
        for key in ["copy_discarded_bytes_up", "copy_discarded_bytes_down"] {
            let mut invalid = serde_json::to_value(&status).unwrap();
            invalid[key] = serde_json::json!(-1);
            assert_eq!(
                parse_status(&invalid.to_string()).unwrap_err(),
                Fault::Incompatible
            );
        }
    }

    #[test]
    fn typed_producer_round_trips_the_consumer_fixture() {
        let body = include_str!("../../../.github/fixtures/status-v1.json");
        let parsed = parse_status(body).unwrap();
        assert_eq!(parsed.schema_version, Some(STATUS_SCHEMA));
        assert_eq!(
            serde_json::to_value(parsed).unwrap(),
            serde_json::from_str::<serde_json::Value>(body).unwrap()
        );
    }
}
