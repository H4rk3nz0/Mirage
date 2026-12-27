//! The desktop's read-only management contract. Keep this crate independent of
//! the daemon. A failed sample never changes process ownership or the profile.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::telemetry::{Meter, Transfer};

pub(super) use mirage_common::management::{parse_status, Fault, InstanceId, Status, INSTANCE_ENV};
use mirage_common::management::{MAX_BRIDGES, MAX_STATUS};
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

// A single deadline covers connection, request and response, including a peer
// that keeps writing just enough data to reset a per-read timeout.
pub(super) fn http_get(addr: &str, path: &str, instance: InstanceId) -> Result<String, Fault> {
    let bytes = read_response(addr, path).ok_or(Fault::Unavailable)?;
    instance.response_body(&bytes).map(str::to_owned)
}

fn read_response(addr: &str, path: &str) -> Option<Vec<u8>> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut stream = TcpStream::connect_timeout(&addr.parse().ok()?, REQUEST_TIMEOUT).ok()?;
    let remaining = || deadline.checked_duration_since(Instant::now());
    stream.set_write_timeout(Some(remaining()?)).ok()?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        stream.set_read_timeout(Some(remaining()?)).ok()?;
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return Some(response);
        }
        let limit = if path == "/api/status" {
            MAX_STATUS
        } else {
            MAX_BRIDGES
        };
        if response.len() + n > limit {
            return None;
        }
        response.extend_from_slice(&chunk[..n]);
    }
}

#[derive(Default)]
pub(super) struct Monitor {
    generation: Option<u64>,
    misses: u8,
    immediate_fault: Option<Fault>,
    meter: Meter,
}

pub(super) struct Observation {
    pub data: Option<(Status, [Transfer; 2])>,
    pub fault: Option<Fault>,
    pub refresh: bool,
}

impl Monitor {
    /// A missing child resets the monitor. A missing response while the child
    /// is alive gets two retries. Explicit contract or ownership failures
    /// take effect immediately and persist across subsequent timeouts.
    pub fn observe(
        &mut self,
        generation: u64,
        sample: Option<Result<Status, Fault>>,
        now: Instant,
    ) -> Observation {
        let changed = self.generation != Some(generation);
        if changed || sample.is_none() {
            *self = Self {
                generation: Some(generation),
                ..Self::default()
            };
        }
        let mut refresh = changed;
        let data = match sample {
            Some(Ok(status)) => {
                refresh |= self.misses != 0;
                self.misses = 0;
                self.immediate_fault = None;
                let rates = self.meter.sample(
                    now,
                    status.sample_elapsed_us,
                    [status.total_bytes_up, status.total_bytes_down],
                );
                Some((status, rates))
            }
            Some(Err(reason)) => {
                self.misses = self.misses.saturating_add(1);
                if reason != Fault::Unavailable {
                    self.immediate_fault = Some(reason);
                }
                None
            }
            None => None,
        };
        let fault = self
            .immediate_fault
            .or((self.misses >= 3).then_some(Fault::Unavailable));
        if fault.is_some() {
            self.meter = Meter::default();
        }
        Observation {
            data,
            fault,
            refresh,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_common::management::response_body;

    fn sample(bytes: u64) -> Result<Status, Fault> {
        parse_status(
            &serde_json::json!({
                "local_bind": "127.0.0.1:1080",
                "total_bytes_up": bytes,
                "total_bytes_down": bytes,
                "egress_verified": true,
            })
            .to_string(),
        )
    }

    #[test]
    fn fragmented_status_samples_use_the_producer_clock_and_preserve_direction() {
        let instance = InstanceId::generate().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let worker = std::thread::spawn(move || {
            for (clock, up, down) in [
                (10_000_000, 40, 70),
                (10_500_000, 500_040, 2_000_070),
                (12_500_000, 500_040, 2_000_070),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(REQUEST_TIMEOUT)).unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                    assert!(request.len() < 512);
                }
                let body = serde_json::json!({
                    "schema_version": 1,
                    "local_bind":"127.0.0.1:1080", "egress_verified":true,
                    "sample_elapsed_us":clock, "total_bytes_up":up, "total_bytes_down":down
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nX-Mirage-Instance: {instance}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                for part in response.as_bytes().chunks(17) {
                    stream.write_all(part).unwrap();
                }
            }
        });
        let mut monitor = Monitor::default();
        let start = Instant::now();
        let mut read = |delay| {
            let body = http_get(&addr, "/api/status", instance).unwrap();
            monitor
                .observe(
                    1,
                    Some(parse_status(&body)),
                    start + Duration::from_millis(delay),
                )
                .data
                .unwrap()
                .1
        };
        assert_eq!(read(0)[0].interval, None);
        let [up, down] = read(1480);
        assert_eq!(up.interval, Some(Duration::from_millis(500)));
        assert_eq!(up.bits, "8.000 Mbps");
        assert_eq!(down.bits, "32.000 Mbps");
        for transfer in read(2480) {
            assert_eq!(transfer.interval, Some(Duration::from_secs(2)));
            assert_eq!(transfer.rate, "0 B/s");
        }
        worker.join().unwrap();
    }

    #[test]
    fn another_listener_cannot_supply_status_or_bridges_and_recovery_rebaselines() {
        let expected = InstanceId::generate().unwrap();
        let other = InstanceId::generate().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let worker = std::thread::spawn(move || {
            for (path, body) in [
                (
                    "/api/status",
                    include_str!("../../../.github/fixtures/status-v1.json"),
                ),
                ("/api/bridges", "[]"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(REQUEST_TIMEOUT)).unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                    assert!(request.len() < 512);
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with(&format!("GET {path} ")));
                assert!(!request.contains(&expected.to_string()));
                write!(stream, "HTTP/1.0 200 OK\r\nX-Mirage-Instance: {other}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let mut monitor = Monitor::default();
        let now = Instant::now();
        monitor.observe(1, Some(sample(10)), now);
        let reply = http_get(&addr, "/api/status", expected).and_then(|s| parse_status(&s));
        let observed = monitor.observe(1, Some(reply), now);
        assert!(observed.data.is_none());
        assert_eq!(observed.fault, Some(Fault::Unverified));
        assert_eq!(
            http_get(&addr, "/api/bridges", expected),
            Err(Fault::Unverified)
        );
        worker.join().unwrap();
        let missed = monitor.observe(1, Some(Err(Fault::Unavailable)), now);
        assert_eq!(missed.fault, Some(Fault::Unverified));
        let good = monitor.observe(1, Some(sample(20)), now + Duration::from_secs(1));
        assert!(good.refresh);
        assert_eq!(good.fault, None);
        assert_eq!(good.data.unwrap().1[0].interval, None);
    }

    #[test]
    fn management_rejects_incomplete_and_ambiguous_http_replies() {
        let valid = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
        assert_eq!(response_body(valid.as_bytes()), Some("{}"));
        for response in [
            "HTTP/1.1 500 Error\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}x",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
        ] {
            assert!(response_body(response.as_bytes()).is_none());
        }
    }

    #[test]
    fn unknown_versions_and_malformed_fields_do_not_look_like_a_disconnect() {
        let sample = r#""local_bind":"127.0.0.1:1080","total_bytes_up":0,"total_bytes_down":1,"egress_verified":true"#;
        for version in [
            "0",
            "2",
            "null",
            "true",
            "1.0",
            "\"1\"",
            "-1",
            "1,\"schema_version\":1",
        ] {
            let body = format!(r#"{{"schema_version":{version},{sample}}}"#);
            assert_eq!(parse_status(&body).unwrap_err(), Fault::Incompatible);
        }
        for field in [
            r#""total_bytes_up":1"#,
            r#""uptime_secs":-1"#,
            r#""active_sessions":"two""#,
        ] {
            let body = format!("{{{field},{sample}}}");
            assert_eq!(parse_status(&body).unwrap_err(), Fault::Incompatible);
        }
        assert_eq!(parse_status("{").unwrap_err(), Fault::Unavailable);
    }

    #[test]
    fn missing_status_recovers_without_reporting_an_inflated_rate() {
        let now = Instant::now();
        let mut monitor = Monitor::default();
        let initial = monitor.observe(1, Some(sample(10)), now);
        assert!(initial.refresh);
        for miss in 1..=3 {
            let observed = monitor.observe(1, Some(Err(Fault::Unavailable)), now);
            assert_eq!(observed.fault, (miss == 3).then_some(Fault::Unavailable));
            assert!(observed.data.is_none());
        }
        let good = monitor.observe(1, Some(sample(1_000_010)), now + Duration::from_secs(1));
        assert!(good.refresh);
        assert_eq!(good.fault, None);
        let (_, [up, _]) = good.data.unwrap();
        assert_eq!(up.rate, "—");
        let good = monitor.observe(1, Some(sample(2_000_010)), now + Duration::from_secs(2));
        assert!(!good.refresh);
        assert_eq!(good.data.unwrap().1[0].bits, "8.000 Mbps");
        let restart = monitor.observe(2, Some(sample(3_000_010)), now + Duration::from_secs(3));
        assert!(restart.refresh);
        assert_eq!(restart.data.unwrap().1[0].rate, "—");
    }

    #[test]
    fn incompatibility_is_immediate_and_clears_on_valid_sample_or_exit() {
        let now = Instant::now();
        let mut monitor = Monitor::default();
        for reason in [Fault::Incompatible, Fault::Unavailable] {
            let reply = monitor.observe(1, Some(Err(reason)), now);
            assert_eq!(reply.fault, Some(Fault::Incompatible));
            assert!(reply.data.is_none());
        }
        let recovered = monitor.observe(1, Some(sample(10)), now);
        assert_eq!(recovered.fault, None);
        assert!(recovered.refresh);
        monitor.observe(1, Some(Err(Fault::Incompatible)), now);
        assert_eq!(monitor.observe(1, None, now).fault, None);
    }
}
