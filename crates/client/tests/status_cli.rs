//! Test the shipped status subcommand against a one-request loopback fixture.
//! No daemon, real profile, external endpoint or networking privilege needed.

use std::process::{Command, Output, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

const SAMPLE: &str = include_str!("../../../.github/fixtures/status-v1.json");

async fn snapshot(body: String) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let child = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_mirage-client"))
            .args(["status", "--json", "--management-bind", &addr.to_string()])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    });
    timeout(Duration::from_secs(10), async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 4096);
            request.push(socket.read_u8().await.unwrap());
        }
        assert!(request.starts_with(b"GET /api/status HTTP/1.1\r\n"));
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
        // A support snapshot must not request per-bridge details.
        tokio::select! {
            accepted = listener.accept() => panic!("unexpected second request: {accepted:?}"),
            result = child => result.unwrap(),
        }
    })
    .await
    .expect("status command did not finish")
}

#[tokio::test]
async fn prints_one_aggregate_without_contacting_the_bridges_endpoint() {
    let mut fixture: serde_json::Value = serde_json::from_str(SAMPLE).unwrap();
    fixture["extra"] = "private-canary".into();
    fixture["version"] = "private-canary".into();
    for legacy in [false, true] {
        if legacy {
            fixture.as_object_mut().unwrap().remove("schema_version");
            fixture["egress_verified"] = false.into();
        }
        let result = snapshot(fixture.to_string()).await;
        assert!(result.status.success());
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(!text.contains("127.0.0.1") && !text.contains("private-canary"));
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["ok"], true);
        assert_eq!(
            json["state"],
            if legacy { "proxy_ready" } else { "connected" }
        );
        assert_eq!(json["total_bytes_up"], 1024);
        assert_eq!(json["source_schema"].is_null(), legacy);
    }
}

#[tokio::test]
async fn unknown_status_cannot_be_displayed_as_ready() {
    let mut fixture: serde_json::Value = serde_json::from_str(SAMPLE).unwrap();
    fixture["schema_version"] = 2.into();
    let result = snapshot(fixture.to_string()).await;
    assert_eq!(result.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "schema_version": 1, "ok": false, "error": "incompatible_status"
        })
    );
}
