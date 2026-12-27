//! Exercise the real daemon and CLI on loopback, without a desktop or bridge.

use mirage_common::management::{response_body, Fault, InstanceId, INSTANCE_ENV, MAX_STATUS};
use serde_json::{json, Value};
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "mirage-test-{}.json",
            InstanceId::generate().unwrap()
        ));
        // A UDP entry avoids the TCP startup probe. Disable eager preflight,
        // persistence and discovery. The synthetic credentials are never used.
        let config = json!({
            "local_bind": "127.0.0.1:0", "bridge_addr": "127.0.0.1:1",
            "bridge_x25519_pk_hex": "11".repeat(32),
            "client_x25519_sk_hex": "22".repeat(32),
            "token_hex": "33".repeat(mirage_discovery::token::TOKEN_LEN),
            "hysteria2_enabled": true, "stream_mux_enabled": false,
            "success_state_path": "", "dht_enabled": false
        });
        let mut file = std::fs::File::create_new(&path).unwrap();
        let fixture = Self(path);
        file.write_all(config.to_string().as_bytes()).unwrap();
        fixture
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn client() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mirage-client"));
    cmd.env_remove(INSTANCE_ENV)
        .env_remove("MIRAGE_INVITE")
        .env_remove("MIRAGE_PROTEUS")
        .env_remove("MIRAGE_PROTEUS_PROFILE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

async fn request(addr: SocketAddr, method: &str, path: &str) -> Vec<u8> {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let control = if method == "POST" {
        "X-Mirage-Control: 1\r\n"
    } else {
        ""
    };
    let req =
        format!("{method} {path} HTTP/1.0\r\nHost: {addr}\r\n{control}Content-Length: 0\r\n\r\n");
    socket.write_all(req.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    socket
        .take(MAX_STATUS as u64 + 1)
        .read_to_end(&mut reply)
        .await
        .unwrap();
    assert!(reply.len() <= MAX_STATUS);
    reply
}

async fn check_launch(file: &Fixture, owner: Option<InstanceId>, other: InstanceId) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cmd = client();
    cmd.arg("--config")
        .arg(&file.0)
        .args(["--management-bind", &addr.to_string()]);
    if let Some(id) = owner {
        cmd.env(INSTANCE_ENV, id.to_string());
    }
    drop(listener);
    let mut daemon = Process(cmd.spawn().unwrap());
    loop {
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "client exited at startup"
        );
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    for path in ["/api/status", "/api/bridges"] {
        let reply = request(addr, "GET", path).await;
        assert_eq!(other.response_body(&reply), Err(Fault::Unverified));
        let body = response_body(&reply).unwrap();
        if let Some(id) = owner {
            assert_eq!(id.response_body(&reply).unwrap(), body);
            assert!(!body.contains(&id.to_string()));
        } else {
            let headers = std::str::from_utf8(&reply)
                .unwrap()
                .split_once("\r\n\r\n")
                .unwrap()
                .0;
            assert!(!headers.to_ascii_lowercase().contains("x-mirage-instance:"));
        }
        let raw: Value = serde_json::from_str(body).unwrap();
        if path == "/api/status" {
            assert_eq!(raw["copy_discarded_bytes_up"], 0);
            assert_eq!(raw["copy_discarded_bytes_down"], 0);
        } else {
            assert!(raw.is_array());
        }
    }

    let mut cli = Process(
        client()
            .args(["status", "--json", "--management-bind", &addr.to_string()])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let exit = loop {
        if let Some(status) = cli.0.try_wait().unwrap() {
            break status;
        }
        sleep(Duration::from_millis(10)).await;
    };
    assert!(exit.success());
    let text = std::io::read_to_string(cli.0.stdout.take().unwrap()).unwrap();
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["ok"], true);
    assert!(!text.contains("copy_discarded_bytes_"));
    if let Some(id) = owner {
        assert!(!text.contains(&id.to_string()));
        assert!(request(addr, "POST", "/api/rediscover")
            .await
            .starts_with(b"HTTP/1.1 404 "));
    }
    assert!(request(addr, "POST", &other.rediscover_path())
        .await
        .starts_with(b"HTTP/1.1 404 "));
    // Exercise route selection without requesting an actual discovery pass.
    let path = owner.map_or_else(|| "/api/rediscover".to_owned(), InstanceId::rediscover_path);
    assert!(request(addr, "GET", &path)
        .await
        .starts_with(b"HTTP/1.1 405 "));
    assert!(daemon.0.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn distinct_launches_and_standalone_client_keep_management_replies_separate() {
    let file = Fixture::new();
    let a = InstanceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let b = InstanceId::parse("fedcba9876543210fedcba9876543210").unwrap();
    for (owner, other) in [(Some(a), b), (Some(b), a), (None, a)] {
        timeout(Duration::from_secs(15), check_launch(&file, owner, other))
            .await
            .expect("local client or status command did not finish");
    }
}
