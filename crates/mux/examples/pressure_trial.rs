//! One isolated queue pressure trial. Pass the number of healthy lanes.
#![forbid(unsafe_code)]

#[path = "../tests/support/pressure.rs"]
mod pressure;

use std::io::{self, BufRead, Read, Write};
use std::sync::mpsc;
use std::time::Duration;

use pressure::{exercise, ROUNDS, WINDOW};
use tokio::time::timeout;

fn lane_count() -> io::Result<usize> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    match (first.as_ref().and_then(|arg| arg.to_str()), args.next()) {
        (Some("0"), None) => Ok(0),
        (Some("1"), None) => Ok(1),
        (Some("8"), None) => Ok(8),
        (Some("32"), None) => Ok(32),
        (Some("128"), None) => Ok(128),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected exactly one lane count: 0, 1, 8, 32 or 128",
        )),
    }
}

// Let the runner sample the live process. A detached reader avoids blocking
// Tokio's runtime shutdown indefinitely if the parent never acknowledges.
fn wait_for_ack() -> io::Result<()> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = io::stdin().lock().take(2).read_line(&mut line);
        let _ = tx.send(result.map(|_| line));
    });
    let ack = rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "acknowledgement timeout"))??;
    match ack.as_str() {
        "" | "\n" | "\r\n" => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a newline",
        )),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let lanes = lane_count()?;
    let s = timeout(Duration::from_secs(60), exercise(lanes)).await?;
    if s.samples != 8 * ROUNDS + 2 || s.retained_send_bytes != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete sampling or retained send capacity",
        ));
    }

    // Combined totals include the stalled stream's two recovered windows.
    writeln!(
        io::stdout(),
        concat!(
            r#"{{"schema_version":1,"lanes":{},"blocked":1,"rounds":{},"window":{},"samples":{},"#,
            r#""accepted_bytes":{},"delivered_bytes":{},"data_written":{},"data_read":{},"#,
            r#""send_discarded":{},"receive_discarded":{},"outstanding_peak":{},"#,
            r#""send_peak":{},"receive_peak":{},"payload_peak":{},"#,
            r#""send_capacity_peak":{},"receive_capacity_peak":{},"capacity_peak":{},"#,
            r#""pending_frames_peak":{},"retained_send_bytes":{},"outstanding_final":{},"#,
            r#""app_payload_peak":{}}}"#
        ),
        lanes,
        ROUNDS,
        WINDOW,
        s.samples,
        s.accepted,
        s.consumed,
        s.data_written,
        s.data_read,
        s.send_discarded,
        s.receive_discarded,
        s.outstanding_peak,
        s.send_peak,
        s.receive_peak,
        s.payload_peak,
        s.send_capacity_peak,
        s.receive_capacity_peak,
        s.capacity_peak,
        s.pending_frames_peak,
        s.retained_send_bytes,
        s.outstanding(),
        s.app_payload_peak,
    )?;
    io::stdout().flush()?;
    wait_for_ack()
}
