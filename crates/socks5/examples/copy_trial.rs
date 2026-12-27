//! One verified, in-memory application copy for the paired host runner.
#![forbid(unsafe_code)]

mod common;

use std::io::{self, Write};
use std::time::Instant;

use common::{trial, wait_for_ack, PAYLOAD, WATCHDOG};

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let elapsed = |start: &Instant| start.elapsed().as_nanos();
    let copy = trial(Instant::now, elapsed, elapsed);
    let (delivered, first, completion) = tokio::time::timeout(WATCHDOG, copy).await??;
    writeln!(
        io::stdout(),
        r#"{{"schema_version":1,"payload_bytes":{PAYLOAD},"delivered_bytes":{delivered},"first_byte_ns":{first},"completion_ns":{completion}}}"#
    )?;
    io::stdout().flush()?;
    wait_for_ack()
}
