//! Count allocator requests during one verified copy, independently of timing.
#![forbid(unsafe_code)]

mod common;

use std::alloc::System;
use std::hint::black_box;
use std::io::{self, Write};

use common::{trial, wait_for_ack, PAYLOAD, WATCHDOG};
use stats_alloc::{Region, Stats, StatsAlloc, INSTRUMENTED_SYSTEM};

#[global_allocator]
static ALLOC: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

fn calibrate() -> io::Result<()> {
    let region = Region::new(ALLOC);
    let mut data = black_box(vec![0_u8; black_box(4096)]);
    data.reserve_exact(black_box(4096));
    black_box(&data);
    drop(data);

    // stats_alloc includes growth in bytes_allocated as well as reporting
    // the signed resize delta. Dropping the grown buffer frees all 8192 bytes.
    let expected = Stats {
        allocations: 1,
        deallocations: 1,
        reallocations: 1,
        bytes_allocated: 8192,
        bytes_deallocated: 8192,
        bytes_reallocated: 4096,
    };
    if region.change() != expected {
        return Err(io::Error::other("allocator calibration failed"));
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    calibrate()?;
    let copy = trial(|| Region::new(ALLOC), |_| (), Region::change);
    let (delivered, (), stats) = tokio::time::timeout(WATCHDOG, copy).await??;
    writeln!(
        io::stdout(),
        concat!(
            r#"{{"schema_version":1,"measurement":"allocations","payload_bytes":{},"#,
            r#""delivered_bytes":{},"allocations":{},"deallocations":{},"reallocations":{},"#,
            r#""bytes_allocated":{},"bytes_deallocated":{},"bytes_reallocated":{}}}"#
        ),
        PAYLOAD,
        delivered,
        stats.allocations,
        stats.deallocations,
        stats.reallocations,
        stats.bytes_allocated,
        stats.bytes_deallocated,
        stats.bytes_reallocated,
    )?;
    io::stdout().flush()?;
    wait_for_ack()
}
