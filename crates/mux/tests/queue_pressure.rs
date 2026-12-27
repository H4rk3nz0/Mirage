//! Ordinary mux queue occupancy during synchronized request and echo phases.
//! Application writes and reads are disjoint, so each outstanding-byte maximum
//! occurs at a phase boundary. Internal queue values are sampled maxima only.
//! They exclude the carrier, in-flight frames and allocator overhead. This
//! fixture does not measure process resident memory.

#[path = "support/pressure.rs"]
mod pressure;

use std::time::Duration;

use pressure::{exercise, ROUNDS, WINDOW};
use tokio::time::timeout;

#[tokio::test]
async fn queue_counters_follow_short_reads_and_recovery() {
    for lanes in [0, 1] {
        let stats = timeout(Duration::from_secs(15), exercise(lanes))
            .await
            .unwrap();
        assert_eq!(stats.samples, 8 * ROUNDS + 2);
        assert_eq!(stats.retained_send_bytes, 0);
    }
}

#[tokio::test]
#[ignore = "offline queue pressure matrix, run in release mode with --nocapture"]
async fn measure_queue_pressure() {
    for lanes in [1, 8, 32, 128] {
        let s = timeout(Duration::from_secs(60), exercise(lanes))
            .await
            .unwrap_or_else(|_| panic!("mux_pressure_timeout lanes={lanes}"));
        // The byte total covers healthy round trips. The outstanding and
        // queue samples also include the two windows on the stalled lane.
        println!(
            "mux_pressure lanes={lanes} blocked=1 rounds={ROUNDS} window={WINDOW} completed={lanes} \
             bytes={} samples={} outstanding_peak={} send_peak={} receive_peak={} payload_peak={} \
             send_capacity_peak={} receive_capacity_peak={} capacity_peak={} pending_frames_peak={} \
             outstanding_final={} timeouts=0 half_closed={lanes} retained_send_bytes={}",
            s.consumed - 2 * WINDOW,
            s.samples,
            s.outstanding_peak,
            s.send_peak,
            s.receive_peak,
            s.payload_peak,
            s.send_capacity_peak,
            s.receive_capacity_peak,
            s.capacity_peak,
            s.pending_frames_peak,
            s.outstanding(),
            s.retained_send_bytes,
        );
        assert_eq!(s.retained_send_bytes, 0);
    }
}
