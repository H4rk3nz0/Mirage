//! Exercise ordinary mux backpressure with no sockets, pacing or extra credit.
//! Timeouts guard against deadlock. Progress assertions use stream events.

use std::future::{ready, Future};
use std::io::ErrorKind;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use mirage_mux::{
    MuxAcceptor, MuxConnError, MuxConnection, MuxPolicy, MuxStream, MuxTarget, StreamRole,
    DEFAULT_INITIAL_WINDOW,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::timeout;

#[path = "support/lane_activity.rs"]
mod lane_activity;
use lane_activity::{Activity, Observe};

const WINDOW: usize = DEFAULT_INITIAL_WINDOW as usize;
const STAGED: usize = 2 * WINDOW;
const DEADLINE: Duration = Duration::from_secs(15);

fn connection(limit: u32) -> (MuxConnection, MuxConnection, MuxAcceptor) {
    let policy = MuxPolicy {
        max_concurrent_streams: limit,
        ..MuxPolicy::default()
    };
    // Split full-sized mux frames across many carrier reads.
    let (a, b) = tokio::io::duplex(997);
    let (client, _) = MuxConnection::new(a, StreamRole::Initiator, policy.clone());
    let (bridge, acceptor) = MuxConnection::new(b, StreamRole::Responder, policy);
    (client, bridge, acceptor)
}

fn target() -> MuxTarget {
    // The acceptor acknowledges this placeholder without dialing it.
    MuxTarget::Ipv4 {
        addr: [192, 0, 2, 1],
        port: 443,
    }
}

async fn open(client: &MuxConnection, acceptor: &mut MuxAcceptor) -> (MuxStream, MuxStream) {
    let (outgoing, incoming) = tokio::join!(client.open(target()), async {
        acceptor.accept().await.expect("incoming stream").accept()
    });
    (outgoing.expect("stream accepted"), incoming)
}

fn payload(lane: u8) -> Vec<u8> {
    (0..3 * WINDOW + 17 + usize::from(lane))
        .map(|i| ((i % 251) as u8).wrapping_add(lane))
        .collect()
}

// Poll the operation once before the always-ready branch. This distinguishes
// real backpressure from a task which simply has not run yet.
async fn must_block(write: impl Future) {
    tokio::select! {
        biased;
        _ = write => panic!("write completed while the receive window was full"),
        () = ready(()) => {}
    }
}

struct Start {
    ready: Barrier,
    at: OnceLock<Instant>,
}

struct Sample {
    bytes: usize,
    first_ns: u128,
    complete_ns: u128,
}

async fn transfer(
    mut tx: MuxStream,
    mut rx: MuxStream,
    expected: Vec<u8>,
    queued: usize,
    start: Option<&Start>,
    observer: impl Observe,
) -> Sample {
    let mut actual = vec![0; expected.len()];
    // All healthy lanes start from one clock after setup and buffer allocation.
    // The withheld reader has its own clock beginning at release.
    let origin = if let Some(start) = start {
        start.ready.wait().await;
        *start.at.get_or_init(Instant::now)
    } else {
        Instant::now()
    };
    let joined = async {
        tokio::join!(
            async {
                tx.write_all(&expected[queued..]).await.unwrap();
                tx.shutdown().await.unwrap();
                assert_eq!(tx.read(&mut [0]).await.unwrap(), 0, "missing return EOF");
            },
            async {
                let n = rx.read(&mut actual).await.unwrap();
                let first_ns = origin.elapsed().as_nanos();
                assert_ne!(n, 0, "unexpected early EOF");
                rx.read_exact(&mut actual[n..]).await.unwrap();
                let complete_ns = origin.elapsed().as_nanos();
                assert_eq!(rx.read(&mut [0]).await.unwrap(), 0, "unexpected suffix");
                rx.shutdown().await.unwrap();
                Sample {
                    bytes: actual.len(),
                    first_ns,
                    complete_ns,
                }
            }
        )
    };
    let (_, sample) = observer.observe(joined).await;
    assert!(actual == expected, "payload differs on stream {}", tx.id());
    sample
}

async fn isolate(siblings: u8, observer: impl Observe) -> (Vec<(u8, Sample)>, Sample) {
    let (client, bridge, mut acceptor) = connection(u32::from(siblings) + 1);
    let (mut tx, rx) = open(&client, &mut acceptor).await;
    let data = payload(0);
    // One window consumes all peer credit. Another fills the sending buffer.
    // Cancel a pending write and later check that none of its bytes arrived.
    tx.write_all(&data[..STAGED]).await.unwrap();
    must_block(tx.write(b"cancelled")).await;

    let mut pairs = Vec::new();
    for _ in 0..siblings {
        pairs.push(open(&client, &mut acceptor).await);
    }
    let start = Arc::new(Start {
        ready: Barrier::new(usize::from(siblings)),
        at: OnceLock::new(),
    });
    let mut tasks = JoinSet::new();
    for (lane, (sender, reader)) in (1..=siblings).zip(pairs) {
        let start = Arc::clone(&start);
        let observer = observer.clone();
        tasks.spawn(async move {
            let sample = transfer(sender, reader, payload(lane), 0, Some(&start), observer).await;
            (lane, sample)
        });
    }
    let mut samples = Vec::new();
    while let Some(result) = tasks.join_next().await {
        samples.push(result.unwrap());
    }
    assert_eq!(samples.len(), usize::from(siblings));
    assert_eq!(client.open_stream_count(), 1);
    assert_eq!(bridge.open_stream_count(), 1);
    must_block(tx.write(b"still blocked")).await;

    // Only now may the stalled reader return credit.
    let recovery = transfer(tx, rx, data, STAGED, None, ()).await;
    assert_eq!(client.open_stream_count(), 0);
    assert_eq!(bridge.open_stream_count(), 0);
    client.close();
    bridge.close();
    samples.sort_unstable_by_key(|(lane, _)| *lane);
    (samples, recovery)
}

#[tokio::test]
async fn healthy_streams_finish_before_an_unread_stream_recovers() {
    for siblings in [1, 4, 16] {
        timeout(DEADLINE, isolate(siblings, ()))
            .await
            .unwrap_or_else(|_| panic!("mux stalled with {siblings} healthy streams"));
    }
}

// Wall-clock samples are descriptive only. For small populations the nearest
// rank p99 is the maximum. Keep the sample count alongside each distribution.
fn summarize(lanes: u8, metric: &str, values: &mut [u128]) {
    values.sort_unstable();
    let n = values.len();
    let rank = |p: usize| values[(n * p).div_ceil(100) - 1];
    println!(
        "mux_summary lanes={lanes} metric={metric} samples={n} p50={} p95={} p99={} max={}",
        rank(50),
        rank(95),
        rank(99),
        rank(100)
    );
}

#[tokio::test]
#[ignore = "opt-in offline host timing, run in release mode with --nocapture"]
async fn measure_reader_latency() {
    const TRIALS: usize = 5;
    const WATCHDOG: Duration = Duration::from_secs(60);
    println!(
        "mux_run clock=host_monotonic unit=ns trials={TRIALS} warmups=0 watchdog_s={} blocked=1",
        WATCHDOG.as_secs()
    );
    for lanes in [1, 8, 32, 128] {
        let mut first = Vec::new();
        let mut complete = Vec::new();
        for trial in 1..=TRIALS {
            let (samples, recovery) = timeout(WATCHDOG, isolate(lanes, ()))
                .await
                .unwrap_or_else(|_| panic!("mux_timeout lanes={lanes} trial={trial}"));
            for (lane, s) in samples {
                println!(
                    "mux_sample lanes={lanes} trial={trial} lane={lane} bytes={} first_ns={} complete_ns={}",
                    s.bytes, s.first_ns, s.complete_ns
                );
                first.push(s.first_ns);
                complete.push(s.complete_ns);
            }
            println!(
                "mux_recovery lanes={lanes} trial={trial} bytes={} first_ns={} complete_ns={}",
                recovery.bytes, recovery.first_ns, recovery.complete_ns
            );
        }
        summarize(lanes, "first_ns", &mut first);
        summarize(lanes, "complete_ns", &mut complete);
    }
}

#[tokio::test]
#[ignore = "opt-in offline healthy lane activity, run separately from timing with --nocapture"]
async fn measure_lane_activity() {
    for lanes in [1, 8, 32, 128] {
        let activity = Activity::default();
        let (samples, recovery) =
            timeout(Duration::from_secs(60), isolate(lanes, activity.clone()))
                .await
                .unwrap_or_else(|_| panic!("mux activity timeout with {lanes} healthy streams"));
        let healthy_bytes = samples.iter().map(|(_, sample)| sample.bytes).sum();
        activity.report(lanes, healthy_bytes, recovery.bytes);
    }
}

#[tokio::test]
async fn cancelling_a_full_reader_wakes_its_writer_and_releases_the_slot() {
    timeout(DEADLINE, async {
        let (client, bridge, mut acceptor) = connection(2);
        let (mut tx, rx) = open(&client, &mut acceptor).await;
        let sibling = open(&client, &mut acceptor).await;
        assert!(matches!(
            client.open(target()).await,
            Err(MuxConnError::StreamLimit)
        ));

        tx.write_all(&payload(0)[..STAGED]).await.unwrap();
        let (parked, waiting) = tokio::sync::oneshot::channel();
        let blocked = tokio::spawn(async move {
            let write = tx.write(b"pending");
            tokio::pin!(write);
            must_block(write.as_mut()).await;
            parked.send(()).unwrap();
            write.await.unwrap_err().kind()
        });
        waiting.await.unwrap();
        drop(rx);
        assert_eq!(blocked.await.unwrap(), ErrorKind::BrokenPipe);
        assert_eq!(client.open_stream_count(), 1);
        assert_eq!(bridge.open_stream_count(), 1);

        let replacement = open(&client, &mut acceptor).await;
        tokio::join!(
            transfer(sibling.0, sibling.1, payload(1), 0, None, ()),
            transfer(replacement.0, replacement.1, payload(2), 0, None, ())
        );
        assert_eq!(client.open_stream_count(), 0);
        assert_eq!(bridge.open_stream_count(), 0);
        client.close();
        bridge.close();
    })
    .await
    .expect("a cancelled reader stranded its writer or sibling");
}
