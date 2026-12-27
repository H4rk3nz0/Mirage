//! Offline end-to-end goodput check. The clock is paused so a faster machine
//! cannot buy extra slots. Only bytes delivered by the receiving parser count.
use mirage_transport_reality::paced::{Carrier, PacedChannel};
use mirage_transport_reality::pacer::{CarrierSchedule, Dir, EmitToken};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

const SLOTS: usize = 4096;
const MIXED: &[usize] = &[64, 137, 256, 83, 1460, 512, 1452, 203, 74, 1280, 4096];

async fn exercise(name: &str, sizes: &[usize], cycles: usize, buffer: usize) {
    let carrier = Carrier::tls();
    let mut schedule = CarrierSchedule {
        flow: 1,
        opens_at: 0.0,
        tokens: Vec::new(),
    };
    let mut available = 0;
    let mut wire = 0;
    for i in 0..SLOTS {
        let bytes = sizes[i % sizes.len()];
        let t = (i / 8) as f64 / 1000.0;
        if i % 4 == 0 {
            schedule.tokens.push(EmitToken {
                t,
                bytes: 121,
                dir: Dir::Up,
            });
        }
        schedule.tokens.push(EmitToken {
            t,
            bytes,
            dir: Dir::Down,
        });
        // Independent reference for a TLS record and the two u16 frame lengths.
        available += bytes - 21 - 4;
        wire += bytes;
    }
    let span_ms = (SLOTS - 1) / 8;
    let ideal = Duration::from_millis((cycles * span_ms + (cycles - 1) * 50) as u64);
    let payload = (0..251u8)
        .cycle()
        .take(available * cycles)
        .collect::<Vec<_>>();
    let mut received = Vec::with_capacity(payload.len() + 1);
    let (tx, rx) = tokio::io::duplex(buffer);
    let mut sender = PacedChannel::spawn_for_carrier(tx, &schedule, 0, Dir::Down, carrier);
    let mut receiver = PacedChannel::spawn_for_carrier(rx, &schedule, 0, Dir::Up, carrier);
    let virtual_start = Instant::now();
    let wall_start = std::time::Instant::now();
    let send = async {
        sender.write_all(&payload).await.unwrap();
        sender.shutdown().await.unwrap();
    };
    let receive = async {
        receiver.shutdown().await.unwrap();
        receiver.read_to_end(&mut received).await.unwrap();
    };
    tokio::time::timeout(ideal + Duration::from_secs(2), async {
        tokio::join!(send, receive);
    })
    .await
    .expect("saturated transfer stalled");
    let wall = wall_start.elapsed();
    let elapsed = virtual_start.elapsed();
    assert_eq!(received.len(), payload.len());
    assert!(received == payload, "payload changed in transit");
    assert!(
        elapsed >= ideal && elapsed <= ideal + Duration::from_millis(2),
        "{name}: expected {ideal:?} of replay, took {elapsed:?}"
    );
    println!(
        "{name} frames={} wire={} delivered={} virtual_ms={} wall_us={}",
        SLOTS * cycles,
        wire * cycles,
        received.len(),
        elapsed.as_millis(),
        wall.as_micros()
    );
}

#[tokio::test(start_paused = true)]
async fn saturated_replay_delivers_the_full_budget_across_wraps() {
    // Force partial writes, split headers, a queue fill and a replay wrap.
    exercise("fragmented", MIXED, 2, 997).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "offline measurement, use --release --ignored --nocapture"]
async fn measure_paced_goodput() {
    exercise("small", &[128], 64, 65536).await;
    exercise("mixed", MIXED, 8, 65536).await;
    exercise("mtu", &[1460], 6, 65536).await;
    exercise("bulk", &[16384], 1, 65536).await;
    exercise("fragmented", MIXED, 8, 997).await;
}
