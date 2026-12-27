//! Fixed-budget, in-memory exercise of mux credit over a paced duplex stream.
//! No sockets, DNS or external services. Time advances only when tasks block.
use mirage_mux::{MuxConnection, MuxPolicy, MuxTarget, StreamRole};
use mirage_transport_reality::paced::{Carrier, PacedChannel};
use mirage_transport_reality::pacer::{CarrierSchedule, Dir, EmitToken};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

fn channels(up_interval_ms: usize, up_record: usize) -> (PacedChannel, PacedChannel) {
    let mut schedule = CarrierSchedule {
        flow: 1,
        opens_at: 0.0,
        tokens: Vec::new(),
    };
    for ms in 0..10000 {
        let t = ms as f64 / 1000.0;
        if ms % up_interval_ms == 0 {
            schedule.tokens.push(EmitToken {
                t,
                bytes: up_record,
                dir: Dir::Up,
            });
        }
        schedule.tokens.push(EmitToken {
            t,
            bytes: 1460,
            dir: Dir::Down,
        });
    }
    let (a, b) = tokio::io::duplex(65536);
    let client = PacedChannel::spawn_for_carrier(a, &schedule, 0, Dir::Up, Carrier::tls());
    let bridge = PacedChannel::spawn_for_carrier(b, &schedule, 0, Dir::Down, Carrier::tls());
    (client, bridge)
}

async fn download(
    up_interval_ms: usize,
    up_record: usize,
    read_size: usize,
    window: u32,
    reserve: bool,
) -> u128 {
    let (client, bridge) = channels(up_interval_ms, up_record);
    transfer(client, bridge, read_size, window, reserve).await
}

async fn transfer<C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    client: C,
    bridge: C,
    read_size: usize,
    window: u32,
    reserve: bool,
) -> u128 {
    // A different window requires agreement by both endpoints. Limit these
    // experiments to an isolated pair, with no production configuration.
    let policy = MuxPolicy {
        initial_window: window,
        ..MuxPolicy::default()
    };
    let (tx, _) = if reserve {
        MuxConnection::with_receive_reserve(client, StreamRole::Initiator, policy.clone())
    } else {
        MuxConnection::new(client, StreamRole::Initiator, policy.clone())
    };
    let (rx, mut incoming) = MuxConnection::new(bridge, StreamRole::Responder, policy);
    let (request, mut sender) = tokio::join!(
        tx.open(MuxTarget::Ipv4 {
            addr: [127, 0, 0, 1],
            port: 1234
        }),
        async { incoming.accept().await.unwrap().accept() }
    );
    let mut reader = request.unwrap();
    let payload = (0..251u8).cycle().take(1048576).collect::<Vec<_>>();
    let mut received = vec![0; payload.len()];
    let start = Instant::now();
    let send = async {
        sender.write_all(&payload).await.unwrap();
        sender.shutdown().await.unwrap();
    };
    let receive = async {
        let mut pos = 0;
        while pos < received.len() {
            let end = (pos + read_size).min(received.len());
            let n = reader.read(&mut received[pos..end]).await.unwrap();
            assert_ne!(n, 0, "unexpected EOF after {pos} bytes");
            pos += n;
        }
        assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
    };
    tokio::join!(send, receive);
    let ms = start.elapsed().as_millis();
    assert!(received == payload);
    tx.close();
    rx.close();
    ms
}

#[tokio::test(start_paused = true)]
async fn paced_credit_returns_across_multiple_windows() {
    let ms = tokio::time::timeout(
        Duration::from_secs(5),
        download(30, 121, 16384, mirage_mux::DEFAULT_INITIAL_WINDOW, true),
    )
    .await
    .expect("mux credit stalled");
    assert!(
        (730..=1000).contains(&ms),
        "unexpected completion time {ms} ms"
    );
}

#[tokio::test(start_paused = true)]
async fn bounded_reserve_reduces_credit_stalls_with_an_ordinary_sender() {
    let timed = |reserve| {
        tokio::time::timeout(
            Duration::from_secs(5),
            download(100, 121, 16384, mirage_mux::DEFAULT_INITIAL_WINDOW, reserve),
        )
    };
    let baseline = timed(false).await.unwrap();
    let expanded = timed(true).await.unwrap();
    assert!(
        expanded >= 730 && expanded * 2 < baseline,
        "{expanded} vs {baseline} ms"
    );
}

// Use the normal authenticated session API with disposable test identities.
// Exclude handshake and stream open from the timed region, as in the raw test.
async fn session_download(interval: usize, reserve: bool) -> u128 {
    use mirage_crypto::{
        ed25519_dalek::SigningKey,
        x25519_dalek::{PublicKey, StaticSecret},
    };
    use mirage_discovery::{replay::ReplaySet, token_fs::EpochSigner};
    use mirage_session::{accept, connect_fs, TokenVerifier};
    let now = 1_700_000_000;
    let operator = SigningKey::from_bytes(&[1; 32]);
    let operator_pk = operator.verifying_key().to_bytes();
    let bridge_pk = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
    let bridge_key = StaticSecret::from([3; 32]);
    let bridge_public = PublicKey::from(&bridge_key);
    let signer = EpochSigner::generate(&operator, 1, now + 86400).unwrap();
    let token = signer.sign_token([4; 32], bridge_pk, now + 3600);
    let mut replay = ReplaySet::new(16);
    let mut verifier = TokenVerifier::new(&mut replay, now);
    let (client, bridge) = channels(interval, 1460);
    let (client, bridge) = tokio::join!(
        connect_fs(client, &[5; 32], bridge_public.as_bytes(), &token),
        accept(
            bridge,
            bridge_key.as_bytes(),
            &bridge_pk,
            &operator_pk,
            &mut verifier
        )
    );
    transfer(
        client.unwrap(),
        bridge.unwrap(),
        16384,
        mirage_mux::DEFAULT_INITIAL_WINDOW,
        reserve,
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn authenticated_stream_uses_early_return_slots() {
    // The sender uses the ordinary 64 KiB driver. The old gradual reserve
    // growth took 1,668 virtual ms here, with only one return slot per 200 ms.
    let ms = tokio::time::timeout(Duration::from_secs(5), session_download(200, true))
        .await
        .expect("authenticated transfer stalled");
    assert!(
        (730..=1200).contains(&ms),
        "unexpected completion time {ms} ms"
    );
}

#[tokio::test(start_paused = true)]
#[ignore = "offline authenticated 1 MiB transfer across four return intervals"]
async fn authenticated_download_sweep() {
    for gap in [10, 50, 100, 200] {
        for reserve in [false, true] {
            let ms = tokio::time::timeout(Duration::from_secs(30), session_download(gap, reserve))
                .await
                .expect("session stalled");
            println!("session gap={gap} reserve={reserve} ms={ms}");
        }
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "offline sweep of reverse capacity and read fragmentation"]
async fn reverse_credit_sweep() {
    let four_frames = 4 * mirage_mux::frame::MAX_MUX_FRAME_BODY as u32;
    for (window, reserve) in [
        (mirage_mux::DEFAULT_INITIAL_WINDOW, false),
        (mirage_mux::DEFAULT_INITIAL_WINDOW, true),
        (four_frames, false),
        (131072, false),
        (262144, false),
    ] {
        for bytes in [121, 36] {
            for read in [16384, 4096] {
                for gap in [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 60, 80, 100, 150, 200] {
                    let ms = tokio::time::timeout(
                        Duration::from_secs(30),
                        download(gap, bytes, read, window, reserve),
                    )
                    .await
                    .expect("mux credit stalled");
                    println!("window={window} reserve={reserve} up={bytes} read={read} gap={gap} ms={ms}");
                }
            }
        }
    }
}
