//! Count only wakes of a pending application write, never driver scheduling events.

use std::future::{poll_fn, ready};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Wake, Waker};
use std::time::Duration;

use mirage_mux::{
    ByteUsage, MuxAcceptor, MuxConnection, MuxPolicy, MuxStream, MuxTarget, StreamRole,
    DEFAULT_INITIAL_WINDOW,
};
use tokio::io::{duplex, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

const WINDOW: usize = DEFAULT_INITIAL_WINDOW as usize;
const PREFIX: usize = 997;
const SENTINEL: &[u8] = b"sentinel";

// Forward every call, including any made after cancellation. A wake request
// does not mean that the task was polled or that a byte was accepted.
struct Forward {
    parent: Waker,
    calls: Arc<AtomicUsize>,
}

impl Wake for Forward {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.parent.wake_by_ref();
    }
}

async fn open(client: &MuxConnection, acceptor: &mut MuxAcceptor) -> (MuxStream, MuxStream) {
    let target = MuxTarget::Ipv4 {
        addr: [192, 0, 2, 1],
        port: 443,
    };
    let (tx, rx) = tokio::join!(client.open(target), async {
        acceptor.accept().await.unwrap().accept()
    });
    (tx.unwrap(), rx)
}

async fn finish(tx: &mut MuxStream, rx: &mut MuxStream) {
    tx.shutdown().await.unwrap();
    assert_eq!(rx.read(&mut [0]).await.unwrap(), 0, "unexpected suffix");
    rx.shutdown().await.unwrap();
    assert_eq!(tx.read(&mut [0]).await.unwrap(), 0, "unexpected reply");
}

async fn healthy_echo(client: &MuxConnection, acceptor: &mut MuxAcceptor) {
    let (mut tx, mut rx) = open(client, acceptor).await;
    let message = vec![0xa5; WINDOW];
    let mut received = vec![0; WINDOW];
    tx.write_all(&message).await.unwrap();
    rx.read_exact(&mut received[..PREFIX]).await.unwrap();
    rx.read_exact(&mut received[PREFIX..]).await.unwrap();
    assert!(received == message, "sibling request changed");
    rx.write_all(&received).await.unwrap();
    received.fill(0);
    tx.read_exact(&mut received[..PREFIX]).await.unwrap();
    tx.read_exact(&mut received[PREFIX..]).await.unwrap();
    assert!(received == message, "sibling echo changed");
    finish(&mut tx, &mut rx).await;
}

fn check_direction(sender: ByteUsage, receiver: ByteUsage, expected: usize) {
    assert_eq!(sender.stream_written, expected as u64);
    assert_eq!(sender.data_written, sender.stream_written);
    assert_eq!(receiver.data_read, sender.data_written);
    assert_eq!(receiver.stream_read, receiver.data_read);
    assert_eq!((sender.send_discarded, receiver.receive_discarded), (0, 0));
    assert_eq!((sender.frame_queue_data, sender.writer_data), (0, 0));
}

async fn exercise(cancel: bool) {
    let (a, b) = duplex(WINDOW);
    let (client, _) = MuxConnection::new(a, StreamRole::Initiator, MuxPolicy::default());
    let (bridge, mut acceptor) = MuxConnection::new(b, StreamRole::Responder, MuxPolicy::default());
    let (mut tx, mut rx) = open(&client, &mut acceptor).await;
    let data: Vec<_> = (0..2 * WINDOW).map(|i| (i % 251) as u8).collect();
    tx.write_all(&data).await.unwrap();
    while bridge.queue_usage().receive_bytes != WINDOW {
        assert!(!bridge.is_closed());
        tokio::task::yield_now().await;
    }
    assert_eq!(client.queue_usage().send_bytes, WINDOW);

    let calls = Arc::new(AtomicUsize::new(0));
    let mut polls = 0usize;
    let mut pending = 0usize;
    let mut write = poll_fn(|cx| {
        polls += 1;
        let waker = Waker::from(Arc::new(Forward {
            parent: cx.waker().clone(),
            calls: Arc::clone(&calls),
        }));
        let result = Pin::new(&mut tx).poll_write(&mut Context::from_waker(&waker), SENTINEL);
        if result.is_pending() {
            pending += 1;
        }
        result
    });
    tokio::select! {
        biased;
        _ = &mut write => panic!("sentinel did not block"),
        () = ready(()) => {}
    }
    // Move the same future into the retained case or drop it immediately.
    let retained = (!cancel).then_some(write);

    // The prefix is below the default credit threshold. Give both drivers
    // work on a sibling without restoring credit to the blocked sender.
    let mut recovered = vec![0; data.len()];
    rx.read_exact(&mut recovered[..PREFIX]).await.unwrap();
    healthy_echo(&client, &mut acceptor).await;
    assert_eq!(client.open_stream_count(), 1);
    assert_eq!(bridge.open_stream_count(), 1);
    assert_eq!(client.queue_usage().send_bytes, WINDOW);
    assert_eq!(bridge.queue_usage().receive_bytes, WINDOW - PREFIX);
    let idle_wakes = calls.load(Ordering::Relaxed);
    assert_eq!(idle_wakes, 0);

    rx.read_exact(&mut recovered[PREFIX..]).await.unwrap();
    assert!(recovered == data, "blocked stream payload changed");
    // Inspect the original registration before polling a retained write
    // again. Its parent task could also have resumed for the sibling or read.
    let wakes = calls.load(Ordering::Relaxed);
    let accepted = if let Some(write) = retained {
        assert_eq!(wakes, 1, "capacity returned without waking the writer");
        let n = write.await.unwrap();
        assert_eq!(n, SENTINEL.len());
        let mut suffix = [0; SENTINEL.len()];
        rx.read_exact(&mut suffix).await.unwrap();
        assert_eq!(&suffix, SENTINEL);
        n
    } else {
        // A cancelled write may leave one registration until capacity returns.
        assert!(wakes <= 1);
        0
    };
    assert_eq!(pending, 1);
    assert_eq!(polls, pending + usize::from(!cancel));
    finish(&mut tx, &mut rx).await;
    assert_eq!(calls.load(Ordering::Relaxed), wakes);
    assert_eq!(client.open_stream_count(), 0);
    assert_eq!(bridge.open_stream_count(), 0);
    let (a, b) = (client.byte_usage(), bridge.byte_usage());
    let forward = data.len() + WINDOW + accepted;
    check_direction(a, b, forward);
    check_direction(b, a, WINDOW);
    client.close();
    bridge.close();

    println!(
        "mux_wake cancelled={} prefix={PREFIX} polls={polls} pending={pending} ready={} \
         idle_wakes={idle_wakes} live_wakes={} late_wakes={} sentinel_bytes={accepted} \
         forward_bytes={forward} reverse_bytes={WINDOW}",
        usize::from(cancel),
        polls - pending,
        if cancel { 0 } else { wakes },
        if cancel { wakes } else { 0 },
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pending_sentinel_wakes_and_recovery() {
    for cancel in [false, true] {
        timeout(Duration::from_secs(15), exercise(cancel))
            .await
            .expect("blocked stream or sibling stalled");
    }
}
