//! One in-memory pressure workload shared by the integration test and process probe.

use std::future::ready;

use mirage_mux::{
    MuxAcceptor, MuxConnection, MuxPolicy, MuxStream, MuxTarget, StreamRole, DEFAULT_INITIAL_WINDOW,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const WINDOW: usize = DEFAULT_INITIAL_WINDOW as usize;
pub(crate) const ROUNDS: usize = 4;
const PREFIX: usize = 997;

#[derive(Default)]
pub(crate) struct Stats {
    pub(crate) accepted: usize,
    pub(crate) consumed: usize,
    pub(crate) outstanding_peak: usize,
    pub(crate) samples: usize,
    pub(crate) send_peak: usize,
    pub(crate) receive_peak: usize,
    pub(crate) payload_peak: usize,
    pub(crate) send_capacity_peak: usize,
    pub(crate) receive_capacity_peak: usize,
    pub(crate) capacity_peak: usize,
    pub(crate) pending_frames_peak: usize,
    pub(crate) retained_send_bytes: usize,
    pub(crate) app_payload_peak: usize,
    pub(crate) data_written: u64,
    pub(crate) data_read: u64,
    pub(crate) send_discarded: u64,
    pub(crate) receive_discarded: u64,
}

impl Stats {
    pub(crate) fn outstanding(&self) -> usize {
        self.accepted.checked_sub(self.consumed).unwrap()
    }

    fn reconcile(&mut self, client: &MuxConnection, bridge: &MuxConnection) {
        // Both applications have read EOF. Control frames may still be in
        // flight, but all DATA must have crossed both carrier boundaries.
        let a = client.byte_usage();
        let b = bridge.byte_usage();
        for (writer, reader) in [(&a, &b), (&b, &a)] {
            assert_eq!(writer.stream_written, writer.data_written);
            assert_eq!(writer.data_written, reader.data_read);
            assert_eq!(reader.data_read, reader.stream_read);
            assert_eq!((writer.frame_queue_data, writer.writer_data), (0, 0));
        }
        self.data_written = a.data_written + b.data_written;
        self.data_read = a.data_read + b.data_read;
        self.send_discarded = a.send_discarded + b.send_discarded;
        self.receive_discarded = a.receive_discarded + b.receive_discarded;
        assert_eq!(self.data_written, self.accepted as u64);
        assert_eq!(self.data_read, self.consumed as u64);
        assert_eq!((self.send_discarded, self.receive_discarded), (0, 0));
    }

    fn sample(&mut self, a: &MuxConnection, b: &MuxConnection) {
        // Current-thread runtime, no await between the two endpoint samples.
        let (a, b) = (a.queue_usage(), b.queue_usage());
        let send = a.send_bytes + b.send_bytes;
        let receive = a.receive_bytes + b.receive_bytes;
        let send_cap = a.send_capacity + b.send_capacity;
        let receive_cap = a.receive_capacity + b.receive_capacity;
        assert!(send <= send_cap && receive <= receive_cap);
        assert!(send + receive <= self.outstanding());
        self.samples += 1;
        self.outstanding_peak = self.outstanding_peak.max(self.outstanding());
        self.send_peak = self.send_peak.max(send);
        self.receive_peak = self.receive_peak.max(receive);
        self.payload_peak = self.payload_peak.max(send + receive);
        self.send_capacity_peak = self.send_capacity_peak.max(send_cap);
        self.receive_capacity_peak = self.receive_capacity_peak.max(receive_cap);
        self.capacity_peak = self.capacity_peak.max(send_cap + receive_cap);
        self.pending_frames_peak = self
            .pending_frames_peak
            .max(a.pending_frames + b.pending_frames);
    }
}

async fn open(client: &MuxConnection, acceptor: &mut MuxAcceptor) -> (MuxStream, MuxStream) {
    // The peer accepts the address as opaque data. No destination is dialed.
    let target = MuxTarget::Ipv4 {
        addr: [192, 0, 2, 1],
        port: 443,
    };
    let (tx, rx) = tokio::join!(client.open(target), async {
        acceptor.accept().await.unwrap().accept()
    });
    (tx.unwrap(), rx)
}

async fn wait_for_delivery(receiver: &MuxConnection, expected: usize) {
    loop {
        assert!(!receiver.is_closed());
        let arrived = receiver.queue_usage().receive_bytes;
        assert!(arrived <= expected);
        if arrived == expected {
            return;
        }
        tokio::task::yield_now().await;
    }
}

fn buffers(lanes: usize) -> Vec<Vec<u8>> {
    // Avoid constructing even a temporary window in the blocked-only control.
    if lanes == 0 {
        Vec::new()
    } else {
        vec![vec![0; WINDOW]; lanes]
    }
}

// Place one window on each lane before allowing any application reads.
async fn deliver(
    source: &MuxConnection,
    destination: &MuxConnection,
    writers: &mut [MuxStream],
    readers: &mut [MuxStream],
    payloads: &[Vec<u8>],
    already_buffered: usize,
    stats: &mut Stats,
) -> Vec<Vec<u8>> {
    for (tx, data) in writers.iter_mut().zip(payloads) {
        tx.write_all(data).await.unwrap();
        stats.accepted += data.len();
    }
    stats.sample(source, destination);
    let full = already_buffered + readers.len() * WINDOW;
    wait_for_delivery(destination, full).await;
    stats.sample(source, destination);

    // A short read advances each cursor while retaining the front allocation.
    let mut received = buffers(readers.len());
    for (rx, data) in readers.iter_mut().zip(&mut received) {
        rx.read_exact(&mut data[..PREFIX]).await.unwrap();
        stats.consumed += PREFIX;
    }
    let partial = destination.queue_usage();
    assert_eq!(partial.receive_bytes, full - readers.len() * PREFIX);
    assert!(partial.receive_capacity >= full);
    stats.sample(source, destination);
    for (rx, data) in readers.iter_mut().zip(&mut received) {
        rx.read_exact(&mut data[PREFIX..]).await.unwrap();
        stats.consumed += WINDOW - PREFIX;
    }
    assert!(received == payloads, "request or echo payload changed");
    assert_eq!(destination.queue_usage().receive_bytes, already_buffered);
    stats.sample(source, destination);
    received
}

async fn finish(a: &mut MuxStream, b: &mut MuxStream) {
    a.shutdown().await.unwrap();
    assert_eq!(b.read(&mut [0]).await.unwrap(), 0, "unexpected suffix");
    b.shutdown().await.unwrap();
    assert_eq!(a.read(&mut [0]).await.unwrap(), 0, "unexpected reply");
}

pub(crate) async fn exercise(lanes: usize) -> Stats {
    let (a, b) = tokio::io::duplex(WINDOW);
    let (client, _) = MuxConnection::new(a, StreamRole::Initiator, MuxPolicy::default());
    let (bridge, mut acceptor) = MuxConnection::new(b, StreamRole::Responder, MuxPolicy::default());
    let (mut tx, mut rx) = open(&client, &mut acceptor).await;
    let mut stats = Stats::default();

    // Fill the receiver and the sender's staging queue. Poll and cancel one
    // more write. Neither its bytes nor a spurious EOF may appear at recovery.
    let blocked: Vec<u8> = (0..2 * WINDOW).map(|i| (i % 251) as u8).collect();
    tx.write_all(&blocked).await.unwrap();
    stats.accepted += blocked.len();
    wait_for_delivery(&bridge, WINDOW).await;
    assert_eq!(client.queue_usage().send_bytes, WINDOW);
    let stalled_capacity = client.queue_usage().send_capacity;
    tokio::select! {
        biased;
        _ = tx.write(b"cancelled") => panic!("full sender failed to block"),
        () = ready(()) => {}
    }
    stats.sample(&client, &bridge);

    let mut left = Vec::new();
    let mut right = Vec::new();
    for _ in 0..lanes {
        let (a, b) = open(&client, &mut acceptor).await;
        left.push(a);
        right.push(b);
    }
    for round in 0..ROUNDS {
        let mut requests = buffers(lanes);
        for (lane, bytes) in requests.iter_mut().enumerate() {
            for (i, chunk) in bytes.chunks_exact_mut(4).enumerate() {
                let [lo, hi] = (i as u16).to_le_bytes();
                chunk.copy_from_slice(&[lane as u8, round as u8, lo, hi]);
            }
        }
        let echoes = deliver(
            &client, &bridge, &mut left, &mut right, &requests, WINDOW, &mut stats,
        )
        .await;
        let replies = deliver(
            &bridge, &client, &mut right, &mut left, &echoes, 0, &mut stats,
        )
        .await;
        // All three healthy payload sets coexist here. Count logical buffer
        // lengths, excluding spare capacity, metadata and the mux itself.
        let healthy: usize = [&requests, &echoes, &replies]
            .into_iter()
            .flatten()
            .map(Vec::len)
            .sum();
        stats.app_payload_peak = stats.app_payload_peak.max(blocked.len() + healthy);
    }
    // Leave the reply direction open and every handle alive. This isolates
    // staging retained after a FIN from capacity released by dropping streams.
    for (a, b) in left.iter_mut().zip(&mut right) {
        a.shutdown().await.unwrap();
        assert_eq!(b.read(&mut [0]).await.unwrap(), 0, "unexpected suffix");
    }
    assert_eq!(client.open_stream_count() as usize, lanes + 1);
    assert_eq!(bridge.open_stream_count() as usize, lanes + 1);
    stats.retained_send_bytes = client
        .queue_usage()
        .send_capacity
        .checked_sub(stalled_capacity)
        .unwrap();
    for (a, b) in left.iter_mut().zip(&mut right) {
        b.shutdown().await.unwrap();
        assert_eq!(a.read(&mut [0]).await.unwrap(), 0, "unexpected reply");
    }
    assert_eq!(stats.consumed, lanes * ROUNDS * WINDOW * 2);
    assert_eq!(stats.outstanding(), blocked.len());
    assert_eq!(client.open_stream_count(), 1);
    assert_eq!(bridge.open_stream_count(), 1);
    let mut recovered = vec![0; blocked.len()];
    stats.app_payload_peak = stats.app_payload_peak.max(blocked.len() + recovered.len());
    rx.read_exact(&mut recovered).await.unwrap();
    stats.consumed += recovered.len();
    assert!(recovered == blocked, "stalled stream changed");
    finish(&mut tx, &mut rx).await;
    assert_eq!(client.open_stream_count(), 0);
    assert_eq!(bridge.open_stream_count(), 0);
    stats.sample(&client, &bridge);
    assert_eq!(stats.outstanding(), 0);
    assert_eq!(stats.outstanding_peak, (lanes + 2) * WINDOW);
    assert_eq!(stats.payload_peak, stats.outstanding_peak);
    assert_eq!(stats.receive_peak, (lanes + 1) * WINDOW);
    assert_eq!(stats.app_payload_peak, (2 + (3 * lanes).max(2)) * WINDOW);
    stats.reconcile(&client, &bridge);
    client.close();
    bridge.close();
    stats
}
