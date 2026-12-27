//! Per-connection, plaintext mux accounting. All counters are diagnostic.

use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::{MuxCmd, MuxFrame, MUX_HEADER_LEN};

/// Local byte counts at the stream, queue and plaintext mux carrier boundaries.
/// The carrier can buffer accepted writes. These totals do not imply delivery
/// or include the session tag, encryption, padding or lower-layer overhead.
/// Compare at rest since reads of the individual counters can interleave.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ByteUsage {
    /// Payload accepted from applications by mux stream writes.
    pub stream_written: u64,
    /// Payload returned to applications by mux stream reads.
    pub stream_read: u64,
    /// Encoded bytes accepted by the carrier, including short writes.
    pub mux_written: u64,
    /// DATA body bytes in the accepted prefix of those writes.
    pub data_written: u64,
    /// All bytes read from the carrier, including incomplete or invalid tails.
    pub mux_read: u64,
    /// Encoded bytes in completely decoded frames, before stream validation.
    pub decoded: u64,
    /// DATA body bytes in those completely decoded frames.
    pub data_read: u64,
    /// Outgoing payload abandoned before the carrier accepted it.
    pub send_discarded: u64,
    /// Decoded DATA rejected by the driver or dropped without a stream read.
    pub receive_discarded: u64,
    /// Encoded size of frames in the state machine, excluding the active batch.
    pub frame_queue_bytes: usize,
    /// DATA portion of the queued frames.
    pub frame_queue_data: usize,
    /// Unwritten suffix of the writer's current encoded batch.
    pub writer_bytes: usize,
    /// DATA portion of the writer's unwritten suffix.
    pub writer_data: usize,
}

#[derive(Default)]
pub(crate) struct Counters {
    pub stream_written: AtomicU64,
    pub stream_read: AtomicU64,
    pub mux_read: AtomicU64,
    pub decoded: AtomicU64,
    pub data_read: AtomicU64,
    pub send_discarded: AtomicU64,
    pub receive_discarded: AtomicU64,
    mux_written: AtomicU64,
    data_written: AtomicU64,
    writer_bytes: AtomicUsize,
    writer_data: AtomicUsize,
}

pub(crate) fn data_len(frame: &MuxFrame) -> usize {
    if frame.command == MuxCmd::Data {
        frame.body.len()
    } else {
        0
    }
}

impl Counters {
    pub fn sample(&self, (frame_queue_bytes, frame_queue_data): (usize, usize)) -> ByteUsage {
        ByteUsage {
            stream_written: self.stream_written.load(Relaxed),
            stream_read: self.stream_read.load(Relaxed),
            mux_read: self.mux_read.load(Relaxed),
            decoded: self.decoded.load(Relaxed),
            data_read: self.data_read.load(Relaxed),
            send_discarded: self.send_discarded.load(Relaxed),
            receive_discarded: self.receive_discarded.load(Relaxed),
            mux_written: self.mux_written.load(Relaxed),
            data_written: self.data_written.load(Relaxed),
            frame_queue_bytes,
            frame_queue_data,
            writer_bytes: self.writer_bytes.load(Relaxed),
            writer_data: self.writer_data.load(Relaxed),
        }
    }

    pub fn discard_send(&self, n: usize) {
        if n > 0 {
            self.send_discarded.fetch_add(n as u64, Relaxed);
        }
    }

    pub fn discard_receive(&self, n: usize) {
        if n > 0 {
            self.receive_discarded.fetch_add(n as u64, Relaxed);
        }
    }

    /// Like write_all, except each successful prefix is counted immediately.
    /// The batch always contains only complete frames produced by our encoder.
    pub async fn write_batch<W: AsyncWrite + Unpin>(
        &self,
        wr: &mut W,
        batch: &[u8],
        data: usize,
    ) -> io::Result<()> {
        let mut pending = PendingBatch {
            counters: self,
            data,
        };
        let mut written = 0;
        let mut frame_start = 0;
        while written < batch.len() {
            self.writer_bytes.store(batch.len() - written, Relaxed);
            self.writer_data.store(pending.data, Relaxed);
            let n = wr.write(&batch[written..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            let end = written + n;
            // A full write needs no second pass over the encoded bytes.
            let accepted = if end == batch.len() {
                pending.data
            } else {
                data_in_prefix(batch, &mut frame_start, written, end)
            };
            pending.data -= accepted;
            self.mux_written.fetch_add(n as u64, Relaxed);
            self.data_written.fetch_add(accepted as u64, Relaxed);
            written = end;
        }
        Ok(())
    }
}

// Never count an abandoned header or control body as lost application data.
// A flush failure after complete acceptance leaves no suffix to charge.
struct PendingBatch<'a> {
    counters: &'a Counters,
    data: usize,
}

impl Drop for PendingBatch<'_> {
    fn drop(&mut self) {
        self.counters.discard_send(self.data);
        self.counters.writer_bytes.store(0, Relaxed);
        self.counters.writer_data.store(0, Relaxed);
    }
}

// Intersect the newly accepted range with each DATA body it spans. Retain the
// current frame start so many short writes cannot rescan a whole batch.
fn data_in_prefix(batch: &[u8], start: &mut usize, from: usize, to: usize) -> usize {
    let mut data = 0;
    while *start < to {
        let header = &batch[*start..*start + MUX_HEADER_LEN];
        let end = *start + u16::from_be_bytes([header[0], header[1]]) as usize;
        if header[MUX_HEADER_LEN - 1] == MuxCmd::Data as u8 {
            data += end
                .min(to)
                .saturating_sub(from.max(*start + MUX_HEADER_LEN));
        }
        if end > to {
            break;
        }
        *start = end;
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two DATA bodies separated by a control body. No control byte, even
    // inside a short write, contributes to either DATA counter.
    fn batch() -> Vec<u8> {
        let mut batch = Vec::new();
        for (cmd, body) in [
            (MuxCmd::Data, b"abc".to_vec()),
            (MuxCmd::WindowUpdate, 11u32.to_be_bytes().to_vec()),
            (MuxCmd::Data, b"defgh".to_vec()),
            (MuxCmd::EndLocal, vec![]),
        ] {
            MuxFrame::new(2, cmd, body).unwrap().append_to(&mut batch);
        }
        batch
    }

    #[test]
    fn every_short_write_range_counts_only_data() {
        let bytes = batch();
        let is_payload = |i: &usize| (7..10).contains(i) || (28..33).contains(i);
        for first in 0..=bytes.len() {
            for second in first..=bytes.len() {
                let mut start = 0;
                let mut from = 0;
                for to in [first, second, bytes.len()] {
                    assert_eq!(
                        data_in_prefix(&bytes, &mut start, from, to),
                        (from..to).filter(is_payload).count()
                    );
                    from = to;
                }
            }
        }
    }

    #[tokio::test]
    async fn cancelling_a_blocked_batch_discards_only_the_outstanding_data() {
        let bytes = batch();
        let counts = Counters::default();
        let (mut wr, _reader) = tokio::io::duplex(30);
        {
            let write = counts.write_batch(&mut wr, &bytes, 8);
            tokio::pin!(write);
            for _ in 0..3 {
                tokio::select! {
                    biased;
                    done = &mut write => panic!("unexpected completion: {done:?}"),
                    () = std::future::ready(()) => {}
                }
                let s = counts.sample((0, 0));
                assert_eq!((s.mux_written, s.data_written), (30, 5));
                assert_eq!((s.writer_bytes, s.writer_data), (10, 3));
                assert_eq!(s.send_discarded, 0);
            }
        }
        let s = counts.sample((0, 0));
        assert_eq!((s.writer_bytes, s.writer_data), (0, 0));
        assert_eq!(
            (s.mux_written, s.data_written, s.send_discarded),
            (30, 5, 3)
        );
    }
}
