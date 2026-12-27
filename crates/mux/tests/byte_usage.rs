//! Per-connection accounting on in-memory carriers. No destination is dialed.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use mirage_mux::{
    ByteUsage, MuxCmd, MuxConnection, MuxFrame, MuxPolicy, MuxStream, MuxTarget, StreamRole,
    MAX_MUX_FRAME_LEN, MUX_HEADER_LEN,
};
use tokio::io::{
    duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf,
};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(5);

fn target() -> MuxTarget {
    MuxTarget::Ipv4 {
        addr: [192, 0, 2, 1],
        port: 443,
    }
}

// An IPv4 BEGIN has a 7-byte body and a 7-byte header.
async fn open_raw(capacity: usize) -> (MuxConnection, MuxStream, DuplexStream) {
    let (carrier, peer) = duplex(capacity);
    open_with_carrier(carrier, peer).await
}

async fn open_with_carrier(
    carrier: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    mut peer: DuplexStream,
) -> (MuxConnection, MuxStream, DuplexStream) {
    let (conn, _) = MuxConnection::new(carrier, StreamRole::Initiator, MuxPolicy::default());
    let (stream, ()) = tokio::join!(conn.open(target()), async {
        let mut request = [0; 14];
        peer.read_exact(&mut request).await.unwrap();
        let (begin, _) = MuxFrame::decode_one(&request).unwrap();
        assert_eq!(begin.command, MuxCmd::Begin);
        let ack = MuxFrame::new(begin.stream_id, MuxCmd::BeginOk, vec![]).unwrap();
        peer.write_all(&ack.encode()).await.unwrap();
    });
    (conn, stream.unwrap(), peer)
}

#[tokio::test]
async fn fragmented_carriers_reconcile_both_directions_after_half_close() {
    timeout(LIMIT, async {
        let (a, b) = duplex(4);
        let (a, _) = MuxConnection::new(a, StreamRole::Initiator, MuxPolicy::default());
        let (b, mut accept) = MuxConnection::new(b, StreamRole::Responder, MuxPolicy::default());
        assert_eq!(a.byte_usage(), ByteUsage::default());
        let (opened, mut peer) = tokio::join!(a.open(target()), async {
            accept.accept().await.unwrap().accept()
        });
        let mut app = opened.unwrap();
        app.write_all(b"hello").await.unwrap();
        app.shutdown().await.unwrap();
        let mut buf = Vec::new();
        peer.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"hello");
        peer.write_all(b"ok").await.unwrap();
        peer.shutdown().await.unwrap();
        buf.clear();
        app.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"ok");
        // BEGIN + DATA + FIN, and BEGIN_OK + DATA + FIN.
        let sent = a.byte_usage();
        let received = b.byte_usage();
        assert_eq!(
            sent,
            ByteUsage {
                stream_written: 5,
                stream_read: 2,
                mux_written: 33,
                mux_read: 23,
                decoded: 23,
                data_written: 5,
                data_read: 2,
                ..ByteUsage::default()
            }
        );
        assert_eq!(
            received,
            ByteUsage {
                stream_written: 2,
                stream_read: 5,
                mux_written: 23,
                mux_read: 33,
                decoded: 33,
                data_written: 2,
                data_read: 5,
                ..ByteUsage::default()
            }
        );
        a.close();
        b.close();
        assert_eq!(a.byte_usage(), sent);
        assert_eq!(b.byte_usage(), received);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn partial_write_then_close_separates_staging_frame_queue_and_writer() {
    timeout(LIMIT, async {
        // Withhold peer reads after the handshake. The first DATA header and
        // two payload bytes fit. The second frame stays in the state queue.
        let (conn, mut app, mut peer) = open_raw(9).await;
        let body = MAX_MUX_FRAME_LEN - MUX_HEADER_LEN;
        let payload = vec![1; body * 2];
        app.write_all(&payload).await.unwrap();
        while conn.byte_usage().writer_bytes != MAX_MUX_FRAME_LEN - 9 {
            tokio::task::yield_now().await;
        }
        app.write_all(b"more").await.unwrap();
        let s = conn.byte_usage();
        assert_eq!(conn.queue_usage().send_bytes, 4);
        assert_eq!(s.stream_written, (payload.len() + 4) as u64);
        assert_eq!(
            (s.frame_queue_bytes, s.frame_queue_data),
            (MAX_MUX_FRAME_LEN, body)
        );
        assert_eq!(s.writer_data, body - 2);
        assert_eq!(
            (s.mux_written, s.data_written, s.send_discarded),
            (23, 2, 0)
        );
        conn.clone().close();
        assert_eq!(conn.byte_usage().send_discarded, (body + 4) as u64);
        // Keep the peer alive and withhold reads until cancellation settles.
        while conn.byte_usage().writer_bytes != 0 {
            tokio::task::yield_now().await;
        }
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail.len(), 9);
        assert_eq!(&tail[MUX_HEADER_LEN..], &[1, 1]);
        drop(app);
        conn.close();
        let end = conn.byte_usage();
        assert_eq!(end.stream_written, end.data_written + end.send_discarded);
        assert_eq!((end.mux_written, end.data_written), (23, 2));
        assert_eq!((end.frame_queue_bytes, end.writer_data), (0, 0));
    })
    .await
    .unwrap();
}

#[derive(Clone, Copy)]
enum Fault {
    WriteZero,
    WriteError,
    FlushError,
    StalledFlush,
}

// Let the 14-byte BEGIN through. Stall shutdown in every case to ensure
// cleanup needs neither progress on that future nor a peer disconnect.
struct FaultyCarrier {
    io: DuplexStream,
    written: usize,
    fault: Fault,
}

impl AsyncRead for FaultyCarrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for FaultyCarrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let limit = match self.fault {
            Fault::WriteZero if self.written == 23 => return Poll::Ready(Ok(0)),
            Fault::WriteError if self.written == 23 => {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Fault::WriteZero | Fault::WriteError => buf.len().min(23 - self.written),
            _ => buf.len(),
        };
        let n = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, &buf[..limit]))?;
        self.written += n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.fault {
            Fault::FlushError if self.written > 14 => {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
            Fault::StalledFlush if self.written > 14 => Poll::Pending,
            _ => Pin::new(&mut self.io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn writer_cleanup_does_not_wait_for_a_failed_or_stalled_carrier() {
    timeout(LIMIT, async {
        for fault in [
            Fault::WriteZero,
            Fault::WriteError,
            Fault::FlushError,
            Fault::StalledFlush,
        ] {
            let (io, peer) = duplex(128);
            let carrier = FaultyCarrier {
                io,
                written: 0,
                fault,
            };
            let (conn, mut app, mut peer) = open_with_carrier(carrier, peer).await;
            app.write_all(b"hello").await.unwrap();
            if matches!(fault, Fault::StalledFlush) {
                while conn.byte_usage().data_written != 5 {
                    tokio::task::yield_now().await;
                }
                assert!(!conn.is_closed());
                conn.close();
            }
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            assert!(conn.is_closed());
            assert!(app.write(b"late").await.is_err());
            let accepted = match fault {
                Fault::WriteZero | Fault::WriteError => 2,
                Fault::FlushError | Fault::StalledFlush => 5,
            };
            assert_eq!(&wire[MUX_HEADER_LEN..], &b"hello"[..accepted]);
            let end = conn.byte_usage();
            assert_eq!(end.mux_written, 14 + wire.len() as u64);
            assert_eq!(end.data_written, accepted as u64);
            assert_eq!(end.stream_written, 5);
            assert_eq!(end.send_discarded, 5 - end.data_written);
            assert_eq!((end.writer_bytes, end.writer_data), (0, 0));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reset_does_not_discard_readable_data_until_the_handle_drops() {
    timeout(LIMIT, async {
        let (conn, mut app, mut peer) = open_raw(128).await;
        for (cmd, body) in [
            (MuxCmd::Data, b"abcdefgh".to_vec()),
            (MuxCmd::Reset, vec![1]),
        ] {
            let frame = MuxFrame::new(app.id(), cmd, body).unwrap();
            peer.write_all(&frame.encode()).await.unwrap();
        }
        while conn.open_stream_count() != 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(conn.queue_usage().receive_bytes, 0);
        let mut prefix = [0; 3];
        app.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"abc");
        assert!(app.write(b"late").await.is_err());
        assert_eq!(conn.byte_usage().receive_discarded, 0);
        drop(app);
        let end = conn.byte_usage();
        assert_eq!((end.mux_read, end.decoded, end.data_read), (30, 30, 8));
        assert_eq!(
            (end.stream_written, end.stream_read, end.receive_discarded),
            (0, 3, 5)
        );
        conn.close();
        assert_eq!(conn.byte_usage(), end);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_data_and_truncated_tail_are_separate() {
    timeout(LIMIT, async {
        let (carrier, mut peer) = duplex(128);
        let (conn, _) = MuxConnection::new(carrier, StreamRole::Initiator, MuxPolicy::default());
        let data = MuxFrame::new(2, MuxCmd::Data, vec![1; 5]).unwrap().encode();
        peer.write_all(&data).await.unwrap();
        peer.write_all(&data[..9]).await.unwrap();
        peer.shutdown().await.unwrap();
        while !conn.is_closed() {
            tokio::task::yield_now().await;
        }
        let end = conn.byte_usage();
        assert_eq!((end.mux_read, end.decoded), (21, 12));
        assert_eq!(
            (end.data_read, end.receive_discarded, end.stream_read),
            (5, 5, 0)
        );
    })
    .await
    .unwrap();
}
