//! Download 1 MiB through the authenticated mux in memory or over IPv4 loopback.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, IoSlice, Read, Write};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc, Arc};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use mirage_crypto::{
    ed25519_dalek::SigningKey,
    x25519_dalek::{PublicKey, StaticSecret},
};
use mirage_discovery::{replay::ReplaySet, token_fs::EpochSigner};
use mirage_mux::{ByteUsage, MuxConnection, MuxPolicy, MuxStream, MuxTarget, StreamRole};
use mirage_session::{accept, connect_fs, TokenVerifier};
use mirage_transport_reality::paced::{Carrier, PacedChannel};
use mirage_transport_reality::pacer::{CarrierSchedule, Dir, EmitToken};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PAYLOAD: usize = 1 << 20;

#[derive(Default)]
struct Counts {
    read: AtomicU64,
    written: AtomicU64,
}

// Count bytes accepted by the stream. Carrier::tls() sets the record size,
// but this fixture has no outer TLS layer.
struct Meter<S> {
    inner: S,
    counts: Arc<Counts>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Meter<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.counts
            .read
            .fetch_add((buf.filled().len() - before) as u64, Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Meter<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.counts.written.fetch_add(n as u64, Relaxed);
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        self.counts.written.fetch_add(n as u64, Relaxed);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn channels<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    a: S,
    b: S,
) -> (PacedChannel, PacedChannel, Arc<Counts>, Arc<Counts>) {
    let mut schedule = CarrierSchedule {
        flow: 1,
        opens_at: 0.0,
        tokens: Vec::new(),
    };
    for ms in 0..10_000 {
        let t = f64::from(ms) / 1000.0;
        if ms % 30 == 0 {
            schedule.tokens.push(EmitToken {
                t,
                bytes: 1460,
                dir: Dir::Up,
            });
        }
        schedule.tokens.push(EmitToken {
            t,
            bytes: 1460,
            dir: Dir::Down,
        });
    }
    let spawn = |inner, dir| {
        let counts = Arc::new(Counts::default());
        let meter = Meter {
            inner,
            counts: Arc::clone(&counts),
        };
        let channel = PacedChannel::spawn_for_carrier(meter, &schedule, 0, dir, Carrier::tls());
        (channel, counts)
    };
    let (client, c) = spawn(a, Dir::Up);
    let (bridge, b) = spawn(b, Dir::Down);
    (client, bridge, c, b)
}

fn fresh() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "entropy unavailable")?;
    Ok(bytes)
}

async fn eof(stream: &mut MuxStream) -> io::Result<()> {
    if stream.read(&mut [0]).await? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn conserved(a: &ByteUsage, b: &ByteUsage, expected: u64) -> bool {
    a.stream_written == expected
        && a.data_written == expected
        && b.data_read == expected
        && b.stream_read == expected
        && a.send_discarded == 0
        && b.receive_discarded == 0
        && a.frame_queue_data == 0
        && a.writer_data == 0
}

async fn download(
    client: &MuxConnection,
    bridge: &MuxConnection,
    mut reader: MuxStream,
    mut sender: MuxStream,
    c: &Counts,
    b: &Counts,
    mode: &str,
) -> Result<Value> {
    let payload = (0..251u8).cycle().take(PAYLOAD).collect::<Vec<_>>();
    let mut received = vec![0; PAYLOAD];
    let mut delivered = 0;
    let mut first_byte_ns = 0;
    let start = Instant::now();
    let send = async {
        sender.write_all(&payload).await?;
        sender.shutdown().await
    };
    let receive = async {
        while delivered < PAYLOAD {
            let end = (delivered + 16_384).min(PAYLOAD);
            let n = reader.read(&mut received[delivered..end]).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if delivered == 0 {
                first_byte_ns = start.elapsed().as_nanos();
            }
            delivered += n;
        }
        eof(&mut reader).await
    };
    tokio::try_join!(send, receive)?;
    let completion_ns = start.elapsed().as_nanos();
    if received != payload || first_byte_ns == 0 || first_byte_ns > completion_ns {
        return Err("download failed".into());
    }

    // Stop timing before reverse EOF. Read both counters without yielding.
    // Writes include setup and idle records and may still be in flight.
    reader.shutdown().await?;
    eof(&mut sender).await?;
    let cr = c.read.load(Relaxed);
    let cw = c.written.load(Relaxed);
    let br = b.read.load(Relaxed);
    let bw = b.written.load(Relaxed);
    let client_usage = client.byte_usage();
    let bridge_usage = bridge.byte_usage();
    if cr <= PAYLOAD as u64
        || cr > bw
        || br == 0
        || br > cw
        || client.open_stream_count() != 0
        || bridge.open_stream_count() != 0
        || !conserved(&bridge_usage, &client_usage, PAYLOAD as u64)
        || !conserved(&client_usage, &bridge_usage, 0)
    {
        return Err("inconsistent totals".into());
    }
    Ok(json!({
        "schema_version": 1,
        "mode": mode,
        "payload_bytes": bridge_usage.stream_written,
        "delivered_bytes": delivered,
        "first_byte_ns": first_byte_ns,
        "completion_ns": completion_ns,
        "send_discarded": client_usage.send_discarded + bridge_usage.send_discarded,
        "receive_discarded": client_usage.receive_discarded + bridge_usage.receive_discarded,
        "client_read_bytes": cr,
        "client_written_bytes": cw,
        "bridge_read_bytes": br,
        "bridge_written_bytes": bw
    }))
}

async fn trial<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mode: &str,
    a: S,
    b: S,
) -> Result<Value> {
    // The fixture's fixed token clock is unrelated to the elapsed-time clock.
    let now = 1_700_000_000;
    let operator = SigningKey::from_bytes(&fresh()?);
    let operator_pk = operator.verifying_key().to_bytes();
    let bridge_pk = SigningKey::from_bytes(&fresh()?).verifying_key().to_bytes();
    let bridge_key = StaticSecret::from(fresh()?);
    let bridge_public = PublicKey::from(&bridge_key);
    let client_key = StaticSecret::from(fresh()?);
    let signer = EpochSigner::generate(&operator, 1, now + 86400)?;
    let token = signer.sign_token(fresh()?, bridge_pk, now + 3600);
    let mut replay = ReplaySet::new(16);
    let mut verifier = TokenVerifier::new(&mut replay, now);
    let (client, bridge, client_io, bridge_io) = channels(a, b);
    let (client, bridge) = tokio::join!(
        connect_fs(
            client,
            client_key.as_bytes(),
            bridge_public.as_bytes(),
            &token
        ),
        accept(
            bridge,
            bridge_key.as_bytes(),
            &bridge_pk,
            &operator_pk,
            &mut verifier
        )
    );
    let policy = MuxPolicy::default();
    let (client, _) =
        MuxConnection::with_receive_reserve(client?, StreamRole::Initiator, policy.clone());
    let (bridge, mut incoming) = MuxConnection::new(bridge?, StreamRole::Responder, policy);
    // Opaque test target, accepted directly and never dialled.
    let target = MuxTarget::Ipv4 {
        addr: [127, 0, 0, 1],
        port: 1234,
    };
    let (reader, sender) = tokio::join!(client.open(target), async {
        incoming.accept().await.map(|stream| stream.accept())
    });
    let sender = sender.ok_or("missing stream")?;
    let result = download(
        &client, &bridge, reader?, sender, &client_io, &bridge_io, mode,
    )
    .await;
    client.close();
    bridge.close();
    result
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
async fn loopback() -> Result<(tokio::net::TcpStream, tokio::net::TcpStream)> {
    use std::net::Ipv4Addr;
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let bound = listener.local_addr()?;
    if bound.ip() != Ipv4Addr::LOCALHOST || bound.port() == 0 {
        return Err("invalid listener".into());
    }
    let (client, (bridge, peer)) = tokio::try_join!(TcpStream::connect(bound), listener.accept())?;
    if peer.ip() != bound.ip()
        || peer == bound
        || peer.port() == 0
        || client.local_addr()? != peer
        || client.peer_addr()? != bound
        || bridge.local_addr()? != bound
        || bridge.peer_addr()? != peer
    {
        return Err("mismatched pair".into());
    }
    Ok((client, bridge))
}

async fn select_trial() -> Result<Value> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    match (first.as_ref().and_then(|arg| arg.to_str()), args.next()) {
        (Some("memory"), None) => {
            let (a, b) = tokio::io::duplex(65_536);
            trial("memory", a, b).await
        }
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        (Some("loopback"), None) => {
            let (a, b) = loopback().await?;
            trial("loopback", a, b).await
        }
        _ => Err("invalid mode".into()),
    }
}

fn wait_for_ack(deadline: Instant) -> Result<()> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = io::stdin().lock().take(2).read_line(&mut line);
        let _ = tx.send(result.map(|_| line));
    });
    let budget = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(10));
    match rx.recv_timeout(budget)??.as_str() {
        "" | "\n" | "\r\n" => Ok(()),
        _ => Err("invalid acknowledgement".into()),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn run() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let row = tokio::time::timeout_at(deadline.into(), select_trial()).await??;
    let line = serde_json::to_string(&row)?;
    if line.len() >= 4096 || Instant::now() >= deadline {
        return Err("invalid output".into());
    }
    writeln!(io::stdout(), "{line}")?;
    io::stdout().flush()?;
    wait_for_ack(deadline)
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    if run().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
