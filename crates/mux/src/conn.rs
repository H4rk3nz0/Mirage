//! Async connection driver over a Mirage session carrier.
//!
//! [`MuxState`] is I/O-free; this module is the
//! canonical tokio driver the crate docs promised. It owns one carrier
//! (typically a decrypted `SessionStream`), pumps mux frames in both
//! directions, and hands out per-stream [`MuxStream`] duplex handles that
//! implement [`AsyncRead`]/[`AsyncWrite`]. One carrier + one handshake +
//! one capability token now serves many concurrent streams, so a browser's
//! 100-300 parallel connections stop costing 100-300 handshakes/tokens/slots.
//!
//! # Architecture
//!
//! Two tasks share the state machine behind a `std::sync::Mutex` (critical
//! sections are short and never span an `.await`):
//!
//! - **reader** owns the carrier read half: decodes frames, feeds
//!   [`MuxState::recv`], and routes [`MuxEvent`]s to per-stream buffers /
//!   the acceptor / open-waiters.
//! - **writer** owns the carrier write half: on each wake it flushes queued
//!   application bytes (respecting per-stream send credit) plus any control
//!   frames the state machine produced, then writes them to the carrier.
//!
//! Splitting read and write into separate tasks is deliberate: a single
//! task blocked on `write_all().await` (a slow peer) must not stop draining
//! the carrier read side, or the two ends deadlock. Per-stream flow-control
//! windows bound memory; `poll_write` backpressures the app when a stream's
//! staging buffer is full; `poll_shutdown` emits `EndLocal` so TCP
//! half-close propagates end-to-end (the bug the padding layer used to eat).
//!
//! # Lock hierarchy
//!
//! `state`  superset  `streams`  superset  `{out, inb}` (leaves). A task holding a leaf lock
//! never reaches back up for `state`; the handle methods that touch `state`
//! release any leaf lock before acquiring `state`. Credit grants recheck
//! the consumed bytes under `state` then `inb`, in that order.

// The read/write hot paths index into buffers only after explicit length
// checks (`ReadBuf::remaining()`, `VecDeque` bounds). The credit controller
// intentionally uses integer thresholds.
#![allow(clippy::indexing_slicing, clippy::integer_division)]

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore};

use crate::accounting::{data_len, ByteUsage, Counters};
use crate::frame::{MuxFrame, MuxFrameError};
use crate::policy::{MuxPolicy, DEFAULT_INITIAL_WINDOW};
use crate::state::{Decision, MuxEvent, MuxState, MuxStateError};
use crate::stream::StreamRole;
use crate::target::MuxTarget;

/// Error opening a stream over a mux connection.
#[derive(Debug, thiserror::Error)]
pub enum MuxConnError {
    /// The connection is closed (carrier died or was shut down).
    #[error("mux connection closed")]
    Closed,
    /// The peer refused the stream with the given error code (e.g. the
    /// bridge could not reach the requested target). For the SOCKS path
    /// this becomes a SOCKS5 failure reply to the app.
    #[error("stream refused by peer (code 0x{0:02x})")]
    Rejected(u8),
    /// Local concurrent-stream cap reached; try again or use another carrier.
    #[error("stream limit reached")]
    StreamLimit,
    /// State-machine rejected the open (id space exhausted, bad target, ...).
    #[error("mux state: {0}")]
    State(#[from] MuxStateError),
}

// -- per-stream shared buffers -----------------------------------------------

const RESERVE_WINDOWS: u32 = 3;
// A half-window of nominal 16 KiB frames carries 14 fewer application
// bytes than 32 KiB. Waiting for those last bytes costs another frame.
const TWO_BODIES: u32 = 2 * crate::frame::MAX_MUX_FRAME_BODY as u32;

struct OutBuf {
    /// Application bytes staged for the writer to frame + send.
    buf: VecDeque<u8>,
    /// App requested half-close (`poll_shutdown`).
    ending: bool,
    /// `EndLocal` has been emitted.
    ended_sent: bool,
    /// Stream is terminally closed/reset; further writes error.
    closed: bool,
    /// Woken when the staging buffer drains below its cap.
    write_waker: Option<Waker>,
    /// Woken when a requested half-close has fully flushed + `EndLocal` sent.
    shutdown_waker: Option<Waker>,
}

struct InBuf {
    chunks: VecDeque<Vec<u8>>,
    /// Read offset into `chunks.front()`.
    cursor: usize,
    /// Bytes buffered but not yet consumed by the app (diagnostic).
    buffered: usize,
    /// Bytes consumed since the last `WindowUpdate` grant.
    unacked: u32,
    /// Total bytes read by the application, saturating at u32::MAX.
    consumed: u32,
    /// One permit per extra receive window. Keep it until the corresponding
    /// credit has been consumed or the receive direction finishes draining.
    extra: Option<OwnedSemaphorePermit>,
    /// Peer half-closed its write side (`EndLocal`) -> EOF once drained.
    eof: bool,
    /// Peer/connection reset this stream (error code).
    reset: Option<u8>,
    read_waker: Option<Waker>,
}

struct StreamShared {
    id: u32,
    counts: Arc<Counters>,
    /// Initial credit in each direction and the fixed send staging cap.
    window: u32,
    out: Mutex<OutBuf>,
    inb: Mutex<InBuf>,
}

impl Drop for StreamShared {
    fn drop(&mut self) {
        // A reset removes routing immediately, but a detached handle may
        // still read already-buffered DATA. Settle only the remaining suffix
        // when the last owner releases it, including cancelled opens.
        if let Ok(input) = self.inb.get_mut() {
            self.counts.discard_receive(input.buffered);
        }
        if let Ok(output) = self.out.get_mut() {
            self.counts.discard_send(output.buf.len());
        }
    }
}

impl StreamShared {
    fn new(id: u32, window: u32, counts: Arc<Counters>) -> Self {
        Self {
            id,
            counts,
            window,
            out: Mutex::new(OutBuf {
                buf: VecDeque::new(),
                ending: false,
                ended_sent: false,
                closed: false,
                write_waker: None,
                shutdown_waker: None,
            }),
            inb: Mutex::new(InBuf {
                chunks: VecDeque::new(),
                cursor: 0,
                buffered: 0,
                unacked: 0,
                consumed: 0,
                extra: None,
                eof: false,
                reset: None,
                read_waker: None,
            }),
        }
    }

    fn credit_due(&self, inb: &InBuf, paced: bool) -> bool {
        if inb.eof || inb.reset.is_some() {
            return false;
        }
        let extra = inb
            .extra
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits);
        if paced && self.window == DEFAULT_INITIAL_WINDOW {
            // During startup send two grants over the original window. Both
            // can reach a single return slot even when the sender has no
            // remaining credit. Thereafter aim for half of the expanded
            // window, accounting for the headers on complete mux frames.
            let startup = inb.consumed.saturating_sub(inb.unacked) < 2 * TWO_BODIES;
            let threshold = if startup {
                TWO_BODIES
            } else {
                TWO_BODIES * (1 + extra as u32)
            };
            return inb.unacked >= threshold;
        }
        let receive_window = self.window * (1 + extra as u32);
        inb.unacked >= (receive_window / 2).max(1)
    }

    /// Both the reader and a writer recovering from a full queue may notice
    /// the same grant. Commit it once, only after the frame is queued.
    fn grant_consumed(&self, st: &mut MuxState, reserve: Option<&Arc<Semaphore>>) {
        let mut inb = self.inb.lock().expect("inb lock");
        if !self.credit_due(&inb, reserve.is_some()) {
            return;
        }
        let held = inb
            .extra
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits) as u32;
        let mut repay = 0;
        let extra = reserve.and_then(|pool| {
            let target = if self.window == DEFAULT_INITIAL_WINDOW {
                // A sole bulk reader grows from one loan to three after four
                // complete mux bodies. Competing readers share those same
                // three loans. Unused open streams do not count as demand.
                let users = st.register_reserve_user(self.id)?;
                if inb.consumed < 2 * TWO_BODIES {
                    1
                } else {
                    RESERVE_WINDOWS.div_ceil(users)
                }
            } else if inb.consumed >= self.window {
                // Preserve the one-window-at-a-time policy on custom windows.
                held + 1
            } else {
                return None;
            };
            if target < held {
                // An advertised grant cannot be revoked. Withhold only whole
                // windows that the application has actually consumed.
                repay = (held - target).min(inb.unacked / self.window);
                return None;
            }
            let count = (target - held).min(pool.available_permits() as u32);
            if count == 0 {
                return None;
            }
            Arc::clone(pool).try_acquire_many_owned(count).ok()
        });
        let borrowed = extra.as_ref().map_or(0, OwnedSemaphorePermit::num_permits) as u32;
        let delta = inb.unacked - repay * self.window + borrowed * self.window;
        if delta == 0 || st.grant_credit(self.id, delta).is_ok() {
            inb.unacked = 0;
            if repay != 0 {
                let permits = inb.extra.as_mut().expect("repaying held credit");
                drop(permits.split(repay as usize).expect("enough permits"));
            }
            if let Some(permit) = extra {
                if let Some(held) = &mut inb.extra {
                    held.merge(permit);
                } else {
                    inb.extra = Some(permit);
                }
            }
        }
        // On a full queue the uncommitted permit drops and unacked stays due.
    }
}

// -- connection innards (shared by both tasks + all handles) -----------------

struct ConnInner {
    counts: Arc<Counters>,
    state: Mutex<MuxState>,
    streams: Mutex<HashMap<u32, Arc<StreamShared>>>,
    open_waiters: Mutex<HashMap<u32, oneshot::Sender<Result<(), u8>>>>,
    /// Wakes the writer to perform a drain pass.
    writer_wake: Notify,
    closed: AtomicBool,
    policy: MuxPolicy,
    receive_reserve: Option<Arc<Semaphore>>,
    /// Abort handle for the reader task. `close()` uses it to interrupt the
    /// reader's blocking `rd.read().await` so the carrier is dropped (and a FIN
    /// emitted) promptly on a LOCAL close, instead of waiting for the peer to
    /// close first (MUX-3 / PAD-1). Set once, just after the reader is spawned.
    reader_abort: Mutex<Option<tokio::task::AbortHandle>>,
}

impl ConnInner {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    // An old handle may outlive a peer reset. Never retire a new stream
    // that was subsequently assigned the same id.
    fn retire(&self, shared: &Arc<StreamShared>, code: u8, cancelled_open: bool) {
        let mut st = self.state.lock().expect("state lock");
        if cancelled_open {
            self.open_waiters
                .lock()
                .expect("waiters lock")
                .remove(&shared.id);
            st.cancelled_opens = st.cancelled_opens.saturating_add(1);
        }
        let mut streams = self.streams.lock().expect("streams lock");
        if !streams
            .get(&shared.id)
            .is_some_and(|s| Arc::ptr_eq(s, shared))
        {
            return;
        }
        streams.remove(&shared.id);
        let full = st.pending_outbound_len() == self.policy.max_pending_outbound;
        st.decide(shared.id, Decision::Reset(code));
        // Withdrawing the only unsent Begin can free the last slot without
        // the writer ever seeing a full queue. Recover deferred work now.
        if full && st.pending_outbound_len() < self.policy.max_pending_outbound {
            st.retry_decisions();
            for sh in streams.values() {
                if st.pending_outbound_len() == self.policy.max_pending_outbound {
                    break;
                }
                sh.grant_consumed(&mut st, self.receive_reserve.as_ref());
            }
        }
        drop(streams);
        drop(st);
        self.writer_wake.notify_one();
    }
}

// Own the registration until open() actually returns the handle. A successful
// oneshot send alone does not imply that the application received it.
struct PendingOpen<'a> {
    inner: &'a ConnInner,
    shared: &'a Arc<StreamShared>,
    armed: bool,
}

impl Drop for PendingOpen<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.inner.retire(self.shared, 0x00, true);
        }
    }
}

/// Tear the connection down: fail every live stream and open-waiter, and
/// wake an idle writer so it exits. Idempotent.
fn close_connection(inner: &Arc<ConnInner>) {
    if inner.closed.swap(true, Ordering::AcqRel) {
        return;
    }
    let streams: Vec<Arc<StreamShared>> = {
        let mut st = inner.state.lock().expect("state lock");
        inner.counts.discard_send(st.pending_bytes().1);
        st.shutdown();
        let mut map = inner.streams.lock().expect("streams lock");
        map.drain().map(|(_, v)| v).collect()
    };
    for sh in streams {
        {
            let mut inb = sh.inb.lock().expect("inb lock");
            if inb.reset.is_none() && !inb.eof {
                inb.reset = Some(0xFF);
            }
            if let Some(w) = inb.read_waker.take() {
                w.wake();
            }
        }
        {
            let mut ob = sh.out.lock().expect("out lock");
            ob.closed = true;
            inner.counts.discard_send(ob.buf.len());
            ob.buf = VecDeque::new();
            if let Some(w) = ob.write_waker.take() {
                w.wake();
            }
            if let Some(w) = ob.shutdown_waker.take() {
                w.wake();
            }
        }
    }
    // Dropping the senders resolves pending open() futures with Err(Closed).
    inner.open_waiters.lock().expect("waiters lock").clear();
    inner.writer_wake.notify_one();
    // Interrupt the reader's blocking read so it drops its carrier half now.
    // Harmless if the reader is already returning after carrier EOF.
    if let Some(h) = inner.reader_abort.lock().expect("reader_abort lock").take() {
        h.abort();
    }
}

// -- public handles ----------------------------------------------------------

/// A multiplexed connection over one carrier. Cheap to clone; every clone
/// shares the same underlying streams and tasks.
#[derive(Clone)]
pub struct MuxConnection {
    inner: Arc<ConnInner>,
    writer_abort: tokio::task::AbortHandle,
}

/// A local sample of queues attached to a connection's routing table.
/// Capacities count payload allocations only. They exclude queue metadata,
/// frame bodies in the state machine, driver buffers, detached handles and
/// the underlying carrier. This is neither a memory limit nor process RSS.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct QueueUsage {
    /// Bytes staged by applications, before framing.
    pub send_bytes: usize,
    /// Bytes delivered to stream queues but not yet read by applications.
    pub receive_bytes: usize,
    /// Total allocated byte capacity of the send queues, even when empty.
    pub send_capacity: usize,
    /// Allocated byte capacity of received chunks, including partially read prefixes.
    pub receive_capacity: usize,
    /// Outbound data and control frames waiting in the state machine.
    pub pending_frames: usize,
    /// Accept or reset decisions waiting for an outbound slot.
    pub deferred_controls: usize,
    /// Cumulative decisions delayed by a full queue on this connection.
    pub control_deferrals: u64,
    /// Cumulative open futures discarded while waiting for a result.
    pub cancelled_opens: u64,
}

/// Receives peer-opened streams (responder side).
pub struct MuxAcceptor {
    rx: mpsc::UnboundedReceiver<IncomingStream>,
}

impl MuxConnection {
    /// Wrap `carrier`, spawn the reader/writer tasks, and return the
    /// connection handle plus an acceptor for peer-opened streams.
    pub fn new<C>(carrier: C, role: StreamRole, policy: MuxPolicy) -> (Self, MuxAcceptor)
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::start(carrier, role, policy, None)
    }

    /// Allow sustained reads to borrow up to three extra receive windows
    /// shared by the entire connection (at most 192 KiB of payload credit).
    /// The initial window and send staging cap stay unchanged. The peer
    /// learns about extra credit via ordinary WindowUpdate frames, so it
    /// can use the original driver. Larger custom windows get no reserve.
    pub fn with_receive_reserve<C>(
        carrier: C,
        role: StreamRole,
        policy: MuxPolicy,
    ) -> (Self, MuxAcceptor)
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let reserve = (policy.initial_window <= DEFAULT_INITIAL_WINDOW)
            .then(|| Arc::new(Semaphore::new(RESERVE_WINDOWS as usize)));
        Self::start(carrier, role, policy, reserve)
    }

    fn start<C>(
        carrier: C,
        role: StreamRole,
        policy: MuxPolicy,
        receive_reserve: Option<Arc<Semaphore>>,
    ) -> (Self, MuxAcceptor)
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let inner = Arc::new(ConnInner {
            counts: Arc::default(),
            receive_reserve,
            state: Mutex::new(MuxState::new(role, policy.clone())),
            streams: Mutex::new(HashMap::new()),
            open_waiters: Mutex::new(HashMap::new()),
            writer_wake: Notify::new(),
            closed: AtomicBool::new(false),
            policy,
            reader_abort: Mutex::new(None),
        });
        let (rd, wr) = tokio::io::split(carrier);
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let reader = tokio::spawn(reader_task(Arc::clone(&inner), rd, accept_tx));
        *inner.reader_abort.lock().expect("reader_abort lock") = Some(reader.abort_handle());
        let writer = tokio::spawn(writer_task(Arc::clone(&inner), wr));
        (
            MuxConnection {
                inner,
                writer_abort: writer.abort_handle(),
            },
            MuxAcceptor { rx: accept_rx },
        )
    }

    /// Open a new stream to `target`. Resolves once the peer acknowledges
    /// (for the SOCKS path: once the bridge has connected the upstream), or
    /// errors if the peer refuses or the connection dies.
    /// Dropping the future withdraws an unsent request or schedules a reset
    /// for a request already handed off to the carrier.
    pub async fn open(&self, target: MuxTarget) -> Result<MuxStream, MuxConnError> {
        let window = self.inner.policy.initial_window;
        let (id, sh, rx) = {
            let mut st = self.inner.state.lock().expect("state lock");
            // Register under the same lock close_connection uses to drain
            // state. Either the closer sees the waiter or we observe closure.
            if self.inner.is_closed() {
                return Err(MuxConnError::Closed);
            }
            let id = st.open_local(target).map_err(map_open_err)?.raw();
            let sh = Arc::new(StreamShared::new(
                id,
                window,
                Arc::clone(&self.inner.counts),
            ));
            self.inner
                .streams
                .lock()
                .expect("streams lock")
                .insert(id, Arc::clone(&sh));
            let (tx, rx) = oneshot::channel();
            self.inner
                .open_waiters
                .lock()
                .expect("waiters lock")
                .insert(id, tx);
            (id, sh, rx)
        };
        // Nudge the writer to emit the Begin frame.
        self.inner.writer_wake.notify_one();
        let mut guard = PendingOpen {
            inner: &self.inner,
            shared: &sh,
            armed: true,
        };
        let result = rx.await;
        // The caller has now observed completion. A refusal or close has its
        // own cleanup, and a successful open transfers ownership to MuxStream.
        guard.armed = false;
        drop(guard);
        match result {
            Ok(Ok(())) => Ok(MuxStream {
                inner: Arc::clone(&self.inner),
                shared: sh,
                id,
            }),
            Ok(Err(code)) => Err(MuxConnError::Rejected(code)),
            Err(_) => Err(MuxConnError::Closed),
        }
    }

    /// Number of streams currently open on this connection.
    pub fn open_stream_count(&self) -> u32 {
        self.inner.state.lock().expect("state lock").open_streams()
    }

    /// Read per-connection payload and plaintext mux counts. This scans the
    /// pending frame queue without draining it. Use [Self::queue_usage] for
    /// stream staging and allocation gauges. Only compare totals at rest.
    pub fn byte_usage(&self) -> ByteUsage {
        let pending = self.inner.state.lock().expect("state lock").pending_bytes();
        self.inner.counts.sample(pending)
    }

    /// Sample queue occupancy without draining data or changing flow control.
    /// The sample visits registered streams and receive chunks on demand.
    /// Locks are released between queues, so concurrent IO can move bytes
    /// during a sample. Use quiescent checkpoints for exact comparisons.
    pub fn queue_usage(&self) -> QueueUsage {
        let st = self.inner.state.lock().expect("state lock");
        let mut usage = QueueUsage {
            pending_frames: st.pending_outbound_len(),
            deferred_controls: st.deferred_count(),
            control_deferrals: st.control_deferrals,
            cancelled_opens: st.cancelled_opens,
            ..QueueUsage::default()
        };
        drop(st);
        let streams: Vec<_> = self
            .inner
            .streams
            .lock()
            .expect("streams lock")
            .values()
            .cloned()
            .collect();
        for sh in streams {
            let out = sh.out.lock().expect("out lock");
            usage.send_bytes += out.buf.len();
            usage.send_capacity += out.buf.capacity();
            drop(out);

            let input = sh.inb.lock().expect("inb lock");
            usage.receive_bytes += input.buffered;
            usage.receive_capacity += input.chunks.iter().map(Vec::capacity).sum::<usize>();
        }
        usage
    }

    /// Whether the connection has been torn down.
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    /// Fail all streams and cancel both carrier tasks. An active write can
    /// finish accounting for its unwritten suffix after this call returns.
    pub fn close(&self) {
        close_connection(&self.inner);
        // A blocked write, flush or shutdown cannot observe writer_wake.
        // Also cancel if peer EOF already initiated ordinary shutdown.
        self.writer_abort.abort();
    }
}

impl MuxAcceptor {
    /// Await the next peer-opened stream. Returns `None` when the connection
    /// closes. The returned [`IncomingStream`] is not yet acknowledged - the
    /// caller decides `accept()` (connected -> `BeginOk`) or `reject()`.
    pub async fn accept(&mut self) -> Option<IncomingStream> {
        // `None` means the reader task's sender was dropped - the connection
        // is gone.
        self.rx.recv().await
    }
}

/// A peer-opened stream awaiting the local side's accept/reject decision.
pub struct IncomingStream {
    inner: Arc<ConnInner>,
    shared: Arc<StreamShared>,
    target: MuxTarget,
    /// Set once accept/reject has been issued so `Drop` doesn't double-reset.
    decided: bool,
}

impl IncomingStream {
    /// The destination the peer asked to reach.
    pub fn target(&self) -> &MuxTarget {
        &self.target
    }

    /// Accept the stream (emit `BeginOk`); returns the duplex handle.
    pub fn accept(mut self) -> MuxStream {
        self.decided = true;
        {
            let mut st = self.inner.state.lock().expect("state lock");
            let registered = self
                .inner
                .streams
                .lock()
                .expect("streams lock")
                .get(&self.shared.id)
                .is_some_and(|s| Arc::ptr_eq(s, &self.shared));
            if registered {
                st.decide(self.shared.id, Decision::Accept);
            }
        }
        self.inner.writer_wake.notify_one();
        MuxStream {
            inner: Arc::clone(&self.inner),
            shared: Arc::clone(&self.shared),
            id: self.shared.id,
        }
    }

    /// Reject the stream with an error code (emit `Reset` carrying `code`, so
    /// the initiator can map it to e.g. a SOCKS5 failure reply).
    pub fn reject(mut self, code: u8) {
        self.decided = true;
        self.inner.retire(&self.shared, code, false);
    }
}

impl Drop for IncomingStream {
    fn drop(&mut self) {
        if self.decided {
            return;
        }
        // Dropped without a decision -> refuse it so the peer doesn't hang.
        self.inner.retire(&self.shared, 0x01, false);
    }
}

/// A bidirectional mux stream. Implements [`AsyncRead`]/[`AsyncWrite`]; a
/// full-duplex byte pipe indistinguishable from a `TcpStream` to callers
/// like `copy_bidirectional`.
pub struct MuxStream {
    inner: Arc<ConnInner>,
    shared: Arc<StreamShared>,
    id: u32,
}

impl MuxStream {
    /// This stream's id (diagnostics).
    pub fn id(&self) -> u32 {
        self.id
    }
}

impl std::fmt::Debug for MuxStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxStream")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        rbuf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if rbuf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut inb = me.shared.inb.lock().expect("inb lock");
        let mut copied = 0usize;
        while rbuf.remaining() > 0 {
            // Scope the immutable borrow of `inb.chunks` so the mutations
            // below (cursor/buffered) don't overlap it.
            let (take, chunk_done) = {
                let Some(front) = inb.chunks.front() else {
                    break;
                };
                let start = inb.cursor;
                let avail = front.len() - start;
                let take = avail.min(rbuf.remaining());
                rbuf.put_slice(&front[start..start + take]);
                (take, start + take >= front.len())
            };
            inb.cursor += take;
            inb.buffered -= take;
            copied += take;
            if chunk_done {
                inb.chunks.pop_front();
                inb.cursor = 0;
            }
        }
        if copied > 0 {
            me.inner
                .counts
                .stream_read
                .fetch_add(copied as u64, Ordering::Relaxed);
            inb.unacked = inb.unacked.saturating_add(copied as u32);
            inb.consumed = inb.consumed.saturating_add(copied as u32);
            if inb.buffered == 0 && (inb.eof || inb.reset.is_some()) {
                inb.extra = None;
            }
            if me
                .shared
                .credit_due(&inb, me.inner.receive_reserve.is_some())
            {
                drop(inb);
                {
                    let mut st = me.inner.state.lock().expect("state lock");
                    me.shared
                        .grant_consumed(&mut st, me.inner.receive_reserve.as_ref());
                }
                me.inner.writer_wake.notify_one();
            }
            return Poll::Ready(Ok(()));
        }
        if inb.reset.is_some() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "mux stream reset",
            )));
        }
        if inb.eof {
            return Poll::Ready(Ok(())); // 0 bytes read == EOF
        }
        inb.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let mut ob = me.shared.out.lock().expect("out lock");
        if ob.closed || ob.ending {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream closed",
            )));
        }
        let cap = me.shared.window as usize;
        if ob.buf.len() >= cap {
            ob.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let space = cap - ob.buf.len();
        let n = buf.len().min(space);
        ob.buf.extend(&buf[..n]);
        me.inner
            .counts
            .stream_written
            .fetch_add(n as u64, Ordering::Relaxed);
        drop(ob);
        me.inner.writer_wake.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The writer task flushes the carrier after every drain pass; staged
        // bytes are already in its hands. Nudge it and report success.
        self.inner.writer_wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let mut ob = me.shared.out.lock().expect("out lock");
        ob.ending = true;
        if ob.closed || (ob.buf.is_empty() && ob.ended_sent) {
            return Poll::Ready(Ok(()));
        }
        // Not yet flushed + EndLocal-sent: park until the writer finishes.
        ob.shutdown_waker = Some(cx.waker().clone());
        drop(ob);
        me.inner.writer_wake.notify_one();
        Poll::Pending
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        self.inner.retire(&self.shared, 0x00, false);
    }
}

fn map_open_err(e: MuxStateError) -> MuxConnError {
    match e {
        MuxStateError::StreamLimit(_) => MuxConnError::StreamLimit,
        other => MuxConnError::State(other),
    }
}

// -- reader task -------------------------------------------------------------

async fn reader_task<R>(
    inner: Arc<ConnInner>,
    mut rd: R,
    accept_tx: mpsc::UnboundedSender<IncomingStream>,
) where
    R: AsyncRead + Unpin,
{
    // A full buffer always contains a complete frame or an invalid length.
    // Read into its free tail and compact at most one incomplete frame per
    // read. A batch of small controls no longer shifts the tail per frame.
    let mut buf = vec![0u8; crate::frame::MAX_MUX_FRAME_LEN];
    let mut used = 0;
    'outer: loop {
        let n = match rd.read(&mut buf[used..]).await {
            Ok(n) if n > 0 => n,
            Ok(_) | Err(_) => break, // carrier EOF or error
        };
        inner.counts.mux_read.fetch_add(n as u64, Ordering::Relaxed);
        used += n;
        let mut pos = 0;
        while pos < used {
            match MuxFrame::decode_one(&buf[pos..used]) {
                Ok((frame, consumed)) => {
                    pos += consumed;
                    if handle_frame(&inner, &accept_tx, frame).is_break() {
                        break 'outer;
                    }
                }
                Err(MuxFrameError::Truncated { .. }) => break, // need more bytes
                Err(_) => break 'outer,                        // wire protocol violation
            }
        }
        if pos > 0 {
            buf.copy_within(pos..used, 0);
            used -= pos;
        }
    }
    close_connection(&inner);
}

/// Returns `Break` if the connection must be torn down.
fn handle_frame(
    inner: &Arc<ConnInner>,
    accept_tx: &mpsc::UnboundedSender<IncomingStream>,
    frame: MuxFrame,
) -> std::ops::ControlFlow<()> {
    use std::ops::ControlFlow::Continue;
    let sid = frame.stream_id;
    let payload = data_len(&frame);
    inner
        .counts
        .decoded
        .fetch_add(frame.wire_size() as u64, Ordering::Relaxed);
    if payload != 0 {
        inner
            .counts
            .data_read
            .fetch_add(payload as u64, Ordering::Relaxed);
    }
    let ev = {
        let mut st = inner.state.lock().expect("state lock");
        if inner.is_closed() {
            inner.counts.discard_receive(payload);
            return std::ops::ControlFlow::Break(());
        }
        let result = st.recv(frame);
        if result.is_err() {
            inner.counts.discard_receive(payload);
        }
        match result {
            Ok(ev) => ev,
            // A new refusal has no stream entry on which to defer its
            // reset. Stop the connection instead of silently stranding
            // the peer's open or storing an unbounded list of responses.
            Err(MuxStateError::OutboundQueueFull(_)) => return std::ops::ControlFlow::Break(()),
            // Per-stream frame errors are non-fatal: the state machine has
            // already queued any Reset. Foreign-id / over-send are handled
            // this way too; the connection survives, the stream is reset.
            //
            // MUX-2: but if the error CLOSED an app-held stream (e.g. a
            // flow-control over-send, which evicts the stream from the state
            // machine and queues a Reset), we must also fault the local handle
            // - otherwise a task parked in poll_read/poll_write hangs forever,
            // and drain_pass would silently drop the routing entry. Detect the
            // close via stream_state==None and fault the handle so the app sees
            // a clean ConnectionReset.
            Err(_) => {
                let closed = st.stream_state(sid).is_none();
                drop(st);
                // The state machine may have queued a Reset. Normal data,
                // including partial reads, does not require a writer pass.
                inner.writer_wake.notify_one();
                if closed {
                    fault_stream(inner, sid, 0xFF);
                }
                return Continue(());
            }
        }
    };
    match ev {
        MuxEvent::Incoming { stream_id, target } => {
            let sh = Arc::new(StreamShared::new(
                stream_id,
                inner.policy.initial_window,
                Arc::clone(&inner.counts),
            ));
            let mut streams = inner.streams.lock().expect("streams lock");
            if inner.is_closed() {
                return std::ops::ControlFlow::Break(());
            }
            streams.insert(stream_id, Arc::clone(&sh));
            drop(streams);
            let incoming = IncomingStream {
                inner: Arc::clone(inner),
                shared: sh,
                target,
                decided: false,
            };
            if accept_tx.send(incoming).is_err() {
                // No acceptor (initiator-only side, or acceptor dropped):
                // refuse the stream. The IncomingStream's Drop resets it.
            }
        }
        MuxEvent::Established { stream_id } => {
            if let Some(tx) = inner
                .open_waiters
                .lock()
                .expect("waiters lock")
                .remove(&stream_id)
            {
                let _ = tx.send(Ok(()));
            }
        }
        MuxEvent::Data { stream_id, body } => {
            // An empty payload consumes no credit and delivers no bytes.
            if body.is_empty() {
                return Continue(());
            }
            let sh = inner
                .streams
                .lock()
                .expect("streams lock")
                .get(&stream_id)
                .cloned();
            if let Some(sh) = sh {
                let mut inb = sh.inb.lock().expect("inb lock");
                inb.buffered += body.len();
                inb.chunks.push_back(body);
                if let Some(w) = inb.read_waker.take() {
                    w.wake();
                }
            } else {
                inner.counts.discard_receive(payload);
            }
        }
        MuxEvent::WindowUpdate { .. } => {
            // Credit was applied in recv(); wake the writer to send more.
            inner.writer_wake.notify_one();
        }
        MuxEvent::PeerEndLocal { stream_id } => {
            let sh = inner
                .streams
                .lock()
                .expect("streams lock")
                .get(&stream_id)
                .cloned();
            if let Some(sh) = sh {
                let mut inb = sh.inb.lock().expect("inb lock");
                inb.eof = true;
                if inb.buffered == 0 {
                    inb.extra = None;
                }
                if let Some(w) = inb.read_waker.take() {
                    w.wake();
                }
            }
            // If that closed the stream (we had already half-closed), evict it.
            if inner
                .state
                .lock()
                .expect("state lock")
                .stream_state(stream_id)
                .is_none()
            {
                inner
                    .streams
                    .lock()
                    .expect("streams lock")
                    .remove(&stream_id);
            }
        }
        MuxEvent::Reset {
            stream_id,
            error_code,
        } => {
            if let Some(tx) = inner
                .open_waiters
                .lock()
                .expect("waiters lock")
                .remove(&stream_id)
            {
                let _ = tx.send(Err(error_code));
            }
            fault_stream(inner, stream_id, error_code);
        }
    }
    Continue(())
}

/// Fault a stream's local handle: mark it reset, wake every parked waiter
/// (read/write/shutdown), and evict it from the routing map. Idempotent - a
/// no-op if there is no live handle for `stream_id` (e.g. a bogus frame for an
/// id we never opened). Shared by the `Reset` event and the recv-error path
/// (MUX-2) so a state-machine-closed stream never orphans a parked task.
fn fault_stream(inner: &Arc<ConnInner>, stream_id: u32, code: u8) {
    let sh = inner
        .streams
        .lock()
        .expect("streams lock")
        .remove(&stream_id);
    if let Some(sh) = sh {
        {
            let mut inb = sh.inb.lock().expect("inb lock");
            if inb.reset.is_none() {
                inb.reset = Some(code);
            }
            if inb.buffered == 0 {
                inb.extra = None;
            }
            if let Some(w) = inb.read_waker.take() {
                w.wake();
            }
        }
        let mut ob = sh.out.lock().expect("out lock");
        ob.closed = true;
        inner.counts.discard_send(ob.buf.len());
        ob.buf = VecDeque::new();
        if let Some(w) = ob.write_waker.take() {
            w.wake();
        }
        if let Some(w) = ob.shutdown_waker.take() {
            w.wake();
        }
    }
}

// -- writer task -------------------------------------------------------------

async fn writer_task<W>(inner: Arc<ConnInner>, mut wr: W)
where
    W: AsyncWrite + Unpin,
{
    let mut out_bytes = Vec::new();
    'writer: loop {
        inner.writer_wake.notified().await;
        loop {
            if inner.is_closed() {
                break 'writer;
            }
            let data = drain_pass_into(&inner, &mut out_bytes);
            if out_bytes.is_empty() {
                break;
            }
            // No suspension between dequeuing a batch and installing its
            // accounting guard. Task cancellation drops the guard on exit.
            if inner
                .counts
                .write_batch(&mut wr, &out_bytes, data)
                .await
                .is_err()
                || wr.flush().await.is_err()
            {
                // A failed carrier can block indefinitely in shutdown.
                close_connection(&inner);
                return;
            }
            // Let newly woken app streams enqueue before choosing the next
            // bounded batch; otherwise a ready carrier can be filled with a
            // bulk tail before an interactive task gets scheduled.
            tokio::task::yield_now().await;
        }
    }
    let _ = wr.shutdown().await;
    close_connection(&inner);
}

/// One writer pass: push staged app bytes through the credit window, emit
/// half-closes, prune dead streams, and serialize all queued frames.
fn drain_pass_into(inner: &Arc<ConnInner>, bytes: &mut Vec<u8>) -> usize {
    let mut st = inner.state.lock().expect("state lock");
    let streams: Vec<Arc<StreamShared>> = inner
        .streams
        .lock()
        .expect("streams lock")
        .values()
        .cloned()
        .collect();
    for sh in &streams {
        let mut ob = sh.out.lock().expect("out lock");
        // Flush as much staged data as credit + frame cap allow.
        loop {
            if ob.buf.is_empty() {
                break;
            }
            let slice = ob.buf.make_contiguous();
            match st.send_data(sh.id, slice) {
                // 0 == no credit (wait for WindowUpdate); Err == not writable.
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    ob.buf.drain(..n);
                }
            }
        }
        // A full queue can defer both BeginOk and EndLocal. Only a successful
        // transition means the FIN was enqueued after the acknowledgement.
        let sent_fin =
            ob.ending && ob.buf.is_empty() && !ob.ended_sent && st.end_local(sh.id).is_ok();
        if sent_fin {
            ob.ended_sent = true;
            // Keep the reader alive without retaining a write buffer
            // that cannot be used again after this half-close.
            ob.buf = VecDeque::new();
        }
        // Wake a writer blocked on a full staging buffer.
        if ob.buf.len() < sh.window as usize {
            if let Some(w) = ob.write_waker.take() {
                w.wake();
            }
        }
        // Wake a completed poll_shutdown.
        if ob.ending && ob.buf.is_empty() && ob.ended_sent {
            if let Some(w) = ob.shutdown_waker.take() {
                w.wake();
            }
        }
        // Only prune streams closed by this writer. For reset or peer EOF
        // the reader still has to wake the local handle.
        if sent_fin && st.stream_state(sh.id).is_none() {
            drop(ob);
            inner.streams.lock().expect("streams lock").remove(&sh.id);
        }
    }
    // Leave uncommitted frames in the state machine. A stream arriving while
    // this batch is in the carrier can participate in the next DRR ordering.
    let was_full = st.pending_outbound_len() == inner.policy.max_pending_outbound;
    let frames = st.pending_outbound_bounded(crate::frame::MAX_MUX_FRAME_LEN);
    // A dropped handle can no longer drive a retry. Give decisions priority
    // over newly staged data, using only slots released by this batch.
    st.retry_decisions();
    // A full queue can defer a WindowUpdate until the peer is out of
    // credit, so there may never be another read to trigger a grant.
    // Reuse the slots just freed before staging more data. The writer
    // already runs another pass after sending this nonempty batch.
    if was_full {
        for sh in &streams {
            if st.pending_outbound_len() == inner.policy.max_pending_outbound {
                break;
            }
            sh.grant_consumed(&mut st, inner.receive_reserve.as_ref());
        }
    }
    drop(st);
    bytes.clear();
    bytes.reserve(frames.iter().map(MuxFrame::wire_size).sum());
    let mut payload = 0;
    for f in frames {
        payload += data_len(&f);
        f.append_to(bytes);
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn drain_pass(inner: &Arc<ConnInner>) -> Vec<u8> {
        let mut bytes = Vec::new();
        drain_pass_into(inner, &mut bytes);
        bytes
    }
    fn pair(policy: MuxPolicy) -> (MuxConnection, MuxAcceptor, MuxConnection, MuxAcceptor) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (ca, aa) = MuxConnection::new(a, StreamRole::Initiator, policy.clone());
        let (cb, ab) = MuxConnection::new(b, StreamRole::Responder, policy);
        (ca, aa, cb, ab)
    }

    fn dom(host: &str, port: u16) -> MuxTarget {
        MuxTarget::Domain {
            domain: host.to_string(),
            port,
        }
    }

    /// Bridge-style echo: accept every incoming stream and echo bytes back.
    fn spawn_echo_responder(mut acc: MuxAcceptor) {
        tokio::spawn(async move {
            while let Some(inc) = acc.accept().await {
                let mut s = inc.accept();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let _ = s.shutdown().await;
                });
            }
        });
    }

    #[tokio::test]
    async fn cancelling_before_writer_runs_releases_the_only_slot() {
        let policy = MuxPolicy {
            max_concurrent_streams: 1,
            max_pending_outbound: 1,
            ..MuxPolicy::default()
        };
        let (ca, _aa, cb, mut ab) = pair(policy);
        for _ in 0..1000 {
            let mut opening = Box::pin(ca.open(dom("cancel.example", 80)));
            assert!(
                std::future::poll_fn(|cx| Poll::Ready(opening.as_mut().poll(cx).is_pending()))
                    .await
            );
            assert_eq!(ca.queue_usage().pending_frames, 1);
            let pending = ca.byte_usage();
            assert_eq!(
                pending.frame_queue_bytes,
                crate::MUX_HEADER_LEN + dom("cancel.example", 80).wire_len()
            );
            assert_eq!(pending.frame_queue_data, 0);
            drop(opening);
            assert_eq!(ca.open_stream_count(), 0);
            assert_eq!(ca.queue_usage().pending_frames, 0);
            assert_eq!(ca.byte_usage(), ByteUsage::default());
            assert!(ca.inner.open_waiters.lock().unwrap().is_empty());
            assert!(ca.inner.streams.lock().unwrap().is_empty());
        }
        assert_eq!(ca.queue_usage().cancelled_opens, 1000);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (local, _peer) = tokio::join!(ca.open(dom("next.example", 80)), async {
                let incoming = ab.accept().await.unwrap();
                assert_eq!(incoming.target(), &dom("next.example", 80));
                incoming.accept()
            });
            let _stream = local.unwrap();
            assert_eq!(cb.open_stream_count(), 1);
        })
        .await
        .expect("new open after cancellations");
    }

    #[tokio::test]
    async fn cancelling_after_delivery_retires_both_streams() {
        let (ca, _aa, cb, mut ab) = pair(MuxPolicy::default());
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            for ack in [false, true] {
                let mut opening = Box::pin(ca.open(dom("cancel.example", 80)));
                let incoming = tokio::select! {
                    res = &mut opening => panic!("premature open: {res:?}"),
                    incoming = ab.accept() => incoming.unwrap(),
                };
                // The receiver of the acknowledgement can be cancelled before
                // it is polled again, even after the sender has been removed.
                let _peer = if ack {
                    let mut peer = incoming.accept();
                    peer.write_all(b"hello").await.unwrap();
                    while ca.queue_usage().receive_bytes != 5 {
                        tokio::task::yield_now().await;
                    }
                    assert!(ca.inner.open_waiters.lock().unwrap().is_empty());
                    assert_eq!(ca.byte_usage().receive_discarded, 0);
                    Some(peer)
                } else {
                    None
                };
                drop(opening);
                assert!(ca.inner.open_waiters.lock().unwrap().is_empty());
                assert_eq!(ca.open_stream_count(), 0);
                let usage = ca.byte_usage();
                assert_eq!(usage.stream_read, 0);
                assert_eq!(usage.data_read, if ack { 5 } else { 0 });
                assert_eq!(usage.receive_discarded, usage.data_read);
                while cb.open_stream_count() != 0 {
                    tokio::task::yield_now().await;
                }
            }
        })
        .await
        .expect("reset after cancellation");
    }

    #[tokio::test]
    async fn dropped_stream_retries_reset_after_the_last_frame() {
        let (ca, stream, mut peer) = stream_with_full_queues().await;
        drop(stream);
        assert_eq!(ca.queue_usage().pending_frames, 1);
        assert_eq!(ca.queue_usage().deferred_controls, 1);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut payload = Vec::new();
            let err = peer.read_to_end(&mut payload).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(payload, b"x");
        })
        .await
        .expect("queued data followed by reset");
        assert_eq!(ca.open_stream_count(), 0);
        assert_eq!(ca.queue_usage().deferred_controls, 0);
        assert_eq!(ca.queue_usage().control_deferrals, 1);
    }

    #[tokio::test]
    async fn deferred_accept_precedes_empty_half_close() {
        let policy = MuxPolicy {
            max_pending_outbound: 1,
            ..MuxPolicy::default()
        };
        let (ca, _aa, cb, mut ab) = pair(policy);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (sibling, filler) = tokio::join!(ca.open(dom("first.example", 80)), async {
                ab.accept().await.unwrap().accept()
            });
            let _sibling = sibling.unwrap();
            let (opened, _peer) = tokio::join!(ca.open(dom("next.example", 80)), async {
                let incoming = ab.accept().await.unwrap();
                cb.inner
                    .state
                    .lock()
                    .unwrap()
                    .send_data(filler.id(), b"x")
                    .unwrap();
                let mut peer = incoming.accept();
                assert_eq!(cb.queue_usage().deferred_controls, 1);
                peer.shutdown().await.unwrap();
                peer
            });
            let mut stream = opened.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(cb.queue_usage().deferred_controls, 0);
            assert_eq!(cb.queue_usage().control_deferrals, 1);
        })
        .await
        .expect("deferred acknowledgement followed by EOF");
    }

    #[tokio::test]
    async fn cancelled_begin_frees_a_slot_for_a_deferred_refusal() {
        let policy = MuxPolicy {
            max_pending_outbound: 1,
            ..MuxPolicy::default()
        };
        let (ca, _aa, cb, mut ab) = pair(policy);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (result, ()) = tokio::join!(ca.open(dom("request.example", 80)), async {
                let incoming = ab.accept().await.unwrap();
                let mut pending = Box::pin(cb.open(dom("withdraw.example", 80)));
                assert!(
                    std::future::poll_fn(|cx| Poll::Ready(pending.as_mut().poll(cx).is_pending()))
                        .await
                );
                incoming.reject(0x12);
                assert_eq!(cb.queue_usage().deferred_controls, 1);
                drop(pending);
                assert_eq!(cb.queue_usage().deferred_controls, 0);
                assert_eq!(cb.queue_usage().pending_frames, 1);
            });
            assert!(matches!(result, Err(MuxConnError::Rejected(0x12))));
            assert_eq!(cb.open_stream_count(), 0);
        })
        .await
        .expect("refusal delivered without another wake");
    }

    #[tokio::test]
    async fn half_close_releases_staging_without_losing_response() {
        let (ca, _aa, _cb, mut ab) = pair(MuxPolicy::default());
        let (opened, mut peer) = tokio::join!(ca.open(dom("reply.example", 80)), async {
            ab.accept().await.unwrap().accept()
        });
        let mut stream = opened.unwrap();
        let data = vec![42; DEFAULT_INITIAL_WINDOW as usize];
        stream.write_all(&data).await.unwrap();
        assert!(ca.queue_usage().send_capacity >= data.len());
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            stream.shutdown().await.unwrap();
            assert_eq!(ca.open_stream_count(), 1);
            assert_eq!(ca.queue_usage().send_capacity, 0);
            assert_eq!(
                stream.write(b"late").await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            let mut body = Vec::new();
            peer.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, data);
            peer.write_all(b"ok").await.unwrap();
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok");
        })
        .await
        .expect("response on half-closed stream");
    }

    #[tokio::test]
    async fn saturated_refusal_has_no_unbounded_side_queue() {
        let policy = MuxPolicy {
            max_concurrent_streams: 1,
            max_pending_outbound: 1,
            ..MuxPolicy::default()
        };
        let (ca, _aa, _cb, _ab) = pair(policy);
        let mut opening = Box::pin(ca.open(dom("occupied.example", 80)));
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(opening.as_mut().poll(cx).is_pending())).await
        );
        let (accept_tx, _accept_rx) = mpsc::unbounded_channel();
        let request = MuxFrame::new(
            1,
            crate::MuxCmd::Begin,
            dom("limit.example", 80).encode().unwrap(),
        )
        .unwrap();
        assert!(handle_frame(&ca.inner, &accept_tx, request).is_break());
        assert_eq!(ca.queue_usage().deferred_controls, 0);
        assert_eq!(ca.queue_usage().pending_frames, 1);
        ca.close();
        assert!(matches!(opening.await, Err(MuxConnError::Closed)));
        assert_eq!(ca.queue_usage(), QueueUsage::default());
    }

    #[tokio::test]
    async fn withdrawing_a_begin_restores_credit_for_a_sibling() {
        let policy = MuxPolicy {
            initial_window: 8,
            max_pending_outbound: 1,
            ..MuxPolicy::default()
        };
        let (ca, _aa, _cb, mut ab) = pair(policy);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (opened, mut peer) = tokio::join!(ca.open(dom("data.example", 80)), async {
                ab.accept().await.unwrap().accept()
            });
            let mut stream = opened.unwrap();
            peer.write_all(b"abcdefgh").await.unwrap();
            wait_for_window(&stream).await;
            let mut opening = Box::pin(ca.open(dom("cancel.example", 80)));
            assert!(
                std::future::poll_fn(|cx| Poll::Ready(opening.as_mut().poll(cx).is_pending()))
                    .await
            );
            let mut first = [0; 8];
            stream.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"abcdefgh");
            assert_eq!(stream.shared.inb.lock().unwrap().unacked, 8);
            drop(opening);
            assert_eq!(stream.shared.inb.lock().unwrap().unacked, 0);
            peer.write_all(b"next").await.unwrap();
            let mut more = [0; 4];
            stream.read_exact(&mut more).await.unwrap();
            assert_eq!(&more, b"next");
        })
        .await
        .expect("credit restored after withdrawing the only frame");
    }

    #[tokio::test]
    async fn connection_close_discards_pending_frames_and_decisions() {
        let (ca, stream, _peer) = stream_with_full_queues().await;
        drop(stream);
        assert_eq!(ca.queue_usage().deferred_controls, 1);
        ca.close();
        assert_eq!(ca.open_stream_count(), 0);
        assert_eq!(
            ca.queue_usage(),
            QueueUsage {
                control_deferrals: 1,
                ..QueueUsage::default()
            }
        );
    }

    #[tokio::test]
    async fn sample_counts_allocations_until_last_byte_is_read() {
        let (ca, mut stream, _peer) = stream_with_full_queues().await;
        let before = ca.queue_usage();
        assert_eq!(before.receive_bytes, 8);
        assert!(before.receive_capacity >= 8);
        assert_eq!(before.pending_frames, 1);
        let mut prefix = [0; 3];
        stream.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"abc");
        let partial = ca.queue_usage();
        assert_eq!(partial.receive_bytes, 5);
        assert_eq!(partial.receive_capacity, before.receive_capacity);
        let mut rest = [0; 5];
        stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"defgh");
        assert_eq!(ca.queue_usage().receive_capacity, 0);
        stream.write_all(b"hi").await.unwrap();
        let queued = ca.queue_usage();
        assert_eq!(queued.send_bytes, 2);
        assert!(queued.send_capacity >= queued.send_bytes);
    }

    #[tokio::test]
    async fn open_echo_roundtrip() {
        let (ca, _aa, _cb, ab) = pair(MuxPolicy::default());
        spawn_echo_responder(ab);
        let mut s = ca.open(dom("example.com", 443)).await.unwrap();
        s.write_all(b"hello mux").await.unwrap();
        let mut got = [0u8; 9];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello mux");
    }

    #[tokio::test]
    async fn many_concurrent_streams() {
        let (ca, _aa, _cb, ab) = pair(MuxPolicy::default());
        spawn_echo_responder(ab);
        let mut handles = Vec::new();
        for i in 0..64u32 {
            let ca = ca.clone();
            handles.push(tokio::spawn(async move {
                let mut s = ca.open(dom("host.example", 80)).await.unwrap();
                let msg = format!("stream-{i}");
                s.write_all(msg.as_bytes()).await.unwrap();
                let mut got = vec![0u8; msg.len()];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(got, msg.as_bytes());
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    }

    #[tokio::test]
    async fn half_close_propagates_eof() {
        let (ca, _aa, _cb, mut ab) = pair(MuxPolicy::default());
        // Responder: read to EOF (proving the peer's half-close arrived), then reply.
        tokio::spawn(async move {
            let inc = ab.accept().await.unwrap();
            let mut s = inc.accept();
            let mut all = Vec::new();
            s.read_to_end(&mut all).await.unwrap();
            assert_eq!(all, b"request-body");
            s.write_all(b"response").await.unwrap();
            s.shutdown().await.unwrap();
        });
        let mut s = ca.open(dom("a.example", 80)).await.unwrap();
        s.write_all(b"request-body").await.unwrap();
        s.shutdown().await.unwrap(); // half-close our write side
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"response");
    }

    #[tokio::test]
    async fn half_close_retries_when_bounded_outbound_queue_is_full() {
        let policy = MuxPolicy {
            max_pending_outbound: 1,
            ..MuxPolicy::default()
        };
        let (ca, _aa, _cb, mut ab) = pair(policy);
        let peer = tokio::spawn(async move {
            let inc = ab.accept().await.expect("incoming stream");
            let mut stream = inc.accept();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.expect("peer EOF");
            got
        });
        let mut stream = ca.open(dom("queue.example", 80)).await.expect("open");
        stream.write_all(b"payload").await.expect("write");
        stream.shutdown().await.expect("half-close");
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), peer)
            .await
            .expect("EndLocal was not delivered")
            .expect("peer task");
        assert_eq!(got, b"payload");
    }

    async fn wait_for_window(stream: &MuxStream) {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while stream.shared.inb.lock().unwrap().buffered != stream.shared.window as usize {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("peer did not deliver a full window");
    }

    async fn stream_with_full_queues() -> (MuxConnection, MuxStream, MuxStream) {
        let policy = MuxPolicy {
            initial_window: 8,
            max_pending_outbound: 1,
            ..MuxPolicy::default()
        };
        let (ca, _aa, _cb, mut ab) = pair(policy);
        let (opened, mut peer) = tokio::join!(ca.open(dom("queue.example", 80)), async {
            ab.accept().await.expect("incoming stream").accept()
        });
        let stream = opened.expect("open");
        peer.write_all(b"abcdefgh").await.unwrap();
        wait_for_window(&stream).await;

        // Fill the only outbound slot. Buffered reads are immediately ready
        // on this single-threaded runtime, so grants hit the full queue.
        {
            let mut st = ca.inner.state.lock().unwrap();
            assert_eq!(st.send_data(stream.id(), b"x").unwrap(), 1);
        }
        (ca, stream, peer)
    }

    #[tokio::test]
    async fn reserve_is_rebalanced_after_growth_and_released_on_drained_eof() {
        async fn send_bodies(sender: &mut MuxStream, receiver: &mut MuxStream, bodies: usize) {
            let payload = vec![0x39; bodies * crate::frame::MAX_MUX_FRAME_BODY];
            let mut delivered = vec![0; payload.len()];
            let (sent, read) = tokio::join!(
                sender.write_all(&payload),
                receiver.read_exact(&mut delivered)
            );
            sent.unwrap();
            read.unwrap();
            assert!(payload == delivered);
        }
        let (a, b) = tokio::io::duplex(4096);
        let (client, _) =
            MuxConnection::with_receive_reserve(a, StreamRole::Initiator, MuxPolicy::default());
        let (bridge, mut acc) = MuxConnection::new(b, StreamRole::Responder, MuxPolicy::default());
        let pool = client.inner.receive_reserve.as_ref().unwrap();
        let (a, mut a_tx) = tokio::join!(client.open(dom("bulk.example", 80)), async {
            acc.accept().await.unwrap().accept()
        });
        let (b, mut b_tx) = tokio::join!(client.open(dom("second.example", 80)), async {
            acc.accept().await.unwrap().accept()
        });
        let (mut a_rx, mut b_rx) = (a.unwrap(), b.unwrap());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            send_bodies(&mut a_tx, &mut a_rx, 2).await;
            assert_eq!(pool.available_permits(), 2);
            send_bodies(&mut a_tx, &mut a_rx, 2).await;
            assert_eq!(pool.available_permits(), 0, "idle stream is not demand");

            // B can proceed at the default window even with no loans left.
            // A then withholds one full window from its next grant to make
            // room for B. No advertised credit is revoked.
            send_bodies(&mut b_tx, &mut b_rx, 2).await;
            assert_eq!(pool.available_permits(), 0);
            send_bodies(&mut a_tx, &mut a_rx, 8).await;
            assert_eq!(pool.available_permits(), 1);
            send_bodies(&mut b_tx, &mut b_rx, 2).await;
            assert_eq!(pool.available_permits(), 0);
            b_tx.shutdown().await.unwrap();
            assert_eq!(b_rx.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(pool.available_permits(), 1);

            // Keep both stream handles open. A can use the freed capacity.
            send_bodies(&mut a_tx, &mut a_rx, 6).await;
            assert_eq!(pool.available_permits(), 0);
        })
        .await
        .expect("receive credit stalled under contention");
        client.close();
        bridge.close();
    }

    #[tokio::test]
    async fn many_controls_followed_by_a_split_maximum_data_frame() {
        use crate::frame::{MuxCmd, MAX_MUX_FRAME_BODY};
        let (a, mut peer) = tokio::io::duplex(65536);
        let (client, mut acc) = MuxConnection::new(a, StreamRole::Responder, MuxPolicy::default());
        let id = 2;
        let begin =
            MuxFrame::new(id, MuxCmd::Begin, dom("bulk.example", 80).encode().unwrap()).unwrap();
        peer.write_all(&begin.encode()).await.unwrap();
        let mut stream = acc.accept().await.unwrap().accept();
        let mut batch = Vec::new();
        let update = MuxFrame::new(id, MuxCmd::WindowUpdate, 1u32.to_be_bytes().to_vec()).unwrap();
        for _ in 0..512 {
            update.append_to(&mut batch);
        }
        let body: Vec<u8> = (0..251).cycle().take(MAX_MUX_FRAME_BODY).collect();
        MuxFrame::new(id, MuxCmd::Data, body.clone())
            .unwrap()
            .append_to(&mut batch);
        MuxFrame::new(id, MuxCmd::EndLocal, vec![])
            .unwrap()
            .append_to(&mut batch);
        peer.write_all(&batch).await.unwrap();
        let mut result = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut result),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result == body);
        client.close();
    }

    #[tokio::test]
    async fn receive_reserve_is_bounded_shared_and_released_with_streams() {
        let policy = MuxPolicy {
            initial_window: 8,
            ..MuxPolicy::default()
        };
        let (a, b) = tokio::io::duplex(1024);
        let (client, _) =
            MuxConnection::with_receive_reserve(a, StreamRole::Initiator, policy.clone());
        let (_bridge, mut acc) = MuxConnection::new(b, StreamRole::Responder, policy);
        let pool = client.inner.receive_reserve.as_ref().unwrap();
        let mut streams = Vec::new();
        for i in 0..4 {
            let (opened, mut sender) = tokio::join!(client.open(dom("bulk.example", 80)), async {
                acc.accept().await.unwrap().accept()
            });
            let mut receiver = opened.unwrap();
            sender.write_all(b"abcdefgh").await.unwrap();
            let mut buf = [0; 8];
            receiver.read_exact(&mut buf[..4]).await.unwrap();
            assert_eq!(pool.available_permits(), 3usize.saturating_sub(i));
            receiver.read_exact(&mut buf[4..]).await.unwrap();
            assert_eq!(&buf, b"abcdefgh");
            assert_eq!(pool.available_permits(), 3usize.saturating_sub(i + 1));
            streams.push((sender, receiver));
        }
        // The fourth stream still carries data at baseline credit when all
        // reserve is in use. The other side has no reserve support enabled.
        let (mut sender, mut receiver) = streams.pop().unwrap();
        let payload = [42; 96];
        let mut received = [0; 96];
        let (sent, read) = tokio::join!(
            sender.write_all(&payload),
            receiver.read_exact(&mut received)
        );
        sent.unwrap();
        read.unwrap();
        assert_eq!(received, payload);
        assert_eq!(pool.available_permits(), 0);
        drop(streams.pop());
        assert_eq!(pool.available_permits(), 1);
        // A stream previously at the baseline can acquire released capacity.
        sender.write_all(b"more").await.unwrap();
        receiver.read_exact(&mut received[..4]).await.unwrap();
        assert_eq!(&received[..4], b"more");
        assert_eq!(pool.available_permits(), 0);
        client.close();
        assert_eq!(
            pool.available_permits(),
            0,
            "open handles still own their buffers"
        );
        drop(streams);
        assert_eq!(pool.available_permits(), 2);
        drop(receiver);
        assert_eq!(pool.available_permits(), 3);
    }

    #[test]
    fn a_deferred_grant_cannot_leak_reserve_or_issue_it_twice() {
        let policy = MuxPolicy {
            initial_window: 8,
            max_pending_outbound: 1,
            ..MuxPolicy::default()
        };
        let mut st = MuxState::new(StreamRole::Initiator, policy);
        let id = st.open_local(dom("test.example", 80)).unwrap().raw();
        st.pending_outbound();
        st.recv(MuxFrame::new(id, crate::frame::MuxCmd::BeginOk, vec![]).unwrap())
            .unwrap();
        st.recv(MuxFrame::new(id, crate::frame::MuxCmd::Data, vec![0; 8]).unwrap())
            .unwrap();
        let sh = StreamShared::new(id, 8, Arc::default());
        let pool = Arc::new(Semaphore::new(3));
        {
            let mut inb = sh.inb.lock().unwrap();
            inb.consumed = 8;
            inb.unacked = 8;
        }
        assert_eq!(st.send_data(id, b"x").unwrap(), 1);
        sh.grant_consumed(&mut st, Some(&pool));
        assert_eq!(pool.available_permits(), 3);
        assert_eq!(sh.inb.lock().unwrap().unacked, 8);
        st.pending_outbound();
        sh.grant_consumed(&mut st, Some(&pool));
        sh.grant_consumed(&mut st, Some(&pool));
        let frames = st.pending_outbound();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].body, 16u32.to_be_bytes());
        assert_eq!(pool.available_permits(), 2);
        st.recv(MuxFrame::new(id, crate::frame::MuxCmd::Data, vec![0; 16]).unwrap())
            .unwrap();
        assert!(st
            .recv(MuxFrame::new(id, crate::frame::MuxCmd::Data, vec![0]).unwrap())
            .is_err());
        drop(sh);
        assert_eq!(pool.available_permits(), 3);
    }

    #[tokio::test]
    async fn window_update_retries_after_a_full_queue_without_another_read() {
        let (_ca, mut stream, mut peer) = stream_with_full_queues().await;
        let mut first = [0; 8];
        stream.read_exact(&mut first[..4]).await.unwrap();
        stream.read_exact(&mut first[4..]).await.unwrap();
        assert_eq!(&first, b"abcdefgh");
        assert_eq!(stream.inner.state.lock().unwrap().pending_outbound_len(), 1);

        // No further application reads, writes or flushes on this side.
        // Only the writer's retry can restore the peer's entire window.
        peer.write_all(b"ijklmnop").await.unwrap();
        wait_for_window(&stream).await;
        let mut second = [0; 8];
        stream.read_exact(&mut second).await.unwrap();
        assert_eq!(&second, b"ijklmnop");
        let mut reverse = [0];
        peer.read_exact(&mut reverse).await.unwrap();
        assert_eq!(&reverse, b"x");
    }

    #[tokio::test]
    async fn window_update_retry_respects_threshold_and_grants_consumed_bytes_once() {
        let (_ca, mut stream, _peer) = stream_with_full_queues().await;
        let mut data = [0; 7];
        stream.read_exact(&mut data[..3]).await.unwrap();
        // Free the slot with only three of eight bytes consumed.
        assert!(!drain_pass(&stream.inner).is_empty());
        assert!(drain_pass(&stream.inner).is_empty(), "premature grant");

        // Fill it again. Two reads cross the threshold and add to the
        // deferred grant. One byte remains unread and must stay uncredited.
        {
            let mut st = stream.inner.state.lock().unwrap();
            assert_eq!(st.send_data(stream.id(), b"y").unwrap(), 1);
        }
        stream.read_exact(&mut data[3..5]).await.unwrap();
        stream.read_exact(&mut data[5..]).await.unwrap();
        assert_eq!(&data, b"abcdefg");
        let (queued, _) = MuxFrame::decode_one(&drain_pass(&stream.inner)).unwrap();
        assert_eq!(queued.body, b"y");
        let batch = drain_pass(&stream.inner);
        let (grant, consumed) = MuxFrame::decode_one(&batch).unwrap();
        assert_eq!(consumed, batch.len());
        assert_eq!(grant.command, crate::frame::MuxCmd::WindowUpdate);
        assert_eq!(grant.stream_id, stream.id());
        assert_eq!(grant.body, 7u32.to_be_bytes());
        assert!(drain_pass(&stream.inner).is_empty(), "duplicate grant");
    }

    #[tokio::test]
    async fn writer_reorders_late_interactive_data_before_bulk_tail() {
        struct Gate {
            first_attempt: bool,
            released: bool,
            waker: Option<Waker>,
            writes: Vec<Vec<u8>>,
        }
        struct GatedWriter(Arc<Mutex<Gate>>);
        impl AsyncWrite for GatedWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut gate = self.0.lock().unwrap();
                if !gate.released {
                    gate.first_attempt = true;
                    gate.waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                gate.writes.push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let policy = MuxPolicy::default();
        let mut state = MuxState::new(StreamRole::Initiator, policy.clone());
        let bulk = state.open_local(dom("bulk.example", 80)).unwrap().raw();
        let interactive = state
            .open_local(dom("interactive.example", 80))
            .unwrap()
            .raw();
        // The Begin frames have already gone on the wire in this fixture.
        state.pending_outbound();
        for sid in [bulk, interactive] {
            state
                .recv(MuxFrame::new(sid, crate::frame::MuxCmd::BeginOk, vec![]).unwrap())
                .unwrap();
        }
        let body = vec![0x5a; crate::frame::MAX_MUX_FRAME_BODY];
        for _ in 0..4 {
            assert_eq!(state.send_data(bulk, &body).unwrap(), body.len());
        }
        let inner = Arc::new(ConnInner {
            counts: Arc::default(),
            receive_reserve: None,
            state: Mutex::new(state),
            streams: Mutex::new(HashMap::new()),
            open_waiters: Mutex::new(HashMap::new()),
            writer_wake: Notify::new(),
            closed: AtomicBool::new(false),
            policy,
            reader_abort: Mutex::new(None),
        });
        let gate = Arc::new(Mutex::new(Gate {
            first_attempt: false,
            released: false,
            waker: None,
            writes: Vec::new(),
        }));
        let writer = tokio::spawn(writer_task(
            Arc::clone(&inner),
            GatedWriter(Arc::clone(&gate)),
        ));
        inner.writer_wake.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !gate.lock().unwrap().first_attempt {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("bulk write did not begin");
        assert_eq!(
            inner.state.lock().unwrap().pending_outbound_len(),
            3,
            "only one bulk frame should be committed to the writer"
        );

        // The interactive frame arrives after the first bulk batch has already
        // been chosen. It must be eligible for the very next writer batch.
        inner
            .state
            .lock()
            .unwrap()
            .send_data(interactive, b"ping")
            .unwrap();
        let wake = {
            let mut g = gate.lock().unwrap();
            g.released = true;
            g.waker.take()
        };
        wake.expect("writer parked on gate").wake();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while gate.lock().unwrap().writes.len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("second writer batch did not arrive");

        let gate = gate.lock().unwrap();
        let writes = &gate.writes;
        assert_eq!(writes[0].len(), crate::frame::MAX_MUX_FRAME_LEN);
        let (first, _) = MuxFrame::decode_one(&writes[0]).unwrap();
        let (second, _) = MuxFrame::decode_one(&writes[1]).unwrap();
        assert_eq!(first.stream_id, bulk);
        assert_eq!(second.stream_id, interactive);
        writer.abort();
    }

    #[tokio::test]
    async fn reject_surfaces_as_error() {
        let (ca, _aa, _cb, mut ab) = pair(MuxPolicy::default());
        tokio::spawn(async move {
            if let Some(inc) = ab.accept().await {
                inc.reject(0x04); // host-unreachable-ish
            }
        });
        let err = ca.open(dom("blocked.example", 443)).await.unwrap_err();
        match err {
            MuxConnError::Rejected(code) => assert_eq!(code, 0x04),
            other => panic!("expected Rejected, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn large_transfer_across_windows() {
        // 1 MiB through a 64 KiB window exercises WindowUpdate flow control.
        // Read and write concurrently (as a real proxy's copy_bidirectional
        // does) - a write-all-then-read pattern would echo-deadlock at the
        // window limit, which is correct backpressure, not a bug.
        let (ca, _aa, _cb, ab) = pair(MuxPolicy::default());
        spawn_echo_responder(ab);
        let s = ca.open(dom("big.example", 80)).await.unwrap();
        let (mut rd, mut wr) = tokio::io::split(s);
        let payload = vec![0x5au8; 1024 * 1024];
        let wpay = payload.clone();
        let writer = tokio::spawn(async move {
            wr.write_all(&wpay).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let reader = tokio::spawn(async move {
            let mut back = Vec::new();
            rd.read_to_end(&mut back).await.unwrap();
            back
        });
        writer.await.unwrap();
        let back = reader.await.unwrap();
        assert_eq!(back.len(), payload.len());
        assert_eq!(back, payload);
    }

    #[tokio::test]
    async fn carrier_death_fails_open() {
        let policy = MuxPolicy::default();
        let (a, b) = tokio::io::duplex(1024);
        let (ca, _aa) = MuxConnection::new(a, StreamRole::Initiator, policy.clone());
        // Drop the peer carrier: the connection should tear down and open() err.
        drop(b);
        // Give the reader task a tick to observe EOF.
        tokio::task::yield_now().await;
        let res = ca.open(dom("gone.example", 80)).await;
        assert!(res.is_err(), "open must fail once carrier is dead");
    }

    #[tokio::test]
    async fn drop_stream_resets_peer() {
        let (ca, _aa, _cb, mut ab) = pair(MuxPolicy::default());
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let inc = ab.accept().await.unwrap();
            let mut s = inc.accept();
            let mut buf = [0u8; 16];
            // First read gets data; after the initiator drops, we see reset/eof.
            let _ = s.read(&mut buf).await;
            let second = s.read(&mut buf).await;
            let _ = tx.send(second.unwrap_or(0));
        });
        let mut s = ca.open(dom("drop.example", 80)).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        s.flush().await.unwrap();
        tokio::task::yield_now().await;
        drop(s); // abrupt drop -> Reset to peer
        let second = rx.await.unwrap();
        assert_eq!(second, 0, "peer read returns EOF/err after reset");
    }

    #[tokio::test]
    async fn local_close_faults_streams_and_blocks_new_opens() {
        // A LOCAL close() (e.g. idle-carrier reaping) must promptly fault live
        // streams and reject new opens - without waiting for the peer to close
        // (MUX-3) and without hanging a concurrent open (MUX-1).
        let (ca, _aa, _cb, ab) = pair(MuxPolicy::default());
        spawn_echo_responder(ab);
        let mut s = ca.open(dom("a.example", 80)).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        // Close the whole connection locally.
        ca.close();
        // A parked read on the live stream resolves (reset), not hangs.
        let mut buf = [0u8; 8];
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut buf)).await;
        assert!(r.is_ok(), "read must resolve after local close, not hang");
        // A new open after close fails fast (not a hang).
        let opened = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ca.open(dom("b.example", 80)),
        )
        .await
        .expect("open must resolve after close, not hang");
        assert!(opened.is_err(), "open after close must error");
        assert!(ca.is_closed());
    }
}
