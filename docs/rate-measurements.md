# Mirage transfer rates

27 December 2026 · Desktop engineering preview 4

## What you see

The time printed above the tiles is the measured interval shared by upload
and download. **Average over 0.500 s** means the displayed rates come from
half a second of counter movement. Switch between Bytes/s and Mbps without
resetting the sample history.

| Display | Meaning |
|---|---|
| Measuring rates | The first sample supplies a baseline. No speed can be calculated yet. |
| Waiting for status | The latest poll failed. The last known totals may remain visible, but both live rates are cleared. |
| 0 B/s | A valid interval completed without new bytes in this direction. |
| Less than 0.001 Mbps | There was activity below the displayed decimal resolution. Choose Bytes/s for small transfers. |
| A changing rate | Each number is an interval average. Real bursts and pauses remain visible. |

## Measurement boundary

The client counts successful reads from the application stream as upload
and successful writes toward the application as download. A partial write
contributes only the accepted prefix. Pending, cancelled and failed writes
add nothing. Reading EOF adds nothing. The counters are process-wide for
streams using the accounting wrapper. Other activity on the computer is
outside this measurement.

The reported byte count can differ from bytes received at the destination.
For example, upload bytes can still be queued locally. The tiles cannot
establish end-to-end delivery, link capacity, packet overhead or whether
another application uses Mirage.

## Bytes left in the copier

Two additional counters are available on the local status endpoint. They
settle once when a bidirectional copy finishes, fails, times out or is
cancelled. During a pending write, the bytes still belong to that copy.

| Raw counter | Calculation for each completed copy | Relationship to the dashboard |
|---|---|---|
| `copy_discarded_bytes_up` | Application bytes read minus bytes accepted by the session writer | These bytes were already counted in upload. |
| `copy_discarded_bytes_down` | Session bytes read minus bytes accepted by the application writer | These bytes never entered the download total. |

For example, if an application supplies six bytes and the session accepts
two before cancellation, upload increases by six and the upload discard
counter increases by four. If five bytes arrive from the session and the
application accepts three, download increases by three and the download
discard counter increases by two. Neither rate is adjusted retrospectively.

The counters exclude loss beyond an accepted write, data still inside the
source, mux and transport queues, retries and wire overhead. They cannot
measure packet loss or prove delivery. Process termination can prevent a
final sample. Both fields are optional in schema 1 and omitted from support
snapshots.

## Calculation

For each direction the meter subtracts the previous unsigned 64-bit
counter before converting the difference to floating point. It divides by
the elapsed seconds. Bytes/s uses binary units with 1,024 bytes per KiB.
Mbps multiplies bytes per second by eight and divides by 1,000,000.
Rounding happens only when formatting the display. The two graphs share
one scale and hold up to 32 intervals. Their bars are equally spaced by
observation, even when actual intervals vary.

The daemon samples a monotonic microsecond timestamp alongside the two
counter loads after awaiting its other status lookups. The reads are
sequential and can straddle a concurrent transfer. A byte near an interval
boundary may fall in either adjacent sample. The timestamp is local to
the daemon and is excluded from exported support snapshots.

The desktop targets 500 ms between requests. It calculates the rate using
the actual timestamps. The bridge list is fetched separately with at most
one outstanding request. Older daemons without the new optional field use
local arrival times and remain sensitive to response delay. The desktop
also requires a matching launch ID before it can use any timestamp or
counter. Standalone CLI reports remain compatible with older clients.

Identical timestamps do not advance the baseline. A change of clock source,
backwards time, counter decrease, process generation change, incompatible
response or three consecutive misses starts a new baseline. One or two
missed samples produce a longer interval on recovery. There is no exponential
smoothing or artificial minimum time divisor.

## Preview 3 verification

On Windows x86-64, Rust 1.87.0, the client and shared library suites passed
98 tests in release mode. The desktop passed 43 tests in the test profile.
The six arithmetic tests and the fragmented-response loopback test passed
50 consecutive runs in separate test processes. The opt-in renderer produced
15 synthetic screens, including a 420-pixel dashboard and double-scale views.
Formatting and strict Clippy passed for the changed crates. A separate local
run of the optimized client produced 12 strictly increasing timestamps across
1,169,037 microseconds. With no application transfer, both counters stayed at
zero. The CLI support report omitted the raw sample clock and bind address.
This live check only measured the idle client. The nonzero rate checks used
controlled data and synthetic timing.

The previous display gave the first interval 60% weight. A constant
1,000,000 B/s started at 4.80 Mbps. The revised display shows 8.000 Mbps on
the first complete interval and zero on the first idle interval.

| Input | Expected observation |
|---|---|
| 500,000 up and 2,000,000 down over 500 ms, arriving 1,480 ms apart | 8.000 Mbps up, 32.000 Mbps down |
| 250 bytes up and 500 down over 250 µs | 1,000,000 B/s up and 2,000,000 B/s down |
| One download byte over 500 ms | 2.00 B/s down |
| Three writable bytes and a six-byte vectored write | Three download bytes, no extra bytes on cancelled retry or error |
| 10,000 deterministic irregular intervals | Integrating unrounded rates recovers each original total within 0.001 byte |

Run the following from the source root with the workspace toolchain.

```sh
cargo test --locked --release -p mirage-common -p mirage-client --lib --no-fail-fast
cargo test --locked -p mirage-client-gui --no-fail-fast
cargo test --locked -p mirage-client-gui telemetry::tests:: management::tests::fragmented_status_samples -- --test-threads=1
cargo fmt --all -- --check
```

The GUI tests use synthetic monotonic times and a loopback fixture. They
make no assertion about machine speed. These measurements verify the
counter arithmetic and display pipeline. They do not benchmark a deployed
network.

## Preview 4 verification

The new copy tests use bounded in-memory streams. Both copiers preserve
the six-byte upload and three-byte download totals in the cancellation
example above. Repeated pending polls leave the discard counters at zero
until cancellation. A partial write followed by an error leaves exactly
four upload bytes unwritten. Idle expiry with a successful return still
accounts for three unwritten download bytes. Clean EOF leaves both
discard counters at zero.

The desktop rejects mismatched status and bridge replies on loopback.
The first matching status after a mismatch starts a fresh baseline.
See [Client status and recovery](status.md#desktop-launch-identity) for
the launch contract and its limits.
