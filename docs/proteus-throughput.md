# Proteus throughput under a fixed schedule

The largest improvement was on connections with infrequent return slots. In the authenticated 1 MiB test with one return slot every 200 ms, the revised receiver finished in **937 ms**, down from **1,668 ms** with the previous reserve. Both versions used the same 192 KiB reserve and the same carrier schedule. With frequent return slots, the transfer was already close to the schedule limit.

## One MiB through an authenticated session

The in-memory test runs a real session handshake, encrypted session frames and one mux stream. The synthetic schedule supplies one 1,460-byte download record every millisecond and one 1,460-byte return record at the interval shown. The sender uses the ordinary mux driver. The numbers below measure simulated time from stream open to the final byte and EOF. Every transfer checks the payload against the source.

| Return interval | No reserve | Previous reserve | Revised reserve | Speedup over previous |
|---:|---:|---:|---:|---:|
| 10 ms | 733 ms | 734 ms | 734 ms | 1.00× |
| 50 ms | 1,250 ms | 752 ms | 737 ms | 1.02× |
| 100 ms | 2,500 ms | 884 ms | 787 ms | 1.12× |
| 200 ms | 5,000 ms | 1,668 ms | 937 ms | 1.78× |

These are saturated, single-stream results. They exclude internet latency, packet loss, actual network transport and real timer jitter. They do not predict deployed speeds or establish anything about traffic analysis.

## How the reserve works

Each stream starts with 64 KiB per direction. A complete mux body carries 16,377 bytes. Two carry 32,754 bytes, just 14 bytes short of half the initial window. Waiting for those 14 bytes can delay the grant until the next frame. The grant can then miss an entire return slot.

For the default paced window the receiver can borrow one window after consuming two full bodies' worth of data. After four bodies' worth it can use up to three. Additional grants become less frequent as the window grows. The ordinary sender learns the amount through the existing WindowUpdate frame.

- Three windows are shared across all streams. The maximum additional payload credit remains **192 KiB per receiving connection**. Allocator and per-frame overhead are separate. The sender's staging cap and 256 KiB pacer queue stay unchanged.
- When another reader needs credit, a bulk reader can return whole windows from the data it has already consumed. The receiver cannot recall credit the sender already holds. A stalled reader can retain a loan until more data is consumed or its receive state is released. All streams retain ordinary credit.
- A full control queue defers the grant. Loan changes commit only when the grant is accepted or no update is needed. Partial batches reuse bounded buffers. The mux reader compacts only the unconsumed suffix.
- The [before and after sweep](measurements/credit-comparison.csv) compares the default reserve at 15 return intervals, two return sizes and two application read sizes. **42 cases improved and 18 tied**. At 200 ms with a 16 KiB read and a 121-byte return record, completion fell from 1,668 to 937 ms. A 36-byte return record leaves room for just one credit update, reducing the improvement to 1,668 versus 1,645 ms.

## Host processing cost

The [paired runs](measurements/processing-comparison.csv) use a Windows x86-64 host, Rust 1.87.0, release optimization, LTO disabled and 16 codegen units. Each harness ran twice for warm-up and then 30 times per build, alternating order. The reference is the previous Mirage health-check snapshot with the same measurement harnesses. These are elapsed host times for each complete workload. Lower is better.

| Workload | Previous median | Revised median | Time saved |
|---|---:|---:|---:|
| Pacer, 128-byte records | 119.43 ms | 109.73 ms | 8.1% |
| Pacer, mixed records | 18.97 ms | 17.11 ms | 9.8% |
| Pacer, 1,460-byte records | 16.28 ms | 14.75 ms | 9.4% |
| Pacer, 16,384-byte records | 11.51 ms | 10.74 ms | 6.7% |
| Pacer, mixed with a 997-byte pipe | 50.33 ms | 48.97 ms | 2.7% |
| ChaCha20-Poly1305 carrier, 1,460 bytes | 39.63 ms | 37.58 ms | 5.2% |
| AES-128-GCM carrier, 1,460 bytes | 20.24 ms | 18.25 ms | 9.8% |
| Session send, 16,384 bytes | 17.09 ms | 14.92 ms | 12.7% |

The pacer reuses one timer, checks closure while taking queued bytes and decodes complete frames directly from its read buffer. The incremental parser handles partial records and short reads. Each slot still produces its own write and flush. In each pair the harness verified the same modeled record count, wire size, delivered payload and virtual completion time.

The carrier benchmark separately exercises encrypted writes and reads over a duplex pipe, with a flush per record. It checks sequence counts and the full payload. The carrier now reuses bounded ciphertext buffers and avoids copying the single-record split plan and wrapped output. Carrier sizes in the CSV include the record header and tag.

The session benchmark times only sending and verifies all received frames afterwards. The session sender uses the existing provider's in-place operation to produce the final wire buffer in one allocation. Session sizes in the CSV are plaintext sizes. Old and new binaries also exchanged both token formats in both directions through a key rotation.

The three benchmarks isolate different costs and use different workloads. Their percentages cannot be added together. Earlier [window experiments](measurements/credit.csv) and [pacer measurements](measurements/pacer.csv) are retained for historical comparison.

## Measure a recording locally

Use one final replay CSV with rows `[flow,]time_seconds,wire_bytes,direction`. Positive direction is down and negative is up. The tool reads one file and opens no connection. For two source recordings, supply the final merged schedule.

```sh
cargo run --locked -p mirage-transport-reality --example replay_budget -- profile.csv tls
```

Carrier choices are `tls`, `raw`, `ss2022`, `ws` and `wss`. The tool reports actual modeled wire bytes per second, payload ceiling before mux and session overhead, and the longest gap between usable slots in each direction. It includes the existing 50 ms wrap gap. An unusable direction exits nonzero. For TLS, a 1,460-byte record leaves 1,435 bytes after 21 bytes of carrier overhead and four bytes of pacer framing. A queued application can still receive less when the sender lacks credit, a carrier stalls or the schedule has long gaps.

## Many readers with one stalled stream

The [raw observations](measurements/mixed-readers.txt) come from the Windows x86-64 release build using Rust 1.87.0, 16 codegen units and LTO disabled. The ordinary mux runs on a single Tokio worker over a 997-byte in-memory pipe. There is no network, session encryption or pacing in this fixture. It isolates the cost of concurrent read and write progress.

For each trial a stalled stream fills 64 KiB of initial credit and 64 KiB of sender staging. A further write is polled and cancelled. All healthy streams open and allocate their payloads before a common start. Each transfers 196,625 bytes plus its lane number. First byte and completion are measured from that start until the first successful read and the last payload byte respectively. The test checks the payloads and EOFs, then releases and times the previously stalled reader independently.

Five trials per level, no warm-up. Times are milliseconds. Percentiles use nearest rank, pooling the active streams at a given concurrency. Recovery is the median over five stalled streams from their release to the last byte.

| Healthy readers | Samples | First byte p50 | First byte p95 | Completion p50 | Completion p95 | Completion p99 | Recovery p50 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 5 | 0.067 | 0.071 | 0.146 | 0.167 | 0.167 | 0.114 |
| 8 | 40 | 0.374 | 0.412 | 1.257 | 1.353 | 1.355 | 0.167 |
| 32 | 160 | 1.810 | 2.100 | 6.605 | 7.094 | 7.492 | 0.173 |
| 128 | 640 | 6.836 | 7.667 | 35.562 | 38.538 | 40.107 | 0.143 |

The active streams completed before the blocked reader was released in all 20 trials. These samples share a host and a runtime. The p99 for five or 40 observations equals the maximum. Do not infer a network rate, a speedup, a general fairness guarantee or a queue memory limit from these timings. The 60-second watchdog catches stalls. It is independent of the measured percentiles.

To verify the archived run, use `python3 .github/scripts/check_benchmarks.py --reader-log docs/measurements/mixed-readers.txt`. For a fresh run use the commands below.

## Queue occupancy and half-close retention

Run the [queue harness](../crates/mux/tests/queue_pressure.rs) on two in-memory mux endpoints with a 64 KiB duplex pipe. It holds one lane at full receive and send staging capacity, cancels one additional blocked write and gives each healthy lane four 64 KiB requests and four matching replies. Each phase verifies a short 997-byte read and then the rest of the payload. The final drain checks the stalled lane's 128 KiB separately. A timeout, altered byte, missing half-close or residual application payload fails the run.

At 34 paired checkpoints per workload the harness samples both endpoints. After the fourth reply, the healthy initiators shut down their writes and the peers read EOF. A separate retention reading checks that **all handles are still open for replies**. It subtracts only the stalled sender's original capacity. The peers then close their write sides. The capacity columns below are sums across both endpoints during the workload, except for the final two columns which measure the healthy initiators at the half-close boundary.

| Healthy lanes | Payload delivered | Peak outstanding | Peak sampled queue payload | Peak sampled capacity | Retained before | Retained now |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 512 KiB | 192 KiB | 192 KiB | 320 KiB | 64 KiB | 0 |
| 8 | 4 MiB | 640 KiB | 640 KiB | 1,664 KiB | 512 KiB | 0 |
| 32 | 16 MiB | 2,176 KiB | 2,176 KiB | 6,272 KiB | 2 MiB | 0 |
| 128 | 64 MiB | 8,320 KiB | 8,320 KiB | 24,704 KiB | 8 MiB | 0 |

**Result.** The send queue can release its allocation when the FIN is queued. A write after shutdown now returns a broken pipe and the application can continue reading replies. The active peak is unchanged. Release of an allocation does not imply an immediate reduction in process resident memory. Treat this as an improvement in retained buffer capacity only.

The [reference run](measurements/queue-pressure-reference.txt) and the [current run](measurements/queue-pressure.txt) used Windows x86-64 MSVC, Rust 1.87.0, release profile, 16 codegen units, LTO off and one current-thread runtime. The reference is the first source checkpoint with the read-only sampler and the same workload added. The candidate-only zero-retention assertion was omitted for that run. Both completed once, without warm-up. These are deterministic byte counts. Elapsed host times are incidental. Pass only the current log to the regression gate. Supplying the reference should fail the zero-retention check.

### What each counter measures

| Counter | Owner and meaning |
|---|---|
| Accepted, consumed and outstanding | The harness counts successful application writes and reads. Their difference includes queued and in-flight payload. The cancelled write contributed zero. EOF, headers and flow-control credit contribute no payload. |
| Send and receive bytes | `MuxConnection::queue_usage()` counts staged application data and unread portions of queued receive chunks on registered streams. Moving data to a frame removes it from send staging before it arrives in the other queue. |
| Send and receive capacity | The sampler sums send deque capacity and the byte capacity of receive chunks, including the consumed prefix of a partial chunk. Excluded are frame bodies, detached handles, channel storage, metadata, application buffers, carrier buffers and allocator overhead. |
| Pending frames | Number of outbound data and control frames still queued in the state machines. This counts frames, not transmitted bytes. |
| Cancelled opens | Lifetime count of open futures dropped before observing their result. An unsent request is withdrawn. After handoff a reset retires the request. |
| Deferred controls and control deferrals | Current number of live streams awaiting an accept or reset slot, and cumulative full-queue deferrals. At most one decision per live stream is retained. Retries cannot create additional payload. |

The sampler runs only on demand and releases locks between queues. The fixture samples without yielding between endpoints. A concurrent production sample is approximate. A full outbound queue cannot hold an extra rejection for an unregistered request. In that case the driver ends the connection so the peer sees a failure instead of waiting indefinitely. This can also end sibling streams. No new control opcode or framing rule was introduced.

For isolated checks, run `cargo test --locked -p mirage-mux --lib conn::tests`. They include 1,000 cancellations with a single stream slot, delayed acknowledgements, reset after queued data, a deferred refusal and a half-close that still receives a reply.

## Process memory under queue pressure

Checkpoint 10 ran the [same workload](../crates/mux/tests/support/pressure.rs)
in [fresh release processes](../crates/mux/examples/pressure_trial.rs) on
Windows x64 build 29648. The [60 raw trials](measurements/queue-resources-windows.jsonl)
record the host, exact build inputs and launch order. There were two warm-up
rounds and ten measured rounds. Each round rotated the first lane count by
one position. Every level appeared twice at each measured position. This
balances position only. The order was deterministic and the experiment
used a single build.

The control has zero healthy lanes and one blocked lane. Every row includes
its two recovered windows in the delivered total. The earlier four-row log
counts only healthy payload in its delivery column. All figures below are
MiB per process, with one MiB equal to 1,048,576 bytes. Memory figures are
medians of ten peaks except for the final column.

| Healthy lanes | Delivered | Queued payload | Queue capacity | App buffers | Peak working set | Highest working set |
|---:|---:|---:|---:|---:|---:|---:|
| 0 | 0.125 | 0.125 | 0.125 | 0.250 | 4.992 | 4.996 |
| 1 | 0.625 | 0.188 | 0.313 | 0.313 | 5.381 | 5.387 |
| 8 | 4.125 | 0.625 | 1.625 | 1.625 | 8.223 | 8.230 |
| 32 | 16.125 | 2.125 | 6.125 | 6.125 | 18.283 | 18.285 |
| 128 | 64.125 | 8.125 | 24.125 | 24.125 | 58.752 | 58.762 |

The mux samples 34 phase boundaries on a single-thread runtime. App
buffers count the lengths of the stalled payload and the concurrent
request, echo and reply vectors, or both copies during recovery. At
positive lane counts these lengths happen to match queue capacity.
They refer to separate allocations. Windows records the process peak
working set up to the acknowledgement. It includes resident pages for
the runtime, allocator, queues and application. **Do not add these
columns** or subtract their peaks to estimate overhead. The maxima can
occur at different times. No socket, kernel buffer or pacer was involved.

All 60 children completed, including warm-ups. For each direction,
accepted payload equalled DATA written, DATA received and payload read.
The two directions together accounted for 1,071,120,384 bytes across all
launches. The stalled lane recovered in every trial. No payload was
discarded or outstanding at the end. No healthy send allocation remained
at the half-close check. Sampled pending frame counts are distinct from
task counts and wakeups. Framing and wire overhead are outside these DATA
totals. See [byte accounting](mux-accounting.md).

CPU time includes startup. Seven, seven and three measured children at 0, 1
and 8 lanes respectively had no visible CPU tick. The observed increment
was 15.625 ms. Even the 32-lane median was one increment. At 128 lanes
the median was 93.75 ms per process, or 1.462 ms per delivered MiB. With
ten samples the reported nearest-rank p95 is the maximum. Keep the current
implementation and limits. This run establishes a memory baseline and
does not measure a candidate speedup or size a production system.

Use a fresh directory and report filename with the pinned toolchain and
cached dependencies. Recording executes a trusted local build. Review
reads only the saved report.

```sh
python3 tools/build_pressure_trial.py pressure-build
python3 tools/pressure_trials.py record pressure-build queue-resources.jsonl
python3 tools/pressure_trials.py review docs/measurements/queue-resources-windows.jsonl
```

Exit 0 requires all slots, including warm-ups, to succeed. Exit 1 retains
failed slots in a complete record. Exit 2 covers setup errors and incomplete
or invalid data. A change to either the executable or its build record
prevents further launches. Failure to confirm child exit aborts recording
so a later measurement cannot overlap a surviving process.

## Wake calls and pending transfers

Two diagnostics use synthetic streams on an in-memory mux. They are
separate from the working set and latency measurements because observing
polls adds synchronization and changes waker allocation.

The [lane activity test](../crates/mux/tests/flow_isolation.rs) starts
counting after the healthy transfers reach their shared barrier. It wraps
the joined write, read and shutdown future on each healthy lane. The
ordinary latency test uses the original future directly. A lane counts
as pending from its first pending result until a later poll completes it
or the future is dropped. The lane may have been woken in the meantime.
The peak counts distinct healthy transfers in this state. It excludes
the blocked reader, the two endpoints' driver tasks and unrelated work.
One poll can trigger multiple wake calls. The counters cannot establish
the number of scheduler turns or OS context switches.

The [single-write test](../crates/mux/tests/wake_pressure.rs) fills one
receive window and the sender's staging queue, then polls an eight-byte
write once. In one case the future stays alive. In the other it is
dropped. After a 997-byte partial read, a sibling completes a full-window
echo while the writer is still blocked. The fixture checks for premature
wakes, drains the blocked payload, then counts the original registration's
callbacks before any second poll. Only the retained write may append the
eight bytes. Both directions must reach EOF with exact DATA totals and
no discarded payload. A cancelled registration may still receive a wake
after capacity returns. The recovered bytes decide whether a write took
effect.

### Windows results at checkpoint 11

Five release runs on Windows x64 build 29648 completed all 845 healthy
transfers and all 20 blocked-reader recoveries. Across these runs the
receivers checked 170,124,730 bytes. The first
[lane activity log](measurements/lane-activity-windows.txt) and
[writer log](measurements/wake-pressure-windows.txt) are the replay
fixtures. The checkpoint evidence archive includes all five runs.

| Healthy lanes | Polls per run | Pending returns | Peak pending | Wake calls | Pending at end |
|---:|---:|---:|---:|---:|---:|
| 1 | 22 | 21 | 1 | 21 | 0 |
| 8 | 176 | 168 | 8 | 168 | 0 |
| 32 | 704 | 672 | 32 | 672 | 0 |
| 128 | 2,816–2,819 | 2,688–2,691 | 128 | 2,688–2,691 | 0 |

All five retained writes woke once when capacity returned and delivered
eight bytes each. All five cancelled writes also received one late wake
and delivered zero extra bytes. Neither case saw a premature wake.
The client sent 196,616 bytes with the write retained and 196,608 when
cancelled. Both received 65,536 bytes back. Wake and pending counts
happened to agree in the lane runs. A separate test delivers two wakes
for one pending result. The reviewer deliberately allows unequal counts.
These observations give no evidence that handing work between tasks
dominates processing cost. Retain the current execution model.

## Time an authenticated transfer on one host

Build the trial from a trusted checkout with cached dependencies. Use
an unused build folder and output filename. The recorder accepts only
the in-memory and IPv4 loopback modes. The reviewer reads the saved
file without starting any processes.

```sh
python3 tools/build_pipeline_trial.py pipeline-build
python3 tools/pipeline_trials.py record pipeline-build pipeline.jsonl
python3 tools/pipeline_trials.py review pipeline.jsonl
```

Each process creates both ends of a local session, opens a stream and
downloads 1 MiB of synthetic bytes. The in-memory pipe holds 64 KiB per
direction. The TCP pair uses an ephemeral port on 127.0.0.1. Both ends
verify their socket addresses before the transfer. The application
accepts the requested stream directly. It never connects to a destination.

The clock starts after setup, just before the first application write.
First byte means the first successful read. Completion includes the
sender's shutdown and the receiver's EOF. The fixture compares the
entire payload, finishes the reverse direction and checks open stream
counts, DATA totals and discarded bytes. It uses the existing fixed
schedule in real time.

The four I/O counts include setup and idle records. They measure
successful reads and writes at the underlying stream. A write may still
be in flight at the final sample. The transport does not add an outer
TLS session. TCP, IP and link headers are outside the counters.

The recorder alternates which mode runs first. It retains two warm-up
pairs and ten measured pairs. The report lists any failures separately
and computes each mode's distribution from successful measured runs.
A failed slot returns exit 1. Missing or invalid input returns exit 2.
With ten observations the nearest-rank p95 is the largest sample.

Windows process CPU covers both ends from launch through the sample
before acknowledgement. On Linux it extends through process exit.
Peak resident memory covers the process, including the two payload
buffers. CPU and memory therefore include work outside the download
timer. Goodput uses the download interval alone.

### Windows comparison, 27 December 2026

All [24 processes](measurements/pipeline-windows.jsonl) delivered exactly
1 MiB. No DATA was discarded. For every run the client and bridge
agreed on both stream byte counts after reverse EOF. The host ran
Windows x64 build 29648 with four logical CPUs. The build used Rust
1.87.0, release optimization, 16 codegen units and LTO off.

| Measured result | Memory | Local TCP |
|---|---:|---:|
| Successful measured transfers | 10/10 | 10/10 |
| Median first byte, ms | 14.559 | 14.905 |
| Median completion, ms | 741.938 | 743.048 |
| Completion p95, ms | 747.559 | 778.291 |
| Completion interquartile range, ms | 6.046 | 8.504 |
| Median delivered MiB/s | 1.348 | 1.346 |
| Median process CPU, ms/MiB | 23.438 | 31.250 |
| Samples with zero CPU ticks | 4 | 2 |
| Median peak working set, MiB | 9.277 | 9.691 |
| Median bytes to client | 1,267,759 | 1,264,881 |
| Median bytes to bridge | 43,170 | 43,170 |

The 1.1 ms difference in median completion was smaller than the
interquartile range in either mode. Six zero CPU readings make CPU
rankings unreliable. Keep the existing runtime and queue limits. This
test has one implementation and two local transports. It measures no
gain over a competing implementation and gives no wide-area rate.

## Repeat the experiments

Run **CI** manually with **Run offline Proteus throughput measurements** selected. The job saves six Cargo logs, a build environment record and a JSON comparison in the `offline-transfer-measurements` artifact. The commands below repeat this locally from the project root in Bash with Python 3.11 or later. Use a new directory for each run to keep its logs together.

```bash
set -euo pipefail
logs=$(mktemp -d)
echo "Measurements in $logs"
export CARGO_PROFILE_RELEASE_LTO=false
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo test --locked --release -p mirage-transport-reality --test paced_goodput -- --ignored --nocapture --test-threads=1 | tee "$logs/pacer.log"
cargo test --locked --release -p mirage-transport-reality --lib measure_encrypted_passthrough -- --ignored --nocapture --test-threads=1 | tee "$logs/carrier.log"
cargo test --locked --release -p mirage-session --lib measure_session_frame_send -- --ignored --nocapture --test-threads=1 | tee "$logs/session.log"
cargo test --locked -p mirage-client --test paced_mux -- --ignored --nocapture --test-threads=1 | tee "$logs/credit.log"
cargo test --locked --release -p mirage-mux --test flow_isolation measure_reader_latency -- --ignored --nocapture --test-threads=1 | tee "$logs/readers.log"
cargo test --locked --release -p mirage-mux --test queue_pressure measure_queue_pressure -- --ignored --nocapture --test-threads=1 | tee "$logs/pressure.log"
cargo test --locked --release -p mirage-mux --test flow_isolation measure_lane_activity -- --ignored --exact --nocapture --test-threads=1 | tee "$logs/activity.log"
cargo test --locked --release -p mirage-mux --test wake_pressure pending_sentinel_wakes_and_recovery -- --exact --nocapture --test-threads=1 | tee "$logs/wakes.log"
python3 .github/scripts/check_benchmarks.py --logs "$logs" --reader-log "$logs/readers.log" --pressure-log "$logs/pressure.log" --activity-log "$logs/activity.log" --wake-log "$logs/wakes.log" --json "$logs/benchmark-report.json"
```

For a paired comparison, run the same `paced_goodput.rs` integration test in the earlier source tree and the revised tree. Keep build flags and host conditions the same. The ordinary test suite checks payload integrity, fixed-slot timing, queue-full recovery and a conservative relative credit improvement on a simulated clock. Host-speed thresholds are deliberately excluded from CI.

## Read the benchmark report

Use `python3 .github/scripts/check_benchmarks.py` to verify the four archived CSVs without running Rust. It checks every expected key, each before/after pair and the overlap between the credit tables. Its comparison uses the previous and revised columns of the archived sweep. For a fresh comparison, pass `--logs` with the directory containing the four original stdout logs, including Cargo's test results. The checker uses each revised value as the reference for the new observation.

The optional job records the revision, compiler, runner architecture and profile flags in `benchmark-environment.txt`. If one harness fails, the remaining harnesses still run and their logs remain available. A partial run fails the job and skips the comparison. A complete run writes `benchmark-report.json` before evaluating the final exit code. The separate `--reader-log` option lets the checker keep accepting older four-log runs.

Run the independent stream isolation checks with `cargo test --locked -p mirage-mux --test flow_isolation`. They verify that other readers finish while one stream is blocked, that the blocked reader can recover, and that cancellation releases a stream slot. The watchdog detects deadlocks. It is not a performance measurement.

| Measurement | Required coverage | Regression rule for a new run |
|---|---|---|
| Raw mux | 300 window and read cases | Compare the 60 default-reserve cases against `current_ms`. The other 240 are experimental controls. |
| Authenticated session | Four intervals with and without reserve | Compare all eight times against the no-reserve and revised columns above. |
| Scheduled transfer | Five workloads including mixed and fragmented reads | Require exact frame, wire and payload counts. Completion must fall between the last scheduled slot and two milliseconds later. |
| Host processing | Five pacer, six carrier and three session workloads | Record each wall time separately. Use repeated, paired runs to evaluate a change. |
| Mixed readers | 845 active-stream samples and 20 recovery samples | Check trial and lane coverage, byte counts, timestamp order and all eight percentile summaries. Host speed is informational. |
| Queue pressure | Four lane counts, 34 paired samples each, one stalled sibling | Verify coverage, peak bounds, completion, full drain and zero healthy send capacity after half-close. |
| Lane activity | Four lane counts with one stalled sibling | Reconcile polls, pending results, completions and delivered payload. Require zero remaining pending transfers. |
| Writer wakes | Retain or cancel the same blocked write | Reject a missing live wake, premature wake or stray bytes. Count late wakes separately. |

The checker reports every slower raw case, including changes within the two-millisecond virtual timing allowance. A slowdown exceeding that allowance in **any** timed case fails the comparison. A faster case cannot offset it. This is a simulated timing tolerance in the offline harness. It does not express a network service objective.

The exit status is `0` for a successful comparison, `1` for a regression and `2` for an input or output error. The JSON report includes per-case observations, regressions, archived host medians in microseconds and, when present, individual host observations. Keep changed workloads in a separate comparison until both builds have run the same harness. Review and update the expected case keys and fixtures together when the benchmark design changes.
