# Paired application copy trials

This control measures how much host timing varies when the same copier runs
in both positions. It exercises the [idle-aware copier](../crates/socks5/src/copy.rs)
on two bounded Tokio duplex streams. Nothing connects to a network. The
workload uses no sessions, bridges, browser, GUI or external comparison tool.

## Reproduce a control

Use Python 3.11 or later and the pinned Rust toolchain with dependencies
already available offline. Run from the source root. Choose unused output
paths. Use trusted local builds only. The recorder launches the executables
in the supplied directories. A hash can identify a file but cannot establish
its publisher.

```sh
python3 tools/build_copy_trial.py control-a
python3 tools/paired_copy.py record control-a control-a control.jsonl
python3 tools/paired_copy.py review control.jsonl
```

To check two independent builds, run the builder again in a separate clean
Cargo target directory and give the recorder both result directories. On
Windows with PowerShell the following commands use new local paths.

```powershell
$env:CARGO_TARGET_DIR = "target/control-one"
python tools/build_copy_trial.py build-one
$env:CARGO_TARGET_DIR = "target/control-two"
python tools/build_copy_trial.py build-two
python tools/paired_copy.py record build-one build-two paired.jsonl
python tools/paired_copy.py review paired.jsonl
```

Each output directory contains one executable and one build record. The
builder checks the compiler pin and locks dependencies. The source digest
covers the workspace and crate manifests, optional crate build script and
crate source tree. The harness digest covers the selected example and shared
Rust modules under `examples/common/`. Earlier logs predate that split.
The lockfile and executable have separate hashes.
Record the source revision separately when comparing different revisions.
Use the same compiler, target, flags, hardware and benchmark source in both
positions. Keep the CPU power settings and other system load steady.

## What a trial measures

The [harness](../crates/socks5/examples/copy_trial.rs) sends 2 GiB in
16 KiB blocks. It stamps each block with its index and checks all bytes,
EOF and both direction counters. Only the forward stream carries data.
The workload size does not require a 2 GiB buffer. An initial 32 MiB pilot
finished in roughly 5 ms on Windows and sometimes recorded zero CPU time
because the OS counter advanced in coarser steps.

| Field | Scope |
|---|---|
| `first_byte_ns` | From the start of the timed futures to the first byte read at the sink. |
| `completion_ns` | Through final verification, both half-closes and copier completion. Excludes process startup and the observer acknowledgement. |
| `cpu_ns_per_mib` | Child user and kernel CPU time divided by verified delivered MiB. Includes process startup and payload checking. |
| `peak_rss_bytes` | Windows peak working set, Linux or macOS child high-water RSS converted to bytes. Includes runtime overhead. |
| Allocation counts | Collected separately with the instrumented example below. The timing executable uses its usual allocator. |

The [observer](../tools/trial_process.py) samples a single Windows child
after the JSON line, before acknowledging it. Linux and macOS use per-child
resource usage on exit, so their counters include teardown. Keep the
platforms separate. The recorder checks the executable digest on both sides
of every launch. Only the small, validated sample and bounded status are
retained. Logs include coarse hardware and compiler identifiers. Review
them locally before sharing.

## Reading a paired result

The first JSONL record fixes the plan, host and build inputs. A recorded
random seed chooses the first ordering. The recorder alternates AB and BA
for two warm-up pairs and 30 measured pairs. Set `--seed` to replay the
order. Every attempt is appended and flushed, including warm-ups and
failed attempts. No failed attempt is replaced. The recorder refuses to
overwrite a log. A truncated file remains available for diagnosis.

Review requires the exact order, all 64 attempts, strict field types,
matching recipes and consistent byte counts. Exit 0 means all attempts
passed. Exit 1 preserves a complete run with failures. Exit 2 indicates
a setup problem or an invalid or partial log. Summary distributions use
complete measured pairs only. Counts and failure categories include
unsuccessful attempts. The median difference is calculated from each
pair's B minus A. Quartiles and p95 use nearest rank. IQR is p75 minus p25.

- `same_binary_control` identifies identical executable digests.
- `same_inputs_control` identifies matching recorded inputs with different executable digests.
- `paired_builds` identifies changed source or dependency inputs.

Timing alone never promotes a change. A host control is useful for checking
experimental noise. It cannot establish end-to-end throughput or superiority
over another project.

## Count allocations separately

Use the same pinned tools and a fresh output directory. For independent
builds, set a different empty Cargo target directory for each build, as in
the PowerShell example above. Keep the original timing controls available.

```sh
python3 tools/build_copy_trial.py --allocations counter-a
python3 tools/build_copy_trial.py --allocations counter-b
python3 tools/copy_allocations.py record counter-a counter-b allocations.jsonl
python3 tools/copy_allocations.py review allocations.jsonl
```

Both examples use the [same copy loop](../crates/socks5/examples/common/mod.rs).
The [allocation example](../crates/socks5/examples/copy_allocations.rs)
installs a counting wrapper around the system allocator. Each fresh process
first checks a known zeroed allocation, a resize and a free. The measured
interval starts after the two duplex streams and three checking buffers are
ready. It ends when the copy, producer and consumer have all returned.
Output, acknowledgement and final teardown are outside this interval.

| Field | Meaning within that interval |
|---|---|
| `allocations` | Rust allocation requests, including zero-initialized allocations |
| `deallocations` | Requests to free a block |
| `reallocations` | Requests to resize an existing block |
| `bytes_allocated` | Requested allocation sizes plus growth from resizes |
| `bytes_deallocated` | Released sizes plus shrinkage from resizes |
| `bytes_reallocated` | Signed net change in size from resizes, already included in the byte totals |

Counts include runtime and verification work that reaches the process-wide
Rust allocator. They cannot isolate the copier, show peak live memory or
establish a leak. A block allocated in the interval may be dropped later.
The recorder retains both warm-up pairs and all 30 measured pairs, including
failures. It rejects mixed measurement modes and excludes timing and CPU
metrics from the allocation report.

The wrapper is a pinned development dependency. It has no dependencies
of its own. Keeping it inside the measurement executable avoids adding an
allocator to deployed programs. The existing timing program continues to
use the same JSON fields. If calibration or delivery fails, retain the raw
result, hold the allocation comparison and rerun the timing program
independently. Do not infer application performance from the counting run.

## 27 December 2026 Windows calibration

Windows x64 build 29648 reported four logical processors. Rust 1.87.0
built the release example with LTO off and 16 code generation units.
Both controls completed all 64 attempts including warm-ups. The first
used two clean builds of identical inputs. Only two bytes differed,
one in the PE header timestamp and one in the debug directory timestamp.
Both timestamps differed by 14 seconds. The second used two further clean
builds with MSVC `/Brepro`. Their SHA-256 digests matched at
`d18b408afbad226ccf692aa2677919e8ad97e8b2b67cc31a298695bd4d9862f8`.
This result covers the application copy example on this host.

| Control | A median / p95, ms | B median / p95, ms | Paired median B minus A, ms | Paired IQR, ms |
|---|---:|---:|---:|---:|
| [Same inputs](measurements/copy-inputs-windows.jsonl) | 331.807 / 442.166 | 336.605 / 384.189 | 3.769 | 12.816 |
| [Identical executable](measurements/copy-binary-windows.jsonl) | 320.530 / 355.528 | 323.771 / 447.163 | 2.572 | 13.888 |

For the identical executable the median first byte arrived at 36.40 and
38.25 microseconds. Both sides recorded 160.22 microseconds of child CPU
per MiB. Median peak working sets were 4,849,664 and 4,847,616 bytes.
The gap between the p95 completion times on the **same binary** illustrates
why these host results cannot be used as the virtual-time regression gate.

Recompute both summaries without building or launching an executable.

```sh
python3 tools/paired_copy.py review docs/measurements/copy-inputs-windows.jsonl
python3 tools/paired_copy.py review docs/measurements/copy-binary-windows.jsonl
```

## Allocation measurements in checkpoint 9

Two clean Windows x64 builds of the instrumented example produced identical
executables. Each of the 64 launches, including warm-ups, verified 2 GiB.
All 30 measured pairs agreed on every counter. Each launch recorded nine
allocation requests, seven free requests and no resize requests during the
measured interval. Requested sizes totaled 65,704 bytes and releases totaled
32,936 bytes. Allocation and deallocation counts span different lifetimes.
The difference is not a retained-memory measurement.

The separate timing build also completed all 64 attempts. In this
same-binary control the A and B completion medians were 318.408 and
316.772 ms. The median of paired differences was −0.274 ms and the paired
IQR was 17.621 ms. These runs establish an allocation baseline and timing
variability for the existing implementation. No buffer replacement was
tested. Keep the existing copy policy.

```sh
python3 tools/copy_allocations.py review docs/measurements/copy-allocations-windows.jsonl
python3 tools/paired_copy.py review docs/measurements/copy-plain-windows.jsonl
```
