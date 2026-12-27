# Mirage engineering roadmap

Baseline 0.2.0-alpha.3 · 27 December 2026

## The product target

Operators need to install a matching client and bridge, check settings privately, diagnose a failed start, measure a slowdown and roll back an upgrade without reading the source.

Keep the v1 wire format and run the desktop client as a separate process. Before changing a subsystem, identify its callers, resource limits, compatibility requirements and regression tests. Measure queue delays and CPU use before changing how work is scheduled. Both implementations must pass the same correctness tests before a replacement can ship.

## What to compare with Xray and REALITY

Compare Mirage with Xray-core. The REALITY repository covers the server and directs client users to Xray-core. These references document features. A performance comparison still requires paired runs.

| Area | Upstream reference | Mirage baseline | What to test |
|---|---|---|---|
| Configuration | [Project X configuration](https://xtls.github.io/en/config/) describes one JSON format for both roles. | Separate client and bridge files, wizard, text checks and a protocol map. | Demonstrate independent validation, a redacted pair comparison, deterministic migration and rollback. Track setup time and corrections. |
| Operations | [Xray API](https://xtls.github.io/en/config/api.html) documents gRPC services. | Client management JSON, bridge admin UI, desktop child process and embedded Rust API. | Publish stable read-only contracts across these surfaces. Preserve older desktop clients. Test every state transition with the process offline. |
| Monitoring | [Xray metrics](https://xtls.github.io/en/config/metrics.html) documents statistics and expvars. | Bridge Prometheus text and client status counters are separate. | Prove that counters reconcile across restart, cancellation and partial transfers. Explain stalls without logging destinations. |
| Resource controls | [Xray local policy](https://xtls.github.io/en/config/policy.html) describes buffer and timeout settings. | Per-stream windows, connection reserve, bounded pacer queue and bridge session limit. | Account for aggregate memory, queue delay and slow-reader isolation across many streams. Quantify worst cases on constrained hosts. |
| Distribution | [Xray-core](https://github.com/XTLS/Xray-core) lists clients and packaging options. | Native desktop, two daemon roles, mobile bindings, packages and cross-builds. | Prove install, upgrade and removal on named platforms, including recovery from the previous version. |
| Protocol maintenance | [REALITY](https://github.com/XTLS/REALITY) separates server and client code. | A shared session library, discovery map and distinct carrier adapters. | Require two-version tests and a support matrix for every stable entry. Show when a build lacks an optional feature. |

Record upstream tags, platform images, hardware, enabled features and commands. Test each shared function at the same application boundary with the same local payload. Leave unmatched features unscored.

Run two warm-ups, then at least 30 paired trials in randomized order. Retain failures and report medians, p95, dispersion and raw samples. Internal baselines and feature counts cannot establish a performance difference between products.

### Success criteria

The baseline column records the starting point. The targets are acceptance criteria for future changes.

| Measure | Baseline | Target and measurement method |
|---|---|---|
| First successful setup | Wizard, file and invite flows. No timed study. | At least 9 of 10 first-time operators complete a local setup within 5 minutes using the shipped guide. Record only task timings and failure categories with consent. |
| Offline validation | Both roles have human-readable checks. | Both roles emit schema 1. All invalid fixture categories fail. No raw input in the report. Every known disagreement in the three compared switches is named. |
| Compatibility | 39 protocol-map entries, 14 discovery bit assignments. | Every stable entry has a fixture, support level and owner. Both daemon directions pass with current and previous supported builds. |
| Throughput | Authenticated 1 MiB virtual transfers take 734, 737, 787 and 937 ms with 10, 50, 100 and 200 ms return intervals. | Keep current workloads within 2 ms of their virtual references. For architecture changes require a repeatable 15% improvement in a named bottleneck and no more than 5% loss in unaffected control workloads. |
| Tail behaviour | Single-stream results. Multi-stream tail latency has no accepted baseline. | First record p50/p95/p99 and peak buffered bytes at 1, 8, 32 and 128 streams. Then require no starvation and no more than 5% p95 regression under the same load. |
| Lifecycle | Desktop tracks local readiness and completed handshakes separately. | At least 1,000 start, cancel and restart cycles in a local fixture. No stale completion starts a daemon. Child, task and handle counts return to baseline. |
| Release integrity | 19 packaged deliverables in the release manifest. | Every package verified against source revision, lockfile and digest. Native smoke evidence required for each claimed platform. |

## Architecture and ownership

Consult `docs/workspace-map.md` for the generated ownership map. It covers 39 packages, 12 binary targets and 162 normal dependency declarations at this baseline. Runtime interfaces cross additional boundaries.

```mermaid
flowchart TD
  GUI["Desktop GUI"] -->|process and local status| CL["Client daemon"]
  MOB["Mobile bindings"] -->|embedded API| LIB["Client library"]
  CL --> LIB
  LIB --> SOCKS["Local SOCKS or TUN"]
  LIB --> POOL["Entry pool and routing"]
  POOL --> SESSION["Authenticated session and optional stream mux"]
  SESSION --> IO["Carrier adapter and bounded I/O"]
  IO --> BR["Bridge session and dispatch"]
  BR --> EXIT["Destination I/O"]
  BR --> MET["Operator metrics"]
  LIB --> STATUS["Client status"]
  STATUS --> GUI
```

The diagram omits carrier-specific ordering. Test the embedded stream API directly and run the GUI with its matching client. Cargo metadata cannot verify these interfaces.

| Primary owner | Code and contracts | Required reviewers by responsibility |
|---|---|---|
| Client experience | `crates/client-gui`, `crates/client`, setup tools | Desktop UI, accessibility and daemon lifecycle |
| Configuration | `crates/common`, both daemon entry points, `tools/compare_preflight.py` | Operator experience, compatibility and redaction |
| Runtime | `crates/mux`, `crates/runtime`, `crates/session`, carrier I/O | Resource accounting, cancellation and interoperability |
| Operations | Client management API, `crates/bridge/src/metrics.rs`, admin UI | Metrics, support workflows and retention |
| Platform | `crates/mobile-ffi`, `crates/tun`, `bindings`, `packaging` | Platform maintainers and release engineering |
| Release | `.github`, `Cargo.lock`, `supply-chain`, build guides | Release engineering, dependency maintainers and documentation |

## Execution order

Start each stage once the tests for its dependencies pass. Estimates cover one contributor’s working time and exclude hardware access, upstream releases and review.

```mermaid
flowchart TD
  A["M0 Inventory and reproducibility"] --> B["M1 Offline setup"]
  A --> C["M2 Measurement controls"]
  A --> R["M6 Release inventory"]
  B --> D["M3 Status and recovery"]
  C --> E["M4 Runtime and resource budgets"]
  D --> E
  B --> F["M5 Upgrade compatibility"]
  F --> G["M7 Native platforms"]
  R --> G
  E --> H["M8 Comparison and promotion"]
  G --> H
  D --> H
```

| Stage | Depends on | Effort | Exit decision |
|---|---|---:|---|
| M0 | Existing checkout | 2–3 days | Inventory matches Cargo and detects deliberate drift. |
| M1 | M0 | 4–7 days | Operators can check and compare private configurations separately, cancel and retry. |
| M2 | M0 | 3–5 days | Offline regression reports distinguish virtual time from host processing. |
| M3 | M1 | 6–10 days | A user can distinguish a stopped process, a ready proxy, a verified session and stale status. |
| M4 | M2, M3 | 12–20 days | A fair multi-stream baseline and a measured choice of execution model. |
| M5 | M1 | 8–13 days | Two-version compatibility and a documented migration path for each supported feature. |
| M6 | M0 | 4–7 days | A release manifest, source inputs and verification steps agree before publication. |
| M7 | M5, M6 | 10–18 days | Platform claims are backed by install, recovery and rollback results. |
| M8 | M3, M4, M7 | 5–10 days | Publish the comparison methodology and promote only the claims supported by results. |

After M0, M1, M2 and M6 can run in parallel. The longest estimated path is M0 → M1 → M5 → M7 → M8. M4 needs the counters from M3.

## Implementation backlog

### M0 · Architecture and reproducibility

- **0.1 Map the workspace.** Generate the crate graph from locked Cargo metadata. Include feature-gated binaries, platform-specific edges and test dependencies. For each edited package, print reverse dependencies and list extra cross-process tests. Reject stale Markdown and accidental GUI linkage to the daemon library.
- **0.2 Separate policies from entry points.** Extract one boundary at a time from the client library and bridge main. Start with configuration reports and read-only status. Keep argument parsing, process exit and OS privileges in the entry points. Existing CLI fixtures must still pass after moving a module.
- **0.3 Review changes by impact.** Record a short decision note when adding a runtime dependency, wire change, global state, or configuration migration. Capture the old behaviour, expected benefit, alternative considered, acceptance test and rollback trigger.

**Exit test** — a contributor can locate the binaries and test consumers of a session change in a clean checkout. A deliberately stale map fails CI. The graph is reproducible without network access.

### M1 · Setup, validation and desktop control

- **1.1 Add a versioned report.** Both daemons run their file validators offline. Emit fixed fields for role, result, signature verification, listener scope and three framing switches. Reject ambiguous subcommands. Keep the human output and existing signed-file restrictions.
- **1.2 Compare reports locally.** Allow independent machines to produce reports. Compare exactly three switches. Reject unknown schemas, repeated fields, invalid types and failed checks. Empty, malformed and oversized input must fail cleanly. Report every disagreement at once.
- **1.3 Protect an active connection.** Separate pending validation from an already running daemon. Allow cancellation without disconnection. Enforce a 12-second deadline. Late results must never replace a newer request. Keep 500 bounded log entries, tolerate invalid text and preserve later events.
- **1.4 Help users recover from errors.** Show a corrective action for each failed validation stage in the GUI. Preserve the last working profile on failed edits. Verify keyboard focus, high contrast, 200% scaling, narrow windows and long translated labels. Explain which checks require a running tunnel.

**Exit test** — a generated pair passes both offline checks. Replacing two flags identifies both differences, and a missing signature cannot silently fall back. Cancellation, retry, timeout and malformed activity tests pass.

### M2 · Repeatable performance checks

- **2.1 Validate the existing evidence.** Verify CSV schemas, units, expected cases and duplicate handling. Keep the acquisition method and baseline revision alongside the tables. Validate 300 raw mux cases, 8 authenticated cases, 5 pacer cases and 14 host-processing workloads in a new run.
- **2.2 Make regressions visible.** Fail the optional benchmark job for a missing case or a virtual-time regression above 2 ms in any of 73 reference cases. Upload machine-readable results and raw logs even when a comparison fails. Keep host timing informational on shared runners.
- **2.3 Track controlled host trials.** Record compiler, target, flags, hardware, OS build, warm-up count and run order. Alternate builds and discard no failed trials. Measure CPU time per delivered MiB, allocations, peak resident memory and first-byte latency. Separate release and debug results.

**Exit test** — the current reference passes. A deliberately removed row, duplicate case or 3 ms modeled regression fails. Payload size, completion, wire size and frame count remain checked by their harnesses.

### M3 · Operational visibility and recovery

- **3.1 Version the local status response.** Add an additive schema field and document required versus optional keys. Support legacy responses without the field. Reject a future incompatible version without confusing it with a disconnected tunnel. Test with old and new desktop parsers.
- **3.2 Define lifecycle states.** Record starting, proxy ready, verified session, stale status, stopping and stopped. Derive these from process and management events. Reset rate deltas on daemon restart. A failed status request must not erase a valid profile or silently claim a successful connection.
- **3.3 Define counter ownership.** Document which component owns accepted, delivered, queued, discarded and retried bytes. Separate wire bytes from user payload. Add low-cardinality counters for cancellation and queue saturation. Keep identities, addresses, config paths and raw error strings out of exported metrics.
- **3.4 Build a support snapshot.** Offer a local preview with versions, feature availability, coarse state, counters and bounded failure categories. Prove that fixtures with known private values produce no copies of those values. Require a deliberate user action to export. No automatic upload.
- **3.5 Run lifecycle tests.** Simulate slow file I/O, a missing daemon, an early child exit, a partial status response, a restart and a failed profile replacement. Time out every test and reap its children. Exercise rapid successive actions and assert exactly one current owner.

**Exit test** — status tests cover every allowed transition, stale and out-of-order samples, reset and recovery. The support snapshot is readable offline. A 1,000-cycle local run reports outstanding task and handle counts at the beginning and end.

### M4 · Proteus runtime decision

Preserve configured schedules, traffic settings and the wire format. Investigate ordinary application throughput through the existing interfaces. A fixed schedule places a ceiling on delivery. CPU improvements cannot eliminate time waiting for the next available slot.

| Experiment | Controlled variable | Observe | Decision |
|---|---|---|---|
| 4.1 Mixed readers | 1, 8, 32 and 128 concurrent streams with one slow reader | Per-stream first byte, p95/p99 wait and completed payloads | Locate fairness problems before changing scheduling code. |
| Buffer pressure | Short reads, temporarily full output, small duplex pipes and blocked consumers | Peak queued bytes, pending tasks and wakeups | Keep the existing reserve and queue caps while verifying aggregate memory. |
| Cancellation | Stop during pending write, flush, EOF and recovery | Duplicate or missing bytes, final state and leaked tasks | Any mismatch blocks promotion. |
| Copy cost | Same payloads with and without a proposed buffer reuse change | Allocations, CPU per MiB and median processing time | Accept measured benefits under the same memory limits. |
| Whole pipeline | In-memory pair followed by a controlled local loopback pair | End-to-end goodput, first byte, CPU, memory and error counts | Report these separately from virtual completion time. |

**Architecture decision.** Start with the existing implementation as reference A. In B, isolate queue ownership, timer and I/O behind the current interface and test each independently. Only prototype C, a single connection-owned execution loop with bounded queues, if profiling identifies cross-task handoff as the dominant cost. Compare identical inputs and cancellation sequences. Retain A until the candidate meets the target, survives a soak run and passes old/new interoperability. Remove the experiment if the gain is within noise. Never run both implementations against the same live connection.

**Exit test** — publish the matrix with raw data, frame and byte conservation, peak memory and a written keep-or-replace decision. The current extra receive reserve is 192 KiB per receiving connection and the pacer queue is 256 KiB. These two caps exclude baseline stream credit, allocator overhead, other buffers and kernel memory. Measure those separately.

### M5 · Compatibility, configuration evolution and cryptographic maintenance

- **5.1 Assign support levels.** Maintain a fixture index keyed by the protocol map. Give every stable entry a positive test, a rejected-input example, a responsible crate and supported platforms. Distinguish library-only and experimental surfaces from complete applications.
- **5.2 Exercise two releases.** Build a pinned previous supported version and the candidate. Run both session directions for both token formats, key rotation, clean EOF and incompatible-version reporting. Run previous CLI fixtures against the new parser and document intentional changes.
- **5.3 Rehearse upgrades.** Add a read-only migration preview for new configuration versions. Reject ambiguous assignments. Preserve the original until its replacement validates and can be restored. Never silently rewrite signed files. Require fresh operator signatures for changed bytes.
- **5.4 Maintain established providers.** Keep the default and experimental feature matrix separate. Preserve the current v1 X25519 and ML-KEM-768 interoperability fixtures. Exercise optional file signing against the existing independent provider tests. Pin updates, publish supported combinations and rehearse key rotation using synthetic material. Require separate review for any wire revision.

**Exit test** — compatibility evidence records both revisions and all result codes. Unsupported combinations fail with a documented operator action. No algorithm or key-policy change is implicit in a routine release.

### M6 · Reproducible distribution

- **6.1 Tie packages to source inputs.** Generate the inventory from the exact release checkout after package validation. Record the commit, declared Rust minimum, lock digest, registry records and package digests. Verify before adding the inventory to the checksum list and the existing attestation step.
- **6.2 Test recovery.** Omit, rename, truncate and alter synthetic assets. Change the recorded revision and a lockfile record. Reject every mismatch and keep prior build outputs intact. Exercise a successful verification from an independent clean directory.
- **6.3 Record build provenance.** Record the effective compiler version, target triples, SDK revisions, feature selections and native dependencies per job. Test clean rebuilds twice on one target. Investigate differences in timestamps and packaging before advertising reproducible binaries.

**Exit test** — all expected packages reconcile to a single source revision and inventory. A file digest authenticates no publisher on its own. Check publisher attestations independently. Keep publication separate from local development.

### M7 · Native clients and platform readiness

- **7.1 Desktop.** Verify installation, first launch, import, upgrade, offline check, cancellation, uninstall and restoration on Windows, macOS and Linux. Confirm matching GUI and client versions. Run standard-user tests separately from driver-dependent tests.
- **7.2 Mobile.** Check Android ABIs, JNI exports, iOS device and simulator slices and headers. Exercise foreground/background transitions, packet callback shutdown and repeated start/stop in a host app. Count surviving tasks and callbacks. Do not label a compile-only target device-tested.
- **7.3 Constrained platforms.** Choose a named ARM board, measure cold start, idle memory and concurrent-stream peaks. Describe the minimum usable configuration with measured limits. Keep cross-build success separate from native support.
- **7.4 Recovery.** Rehearse a failed installer, missing optional driver, unsupported profile and rollback to the previous desktop version with the original profile intact. Record which files and permissions survive each path.

**Exit test** — maintain a matrix with target, OS, build, functional result, upgrade result and test date. An untested platform is visibly marked pending, with no silent promotion.

### M8 · Independent comparison and release decision

- Freeze tool versions and list any differences in the product responsibilities being compared. Use a controlled local test environment and synthetic inputs. Do not collect third-party traffic.
- Publish both favourable and unfavourable results by dimension. A feature without a reproducible test is labelled documented only. Use a separate checklist for usability testing and platform verification.
- Re-run the release candidate from a clean checkout. Record the chosen revision, changes since the prior build, outstanding limitations and rollback method. Use a staged local preview before a release decision.
- A release candidate is held if a previous valid profile is silently reinterpreted, a compatibility case regresses, an old request takes ownership after cancellation, an inventory is inconsistent or an advertised platform lacks its required evidence.

**Exit test** — a second maintainer can reproduce the comparison from the guide and raw evidence. Public results state exactly which metric improved and where. A broad superiority claim requires comparable independent evidence.

## First integration checkpoint

| Work item | State | Evidence or remaining action |
|---|---|---|
| 0.1 Workspace boundaries | Integrated locally | `docs/workspace-map.md` and seven checker tests. The map is checked in the lint job. |
| 1.1 and 1.2 Offline setup | Integrated locally | Both Windows executables checked a generated pair. The comparator listed both deliberate differences and rejected malformed input. Setup help and version checks exited without a prompt or file creation. |
| 1.3 Desktop recovery | Integrated locally | 33 GUI tests passed, including cancellation, retry, child cleanup and long or malformed output. |
| 2.1 and 2.2 Performance controls | Integrated locally | All four harness outputs passed. All 60 default-reserve cases tied the latest baseline. This run used a debug build to verify modeled timing and data ingestion. |
| 6.1 Inventory | Integrated locally | Inventory tests use 19 synthetic packages and the source lockfile. Hosted release evidence remains pending. |
| 3.1, 3.2 and 3.4 Status | Integrated locally | The daemon, desktop and CLI share a schema, a legacy reader and a bounded HTTP decoder. The CLI produced a local aggregate snapshot against legacy and current loopback fixtures and refused an unsupported version. See `docs/status.md`. |
| 3.5 Lifecycle checks | In progress | A deterministic 1,000-cycle state exercise and four short-lived test children cover separate concerns. Measuring OS handles across real daemon restarts remains open. |
| 4.1 Reader isolation | Measured locally | All 845 active transfers and 20 stalled-reader recoveries passed. With 128 active readers and one stalled, p95 time to first byte was 7.667 ms and p95 completion was 38.538 ms. See `docs/measurements/mixed-readers.txt`. Peak queue memory remains unmeasured. |
| 5.4 Signed configuration | In progress | Experimental builds of both daemons accepted signed fixtures and rejected swapped signatures and whitespace edits. Rust and Node verified each other's signatures. No change to the default signing policy. |
| Remaining work | Open | Prioritize 1.4, 3.3 and the larger 4.1 measurement matrix. Continue M5 and M6 in parallel. Review 0.2 and 0.3 whenever extracting a boundary. |

### What the first checkpoint establishes

On Windows x86-64 with Rust 1.87.0 the locked default workspace ran 2,202 tests with zero failures. Five documentation tests and 44 Python tooling tests passed. Two shell fixtures timed out under concurrent compilation and passed on a separate retry and in the next complete tooling run. Strict all-feature Clippy, public API documentation, formatting, Actionlint and the offline protocol-map and session interoperability checks passed. Session tests used current builds and checked both token formats through key rotation. They do not establish cross-release or upstream compatibility.

The first 4.1 run used five trials per concurrency level and no warm-up. Each active stream transferred approximately 192 KiB. The release build used Rust 1.87.0 on Windows x86-64 with 16 codegen units and LTO disabled. These are local mux timings from a shared start after setup. A 997-byte duplex pipe replaces the network. They measure neither deployed speed nor a change from an earlier release.

**Decision.** Keep the current runtime while measuring memory and queue high-water marks. The blocked reader did not stop any sibling in the measured cases. A full rewrite has no measured justification yet. Add an outstanding application byte counter separately from actual queue memory, then compare identical workloads on a reference and candidate. Record the number of completed streams and every timeout. A failed experiment must leave the reference path available.

### What still needs external evidence

The current results do not cover hosted Actions, native installer upgrades, mobile devices, privileged driver behaviour, production traffic or direct benchmarking against Xray-core. None of the acceptance targets in those categories should be counted as passed. The Windows preview is a local, unsigned build. No public release was created.

## Second integration checkpoint

**Priority update.** Make private connectivity straightforward for a first-time operator. Explain where the local listener is reachable, distinguish proxy readiness from a verified session and give a clear recovery action. A successful session is insufficient evidence of system-wide protection.

| Work item | Implemented and measured | Remaining decision |
|---|---|---|
| 1.4 Setup and visual design | New connection view, file-check guidance, separate proxy copy action and a recovery view. Switching to a saved profile preserves unsaved inputs. Headless previews include 420 logical pixels and double scale. | Verify keyboard navigation, native scaling, high contrast and translations on desktop platforms. |
| 3.3 and 3.4 Diagnostics | The CLI and desktop share the same allowlist. A deliberate preview is required before copying. Freshness, profile ownership, the displayed handshake state and exact bytes are checked. The mux exposes cumulative cancellation and control deferral counts. | Keep raw status local. Check native clipboard behaviour. Add an instance-specific check for the local management endpoint and account for dropped payloads independently of delivered bytes. |
| 3.5 Lifecycle | A child exit during a status poll invalidates the sample. The mux now withdraws unsent opens and retires handed-off requests even if an acknowledgement arrives first. A single-slot test cancels 1,000 opens and then reuses the slot. | The mux exercise does not count OS handles for a thousand daemon launches. |
| 2.2 and 4.1 Queues | Six offline harnesses completed. All 60 default-reserve cases matched the archive. At 128 healthy lanes, 64 MiB were verified while one lane was stalled. Releasing the send buffer after half-close removed 8 MiB of retained capacity with the reply direction still open. | Peak sampled active capacity remained 24.125 MiB at this load. Measure process memory and host processing under controlled conditions before changing the runtime. |
| 7.1 Desktop packaging | The Windows CI job now runs GUI tests and checks for 15 synthetic renders. The local preview contains a matching desktop and client. | Hosted Actions, native installer recovery, other platforms and publisher verification still require separate evidence. |

The local default workspace passed 2,220 tests with zero failures. All eight opt-in tests were run separately, covering the six measurement harnesses and desktop rendering. Five documentation tests and 46 Python tests passed. Strict all-feature Clippy, API documentation, formatting, Actionlint, both configuration report checks and session v1 interoperability checks passed on Windows x86-64 with Rust 1.87.0. The desktop command with the management override validated the generated client file and reported the expected settings failure for an incompatible optional preset.

### Runtime decision and rollback

Keep the existing v1 frame format, credit limits and scheduler. The previous driver held a send allocation until stream destruction and had no owner for cancelled open futures. The revised driver drops unusable allocations, keeps terminal controls bounded by the registered stream limit and retries them after a slot opens. A refusal with no registered stream and no available outbound slot ends the carrier. This prevents a peer waiting indefinitely but can interrupt siblings. Exercise this condition when setting deployment limits.

The [raw measurements and counter definitions](proteus-throughput.md#queue-occupancy-and-half-close-retention) separate active peaks from retained allocations. The first checkpoint's source ZIP has SHA-256 `3319292a8842d31d1043b4fc4e7194fd2ab8361faeb134c38181941a2df80066`. The reference harness added read-only queue sampling and omitted the candidate's zero-retention assertion. No scheduling changes were included in the reference.

Roll back to the matched first-checkpoint programs if a valid file loses compatibility, a reply fails after a half-close or a copied report differs from its preview. Stop the preview first and preserve the original private files. Neither build migrates the session wire format. The next work is management endpoint ownership, guided setup with operator tests, native keyboard access and independent upgrade fixtures.

### Reproduce the desktop review

Use an empty output directory. This creates synthetic BMPs from the actual software renderer and does not open a native window or start a live daemon.

```sh
export MIRAGE_PREVIEW_DIR="$(mktemp -d)"
cargo test --locked -p mirage-client-gui render_desktop_previews -- --ignored --nocapture --test-threads=1
```

Compare the first launch, local proxy, verified session, wildcard warning, stale, profile, activity and snapshot views. The fixture also exercises a narrow window and 2× scale. The test rejects an empty frame. Human review is still needed for typography, clarity and layout.

## Third integration checkpoint

**M3.3 application rates.** The daemon now includes a monotonic sample time in local status. The desktop calculates independent upload and download rates from counter differences over the measured interval. A slow bridge list no longer delays the rate poll. The [measurement contract](rate-measurements.md) covers the clock fallback, units, gaps, reset handling and deterministic accuracy tests.

The follow-up work covered local process identity, native clipboard behaviour and discarded payloads. A live application rate cannot establish whether other software uses the proxy.

## Fourth integration checkpoint

27 December 2026 · Windows x86-64 · Desktop engineering preview 4

| Area | Result | Remaining limit |
|---|---|---|
| Desktop ownership | A new random launch ID ties status, bridge replies and the rediscovery route to the supervised client. A mismatched status hides the previous data, expires the support preview and resets the rate baseline. The recovery screen offers Activity, Reconnect and Disconnect. | The public ID distinguishes launches. Any caller with access to the listener can read it. Keep management on loopback. |
| Payload accounting | The copy layer counts bytes it read but could not write before cancellation, write failure or idle expiry. Live upload and download rates keep their existing meanings. | The counters stop at the writer. Loss after a successful write, wire overhead and queued transport bytes need independent accounting. |
| Clipboard | Both desktop actions use the same callbacks in the application and tests. An in-memory recorder checked the reviewed JSON, the proxy URL and rejection of stale and unverified copies. The Windows job also checks clipboard contents after the test process exits. | The native test requires a disposable desktop. Windows denied creation of an isolated window station locally. The hosted run remains pending. |

The [management contract](status.md#desktop-launch-identity) documents the new
header and control path. The [copy accounting examples](rate-measurements.md#bytes-left-in-the-copier)
explain how the live totals and settled discards relate. The standalone
status CLI still reads older clients. A desktop requires a matching daemon.
Neither the session protocol nor saved configurations changed.

### Verification and rollback

Windows x86-64 with Rust 1.87.0 passed 104 release library tests across
the client and common crates, three release integration tests and 45
desktop tests in the test profile. The opt-in renderer produced 17
synthetic screens, including the ownership warning at 420 and 520 logical
pixels. The three-launch loopback test, four copy tests and three desktop
checks each passed ten consecutive runs. The 46 Python tests, workspace
map, offline configuration reports, workspace formatting and strict
all-feature Clippy for the three changed crates passed. These are targeted
checks. The complete workspace and hosted jobs were not rerun for this
checkpoint.

The unsigned preview uses locked default features, release optimisation,
16 code generation units, LTO disabled and no debug symbols. Reproduce
the focused tests with the commands below. Run the separate native
clipboard test only on a disposable Windows runner because it replaces
clipboard contents.

```sh
cargo test --locked --release -p mirage-client -p mirage-common --lib
cargo test --locked --release -p mirage-client --test management_instance --test status_cli
cargo test --locked -p mirage-client-gui
cargo clippy --locked -p mirage-client -p mirage-common -p mirage-client-gui --all-targets --all-features -- -D warnings
```

If a matched pair repeatedly fails the ownership check on a free port,
stop the preview and restore both third-checkpoint executables together.
Keep the original private profile files. Older desktops lack the launch
check, so use a dedicated management port. Next, review the hosted
Windows clipboard result, test keyboard-only recovery and verify an
upgrade using independently built versions. Measure transport queues and
wire bytes separately before drawing conclusions about loss.

## Fifth integration checkpoint

27 December 2026. Windows x64 desktop preview 5, version 0.2.0-alpha.3.
Keep preview 4 intact for rollback. Public release and platform qualification
remain open.

| Area | Result | Boundary |
|---|---|---|
| Desktop recovery | [Keyboard controls](status.md#recover-using-the-keyboard) cover reverse navigation, held keys, file checks, name entry, long profile lists and browser boundaries. A hidden action must be revealed before it can run. | Five keyboard tests dispatch events to a real Slint component with a software backend. Native visual, clipboard and accessibility checks remain open. |
| Lifecycle | Two measured runs of 1,000 cycles each ended with 145 handles, five threads, zero child processes owned by the supervisor, no reader references and no pending checks. | Each cycle runs two gated helper processes. The fixture exercises launch ownership, stale status, cancellation, retry, support invalidation and stop without a live daemon or network. |
| Mux | [Byte accounting](mux-accounting.md) distinguishes staged payload, queued frames, active writes, accepted frame prefixes, delivered reads and discards. Explicit close cancels a blocked writer. | Counters stop at the plaintext carrier boundary. An accepted write does not imply delivery. Keep the existing runtime and queue limits. |
| Compatibility | The [fixture index](protocol-coverage.md) assigns 37 active entries acceptance and rejection references, and records two retired bits. Both daemon maps agree. The previous and candidate session examples pass both orderings for both token formats. | Both snapshots share one alpha version and the same session code. A reference is not a recorded test run. A different supported release still needs a separate run. |
| Configuration | [Migration preview](configuration.md#preview-a-configuration-migration) reports the ignored bridge field after offline validation. Optional signatures reject swapped roles, changed files and mismatched keys across rotation. | Unsigned preview supports Windows and Linux with sealed files. Signed preview currently requires Windows. The preview does not rewrite files. |
| Distribution | Package jobs now log [build inputs](build-provenance.md) and compare [mobile archive contents](mobile-contract.md) with their checked trees. [Platform evidence](platform-evidence.md) records the Windows portable rehearsal. | Local synthetic archives do not establish installer, device, attestation or hosted workflow success. |

### Resource measurements

The first run sampled 141 to 145 handles and four to five threads. Giving
both endpoints ten quiet seconds still produced 141 to 145 handles, with
five threads at both ends. An observer-only control reproduced the four
additional handles without starting a fixture child. The revised test
records six fixed zero-work intervals after one warm-up cycle on Windows.
It retains every reading and compares the ten-second endpoints exactly.
It permits no extra handles or threads at completion.

| Measured cycles | 0 | 10 | 100 | 500 | 1,000 |
|---|---:|---:|---:|---:|---:|
| Process handles, both runs | 145 | 145 | 145 | 143 | 145 |
| Process threads, both runs | 5 | 5 | 5 | 4 | 5 |

The measured workloads took 79,314 and 107,206 ms excluding observer
intervals. Run the long test alone. OS background activity can change
the process counts. Investigate differences alongside the per-cycle
ownership checks and the raw samples.

```sh
cargo test --locked -p mirage-client-gui lifecycle::thousand_child_cycles -- --ignored --exact --nocapture --test-threads=1
cargo test --locked --release -p mirage-mux --lib --tests
cargo test --locked -p mirage-transport-pad --lib
node --test .github/scripts/test_protocol_map.mjs
```

The offline benchmark rerun validated 300 raw mux cases, eight authenticated
cases, five pacer cases and 14 host workloads. No virtual-time threshold
failed. At 128 healthy readers with an additional blocked reader, the pressure
fixture delivered 67,108,864 healthy bytes. Sampled active buffer capacity
peaked at 25,296,896 bytes across both endpoints. Healthy send capacity
retained at half-close was zero. These are sampled buffer costs. They exclude
the rest of the process and OS. Host timing on this shared machine cannot
support a speedup claim.

### Build scope

The local build used rustc 1.87.0 for x86_64-pc-windows-msvc, MSVC
14.52.36725 and SDK 10.0.28000.0. The portable executables used the
default features with release LTO disabled, 16 code generation units and
no debug symbols. Experimental signing used the separate debug profile.
Two clean offline builds of the session test example produced identical
executables with the following PowerShell settings. Use new target
directories on each run.

```powershell
$env:CARGO_INCREMENTAL = "0"
$env:CARGO_PROFILE_DEV_DEBUG = "0"
$env:RUSTFLAGS = "-D warnings -C link-arg=/DEBUG:NONE -C link-arg=/Brepro"
foreach ($target in @("clean-a", "clean-b")) {
    if (Test-Path $target) { throw "Choose unused build directories" }
    cargo build --offline --locked -j 2 --target-dir $target -p mirage-session --example wire_compat
    if ($LASTEXITCODE) { throw "Build failed" }
    Get-FileHash "$target/debug/examples/wire_compat.exe"
}
node .github/scripts/check_session_interop.mjs clean-a/debug/examples/wire_compat.exe clean-b/debug/examples/wire_compat.exe
```

The repeated example digest was
`ca73f5fde05bf7095b17d09f3502021b706bd2f7fe2560ceefcc9ad2bd8f10c6`.
This observation applies to the example on this host. Complete native
release rebuilds, installer tests, controlled comparisons and the
first-time operator study remain outstanding.

## Sixth integration checkpoint

27 December 2026. This source and measurement checkpoint leaves the
preview 5 desktop and daemons unchanged.

The [paired host controls](paired-copy.md) add a fixed, independently
checked 2 GiB workload, build records, fresh child measurements and
replayable ordered samples. Two controls each completed two warm-up
pairs and 30 measured pairs. Windows process CPU was sampled before
acknowledgement. The Linux and macOS collection paths still require
native runs. Allocation counts remain unmeasured.

Two initial builds differed in linker timestamps. Two independent
builds of the same example with reproducible linking then matched byte
for byte. The same-binary p95 completion times were 355.528 and
447.163 ms. This shared host cannot reliably resolve a 5% tail
regression from one set of trials. Keep the virtual-time gate, require
a controlled machine for release comparisons and retain every failure.
No scheduling, framing or release build setting changes here.

## Seventh integration checkpoint

27 December 2026. The [two-version rehearsal](version-compatibility.md)
used a historical 0.1.8-alpha.1 snapshot with Rust 1.86.0 and the current
0.2.0-alpha.3 snapshot with Rust 1.87.0. Both kept their original locked
dependencies. Four role and token combinations passed authentication,
bidirectional payload checks, epoch rollover and delivery of a final
message before clean EOF. The current daemon programs also accepted a
configuration pair generated by the historical key generator. All 16
CLI rows passed. Five repeats produced identical redacted results.

This addresses the same-version limitation of the fifth checkpoint for
the session example. Historical CLI coverage excludes successful
validation in the old daemons, which may access the network. The earlier
source snapshot has no independently verified release endorsement. Full
daemon deployments and mirrored install and rollback on other platforms
remain separate work. This checkpoint changes no production binary.

## Eighth integration checkpoint

27 December 2026. Windows x64 desktop preview 8 remains at 0.2.0-alpha.3.
The GUI was rebuilt with the fifth checkpoint's toolchain and release
settings. The four command-line programs are byte-identical to preview 5.
The [platform guide](platform-evidence.md) describes the checks and the
[local evidence](measurements/desktop-8.json) records their scope.

| Check | Result |
|---|---|
| Profile import and recovery | The new test reproduced acceptance of an unknown field before the fix. The desktop now blocks a rewrite of that list and keeps the draft. The 0.1.8-alpha.1 file profile still loads. All 52 default GUI tests passed. All 18 headless renders matched preview 5. |
| Portable rollback | Two runs per pair produced identical reports for 4 to 5 and 5 to 8. Each rejected a mixed package, restored the previous files, upgraded and rolled back. Content, attributes and access descriptors survived all four checkpoints. |
| Desktop packages | The actual three-file Windows ZIP and MSI payload matched the build. A same-length substitution failed both checks. Linux and macOS archive tests used synthetic files. |
| MSI transaction | The prior removal action ran at 1401, before initialization at 1500. The new database schedules removal at 1501 and contains no shared-folder removal. Component IDs and the upgrade code stayed stable. |

The optional supervisor check completed 1,000 cycles with 2,000 helper
children per run. Under Cargo it failed the strict equality check at 151
to 149 handles, with five threads at both ends. The idle controls had
already risen from 147 to 151 handles before the measured cycles. Running
the same test binary directly failed with 145 to 143 handles and
5 to 5 threads. Both runs ended with zero pending checks, owned
children and reader references. The cause of the handle drift is open.
All samples are retained and the equality requirement is unchanged.

Light reported LGHT0217 and LGHT0216 when the Windows Installer service
was unavailable. Local inspection used WiX 3.14.1 with validation skipped
for this test copy only. The release job still requires validation. No
MSI is distributed with the preview. Native install, rollback, uninstall,
interactive accessibility, clipboard and driver acceptance are still open.
Restore the entire preview 5 folder to roll back. Keep a backup from the
original app before opening newer profile data with any older reader.

## Ninth integration checkpoint

27 December 2026. The [supervisor comparison](supervisor-observation.md)
and [allocation controls](paired-copy.md#allocation-measurements-in-checkpoint-9)
change test tools only. Preview 8 remains the current Windows package.
The new exact pin for `stats_alloc` is a development dependency used by
the allocation example. The lockfile changed. Retain the original lockfile
with any earlier build when reproducing it.

| Question | Evidence and decision |
|---|---|
| Does the idle process drift? | Yes. The single idle control returned to 151 handles after dropping to 149. Both matched idle workers later ended with fewer handles than they started with. |
| Does the supervisor meet the strict resource gate? | No. The matched restart runs changed from 143 to 145 and 145 to 145 handles. Both changed from six to five live threads. The second run retained equal counts of every handle type. All per-cycle cleanup checks passed. Keep the strict gate open. |
| How many allocations occur during the copy workload? | All 64 instrumented launches verified 2 GiB each and reported nine allocations, seven deallocations and no resizes during the observation interval. Two clean instrumented builds had identical hashes. The 64 separate timing launches also verified all payloads. Keep the existing implementation. |

Review the two Windows worker reports independently. Do not adjust either
worker's counts by the other's. The active process results preclude a
claim of fully stable OS resources. The allocation evidence covers an
in-memory workload only. Native installation, interactive and device
checks, full package provenance and independent comparison remain open.

## Tenth integration checkpoint

27 December 2026. The Windows x64 portable preview uses the default
features of version 0.2.0-alpha.3 and Rust 1.87.0. Release builds used
16 codegen units with LTO and incremental compilation off. The GUI was
rebuilt. The client, bridge, key generator and setup programs have the
same bytes as previews 5 and 8.

| Question | Evidence and decision |
|---|---|
| Did every tracked thread finish? | The [joined workload](supervisor-observation.md#count-completed-joins) joined 3,000 log readers and 1,000 validation threads. The restart worker kept 145 handles but went from six to five live threads. The idle worker's counts also changed. The process-wide check failed. |
| How much memory did the in-memory fixture use? | [All 60 trials](proteus-throughput.md#process-memory-under-queue-pressure) conserved DATA and recovered the blocked lane. At 128 healthy streams the median process peak was 58.752 MiB. The sampled queue capacity reached 24.125 MiB. Keep the current runtime and limits. No alternative has a measured advantage. |
| Can the portable preview be restored? | Both [8 to 10 rehearsals](measurements/desktop-10.json) restored the old package after a failed swap and after a completed upgrade. All four reader and writer pairs passed. Local MSI inspection checked shortcut ownership and the cabinet. The MSI and driver are excluded from the portable preview. |

Use the entire preview 8 folder to roll back. Retain a separate copy of
the original profile and configuration. The [platform matrix](platform-evidence.md)
separates synthetic results from native acceptance. Interactive clipboard
tests require a disposable desktop. Windows Installer validation, native
upgrades, other platform runs and independent review remain open. There
is no release approval or public performance claim at this checkpoint.

## Eleventh integration checkpoint

27 December 2026. Preview 10 remains the tested Windows package.
Only the GUI test build records the result of waiting for each child.

| Check | Result |
|---|---|
| [Child exits and joins](supervisor-observation.md#verify-child-exits) | The restart fixture collected matching exit statuses from 1,000 client helpers and 1,000 validation helpers and joined all 4,000 tracked threads. All measured cycles finished within their deadlines. |
| Process-wide stability | Failed. The restart worker gained one thread handle and one event handle. Its live thread count fell from six to five. The idle worker lost a thread handle and an event handle. The counts belong to different processes. The cause is unknown. |
| [Pending work](proteus-throughput.md#wake-calls-and-pending-transfers) | In five repetitions all 845 healthy transfers and 20 recoveries completed. No healthy transfer remained pending. One wake after each cancelled write delivered zero extra bytes. Retain the current scheduler. |

The measurements used Windows build 29648 and Rust 1.87.0. The worker
used the test profile. The mux diagnostics used release optimization,
16 codegen units and LTO off. Keep the per-process failure visible in
any release review. Native installation, clipboard and device evidence,
complete release rebuilds and independent comparison are still pending.

## Twelfth integration checkpoint

27 December 2026. Two clean builds of checkpoint 11 on Windows x64
build 29648 produced a GUI and client that both reported 0.2.0-alpha.3.
Each build used Rust 1.87.0, MSVC 14.52.36725, SDK 10.0.28000.0 and
the default release profile. The builds ran one at a time with one Cargo
job each. They took 819.61 and 915.38 seconds.

The executables differ outside the COFF timestamp fields. The cause of those differences remains open.

| Program | Differing bytes | Outside the COFF timestamp |
|---|---:|---:|
| `mirage-client-gui.exe` | 1,584,615 | 1,584,613 |
| `mirage-client.exe` | 24 | 22 |

Keeping the input bytes fixed, the Windows ZIP writer reproduced the
same archive in all three tests. The controls covered the command-line
programs and each GUI build. Input file times were 365 days apart and
creation order was reversed. The earlier PowerShell command produced
different ZIPs in all three cases.

The [build records](measurements/windows-rebuilds.json) include the
failed and interrupted attempts. The [comparison instructions](build-provenance.md#compare-windows-desktop-builds)
cover the executable and packaging checks. Preview 10 remains the tested
Windows package. The process-wide stability check still fails. Native
installation, device checks, publisher verification and independent
comparison remain pending.

## Thirteenth integration checkpoint

27 December 2026. Windows preview 13 replaces all five programs. Each
passed the [local build path check](build-provenance.md#portable-preview-13).
For rollback, keep the complete preview 10 folder and a separate copy
of the original profile store.

| Check | Result |
|---|---|
| [Desktop recovery](platform-evidence.md#check-profile-recovery) | 59 tests passed. A duplicate name blocks edits without changing the file or draft. Keyboard navigation recovered the complete long profile name at 200% software scale. All 18 rendered screens matched preview 10. |
| [Portable upgrade](measurements/desktop-13.json) | Two runs reproduced the same results. Each restored preview 10 after a failed swap and after a completed upgrade. The synthetic profiles, configurations and permissions survived. |
| [Supervisor counts](supervisor-observation.md#identify-handles-to-exited-threads) | Failed. The earlier worker completed 1,000 restarts, 4,000 joins and 2,000 child waits. The restart process gained one event handle and one handle to a live thread. All samples had zero handles to exited threads. The cause remains open. |
| [Mobile packet flow](mobile-contract.md#packet-callbacks-on-the-build-host) | Four library tests passed on Windows. The two shutdown paths each checked eight replies and four queue refusals. Device and host-app behaviour remain untested. |
| [Local transfers](proteus-throughput.md#time-an-authenticated-transfer-on-one-host) | Each of the 24 trials delivered 1 MiB, with matching byte counts in both directions. Median completion was 741.9 ms in memory and 743.0 ms on local TCP. Retain the existing runtime. |

Native installation, clipboard checks, other platforms, reproducible
executable builds and independent comparison remain open. Keep the
preview private and retain the failed stability reports.

## Fourteenth integration checkpoint

27 December 2026. Use the [same source](building.md) on each platform.
The Windows x64 package updates the setup wizard. The GUI, client,
bridge and key generator retain their preview 13 bytes. Keep the
preview 13 folder and its profile backup for rollback.

| Check | Result |
|---|---|
| [Command Prompt](platform-evidence.md#check-command-prompt-output) | The old wizard printed colour codes with terminal processing off. The update passed twice in each console mode and in five output redirection tests. Two rehearsals recovered from a partial upgrade and restored preview 13. |
| [Preview 13 build comparison](build-provenance.md#repeat-the-five-program-comparison) | 4 of 5 executable pairs matched byte for byte. The repacked ZIP differed from the original. After an allocation failure and a runner disconnect, Cargo finished the build in the same target directory. |
| [Version compatibility](version-compatibility.md#preview-13) | Two runs passed all 16 CLI checks and four local session cases. The release example used the same source archive as preview 13. |
| [Desktop ownership](supervisor-observation.md#separate-thread-and-process-work) | 60 GUI tests passed. The restart worker completed 4,000 joins and 2,000 waits. The separate controls met their own totals. The process-wide comparison failed. |

The five earlier process comparisons remain failed. Native installation,
clipboard access, other platforms, publisher verification and independent
comparison still need external evidence.

## Fifteenth integration checkpoint

27 December 2026. This source update keeps the preview 14 packages.
The only changes to Rust files are setup comments and a test helper
that now keeps each child in its cleanup list until the exit and output
checks finish. The configuration format and runtime settings are unchanged.

- The [Windows console tests](platform-evidence.md#check-command-prompt-output)
  passed twice in both modes, through Command Prompt and on direct launch.
  The setup wizard passed nine unit tests and nine integration tests.
- The [Linux CLI build](measurements/linux-14.json) used the same preview 14
  source as Windows. Rust 1.87.0 and Zig 0.13.0 linked five x86-64 musl
  programs on Windows with default features, 16 code generation units and
  LTO disabled. Two archives made from the same files matched byte for byte.
  The Linux binaries still need a native run.
- The Windows desktop passed 60 enabled tests. Six are opt-in. The
  [four-worker run](supervisor-observation.md#track-threads-across-readings)
  recorded 4,000 thread joins and 2,000 child waits in the restart worker.
  It held 148 handles throughout both endpoint windows. Live threads fell
  from six to five, so the process stability check failed again.

Keep the preview 14 source with its binaries for rollback. Native installation,
clipboard, hardware and independent release checks remain open.

## Sixteenth integration checkpoint

27 December 2026. The [desktop](measurements/desktop-16.json) saves the
full path of a file profile. Opening an older profile leaves the stored
path alone. The keyboard rehearsal saved a file, reopened the profile and
checked that the selected file took precedence over a different file with
the same relative name in another directory.

Activity now owns the log history and both output readers. A late line or
read error from an old client cannot enter the new client's history.
The poller collects completed readers outside the history lock.
The [supervisor measurements](supervisor-observation.md#desktop-reader-ownership)
include the runs before and after the module split.

All 68 enabled GUI tests passed on Windows. Six tests are opt-in. All
18 headless renders matched preview 13. Two portable upgrades from 14
to 16 preserved synthetic files and permissions through rollback. The
MSI checks used a local build without installing it. Native clipboard,
installer, driver and device checks remain open.

The [Linux tests](linux-cli-checks.md) ran the CLI packages from previews
14 and 16 in fresh, diskless Alpine guests. All five help commands and
four version commands passed. Both wizards reached the address prompt and
cancelled at end of input. Each archive produced the same results on two
boots. This covers CLI startup under emulation. The Linux GUI, physical
host, live connections and hardware measurements still need separate runs.

## How to continue from a clean checkout

Use the pinned Rust toolchain, Python 3.11 or later, Node 24 and a shell with the build prerequisites in `docs/building.md`. These commands assume the default Cargo target directory.

```sh
python3 -m unittest discover -s .github/scripts -v
python3 .github/scripts/check_portable_evidence.py
python3 tools/pressure_trials.py review docs/measurements/queue-resources-windows.jsonl
python3 tools/pipeline_trials.py review docs/measurements/pipeline-windows.jsonl
python3 .github/scripts/check_workspace_map.py
python3 .github/scripts/check_workspace_map.py --impact mirage-session
python3 .github/scripts/check_benchmarks.py --reader-log docs/measurements/mixed-readers.txt --pressure-log docs/measurements/queue-pressure.txt --activity-log docs/measurements/lane-activity-windows.txt --wake-log docs/measurements/wake-pressure-windows.txt
cargo fmt --all -- --check
cargo build --locked -p mirage-client -p mirage-bridge -p mirage-client-gui --bins
python3 .github/scripts/check_config_reports.py
node .github/scripts/check_protocol_map.mjs
cargo test --locked -p mirage-mux --test flow_isolation
cargo test --locked -p mirage-client --test status_cli
cargo test --locked -p mirage-client --test management_instance
cargo test --locked --workspace --all-targets --no-fail-fast
cargo test --locked --workspace --doc --no-fail-fast
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
```

Run the optional signing checks last or in a separate target directory so they cannot replace the default build used for packaging.

```sh
cargo build --locked -p mirage-client -p mirage-bridge --features experimental-pq --bins
python3 .github/scripts/check_config_reports.py --signed
node .github/scripts/check_pq_signing.mjs
```

See `docs/proteus-throughput.md` for the opt-in measurements and `docs/release-inventory.md` for verification against a complete set of release packages. After each change, update the checkpoint with its build profile, affected targets, actual measurements and remaining external checks. Keep earlier source snapshots available for rollback.
