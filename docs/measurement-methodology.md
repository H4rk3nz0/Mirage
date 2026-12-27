# Measurement methodology

These examples document recurring measurement errors across Mirage
subsystems. Each defect shipped or produced an incorrect result in this
repository.

---

## 1. A self-consistent test cannot detect that the reasoning is wrong

If the expected value and the implementation share a faulty assumption,
the test can detect a change in behaviour while missing the original
defect. For pinned hashes, recorded fixtures, snapshots and expected-value
constants, check how the reference value was obtained and whether its
source could share the same error.

- **Mirage against Mirage.** Comparing two Mirage flows in traffic-analysis
  experiments hid any defect shared by both arms.
- **Parser guard.** The input never exercised the guard's failure mode,
  so the test passed even with the defect present.
- **The pinned JA3 string.** `FIREFOX_DESKTOP`'s expected fingerprint was
  transcribed from the same understanding that built the template. Both were a
  strict subset of real Firefox — 12 of 17 extensions, one cipher short, three
  groups short — and the test passed. Only a packet capture of the real browser
  could reveal it, and when one was taken the generator was corrected to match
  field for field.

Use an independent source for the expected value, such as a capture, a
reference implementation, another tool or a real peer. If none is
available, document the limits of the check alongside the test.

---

## 2. Knowing the rule does not prevent the reach

A video capture with a seek every 8 s produced 8 long gaps in 75 s, one per
seek. A control caught the defect. The warning in `cover-scheduling.md`
read *"any capture that drives a player needs the equivalent."*

Months later the same author repeated the error in the same file. A browse
capture navigated every ~18 s and produced a worst gap of 12974 ms.

`tools/cover-sources/hls/check_driver_artifact.py` now rejects a trace if
the driver acts periodically or the trace spans less than half the capture
window.

### Prohibit rather than detect

The first version of that guard tried to *detect* contamination: flag any gap
within 20% of the driver's declared interval. **It passed both known-bad
captures.** The driver acted every 18 s but its idle was 12.97 s — interval minus
page-load time — so nothing matched.

**Gap spacing alone cannot identify the cause.** Segmented video can
produce genuine gaps every ~10 s. A timed browse driver can introduce a
similar pattern. The driver must declare periodic actions so the harness
can reject the affected traces.

---

## 3. The instrument is part of the measurement

`browser_capture.py` wrote each trace only when its connection closed.
A 45 s video session produced 47 files across 22 hosts, all from short-lived
background connections. The connection carrying the video stayed open, so
the capture omitted the stream. This defect invalidated the entire
four-class cover table measured with the script.

**Verify playback and capture separately.** The existing guard confirmed
that the page played video. A second check was needed to confirm that the
tap recorded the stream.

---

## 3b. A value computed and not consumed

In four cases, a computed value never reached the code that needed it.

- `finalise_run()` was defined and never called, so a clock guard never ran once
- a ninth guard existed in a chain that could not reach it
- a resolved-config dump was written to disk and never read back
- the capture guard printed corrected burst figures and the table read the
  uncorrected summary line printed above them

The cover table reported 4967 ms for browse even though the guard printed
the corrected value of 95.6 ms two lines below the original figure.

All four cases occurred in Python and shell harnesses, which lack the Rust
compiler's checks for unused code and unread values. The Rust build
(`cargo build --workspace`) reported zero such warnings.

A scan of 15 files in `tools/` and `scripts/` found no unreferenced
module-level Python functions. That check can catch the `finalise_run`
case but misses the other three. In particular, it cannot detect a parser
reading the wrong line. **Verify that the report uses the corrected value.**

---

## 3c. Confirm the precondition held before reading the result

These tests appeared to pass even though a required condition was missing.

| domain | the result | the condition that never held |
|---|---|---|
| harness | a clean capture | a stale process still held the port; nothing was recorded |
| bridge config | a warning disappeared | the field was recognised but not applied |
| cover capture | `VERDICT:OK`, trace files present | the page played; the **tap** never recorded the stream |
| mutation testing | 212 tests green | the mutation **failed to compile**, and the restore had already run |

Before interpreting a result, confirm that the port was free, the
configuration took effect, the tap recorded the stream or the mutation
compiled, as applicable. Each check above took one command.

### Mutation testing inverts the failure direction, so it needs a standing step

In the mutation example, the passing run nearly led to the conclusion
that *"the test cannot detect this defect"*. Acting on that result would
have removed a working assertion. Every mutation test needs a fixture
check.

> **Before trusting a mutation's verdict, confirm the mutated line executed.**

The original fixture's due order `[0,1,0,1,2,0,2]` had no consecutive
records from one carrier. A mutation coalescing such records could never
run. A second fixture reaches that branch. The test uses
`has_adjacent_same_carrier()` in `pacer.rs` to fail if the fixture stops
covering it.

---

## 4. Decompose totals that agree suspiciously well

A bridge and the host it fronts both answered probes in 32.0 ms, and that was
recorded as "the splice pays the same round trip, so it is timing-indistinguishable."

Decomposed:

    cover host : connect 17.84 + post-connect 14.11 = 31.95 ms
    bridge     : connect  0.09 + post-connect 31.89 = 31.98 ms

The bridge's post-connect cost equalled the cover's *entire* cost to within
0.06 ms. The totals matched because the bridge's own connect was free on loopback
while it paid the cover's in full — **two errors of equal size cancelling.**

This is the third clean-looking null in this project that proved to be an
artifact, and the first found by decomposition rather than by a control arm. When
two totals agree better than the mechanism explains, split them into phases and
check that the phases agree too.

---

## 5. A correction can be invalid even when it removes something

Distance looked like an additive per-arm constant, so subtracting each arm's own
connect time should not have been able to *manufacture* a difference. Applied to
real data it flagged 14 of 17 probe classes at AUC = 1.000, every one an artifact.

A splice does not shift cost by a constant; it **relocates** cost from the connect
phase into the response phase. Subtracting per-arm connect removed 17.8 ms the
cover legitimately paid and 0.09 ms from a bridge that pays the same 17.8 ms later.

Related: the intuitive way to remove a distance confound is to substitute a local
stand-in server. That matches distance and **destroys server identity in the same
step** — separable classes went 8 → 13, with `fin` vs `rst` on four of them,
because the stand-in was a different program. At loopback resolution any two
distinct programs separate.

---

## 6. A fixed quantile assumes a unimodal distribution

`GAP_QUANTILE = 0.99` replaced a fixed 0.5 s constant. Every class measured
at the time had a unimodal gap distribution. Segmented video has two modes,
with gaps near zero within bursts and near 10 s between segments. The long
gaps accounted for only 0.08% of the sample. The 99th percentile fell in
the fast mode and reported 1.3 ms for a 10 s stall, a 7507x underestimate.

Check the distribution again when applying a summary statistic to a new
class of traffic.

---

## 7. Pre-register, including the failure mode

Write the numeric criteria for each outcome *before* the run, and include what
result would mean the run itself was invalid.

The distance-matched capture had a pre-registered criterion of
"more separable classes than the baseline means the stand-in is not a
valid substitute". The 13-versus-8 result therefore invalidated the run.
Reporting it as a regression would have misrepresented the evidence.

See `scripts/probe-suite/PREREGISTERED.md` for the format in use.

---

## 8. Warnings fire on absence, not on wrongness

`http_shadow_target` unset produced a warning naming a prober-exploitable
inconsistency. Set to a *plausible but wrong* value it produced a different
prober-exploitable inconsistency and **no warning at all**.

In the fingerprint provenance check, `checked_days` measured the age of a
template without verifying its correctness.

Checking only for missing values can give users false confidence in the
values they supply. Default to a known correct value when one exists and
check for plausible errors in supplied values.
