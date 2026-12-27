# Windows supervisor measurements

The desktop tests exercise process ownership without launching a live
daemon. A cycle starts a gated child and a validation child, cancels the
validation, checks that late results have no authority, retires the client
and waits for readers to release their references. The test also verifies
that the support snapshot was invalidated.

## Keep the original comparison

Use a Windows x64 checkout with the pinned toolchain. Run each test alone.
These tests launch synthetic helper processes. They do not use saved
profiles, the network, the clipboard or a driver.

```powershell
cargo test --locked -p mirage-client-gui lifecycle::thousand_child_cycles -- --ignored --exact --nocapture --test-threads=1
cargo test --locked -p mirage-client-gui lifecycle::idle_supervisor_control -- --ignored --exact --nocapture --test-threads=1
```

Both tests start with one warm-up cycle and six quiet intervals. Each
internal observer records five samples spanning ten seconds. The original
test requires equal handles and threads at its fixed baseline and final
endpoints. In the idle control, sleeps of 530, 4,770, 21,200 and 26,500 ms
replace groups of 10, 90, 400 and 500 restarts. These durations approximate
the two measured workloads in [preview 8](measurements/desktop-8.json).
They do not guarantee identical process ages at the sampling points.

The [idle observations](measurements/supervisor-idle-windows.json) show
151 handles and five threads at baseline. With no measured restarts the
third pause ended at 149 handles and four threads. In the final window the
handle count returned to 151 at the ten-second reading. The final thread
count was five. An additional process observer sampled changes roughly
every 200 ms. Starting and stopping the internal PowerShell observers
affects those readings. Other build work ran on the host. This run shows
variation during idle periods. It does not identify the handles that
changed or reverse either failed preview 8 result.

## Compare two workers on one clock

Use PowerShell 7 and Python 3.11 or later. Choose an unused report path.
Build the test program from trusted sources. The observer starts that
program twice and writes a new report even on a failed comparison.

```powershell
$build = cargo test --locked -p mirage-client-gui --no-run --message-format=json
if ($LASTEXITCODE) { throw 'Test build failed' }
$tests = @($build | ForEach-Object { $_ | ConvertFrom-Json } |
  Where-Object { $_.executable -and $_.target.name -eq 'mirage-client-gui' -and $_.profile.test })
if ($tests.Count -ne 1) { throw 'Expected one GUI test executable' }
./tools/observe_supervisors.ps1 -TestBinary $tests[0].executable -Report supervisors.json
python tools/review_supervisors.py supervisors.json
```

A single external parent observes both processes through their original
process objects. Each worker keeps the same command reader alive across
the measurement. The workers share the test executable, launch options
and warm-up workload. They receive different commands only after the
baseline. The parent starts a monotonic timer after both warm-ups finish.

| Elapsed time in seconds | Operation |
|---|---|
| 0, 1, 3, 6, 10, 20, 30, 45, 60 | Retain settling samples |
| 70, 75, 80 | Record three baseline readings, then send the two commands |
| 90, 105, 120, 135, 150, 165, 180, 195, 210 | Record both processes during the work window. One performs 1,000 cycles, the other performs none. |
| By 230 | Require acknowledgement of the prescribed workloads and successful cleanup assertions |
| 240, 245, 250 | Record three final readings, then end both workers |

The reviewer checks all 24 scheduled samples per worker, including the
actual observation times. Each must fall within one second after its
scheduled time. Each worker must keep exactly the same handle and thread
counts across its six baseline and final readings. One worker's changing
counts cannot compensate for the other's. Intermediate readings during
the workload can include active child pipes and threads. The original
test remains separate and keeps its own acceptance rule.

Exit 0 means both workers passed. Exit 1 reports a completed comparison
with a failed check. Exit 2 means the input is invalid or incomplete.
Keep the original JSON on any failure. The executable digest identifies
the observed build but cannot authenticate a publisher or a report.

## Identify handle categories

On x64 Windows, run a separate comparison with the same test executable
and a new report path. The optional observer requires the Windows Process
Snapshotting API and permission to load a local C# type in PowerShell.

```powershell
./tools/observe_supervisors.ps1 -HandleTypes -TestBinary $tests[0].executable -Report types.json
python tools/review_supervisors.py types.json
```

The [snapshot helper](../tools/SupervisorHandleCounts.cs) receives only
the two worker process objects created by the parent. It groups handles
by process, thread, mutex, event, section, semaphore and other. The last
bucket includes types that the API did not classify. No object names,
individual handles, process IDs, memory contents or stack traces are
written to the report. The implementation uses the Windows x64 SDK
layout for `PSS_HANDLE_ENTRY`.

Schema 2 adds those seven counts to the six endpoint readings for each
worker. Their sum must match the independently sampled total. The two
operations are consecutive, so a change during capture can fail that
check. Each category must also stay constant across the six readings.
The number of handles to thread objects is distinct from the number of
live threads. A type alone does not identify who owns the resource.

## Windows x64 results, 27 December 2026

Both comparisons ran the same Rust test executable on Windows build
29648. Both completed all warm-ups. Each active worker performed 1,000
cycles with 2,000 helper processes. Each idle worker performed zero
measured cycles. All four workers acknowledged cleanup and exited with
code zero. All 24 sampling times per worker fell inside the allowed window.

| Report and worker | Baseline handles | Final handles | Baseline threads | Final threads | Result |
|---|---|---|---|---|---|
| [First](measurements/supervisors-1-windows.json), idle | 143, 143, 143 | 141, 141, 141 | 6, 6, 6 | 4, 4, 4 | Failed |
| First, restart | 143, 143, 143 | 145, 145, 145 | 6, 6, 6 | 5, 5, 5 | Failed |
| [With categories](measurements/supervisors-2-windows.json), idle | 145, 145, 145 | 141, 141, 141 | 6, 6, 6 | 3, 4, 4 | Failed |
| With categories, restart | 145, 145, 145 | 145, 145, 145 | 6, 6, 6 | 5, 5, 5 | Failed |

The restart workloads took 54,589 and 57,696 ms, excluding quiet periods.
In the second run every handle type was stable on the restart worker.
The idle worker lost two event handles and two thread handles. Neither
worker held any process handles at those six endpoints. There was no
category measurement during the first run, so the later snapshot cannot
explain the earlier increase. The strict process-wide check remains open.
The per-cycle assertions cover supervisor ownership of children, validation
jobs and shared reader references. They do not assign each OS thread to a
component or prove a leak is absent.

Replaying the two historical comparisons should return exit 1 for each.
Preserve the reports and the original criteria when investigating a fix.

```sh
python3 tools/review_supervisors.py docs/measurements/supervisors-1-windows.json
python3 tools/review_supervisors.py docs/measurements/supervisors-2-windows.json
```

## Count completed joins

Checkpoint 10 adds a third report format. Use the same test build
selection as above to reproduce the earlier observation.
Run the reviewer even when the observer fails its last assertion.

```powershell
./tools/observe_supervisors.ps1 -VerifyJoins -TestBinary $tests[0].executable -Report joined.json
python tools/review_supervisors.py joined.json
```

The test retains handles for the active child's two log readers, the
validation helper's diagnostic reader and the validation worker. Each
count advances only after a successful thread join. The warm-up counts
are excluded. A stalled reader can drop its shared reference early, and
a panicking reader can release all references during unwinding. Separate
tests exercise both failures. The GUI still detaches its readers so the
event loop never waits for a blocking read. The extra diagnostic pipe is
part of the fixture. These counts cover fixture threads only. They cannot
identify every OS thread or confirm every child exit status.

On 27 December 2026, the [third comparison](measurements/supervisors-3-windows.json)
on Windows x64 build 29648 returned **exit 1**. Both workers finished
and exited with code zero. All scheduled totals were sampled on time.
The timestamp precedes the extra handle classification at the endpoints.

| Worker | Reader joins | Validation joins | Handles at baseline and end | Live threads at baseline and end |
|---|---:|---:|---|---|
| Idle | 0 | 0 | 143, 143, 143 to 141, 141, 141 | 6, 6, 6 to 3, 4, 4 |
| Restart | 3,000 | 1,000 | 145, 145, 145 to 145, 145, 145 | 6, 6, 6 to 5, 5, 5 |

The restart worker took 51,404 ms for 1,000 cycles. All seven handle
categories stayed constant at its six endpoints. The idle worker lost
one thread handle and one event handle. The fixture passed its ownership
assertions (`ownership_ok`). The strict, process-wide result (`ok`)
remains false for both workers. Retain all three comparisons.

```sh
python3 tools/review_supervisors.py docs/measurements/supervisors-3-windows.json
```

## Verify child exits

The fourth format retains the earlier join checks and records how many
helpers returned an exit status to the supervisor. Use a fresh report
name. The review step runs even when the observer rejects the final counts.

```powershell
./tools/observe_supervisors.ps1 -VerifyExits -TestBinary $tests[0].executable -Report exits.json
python tools/review_supervisors.py exits.json
```

The test build records the result of each successful client wait and
validation wait, including a validation exit observed by polling. The
cycle consumes that record once. The process must be the one started
for this purpose and its exit status must indicate failure. These
helpers normally finish successfully if left alone, so an ordinary
exit cannot satisfy the cancellation check. A missing status, a different
helper or a reused result fails the cycle. A cancellation request and an
unsuccessful exit do not identify which OS event terminated a process.
The report contains aggregate counts only. No process ID leaves the
worker.

Each of the 1,000 restart cycles requires one client and one validation
exit. The idle worker must report zero for both categories. Neither
worker includes its warm-up. The cycle checks the deadline after its
last join. At the six endpoints the observer also records
`captured_ms` after classifying handle types. This timestamp must follow
the initial sample, precede the next recorded event and stay within the
same one-second observation window. The original handle and live thread
acceptance criteria still apply independently.

### Observed waits on Windows x64

The [fourth comparison](measurements/supervisors-4-windows.json) on
27 December 2026 used Windows build 29648. The restart worker completed
1,000 cycles in 55,825 ms and joined 3,000 log readers and 1,000
validation workers. It collected 1,000 matching client exits and 1,000
matching validation exits. The idle worker reported zero for each of
these four counts. Both workers exited cleanly. The last classification
in any endpoint window finished within 22 ms of its scheduled time.

| Worker | Handles at baseline and end | Live threads at baseline and end | Change in handle categories |
|---|---|---|---|
| Idle | 143, 143, 143 to 141, 141, 141 | 6, 6, 6 to 3, 4, 4 | One fewer event handle and one fewer thread handle |
| Restart | 143, 143, 143 to 145, 145, 145 | 6, 6, 6 to 5, 5, 5 | One additional event handle and one additional thread handle |

The two workers held zero process handles at all six endpoints. The
restart worker ended with more handles to thread objects despite
having fewer live threads. The measurements do not establish the
owners of those handles. Keep the process-wide check **failed**.
The following command reproduces exit 1 with `ownership_ok` true.

```sh
python3 tools/review_supervisors.py docs/measurements/supervisors-4-windows.json
```

## Identify handles to exited threads

On Windows x64, use a fresh file for the fifth report format.

```powershell
./tools/observe_supervisors.ps1 -ClassifyThreads -TestBinary $tests[0].executable -Report threads.json
python tools/review_supervisors.py threads.json
```

The parent checks each worker's thread list and the thread information
in its handle snapshot. It records four counts per worker at the three
baseline and three final samples. No identifier, name or address is
written to the report.

| Field | Meaning |
|---|---|
| `live` | The handle points to a thread in the worker's list and the snapshot reports it as active. |
| `exited` | The thread belongs to the worker, is absent from its list and has an exit status other than `STILL_ACTIVE`. |
| `other_process` | The handle refers to a thread in a different process. |
| `unknown` | Required information is missing or the two observations disagree. |

A handle count can differ from the number of live threads. Several
handles can refer to one thread, and a thread can run without a handle
in that process. A thread can also exit between observations. An exit
code of 259 is ambiguous when the thread is absent from the list.

The four counts must add up to the thread handle total at each sample.
Any change in a category fails the comparison. An exited or unknown
target fails even if its count stays constant. All earlier checks still
apply, including the separate idle worker and per-cycle join and exit
checks.

### Windows results

On 27 December 2026, five calibration runs used a local test program
with one extra thread. Each run counted one live target while that
thread waited, one exited target after it finished and zero thread
handles after the test closed its handle. The fixture checked the
structure size and field offsets against Windows SDK 10.0.28000.0.

The [fifth comparison](measurements/supervisors-5-windows.json) used the
same worker binary as the fourth on Windows x64 build 29648. A separate
release build was running on the host. The restart worker completed 1,000
cycles in 62,327 ms and joined 3,000 readers and 1,000 validation workers.
It collected the expected statuses for all 2,000 helpers. Both workers
exited successfully. The last snapshot in any sampling window finished
within 27 ms of the scheduled time.

| Worker | Total handles | Live threads | Handles to live worker threads | Event handles |
|---|---|---|---|---|
| Idle | 148 to 144 | 6, 6, 6 to 3, 4, 4 | 5 to 3 | 21 to 19 |
| Restart | 146 to 148 | 6, 6, 6 to 5, 6, 6 | 4 to 5 | 20 to 21 |

At all twelve endpoints, counts for exited, other-process and unknown
targets were zero. These samples cannot identify the particular threads,
associate events with threads or establish what happened between samples.
The process-wide check **failed** for both workers. The reviewer returned
exit 1 with `ownership_ok` true.

```sh
python3 tools/review_supervisors.py docs/measurements/supervisors-5-windows.json
```

## Separate thread and process work

Use the Windows test executable built above. The `-Controls` switch
starts four workers on the same clock. It enables all the checks in
the fifth format. Choose a new file each time.

```powershell
./tools/observe_supervisors.ps1 -Controls -TestBinary $tests[0].executable -Report controls.json
python tools/review_supervisors.py controls.json
```

Each worker runs one full warm-up cycle before the baseline. The
observer then sends a different command to each process.

| Worker | Measured work | Required totals |
|---|---|---|
| Idle | Wait for the stop command | No new joins or child waits |
| Restart | Start the client fixture, cancel its pending check and stop it 1,000 times | 3,000 reader joins, 1,000 validation joins and 2,000 child waits |
| Threads | Start four empty threads per cycle for 1,000 cycles | 4,000 joins and no child waits |
| Helpers | Start two copies of the gated test per cycle for 1,000 cycles | 2,000 child waits and no parent reader joins |

The helper worker closes each child's input and checks its successful
exit and readiness marker. The restart worker instead cancels the
children and expects unsuccessful exits. The thread worker does no pipe
I/O in its new threads. These differences limit what the comparison
can tell us about the cause of a count change.

The reviewer checks every worker independently. It keeps the three
baseline and three final readings even if only one reading differs.
The same deadlines apply to every worker. No result offsets another.

### Windows results on 27 December 2026

The [four-worker report](measurements/supervisors-6-windows.json) covers
Windows x64 build 29648. Every worker met its workload
and exit requirements. The process stability check **failed**.
Each cell shows the three baseline readings followed by the three final
readings. Duration excludes warm-up and the wait for the stop command.

| Worker | Duration (ms) | Handles | Live threads | Handles to live threads | Event handles |
|---|---:|---|---|---|---|
| Idle | 0 | 145, 145, 145 → 141, 141, 141 | 6, 6, 6 → 3, 4, 4 | 5, 5, 5 → 3, 3, 3 | 20, 20, 20 → 18, 18, 18 |
| Restart | 66,454 | 145, 145, 145 → 145, 145, 145 | 6, 6, 6 → 5, 5, 5 | 5, 5, 5 → 5, 5, 5 | 20, 20, 20 → 20, 20, 20 |
| Threads | 1,842 | 145, 145, 145 → 141, 141, 141 | 6, 6, 6 → 3, 4, 4 | 5, 5, 5 → 3, 3, 3 | 20, 20, 20 → 18, 18, 18 |
| Helpers | 25,820 | 145, 145, 145 → 143, 143, 143 | 6, 6, 6 → 5, 6, 6 | 5, 5, 5 → 4, 4, 4 | 20, 20, 20 → 19, 19, 19 |

All 24 endpoint snapshots showed zero handles to exited, unknown or
other-process threads. The latest reading finished 41 ms after its scheduled time.

The restart worker kept all its baseline handle counts. Its live thread
count fell by one. The thread-only worker and the idle worker ended
with the same counts. The helper-only worker lost two handles.
These results show that process counts can change even in a worker
that waits after warm-up. They cannot identify the owner of a particular
thread. A Linux cross-build ran on the Windows host during the test.

Review the saved run without starting the workers.

```sh
python3 tools/review_supervisors.py docs/measurements/supervisors-6-windows.json
```

## Track threads across readings

The seventh format compares each worker's live threads with its first
baseline at 70 seconds. The observer matches the thread ID and creation
time in memory. The report stores only counts. A thread present at the
first reading is either retained or departed. Added threads are live at
the current reading and absent from the first one. These counts cannot
identify which component started a thread.

The optional Windows CI comparison uses this format. Select
`compare_supervisors` on a manual run to include all four workers. The
workflow keeps the raw counts when the comparison fails.

```powershell
./tools/observe_supervisors.ps1 -ThreadOverlap -TestBinary $tests[0].executable -Report overlap.json
python tools/review_supervisors.py overlap.json
```

The [seventh run](measurements/supervisors-7-windows.json) started after
compilation finished on Windows x64 build 29648. All four workers met
their workload and exit requirements. All six readings for each worker
showed zero handles to exited, unknown or other-process threads. The
latest snapshot finished 38 ms after its scheduled time.

Every worker started with six live threads. The table shows the first
handle count and the last of the three final readings.

| Worker | Duration (ms) | Initial handles | Final handles | Retained | Departed | Added | Final live threads |
|---|---:|---:|---:|---:|---:|---:|---:|
| Idle | 0 | 148 | 144 | 3 | 3 | 1 | 4 |
| Restart | 51,416 | 148 | 148 | 4 | 2 | 1 | 5 |
| Threads | 1,641 | 148 | 144 | 3 | 3 | 1 | 4 |
| Helpers | 21,591 | 146 | 146 | 4 | 2 | 2 | 6 |

The stability check **failed**. The restart worker lost two baseline
threads and gained one, leaving five at each final reading. The idle
and thread-only workers each ended with three, four and four live
threads. The helper worker ended with five, six and six. Its last
total matched the baseline even though two threads had changed.
The observer uses the same count thresholds as the sixth run.

## Desktop reader ownership

The two preview 16 runs used the production path for starting and
collecting both client output readers. An earlier fixture retained
their handles itself. The pending validation still has its own test
reader. Each restart requires all three readers and the validation
thread to finish before the next cycle. Both child processes must
return an exit status.

The [first run](measurements/supervisors-16-original.json) used the
reader fix inside the GUI entry point. The [second run](measurements/supervisors-16-clean.json)
used the separate Activity module. The four workers shared the same
schedule within each run. Both runs started after compilation finished.

Each restart worker completed 1,000 cycles, joined 4,000 threads and
waited for 2,000 children. Both sets of controls met their own totals.
No endpoint reading counted a handle to an exited, unknown or
other-process thread. The table retains all three final readings.

| Module split | Worker | Initial handles | Final handles | Initial threads | Final threads |
|---|---|---|---|---|---|
| Before | Idle | 146, 146, 146 | 144, 144, 144 | 6, 6, 6 | 3, 4, 4 |
| Before | Restart | 146, 146, 146 | 148, 148, 148 | 6, 6, 6 | 5, 5, 5 |
| Before | Threads | 146, 146, 146 | 144, 144, 144 | 6, 6, 6 | 3, 4, 4 |
| Before | Helpers | 146, 146, 146 | 146, 146, 146 | 6, 6, 6 | 5, 6, 6 |
| After | Idle | 148, 148, 148 | 144, 144, 144 | 6, 6, 6 | 3, 4, 4 |
| After | Restart | 148, 148, 148 | 148, 148, 148 | 6, 6, 6 | 5, 5, 5 |
| After | Threads | 148, 148, 148 | 144, 144, 144 | 6, 6, 6 | 3, 4, 4 |
| After | Helpers | 148, 148, 148 | 148, 148, 148 | 6, 6, 6 | 6, 6, 6 |

Both runs **failed the process stability check**. The restart worker
gained two handles in the first run. In the second it held 148 handles at
all six readings. In both runs two baseline threads exited and one new
thread was present at the end. The idle worker also lost handles and
threads. These measurements cannot identify the cause of the changes.

Review both runs with the existing checks.

```sh
python3 tools/review_supervisors.py docs/measurements/supervisors-16-original.json
python3 tools/review_supervisors.py docs/measurements/supervisors-16-clean.json
```
