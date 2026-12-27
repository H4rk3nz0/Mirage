"""Validate one offline observe_supervisors.ps1 report. No programs are launched.

Exit 0 requires every role to pass independently. Exit 1 retains all results
from a complete but failed comparison. Exit 2 means incomplete or invalid input.
The recorded digest identifies the worker, without authenticating the report.
Schema 3 reports worker joins separately from process-wide observations.
Schema 4 additionally checks both helper reap counts and snapshot end times.
Schema 5 classifies thread handles at the six baseline and final readings.
Schema 6 adds separate thread and helper controls on the same clock.
Schema 7 counts threads present at both the first baseline and a later reading.
"""

import json
from pathlib import Path
import re
import sys


MAX_BYTES = 128 * 1024
WORK_DEADLINE_MS = 230_000
CYCLES = {"idle": 0, "restart": 1000, "threads": 1000, "helpers": 1000}
JOINS_PER_CYCLE = {"reader_joins": 3, "validation_joins": 1}
JOINS_AND_REAPS = {**JOINS_PER_CYCLE, "client_reaps": 1, "validation_reaps": 1}
CONTROL_COUNTS = {
    "threads": {"thread_joins": 4, "helper_waits": 0},
    "helpers": {"thread_joins": 0, "helper_waits": 2},
}
HANDLE_TYPES = ("other", "process", "thread", "mutex", "event", "section", "semaphore")
THREAD_HANDLES = ("live", "exited", "other_process", "unknown")
SCHEDULE = (
    ("settling", (0, 1, 3, 6, 10, 20, 30, 45, 60)),
    ("baseline", (70, 75, 80)),
    ("work", (90, 105, 120, 135, 150, 165, 180, 195, 210)),
    ("final", (240, 245, 250)),
)


def require(condition):
    if not condition:
        raise ValueError("Invalid supervisor record")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def fields(record, *names):
    require(isinstance(record, dict) and set(record) == set(names))


def integer(value, minimum=0, maximum=2**63 - 1):
    require(type(value) is int and minimum <= value <= maximum)
    return value


def compare_counter(name, baseline, final, failures):
    # Delta is descriptive only. A transient endpoint change with a net
    # delta of zero still fails. The idle worker never adjusts this result.
    if any(value != baseline[0] for value in baseline[1:]):
        failures.append(f"{name}_unstable_baseline")
    if any(value != final[0] for value in final[1:]):
        failures.append(f"{name}_unstable_final")
    if baseline[0] != final[0]:
        failures.append(f"{name}_changed")
    return {"baseline": baseline, "final": final, "delta": final[-1] - baseline[0]}


def thread_overlap(baseline, final):
    first = previous = baseline[0]["threads"]
    for row in baseline + final:
        counts = row["thread_overlap"]
        fields(counts, "retained", "departed", "added")
        retained = integer(counts["retained"], 0, previous)
        require(retained + integer(counts["departed"]) == first)
        require(retained + integer(counts["added"]) == row["threads"])
        # A thread from the first reading cannot return once it has exited.
        if row is baseline[0]:
            require(retained == first)
        previous = retained
    return {
        "baseline": [row["thread_overlap"] for row in baseline],
        "final": [row["thread_overlap"] for row in final],
    }


def summarize(role, samples, outcome, failures, version=1):
    owned = JOINS_PER_CYCLE if version == 3 else {}
    if version >= 4:
        owned = CONTROL_COUNTS.get(role, JOINS_AND_REAPS)
    fields(outcome, "sent_ms", "cycles", "duration_ms", "exit_code", *owned)
    sent = integer(outcome["sent_ms"])
    cycles = integer(outcome["cycles"], 0, 2**31 - 1)
    duration = integer(outcome["duration_ms"])
    code = integer(outcome["exit_code"], -(2**31), 2**31 - 1)
    worker_failures = []
    if cycles != CYCLES[role]:
        worker_failures.append("wrong_workload")
    if sent + duration > WORK_DEADLINE_MS or (CYCLES[role] and duration == 0):
        worker_failures.append("invalid_duration")
    if code != 0:
        worker_failures.append("unclean_exit")

    result = {"cycles": cycles, "duration_ms": duration, "exit_code": code}
    if owned:
        # Exclude warm-up. Reaps count successful waits on stopped helpers.
        # Do not pool roles or reduce expectations for a short workload.
        for name, per_cycle in owned.items():
            result[name] = integer(outcome[name])
            if result[name] != per_cycle * CYCLES[role]:
                worker_failures.append(f"wrong_{name}")
        result["ownership_ok"] = not worker_failures
    failures.extend(worker_failures)
    baseline = [row[role] for row in samples if row["phase"] == "baseline"]
    final = [row[role] for row in samples if row["phase"] == "final"]
    if version >= 7:
        result["thread_overlap"] = thread_overlap(baseline, final)
    for counter in ("handles", "threads"):
        result[counter] = compare_counter(
            counter, [r[counter] for r in baseline], [r[counter] for r in final], failures
        )
    for since, group, kinds in ((2, "by_type", HANDLE_TYPES), (5, "thread_handles", THREAD_HANDLES)):
        if version < since:
            continue
        result[group] = {
            kind: compare_counter(
                f"{group}_{kind}", [r[group][kind] for r in baseline],
                [r[group][kind] for r in final], failures,
            )
            for kind in kinds
        }
    return {**result, "ok": not failures, "failures": failures}


def review(path):
    require(not path.is_symlink() and path.is_file())
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(0 < len(raw) <= MAX_BYTES)
    record = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    fields(record, "schema_version", "test_sha256", "windows_build", "warmup_cycles_each",
           "samples", "outcomes", "stage")
    version = integer(record["schema_version"], 1, 7)
    integer(record["warmup_cycles_each"], 1, 1)
    integer(record["windows_build"], 1, 2**31 - 1)
    digest = record["test_sha256"]
    require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest))
    samples, outcomes = record["samples"], record["outcomes"]
    require(isinstance(samples, list) and isinstance(outcomes, dict))
    stage = record["stage"]
    if stage != "completed":
        # The observer writes partial records on exceptions. It cannot attest
        # that all workers exited and the binary matched at this point.
        require(stage in ("start", "warmup", "baseline", "work", "final", "exit"))
        return {"schema_version": version, "ok": False, "error": "incomplete_run", "stage": stage}

    workers = tuple(CYCLES) if version >= 6 else ("idle", "restart")
    fields(outcomes, *workers)
    require(len(samples) == sum(len(seconds) for _, seconds in SCHEDULE))
    errors = {role: [] for role in workers}
    rows = iter(samples)
    last = 0
    for phase, seconds in SCHEDULE:
        typed = version >= 2 and phase in ("baseline", "final")
        reading_fields = ("handles", "threads", "elapsed_ms")
        if typed:
            reading_fields += ("by_type",)
            if version >= 4:
                reading_fields += ("captured_ms",)
            if version >= 5:
                reading_fields += ("thread_handles",)
            if version >= 7:
                reading_fields += ("thread_overlap",)
        # One monotonic clock covers every worker, including the sends
        # between the last baseline reading and the first work reading.
        if phase == "work":
            for role in workers:
                require(isinstance(outcomes[role], dict) and "sent_ms" in outcomes[role])
                sent = integer(outcomes[role]["sent_ms"])
                if sent < last or sent > seconds[0] * 1000:
                    errors[role].append("send_order")
                last = sent
        for second in seconds:
            sample = next(rows)
            fields(sample, "scheduled_s", "phase", *workers)
            require(sample["phase"] == phase and integer(sample["scheduled_s"]) == second)
            for role in workers:
                reading = sample[role]
                fields(reading, *reading_fields)
                integer(reading["handles"], 1, 2**31 - 1)
                integer(reading["threads"], 1, 2**31 - 1)
                if typed:
                    counts = reading["by_type"]
                    fields(counts, *HANDLE_TYPES)
                    if sum(integer(n, 0, 2**31 - 1) for n in counts.values()) != reading["handles"]:
                        errors[role].append(f"by_type_total_mismatch_{second}s")
                    if version >= 5:
                        # Several handles can refer to one live thread.
                        handles = reading["thread_handles"]
                        fields(handles, *THREAD_HANDLES)
                        if sum(integer(n, 0, 2**31 - 1) for n in handles.values()) != counts["thread"]:
                            errors[role].append(f"thread_handles_total_mismatch_{second}s")
                        for kind in ("exited", "unknown"):
                            if handles[kind]:
                                errors[role].append(f"thread_handles_{kind}_{second}s")
                elapsed = integer(reading["elapsed_ms"])
                if not 0 <= elapsed - second * 1000 <= 1000:
                    errors[role].append(f"off_schedule_{second}s")
                if elapsed < last:
                    errors[role].append(f"time_order_{second}s")
                last = elapsed
                if typed and version >= 4:
                    # Classification is part of the same fixed sampling
                    # window. Its end precedes the next reading or command.
                    captured = integer(reading["captured_ms"])
                    if captured < elapsed:
                        errors[role].append(f"capture_order_{second}s")
                    if captured > second * 1000 + 1000:
                        errors[role].append(f"late_capture_{second}s")
                    last = captured

    roles = {role: summarize(role, samples, outcomes[role], errors[role], version) for role in workers}
    summary = {
        "schema_version": version, "ok": all(arm["ok"] for arm in roles.values()),
        "test_sha256": digest, "windows_build": record["windows_build"],
        "warmup_cycles_each": 1, "reference": "idle", "roles": roles,
    }
    if version >= 3:
        summary["ownership_ok"] = all(arm["ownership_ok"] for arm in roles.values())
    return summary


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        require(len(args) == 1)
        summary = review(Path(args[0]))
    except (ValueError, OSError, OverflowError, RecursionError):
        # Never emit a path, an unknown field or an exception containing data.
        summary = {"schema_version": 1, "ok": False, "error": "invalid_report"}
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")))
    if "error" in summary:
        return 2
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
