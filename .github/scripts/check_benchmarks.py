"""Check offline benchmark coverage and compare virtual times, independent of host speed."""

import argparse
import csv
import itertools
import json
import re
import statistics
import sys
from pathlib import Path


REFERENCE = Path(__file__).resolve().parents[2] / "docs" / "measurements"
# The workload keys come from the four Rust harnesses. Deriving the expected
# matrix from a submitted file would let an entire missing case go unnoticed.
GAPS = (5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 60, 80, 100, 150, 200)
CASES = list(itertools.product((121, 36), (16384, 4096), GAPS))
DEFAULT = (65536, "true")
WINDOWS = [DEFAULT, *((w, "false") for w in (65536, 65508, 131072, 262144))]
CREDIT = [window + case for window in WINDOWS for case in CASES]
# The authenticated 1 MiB run has different overhead from the raw mux sweep.
# These references are the no-reserve and revised columns in proteus-throughput.md.
AUTH = {
    (10, "false"): 733, (50, "false"): 1250, (100, "false"): 2500, (200, "false"): 5000,
    (10, "true"): 734, (50, "true"): 737, (100, "true"): 787, (200, "true"): 937,
}
# (workload, frames, wire bytes, payload bytes) -> ideal virtual milliseconds.
PACER = {
    ("small", 262144, 33554432, 27000832): 35854,
    ("mixed", 32768, 28624512, 27805312): 4438,
    ("mtu", 24576, 35880960, 35266560): 3316,
    ("bulk", 4096, 67108864, 67006464): 511,
    ("fragmented", 32768, 28624512, 27805312): 4438,
}
CARRIER = [(cipher, size, count) for cipher in ("Aes128Gcm", "ChaCha20Poly1305")
           for size, count in ((128, 32768), (1460, 8192), (16384, 1024))]
SESSION = [(128, 16384), (1460, 4096), (16384, 512)]
PROCESSING = [
    *(("pacer", key[0]) for key in PACER),
    *(("carrier", f"{cipher}-{size}") for cipher, size, _ in CARRIER),
    *(("session", f"session-{size}") for size, _ in SESSION),
]
TOLERANCE_MS = 2


def index(path, rows, keys, values, minimum=1):
    """Match canonical input fields exactly and keep integer measurements by key."""
    expected = {tuple(map(str, key)): key for key in keys}
    data = {}
    for line, row in rows:
        key = expected.get(tuple(row[:-values]))
        if key is None:
            raise ValueError(f"{path}:{line} unexpected workload or field count {row!r}")
        if key in data:
            raise ValueError(f"{path}:{line} duplicate workload {key}")
        fields = row[-values:]
        if any(not re.fullmatch(r"0|[1-9][0-9]{0,15}", v) or int(v) < minimum for v in fields):
            raise ValueError(f"{path}:{line} invalid measurement for {key}")
        data[key] = tuple(map(int, fields))
    missing = [key for key in expected.values() if key not in data]
    if missing:
        raise ValueError(f"{path} missing {len(missing)} workloads, first {missing[0]}")
    return data


def table(path, header, keys, values, minimum=1):
    with path.open(encoding="utf-8", newline="") as source:
        rows = csv.reader(source, strict=True)
        if next(rows, None) != header.split(","):
            raise ValueError(f"{path} expected header {header}")
        return index(path, enumerate(rows, 2), keys, values, minimum)


def references(directory):
    raw = table(directory / "credit.csv",
                "window_bytes,receive_reserve,up_record_bytes,read_bytes,up_interval_ms,completion_ms",
                CREDIT, 1, 730)
    comparison = table(directory / "credit-comparison.csv",
                       "return_record_bytes,application_read_bytes,return_interval_ms,previous_ms,current_ms",
                       CASES, 2, 730)
    for case, (previous, _) in comparison.items():
        if previous != raw[DEFAULT + case][0]:
            raise ValueError(f"credit-comparison.csv previous_ms disagrees with credit.csv for {case}")
    pacer = table(directory / "pacer.csv",
                  "pair,workload,slots,modeled_wire_bytes,received_bytes,virtual_ms,baseline_wall_us,optimized_wall_us",
                  [(pair, *key, ideal) for pair in range(1, 61) for key, ideal in PACER.items()], 2)
    pairs = range(1, 31)
    versions = ("previous", "current")
    host = table(directory / "processing-comparison.csv", "component,case,pair,version,wall_us",
                 [(*case, pair, version) for case in PROCESSING for pair in pairs for version in versions], 1)
    medians = {
        f"{component}/{name}": {
            version: statistics.median(host[component, name, pair, version][0] for pair in pairs)
            for version in versions
        } for component, name in PROCESSING
    }
    return comparison, {
        "archived_credit_rows": len(raw), "archived_pacer_pairs": len(pacer),
        "archived_processing_pairs": len(host) // 2, "archived_host_median_us": medians,
    }


def read_log(path, *patterns, tests=None):
    """Accept Cargo stdout captured with --nocapture --test-threads=1."""
    groups = [[] for _ in patterns]
    expected_tests = len(patterns) if tests is None else tests
    passed = False
    with path.open(encoding="utf-8") as source:
        for number, line in enumerate(source, 1):
            line = line.strip()
            if not line:
                continue
            if passed:
                raise ValueError(f"{path}:{number} unexpected output after test result")
            if re.fullmatch(rf"test result: ok\. {expected_tests} passed; 0 failed; .*", line):
                passed = True
                continue
            line = re.sub(r"^test \S+ \.\.\. ", "", line)
            if line == "ok" or re.fullmatch(r"running [0-9]+ tests?", line):
                continue
            for group, pattern in zip(groups, patterns):
                match = re.fullmatch(pattern, line)
                if match:
                    group.append((number, match.groups()))
                    break
            else:
                raise ValueError(f"{path}:{number} unexpected benchmark output {line!r}")
    if not passed:
        raise ValueError(f"{path} missing successful test result")
    return groups


def measurements(directory):
    path = directory / "credit.log"
    raw, auth = read_log(
        path, r"window=(\d+) reserve=(\w+) up=(\d+) read=(\d+) gap=(\d+) ms=(\d+)",
        r"session gap=(\d+) reserve=(\w+) ms=(\d+)",
    )
    credit = index(path, raw, CREDIT, 1, 730)
    authenticated = index(path, auth, AUTH, 1, 730)
    path = directory / "pacer.log"
    rows, = read_log(path, r"(\w+) frames=(\d+) wire=(\d+) delivered=(\d+) virtual_ms=(\d+) wall_us=(\d+)")
    pacer = index(path, rows, PACER, 2)
    path = directory / "carrier.log"
    rows, = read_log(path, r"cipher=(\w+) wire_size=(\d+) records=(\d+) wall_us=(\d+)")
    carrier = index(path, rows, CARRIER, 1)
    path = directory / "session.log"
    rows, = read_log(path, r"cipher=session plaintext_size=(\d+) records=(\d+) wall_us=(\d+)")
    session = index(path, rows, SESSION, 1)
    host = {
        **{f"pacer/{key[0]}": wall for key, (_, wall) in pacer.items()},
        **{f"carrier/{name}-{size}": wall for (name, size, _), (wall,) in carrier.items()},
        **{f"session/session-{size}": wall for (size, _), (wall,) in session.items()},
    }
    return credit, authenticated, pacer, host


def reader_latency(path):
    """Recompute every reported rank from the per-lane data. No host-speed gate."""
    run, samples, recovered, summaries = read_log(
        path, r"mux_run clock=host_monotonic unit=ns trials=(5) warmups=0 watchdog_s=60 blocked=1",
        r"mux_sample lanes=(\d+) trial=(\d+) lane=(\d+) bytes=(\d+) first_ns=(\d+) complete_ns=(\d+)",
        r"mux_recovery lanes=(\d+) trial=(\d+) bytes=(\d+) first_ns=(\d+) complete_ns=(\d+)",
        r"mux_summary lanes=(\d+) metric=(\w+) samples=(\d+) p50=(\d+) p95=(\d+) p99=(\d+) max=(\d+)",
        tests=1,
    )
    if len(run) != 1:
        raise ValueError(f"{path} expected one mixed-reader run")
    levels = (1, 8, 32, 128)
    trials = range(1, 6)
    payload = 3 * 65536 + 17
    raw = index(path, samples, [(n, i, lane, payload + lane)
                                for n in levels for i in trials for lane in range(1, n + 1)], 2)
    recovery = index(path, recovered, [(n, i, payload) for n in levels for i in trials], 2)
    if any(first > last for table in (raw, recovery) for first, last in table.values()):
        raise ValueError(f"{path} completion before first byte")
    fields = ("first_ns", "complete_ns")
    printed = index(path, summaries, [(n, metric, n * len(trials))
                                      for n in levels for metric in fields], 4)
    report = {}
    for n in levels:
        count = n * len(trials)
        record = {
            "samples": count,
            "recovery_complete_ns": [recovery[n, i, payload][1] for i in trials],
        }
        for column, metric in enumerate(fields):
            values = sorted(row[column] for key, row in raw.items() if key[0] == n)
            ranks = {f"p{p}": values[(count * p + 99) // 100 - 1] for p in (50, 95, 99, 100)}
            if tuple(ranks.values()) != printed[n, metric, count]:
                raise ValueError(f"{path} inconsistent {metric} percentiles for {n} readers")
            record[metric] = ranks
        report[str(n)] = record
    return report


def queue_pressure(path):
    """Check the ordinary mux workload and sampled queue accounting on both endpoints."""
    window, rounds = 65536, 4
    workload = ("lanes", "blocked", "rounds", "window", "completed", "bytes")
    measures = (
        "samples", "outstanding_peak", "send_peak", "receive_peak", "payload_peak",
        "send_capacity_peak", "receive_capacity_peak", "capacity_peak", "pending_frames_peak",
        "outstanding_final", "timeouts", "half_closed", "retained_send_bytes",
    )
    fields = workload + measures
    rows, = read_log(path, "mux_pressure " + " ".join(f"{key}=([0-9]+)" for key in fields))
    keys = [(n, 1, rounds, window, n, n * rounds * window * 2) for n in (1, 8, 32, 128)]
    samples = index(path, rows, keys, len(measures), minimum=0)
    report = {}
    for key in keys:
        lanes = key[0]
        row = dict(zip(fields, key + samples[key], strict=True))
        label = f"{path} with {lanes} healthy lanes"
        if row["timeouts"] or row["outstanding_final"]:
            raise ValueError(f"{label} timed out or ended with outstanding bytes")
        if row["half_closed"] != lanes:
            raise ValueError(f"{label} incorrect half-closed lane count")
        if row["retained_send_bytes"]:
            raise ValueError(f"{label} retained send capacity after half-close")
        # Four checkpoints per direction in every round, plus blocked and drained.
        if row["samples"] != 8 * rounds + 2:
            raise ValueError(f"{label} inconsistent queue sample count")
        # A stalled stream stages two windows and each healthy lane stages one.
        outstanding = (lanes + 2) * window
        if row["outstanding_peak"] != outstanding:
            raise ValueError(f"{label} inconsistent outstanding peak")
        send, receive, payload = row["send_peak"], row["receive_peak"], row["payload_peak"]
        if receive != (lanes + 1) * window or not window <= send <= receive or payload != outstanding:
            raise ValueError(f"{label} inconsistent payload peaks")
        # Peaks need not coincide. A peak of sums lies between the largest
        # individual peak and the sum of the peaks.
        tx, rx, capacity = row["send_capacity_peak"], row["receive_capacity_peak"], row["capacity_peak"]
        if tx < send or rx < receive or capacity < payload or not max(tx, rx) <= capacity <= tx + rx:
            raise ValueError(f"{label} inconsistent capacity peaks")
        if row["pending_frames_peak"] > 2 * 1024:  # One outbound queue per endpoint.
            raise ValueError(f"{label} pending frame limit exceeded")
        report[str(lanes)] = row
    return report


def lane_activity(path):
    """Check completed transfer futures separately from the ordinary latency run."""
    fields = ("lanes", "blocked", "polls", "pending_returns", "pending_peak", "wake_calls",
              "completed", "cancelled", "pending_final", "healthy_bytes", "recovered_bytes")
    rows, = read_log(path, "mux_lane_activity " + " ".join(f"{k}=([0-9]+)" for k in fields))
    keys = [(n, 1) for n in (1, 8, 32, 128)]
    samples = index(path, rows, keys, len(fields) - 2, minimum=0)
    report = {}
    for key in keys:
        n = key[0]
        row = dict(zip(fields, key + samples[key], strict=True))
        payload = 3 * 65536 + 17
        if row["healthy_bytes"] != n * payload + n * (n + 1) // 2 or row["recovered_bytes"] != payload:
            raise ValueError(f"{path} invalid payload at {n} lanes")
        if row["completed"] != n or row["cancelled"] or row["pending_final"]:
            raise ValueError(f"{path} incomplete transfer at {n} lanes")
        # A transfer cannot drain three windows synchronously on this single
        # thread. The number of wakes need not match subsequent polls.
        pending = row["pending_returns"]
        if (row["polls"] != pending + n or pending < n or not 1 <= row["pending_peak"] <= n
                or not row["wake_calls"]):
            raise ValueError(f"{path} inconsistent polling counters at {n} lanes")
        report[str(n)] = row
    return report


def wake_pressure(path):
    """Validate one eight-byte write, first retained and then cancelled."""
    fields = ("cancelled", "prefix", "polls", "pending", "ready", "idle_wakes", "live_wakes",
              "late_wakes", "sentinel_bytes", "forward_bytes", "reverse_bytes")
    rows, = read_log(path, "mux_wake " + " ".join(f"{k}=([0-9]+)" for k in fields))
    keys = [(0, 997), (1, 997)]
    samples = index(path, rows, keys, len(fields) - 2, minimum=0)
    report = {}
    for key in keys:
        cancelled = key[0]
        ready = 1 - cancelled
        row = dict(zip(fields, key + samples[key], strict=True))
        if (row["pending"] != 1 or row["ready"] != ready or row["polls"] != 1 + ready
                or row["idle_wakes"] or row["live_wakes"] != ready or row["late_wakes"] > cancelled):
            raise ValueError(f"{path} inconsistent writer wakes")
        if (row["sentinel_bytes"] != 8 * ready or row["forward_bytes"] != 3 * 65536 + 8 * ready
                or row["reverse_bytes"] != 65536):
            raise ValueError(f"{path} unexpected writer payload")
        report["cancelled" if cancelled else "retained"] = row
    return report


def check(directory=REFERENCE, logs=None):
    comparison, report = references(directory)
    report.update(schema_version=1, source="logs" if logs else "archive", regressions=[])
    if logs:
        raw, auth, pacer, host = measurements(logs)
        report.update(raw_rows=len(raw), host_us=host, tolerance_ms=TOLERANCE_MS)
        report["authenticated_ms"] = {}
        for key, reference in AUTH.items():
            gap, reserve = key
            name = f"gap={gap} reserve={reserve}"
            actual = auth[key][0]
            report["authenticated_ms"][name] = actual
            if actual > reference + TOLERANCE_MS:
                report["regressions"].append(f"Authenticated {name} took {actual} ms vs {reference} ms")
        report["pacer"] = {}
        for key, ideal in PACER.items():
            name, frames, wire, delivered = key
            virtual = pacer[key][0]
            if virtual < ideal:
                raise ValueError(f"pacer.log {name} completed before its last slot")
            report["pacer"][name] = {
                "frames": frames, "wire_bytes": wire, "delivered_bytes": delivered, "virtual_ms": virtual,
            }
            if virtual > ideal + TOLERANCE_MS:
                report["regressions"].append(f"Pacer {name} took {virtual} ms vs {ideal} ms")
        comparison = {case: (comparison[case][1], raw[DEFAULT + case][0]) for case in CASES}

    counts = {"faster": 0, "equal": 0, "slower": 0}
    report["credit_ms"] = {}
    for case in CASES:
        reference, actual = comparison[case]
        name = "up={} read={} gap={}".format(*case)
        report["credit_ms"][name] = {"reference": reference, "observed": actual}
        counts["faster" if actual < reference else "slower" if actual > reference else "equal"] += 1
        if actual > reference + (TOLERANCE_MS if logs else 0):
            report["regressions"].append(f"Raw mux {name} took {actual} ms vs {reference} ms")
    report["credit_counts"] = counts
    return report


def summary(report):
    print("## Offline Proteus measurements\n")
    print("Raw mux virtual time, " + ("new run versus revised archive" if report["source"] == "logs"
                                      else "revised versus previous archive"))
    print("({faster} faster, {equal} equal, {slower} slower).".format(**report["credit_counts"]))
    if report["source"] == "logs":
        print(f"\nValidated 300 raw cases, 8 authenticated cases and 5 pacer cases. "
              f"Virtual time tolerance is {TOLERANCE_MS} ms.")
        print("\n| Authenticated interval | Without reserve | With reserve |\n|---|---:|---:|")
        times = report["authenticated_ms"]
        for gap in sorted({gap for gap, _ in AUTH}):
            print(f"| {gap} ms | {times[f'gap={gap} reserve=false']} ms | {times[f'gap={gap} reserve=true']} ms |")
        print("\n| Pacer | Frames | Wire bytes | Delivered bytes | Virtual ms |\n|---|---:|---:|---:|---:|")
        for name, values in report["pacer"].items():
            print("| {} | {frames} | {wire_bytes} | {delivered_bytes} | {virtual_ms} |".format(name, **values))
    print("\nHost times are informational. Compare paired runs on the same host.")
    if "host_us" in report:
        print("\n| Workload | This run (us) |\n|---|---:|")
        for name, wall in sorted(report["host_us"].items()):
            print(f"| {name} | {wall} |")
    if "readers" in report:
        print("\nHost timings with one additional blocked reader. Recovery is timed separately.")
        print("\n| Healthy readers | Samples | First byte p95 (ms) | Completion p95 (ms) | Completion p99 (ms) |")
        print("|---:|---:|---:|---:|---:|")
        for n, item in report["readers"].items():
            print(f"| {n} | {item['samples']} | {item['first_ns']['p95'] / 1e6:.3f} | "
                  f"{item['complete_ns']['p95'] / 1e6:.3f} | {item['complete_ns']['p99'] / 1e6:.3f} |")
    if "pressure" in report:
        print("\nOrdinary mux with one blocked reader. Queue peaks are sampled across both endpoints.")
        print("Retained send capacity covers healthy initiators after half-close and before peer EOF.")
        print("\n| Healthy lanes | Samples | Healthy bytes | Outstanding peak (B) | Payload peak (B) | "
              "Buffer capacity peak (B) | Pending frames peak | Half-closed | Retained send capacity (B) |")
        print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for row in report["pressure"].values():
            print("| {lanes} | {samples} | {bytes} | {outstanding_peak} | {payload_peak} | "
                  "{capacity_peak} | {pending_frames_peak} | {half_closed} | {retained_send_bytes} |".format(**row))
    if "lane_activity" in report:
        print("\nHealthy transfer futures after the start barrier. A pending future may already be awake.")
        print("\n| Healthy lanes | Polls | Pending returns | Peak pending | Wake calls | Completed |")
        print("|---:|---:|---:|---:|---:|---:|")
        for row in report["lane_activity"].values():
            print("| {lanes} | {polls} | {pending_returns} | {pending_peak} | {wake_calls} | "
                  "{completed} |".format(**row))
    if "wake_pressure" in report:
        print("\n| Blocked write | Live wakes | Late wakes | Sentinel bytes |")
        print("|---|---:|---:|---:|")
        for name, row in report["wake_pressure"].items():
            print(f"| {name} | " + "{live_wakes} | {late_wakes} | {sentinel_bytes} |".format(**row))
    if report["regressions"]:
        print("\n### Virtual time regressions\n")
        for failure in report["regressions"]:
            print(f"- {failure}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, default=REFERENCE, help="directory of reference CSV files")
    parser.add_argument("--logs", type=Path, help="directory containing all four Cargo stdout logs")
    parser.add_argument("--reader-log", type=Path, help="also check mixed-reader host timing and recovery")
    parser.add_argument("--pressure-log", type=Path, help="also check ordinary mux queue samples and final drain")
    parser.add_argument("--activity-log", type=Path, help="check instrumented transfer polls and wakes")
    parser.add_argument("--wake-log", type=Path, help="check retained and cancelled write wakes")
    parser.add_argument("--json", type=Path, help="write a machine-readable comparison")
    args = parser.parse_args(argv)
    try:
        report = check(args.reference, args.logs)
        if args.reader_log:
            report["readers"] = reader_latency(args.reader_log)
        if args.pressure_log:
            report["pressure"] = queue_pressure(args.pressure_log)
        if args.activity_log:
            report["lane_activity"] = lane_activity(args.activity_log)
        if args.wake_log:
            report["wake_pressure"] = wake_pressure(args.wake_log)
        if args.json:
            args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, csv.Error) as error:
        print(f"Benchmark input/output error: {error}", file=sys.stderr)
        return 2
    summary(report)
    return int(bool(report["regressions"]))


if __name__ == "__main__":
    raise SystemExit(main())
