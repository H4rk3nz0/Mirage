"""Record and review in-memory mux queue pressure in fresh child processes.

Only record a trusted local build prepared with build_pressure_trial.py.
Replay reads the JSONL alone. CPU and peak RSS are process measurements.
The child reports sampled queue peaks and logical application payload lengths
separately. Zero healthy lanes still includes recovery of one blocked reader.
"""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sys

import paired_copy as pc
from trial_process import run_trial


PROGRAM = "pressure_trial.exe" if os.name == "nt" else "pressure_trial"
MODE = "queue_pressure"
LEVELS = (0, 1, 8, 32, 128)
WARMUPS, MEASURED, TIMEOUT = 2, 10, 75
WINDOW, ROUNDS = 65536, 4
DELIVERED = ("accepted_bytes", "delivered_bytes", "data_written", "data_read")
EMPTY = ("send_discarded", "receive_discarded", "retained_send_bytes", "outstanding_final")
QUEUE = ("outstanding_peak", "send_peak", "receive_peak", "payload_peak", "send_capacity_peak",
         "receive_capacity_peak", "capacity_peak", "pending_frames_peak")
SAMPLE = {"schema_version", "lanes", "blocked", "rounds", "window", "samples",
          *DELIVERED, *EMPTY, *QUEUE, "app_payload_peak"}


def order():
    # Continue rotating across the warm-up boundary. Each measured level
    # occupies every position in a round exactly twice.
    for index in range(WARMUPS + MEASURED):
        start = index % len(LEVELS)
        for lanes in LEVELS[start:] + LEVELS[:start]:
            yield {"phase": "warmup" if index < WARMUPS else "measure",
                   "round": index + 1 if index < WARMUPS else index - WARMUPS + 1,
                   "lanes": lanes}


def validate_header(header):
    pc.require(set(header) == {"schema_version", "measurement", "host", "build", "levels",
                               "warmup_rounds", "measured_rounds", "timeout_seconds"}
               and header["measurement"] == MODE, "Unexpected pressure plan")
    for key, expected in (("schema_version", 1), ("warmup_rounds", WARMUPS),
                          ("measured_rounds", MEASURED), ("timeout_seconds", TIMEOUT)):
        pc.require(pc.number(header[key], expected, expected), "Invalid workload parameters")
    pc.require(header["levels"] == list(LEVELS) and all(pc.number(n) for n in header["levels"]),
               "Invalid lane schedule")
    build = header["build"]
    pc.require(type(build) is dict and build.get("measurement") == MODE, "Wrong build mode")
    pc.validate_build({key: value for key, value in build.items() if key != "measurement"})
    host = header["host"]
    systems = {"Windows": "windows", "Linux": "linux", "Darwin": "darwin"}
    pc.require(type(host) is dict and set(host) == {"os", "os_build", "machine", "logical_cpus", "cpu_model"}
               and type(host["os"]) is str and host["os"] in systems
               and systems[host["os"]] in build["target"].split("-")
               and pc.label(host["os_build"], r"[a-zA-Z0-9_+.-]{1,128}")
               and pc.label(host["machine"], r"[a-zA-Z0-9_-]{1,48}")
               and (host["cpu_model"] is None or pc.label(host["cpu_model"], pc.CPU_MODEL))
               and pc.number(host["logical_cpus"], 1, 65536), "Invalid host or mismatched target")


def valid_sample(sample, lanes):
    if (type(sample) is not dict or set(sample) != SAMPLE
            or not all(pc.number(n) for n in sample.values())):
        return False
    # Each active lane sends one window in each direction per round. The
    # stalled reader eventually drains two windows even at the control level.
    total = (2 * ROUNDS * lanes + 2) * WINDOW
    peak = (lanes + 2) * WINDOW
    send, receive = sample["send_peak"], sample["receive_peak"]
    tx, rx, capacity = sample["send_capacity_peak"], sample["receive_capacity_peak"], sample["capacity_peak"]
    return (sample["schema_version"] == 1 and sample["lanes"] == lanes
            and sample["blocked"] == 1 and sample["rounds"] == ROUNDS and sample["window"] == WINDOW
            and sample["samples"] == 8 * ROUNDS + 2
            and all(sample[key] == total for key in DELIVERED)
            and all(sample[key] == 0 for key in EMPTY)
            and sample["outstanding_peak"] == sample["payload_peak"] == peak
            and receive == (lanes + 1) * WINDOW and WINDOW <= send <= receive
            # At either capacity peak the blocked lane still occupies a
            # full window on the opposite side. The last sample is empty.
            and tx >= send and rx >= receive and max(tx, rx) + WINDOW <= capacity <= tx + rx
            and sample["pending_frames_peak"] <= 2 * 1024
            and sample["app_payload_peak"] == (2 + max(3 * lanes, 2)) * WINDOW)


def observe(binary, identities, lanes):
    if not all(pc.unchanged(path, digest) for path, digest in identities.items()):
        return pc.failure("identity")
    result = run_trial(binary, TIMEOUT, lanes=lanes)
    if not all(pc.unchanged(path, digest) for path, digest in identities.items()):
        return pc.failure("identity", result["exit_code"])
    if result["status"] == "ok":
        if not valid_sample(result["sample"], lanes):
            return pc.failure("payload", result["exit_code"])
        if not pc.number(result["cpu_ns"]) or not pc.number(result["peak_rss_bytes"], 1):
            return pc.failure("measurement", result["exit_code"])
    return result


def line(record):
    raw = json.dumps(record, sort_keys=True, allow_nan=False, separators=(",", ":")).encode() + b"\n"
    pc.require(len(raw) <= pc.LINE_LIMIT, "Oversized trial record")
    return raw


def record(directory, path):
    manifest, binary = directory / "build.json", directory / PROGRAM
    pc.require(not manifest.is_symlink() and manifest.is_file(), "Expected a regular build record")
    with manifest.open("rb") as stream:
        raw = stream.read(pc.LINE_LIMIT + 1)
    build = pc.parse(raw)
    header = {"schema_version": 1, "measurement": MODE, "build": build, "host": pc.host(),
              "levels": list(LEVELS), "warmup_rounds": WARMUPS, "measured_rounds": MEASURED,
              "timeout_seconds": TIMEOUT}
    validate_header(header)
    identities = {binary: build["binary_sha256"], manifest: hashlib.sha256(raw).hexdigest()}
    pc.require(all(pc.unchanged(p, d) for p, d in identities.items()), "Build missing or changed")
    first = line(header)
    changed = False
    with path.open("xb") as stream:
        stream.write(first)
        stream.flush()
        for slot in order():
            result = pc.failure("identity") if changed else observe(binary, identities, slot["lanes"])
            changed = result["status"] == "identity"
            stream.write(line({**slot, **result}))
            stream.flush()


def validate_row(row, slot):
    pc.require(set(row) == set(slot) | pc.OBSERVATION
               and pc.number(row["round"], 1, MEASURED) and pc.number(row["lanes"])
               and all(row[key] == value for key, value in slot.items()), "Wrong trial order or fields")
    status, code = row["status"], row["exit_code"]
    pc.require(type(status) is str and status in pc.STATUSES
               and (code is None or pc.number(code, -(2 ** 31), 2 ** 32 - 1)), "Invalid trial status")
    if status == "ok":
        pc.require(code == 0 and valid_sample(row["sample"], slot["lanes"])
                   and pc.number(row["cpu_ns"]) and pc.number(row["peak_rss_bytes"], 1),
                   "Bad pressure counters or resource costs")
        return
    pc.require(all(row[k] is None for k in (*pc.COSTS, "sample")), "Failed trial included data")
    if status in ("timeout", "launch"):
        pc.require(code is None, "Unexpected exit code")
    elif status == "exit":
        pc.require(code is not None and code != 0, "Missing failure exit code")
    elif status == "payload":
        pc.require(code == 0, "Bad payload failure")
    elif status in ("measurement", "output"):
        pc.require(code in (None, 0), "Unexpected failure exit code")


def summarize(lanes, rows):
    samples = [row["sample"] for row in rows]
    costs = {k: pc.distribution([row[k] for row in rows]) for k in pc.COSTS}
    costs["cpu_ns_per_mib"] = pc.distribution([
        row["cpu_ns"] * (2 ** 20) / row["sample"]["delivered_bytes"] for row in rows
    ])
    return {
        "lanes": lanes, "successes": len(rows), "zero_cpu_ticks": sum(r["cpu_ns"] == 0 for r in rows),
        "resources": costs,
        "queue": {k: pc.distribution([s[k] for s in samples]) for k in QUEUE},
        "app_payload_peak": pc.distribution([s["app_payload_peak"] for s in samples]),
        # These exact totals are checked independently for every successful run.
        "conservation_per_success": {k: samples[0][k] for k in (*DELIVERED, *EMPTY)} if samples else None,
    }


def read_row(stream):
    raw = stream.readline(pc.LINE_LIMIT + 1)
    pc.require(raw.endswith(b"\n"), "Missing or truncated trial")
    return pc.parse(raw)


def review(path):
    pc.require(path.is_file() and not path.is_symlink(), "Expected a regular trial file")
    failures = Counter()
    measured = {n: [] for n in LEVELS}
    changed = False
    with path.open("rb") as stream:
        header = read_row(stream)
        validate_header(header)
        for slot in order():
            row = read_row(stream)
            validate_row(row, slot)
            if changed:
                pc.require(row["status"] == "identity" and row["exit_code"] is None,
                           "Attempt after identity drift")
            changed = row["status"] == "identity"
            if row["status"] != "ok":
                failures[(row["phase"], row["lanes"], row["status"])] += 1
            elif row["phase"] == "measure":
                measured[row["lanes"]].append(row)
        pc.require(not stream.read(1), "Extra records")
    return {
        "schema_version": 1, "measurement": MODE, "warmups_per_level": WARMUPS,
        "measured_slots_per_level": MEASURED,
        "cpu_scope": "child_before_ack" if header["host"]["os"] == "Windows" else "child_through_exit",
        "failures": [{"phase": phase, "lanes": lanes, "status": status, "count": count}
                     for (phase, lanes, status), count in sorted(failures.items())],
        "levels": [summarize(n, rows) for n, rows in measured.items()],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    run = actions.add_parser("record", help="execute a trusted local build and create a JSONL file")
    run.add_argument("build", type=Path)
    run.add_argument("output", type=Path)
    check = actions.add_parser("review", help="validate and summarize existing JSONL without execution")
    check.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == "record":
            record(args.build, args.output)
        report = review(args.output)
    except FileExistsError:
        print("Refusing to replace existing trial data.", file=sys.stderr)
        return 2
    except (OSError, ValueError, OverflowError, RecursionError):
        print("Invalid or incomplete inputs. Check the build and trial file.", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 1 if report["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
