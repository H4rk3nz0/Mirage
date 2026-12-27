"""Measure local 1 MiB transfers or review a saved JSONL report offline."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sys

import paired_copy as pc
from pressure_trials import line, read_row
from trial_process import run_trial


PROGRAM = "pipeline_trial.exe" if os.name == "nt" else "pipeline_trial"
MODES = ("memory", "loopback")
WARMUPS, MEASURED, TIMEOUT = 2, 10, 45
PAYLOAD = 2 ** 20
BOUNDARY = ("client_read_bytes", "client_written_bytes", "bridge_read_bytes", "bridge_written_bytes")
SAMPLE = {"schema_version", "mode", "payload_bytes", "delivered_bytes", *pc.TIMES,
          "send_discarded", "receive_discarded", *BOUNDARY}


def order():
    for phase, count in (("warmup", WARMUPS), ("measure", MEASURED)):
        for pair in range(1, count + 1):
            for mode in (MODES if pair % 2 else MODES[::-1]):
                yield {"phase": phase, "pair": pair, "mode": mode}


def validate_header(header):
    pc.require(set(header) == {"schema_version", "measurement", "build", "host", "modes",
                               "warmup_pairs", "measured_pairs", "payload_bytes", "timeout_seconds"}
               and header["measurement"] == "pipeline" and header["modes"] == list(MODES),
               "Unexpected pipeline plan")
    for key, expected in (("schema_version", 1), ("warmup_pairs", WARMUPS), ("measured_pairs", MEASURED),
                          ("payload_bytes", PAYLOAD), ("timeout_seconds", TIMEOUT)):
        pc.require(pc.number(header[key], expected, expected), "Invalid workload parameters")
    build = header["build"]
    pc.require(type(build) is dict and build.get("measurement") == "pipeline", "Wrong build mode")
    pc.validate_build({k: v for k, v in build.items() if k != "measurement"})
    host = header["host"]
    systems = {"Windows": "windows", "Linux": "linux"}
    pc.require(type(host) is dict and set(host) == {"os", "os_build", "machine", "logical_cpus", "cpu_model"}
               and type(host["os"]) is str and host["os"] in systems
               and systems[host["os"]] in build["target"].split("-")
               and pc.label(host["os_build"], r"[a-zA-Z0-9_+.-]{1,128}")
               and pc.label(host["machine"], r"[a-zA-Z0-9_-]{1,48}")
               and (host["cpu_model"] is None or pc.label(host["cpu_model"], pc.CPU_MODEL))
               and pc.number(host["logical_cpus"], 1, 65536), "Invalid host or mismatched target")


def valid_sample(sample, mode):
    return (type(sample) is dict and set(sample) == SAMPLE and sample["mode"] == mode
            and all(pc.number(v, 0, 2 ** 64 - 1) for k, v in sample.items() if k != "mode")
            and sample["schema_version"] == 1
            and sample["payload_bytes"] == sample["delivered_bytes"] == PAYLOAD
            and sample["send_discarded"] == sample["receive_discarded"] == 0
            and 0 < sample["first_byte_ns"] <= sample["completion_ns"] <= 30_000_000_000
            and 0 < sample["bridge_read_bytes"] <= sample["client_written_bytes"]
            and PAYLOAD < sample["client_read_bytes"] <= sample["bridge_written_bytes"])


def observe(binary, identities, mode):
    if not all(pc.unchanged(p, digest) for p, digest in identities.items()):
        return pc.failure("identity")
    result = run_trial(binary, TIMEOUT, carrier=mode)
    status, code = result["status"], result["exit_code"]
    if not all(pc.unchanged(p, digest) for p, digest in identities.items()):
        return pc.failure("identity", code)
    if status != "ok":
        return pc.failure(status, code)
    if not valid_sample(result["sample"], mode):
        return pc.failure("payload", code)
    if not pc.number(result["cpu_ns"]) or not pc.number(result["peak_rss_bytes"], 1):
        return pc.failure("measurement", code)
    return result


def record(directory, path):
    manifest, binary = directory / "build.json", directory / PROGRAM
    pc.require(not manifest.is_symlink() and manifest.is_file(), "Expected a regular build record")
    with manifest.open("rb") as stream:
        raw = stream.read(pc.LINE_LIMIT + 1)
    build = pc.parse(raw)
    header = {"schema_version": 1, "measurement": "pipeline", "build": build, "host": pc.host(),
              "modes": list(MODES), "warmup_pairs": WARMUPS, "measured_pairs": MEASURED,
              "payload_bytes": PAYLOAD, "timeout_seconds": TIMEOUT}
    validate_header(header)
    identities = {binary: build["binary_sha256"], manifest: hashlib.sha256(raw).hexdigest()}
    pc.require(all(pc.unchanged(p, d) for p, d in identities.items()), "Build missing or changed")
    first = line(header)
    changed = False
    with path.open("xb") as stream:
        stream.write(first)
        stream.flush()
        for slot in order():
            result = pc.failure("identity") if changed else observe(binary, identities, slot["mode"])
            changed = result["status"] == "identity"
            stream.write(line({**slot, **result}))
            stream.flush()


def validate_row(row, slot):
    if row.get("status") != "ok":
        pc.values(row, slot)
        if row["status"] in ("measurement", "output"):
            pc.require(row["exit_code"] in (None, 0), "Invalid failure exit code")
        return
    pc.require(set(row) == set(slot) | pc.OBSERVATION and pc.number(row["pair"], 1, MEASURED)
               and all(row[k] == v for k, v in slot.items()), "Unexpected trial order or fields")
    pc.require(pc.number(row["exit_code"], 0, 0) and pc.number(row["cpu_ns"])
               and pc.number(row["peak_rss_bytes"], 1) and valid_sample(row["sample"], slot["mode"]),
               "Invalid pipeline observation")


def summarize(mode, rows):
    samples = [row["sample"] for row in rows]
    resources = {k: pc.distribution([r[k] for r in rows]) for k in pc.COSTS}
    resources["cpu_ns_per_mib"] = pc.distribution([
        r["cpu_ns"] * (2 ** 20) / r["sample"]["delivered_bytes"] for r in rows
    ])
    metrics = {k: pc.distribution([s[k] for s in samples]) for k in pc.TIMES}
    # Compute goodput per delivery, before summarizing across processes.
    metrics["delivered_mib_per_s"] = pc.distribution([
        s["delivered_bytes"] * 10 ** 9 / ((2 ** 20) * s["completion_ns"]) for s in samples
    ])
    return {
        "mode": mode, "successes": len(rows), "zero_cpu_ticks": sum(r["cpu_ns"] == 0 for r in rows),
        "resources": resources, "metrics": metrics,
        "boundary_bytes": {k: pc.distribution([s[k] for s in samples]) for k in BOUNDARY},
    }


def review(path):
    pc.require(path.is_file() and not path.is_symlink(), "Expected a regular report")
    failures = Counter()
    measured = {mode: [] for mode in MODES}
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
                failures[(row["phase"], row["mode"], row["status"])] += 1
            elif row["phase"] == "measure":
                measured[row["mode"]].append(row)
        pc.require(not stream.read(1), "Extra trial records")
    completed = [{r["pair"] for r in measured[m]} for m in MODES]
    return {
        "schema_version": 1, "measurement": "pipeline", "payload_bytes": PAYLOAD,
        "warmup_pairs": WARMUPS, "measured_pairs": MEASURED,
        "complete_pairs": len(completed[0] & completed[1]),
        "cpu_scope": "child_before_ack" if header["host"]["os"] == "Windows" else "child_through_exit",
        "failures": [{"phase": phase, "mode": mode, "status": status, "count": count}
                     for (phase, mode, status), count in sorted(failures.items())],
        "modes": [summarize(mode, rows) for mode, rows in measured.items()],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    run = actions.add_parser("record", help="run trusted builds and create a new JSONL file")
    run.add_argument("build", type=Path)
    run.add_argument("output", type=Path)
    check = actions.add_parser("review", help="validate and summarize JSONL without child execution")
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
