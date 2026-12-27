"""Record or review offline pairs of trusted allocation-instrumented copy builds.

Prepare A and B with build_copy_trial.py --allocations. Recording creates a
new JSONL file with two warm-up pairs and 30 measured pairs, alternating AB
and BA. Review requires only that file. The shared child observer handles
deadlines and acknowledgement with CPU and memory sampling disabled.
Build hashes identify local files but cannot authenticate their origin.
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


MODE = {"measurement": "allocations", "allocator": "stats_alloc-0.1.10"}
METRICS = ("allocations", "deallocations", "reallocations",
           "bytes_allocated", "bytes_deallocated", "bytes_reallocated")
SAMPLE = {"schema_version", "measurement", "payload_bytes", "delivered_bytes", *METRICS}
PROGRAM = "copy_allocations.exe" if os.name == "nt" else "copy_allocations"


def base_fields(record):
    pc.require(type(record) is dict and all(record.get(k) == v for k, v in MODE.items()),
               "Expected an allocation record and matching allocator")
    return {k: v for k, v in record.items() if k not in MODE}


def validate_plan(header):
    # Validate the allocation fields before checking the shared trial schema.
    shared = base_fields(header)
    builds = shared.get("builds")
    pc.require(type(builds) is dict and set(builds) == {"A", "B"}, "Expected two builds")
    shared["builds"] = {side: base_fields(build) for side, build in builds.items()}
    pc.validate_plan(shared)
    pc.require(shared["seed"] == 0, "Allocation runs must begin with AB")


def valid_sample(sample):
    return (type(sample) is dict and set(sample) == SAMPLE
            and sample["measurement"] == MODE["measurement"]
            and pc.number(sample["schema_version"], 1, 1)
            and pc.number(sample["payload_bytes"], pc.PAYLOAD, pc.PAYLOAD)
            and pc.number(sample["delivered_bytes"], pc.PAYLOAD, pc.PAYLOAD)
            and all(pc.number(sample[key], -(2 ** 63) if key == "bytes_reallocated" else 0)
                    for key in METRICS)
            and (sample["reallocations"] > 0 or sample["bytes_reallocated"] == 0)
            and -sample["bytes_deallocated"] <= sample["bytes_reallocated"] <= sample["bytes_allocated"])


def observation(status, code=None, sample=None):
    return {"status": status, "exit_code": code, "sample": sample}


def observe(program, expected):
    if not all(pc.unchanged(path, digest) for path, digest in expected.items()):
        return observation("identity")
    result = run_trial(program, pc.TIMEOUT, host_costs=False)
    status, code = result["status"], result["exit_code"]
    if not all(pc.unchanged(path, digest) for path, digest in expected.items()):
        return observation("identity", code)
    if status != "ok":
        return observation(status, code)
    if not valid_sample(result["sample"]):
        return observation("payload", code)
    return observation("ok", code, result["sample"])


def line(record):
    data = json.dumps(record, sort_keys=True, allow_nan=False, separators=(",", ":")).encode() + b"\n"
    pc.require(len(data) <= pc.LINE_LIMIT, "Oversized trial record")
    return data


def record(left, right, path):
    builds, programs, identities = {}, {}, {}
    for side, folder in (("A", left), ("B", right)):
        manifest = folder / "build.json"
        pc.require(not manifest.is_symlink() and manifest.is_file(), "Expected a regular build record")
        with manifest.open("rb") as stream:
            raw = stream.read(pc.LINE_LIMIT + 1)
        builds[side] = pc.parse(raw)
        programs[side] = folder / PROGRAM
        identities[side] = {manifest: hashlib.sha256(raw).hexdigest()}
    header = {**pc.plan(builds["A"], builds["B"], 0), **MODE}
    validate_plan(header)
    for side in "AB":
        identities[side][programs[side]] = builds[side]["binary_sha256"]
        pc.require(all(pc.unchanged(p, d) for p, d in identities[side].items()),
                   "Build missing or changed")
    first = line(header)
    changed = set()
    with path.open("xb") as stream:
        stream.write(first)
        stream.flush()
        for slot in pc.order(0):
            side = slot["side"]
            if side in changed:
                result = observation("identity")
            else:
                result = observe(programs[side], identities[side])
                if result["status"] == "identity":
                    changed.add(side)
            stream.write(line({**slot, **result}))
            stream.flush()


def values(row, slot):
    pc.require(set(row) == {*slot, "status", "exit_code", "sample"}
               and pc.number(row["pair"], 1, pc.PAIRS)
               and all(row[k] == v for k, v in slot.items()), "Unexpected trial order or fields")
    status, code, sample = row["status"], row["exit_code"], row["sample"]
    pc.require(type(status) is str and status in pc.STATUSES
               and (code is None or pc.number(code, -(2 ** 31), 2 ** 32 - 1)), "Invalid trial status")
    if status == "ok":
        pc.require(code == 0 and valid_sample(sample), "Invalid allocation sample")
        return sample
    pc.require(sample is None, "Failure included measurements")
    if status in ("launch", "timeout"):
        pc.require(code is None, "Incomplete trial included an exit code")
    elif status == "exit":
        pc.require(code is not None and code != 0, "Missing failure exit code")
    elif status == "payload":
        pc.require(code == 0, "Bad payload failure")
    elif status in ("output", "measurement"):
        pc.require(code in (None, 0), "Unexpected error exit code")
    return None


def read_row(stream):
    raw = stream.readline(pc.LINE_LIMIT + 1)
    pc.require(raw.endswith(b"\n"), "Missing or truncated trial record")
    return pc.parse(raw)


def review(path):
    pc.require(not path.is_symlink() and path.is_file(), "Expected a regular trial file")
    pairs = [{} for _ in range(pc.PAIRS)]
    failures = Counter()
    changed = set()
    with path.open("rb") as stream:
        header = read_row(stream)
        validate_plan(header)
        for slot in pc.order(0):
            row = read_row(stream)
            sample = values(row, slot)
            side = slot["side"]
            if side in changed:
                pc.require(row["status"] == "identity" and row["exit_code"] is None,
                           "Attempt following identity drift")
            if row["status"] == "identity":
                changed.add(side)
            if sample is None:
                failures[(slot["phase"], side, row["status"])] += 1
            elif slot["phase"] == "measure":
                pairs[slot["pair"] - 1][side] = sample
        pc.require(not stream.read(1), "Extra trial records")

    paired = [pair for pair in pairs if len(pair) == 2]
    return {
        "schema_version": 1, **MODE, "kind": pc.comparison_kind(header["builds"]), "payload_bytes": pc.PAYLOAD,
        "warmups_per_side": pc.WARMUPS, "attempts_per_side": pc.PAIRS,
        "complete_pairs": len(paired), "successes": {s: sum(s in p for p in pairs) for s in "AB"},
        "failures": [{"phase": phase, "side": side, "status": status, "count": count}
                     for (phase, side, status), count in sorted(failures.items())],
        "metrics": pc.paired_distributions(paired, METRICS),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    run = actions.add_parser("record", help="execute trusted instrumented builds")
    run.add_argument("a", type=Path)
    run.add_argument("b", type=Path)
    run.add_argument("output", type=Path)
    check = actions.add_parser("review", help="validate and summarize an allocation JSONL file")
    check.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == "record":
            record(args.a, args.b, args.output)
        report = review(args.output)
    except FileExistsError:
        print("Refusing to replace existing trial data.", file=sys.stderr)
        return 2
    except (OSError, ValueError, OverflowError, RecursionError):
        print("Invalid or incomplete allocation inputs. Check the builds and trial file.", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 1 if report["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
