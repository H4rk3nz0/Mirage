"""Record or review offline, paired host trials of the Mirage application copier.

Only run trusted local builds prepared by build_copy_trial.py. A digest
identifies the executable for repeatability. It cannot authenticate its origin.
"""
import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import statistics
import sys

from trial_process import run_trial


PAYLOAD = 2 * 1024 ** 3
WARMUPS = 2
PAIRS = 30
TIMEOUT = 40
LINE_LIMIT = 8192
COSTS = ("cpu_ns", "peak_rss_bytes")
TIMES = ("first_byte_ns", "completion_ns")
METRICS = (*TIMES, "cpu_ns_per_mib", "peak_rss_bytes")
STATUSES = {"ok", "timeout", "launch", "exit", "output", "measurement", "payload", "identity"}
DIGESTS = ("binary_sha256", "source_sha256", "lock_sha256", "harness_sha256")
RECIPE = ("rustc", "rustc_commit", "target", "profile", "rustflags", "codegen_units", "lto")
SAMPLE = {"schema_version", "payload_bytes", "delivered_bytes", *TIMES}
OBSERVATION = {"status", "exit_code", *COSTS, "sample"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(items):
    result = {}
    for name, value in items:
        require(name not in result, "Repeated field")
        result[name] = value
    return result


def parse(raw):
    require(0 < len(raw) <= LINE_LIMIT, "Missing or oversized record")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(value) is dict, "Expected an object")
    return value


def number(value, lower=0, upper=2 ** 63 - 1):
    return type(value) is int and lower <= value <= upper


def label(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def validate_build(record):
    require(isinstance(record, dict) and set(record) == {"schema_version", *DIGESTS, *RECIPE}
            and number(record["schema_version"], 1, 1), "Bad build record")
    require(all(label(record[k], r"[0-9a-f]{64}") for k in DIGESTS)
            and label(record["rustc_commit"], r"[0-9a-f]{40}")
            and label(record["rustc"], r"[0-9]+\.[0-9]+\.[0-9]+")
            and label(record["target"], r"[a-z0-9_]+(?:-[a-z0-9_]+){2,4}"), "Bad build identity")
    windows = record["target"].endswith("windows-msvc")
    # Retain support for the initial control with linker timestamps.
    base = "-D warnings -C link-arg=/DEBUG:NONE" if windows else "-D warnings"
    expected = (base, base + " -C link-arg=/Brepro") if windows else (base,)
    require(record["profile"] == "release" and record["lto"] is False
            and number(record["codegen_units"], 16, 16) and record["rustflags"] in expected,
            "Unexpected build recipe")


def cpu_model():
    if sys.platform == "linux":
        try:
            with Path("/proc/cpuinfo").open(encoding="utf-8", errors="replace") as info:
                for line in info:
                    key, _, value = line.partition(":")
                    if key.strip() == "model name":
                        return value.strip()
        except OSError:
            pass
    return platform.processor() or None


CPU_MODEL = r"[a-zA-Z0-9 ()@,._+\-]{1,160}"


def host():
    # Leave machine names, user directories and environment strings out.
    model = cpu_model()
    return {"os": platform.system(), "os_build": platform.version() if os.name == "nt" else platform.release(),
            "machine": platform.machine(), "logical_cpus": os.cpu_count(),
            "cpu_model": model if label(model, CPU_MODEL) else None}


def plan(a, b, seed):
    return {"schema_version": 1, "builds": {"A": a, "B": b}, "host": host(),
            "seed": seed, "warmup_pairs": WARMUPS, "measured_pairs": PAIRS,
            "payload_bytes": PAYLOAD, "timeout_seconds": TIMEOUT}


def validate_plan(header):
    require(set(header) == {"schema_version", "builds", "host", "seed", "warmup_pairs",
                            "measured_pairs", "payload_bytes", "timeout_seconds"}, "Unexpected plan keys")
    for key, expected in (("schema_version", 1), ("warmup_pairs", WARMUPS),
                          ("measured_pairs", PAIRS), ("payload_bytes", PAYLOAD),
                          ("timeout_seconds", TIMEOUT)):
        require(number(header[key], expected, expected), "Unexpected workload parameters")
    require(number(header["seed"], 0, 2 ** 32 - 1), "Invalid order seed")
    machine = header["host"]
    require(isinstance(machine, dict) and set(machine) == {"os", "os_build", "machine", "logical_cpus", "cpu_model"}
            and machine["os"] in ("Windows", "Darwin", "Linux")
            and (machine["cpu_model"] is None or label(machine["cpu_model"], CPU_MODEL))
            and label(machine["os_build"], r"[a-zA-Z0-9_+.-]{1,128}")
            and label(machine["machine"], r"[a-zA-Z0-9_-]{1,48}")
            and number(machine["logical_cpus"], 1, 65536), "Invalid host record")
    builds = header["builds"]
    require(isinstance(builds, dict) and set(builds) == {"A", "B"}, "Expected two build records")
    for build in builds.values():
        validate_build(build)
    a, b = builds["A"], builds["B"]
    require(all(a[k] == b[k] for k in (*RECIPE, "harness_sha256")), "Unmatched recipes or harnesses")
    target_os = {"Windows": "windows", "Linux": "linux", "Darwin": "darwin"}[machine["os"]]
    require(target_os in a["target"].split("-"), "Host and target OS differ")


def order(seed):
    # One recorded random bit determines the first ordering. Balance all
    # remaining pairs, including warm-ups, with no retry or replacement.
    for index in range(WARMUPS + PAIRS):
        for side in ("BA" if (index + seed) % 2 else "AB"):
            yield {"phase": "warmup" if index < WARMUPS else "measure",
                   "pair": index + 1 if index < WARMUPS else index - WARMUPS + 1,
                   "side": side}


def valid_sample(sample):
    return (isinstance(sample, dict) and set(sample) == SAMPLE
            and number(sample["schema_version"], 1, 1)
            and number(sample["payload_bytes"], PAYLOAD, PAYLOAD)
            and number(sample["delivered_bytes"], PAYLOAD, PAYLOAD)
            and number(sample["completion_ns"], 1, TIMEOUT * 10 ** 9)
            and number(sample["first_byte_ns"], 0, sample["completion_ns"]))


def unchanged(binary, digest):
    try:
        if binary.is_symlink() or not binary.is_file() or not binary.stat().st_size:
            return False
        with binary.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest() == digest
    except OSError:
        return False


def failure(status, code=None):
    return {"status": status, "exit_code": code, "cpu_ns": None, "peak_rss_bytes": None, "sample": None}


def observe(binary, digest):
    if not unchanged(binary, digest):
        return failure("identity")
    result = run_trial(binary, TIMEOUT)
    if not unchanged(binary, digest):
        return failure("identity", result["exit_code"])
    if result["status"] == "ok" and not valid_sample(result["sample"]):
        return failure("payload", result["exit_code"])
    return result


def record(left, right, path, seed):
    builds, programs = {}, {}
    for side, directory in (("A", left), ("B", right)):
        manifest = directory / "build.json"
        require(not manifest.is_symlink() and manifest.is_file(), "Expected a regular build record")
        with manifest.open("rb") as stream:
            builds[side] = parse(stream.read(LINE_LIMIT + 1))
        programs[side] = directory / ("copy_trial.exe" if os.name == "nt" else "copy_trial")
    header = plan(builds["A"], builds["B"], seed)
    validate_plan(header)
    require(all(unchanged(programs[s], builds[s]["binary_sha256"]) for s in programs),
            "Build binary missing or changed")
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        def append(row):
            stream.write(json.dumps(row, sort_keys=True, allow_nan=False, separators=(",", ":")) + "\n")
            stream.flush()

        append(header)
        for slot in order(seed):
            side = slot["side"]
            append({**slot, **observe(programs[side], builds[side]["binary_sha256"])})


def values(row, slot):
    require(set(row) == set(slot) | OBSERVATION and number(row["pair"], 1, PAIRS)
            and all(row[key] == value for key, value in slot.items()), "Unexpected trial order")
    status, code = row["status"], row["exit_code"]
    require(isinstance(status, str) and status in STATUSES
            and (code is None or number(code, -(2 ** 31), 2 ** 32 - 1)), "Bad trial status")
    if status != "ok":
        require(all(row[key] is None for key in (*COSTS, "sample")), "Failure included measurements")
        if status == "exit":
            require(code is not None and code != 0, "Missing failed exit code")
        if status in ("timeout", "launch"):
            require(code is None, "Unexpected exit code for incomplete launch")
        if status == "payload":
            require(code == 0, "Invalid payload failure")
        return None
    sample = row["sample"]
    require(code == 0 and valid_sample(sample) and number(row["cpu_ns"])
            and number(row["peak_rss_bytes"], 1), "Invalid timing, payload or resource counters")
    return {**{k: sample[k] for k in TIMES}, "cpu_ns_per_mib": row["cpu_ns"] / (PAYLOAD // 2 ** 20),
            "peak_rss_bytes": row["peak_rss_bytes"]}


def distribution(series):
    if not series:
        return None
    ordered = sorted(series)

    def rank(p):
        return ordered[math.ceil(p * len(ordered)) - 1]

    return {"median": statistics.median(ordered), "p95": rank(.95), "iqr": rank(.75) - rank(.25)}


def comparison_kind(builds):
    a, b = builds["A"], builds["B"]
    if a["binary_sha256"] == b["binary_sha256"]:
        return "same_binary_control"
    if all(a[k] == b[k] for k in ("source_sha256", "lock_sha256")):
        return "same_inputs_control"
    return "paired_builds"


def paired_distributions(complete_pairs, metrics):
    """Compute each B-minus-A delta before summarizing the complete pairs."""
    result = {}
    for metric in metrics:
        a, b = ([pair[side][metric] for pair in complete_pairs] for side in "AB")
        result[metric] = {"A": distribution(a), "B": distribution(b),
                          "B_minus_A": distribution([y - x for x, y in zip(a, b)])}
    return result


def review(path):
    failures = Counter()
    pairs = [{} for _ in range(PAIRS)]
    require(path.is_file(), "Expected a regular trial file")
    with path.open("rb") as stream:
        header = parse(stream.readline(LINE_LIMIT + 1))
        validate_plan(header)
        for slot in order(header["seed"]):
            row = parse(stream.readline(LINE_LIMIT + 1))
            metrics = values(row, slot)
            if metrics is None:
                failures[(slot["phase"], slot["side"], row["status"])] += 1
            elif slot["phase"] == "measure":
                pairs[slot["pair"] - 1][slot["side"]] = metrics
        require(not stream.read(1), "Extra trial records")
    paired = [p for p in pairs if len(p) == 2]
    builds = header["builds"]
    aliases = {"amd64": "x86_64", "arm64": "aarch64", "i386": "i686", "x86": "i686"}
    architecture = header["host"]["machine"].lower()
    target = builds["A"]["target"].split("-")[0]
    return {
        "schema_version": 1, "kind": comparison_kind(builds),
        "target_matches_host_architecture": aliases.get(architecture, architecture) == target,
        "attempts_per_side": PAIRS, "warmups_per_side": WARMUPS, "complete_pairs": len(paired),
        "successes": {s: sum(s in p for p in pairs) for s in "AB"},
        "failures": [{"phase": phase, "side": side, "status": status, "count": count}
                     for (phase, side, status), count in sorted(failures.items())],
        "allocation_count": None, "allocation_note": "No allocator instrumentation",
        "cpu_scope": "child_before_ack" if header["host"]["os"] == "Windows" else "child_through_exit",
        "metrics": paired_distributions(paired, METRICS),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    run = actions.add_parser("record", help="execute both trusted builds and write a new JSONL file")
    run.add_argument("a", type=Path)
    run.add_argument("b", type=Path)
    run.add_argument("output", type=Path)
    run.add_argument("--seed", type=int)
    check = actions.add_parser("review", help="validate and summarize an existing JSONL file")
    check.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == "record":
            seed = args.seed if args.seed is not None else secrets.randbits(32)
            record(args.a, args.b, args.output, seed)
        report = review(args.output)
    except FileExistsError:
        print("Refusing to replace existing trial data.", file=sys.stderr)
        return 2
    except (OSError, ValueError, OverflowError, RecursionError):
        print("Invalid or incomplete trial inputs. Check the build records and trial file.", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 1 if report["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
