"""Exercise both compiled CLI reports and their offline comparison. Never print input bytes."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = (ROOT / os.environ.get("CARGO_TARGET_DIR", "target")).resolve() / "debug"
COMPARATOR = ROOT / "tools" / "compare_preflight.py"
MIGRATION = ROOT / "tools" / "preview_migration.py"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(directory, command, args, status=0):
    # Do not include process output or argv in CI failure messages. Even the
    # successful keygen command writes sensitive bootstrap material to stdout.
    try:
        result = subprocess.run(
            [command, *args], cwd=directory, stdin=subprocess.DEVNULL,
            capture_output=True, env=dict(os.environ, RUST_LOG="debug"), timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError("Unable to run offline preflight command") from None
    require(result.returncode == status, f"{command.name} unexpected status {result.returncode}")
    return result


def binary(role):
    return BIN / ("mirage-" + role + (".exe" if os.name == "nt" else ""))


def report(directory, role, args, error=None, *, signed=False):
    result = run(directory, binary(role), args, 2 if error else 0)
    raw = result.stdout
    for token in (b"mirage://", b"secret-canary", b"example.invalid", b"127.0.0.1", b"private-file"):
        require(token not in raw + result.stderr, f"{role} emitted private details")
    require(len(raw) <= 4096 and len(raw.splitlines()) == 1, "Expected one small JSON line")
    data = json.loads(raw)
    require(set(data) == {"schema_version", "role", "ok", "signature_verified", "summary", "error"},
            "Unexpected report fields")
    require(data["schema_version"] == 1 and data["role"] == role and data["ok"] is (not error),
            "Incorrect report metadata")
    require(data["error"] == error and data["signature_verified"] is signed, "Unexpected result")
    if error:
        require(data["summary"] is None, "Rejected report contained a summary")
    else:
        require(data["summary"]["listener_scope"] == "loopback", "Unexpected primary listener")
        (directory / f"{role}.report").write_bytes(raw)
    return data["summary"]


def compare(directory, expected):
    result = run(directory, Path(sys.executable), [COMPARATOR, "client.report", "bridge.report", "--json"],
                 1 if expected else 0)
    require(json.loads(result.stdout) == {"schema_version": 1, "comparable": True,
                                         "mismatches": expected}, "Unexpected comparison")


def migration(directory, role, name, expected, *sidecars):
    path = directory / name
    original = path.read_bytes()
    result = run(directory, Path(sys.executable), [MIGRATION, role, BIN, name, *sidecars], expected)
    require(path.read_bytes() == original, "Migration preview changed the original file")
    for marker in (b"mirage://", b"secret-canary", b"example.invalid", b"127.0.0.1", b"private-file"):
        require(marker not in result.stdout + result.stderr, "Migration preview leaked data")
    if expected == 1:
        require(b"obfs_bind" in result.stdout, "Missing migration guidance")


def exercise_signatures(directory, names):
    run(directory, binary("sign"), ["keygen", "test-key"])
    run(directory, binary("sign"), ["public", "test-key", "test-pub"])
    for role, name in names.items():
        run(directory, binary("sign"), ["sign", role + "-config", "test-key", name, role + ".sig"])
    for role, name in names.items():
        check = [name, "--json", "--check-config", "--signed-config", "test-pub"]
        report(directory, role, check + [role + ".sig"], signed=True)
        other = "bridge" if role == "client" else "client"
        report(directory, role, check + [other + ".sig"], "config")
    compare(directory, [])
    # Rehearse replacing the operator's verification key on the same bytes.
    # Neither role should accept the old signature with the replacement
    # public key, or accept a new signature under the old key.
    run(directory, binary("sign"), ["keygen", "next-key"])
    run(directory, binary("sign"), ["public", "next-key", "next-pub"])
    for role, name in names.items():
        check = [name, "--json", "--check-config", "--signed-config"]
        replacement = role + ".next.sig"
        report(directory, role, check + ["next-pub", role + ".sig"], "config")
        run(directory, binary("sign"), ["sign", role + "-config", "next-key", name, replacement])
        report(directory, role, check + ["test-pub", replacement], "config")
        report(directory, role, check + ["next-pub", replacement], signed=True)
        migration(directory, role, name, 0 if os.name == "nt" else 2,
                  "--signed-config", "next-pub", replacement)
    compare(directory, [])
    for role, name in names.items():
        # Valid JSON after an edit must still fail signature verification.
        path = directory / name
        path.write_bytes(path.read_bytes() + b"\n")
        report(directory, role, [name, "--json", "--check-config", "--signed-config",
                                 "test-pub", role + ".sig"], "config")
        report(directory, role, [name, "--json", "--check-config", "--signed-config",
                                 "next-pub", role + ".next.sig"], "config")
        migration(directory, role, name, 2, "--signed-config", "next-pub", role + ".next.sig")


def exercise(directory, *, signed=False):
    names = {role: f"{role} private-file.json" for role in ("client", "bridge")}
    run(directory, binary("keygen"), [
        "--bridge-endpoint", "example.invalid:8443", "--bridge-bind", "127.0.0.1:8443", "--hysteria2",
        "--write-client-config", names["client"], "--write-bridge-config", names["bridge"],
    ])
    if signed:
        exercise_signatures(directory, names)
        return
    (directory / "bad").write_text('{"local_bind":"secret-canary"', encoding="utf-8")
    summaries = {}
    for role, name in names.items():
        check = ["--config", name, "--check-config", "--json"]
        summaries[role] = report(directory, role, check)
        run(directory, binary(role), check[:-1])
        report(directory, role, ["bad", "--check-config", "--json"], "config")
        report(directory, role, check + ["--signed-config", "missing.pub", "missing.sig"], "config")
        report(directory, role, check + ["--json"], "arguments")
        report(directory, role, [name, "--json"], "arguments")
        report(directory, role, check + ["--doctor"], "arguments")
    # The desktop validates ordinary files with its management override. Keep
    # this separate from the signed pair so it cannot replace signed reports.
    desktop = ["--config", names["client"], "--management-bind", "127.0.0.1:19443"]
    check = ["--check-config", "--json"]
    report(directory, "client", desktop + ["--paranoid"] + check, "settings")
    require(report(directory, "client", desktop + check) == summaries["client"],
            "Desktop preflight disagrees with client file validation")
    compare(directory, [])
    if os.name == "nt" or (sys.platform == "linux" and hasattr(os, "memfd_create")):
        for role, name in names.items():
            migration(directory, role, name, 0)
        bridge = directory / names["bridge"]
        original = bridge.read_bytes()
        legacy = json.loads(original)
        legacy["obfs_bind"] = "secret-canary"
        bridge.write_text(json.dumps(legacy), encoding="utf-8")
        migration(directory, "bridge", bridge.name, 1)
        bridge.write_bytes(b'{"obfs_bind":null,' + bridge.read_bytes()[1:])
        migration(directory, "bridge", bridge.name, 2)
        bridge.write_bytes(original)
    for verb in ("status", "doctor", "connect"):
        report(directory, "client", [verb, "--check-config", "--json"], "arguments")
    path = directory / names["client"]
    client = json.loads(path.read_bytes())
    client["pad_enabled"] = not summaries["bridge"]["padding"]
    client["stream_mux_enabled"] = not summaries["bridge"]["stream_mux"]
    path.write_text(json.dumps(client), encoding="utf-8")
    report(directory, "client", ["--check-config", "--json", path.name])
    compare(directory, ["padding", "stream_mux"])
    client["local_bind"] = "secret-canary"
    path.write_text(json.dumps(client), encoding="utf-8")
    report(directory, "client", [path.name, "--check-config", "--json"], "settings")
    bridge = directory / names["bridge"]
    data = json.loads(bridge.read_bytes())
    data["bind"] = "secret-canary"
    bridge.write_text(json.dumps(data), encoding="utf-8")
    report(directory, "bridge", [bridge.name, "--check-config", "--json"], "settings")
    require({p.name for p in directory.iterdir()} ==
            {*names.values(), "bad", "client.report", "bridge.report"}, "Unexpected state file")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signed", action="store_true", help="exercise experimental-pq binaries")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mirage-preflight-") as temp:
        exercise(Path(temp), signed=args.signed)
    print("Client and bridge preflight reports, rejected inputs and switch comparison passed.")
