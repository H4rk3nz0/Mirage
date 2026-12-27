"""Check historical Mirage CLI forms with two trusted local executable directories.

Python 3.11+. Supply 0.1.8-alpha.1 first and the workspace build second.
A matching version string is a compatibility check, not proof of origin.
No live commands run. The historical daemons see only malformed JSON because
their successful checks can inspect routes or briefly bind a listener.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tomllib


PREVIOUS = "0.1.8-alpha.1"
ROOT = Path(__file__).resolve().parents[1]
GENERATE = (
    "--bridge-endpoint", "127.0.0.1:8443", "--hysteria2",
    "--write-client-config", "old client.json", "--write-bridge-config", "old bridge.json",
)
BROKEN = "incomplete file.json"
CLIENT = ("--management-bind", "127.0.0.1:19443", "--check-config")
BRIDGE = ("--check-config", "--admin-ui")
TIMEOUT = 15
TOTAL_TIMEOUT = 90


def inputs(directory):
    # Keep the three files private. Never log their bytes, hashes or paths.
    names = {"old client.json", "old bridge.json", BROKEN}
    try:
        if {p.name for p in directory.iterdir()} != names:
            return None
        snapshot = {}
        for name in names:
            path = directory / name
            if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 1_048_576:
                return None
            snapshot[name] = path.read_bytes()
        if snapshot[BROKEN] != b"{":
            return None
        return snapshot
    except OSError:
        return None


def launch(folder, role, args, directory, deadline, expected, marker):
    binary = folder / ("mirage-" + role + (".exe" if os.name == "nt" else ""))
    try:
        if (binary.drive.startswith("\\\\") or binary.is_symlink() or not binary.is_file()
                or not binary.stat().st_size):
            return None, "launch"
        # Do not inherit operator settings, invites or tracing overrides.
        env = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ}
        for key in ("HOME", "USERPROFILE", "XDG_STATE_HOME", "TEMP", "TMP", "TMPDIR"):
            env[key] = str(directory)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, "timeout"
        result = subprocess.run(
            [str(binary), *args], cwd=directory, env=env, shell=False, check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if marker and expected == 0 else subprocess.DEVNULL,
            stderr=subprocess.PIPE if marker and expected != 0 else subprocess.DEVNULL,
            timeout=min(remaining, TIMEOUT),
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except (OSError, ValueError):
        return None, "launch"
    if result.returncode != expected:
        return result.returncode, "exit"
    if marker:
        # Match stable headings only. Ignore version-specific prose and warnings.
        matched = (marker in result.stdout.splitlines() if expected == 0
                   else any(line.startswith(marker) for line in result.stderr.splitlines()))
        if not matched:
            return result.returncode, "heading"
    return result.returncode, "ok"


def exercise(folders, directory, report):
    deadline = time.monotonic() + TOTAL_TIMEOUT
    rows = report["checks"]

    def check(build, role, case, args, expected=0, marker=None, ready=True):
        row = {"build": build, "role": role, "case": case, "expected_exit": expected,
               "observed_exit": None, "status": "blocked"}
        rows.append(row)
        if ready:
            row["observed_exit"], row["status"] = launch(
                folders[build], role, args, directory, deadline, expected, marker
            )
        return row["status"] == "ok"

    for build, roles in (("previous", ("client", "bridge", "keygen")), ("current", ("client", "bridge"))):
        for role in roles:
            heading = f'mirage-{role} {report["versions"][build]}'.encode("ascii")
            check(build, role, "version", ("-V",), marker=heading)
    verified = all(row["status"] == "ok" for row in rows)
    generated = check("previous", "keygen", "generate", GENERATE, ready=verified)
    baseline = None
    if generated:
        try:
            with (directory / BROKEN).open("xb") as stream:
                stream.write(b"{")
            baseline = inputs(directory)
        except OSError:
            baseline = None
        report["inputs_unchanged"] = baseline is not None
        if baseline is None:
            rows[-1]["status"] = "inputs"

    def fixture(build, role, case, args, expected=0, marker=None):
        if marker is None:
            marker = f"mirage-{role} config OK".encode("ascii")
        # Never give a valid file to historical daemon checks. The client can
        # query a route and the bridge can bind a socket after a valid parse.
        offline = ("--check-config" in args and "--doctor" not in args
                   and (args[0] == BROKEN or (build == "current" and args[0] == f"old {role}.json")))
        ready = offline and baseline is not None and report["inputs_unchanged"]
        if ready and inputs(directory) != baseline:
            ready = report["inputs_unchanged"] = False
        check(build, role, case, args, expected, marker, ready)
        if ready and inputs(directory) != baseline:
            report["inputs_unchanged"] = False
            if rows[-1]["status"] == "ok":
                rows[-1]["status"] = "inputs"

    config_error = b"fatal: config error:"
    for build in ("previous", "current"):
        fixture(build, "client", "malformed", (BROKEN, *CLIENT), 2, config_error)
        fixture(build, "bridge", "malformed", (BROKEN, *BRIDGE), 2, config_error)
        # Both exit 2. Alpha.1 ignored the stray flag and reached file parsing.
        # The candidate must reject it at the argument stage instead.
        fixture(build, "bridge", "trailing_option", (BROKEN, "--check-config", "--unexpected"),
                2, config_error if build == "previous" else b"fatal: mirage-bridge:")
    fixture("current", "client", "management_bind", ("old client.json", *CLIENT))
    fixture("current", "bridge", "admin_default", ("old bridge.json", *BRIDGE))
    fixture("current", "bridge", "admin_explicit",
            ("old bridge.json", "--admin-ui", "127.0.0.1:9000", "--check-config"))
    fixture("current", "bridge", "valid_file_trailing_option",
            ("old bridge.json", "--check-config", "--unexpected"), 2, b"fatal: mirage-bridge:")


def compare(previous, current):
    report = {"schema_version": 1, "ok": False, "inputs_unchanged": None, "checks": []}
    try:
        with (ROOT / "Cargo.toml").open("rb") as stream:
            candidate = tomllib.load(stream)["workspace"]["package"]["version"]
        report["versions"] = {"previous": PREVIOUS, "current": candidate}
        folders = {"previous": previous.absolute(), "current": current.absolute()}
        with tempfile.TemporaryDirectory(prefix="mirage-cli-") as temp:
            exercise(folders, Path(temp), report)
    except (OSError, ValueError, KeyError, TypeError):
        report["error"] = "workspace_or_temporary_files"
        return report
    report["ok"] = report["inputs_unchanged"] is True and all(
        row["status"] == "ok" for row in report["checks"]
    )
    return report


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Expected previous and current executable directories.\n")


def main(argv=None):
    parser = Parser(prog="check_legacy_cli.py", description=__doc__)
    parser.add_argument("previous_dir", type=Path)
    parser.add_argument("current_dir", type=Path)
    args = parser.parse_args(argv)
    report = compare(args.previous_dir, args.current_dir)
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
