"""Compare two Mirage --check-config --json reports without reading private configs."""

import argparse
import json
import sys
from pathlib import Path

LIMIT = 4096
FLAGS = ("padding", "stream_mux", "proteus")
SCOPES = ("loopback", "wildcard", "specific address", "hostname")
FIELDS = {"schema_version", "role", "ok", "summary", "signature_verified", "error"}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate report field")
        result[key] = value
    return result


def read_report(path, role):
    """Only schema 1 success reports have comparable flags. Never echo input."""
    try:
        with path.open("rb") as source:
            raw = source.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError
        report = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object)
    except (OSError, ValueError, RecursionError):
        raise ValueError(f"{role} report is unreadable, oversized or invalid JSON") from None
    if (not isinstance(report, dict) or set(report) != FIELDS
            or type(report["schema_version"]) is not int or report["schema_version"] != 1
            or report["role"] != role or type(report["signature_verified"]) is not bool):
        raise ValueError(f"expected a version 1 {role} report")
    if report["ok"] is not True or report["error"] is not None:
        raise ValueError(f"{role} preflight did not pass")
    summary = report["summary"]
    if (not isinstance(summary, dict) or set(summary) != {"listener_scope", *FLAGS}
            or summary["listener_scope"] not in SCOPES
            or any(type(summary[name]) is not bool for name in FLAGS)):
        raise ValueError(f"{role} report contains an invalid summary")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", type=Path, help="client report")
    parser.add_argument("bridge", type=Path, help="bridge report")
    parser.add_argument("--json", action="store_true", help="print result as JSON")
    args = parser.parse_args(argv)
    try:
        client = read_report(args.client, "client")
        bridge = read_report(args.bridge, "bridge")
    except ValueError as error:
        if args.json:
            print(json.dumps(dict(schema_version=1, comparable=False, error=str(error))))
        else:
            print(str(error), file=sys.stderr)
        return 2
    mismatches = [name for name in FLAGS if client[name] != bridge[name]]
    if args.json:
        print(json.dumps(dict(schema_version=1, comparable=True, mismatches=mismatches)))
    elif mismatches:
        print("Review these settings with the operator before starting:")
        for name in mismatches:
            print(f"  {name}: client={client[name]} bridge={bridge[name]}")
    else:
        print("Three framing switches agree. Credentials, carriers and connectivity remain unchecked.")
    return int(bool(mismatches))


if __name__ == "__main__":
    raise SystemExit(main())
