"""Create or compare a deterministic inventory of Mirage packages and locked registry inputs."""

import argparse
import hashlib
import json
import re
import stat
import sys
import tomllib
from pathlib import Path

from validate_release import manifest


ROOT = Path(__file__).resolve().parents[2]


def field(data, key, pattern):
    value = data.get(key) if isinstance(data, dict) else None
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError(f"Missing or invalid {key}")
    return value


def registry_packages(lock):
    entries = tomllib.loads(lock.decode("utf-8")).get("package")
    if not isinstance(entries, list) or not entries:
        raise ValueError("Expected package tables in Cargo.lock")
    packages = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("source", ""), str):
            raise ValueError("Invalid Cargo.lock package")
        if not entry.get("source", "").startswith(("registry+", "sparse+")):
            continue
        name = field(entry, "name", r"[A-Za-z0-9_-]+")
        version = field(entry, "version", r"[0-9][A-Za-z0-9.+-]*")
        checksum = field(entry, "checksum", r"[0-9a-f]{64}")
        if (name, version) in packages:
            raise ValueError(f"Duplicate registry package {name} {version}")
        packages[name, version] = {"name": name, "version": version, "checksum": checksum}
    return [packages[key] for key in sorted(packages)]


def assets(directory, tag):
    expected = set(manifest(tag))
    entries = {path.name: path for path in directory.iterdir()}
    errors = [f"Missing asset {name}" for name in sorted(expected - entries.keys())]
    errors.extend(f"Unexpected asset {name!r}" for name in sorted(entries.keys() - expected))
    if errors:
        raise ValueError("\n".join(errors))
    records = []
    for name in sorted(expected):
        path = entries[name]
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or not info.st_size:
            raise ValueError(f"Expected a nonempty regular asset {name}")
        with path.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        records.append({"name": name, "size_bytes": info.st_size, "sha256": digest})
    return records


def inventory(directory, commit=None, root=ROOT, *, lockfile=None, expected_lock_sha256=None):
    if commit is not None:
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?", commit):
            raise ValueError("Expected a full hexadecimal Git commit ID")
        commit = commit.lower()
    with (root / "Cargo.toml").open("rb") as source:
        workspace = tomllib.load(source).get("workspace")
    package = workspace.get("package") if isinstance(workspace, dict) else None
    version = field(package, "version", r"[0-9][A-Za-z0-9.+-]*")
    rust = field(package, "rust-version", r"[0-9]+\.[0-9]+(?:\.[0-9]+)?")
    lock = (root / "Cargo.lock" if lockfile is None else lockfile).read_bytes()
    lock_sha256 = hashlib.sha256(lock).hexdigest()
    if expected_lock_sha256 is not None and lock_sha256 != expected_lock_sha256:
        raise ValueError("Cargo.lock differs from the prepared release lockfile")
    return {
        "schema_version": 1,
        "workspace_version": version,
        "rust_version": rust,
        "git_commit": commit,
        "cargo_lock_sha256": lock_sha256,
        "registry_packages": registry_packages(lock),
        "assets": assets(directory, f"v{version}"),
    }


def encode(record):
    return (json.dumps(record, sort_keys=True, indent=2) + "\n").encode("utf-8")


def verify(directory, path, commit=None, root=ROOT, *, lockfile=None, expected_lock_sha256=None):
    data = path.read_bytes()
    saved = json.loads(data)
    if not isinstance(saved, dict):
        raise ValueError("Expected an inventory object")
    # With no independently supplied revision, validate the recorded ID's form only.
    expected = inventory(directory, saved.get("git_commit") if commit is None else commit, root,
                         lockfile=lockfile, expected_lock_sha256=expected_lock_sha256)
    if data != encode(expected):
        changed = [key for key, value in expected.items() if saved.get(key) != value]
        if "assets" in changed and isinstance(saved.get("assets"), list):
            changed.extend(row["name"] for row in expected["assets"] if row not in saved["assets"])
        raise ValueError("Inventory mismatch in " + (", ".join(changed) or "schema or canonical encoding"))
    return expected


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "verify"))
    parser.add_argument("directory", type=Path, help="directory containing only release packages")
    parser.add_argument("inventory", type=Path, help="JSON file outside the package directory")
    parser.add_argument("--commit", help="full source commit to record or require")
    parser.add_argument("--lockfile", type=Path, help="verify using the Cargo.lock supplied with the release")
    parser.add_argument("--lock-sha256", help="require the prepared Cargo.lock digest")
    args = parser.parse_args(argv)
    try:
        if args.inventory.resolve().is_relative_to(args.directory.resolve()):
            raise ValueError("Keep the inventory outside the package directory")
        if args.action == "create":
            if args.lockfile is not None:
                raise ValueError("--lockfile is only available for verification")
            record = inventory(args.directory, args.commit, expected_lock_sha256=args.lock_sha256)
            with args.inventory.open("xb") as output:
                output.write(encode(record))
        else:
            record = verify(args.directory, args.inventory, args.commit,
                            lockfile=args.lockfile, expected_lock_sha256=args.lock_sha256)
    except (OSError, ValueError) as error:
        print(f"Release inventory error: {error}", file=sys.stderr)
        return 1
    print(f"Inventory {args.action} succeeded for {len(record['assets'])} release packages "
          f"and {len(record['registry_packages'])} registry entries.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
