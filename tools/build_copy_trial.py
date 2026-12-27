"""Build the copy trial offline from this trusted checkout using Python 3.11+."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
UNITS = 16
ALLOCATOR_VERSION = "0.1.10"
ALLOCATOR_CHECKSUM = "5c0e04424e733e69714ca1bbb9204c1a57f09f5493439520f9f68c132ad25eec"


class BuildError(Exception):
    """A diagnostic that contains no local paths or tool output."""


def digest(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise BuildError("Missing or invalid input or executable.")
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def tree_digest(files):
    result = hashlib.sha256()
    for path in sorted(files, key=lambda p: p.relative_to(ROOT).as_posix()):
        result.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        result.update(bytes.fromhex(digest(path)))
    return result.hexdigest()


def inputs(example="copy_trial"):
    crate = ROOT / "crates/socks5"
    files = [ROOT / "Cargo.toml", crate / "Cargo.toml"]
    if (crate / "build.rs").exists():
        files.append(crate / "build.rs")
    files.extend(p for p in (crate / "src").rglob("*") if p.is_file())
    if crate / "src/lib.rs" not in files:
        raise BuildError("Missing library source.")
    common = crate / "examples/common"
    if not (common / "mod.rs").is_file():
        raise BuildError("Missing shared trial code.")
    harness = [crate / "examples" / (example + ".rs"), *common.rglob("*.rs")]
    if example == "copy_allocations":
        manifest = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
        lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        wrappers = [p for p in lock["package"] if p["name"] == "stats_alloc"]
        if (manifest["dev-dependencies"]["stats_alloc"] != "=" + ALLOCATOR_VERSION
                or len(wrappers) != 1 or wrappers[0]["version"] != ALLOCATOR_VERSION
                or wrappers[0]["checksum"] != ALLOCATOR_CHECKSUM):
            raise BuildError("Unexpected allocation wrapper.")
    return {
        "source_sha256": tree_digest(files),
        "harness_sha256": tree_digest(harness),
        "lock_sha256": digest(ROOT / "Cargo.lock"),
    }


def run(command, env, timeout):
    try:
        return subprocess.run(
            command, cwd=ROOT, env=env, check=True, timeout=timeout,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            encoding="utf-8", errors="replace",
        ).stdout
    except subprocess.TimeoutExpired:
        raise BuildError(f"{command[0]} timed out.") from None
    except subprocess.CalledProcessError as error:
        raise BuildError(f"{command[0]} failed with exit code {error.returncode}.") from None


def compiler(env):
    version = run(["rustc", "-vV"], env, 30)

    def field(name, pattern):
        values = re.findall(rf"^{name}: (.+)$", version, re.MULTILINE)
        if len(values) != 1 or not re.fullmatch(pattern, values[0]):
            raise BuildError("Invalid compiler identification.")
        return values[0]

    release = field("release", r"[0-9]+\.[0-9]+\.[0-9]+")
    pin = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    if pin not in (release, release.rsplit(".", 1)[0]):
        raise BuildError("Compiler does not match the workspace pin.")
    return {
        "rustc": release,
        "rustc_commit": field("commit-hash", r"[a-f0-9]{40}"),
        "target": field("host", r"[a-z0-9_]+(?:-[a-z0-9_]+){2,4}"),
    }


def build(dest, allocations=False):
    example = "copy_allocations" if allocations else "copy_trial"
    measurement = ({"measurement": "allocations", "allocator": "stats_alloc-" + ALLOCATOR_VERSION}
                   if allocations else {})
    build_example(dest, "mirage-socks5", example, lambda: inputs(example), measurement)


def build_example(dest, package, example, read_inputs, measurement):
    """Apply the same pinned offline release recipe to each trusted trial."""
    if dest.exists() or dest.is_symlink():
        raise BuildError("Choose a new destination.")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CARGO_PROFILE_", "CARGO_BUILD_"))}
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    env.update(
        CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0", RUSTC="rustc",
        RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="", CARGO_INCREMENTAL="0",
        CARGO_PROFILE_RELEASE_LTO="off", CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(UNITS),
        CARGO_PROFILE_RELEASE_DEBUG="0",
    )
    tools = compiler(env)
    host = tools["target"]
    flags = "-D warnings"
    if host.endswith("-windows-msvc"):
        flags += " -C link-arg=/DEBUG:NONE -C link-arg=/Brepro"
    env["RUSTFLAGS"] = flags
    cache = ROOT / env.get("CARGO_TARGET_DIR", "target")
    before = read_inputs()
    run(["cargo", "build", "--offline", "--locked", "--release", "--target", host,
         "--target-dir", str(cache), "-p", package, "--example", example], env, 900)
    if read_inputs() != before:
        raise BuildError("Source inputs changed during the build.")
    name = example + (".exe" if "-windows-" in host else "")
    binary = cache / host / "release/examples" / name
    record = {
        "schema_version": 1, **tools, **before, "profile": "release", "rustflags": flags,
        "codegen_units": UNITS, "lto": False, "binary_sha256": digest(binary), **measurement,
    }
    dest.mkdir(parents=True)
    try:
        shutil.copy(binary, dest / name)
        if digest(dest / name) != record["binary_sha256"]:
            raise BuildError("The copied executable did not verify.")
        with (dest / "build.json").open("x", encoding="utf-8", newline="\n") as output:
            json.dump(record, output, indent=2, sort_keys=True)
            output.write("\n")
    except BaseException:
        (dest / "build.json").unlink(missing_ok=True)
        (dest / name).unlink(missing_ok=True)
        dest.rmdir()
        raise


def execute(action, *args):
    try:
        action(*args)
    except BuildError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError):
        print("Check the trusted checkout, local tools, build cache and destination.", file=sys.stderr)
        return 1
    return 0


def trial_cli(description, argv, package, example, inputs, measurement):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("dest", metavar="DEST", type=Path)
    args = parser.parse_args(argv)
    return execute(build_example, args.dest, package, example, inputs, {"measurement": measurement})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allocations", action="store_true",
                        help="Build the allocation counter separately from timing trials.")
    parser.add_argument("dest", metavar="DEST", type=Path)
    args = parser.parse_args(argv)
    return execute(build, args.dest, args.allocations)


if __name__ == "__main__":
    raise SystemExit(main())
