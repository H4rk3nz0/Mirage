"""Report per-job release inputs from a clean build, without running any build or upload."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WINDOWS = "x86_64-pc-windows-msvc"
GNU = "x86_64-unknown-linux-gnu"
MAC = ("x86_64-apple-darwin", "aarch64-apple-darwin")
MUSL = (
    "x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl",
    "armv7-unknown-linux-musleabihf", "arm-unknown-linux-musleabihf", "arm-unknown-linux-musleabi",
)
ANDROID = {
    "aarch64-linux-android": "arm64-v8a",
    "armv7-linux-androideabi": "armeabi-v7a",
    "x86_64-linux-android": "x86_64",
}
IOS = {"aarch64-apple-ios": "iphoneos", "aarch64-apple-ios-sim": "iphonesimulator"}
DESKTOP = {"cli": (*MUSL, *MAC, WINDOWS), "gui": (GNU, *MAC, WINDOWS)}
BINARIES = {
    "cli": ("mirage-bridge", "mirage-client", "mirage-keygen", "mirage-publish", "mirage-setup"),
    "gui": ("mirage-client-gui", "mirage-client"),
}
VERSION = r"[0-9]+(?:\.[0-9]+){1,3}"


class ReportError(ValueError):
    """A fixed diagnostic safe to print in a job log."""


def digest(path):
    if not path.is_file() or path.is_symlink() or not path.stat().st_size:
        raise ReportError("Missing or invalid build input or product")
    sha = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            sha.update(chunk)
    return sha.hexdigest()


def probe(*command):
    # Version probes only. Never copy stderr, command output or paths to the log.
    try:
        return subprocess.run(
            command, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=20, encoding="utf-8", errors="replace",
            env=dict(os.environ, CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0"),
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def match(pattern, text):
    result = re.search(pattern, text, re.MULTILINE)
    return result[1] if result else None


def toolchain():
    rustc = probe("rustc", "-vV")
    result = {
        "rustc": match(rf"^release: ({VERSION})$", rustc),
        "rustc_commit": match(r"^commit-hash: ([a-f0-9]{40})$", rustc),
        "host": match(r"^host: ([a-z0-9_]+-(?:apple-darwin|pc-windows-msvc|unknown-linux-gnu))$", rustc),
        "llvm": match(rf"^LLVM version: ({VERSION})$", rustc),
        "cargo": match(rf"^cargo ({VERSION})(?: |$)", probe("cargo", "-V")),
    }
    if not all(result.values()):
        raise ReportError("Incomplete release toolchain version information")
    return result


def target_records(release):
    # Hosted jobs cache Cargo downloads only. Never combine host/target or
    # debug/release records. Preserve multiple feature sets if Cargo built both.
    features = {}
    for path in (release / ".fingerprint").glob("mirage-*/*.json"):
        if not path.name.startswith(("bin-", "lib-")):
            continue
        package = match(r"^(mirage-[a-z0-9-]+)-[a-f0-9]{16}$", path.parent.name)
        if not package:
            continue
        # Cargo 1.87 encodes the features array as a JSON string.
        values = json.loads(path.read_bytes())["features"]
        if isinstance(values, str):
            values = json.loads(values)
        if not isinstance(values, list) or not all(
            isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_+.-]+", value) for value in values
        ):
            raise ReportError("Unsupported Cargo feature record")
        features.setdefault(package, set()).add(tuple(sorted(values)))
    links = set()
    skipped = 0
    outputs = list((release / "build").glob("*/output"))
    for path in outputs:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            directive = re.fullmatch(r"cargo::?rustc-link-lib=(.*)", line)
            if directive:
                if re.fullmatch(r"(?:(?:static|dylib|framework|raw-dylib)=)?[A-Za-z0-9_+.-]+", directive[1]):
                    links.add(directive[1])
                else:
                    skipped += 1
    return {
        "mirage_feature_sets": {name: [list(row) for row in sorted(sets)] for name, sets in features.items()},
        "build_script_outputs": len(outputs),
        "requested_native_links": sorted(links),
        "omitted_link_directives": skipped,
    }


def platform_inputs(target, root, release):
    if target in ANDROID:
        ndk = Path(os.environ["ANDROID_NDK_HOME"])
        revision = match(rf"^Pkg\.Revision\s*=\s*({VERSION})\s*$",
                         (ndk / "source.properties").read_text(encoding="utf-8"))
        if not revision:
            raise ReportError("Missing selected Android NDK revision")
        return {
            "abi": ANDROID[target], "ndk": revision,
            "cargo_ndk": match(rf"^cargo-ndk ({VERSION})\b", probe("cargo", "ndk", "--version")),
        }
    if target in IOS or target in MAC:
        sdk = IOS.get(target, "macosx")
        xcode = probe("xcodebuild", "-version")
        return {
            "sdk_name": sdk,
            "sdk_version": match(rf"^({VERSION})$", probe("xcrun", "--sdk", sdk, "--show-sdk-version")),
            "xcode": match(rf"^Xcode ({VERSION})$", xcode),
            "xcode_build": match(r"^Build version ([0-9]+[A-Z][0-9]+[a-z]?)$", xcode),
        }
    if target == WINDOWS:
        # The MSVC toolchain may auto-discover the SDK without exporting it.
        kits = os.getenv("ProgramFiles(x86)")
        sdks = Path(kits) / "Windows Kits" / "10" / "Lib" if kits else None
        return {
            "windows_sdk_env": match(rf"^({VERSION})$", os.getenv("WindowsSDKVersion", "").rstrip("\\/")),
            "windows_sdk_candidates": sorted(
                p.name for p in sdks.iterdir()
                if re.fullmatch(VERSION, p.name) and (p / "um/x64/kernel32.lib").is_file()
            ) if sdks and sdks.is_dir() else [],
            "msvc_tools_env": match(rf"^({VERSION})$", os.getenv("VCToolsVersion", "")),
            "wintun_archive_sha256": digest(root / "wintun.zip"),
            "wintun_dll_sha256": digest(release / "wintun.dll"),
        }
    if target == GNU:
        return {
            "glibc_host": match(rf"^glibc ({VERSION})$", probe("getconf", "GNU_LIBC_VERSION")),
            "appimagetool_sha256": digest(root / "appimagetool"),
            "appimage_runtime_sha256": digest(root / "appimage-runtime"),
        }
    if target == MUSL[0]:
        return {"musl_dev_package": match(r"^([0-9][0-9a-z.+~-]+)$",
                                          probe("dpkg-query", "-W", "-f=${Version}", "musl-dev"))}
    # Hash the configured cross-compiler without executing an environment value.
    cc = os.getenv("CC_" + target) or os.getenv("CC_" + target.replace("-", "_"))
    program = shutil.which(cc) if cc else None
    return {"cross_cc_sha256": digest(Path(program).resolve()) if program else None}


def provenance(kind, target, commit, root=ROOT, *, expected_lock_sha256=None):
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or probe("git", "-C", root, "rev-parse", "HEAD") != commit:
        raise ReportError("Expected the validated release commit")
    lock_sha256 = digest(root / "Cargo.lock")
    if expected_lock_sha256 is not None and lock_sha256 != expected_lock_sha256:
        raise ReportError("Cargo.lock differs from the prepared release lockfile")
    if kind in DESKTOP and target in DESKTOP[kind]:
        targets = [target]
    elif kind in ("android", "ios") and target is None:
        targets = ANDROID if kind == "android" else IOS
    else:
        raise ReportError("Unexpected packaging job or target")
    rows = {}
    for triple in targets:
        release = root / "target" / triple / "release"
        if kind == "android":
            products = [root / "jniLibs" / ANDROID[triple] / "libmirage_mobile_ffi.so"]
        elif kind == "ios":
            products = [release / "libmirage_mobile_ffi.a"]
        else:
            suffix = ".exe" if triple == WINDOWS else ""
            products = [release / (name + suffix) for name in BINARIES[kind]]
        records = target_records(release)
        required = {"cli": {"mirage-bridge", "mirage-client"},
                    "gui": {"mirage-client", "mirage-client-gui"}}.get(kind, {"mirage-mobile-ffi"})
        if not required.issubset(records["mirage_feature_sets"]):
            raise ReportError("Missing Cargo fingerprints for release packages")
        rows[triple] = {
            **records,
            "platform": platform_inputs(triple, root, release),
            "product_sha256": {file.name: digest(file) for file in products},
        }
    return {
        "schema_version": 1, "job": kind, "git_commit": commit,
        "cargo_lock_sha256": lock_sha256,
        # Tests check the release recipe against the workflow. Observed
        # per-package feature sets above can include dependency activation.
        "recipe": {"profile": "release", "locked": True, "default_features": True, "features": []},
        "toolchain": toolchain(), "targets": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", choices=(*DESKTOP, "android", "ios"))
    parser.add_argument("--target")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--lock-sha256", help="require the prepared Cargo.lock digest")
    args = parser.parse_args()
    try:
        result = provenance(args.job, args.target, args.commit, expected_lock_sha256=args.lock_sha256)
    except ReportError as error:
        print(f"Build provenance failed: {error}", file=sys.stderr)
        return 1
    except (OSError, KeyError, ValueError, TypeError):
        # OS errors, tool output and malformed records can contain local paths.
        print("Could not validate source, tools, Cargo records or build products.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
