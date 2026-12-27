"""Rehearse a Windows portable Mirage upgrade in a new temporary directory.

Run with Python 3.11+ and two trusted Windows x64 preview ZIPs, oldest first.
Previews 3 through 5 have built-in SHA-256 pins. For later previews supply the
corresponding --previous-sha256 or --candidate-sha256 from a trusted build.
The check executes programs from the archives. A digest identifies the input
bytes and does not authenticate the publisher.

Only offline commands run. GUI checks use --version. The client CLI rejects
a synthetic profile's unsupported invite. No GUI import or installer runs.
Wintun absence refers only to the package directories and working directory.
"""

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import NamedTuple


PINS = {
    3: "02c567cbdebdb8793cbbd60c95962cd70dc2c5369cd360ac5962f752fea4f6a2",
    4: "bdfb6970837e7cbe4dd01635147e1462744543c5fc0a97bd34fbfe88dd345d00",
    5: "27215086bfd1d173d8ec617d432193818c7ce1e63f8dca71c85d678294b3592a",
}
PROGRAMS = ("client-gui", "client", "bridge", "keygen", "setup")
FILES = {f"mirage-{name}.exe" for name in PROGRAMS} | {
    "README.txt", "LICENSE", "LICENSE-AGPL", "compare_preflight.py", "rate-measurements.md",
}
MAX_ARCHIVE = 128 * 1024 * 1024
MAX_MEMBER = 64 * 1024 * 1024
ROLES = ("client", "bridge")


class CheckFailed(Exception):
    """A fixed diagnostic safe to show without exposing process output."""


class PackageMismatch(CheckFailed):
    """Active files differ from the expected archive."""


class Package(NamedTuple):
    milestone: int
    sha256: str
    files: dict[str, str]

    def verify(self, directory):
        if inventory(directory) != self.files:
            raise PackageMismatch("Installed files differ from package")


def require(ok, message):
    if not ok:
        raise CheckFailed(message)


def digest(path):
    require(stat.S_ISREG(path.lstat().st_mode), "Expected a regular file")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inventory(directory):
    return {p.name: digest(p) for p in directory.iterdir()}


def windows_security(path):
    """Compare self-relative owner, group and DACL bytes in memory only."""
    import ctypes
    from ctypes import wintypes

    read = ctypes.WinDLL("advapi32", use_last_error=True).GetFileSecurityW
    read.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                     ctypes.POINTER(wintypes.DWORD))
    read.restype = wintypes.BOOL
    flags = 0x01 | 0x02 | 0x04  # OWNER, GROUP and DACL_SECURITY_INFORMATION
    size = wintypes.DWORD()
    message = "Cannot inspect synthetic file permissions"
    require(not read(str(path), flags, None, 0, ctypes.byref(size))
            and ctypes.get_last_error() == 122  # ERROR_INSUFFICIENT_BUFFER
            and 0 < size.value <= 1024 * 1024, message)
    data = ctypes.create_string_buffer(size.value)
    require(read(str(path), flags, data, len(data), ctypes.byref(size)), message)
    return data.raw[:size.value]


def permissions(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode), "Expected a regular file")
    mode = stat.S_IMODE(info.st_mode)
    if os.name == "nt":
        return mode, info.st_file_attributes, windows_security(path)
    return (mode,)


def require_no_local_driver(*directories):
    for directory in directories:
        require(all(p.name.casefold() != "wintun.dll" for p in directory.iterdir()),
                "Unexpected local Wintun DLL")


def stage(archive, dest, expected=None):
    """Validate an exact flat layout and unpack to a fresh staging directory."""
    with archive.open("rb") as f:
        require(os.fstat(f.fileno()).st_size <= MAX_ARCHIVE, "Oversized archive")
        identity = hashlib.file_digest(f, "sha256").hexdigest()
        if expected is not None:
            require(identity == expected.lower(), "Archive digest mismatch")
        else:
            require(identity in PINS.values(), "Unknown archive, supply an independent SHA-256")
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            entries = z.infolist()
            require(bool(entries), "Empty archive")
            root = entries[0].filename.partition("/")[0]
            match = re.fullmatch(r"Mirage-milestone-([1-9][0-9]{0,3})", root)
            require(match is not None, "Unexpected package root")
            milestone = int(match[1])
            require(milestone >= 3 and PINS.get(milestone, identity) == identity,
                    "Archive differs from the pinned preview")
            expected_names = FILES | ({"status.md"} if milestone >= 4 else set())
            members = {f"{root}/{name}": name for name in expected_names}
            require(len(entries) == len(members) and {e.orig_filename for e in entries} == members.keys(),
                    "Missing, duplicate or unexpected package member")
            require(sum(e.file_size for e in entries) <= MAX_ARCHIVE, "Oversized package")
            for entry in entries:
                kind = stat.S_IFMT(entry.external_attr >> 16)
                require(kind in (0, stat.S_IFREG) and 0 < entry.file_size <= MAX_MEMBER,
                        "Expected bounded regular files")
            dest.mkdir()
            for entry in entries:
                # Use only the allowlisted basename, including on Windows.
                path = dest / members[entry.orig_filename]
                with z.open(entry) as src, path.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                require(path.stat().st_size == entry.file_size, "Truncated member")
            return Package(milestone, identity, inventory(dest))


def run(home, exe, *args, code=0):
    """No inherited profile, invite, daemon settings, proxy or log environment."""
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ}
    env.update({k: str(home) for k in (
        "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "XDG_CONFIG_HOME",
    )})
    env["PATH"] = str(Path(env["SYSTEMROOT"]) / "System32")
    try:
        result = subprocess.run([exe, *args], cwd=home, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=20,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        raise CheckFailed("Offline command failed to launch or timed out") from None
    require(result.returncode == code, f"{exe.name} expected exit {code}, got {result.returncode}")
    return result.stdout


def versions(home, install):
    values = set()
    for program in ("client-gui", "client", "bridge"):
        name = "mirage-" + program
        raw = run(home, install / (name + ".exe"), "--version")
        match = re.fullmatch(re.escape(name.encode()) + rb" ([0-9][0-9A-Za-z.+-]{0,63})\r?\n", raw)
        require(match is not None, "Unexpected version output")
        values.add(match[1].decode("ascii"))
    require(len(values) == 1, "Desktop, client and bridge versions differ")
    run(home, install / "mirage-setup.exe", "--help")
    return values.pop()


def generate(home, install, milestone):
    files = {role: home / f"preview {milestone} {role}.json" for role in ROLES}
    run(home, install / "mirage-keygen.exe", "--bridge-endpoint", "example.invalid:8443",
        "--bridge-bind", "127.0.0.1:8443", "--hysteria2",
        "--write-client-config", files["client"], "--write-bridge-config", files["bridge"])
    return files


def check_pair(home, install, configs):
    """Include the desktop's management override on every client file check."""
    summaries = {}
    for role in ROLES:
        binary = install / f"mirage-{role}.exe"
        extra = ("--management-bind", "127.0.0.1:19443") if role == "client" else ()
        raw = run(home, binary, "--config", configs[role], *extra, "--check-config", "--json")
        require(len(raw) <= 4096 and len(raw.splitlines()) == 1, "Malformed preflight output")
        (home / f"{role}.report").write_bytes(raw)
        data = json.loads(raw)
        require(data.get("role") == role and data.get("ok") is True
                and data.get("signature_verified") is False, "Unexpected preflight result")
        summaries[role] = data["summary"]
        require(summaries[role]["listener_scope"] == "loopback", "Unexpected listener scope")
        rejected = run(home, binary, "--config", "invalid.json", *extra, "--check-config",
                       "--json", code=2)
        require(json.loads(rejected) == {
            "schema_version": 1, "role": role, "ok": False, "signature_verified": False,
            "summary": None, "error": "config",
        }, "Malformed configuration did not fail as expected")
    comparison = run(home, Path(sys.executable), "-I", "-B", install / "compare_preflight.py",
                     "client.report", "bridge.report", "--json")
    require(json.loads(comparison) == {"schema_version": 1, "comparable": True, "mismatches": []},
            "Packaged report comparison failed")
    return summaries


def check_rejected_input(home, install, config):
    raw = run(home, install / "mirage-client.exe", "--config", config,
              "--management-bind", "127.0.0.1:19443", "--check-config", "--json", code=2)
    require(json.loads(raw) == {
        "schema_version": 1, "role": "client", "ok": False, "signature_verified": False,
        "summary": None, "error": "settings",
    }, "Unsupported invite did not fail at settings validation")


@contextlib.contextmanager
def upgrade(active, staged, backup, package):
    """Undo the private directory swap even if validation or a command fails."""
    active.rename(backup)
    try:
        staged.rename(active)
        package.verify(active)
        yield
    finally:
        if active.exists():
            active.rename(staged)
        backup.rename(active)


def rehearse(directory, previous, candidate, previous_sha=None, candidate_sha=None):
    home = directory / "test user"
    home.mkdir()
    active, staged, backup = (directory / name for name in ("active", "staged", "rollback"))
    old = stage(previous, active, previous_sha)
    new = stage(candidate, staged, candidate_sha)
    gui = "mirage-client-gui.exe"
    require(old.milestone < new.milestone, "Expected two ordered previews")
    executables = (f"mirage-{name}.exe" for name in PROGRAMS)
    mixed = next((name for name in executables if old.files[name] != new.files[name]), None)
    require(mixed is not None, "Expected at least one changed executable")
    require_no_local_driver(active, staged, home)
    installed_access = {pkg.milestone: {name: permissions(root / name) for name in pkg.files}
                        for pkg, root in ((old, active), (new, staged))}
    old_version = versions(home, active)
    new_version = versions(home, staged)
    fixtures = {old.milestone: generate(home, active, old.milestone),
                new.milestone: generate(home, staged, new.milestone)}
    original = fixtures[old.milestone]["client"]
    original.chmod(stat.S_IREAD)
    require(not original.stat().st_mode & stat.S_IWRITE, "Read-only fixture setup failed")
    invalid = json.loads(original.read_bytes())
    require(isinstance(invalid.get("invite"), str), "Missing generated invite")
    invalid["invite"] = "unsupported://fixture"
    rejected = home / "rejected client.json"
    rejected.write_text(json.dumps(invalid), encoding="utf-8")
    profile = home / "mirage" / "gui-profiles.json"
    profile.parent.mkdir()
    profile.write_text(json.dumps([
        {"name": "Local fixture", "config_path": str(original)},
        {"name": "Rejected fixture", "config_path": str(rejected)},
    ]), encoding="utf-8")
    (home / "invalid.json").write_bytes(b'{"local_bind":')
    protected = [profile, rejected, *(path for pair in fixtures.values() for path in pair.values())]
    before = [digest(path) for path in protected]
    access = [permissions(path) for path in protected]
    checkpoints = []

    def unchanged():
        require(before == [digest(path) for path in protected], "A synthetic profile or config changed")
        require(access == [permissions(path) for path in protected],
                "Synthetic file permissions or attributes changed")

    def checkpoint(phase, current, other, inactive):
        require_no_local_driver(active, inactive, home)
        check_rejected_input(home, active, rejected)
        require_no_local_driver(active, inactive, home)
        unchanged()
        for pkg, root in ((current, active), (other, inactive)):
            pkg.verify(root)
            require(installed_access[pkg.milestone] == {
                name: permissions(root / name) for name in pkg.files
            }, "Package file permissions or attributes changed")
        checkpoints.append({"phase": phase, "active": current.milestone,
                            "unsupported_invite_exit": 2, "local_wintun_dll_absent": True,
                            "file_bytes_and_permissions_preserved": True})

    baseline = check_pair(home, active, fixtures[old.milestone])
    checkpoint("baseline", old, new, staged)
    # Mimic a partial update. Both previews can report the very same version.
    # Reject the mixed files by digest without executing the mixed set.
    pristine = directory / "pristine"
    (staged / mixed).rename(pristine)
    shutil.copyfile(active / mixed, staged / mixed)
    try:
        with upgrade(active, staged, backup, new):
            raise CheckFailed("Mixed package was accepted")
    except PackageMismatch:
        pass
    pristine.replace(staged / mixed)
    old.verify(active)
    new.verify(staged)
    unchanged()
    require(check_pair(home, active, fixtures[old.milestone]) == baseline,
            "Failed upgrade changed original report")
    checkpoint("failed_swap_rollback", old, new, staged)
    matrix = []
    summaries = {}

    def exercise(package, version):
        require(versions(home, active) == version, "Active installation version changed")
        for writer, pair in fixtures.items():
            summary = check_pair(home, active, pair)
            require(summaries.setdefault(writer, summary) == summary,
                    "A reader reinterpreted a configuration")
            unchanged()
            matrix.append({"reader": package.milestone, "writer": writer,
                           "client_exit": 0, "bridge_exit": 0, "compare_exit": 0,
                           "malformed_client_exit": 2, "malformed_bridge_exit": 2})

    with upgrade(active, staged, backup, new):
        exercise(new, new_version)
        checkpoint("upgraded", new, old, backup)
    old.verify(active)
    exercise(old, old_version)
    require(summaries[old.milestone] == baseline, "Rollback changed original report")
    checkpoint("rolled_back", old, new, staged)
    result = {
        "schema_version": 1, "scope": "windows-x64-portable-offline",
        "packages": [
            {"milestone": pkg.milestone, "sha256": pkg.sha256, "version": ver,
             "file_count": len(pkg.files), "gui_sha256": pkg.files[gui],
             "client_sha256": pkg.files["mirage-client.exe"]}
            for pkg, ver in ((old, old_version), (new, new_version))
        ],
        "preflight": matrix, "mixed_package_rejected": True,
        "rollback_after_failure": True, "rollback_after_upgrade": True,
        "synthetic_profile_bytes_preserved": True, "configuration_files_preserved": 4,
        "recovery": {
            "schema_version": 1,
            "checked_files": {"package_files": len(old.files) + len(new.files),
                              "profile_store": 1, "generated_configs": 4, "rejected_config": 1},
            "read_only_fixture": "previous_client_config",
            "permission_checks": ["mode"] + (
                ["windows_file_attributes", "owner_group_dacl"] if os.name == "nt" else []),
            "rejected_input": "client_cli_unsupported_invite_scheme",
            "checkpoints": checkpoints,
        },
        "not_exercised": ["installer", "interactive_profile_load", "live_session",
                          "unsupported_gui_profile_schema", "system_driver_availability",
                          "driver_install_or_load", "effective_access"],
    }
    # Historical pairs always swapped the GUI, whose hashes are already in packages.
    if mixed != gui:
        result["mixed_executable"] = {
            "name": mixed, "previous_sha256": old.files[mixed], "candidate_sha256": new.files[mixed],
        }
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--previous-sha256")
    parser.add_argument("--candidate-sha256")
    args = parser.parse_args(argv)
    try:
        require(os.name == "nt", "Requires Windows with x64 application support")
        with tempfile.TemporaryDirectory(prefix="mirage-upgrade-") as scratch:
            result = rehearse(Path(scratch).resolve(), args.previous, args.candidate,
                              args.previous_sha256, args.candidate_sha256)
    except CheckFailed as error:
        print(f"Rehearsal failed. {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError,
            zipfile.BadZipFile, EOFError, RecursionError):
        print("Rehearsal failed. Check the archives, offline reports and file access.",
              file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
