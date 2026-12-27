"""Verify trusted, extracted Debian and AppImage files before a headless launch."""

import argparse
from contextlib import suppress
import hashlib
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
GUI = "mirage-client-gui"
CLIENT = "mirage-client"
DESKTOP = ROOT / "packaging/linux/mirage.desktop"
ICON = ROOT / "crates/client-gui/assets/icon-256.png"


class CheckFailed(Exception):
    """A diagnostic that contains no child output or local paths."""


def regular(root, name, executable=False):
    path = root.absolute()
    # Do not follow an extracted symlink, even in a parent such as usr/bin.
    for part in Path(name).parts:
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise CheckFailed(f"Expected a directory above {name}.")
        path /= part
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not info.st_size:
        raise CheckFailed(f"Expected a nonempty regular file for {name}.")
    if executable and not os.access(path, os.X_OK):
        raise CheckFailed(f"Missing execute permission for {name}.")
    return path


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def compare(root, name, original, executable=False):
    path = regular(root, name, executable)
    if digest(path) != digest(original):
        raise CheckFailed(f"Packaged bytes differ for {name}.")
    return path


def probe(path, program, version, flag):
    label = f"{path.name} {flag}"
    with tempfile.TemporaryDirectory() as work:
        env = {"HOME": work, "TMPDIR": work, "XDG_CONFIG_HOME": work, "PATH": "/usr/bin:/bin"}
        with subprocess.Popen(
            [path, flag], cwd=work, env=env, start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as child:
            try:
                output, _ = child.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                # A launcher may still be waiting on a child in its process group.
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                raise CheckFailed(f"{label} timed out.") from None
        if child.returncode or any(Path(work).iterdir()):
            raise CheckFailed(f"{label} failed or wrote files.")
    lines = output.splitlines()
    identity = f"{program} {version}".encode()
    if flag == "--version":
        valid = lines == [identity]
    else:
        usage = f"Usage: {program} ".encode()
        valid = lines[:1] == [identity] and any(line.startswith(usage) for line in lines)
    if not valid:
        raise CheckFailed(f"Unexpected output from {label}.")


def check(deb, appimage, checked_root, launcher, version):
    programs = []
    for root in (deb, appimage):
        for name in (GUI, CLIENT):
            original = regular(checked_root, name)
            binary = compare(root, "usr/bin/" + name, original, executable=True)
            programs.append((binary, name))

    compare(deb, "usr/share/applications/mirage.desktop", DESKTOP)
    compare(deb, "usr/share/icons/hicolor/256x256/apps/mirage.png", ICON)
    compare(appimage, "mirage.png", ICON)
    entry = regular(appimage, "mirage.desktop")
    # appimagetool can append its own X-AppImage metadata.
    expected = [line for line in DESKTOP.read_bytes().splitlines() if line]
    actual = [line for line in entry.read_bytes().splitlines()
              if line and not line.startswith(b"X-AppImage-")]
    if actual != expected or not {b"Exec=mirage-client-gui", b"Icon=mirage"} <= set(expected):
        raise CheckFailed("Unexpected desktop launcher or icon.")
    app_run = compare(appimage, "AppRun", regular(launcher.parent, launcher.name), executable=True)
    programs.append((app_run, GUI))

    # Check both packages in full before running any extracted program.
    for path, program in programs:
        for flag in ("--version", "--help"):
            probe(path, program, version, flag)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deb", type=Path, required=True)
    parser.add_argument("--appimage", type=Path, required=True)
    parser.add_argument("--checked-root", type=Path, required=True)
    parser.add_argument("--launcher", type=Path, required=True)
    parser.add_argument("--expected-version", required=True)
    args = parser.parse_args(argv)
    try:
        check(args.deb, args.appimage, args.checked_root, args.launcher, args.expected_version)
    except CheckFailed as error:
        parser.exit(1, f"Linux desktop check failed. {error}\n")
    except OSError:
        parser.exit(1, "Linux desktop check failed. Cannot read or run a required file.\n")
    print("Verified Debian and AppImage files, help and version output.")


if __name__ == "__main__":
    main()
