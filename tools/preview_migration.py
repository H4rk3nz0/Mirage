"""Review deprecated Mirage settings after a local, read-only configuration check.

Use a trusted directory containing the matching mirage-client or mirage-bridge.
Supply --signed-config PUBLIC_KEY SIGNATURE when the daemon requires signatures.
No file is rewritten. Exit 0 means no known action, 1 means review, 2 means
the preview is unavailable or the input was rejected.
"""

import argparse
import contextlib
import json
import os
import stat
import subprocess
import sys
import threading
from pathlib import Path


MAX_CONFIG = 16 * 1024 * 1024
MAX_SIDECAR = 64 * 1024
MAX_REPORT = 4096
TIMEOUT = 20


class Rejected(Exception):
    """Only fixed diagnostics may cross the output boundary."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's usual error text echoes rejected arguments.
        raise Rejected("Invalid arguments. See --help for usage.")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Rejected("Duplicate JSON field. Resolve the ambiguity before migration.")
        result[key] = value
    return result


def invalid_number(_):
    raise ValueError


def document(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_number)
    if not isinstance(value, dict):
        raise ValueError
    return value


def open_windows(path):
    """Permit parallel readers but deny writes and replacement during validation."""
    import ctypes as ct
    import msvcrt
    from ctypes import wintypes as wt

    kernel = ct.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
    create.restype = wt.HANDLE
    # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT.
    handle = create(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == wt.HANDLE(-1).value:
        raise OSError
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(wt.HANDLE(handle))
        raise
    return os.fdopen(fd, "rb", buffering=0)


def identity(info):
    if not stat.S_ISREG(info.st_mode):
        raise ValueError
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def local_path(path):
    path = path.absolute()
    if os.name == "nt" and str(path).startswith("\\\\"):
        raise Rejected("Use local files and a local daemon directory.")
    return path


@contextlib.contextmanager
def pinned(path, limit):
    """Return the file and exact bytes. Recheck the original before reporting."""
    path = local_path(path)
    initial = identity(path.lstat())
    if not 0 < initial[2] <= limit:
        raise Rejected("Expected a nonempty, bounded regular file.")
    if os.name == "nt":
        stream = open_windows(path)
    else:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        stream = os.fdopen(fd, "rb", buffering=0)
    with stream:
        def read():
            stream.seek(0)
            raw = stream.read(limit + 1)
            if (len(raw) != initial[2] or identity(os.fstat(stream.fileno())) != initial
                    or identity(path.lstat()) != initial):
                raise Rejected("Input changed. Retry with stable local files.")
            return raw

        raw = read()
        yield path, raw
        if read() != raw:
            raise Rejected("Input changed. Retry with stable local files.")


@contextlib.contextmanager
def linux_snapshot(raw):
    """Pass immutable bytes to the unsigned reader without a private disk copy."""
    import fcntl

    fd = os.memfd_create("mirage-preview", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    with os.fdopen(fd, "w+b") as stream:
        stream.write(raw)
        stream.seek(0)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                    | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        yield Path(f"/proc/self/fd/{fd}"), (fd,)


def execute(command, pass_fds):
    # The offline contract is one small report. Never echo stdout, stderr or
    # a subprocess exception. Bound both the bytes retained and elapsed time.
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, pass_fds=pass_fds,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as child:
        timer = threading.Timer(TIMEOUT, child.kill)
        timer.start()
        try:
            raw = child.stdout.read(MAX_REPORT + 1)
            if len(raw) > MAX_REPORT:
                child.kill()
                raise Rejected("Unexpected validation report.")
            if child.wait() != 0:
                raise Rejected("Offline validation failed. Check the file and signature policy.")
            return raw
        finally:
            timer.cancel()
            timer.join()


def validate(role, binary, path, signed, pass_fds):
    command = [binary, "--config", path, "--check-config", "--json"]
    if signed:
        command.extend(["--signed-config", *signed])
    raw = execute(command, pass_fds)
    result = document(raw)
    summary = result.get("summary")
    flags = ("padding", "stream_mux", "proteus")
    if (len(raw.splitlines()) != 1
            or set(result) != {"schema_version", "ok", "role", "signature_verified", "error", "summary"}
            or type(result["schema_version"]) is not int or result["schema_version"] != 1
            or result["ok"] is not True or result["role"] != role or result["error"] is not None
            or result["signature_verified"] is not bool(signed)
            or not isinstance(summary, dict) or set(summary) != {"listener_scope", *flags}
            or summary["listener_scope"] not in ("loopback", "wildcard", "hostname", "specific address")
            or any(type(summary[key]) is not bool for key in flags)):
        raise Rejected("Unexpected validation report. Use a matching build.")


def preview(role, binary_dir, config, signed):
    binary = local_path(binary_dir) / ("mirage-" + role + (".exe" if os.name == "nt" else ""))
    if os.name != "nt" and (signed or sys.platform != "linux" or not hasattr(os, "memfd_create")):
        # The signed reader rejects symlink paths such as /proc/self/fd/N.
        raise Rejected("Cannot pin these inputs here. Run the daemon's offline check with the same signature policy.")
    with contextlib.ExitStack() as stack:
        path, raw = stack.enter_context(pinned(config, MAX_CONFIG))
        sidecars = [stack.enter_context(pinned(p, MAX_SIDECAR))[0] for p in signed]
        inherited = ()
        if os.name != "nt":
            path, inherited = stack.enter_context(linux_snapshot(raw))
        validate(role, binary, path, sidecars, inherited)
        # For signed files, inspect the JSON only after the daemon verifies it.
        data = document(raw)
    return role == "bridge" and data.get("obfs_bind") is not None


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("role", choices=("client", "bridge"))
    parser.add_argument("binary_dir", type=Path, help="trusted daemon directory")
    parser.add_argument("config", type=Path)
    parser.add_argument("--signed-config", nargs=2, metavar=("PUBLIC_KEY", "SIGNATURE"),
                        action="append", type=Path)
    try:
        args = parser.parse_args(argv)
        if args.signed_config and len(args.signed_config) != 1:
            raise Rejected("Supply --signed-config at most once.")
        signed = args.signed_config[0] if args.signed_config else []
        review = preview(args.role, args.binary_dir, args.config, signed)
    except Rejected as error:
        print(f"Preview unavailable. {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError, AttributeError, subprocess.SubprocessError):
        print("Preview unavailable. Check the local files, JSON and daemon build.", file=sys.stderr)
        return 2
    if review:
        print("Review obfs_bind. The bridge ignores this field. Remove it from a separate copy and validate that copy.")
        if signed:
            print("The operator must sign the changed bytes before validating the replacement.")
        return 1
    print("Offline check passed. No known migration applies.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
