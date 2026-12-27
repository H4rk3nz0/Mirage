"""Smoke-test the x86-64 CLI in a disposable, diskless Linux guest.

Supply the checked Windows QEMU distribution as qemu/, the Alpine
minirootfs as alpine.tar.gz and the Alpine virt kernel as boot/vmlinuz-virt
in --inputs. Takes a trusted preview archive. Never forwards guest text.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import tomllib

PROGRAMS = ("bridge", "client", "keygen", "publish", "setup")
DIGESTS = {
    "qemu/qemu-system-x86_64.exe": "c685be563d0e139596a8aa9ddb6be7236e205ab104b89a69a7798d1b319d11bc",
    "boot/vmlinuz-virt": "0c41150f2c75a1edf0456ffeb54880837fd9cba86cbf3a351c4a1c94b6ab7978",
    "alpine.tar.gz": "56e2810205c17a5dff78cdd7b2c2af4ccdef16f18d765d5bb0f527438b136676",
}

INIT = r"""#!/bin/sh
export PATH=/bin HOME=/work TERM=xterm-256color
unset NO_COLOR
busybox mount -t proc proc /proc || exit 1
cd /work || exit 1
printf 'RESULT linux %s %s\n' "$(busybox uname -m)" "$(busybox uname -r)"
check() {
    label=$1
    executable=$2
    program=$3
    kind=$4
    case "$kind" in
        wizard) printf '1\n' | "$executable" >/result 2>&1 ;;
        *) "$executable" "--$kind" </dev/null >/result 2>&1 ;;
    esac
    status=$?
    matched=0
    case "$kind" in
        help)
            busybox grep -qiF "usage: mirage-$program" /result && matched=1 ;;
        version)
            busybox grep -qxF "mirage-$program @VERSION@" /result && matched=1 ;;
        wizard)
            busybox grep -qF 'Choice' /result &&
            busybox grep -qF 'Bridge bind address' /result &&
            busybox grep -qF '0.0.0.0:443' /result && matched=1 ;;
    esac
    busybox grep -qF "$(printf '\033')" /result
    plain=$?
    empty=0
    if files=$(busybox ls -A /work) && [ -z "$files" ] &&
       files=$(busybox ls -A /tmp) && [ -z "$files" ]; then
        empty=1
    fi
    printf 'RESULT %s %s %s %s %s %s\n' "$label" "$kind" "$status" "$matched" "$plain" "$empty"
}
for name in bridge client keygen publish setup; do
    check "$name" /bin/mirage-"$name" "$name" help
    if [ "$name" != publish ]; then
        check "$name" /bin/mirage-"$name" "$name" version
    fi
done
check setup /bin/mirage-setup setup wizard
if [ -x /candidate/mirage-setup ]; then
    for kind in help version wizard; do
        check candidate /candidate/mirage-setup setup "$kind"
    done
fi
echo 'RESULT done'
busybox reboot -f
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def init_script(version):
    # The version is substituted into a shell command inside the guest.
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-(?:alpha|beta|rc)\.[0-9]+)?", version):
        raise ValueError("expected a release version without a leading v")
    return INIT.replace("@VERSION@", version).encode("ascii")


def initramfs(path, alpine, programs, script):
    # Linux unpacks the uncompressed newc format directly into RAM.
    with path.open("xb") as stream:
        def add(name, mode, data=b"", major=0, minor=0):
            filename = name.encode("ascii") + b"\0"
            header = (stream.tell() + 1, mode, 0, 0, 1, 0, len(data),
                      0, 0, major, minor, len(filename), 0)
            stream.write(b"070701" + b"".join(b"%08x" % x for x in header))
            for block in (filename, data):
                stream.write(block)
                stream.write(b"\0" * (-stream.tell() % 4))

        for name in ("bin", "lib", "dev", "proc", "tmp", "work", "candidate"):
            add(name, stat.S_IFDIR | 0o755)
        for name, major, minor in (("console", 5, 1), ("null", 1, 3),
                                   ("random", 1, 8), ("urandom", 1, 9)):
            add("dev/" + name, stat.S_IFCHR | 0o600, major=major, minor=minor)
        with tarfile.open(alpine) as rootfs:
            for name in ("bin/busybox", "lib/ld-musl-x86_64.so.1"):
                add(name, stat.S_IFREG | 0o755, rootfs.extractfile("./" + name).read())
        add("bin/sh", stat.S_IFLNK | 0o777, b"/bin/busybox")
        add("lib/libc.musl-x86_64.so.1", stat.S_IFLNK | 0o777, b"ld-musl-x86_64.so.1")
        add("init", stat.S_IFREG | 0o755, script)
        for name, data in programs.items():
            add(name, stat.S_IFREG | 0o755, data)
        add("TRAILER!!!", 0)


def review(output, candidate):
    expected = [(name, kind) for name in PROGRAMS for kind in ("help", "version")
                if (name, kind) != ("publish", "version")]
    expected.append(("setup", "wizard"))
    if candidate:
        expected.extend(("candidate", kind) for kind in ("help", "version", "wizard"))
    lines = [line for line in output.decode("ascii", "replace").splitlines()
             if line.startswith("RESULT ")]
    if len(lines) != len(expected) + 2 or lines[-1] != "RESULT done":
        return {"ok": False, "error": "missing guest results", "markers": len(lines)}
    kernel = re.fullmatch(r"RESULT linux x86_64 ([0-9.]{3,24}-[a-z0-9-]{2,24})", lines[0])
    if not kernel:
        return {"ok": False, "error": "unexpected guest kernel"}
    results = []
    for line, (name, kind) in zip(lines[1:-1], expected, strict=True):
        match = re.fullmatch(rf"RESULT {name} {kind} (\d{{1,3}}) ([01]) ([012]) ([01])", line)
        if not match:
            return {"ok": False, "error": "unexpected guest record"}
        status, matched, plain, empty = map(int, match.groups())
        ok = status == int(kind == "wizard") and matched == plain == empty == 1
        results.append({"name": name, "check": kind, "exit": status, "matched": bool(matched),
                        "plain": plain == 1, "empty": bool(empty), "ok": ok})
    return {"ok": all(r["ok"] for r in results), "kernel": kernel[1], "checks": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--candidate-sha256")
    parser.add_argument("--expected-version", help="archive version, defaults to the Cargo workspace")
    args = parser.parse_args()
    version = args.expected_version
    if version is None:
        with (Path(__file__).resolve().parents[1] / "Cargo.toml").open("rb") as manifest:
            version = tomllib.load(manifest)["workspace"]["package"]["version"]
    try:
        script = init_script(version)
    except ValueError as error:
        parser.error(str(error))
    if os.name != "nt":
        parser.error("the pinned QEMU build requires Windows")
    if bool(args.candidate) != bool(args.candidate_sha256):
        parser.error("supply the setup file and its SHA-256 together")
    root = args.inputs.resolve()
    for name, digest in DIGESTS.items():
        if sha((root / name).read_bytes()) != digest:
            parser.error("unexpected guest tool or OS image")
    archive = args.archive.read_bytes()
    if sha(archive) != args.archive_sha256:
        parser.error("unexpected archive digest")
    programs = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        if sorted(tar.getnames()) != ["mirage-" + name for name in PROGRAMS]:
            parser.error("expected five CLI programs")
        for entry in tar:
            if not entry.isfile() or not (entry.mode & 0o111) or entry.size > 50_000_000:
                parser.error("invalid executable")
            programs["bin/" + entry.name] = tar.extractfile(entry).read()
    if args.candidate:
        data = args.candidate.read_bytes()
        if sha(data) != args.candidate_sha256:
            parser.error("unexpected setup digest")
        programs["candidate/mirage-setup"] = data
    report = {"schema_version": 1, "guest": "Alpine 3.23.8 virt x86_64",
              "qemu": "11.2.0 Windows TCG", "inputs_sha256": DIGESTS,
              "expected_version": version,
              "archive_sha256": args.archive_sha256, "network": False, "disks": False,
              "programs_sha256": {key: sha(value) for key, value in programs.items()}}
    with tempfile.TemporaryDirectory(dir=root) as work:
        ramdisk = Path(work) / "init.cpio"
        initramfs(ramdisk, root / "alpine.tar.gz", programs, script)
        report["cpio_sha256"] = sha(ramdisk.read_bytes())
        cmd = [root / "qemu/qemu-system-x86_64.exe", "-L", root / "qemu/share",
               "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
               "-nic", "none", "-no-reboot", "-accel", "tcg", "-m", "512M", "-cpu", "max",
               "-kernel", root / "boot/vmlinuz-virt", "-initrd", ramdisk,
               "-append", "console=ttyS0 quiet panic=1 rdinit=/init"]
        try:
            proc = subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, capture_output=True,
                                  creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
            report.update(review(proc.stdout, bool(args.candidate)))
            report["qemu_exit"] = proc.returncode
            report["ok"] &= proc.returncode == 0
        except OSError:
            report.update(ok=False, error="unable to launch QEMU")
        except subprocess.TimeoutExpired:
            report.update(ok=False, error="timeout")
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
