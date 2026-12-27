"""Check release contents before checksums, attestations, or publication."""

import argparse
import gzip
import stat
import tarfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath, PureWindowsPath


def manifest(tag):
    """Map expected asset names to required, nonempty archive members."""
    cli = {"mirage-bridge", "mirage-client", "mirage-keygen", "mirage-publish", "mirage-setup"}
    gui = {"mirage-client-gui", "mirage-client"}
    mac = ("x86_64-apple-darwin", "aarch64-apple-darwin")
    windows = "x86_64-pc-windows-msvc"
    assets = {}
    for target in (
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "armv7-unknown-linux-musleabihf",
        "arm-unknown-linux-musleabihf",
        "arm-unknown-linux-musleabi",
        *mac,
    ):
        assets[f"{target}.tar.gz"] = cli
    for target in ("x86_64-unknown-linux-gnu", *mac):
        assets[f"{target}-gui.tar.gz"] = gui
    for suffix, binaries in (("", cli), ("-gui", gui)):
        assets[f"{windows}{suffix}.zip"] = {name + ".exe" for name in binaries} | {"wintun.dll"}
    for installer in ("amd64.deb", "x86_64.AppImage", "x86_64.msi", *(f"{t}.dmg" for t in mac)):
        assets[installer] = set()

    assets["android.tar.gz"] = {
        "MirageVpn.kt", "MirageVpnService.kt", "README-android.md",
        *(f"jniLibs/{abi}/libmirage_mobile_ffi.so" for abi in ("arm64-v8a", "armeabi-v7a", "x86_64")),
    }
    assets["ios-xcframework.zip"] = {
        "PacketTunnelProvider.swift", "README-ios.md", "Mirage.xcframework/Info.plist",
        *(f"Mirage.xcframework/{part}/{file}"
          for part in ("ios-arm64", "ios-arm64-simulator")
          for file in ("libmirage_mobile_ffi.a", "Headers/mirage.h")),
    }
    return {f"mirage-{tag}-{name}": members for name, members in assets.items()}


def archive_members(path):
    seen = set()
    files = set()

    def record(raw, size):
        name = PurePosixPath(raw.replace("\\", "/"))
        if name.is_absolute() or PureWindowsPath(raw).drive or ".." in name.parts or not name.parts:
            raise ValueError(f"invalid member name {raw!r}")
        key = str(name)
        if key in seen:
            raise ValueError(f"duplicate member {key}")
        seen.add(key)
        if size:
            files.add(key)
        return key

    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                if member.is_dir():
                    continue
                # Windows ZIP writers may omit the Unix file type entirely.
                if member.create_system == 3 and stat.S_IFMT(member.external_attr >> 16) not in (0, stat.S_IFREG):
                    raise ValueError(f"unexpected non-file member {member.filename}")
                record(member.filename, member.file_size)
            corrupt = archive.testzip()
            if corrupt is not None:
                raise ValueError(f"CRC check failed for {corrupt}")
            return files

    with gzip.open(path) as stream, tarfile.open(fileobj=stream, mode="r:") as archive:
        for member in archive:
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"unexpected non-file member {member.name}")
            name = record(member.name, member.size)
            if name.startswith("mirage-") and not member.mode & 0o111:
                raise ValueError(f"{name} has no executable bit")
        # Tar ends before the gzip trailer. Read to EOF to check the CRC too.
        while stream.read(65536):
            pass
        return files


def check_installer(path, size):
    """Catch mislabeled or truncated containers without installing them."""
    with path.open("rb") as stream:
        header = stream.read(72)
        if path.suffix == ".deb":
            # dpkg-deb emits debian-binary as the first ar member.
            valid = (size > 72 and header.startswith(b"!<arch>\ndebian-binary")
                     and header[68:72] == b"2.0\n")
        elif path.suffix == ".AppImage":
            # The Linux job uses the x86_64 type 2 runtime.
            valid = (size > 64 and header.startswith(b"\x7fELF\x02\x01")
                     and header[8:11] == b"AI\x02" and header[18:20] == b"\x3e\x00")
        elif path.suffix == ".msi":
            valid = (size > 512 and size % 512 == 0
                     and header.startswith(bytes.fromhex("d0cf11e0a1b11ae1")))
        elif path.suffix == ".dmg":
            # UDZO images end with a 512-byte UDIF trailer.
            stream.seek(max(0, size - 512))
            valid = size > 512 and stream.read(4) == b"koly"
        else:
            raise ValueError(f"unrecognized installer type {path.suffix}")
        if not valid:
            raise ValueError(f"invalid or truncated {path.suffix} container")


def validate(tag, directory):
    expected = manifest(tag)
    try:
        entries = {p.name for p in directory.iterdir()}
    except OSError as error:
        return [f"Cannot list release directory {directory}: {error}"]
    unexpected = entries - expected.keys()
    errors = [f"Unexpected release asset: {name}" for name in sorted(unexpected)]
    for name, required in expected.items():
        path = directory / name
        try:
            info = path.lstat() if name in entries else None
            if info is None or not stat.S_ISREG(info.st_mode) or not info.st_size:
                errors.append(f"Missing or empty release asset: {name}")
            elif required:
                missing = required - archive_members(path)
                if missing:
                    errors.append(f"{name} missing or empty: {', '.join(sorted(missing))}")
            else:
                check_installer(path, info.st_size)
        # zipfile reports encrypted or unsupported members as RuntimeError
        # subclasses. Keep checking the remaining assets in either case.
        except (OSError, EOFError, tarfile.TarError, zipfile.BadZipFile, zlib.error,
                RuntimeError, ValueError) as error:
            errors.append(f"Cannot verify {name}: {error}")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    errors = validate(args.tag, args.directory)
    for error in errors:
        message = error.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::error::{message}")
    if errors:
        return 1
    print(f"Verified all {len(manifest(args.tag))} assets for {args.tag}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
