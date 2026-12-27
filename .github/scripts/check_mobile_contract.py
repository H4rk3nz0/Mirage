"""Check a packed Mirage mobile kit offline against its source checkout."""

import argparse
import hashlib
import plistlib
import tarfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from xml.parsers.expat import ExpatError

from validate_release import archive_members, manifest


ROOT = Path(__file__).resolve().parents[2]
PLIST = "Mirage.xcframework/Info.plist"
SLICES = {"ios-arm64": None, "ios-arm64-simulator": "simulator"}
LIBRARY = "libmirage_mobile_ffi.a"
MAX_PLIST = 1024 * 1024
KITS = manifest("local")


def sha256(stream):
    digest = hashlib.sha256()
    while block := stream.read(1024 * 1024):
        digest.update(block)
    return digest.digest()


class UniqueDict(dict):
    def __setitem__(self, key, value):
        if key in self:
            raise ValueError("duplicate XCFramework plist key")
        super().__setitem__(key, value)


def check_plist(data):
    if len(data) > MAX_PLIST:
        raise ValueError("oversized XCFramework plist")
    try:
        info = plistlib.loads(data, dict_type=UniqueDict)
    except (plistlib.InvalidFileException, ExpatError, ValueError, TypeError,
            IndexError, OverflowError, RecursionError) as error:
        raise ValueError("invalid XCFramework plist") from error
    if (not isinstance(info, dict) or info.get("CFBundlePackageType") != "XFWK"
            or info.get("XCFrameworkFormatVersion") != "1.0"):
        raise ValueError("wrong XCFramework package type or format")
    entries = info.get("AvailableLibraries")
    if not isinstance(entries, list) or len(entries) != len(SLICES):
        raise ValueError("expected device and simulator slices")
    missing = set(SLICES)
    for entry in entries:
        name = entry.get("LibraryIdentifier") if isinstance(entry, dict) else None
        if not isinstance(name, str) or name not in missing:
            raise ValueError("unknown or duplicate XCFramework slice")
        missing.remove(name)
        if (entry.get("LibraryPath") != LIBRARY or entry.get("BinaryPath", LIBRARY) != LIBRARY
                or entry.get("HeadersPath") != "Headers"
                or entry.get("SupportedArchitectures") != ["arm64"]
                or entry.get("SupportedPlatform") != "ios"
                or entry.get("SupportedPlatformVariant") != SLICES[name]
                or (SLICES[name] is None and "SupportedPlatformVariant" in entry)):
            raise ValueError(f"wrong XCFramework metadata for {name}")


def check_kit(platform, path, checked_root=None):
    suffix = "android.tar.gz" if platform == "android" else "ios-xcframework.zip"
    required = KITS[f"mirage-local-{suffix}"]
    files = archive_members(path)
    if missing := required - files:
        raise ValueError(f"missing or empty: {', '.join(sorted(missing))}")
    for name in files - required:
        if name.startswith("jniLibs/") or name.endswith((".so", ".a", ".h", ".kt", ".swift")):
            raise ValueError(f"unexpected mobile kit file: {name}")

    # Only open known members. No archive paths are extracted or executed.
    def inspect(raw, opener, member):
        name = str(PurePosixPath(raw.replace("\\", "/")))
        if name not in required:
            return
        if name == PLIST:
            with opener(member) as stream:
                check_plist(stream.read(MAX_PLIST + 1))
            return
        if name.endswith((".so", ".a")):
            if checked_root is None:
                return
            source = checked_root / name
        elif name.startswith("README-"):
            source = ROOT / "docs" / f"building-{platform}.md"
        else:
            source = ROOT / "bindings" / platform / PurePosixPath(name).name
        with opener(member) as stream, source.open("rb") as original:
            if sha256(stream) != sha256(original):
                raise ValueError(f"packaged bytes differ: {name}")

    if platform == "android":
        with tarfile.open(path, "r:gz") as archive:
            for member in archive:
                if member.isfile():
                    inspect(member.name, archive.extractfile, member)
    else:
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                if not member.is_dir():
                    inspect(member.filename, archive.open, member)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("android", "ios"))
    parser.add_argument("archive", type=Path)
    parser.add_argument("--checked-root", type=Path,
                        help="compare libraries with the checked jniLibs or Mirage.xcframework in this directory")
    args = parser.parse_args(argv)
    try:
        check_kit(args.platform, args.archive, args.checked_root)
    except (ValueError, OSError, EOFError, RuntimeError, zipfile.BadZipFile,
            tarfile.TarError, zlib.error) as error:
        parser.exit(1, f"Mobile kit check failed: {error}\n")
    native = "matched checked libraries" if args.checked_root else "native library bytes unchecked"
    print(f"Verified {args.platform} kit layout and sources ({native}).")


if __name__ == "__main__":
    main()
