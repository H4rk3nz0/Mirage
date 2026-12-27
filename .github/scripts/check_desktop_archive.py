"""Compare a desktop release archive with the checked build outputs, without extraction."""

import argparse
import gzip
import hashlib
import stat
import tarfile
import zipfile
import zlib
from pathlib import Path

from validate_release import manifest


# Derive both the target list and the expected files from the release inventory.
TARGETS = {}
for asset, files in manifest("local").items():
    target, separator, suffix = asset.removeprefix("mirage-local-").partition("-gui.")
    if separator:
        TARGETS[target] = (suffix, files)


def sha256(stream):
    digest = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        digest.update(chunk)
    return digest.digest()


def check_archive(target, path, checked_root):
    if target not in TARGETS:
        raise ValueError("unknown desktop target")
    suffix, required = TARGETS[target]
    if not path.name.endswith("." + suffix) or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected a regular desktop archive of the target format")
    missing = set(required)

    def compare(name, size, opener, member):
        # Check the exact flat name before using it to look up a build output.
        if name not in missing:
            raise ValueError("unexpected or duplicate desktop archive member")
        missing.remove(name)
        source = checked_root / name
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or not size or info.st_size != size:
            raise ValueError(f"invalid or mismatched file size for {name}")
        with opener(member) as packed, source.open("rb") as original:
            if sha256(packed) != sha256(original):
                raise ValueError(f"packaged bytes differ for {name}")

    if suffix == "zip":
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                # Windows ZIP writers can omit Unix file type bits.
                kind = stat.S_IFMT(entry.external_attr >> 16)
                if (entry.is_dir() or entry.orig_filename != entry.filename
                        or entry.external_attr & 0x10 or kind not in (0, stat.S_IFREG)):
                    raise ValueError("expected a regular ZIP member")
                compare(entry.filename, entry.file_size, archive.open, entry)
    else:
        with gzip.open(path) as stream, tarfile.open(fileobj=stream, mode="r:") as archive:
            for entry in archive:
                if not entry.isfile() or not entry.mode & 0o111:
                    raise ValueError("expected an executable regular tar member")
                compare(entry.name, entry.size, archive.extractfile, entry)
            # Read through the gzip trailer to check its CRC and length.
            while chunk := stream.read(1024 * 1024):
                if chunk.strip(b"\0"):
                    raise ValueError("unexpected data after the tar payload")
    if missing:
        raise ValueError("missing desktop files: " + ", ".join(sorted(missing)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=sorted(TARGETS))
    parser.add_argument("archive", type=Path)
    parser.add_argument("--checked-root", required=True, type=Path,
                        help="directory holding the original executables and, on Windows, wintun.dll")
    args = parser.parse_args(argv)
    try:
        check_archive(args.target, args.archive, args.checked_root)
    except ValueError as error:
        parser.exit(1, f"Desktop archive check failed: {error}\n")
    except (OSError, EOFError, RuntimeError, zipfile.BadZipFile, tarfile.TarError, zlib.error):
        parser.exit(1, "Desktop archive check failed: unreadable archive or build output.\n")
    print(f"Verified desktop archive against checked build outputs for {args.target}.")


if __name__ == "__main__":
    main()
