"""Create a Windows release ZIP with a fixed member layout and verify its payload."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import zipfile
import zlib

from validate_release import manifest


TARGET = "x86_64-pc-windows-msvc"
MEMBERS = {
    kind: sorted(manifest("local")[f"mirage-local-{TARGET}{suffix}.zip"])
    for kind, suffix in (("cli", ""), ("gui", "-gui"))
}
DATE = (1980, 1, 1, 0, 0, 0)
LEVEL = 9


def regular(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or not info.st_size
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("Expected a nonempty regular file")
    return info.st_size


def attributes(name):
    return (stat.S_IFREG | (0o755 if name.endswith(".exe") else 0o644)) << 16


def names(kind, dest):
    if kind not in MEMBERS or dest.suffix != ".zip":
        raise ValueError("Unexpected Windows package")
    return MEMBERS[kind]


def digest(stream):
    result = hashlib.sha256()
    while block := stream.read(1024 * 1024):
        result.update(block)
    return result.hexdigest()


def verify(kind, root, dest):
    expected = names(kind, dest)
    regular(dest)
    with zipfile.ZipFile(dest) as archive:
        if archive.namelist() != expected or archive.comment:
            raise ValueError("Unexpected Windows ZIP contents")
        for entry in archive.infolist():
            name = entry.filename
            if (entry.orig_filename != name or entry.date_time != DATE or entry.create_system != 3
                    or entry.external_attr != attributes(name) or entry.extra or entry.comment
                    or entry.compress_type != zipfile.ZIP_DEFLATED or entry.flag_bits):
                raise ValueError("Unexpected Windows ZIP metadata")
            original = root / name
            if regular(original) != entry.file_size:
                raise ValueError("Windows ZIP member size differs")
            with archive.open(entry) as packed, original.open("rb") as source:
                if digest(packed) != digest(source):
                    raise ValueError("Windows ZIP member bytes differ")


def package(kind, root, dest):
    expected = names(kind, dest)
    if dest.exists() or dest.is_symlink():
        raise FileExistsError("Destination already exists")
    for name in expected:
        regular(root / name)
    # Keep the final name absent until the archive has been checked. A hard
    # link on the same volume fails if another process created that name.
    with tempfile.TemporaryDirectory(dir=dest.parent) as work:
        staged = Path(work) / "checked.zip"
        with zipfile.ZipFile(staged, "x") as archive:
            for name in expected:
                info = zipfile.ZipInfo(name, DATE)
                info.create_system = 3
                info.external_attr = attributes(name)
                archive.writestr(info, (root / name).read_bytes(),
                                 compress_type=zipfile.ZIP_DEFLATED, compresslevel=LEVEL)
        verify(kind, root, staged)
        os.link(staged, dest)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=sorted(MEMBERS))
    parser.add_argument("--checked-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        package(args.kind, args.checked_root, args.output)
        with args.output.open("rb") as stream:
            identity = digest(stream)
    except (ValueError, OSError, RuntimeError, EOFError, zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error):
        parser.exit(1, "Windows ZIP creation or verification failed. Check inputs and use a new output path.\n")
    print(json.dumps({"schema_version": 1, "kind": args.kind, "archive_sha256": identity,
                      "compression": "deflate", "level": LEVEL, "zlib": zlib.ZLIB_RUNTIME_VERSION},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
