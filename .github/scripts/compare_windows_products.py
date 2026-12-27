"""Compare two trusted Windows desktop build directories without running any product."""

import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys


PRODUCTS = ("mirage-client-gui.exe", "mirage-client.exe")
PORTABLE = (*PRODUCTS, "mirage-bridge.exe", "mirage-keygen.exe", "mirage-setup.exe")
MAX_SIZE = 256 * 1024 * 1024
CHUNK = 256 * 1024


def require(ok):
    if not ok:
        raise ValueError("Invalid Windows desktop build inputs")


def regular(path, directory=False):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
    require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    return info


def read(stream, count):
    data = stream.read(count)
    require(len(data) == count)
    return data


def timestamp(stream, size):
    """Check the x64 executable headers and on-disk section bounds only."""
    dos = read(stream, 64)
    offset = struct.unpack_from("<I", dos, 60)[0]
    require(dos[:2] == b"MZ" and 64 <= offset <= size - 24)
    stream.seek(offset)
    signature, machine, sections, stamp, optional, flags = struct.unpack("<4sHHI8xHH", read(stream, 24))
    require(signature == b"PE\0\0" and machine == 0x8664 and 1 <= sections <= 96)
    require(flags & 0x0002 and not flags & 0x2100)  # executable, neither DLL nor 32-bit
    end = offset + 24 + optional + sections * 40
    require(optional >= 112 and end <= size)
    header = read(stream, optional)
    image_size, headers_size = struct.unpack_from("<II", header, 56)
    directories = struct.unpack_from("<I", header, 108)[0]
    require(header[:2] == b"\x0b\x02" and 112 + directories * 8 <= optional)
    require(end <= headers_size <= min(size, image_size))
    backed = False
    for _ in range(sections):
        length, start = struct.unpack_from("<II", read(stream, 40), 16)
        if length:
            require(headers_size <= start and start + length <= size)
            backed = True
    require(backed)
    stream.seek(0)
    return offset + 8, stamp


def compare_product(left, right):
    paths = (left, right)
    inputs = [regular(p) for p in paths]
    require(not os.path.samestat(*inputs))
    sizes = [info.st_size for info in inputs]
    require(all(0 < n <= MAX_SIZE for n in sizes))
    digests = [hashlib.sha256(), hashlib.sha256()]
    differences = abs(sizes[0] - sizes[1])
    with left.open("rb") as a, right.open("rb") as b:
        streams = (a, b)
        fields = [timestamp(f, n) for f, n in zip(streams, sizes)]
        for pos in range(0, max(sizes), CHUNK):
            x, y = (read(f, min(CHUNK, max(0, n - pos))) for f, n in zip(streams, sizes))
            digests[0].update(x)
            digests[1].update(y)
            if x != y:
                differences += sum(i != j for i, j in zip(x, y))
        for path, stream, before in zip(paths, streams, inputs):
            for after in (os.fstat(stream.fileno()), regular(path)):
                require(os.path.samestat(before, after) and before.st_size == after.st_size
                        and before.st_mtime_ns == after.st_mtime_ns)

    # Only exclude a timestamp if the two fields occupy the very same bytes.
    outside = differences
    if fields[0][0] == fields[1][0]:
        stamps = [struct.pack("<I", stamp) for _, stamp in fields]
        outside -= sum(i != j for i, j in zip(*stamps))
    first, second = ({"bytes": n, "sha256": h.hexdigest(), "coff_timestamp": stamp}
                     for n, h, (_, stamp) in zip(sizes, digests, fields))
    return {"first": first, "second": second, "exact": differences == 0,
            "differing_bytes": differences, "differing_bytes_outside_coff_timestamp": outside,
            "only_coff_timestamp_differs": differences > 0 and outside == 0}


def compare(first: Path, second: Path, *, portable=False):
    names = PORTABLE if portable else PRODUCTS
    for directory in (first.absolute(), second.absolute()):
        require(not directory.anchor.startswith(("\\\\", "//")))
        for part in (*reversed(directory.parents), directory):
            regular(part, directory=True)
        require({entry.name for entry in directory.iterdir()} == set(names))
    products = {name: compare_product(first / name, second / name) for name in names}
    return {"schema_version": 1, "exact": all(p["exact"] for p in products.values()), "products": products}


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    portable = bool(args) and args[0] == "--portable"
    if portable:
        args = args[1:]
    if len(args) != 2:
        print("Usage: compare_windows_products.py [--portable] FIRST_DIR SECOND_DIR", file=sys.stderr)
        return 2
    try:
        report = compare(Path(args[0]), Path(args[1]), portable=portable)
    except (ValueError, OSError):
        print("Expected two stable local Windows x64 desktop build directories.", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["exact"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
