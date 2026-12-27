"""Exercise the desktop comparison using inert synthetic file contents only."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import stat
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import compare_windows_products as products


GUI, CLIENT = "mirage-client-gui.exe", "mirage-client.exe"


def image(stamp=0x01020304, offset=128):
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, offset)
    struct.pack_into("<4sHHI8xHH", data, offset, b"PE\0\0", 0x8664, 1, stamp, 240, 0x22)
    optional = offset + 24
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<II", data, optional + 56, 8192, 512)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<II", data, optional + 240 + 16, 512, 512)
    data[512:519] = b"private"
    return data


class WindowsProductTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.a, self.b = root / "first", root / "second"
        for folder in (self.a, self.b):
            folder.mkdir()
            (folder / GUI).write_bytes(image())
            (folder / CLIENT).write_bytes(image(0))

    def cli(self, expected, *options):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = products.main([*options, str(self.a), str(self.b)])
        self.assertEqual(code, expected, err.getvalue())
        for value in ("private", self.a.parent.name):
            self.assertNotIn(value, out.getvalue() + err.getvalue())
        if expected == 2:
            self.assertFalse(out.getvalue())
            return
        self.assertFalse(err.getvalue())
        return json.loads(out.getvalue())

    def test_exact_file_hashes_sizes_and_unsigned_timestamps(self):
        report = self.cli(0)
        self.assertTrue(report["exact"])
        self.assertEqual(set(report["products"]), {GUI, CLIENT})
        for name, stamp in ((GUI, 0x01020304), (CLIENT, 0)):
            entry = report["products"][name]
            self.assertEqual(entry["first"], entry["second"])
            self.assertEqual(entry["first"], {"bytes": 1024, "sha256": hashlib.sha256(image(stamp)).hexdigest(),
                                              "coff_timestamp": stamp})
            self.assertEqual(entry["differing_bytes"], 0)
            self.assertEqual(entry["differing_bytes_outside_coff_timestamp"], 0)
            self.assertFalse(entry["only_coff_timestamp_differs"])

    def test_portable_requires_all_five_programs(self):
        extra = ("mirage-bridge.exe", "mirage-setup.exe", "mirage-keygen.exe")
        self.cli(2, "--portable")
        for directory in (self.a, self.b):
            for exe in extra:
                (directory / exe).write_bytes(image())
        self.cli(2)
        same = self.cli(0, "--portable")
        self.assertEqual(set(same["products"]), {GUI, CLIENT, *extra})
        for exe in extra:
            with self.subTest(name=exe):
                changed = self.b / exe
                changed.write_bytes(image(stamp=1))
                report = self.cli(1, "--portable")
                self.assertFalse(report["products"][exe]["exact"])
                changed.unlink()
                self.cli(2, "--portable")
                changed.write_bytes(image())

    def test_same_product_cannot_supply_both_builds(self):
        with self.assertRaises(ValueError):
            products.compare(self.a, self.a)
        (self.b / CLIENT).unlink()
        (self.b / CLIENT).hardlink_to(self.a / CLIENT)
        self.cli(2)

    def test_timestamp_only_changes_count_actual_bytes_and_leave_both_files_intact(self):
        candidate = image(0xFF020300)
        (self.b / GUI).write_bytes(candidate)
        with patch.object(products, "CHUNK", 137):  # Split the timestamp across reads.
            report = self.cli(1)
        row = report["products"][GUI]
        self.assertFalse(report["exact"])
        self.assertTrue(report["products"][CLIENT]["exact"])
        self.assertEqual(row["second"]["coff_timestamp"], 0xFF020300)
        self.assertEqual(row["differing_bytes"], 2)
        self.assertTrue(row["only_coff_timestamp_differs"])
        self.assertEqual(row["differing_bytes_outside_coff_timestamp"], 0)
        self.assertEqual((self.b / GUI).read_bytes(), candidate)
        self.assertEqual((self.a / GUI).read_bytes(), image())

    def test_outside_differences_and_unmatched_tail_are_symmetric(self):
        candidate = image(0xFF000000)
        candidate[-1] = 9
        (self.b / CLIENT).write_bytes(candidate + b"extra")
        for a, b in ((self.a, self.b), (self.b, self.a)):
            with patch.object(products, "CHUNK", 256):
                row = products.compare(a, b)["products"][CLIENT]
            self.assertEqual(row["differing_bytes"], 7)
            self.assertEqual(row["differing_bytes_outside_coff_timestamp"], 6)
            self.assertFalse(row["only_coff_timestamp_differs"])

    def test_relocated_field_does_not_hide_any_difference(self):
        (self.b / GUI).write_bytes(image(99, offset=144))
        row = self.cli(1)["products"][GUI]
        self.assertEqual(row["differing_bytes_outside_coff_timestamp"], row["differing_bytes"])
        self.assertFalse(row["only_coff_timestamp_differs"])

    def test_bad_format_architecture_and_section_bounds(self):
        pe, opt, section = 128, 152, 392
        for offset, fmt, value in (
            (0, "H", 0), (60, "I", 3), (60, "I", 2**32 - 1), (pe, "I", 0), (pe + 4, "H", 0x14C),
            (pe + 6, "H", 0), (pe + 6, "H", 97), (pe + 20, "H", 64), (pe + 20, "H", 1024),
            (pe + 22, "H", 0), (pe + 22, "H", 0x2002), (pe + 22, "H", 0x102),
            (opt, "H", 0x10B), (opt + 56, "I", 0), (opt + 60, "I", 128), (opt + 108, "I", 17),
            (section + 16, "I", 0), (section + 16, "I", 513), (section + 20, "I", 400),
        ):
            with self.subTest(offset=offset, value=value):
                data = image()
                struct.pack_into("<" + fmt, data, offset, value)
                (self.b / GUI).write_bytes(data)
                self.cli(2)
        for length in (0, 63, 130, 1023):
            (self.b / GUI).write_bytes(image()[:length])
            self.cli(2)

    def test_missing_extra_nonregular_and_oversized_inputs(self):
        extra = self.b / "unexpected"
        extra.mkdir()
        self.cli(2)
        extra.rmdir()
        (self.b / CLIENT).unlink()
        self.cli(2)
        (self.b / CLIENT).mkdir()
        self.cli(2)
        with patch.object(products, "MAX_SIZE", 512), patch.object(Path, "open", side_effect=AssertionError):
            self.cli(2)

    def test_symlinks_and_windows_reparse_points_fail_before_open(self):
        real = Path.lstat
        for target, mode, attributes in ((self.a, stat.S_IFLNK, 0), (self.a / GUI, stat.S_IFLNK, 0),
                                         (self.a, stat.S_IFDIR, 0x400), (self.a / GUI, stat.S_IFREG, 0x400)):
            def lstat(path):
                if path == target:
                    return SimpleNamespace(st_mode=mode, st_file_attributes=attributes)
                return real(path)

            with patch.object(Path, "lstat", lstat), patch.object(Path, "open", side_effect=AssertionError):
                self.cli(2)


if __name__ == "__main__":
    unittest.main()
