"""Portable desktop packaging checks using synthetic files, no native builders."""

import io
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

from check_desktop_archive import TARGETS, check_archive


LINUX = "x86_64-unknown-linux-gnu"
MAC = "x86_64-apple-darwin"
ARM = "aarch64-apple-darwin"
WINDOWS = "x86_64-pc-windows-msvc"
CLIENT = "mirage-client"
GUI = "mirage-client-gui"


class DesktopArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.outputs = self.root / "checked originals"
        self.outputs.mkdir()
        self.unix = [(CLIENT, b"client"), (GUI, b"window")]
        self.windows = [(name + ".exe", data) for name, data in self.unix] + [("wintun.dll", b"driver")]
        for name, data in self.unix + self.windows:
            (self.outputs / name).write_bytes(data)

    def package(self, target, rows, special=None):
        archive = self.root / f"mirage-v1.2.3-{target}-gui.{TARGETS[target][0]}"
        if target == WINDOWS:
            with zipfile.ZipFile(archive, "w") as output:
                for name, data in rows:
                    entry = zipfile.ZipInfo(name)
                    entry.create_system = 0
                    entry.external_attr = 0x20  # Windows archive bit, no Unix type.
                    if name == special:
                        entry.create_system = 3
                        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
                    output.writestr(entry, data)
        else:
            with tarfile.open(archive, "w:gz") as output:
                for name, data in rows:
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    entry.mode = 0o644 if special == name else 0o755
                    if special == "link" and name == CLIENT:
                        entry.type = tarfile.SYMTYPE
                        entry.linkname = GUI
                        entry.size = 0
                    output.addfile(entry, io.BytesIO(data))
        return archive

    def test_all_release_desktop_targets(self):
        self.assertEqual(set(TARGETS), {LINUX, MAC, ARM, WINDOWS})
        for target in TARGETS:
            with self.subTest(target=target):
                rows = self.windows if target == WINDOWS else self.unix
                archive = self.package(target, reversed(rows))
                check_archive(target, archive, self.outputs)

    def test_same_length_replacements_including_wintun_are_rejected(self):
        for target, rows in ((MAC, self.unix), (WINDOWS, self.windows)):
            for index, (name, original) in enumerate(rows):
                altered = list(rows)
                altered[index] = (name, original[:-1] + b"!")
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "packaged bytes differ"):
                    check_archive(target, self.package(target, altered), self.outputs)

    def test_rejects_missing_empty_extra_duplicate_and_nested_members(self):
        for target, rows in ((LINUX, self.unix), (WINDOWS, self.windows)):
            name, data = rows[0]
            for invalid in (
                rows[:-1], [(name, b""), *rows[1:]], rows + [("extra", b"")],
                rows + [("extra", data)], rows + [rows[0]], rows + [("../outside", data)],
                [("nested/" + name, data), *rows[1:]],
            ):
                with self.subTest(target=target, rows=invalid), warnings.catch_warnings():
                    warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
                    with self.assertRaises(ValueError):
                        check_archive(target, self.package(target, invalid), self.outputs)
        self.assertFalse((self.root / "outside").exists())

    def test_requires_regular_files_and_executable_tar_members(self):
        for target, rows, special in (
            (LINUX, self.unix, CLIENT), (ARM, self.unix, "link"), (WINDOWS, self.windows, GUI + ".exe"),
        ):
            with self.subTest(target=target, special=special), self.assertRaisesRegex(ValueError, "regular"):
                check_archive(target, self.package(target, rows, special), self.outputs)

    def test_swapped_mac_output_and_unknown_target_or_format(self):
        archive = self.package(ARM, self.unix)
        other = self.root / MAC
        other.mkdir()
        for name, data in self.unix:
            (other / name).write_bytes(data[::-1])
        with self.assertRaisesRegex(ValueError, "packaged bytes differ"):
            check_archive(ARM, archive, other)
        with self.assertRaisesRegex(ValueError, "target format"):
            check_archive(WINDOWS, archive, self.outputs)
        with self.assertRaisesRegex(ValueError, "unknown desktop target"):
            check_archive("x86_64-unknown-linux-musl", archive, self.outputs)

    def test_missing_original_and_truncated_archive_fail_in_cli(self):
        script = Path(__file__).with_name("check_desktop_archive.py").resolve()
        for target, rows in ((LINUX, self.unix), (WINDOWS, self.windows)):
            archive = self.package(target, rows)
            command = [sys.executable, "-B", str(script), target, archive.name,
                       "--checked-root", self.outputs.name]
            for scenario, code in (("success", 0), ("truncated", 1), ("missing", 1)):
                if scenario == "truncated":
                    archive.write_bytes(archive.read_bytes()[:-5])
                if scenario == "missing":
                    self.package(target, rows)
                    (self.outputs / rows[-1][0]).unlink()
                with self.subTest(target=target, scenario=scenario):
                    result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, code, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertFalse((self.root / rows[0][0]).exists())


if __name__ == "__main__":
    unittest.main()
