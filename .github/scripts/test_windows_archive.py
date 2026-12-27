"""Windows release ZIP checks using only inert files in private temporary roots."""

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from check_desktop_archive import check_archive
from validate_release import archive_members, manifest
from windows_archive import package, verify


TARGET = "x86_64-pc-windows-msvc"
LAYOUTS = {
    "cli": {"mirage-bridge.exe", "mirage-client.exe", "mirage-keygen.exe",
            "mirage-publish.exe", "mirage-setup.exe", "wintun.dll"},
    "gui": {"mirage-client-gui.exe", "mirage-client.exe", "wintun.dll"},
}
INVALID = (OSError, ValueError)


class WindowsArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.root = self.originals("checked binaries")

    def originals(self, name, rebuilt=False):
        root = self.directory / name
        root.mkdir()
        # Both programs and unrelated build products can share a Cargo output
        # directory. Only manifest members should enter either archive.
        names = LAYOUTS["cli"] | LAYOUTS["gui"] | {"unrelated.pdb"}
        for filename in sorted(names, reverse=rebuilt):
            path = root / filename
            path.write_bytes((b"fixture " + filename.encode("ascii")) * 16)
            stamp = 1_600_000_000 if rebuilt else 1_000_000_000
            os.utime(path, (stamp, stamp))
            if rebuilt:
                # Windows maps this to the read-only attribute.
                self.addCleanup(path.chmod, 0o600)
                path.chmod(0o444)
            else:
                path.chmod(0o600)
        return root

    def test_repeatable_from_independent_roots_with_different_metadata(self):
        second = self.originals("rebuilt elsewhere", rebuilt=True)
        for kind in LAYOUTS:
            with self.subTest(kind=kind):
                first_zip = self.directory / f"first {kind}.zip"
                second_zip = self.directory / f"second {kind}.zip"
                package(kind, self.root, first_zip)
                package(kind, second, second_zip)
                self.assertEqual(first_zip.read_bytes(), second_zip.read_bytes())
                verify(kind, self.root, second_zip)
                verify(kind, second, first_zip)

    def test_command_line_layout_metadata_and_release_compatibility(self):
        script = Path(__file__).resolve().with_name("windows_archive.py")
        for kind, names in LAYOUTS.items():
            suffix = "-gui" if kind == "gui" else ""
            asset = f"mirage-local-{TARGET}{suffix}.zip"
            dest = self.directory / asset
            with self.subTest(kind=kind):
                result = subprocess.run(
                    [sys.executable, "-B", str(script), kind, "--checked-root", str(self.root),
                     "--output", str(dest)], cwd=self.directory, stdin=subprocess.DEVNULL,
                    capture_output=True, timeout=15, check=False,
                )
                self.assertEqual(result.returncode, 0)
                self.assertEqual(manifest("local")[asset], names)
                self.assertEqual(archive_members(dest), names)
                if kind == "gui":
                    check_archive(TARGET, dest, self.root)
                with zipfile.ZipFile(dest) as archive:
                    self.assertEqual(archive.namelist(), sorted(names))
                    self.assertEqual(archive.comment, b"")
                    for item in archive.infolist():
                        self.assertEqual(item.date_time, (1980, 1, 1, 0, 0, 0))
                        self.assertEqual(item.compress_type, zipfile.ZIP_DEFLATED)
                        self.assertEqual(item.create_system, 3)
                        mode = 0o755 if item.filename.endswith(".exe") else 0o644
                        self.assertEqual(item.external_attr >> 16, stat.S_IFREG | mode)
                        self.assertEqual(item.extra, b"")
                        self.assertEqual(item.comment, b"")
                        self.assertEqual(archive.read(item), (self.root / item.filename).read_bytes())

    def test_same_length_substitutions_including_wintun_fail(self):
        for kind, names in LAYOUTS.items():
            dest = self.directory / f"{kind}.zip"
            package(kind, self.root, dest)
            for name in sorted(names):
                with self.subTest(kind=kind, name=name):
                    original = self.root / name
                    payload = original.read_bytes()
                    original.write_bytes(payload[:-1] + bytes([payload[-1] ^ 1]))
                    with self.assertRaises(INVALID):
                        verify(kind, self.root, dest)
                    original.write_bytes(payload)
            verify(kind, self.root, dest)

    def test_failed_verification_cannot_leave_a_package(self):
        dest = self.directory / "rejected.zip"
        with patch("windows_archive.verify", side_effect=ValueError):
            with self.assertRaises(ValueError):
                package("gui", self.root, dest)
        self.assertFalse(dest.exists())

    def test_destination_created_during_verification_survives(self):
        dest = self.directory / "earlier.zip"

        def claimed(*args):
            verify(*args)
            dest.write_bytes(b"earlier build")

        with patch("windows_archive.verify", side_effect=claimed):
            with self.assertRaises(FileExistsError):
                package("cli", self.root, dest)
        self.assertEqual(dest.read_bytes(), b"earlier build")

    def test_release_jobs_keep_the_two_layouts_and_validate_before_upload(self):
        jobs = (Path(__file__).resolve().parents[1] / "workflows/release.yml").read_text(encoding="utf8")
        for name, kind in (("build", "cli"), ("gui", "gui")):
            with self.subTest(kind=kind):
                job = jobs.split(f"\n  {name}:\n", 1)[1].split("\n  # ---", 1)[0]
                creation = f'python .github/scripts/windows_archive.py {kind} --checked-root "$SRC"'
                self.assertEqual(job.count(creation), 1)
                self.assertNotIn("Compress-Archive", job)
                self.assertLess(job.index(creation), job.index("actions/upload-artifact"))
                self.assertLess(job.index("wintun.dll"), job.index(creation))
                if kind == "gui":
                    self.assertLess(job.index(creation), job.index("check_desktop_archive.py"))

    def test_missing_empty_and_nonregular_originals_fail(self):
        for kind, member in (("cli", "mirage-setup.exe"), ("gui", "wintun.dll")):
            dest = self.directory / f"{kind}.zip"
            package(kind, self.root, dest)
            source = self.root / member
            payload = source.read_bytes()
            source.unlink()
            for case in ("missing", "empty", "directory"):
                if case == "empty":
                    source.touch()
                elif case == "directory":
                    source.unlink()
                    source.mkdir()
                with self.subTest(kind=kind, case=case):
                    with self.assertRaises(INVALID):
                        verify(kind, self.root, dest)
                    with self.assertRaises(INVALID):
                        package(kind, self.root, self.directory / f"bad-{kind}-{case}.zip")
            source.rmdir()
            source.write_bytes(payload)

    def test_existing_destination_remains_intact(self):
        dest = self.directory / "existing.zip"
        dest.write_bytes(b"previous release")
        for kind in LAYOUTS:
            with self.subTest(kind=kind), self.assertRaises(INVALID):
                package(kind, self.root, dest)
            self.assertEqual(dest.read_bytes(), b"previous release")

    def test_rejects_wrong_layout_kind_or_extension(self):
        dest = self.directory / "cli.zip"
        package("cli", self.root, dest)
        with self.assertRaises(INVALID):
            verify("gui", self.root, dest)
        for kind, name in (("unknown", "unknown.zip"), ("gui", "wrong.tar.gz")):
            with self.subTest(kind=kind), self.assertRaises(INVALID):
                package(kind, self.root, self.directory / name)


if __name__ == "__main__":
    unittest.main()
