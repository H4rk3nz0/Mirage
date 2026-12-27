"""Exercise release checks with small local archives, without publishing anything."""

import io
import stat
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

from validate_release import main, manifest, validate


# Container markers only. The native jobs check the built packages.
INSTALLERS = {
    ".deb": b"!<arch>\ndebian-binary".ljust(68, b" ") + b"2.0\ncontrol.tar",
    ".AppImage": (b"\x7fELF\x02\x01\x01\x00AI\x02" + bytes(7) + b"\x3e\x00").ljust(128, b"\0"),
    ".msi": bytes.fromhex("d0cf11e0a1b11ae1") + bytes(1016),
    ".dmg": b"image" + b"koly" + bytes(508),
}


class ReleaseTests(unittest.TestCase):
    tag = "v0.2.0-alpha.3"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        for name, members in manifest(self.tag).items():
            path = self.directory / name
            if name.endswith(".tar.gz"):
                with tarfile.open(path, "w:gz") as archive:
                    for member in members:
                        info = tarfile.TarInfo(f"./{member}")
                        info.size = 1
                        info.mode = 0o755
                        archive.addfile(info, io.BytesIO(b"x"))
            elif name.endswith(".zip"):
                with zipfile.ZipFile(path, "w") as archive:
                    for member in members:
                        archive.writestr(member, b"x")
            else:
                path.write_bytes(INSTALLERS[path.suffix])

    def asset(self, suffix):
        return self.directory / f"mirage-{self.tag}-{suffix}"

    def test_complete_release(self):
        self.assertEqual(len(manifest(self.tag)), 19)
        self.assertEqual(validate(self.tag, self.directory), [])

    def test_missing_directory(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = main([self.tag, str(self.directory / "missing")])
        self.assertEqual(code, 1)
        self.assertIn("::error::Cannot list release directory", output.getvalue())

    def test_invalid_installers(self):
        self.asset("amd64.deb").write_bytes(b"unexpected HTML response")
        self.asset("x86_64.AppImage").write_bytes(INSTALLERS[".AppImage"].replace(b"AI\x02", b"AI\x01"))
        self.asset("x86_64.msi").write_bytes(INSTALLERS[".msi"][:-1])
        self.asset("aarch64-apple-darwin.dmg").write_bytes(INSTALLERS[".dmg"][:-1])
        self.asset("x86_64-apple-darwin.dmg").write_bytes(b"x")
        errors = validate(self.tag, self.directory)
        self.assertEqual(len(errors), 5)
        self.assertTrue(all("invalid or truncated" in error for error in errors))

    def test_incomplete_or_stale_assets(self):
        self.asset("x86_64.msi").unlink()
        self.asset("amd64.deb").write_bytes(b"")
        (self.directory / "stale.zip").touch()
        errors = validate(self.tag, self.directory)
        self.assertEqual(len(errors), 3)
        for name in ("stale.zip", "x86_64.msi", "amd64.deb"):
            self.assertIn(name, "\n".join(errors))

    def test_missing_or_empty_contents(self):
        with tarfile.open(self.asset("android.tar.gz"), "w:gz") as archive:
            archive.addfile(tarfile.TarInfo("./jniLibs/x86_64/libmirage_mobile_ffi.so"))
        for name in ("x86_64-pc-windows-msvc.zip", "ios-xcframework.zip"):
            with zipfile.ZipFile(self.asset(name), "w") as archive:
                archive.writestr("wintun.dll", b"")
        errors = validate(self.tag, self.directory)
        self.assertEqual(len(errors), 3)
        for member in ("jniLibs/x86_64/libmirage_mobile_ffi.so", "wintun.dll",
                       "ios-arm64-simulator/Headers/mirage.h", "mirage-setup.exe"):
            self.assertIn(member, "\n".join(errors))

    def test_duplicate_normalized_members(self):
        with zipfile.ZipFile(self.asset("x86_64-pc-windows-msvc.zip"), "a") as archive:
            archive.writestr("./mirage-client.exe", b"")
        with tarfile.open(self.asset("android.tar.gz"), "w:gz") as archive:
            archive.addfile(tarfile.TarInfo("MirageVpn.kt"))
            archive.addfile(tarfile.TarInfo("./MirageVpn.kt"))
        errors = validate(self.tag, self.directory)
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("duplicate member" in error for error in errors))

    def test_non_regular_zip_member(self):
        with zipfile.ZipFile(self.asset("x86_64-pc-windows-msvc.zip"), "w") as archive:
            link = zipfile.ZipInfo("mirage-client.exe")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, "other.exe")
        errors = validate(self.tag, self.directory)
        self.assertEqual(len(errors), 1)
        self.assertIn("unexpected non-file member mirage-client.exe", errors[0])

    def test_unreadable_zip_does_not_hide_later_errors(self):
        path = self.asset("x86_64-pc-windows-msvc.zip")
        data = bytearray(path.read_bytes())
        # Mark the first member as encrypted in both ZIP headers.
        data[6] |= 1
        data[data.index(b"PK\x01\x02") + 8] |= 1
        path.write_bytes(data)
        self.asset("ios-xcframework.zip").unlink()
        errors = validate(self.tag, self.directory)
        self.assertEqual(len(errors), 2)
        self.assertIn(f"Cannot verify {path.name}", errors[0])
        self.assertIn("ios-xcframework.zip", errors[1])

    def test_windows_member_path_and_annotation_escaping(self):
        with zipfile.ZipFile(self.asset("x86_64-pc-windows-msvc.zip"), "a") as archive:
            archive.writestr("C:/bad%20name", b"x")
        output = io.StringIO()
        with redirect_stdout(output):
            code = main([self.tag, str(self.directory)])
        self.assertEqual(code, 1)
        self.assertIn("invalid member name 'C:/bad%2520name'", output.getvalue())

    def test_non_executable_binary(self):
        with tarfile.open(self.asset("x86_64-unknown-linux-musl.tar.gz"), "w:gz") as archive:
            info = tarfile.TarInfo("mirage-client")
            info.size = 1
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(b"x"))
        errors = validate(self.tag, self.directory)
        self.assertEqual(len(errors), 1)
        self.assertIn("no executable bit", errors[0])

    def test_truncated_archives(self):
        for suffix in ("x86_64-unknown-linux-musl.tar.gz", "ios-xcframework.zip"):
            path = self.asset(suffix)
            path.write_bytes(path.read_bytes()[:-4])
        errors = validate(self.tag, self.directory)
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("Cannot verify" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
