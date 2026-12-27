"""Synthetic release kits with placeholder libraries. Requires no SDKs."""

import io
import plistlib
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from check_mobile_contract import MAX_PLIST, PLIST, ROOT, check_kit


def metadata():
    device = {
        "LibraryIdentifier": "ios-arm64", "SupportedArchitectures": ["arm64"],
        "SupportedPlatform": "ios", "HeadersPath": "Headers",
        "LibraryPath": "libmirage_mobile_ffi.a",
    }
    simulator = dict(device, LibraryIdentifier="ios-arm64-simulator",
                     SupportedPlatformVariant="simulator", BinaryPath=device["LibraryPath"])
    return {"CFBundlePackageType": "XFWK", "XCFrameworkFormatVersion": "1.0",
            "AvailableLibraries": [simulator, device]}


class MobileContractTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.android = {name: (ROOT / "bindings/android" / name).read_bytes()
                        for name in ("MirageVpn.kt", "MirageVpnService.kt")}
        self.ios = {
            "PacketTunnelProvider.swift": (ROOT / "bindings/ios/PacketTunnelProvider.swift").read_bytes(),
            PLIST: plistlib.dumps(metadata()),
        }
        for platform, kit in (("android", self.android), ("ios", self.ios)):
            kit[f"README-{platform}.md"] = (ROOT / f"docs/building-{platform}.md").read_bytes()
        for abi in ("arm64-v8a", "armeabi-v7a", "x86_64"):
            self.library(self.android, f"jniLibs/{abi}/libmirage_mobile_ffi.so")
        for name in ("ios-arm64", "ios-arm64-simulator"):
            base = f"Mirage.xcframework/{name}"
            self.library(self.ios, f"{base}/libmirage_mobile_ffi.a")
            self.ios[f"{base}/Headers/mirage.h"] = (ROOT / "bindings/ios/mirage.h").read_bytes()

    def library(self, kit, name):
        path = self.root / name
        path.parent.mkdir(parents=True)
        kit[name] = f"fixture for {name}".encode()
        path.write_bytes(kit[name])

    def pack(self, platform):
        if platform == "android":
            path = self.root / "kit.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                for name, data in self.android.items():
                    member = tarfile.TarInfo("./" + name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
        else:
            path = self.root / "kit.zip"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for name, data in self.ios.items():
                    archive.writestr(name, data)
        return path

    def test_kits_match_checked_libraries_with_xml_and_binary_plists(self):
        check_kit("android", self.pack("android"), self.root)
        for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
            self.ios[PLIST] = plistlib.dumps(metadata(), fmt=fmt)
            check_kit("ios", self.pack("ios"), self.root)

    def test_cli_reports_scope_and_rejects_truncated_zip(self):
        path = self.pack("ios")
        command = [sys.executable, str(Path(__file__).with_name("check_mobile_contract.py")),
                   "ios", str(path)]
        for extra, expected in (([], "native library bytes unchecked"),
                                (["--checked-root", str(self.root)], "matched checked libraries")):
            result = subprocess.run(command + extra, capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(expected, result.stdout)
        path.write_bytes(path.read_bytes()[:-32])
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Mobile kit check failed", result.stderr)

    def test_missing_empty_or_extra_android_abi(self):
        name = "jniLibs/x86_64/libmirage_mobile_ffi.so"
        original = self.android.pop(name)
        for value in (None, b""):
            if value is not None:
                self.android[name] = value
            with self.assertRaisesRegex(ValueError, "missing or empty"):
                check_kit("android", self.pack("android"))
        self.android[name] = original
        self.android[name.replace("x86_64", "x86")] = b"unexpected"
        with self.assertRaisesRegex(ValueError, "unexpected"):
            check_kit("android", self.pack("android"))

    def test_rejects_swapped_abis_or_slices_against_checked_tree(self):
        for platform, kit in (("android", self.android), ("ios", self.ios)):
            first, second, *_ = [key for key in kit if key.endswith((".a", ".so"))]
            kit[first], kit[second] = kit[second], kit[first]
            with self.subTest(platform=platform), self.assertRaisesRegex(ValueError, "bytes differ"):
                check_kit(platform, self.pack(platform), self.root)

    def test_rejects_stale_sources_including_both_headers(self):
        for platform, kit in (("android", self.android), ("ios", self.ios)):
            for name in kit:
                if name.endswith((".a", ".so", ".plist")):
                    continue
                saved, kit[name] = kit[name], b"old"
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "bytes differ"):
                    check_kit(platform, self.pack(platform))
                kit[name] = saved

    def test_rejects_malformed_oversized_or_duplicate_key_plist(self):
        key = b"<key>HeadersPath</key>"
        duplicate = self.ios[PLIST].replace(key, key + b"<string>old</string>" + key, 1)
        for data in (b"plist", b"x" * (MAX_PLIST + 1), duplicate):
            self.ios[PLIST] = data
            with self.assertRaisesRegex(ValueError, "XCFramework plist"):
                check_kit("ios", self.pack("ios"))

    def test_rejects_bad_slice_metadata(self):
        for index, key, value in (
            (0, "LibraryIdentifier", "ios-arm64"),
            (0, "SupportedPlatformVariant", "maccatalyst"),
            (1, "SupportedPlatformVariant", "simulator"),
            (1, "SupportedPlatform", "macos"),
            (0, "SupportedArchitectures", ["x86_64"]),
            (1, "SupportedArchitectures", "arm64"),
            (1, "HeadersPath", "../Headers"),
            (0, "LibraryPath", "stale.a"),
            (0, "BinaryPath", "stale.a"),
        ):
            data = metadata()
            data["AvailableLibraries"][index][key] = value
            self.ios[PLIST] = plistlib.dumps(data)
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "XCFramework"):
                check_kit("ios", self.pack("ios"))

    def test_rejects_incomplete_or_unexpected_slice_list(self):
        for count in (1, 3):
            data = metadata()
            entries = data["AvailableLibraries"]
            data["AvailableLibraries"] = (entries * 2)[:count]
            self.ios[PLIST] = plistlib.dumps(data)
            with self.assertRaisesRegex(ValueError, "device and simulator"):
                check_kit("ios", self.pack("ios"))


if __name__ == "__main__":
    unittest.main()
