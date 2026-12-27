"""Exercise local packaging and mobile checks without Rust, SDKs or downloads."""

import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash") or (shutil.which("sh") if os.name == "nt" else None)


@unittest.skipUnless(BASH, "requires Bash")
class BuildHealthTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"])
        self.env.pop("CLIENT_FEATURES", None)
        self.env["CARGO_TARGET_DIR"] = "build cache"

    def stub(self, name, commands):
        path = self.bin / name
        path.write_bytes(f"#!/bin/sh\nset -eu\n{commands}\n".encode())
        path.chmod(0o755)

    def invoke(self, script, *args, error=None):
        src = ROOT / script
        dst = self.root / script
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes().replace(b"\r\n", b"\n"))
        result = subprocess.run(
            [BASH, script, *args], cwd=self.root, env=self.env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=45,
        )
        if error is None:
            self.assertEqual(result.returncode, 0, result.stdout)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stdout)

    def test_partial_failure_preserves_old_archive_and_finishes_other_targets(self):
        (self.root / "Cargo.toml").write_bytes(b'[workspace.package]\r\nversion = "1.0.0"\r\n')
        self.stub("rustc", "echo 'host: x86_64-unknown-linux-gnu'")
        self.stub("curl", "exit 1")  # Never download Wintun.
        builder = """
            case " $* " in *" --features tun "*) exit 1 ;; esac
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    --target)
                        target=$2
                        case "$target" in
                            x86_64-unknown-linux-musl) exit 1 ;;
                            *-windows-*) ext=.exe ;;
                            *) ext="" ;;
                        esac
                        out="$CARGO_TARGET_DIR/$target/release"
                        mkdir -p "$out"
                        ;;
                    --bin)
                        if [ "$target/$2" != "armv7-unknown-linux-musleabihf/mirage-setup" ]; then
                            echo binary > "$out/$2$ext"
                        fi
                        ;;
                esac
                shift
            done
        """
        self.stub("cargo", builder)
        self.stub("cross", builder)
        dist = self.root / "dist"
        dist.mkdir()
        old = dist / "mirage-1.0.0-x86_64-unknown-linux-musl.tar.gz"
        old.write_bytes(b"previous")
        self.invoke("scripts/build-release.sh", error="Missing or empty binary:")
        self.assertEqual(old.read_bytes(), b"previous")
        good = dist / "mirage-1.0.0-aarch64-unknown-linux-musl.tar.gz"
        gui = dist / "mirage-1.0.0-x86_64-unknown-linux-gnu-gui.tar.gz"
        self.assertEqual(set(dist.iterdir()), {old, good, gui})
        with tarfile.open(good) as archive:
            self.assertEqual({Path(m.name).name for m in archive if m.isfile()}, {
                "mirage-client", "mirage-bridge", "mirage-keygen", "mirage-publish", "mirage-setup",
            })

    def test_ndk_fallback_and_android_abi_and_exports(self):
        self.env.update(ANDROID_NDK_HOME="ndk", ANDROID_NDK_LATEST_HOME="broken",
                        ANDROID_NDK_ROOT="old", GITHUB_ENV="env")
        tools = "toolchains/llvm/prebuilt/linux-x86_64/bin"
        for ndk in ("ndk", "broken"):
            self.bin = self.root / ndk / tools
            self.bin.mkdir(parents=True)
            (self.root / ndk / "source.properties").write_bytes(b"Pkg.Revision = 27")
            self.stub("clang", "exit 0")
            self.stub("llvm-ar", "exit 0")
        self.bin = self.root / "ndk" / tools
        self.stub("llvm-readelf", 'cat "$4"')
        self.invoke(".github/scripts/check_mobile_ndk.sh")
        self.assertEqual((self.root / "env").read_text().splitlines(),
                         ["ANDROID_NDK_HOME=ndk", "ANDROID_NDK_ROOT=ndk"])
        library = self.root / "lib.so"
        abi = "Class: ELF64\nType: DYN (Shared object file)\nMachine: AArch64\n"
        prefix = "1: 00000001 36 FUNC GLOBAL DEFAULT 11 Java_dev_mirage_vpn_MirageVpn_native"
        symbols = f"{prefix}Start\n{prefix}Stop\n"
        library.write_bytes((abi + symbols).encode())
        check = ".github/scripts/check_mobile_artifact.sh"
        self.invoke(check, "android", "arm64-v8a", library.name)
        self.invoke(check, "android", "x86_64", library.name, error="not a shared library")
        library.write_bytes((abi + symbols.replace("11 ", "UND ")).encode())
        self.invoke(check, "android", "arm64-v8a", library.name, error="does not export")
        for name, width, machine in (
            ("armeabi-v7a", 32, "ARM"),
            ("x86_64", 64, "Advanced Micro Devices X86-64"),
        ):
            info = f"Class: ELF{width}\nType: DYN (Shared object file)\nMachine: {machine}\n"
            library.write_bytes((info + symbols).encode())
            self.invoke(check, "android", name, library.name)

    def test_ios_missing_export_in_simulator_only(self):
        self.stub("xcrun", 'if [ "$1" = nm ]; then cat "$3"; fi')
        kit = self.root / "Mirage.xcframework"
        kit.mkdir()
        (kit / "Info.plist").write_bytes(b"plist")
        header = self.root / "bindings/ios/mirage.h"
        header.parent.mkdir(parents=True)
        shutil.copy(ROOT / "bindings/ios/mirage.h", header)
        for part in ("ios-arm64", "ios-arm64-simulator"):
            headers = kit / part / "Headers"
            headers.mkdir(parents=True)
            shutil.copy(header, headers)
            library = kit / part / "libmirage_mobile_ffi.a"
            library.write_bytes("".join(f"0000 T _mirage_vpn_{fn}\n" for fn in
                ("start_packet_flow", "start_fd", "push_packet", "stop", "version")).encode())
        check = ".github/scripts/check_mobile_artifact.sh"
        self.invoke(check, "ios", kit.name)
        library.write_bytes(b"0000 T _mirage_vpn_stop\n")
        self.invoke(check, "ios", kit.name, error="ios-arm64-simulator/libmirage_mobile_ffi.a does not export")
