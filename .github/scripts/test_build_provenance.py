"""Offline fixtures for all release job shapes. Never invoke build tools or SDKs."""

import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import build_provenance as bp


COMMIT = "ab" * 20
RUST = f"""rustc 1.87.0 (fake fixture)
binary: rustc
commit-hash: {"c" * 40}
host: x86_64-unknown-linux-gnu
release: 1.87.0
LLVM version: 20.1.1
local: /private/user"""
VERSION_OUTPUT = {
    "git": COMMIT, "cargo": "cargo 1.87.1 (fixture)", "rustc": RUST,
    "xcodebuild": "Xcode 16.4\nBuild version 16F6", "xcrun": "18.5",
    "dpkg-query": "1.2.5-1build1", "getconf": "glibc 2.39",
}


def write(path, content="fixture"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode())


class ProbeTests(unittest.TestCase):
    def test_version_probes_are_bounded_and_offline(self):
        with patch.object(bp.subprocess, "run") as run:
            run.return_value.stdout = "version\n"
            self.assertEqual(bp.probe("rustc", "-vV"), "version")
            options = run.call_args.kwargs
            self.assertEqual(options["env"]["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(options["env"]["RUSTUP_AUTO_INSTALL"], "0")
            self.assertEqual(options["stderr"], subprocess.DEVNULL)
            run.side_effect = subprocess.TimeoutExpired("rustc", options["timeout"])
            self.assertEqual(bp.probe("rustc", "-vV"), "")


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "private user"
        write(self.root / "Cargo.lock")
        write(self.root / "ndk/source.properties", "Pkg.Desc = private\nPkg.Revision = 27.2.12479018\n")
        env = patch.dict(os.environ, {
            "ANDROID_NDK_HOME": str(self.root / "ndk"), "ProgramFiles(x86)": str(self.root),
            "WindowsSDKVersion": "10.0.22621.0\\", "VCToolsVersion": "private/user",
            "FAKE_TOKEN": "never-publish",
        })
        env.start()
        self.addCleanup(env.stop)
        probes = patch.object(bp, "probe", side_effect=lambda *args: (
            "cargo-ndk 4.1.2" if args == ("cargo", "ndk", "--version") else VERSION_OUTPUT[args[0]]
        ))
        probes.start()
        self.addCleanup(probes.stop)
        # Avoid resolving any compiler from the machine running these tests.
        which = patch.object(bp.shutil, "which", return_value=None)
        self.which = which.start()
        self.addCleanup(which.stop)

    def prepare(self, kind, target):
        release = self.root / "target" / target / "release"
        if kind == "android":
            write(self.root / "jniLibs" / bp.ANDROID[target] / "libmirage_mobile_ffi.so")
        elif kind == "ios":
            write(release / "libmirage_mobile_ffi.a")
        else:
            for name in bp.BINARIES[kind]:
                write(release / (name + (".exe" if target == bp.WINDOWS else "")))
        if target == bp.WINDOWS:
            write(self.root / "wintun.zip")
            write(release / "wintun.dll")
            write(self.root / "Windows Kits/10/Lib/10.0.22621.0/um/x64/kernel32.lib")
        if target == bp.GNU:
            write(self.root / "appimagetool")
            write(self.root / "appimage-runtime")
        packages = bp.BINARIES[kind][:2] if kind in bp.BINARIES else ["mirage-mobile-ffi"]
        for name in packages:
            folder = release / ".fingerprint" / f"{name}-0123456789abcdef"
            write(folder / f"lib-{name}.json", json.dumps({"features": "[]", "path": "private/user"}))
        write(release / "build/test/output", "cargo:rustc-link-lib=static=ring_core\n"
              "cargo::rustc-link-lib=crypto\ncargo:rustc-link-lib=static=ring_core\n"
              "cargo:rustc-link-lib=/private/user.so\ncargo:rustc-env=FAKE_TOKEN=never-publish\n")
        return release

    def record(self, kind, target=None):
        result = bp.provenance(kind, target, COMMIT, self.root)
        encoded = json.dumps(result)
        for private in ("private", "never-publish", "FAKE_TOKEN", str(self.root)):
            self.assertNotIn(private, encoded)
        self.assertEqual(result["toolchain"]["rustc"], "1.87.0")
        self.assertEqual(result["toolchain"]["cargo"], "1.87.1")
        self.assertEqual(result["git_commit"], COMMIT)
        for row in result["targets"].values():
            self.assertEqual(row["requested_native_links"], ["crypto", "static=ring_core"])
            self.assertEqual(row["omitted_link_directives"], 1)
            self.assertEqual(set(row["product_sha256"].values()), {hashlib.sha256(b"fixture").hexdigest()})
        return result["targets"]

    def test_prepared_lock_digest_must_match_when_supplied(self):
        self.prepare("gui", bp.GNU)
        expected = hashlib.sha256(b"fixture").hexdigest()
        result = bp.provenance("gui", bp.GNU, COMMIT, self.root, expected_lock_sha256=expected)
        self.assertEqual(result["cargo_lock_sha256"], expected)
        for wrong in ("", "a" * 64, expected[:-1]):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(bp.ReportError, "Cargo.lock"):
                bp.provenance("gui", bp.GNU, COMMIT, self.root, expected_lock_sha256=wrong)
        write(self.root / "Cargo.lock", "changed")
        with self.assertRaisesRegex(bp.ReportError, "Cargo.lock"):
            bp.provenance("gui", bp.GNU, COMMIT, self.root, expected_lock_sha256=expected)

    def test_every_desktop_job(self):
        for kind, targets in bp.DESKTOP.items():
            for target in targets:
                with self.subTest(kind=kind, target=target):
                    self.prepare(kind, target)
                    row = self.record(kind, target)[target]
                    self.assertEqual(len(row["product_sha256"]), len(bp.BINARIES[kind]))
                    sdk = row["platform"]
                    if target == bp.WINDOWS:
                        self.assertEqual(sdk["windows_sdk_env"], "10.0.22621.0")
                        self.assertEqual(sdk["windows_sdk_candidates"], ["10.0.22621.0"])
                        self.assertIsNone(sdk["msvc_tools_env"])
                    elif target in bp.MAC:
                        self.assertEqual((sdk["sdk_name"], sdk["xcode"]), ("macosx", "16.4"))
                    elif target == bp.GNU:
                        self.assertEqual(sdk["glibc_host"], "2.39")
                    elif target == bp.MUSL[0]:
                        self.assertEqual(sdk["musl_dev_package"], "1.2.5-1build1")
                    else:
                        self.assertIsNone(sdk["cross_cc_sha256"])

    def test_android_and_ios_per_target(self):
        for kind, targets in (("android", bp.ANDROID), ("ios", bp.IOS)):
            for target in targets:
                self.prepare(kind, target)
            rows = self.record(kind)
            self.assertEqual(rows.keys(), targets.keys())
            for target, ident in targets.items():
                sdk = rows[target]["platform"]
                if kind == "ios":
                    self.assertEqual((sdk["sdk_name"], sdk["sdk_version"]), (ident, "18.5"))
                else:
                    self.assertEqual((sdk["abi"], sdk["ndk"], sdk["cargo_ndk"]), (ident, "27.2.12479018", "4.1.2"))

    def test_distinct_feature_sets_and_target_isolation(self):
        release = self.prepare("gui", bp.GNU)
        fingerprint = ".fingerprint/mirage-client-1111111111111111/bin-mirage-client.json"
        write(release / fingerprint, json.dumps({"features": '["net", "default"]'}))
        write(self.root / "target/release" / fingerprint, json.dumps({"features": '["private"]'}))
        write(release.parent / "debug/build/excluded/output", "cargo:rustc-link-lib=private\n")
        row = self.record("gui", bp.GNU)[bp.GNU]
        self.assertEqual(row["mirage_feature_sets"]["mirage-client"], [[], ["default", "net"]])
        write(release / fingerprint, json.dumps({"features": '["private/user"]'}))
        with self.assertRaises(ValueError):
            self.record("gui", bp.GNU)

    def test_cross_compiler_is_hashed_without_running_it(self):
        target = bp.MUSL[1]
        self.prepare("cli", target)
        compiler = self.root / "private-cc"
        write(compiler, "cross")
        self.which.return_value = str(compiler)
        with patch.dict(os.environ, {"CC_" + target: str(compiler)}):
            row = self.record("cli", target)[target]
        self.assertEqual(row["platform"]["cross_cc_sha256"], hashlib.sha256(b"cross").hexdigest())

    def test_incomplete_sources_and_products_fail(self):
        for target, commit in [(bp.GNU, "ab"), (bp.GNU, "c" * 40), ("../private", COMMIT)]:
            with self.assertRaises(ValueError):
                bp.provenance("gui", target, commit, self.root)
        with self.assertRaises(ValueError):
            self.record("gui", bp.GNU)
        release = self.prepare("gui", bp.GNU)
        write(release / "mirage-client-gui", "")
        with self.assertRaises(ValueError):
            self.record("gui", bp.GNU)
        with patch.object(bp, "probe", return_value="/private/user"):
            with self.assertRaises(ValueError):
                bp.toolchain()

    def test_failure_has_no_partial_report_or_paths(self):
        with patch.object(bp, "provenance", side_effect=OSError("/private/user")), \
                patch("sys.argv", ["script", "android", "--commit", COMMIT]), \
                redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()) as out:
            self.assertEqual(bp.main(), 1)
            self.assertNotIn("private", err.getvalue())
            self.assertEqual(out.getvalue(), "")

    def test_release_jobs_log_separately_before_existing_uploads(self):
        action = (bp.ROOT / ".github/actions/prepare-lock/action.yml").read_text(encoding="utf-8")
        self.assertIn("value: ${{ steps.resolve.outputs.sha256 }}", action)
        self.assertLess(action.index("cargo tree --locked"), action.index("sha256sum Cargo.lock"))
        self.assertIn('echo "sha256=${digest%% *}" >> "$GITHUB_OUTPUT"', action)
        workflow = (bp.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("lock_sha256: ${{ steps.lock.outputs.sha256 }}", workflow)
        self.assertEqual(workflow.count("build_provenance.py"), 4)
        for job, kind in (("build", "cli"), ("gui", "gui"), ("android", "android"), ("ios", "ios")):
            body = workflow.split(f"\n  {job}:\n", 1)[1].split("\n  # ---", 1)[0]
            step = body.split("Record offline build provenance\n", 1)[1].split("\n      - name: Upload artifact", 1)[0]
            self.assertIn(f"build_provenance.py {kind}", step)
            self.assertIn('needs.validate.outputs.sha', step)
            self.assertIn('--lock-sha256 "${{ needs.validate.outputs.lock_sha256 }}"', step)
            self.assertNotRegex(step, r"upload|dist/|release-artifacts|inventory|>>")
            builds = [part for part in body.split("\n      - name: ")
                      if "cargo build " in part or "cargo ndk " in part]
            self.assertEqual(len(builds), 1)
            self.assertIn("build --locked --release", builds[0])
            self.assertNotRegex(builds[0], r"\s(?:-F|--(?:all-features|no-default-features|features|profile))")
            if kind in bp.DESKTOP:
                selected = set(re.findall(r"^ +target: ([a-z0-9_-]+)", body, re.MULTILINE))
                self.assertEqual(selected, set(bp.DESKTOP[kind]))
                self.assertIn('matrix.target', step)
            else:
                for target in (bp.ANDROID if kind == "android" else bp.IOS):
                    self.assertIn(target, body)


if __name__ == "__main__":
    unittest.main()
