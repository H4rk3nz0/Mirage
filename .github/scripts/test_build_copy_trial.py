"""Validate copy build controls with fake compiler and Cargo processes."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[2] / "tools/build_copy_trial.py"
SPEC = importlib.util.spec_from_file_location("build_copy_trial", SCRIPT)
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)
PRESSURE = importlib.util.spec_from_file_location(
    "build_pressure_trial", SCRIPT.with_name("build_pressure_trial.py"))
pressure = importlib.util.module_from_spec(PRESSURE)
PIPELINE = importlib.util.spec_from_file_location(
    "build_pipeline_trial", SCRIPT.with_name("build_pipeline_trial.py"))
pipeline = importlib.util.module_from_spec(PIPELINE)
with patch.dict(sys.modules, {"build_copy_trial": builder}):
    PRESSURE.loader.exec_module(pressure)
    PIPELINE.loader.exec_module(pipeline)
WINDOWS = "x86_64-pc-windows-msvc"
LINUX = "x86_64-unknown-linux-gnu"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class BuildCopyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "private checkout"
        self.dest = self.root.parent / "new build"
        self.crate = self.root / "crates/socks5"
        (self.crate / "src").mkdir(parents=True)
        (self.crate / "examples").mkdir()
        (self.root / "rust-toolchain.toml").write_bytes(b'[toolchain]\nchannel = "1.87"\n')
        (self.root / "Cargo.toml").write_bytes(b"workspace")
        (self.root / "Cargo.lock").write_bytes(b"lock")
        (self.crate / "Cargo.toml").write_bytes(b"manifest")
        (self.crate / "src/lib.rs").write_bytes(b"library")
        (self.crate / "examples/copy_trial.rs").write_bytes(b"harness")
        (self.crate / "examples/common").mkdir()
        (self.crate / "examples/common/mod.rs").write_bytes(b"workload")
        self.example = "copy_trial"
        self.package = "mirage-socks5"
        self.enterContext(patch.object(builder, "ROOT", self.root))
        self.enterContext(patch.dict(os.environ, {
            "CARGO_TARGET_DIR": "private cache", "CARGO_HOME": "private cargo",
            "CARGO_ENCODED_RUSTFLAGS": "private", "RUSTFLAGS": "private",
            "CARGO_PROFILE_RELEASE_OPT_LEVEL": "0", "RUSTC_WRAPPER": "private",
        }))
        self.host = WINDOWS
        self.run = self.enterContext(patch.object(builder.subprocess, "run", side_effect=self.fake_run))

    def fake_run(self, command, **options):
        self.assertEqual(options["cwd"], self.root)
        self.assertTrue(options["check"])
        self.assertTrue(0 < options["timeout"] <= 900)
        self.assertEqual(options["env"]["CARGO_NET_OFFLINE"], "true")
        self.assertEqual(options["env"]["RUSTUP_AUTO_INSTALL"], "0")
        if command == ["rustc", "-vV"]:
            info = f"release: 1.87.0\nhost: {self.host}\ncommit-hash: {'e' * 40}\nprivate\n"
            return subprocess.CompletedProcess(command, 0, info)
        cache = self.root / "private cache"
        self.assertEqual(command, [
            "cargo", "build", "--offline", "--locked", "--release", "--target", self.host,
            "--target-dir", str(cache), "-p", self.package, "--example", self.example,
        ])
        out = cache / self.host / "release/examples"
        out.mkdir(parents=True, exist_ok=True)
        (out / (self.example + (".exe" if self.host == WINDOWS else ""))).write_bytes(b"binary")
        return subprocess.CompletedProcess(command, 0, "private")

    def invoke(self, expected=1, *options):
        output = io.StringIO()
        with contextlib.redirect_stderr(output), contextlib.redirect_stdout(output):
            self.assertEqual(builder.main([str(self.dest), *options]), expected)
        self.assertNotIn("private", output.getvalue())

    def test_controlled_build_for_both_hosts(self):
        for host, name, flags in [
            (WINDOWS, "copy_trial.exe", "-D warnings -C link-arg=/DEBUG:NONE -C link-arg=/Brepro"),
            (LINUX, "copy_trial", "-D warnings"),
        ]:
            with self.subTest(host=host):
                self.host = host
                self.dest = self.root.parent / host
                self.invoke(0)
                env = self.run.call_args.kwargs["env"]
                self.assertEqual(env["CARGO_HOME"], "private cargo")
                self.assertEqual(env["CARGO_TARGET_DIR"], "private cache")
                self.assertEqual(env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"], "16")
                self.assertEqual(env["CARGO_PROFILE_RELEASE_LTO"], "off")
                self.assertEqual(env["RUSTFLAGS"], flags)
                self.assertEqual(os.environ["RUSTFLAGS"], "private")
                self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", env)
                self.assertNotIn("CARGO_PROFILE_RELEASE_OPT_LEVEL", env)
                self.assertEqual(env["RUSTC_WRAPPER"], "")
                self.assertEqual({f.name for f in self.dest.iterdir()}, {"build.json", name})
                self.assertEqual((self.dest / name).read_bytes(), b"binary")
                report = (self.dest / "build.json").read_text(encoding="utf-8")
                self.assertNotIn("private", report)
                self.assertEqual(json.loads(report), {
                    "schema_version": 1, "target": host, "profile": "release", "rustc": "1.87.0",
                    "rustc_commit": "e" * 40, "rustflags": flags, "lto": False, "codegen_units": 16,
                    "binary_sha256": sha(b"binary"), "lock_sha256": sha(b"lock"),
                    "harness_sha256": builder.inputs()["harness_sha256"],
                    "source_sha256": builder.inputs()["source_sha256"],
                })

    def test_separate_allocation_recipe_and_shared_harness_digest(self):
        self.example = "copy_allocations"
        (self.crate / "examples/copy_allocations.rs").write_bytes(b"counter")
        (self.crate / "Cargo.toml").write_bytes(b'[dev-dependencies]\nstats_alloc = "=0.1.10"\n')
        lock = self.root / "Cargo.lock"
        lock.write_text('[[package]]\nname = "stats_alloc"\nversion = "0.1.10"\n'
                        f'checksum = "{builder.ALLOCATOR_CHECKSUM}"\n', encoding="utf-8")
        self.invoke(0, "--allocations")
        meta = json.loads((self.dest / "build.json").read_bytes())
        self.assertEqual(meta["measurement"], "allocations")
        self.assertEqual(meta["allocator"], "stats_alloc-0.1.10")
        self.assertEqual((self.dest / "copy_allocations.exe").read_bytes(), b"binary")
        old = builder.inputs()
        self.assertNotEqual(meta["harness_sha256"], old["harness_sha256"])
        shared = self.crate / "examples/common/mod.rs"
        shared.write_bytes(b"modified")
        self.assertNotEqual(old["harness_sha256"], builder.inputs()["harness_sha256"])
        self.assertNotEqual(meta["harness_sha256"], builder.inputs(self.example)["harness_sha256"])
        lock.write_text(lock.read_text().replace(builder.ALLOCATOR_CHECKSUM, "0" * 64))
        with self.assertRaises(builder.BuildError):
            builder.inputs(self.example)
        shared.unlink()
        with self.assertRaises(builder.BuildError):
            builder.inputs()

    def test_source_digest_includes_relative_names_and_manifests(self):
        previous = builder.inputs()
        for path in (self.root / "Cargo.toml", self.crate / "Cargo.toml", self.crate / "src/lib.rs"):
            path.write_bytes(b"changed")
            current = builder.inputs()
            self.assertNotEqual(current["source_sha256"], previous["source_sha256"])
            self.assertEqual(current["harness_sha256"], previous["harness_sha256"])
            previous = current
        extra = self.crate / "src/extra.rs"
        extra.write_bytes(b"module")
        previous = builder.inputs()
        extra.rename(self.crate / "src/renamed.rs")
        self.assertNotEqual(builder.inputs(), previous)

    def test_existing_destination_is_untouched(self):
        self.dest.mkdir()
        (self.dest / "build.json").write_bytes(b"keep")
        self.invoke()
        self.run.assert_not_called()
        self.assertEqual((self.dest / "build.json").read_bytes(), b"keep")

    def test_pressure_recipe_covers_both_local_crates_and_shared_workload(self):
        self.package = "mirage-mux"
        self.example = "pressure_trial"
        for crate in ("mux", "common"):
            base = self.root / "crates" / crate
            (base / "src").mkdir(parents=True)
            (base / "Cargo.toml").write_bytes(b"manifest")
            (base / "src/lib.rs").write_bytes(b"library")
        mux = self.root / "crates/mux"
        (mux / "examples").mkdir()
        (mux / "examples/pressure_trial.rs").write_bytes(b"entry point")
        (mux / "tests/support").mkdir(parents=True)
        shared = mux / "tests/support/pressure.rs"
        shared.write_bytes(b"workload")
        self.assertEqual(pressure.main([str(self.dest)]), 0)
        saved = json.loads((self.dest / "build.json").read_bytes())
        self.assertEqual(saved["measurement"], "queue_pressure")
        self.assertEqual(saved["binary_sha256"], sha(b"binary"))
        self.assertTrue((self.dest / "pressure_trial.exe").is_file())
        for name in ("mux", "common"):
            lib = self.root / "crates" / name / "src/lib.rs"
            lib.write_bytes(b"modified")
            self.assertNotEqual(saved["source_sha256"], pressure.inputs()["source_sha256"])
            lib.write_bytes(b"library")
        shared.write_bytes(b"changed")
        self.assertNotEqual(saved["harness_sha256"], pressure.inputs()["harness_sha256"])
        shared.unlink()
        with self.assertRaises(builder.BuildError):
            pressure.inputs()

    def test_pipeline_records_local_sources_and_harness_separately(self):
        self.package, self.example = "mirage-client", "pipeline_trial"
        client = self.root / "crates/client"
        vendor = self.root / "third_party/local"
        for crate in (client, vendor):
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_bytes(b"manifest")
            (crate / "src/lib.rs").write_bytes(b"library")
        (client / "examples").mkdir()
        harness = client / "examples/pipeline_trial.rs"
        harness.write_bytes(b"harness")
        (vendor / "build.rs").write_bytes(b"build script")
        self.assertEqual(pipeline.main([str(self.dest)]), 0)
        saved = json.loads((self.dest / "build.json").read_bytes())
        self.assertEqual(saved["measurement"], "pipeline")
        for path in (vendor / "build.rs", vendor / "src/lib.rs", self.crate / "Cargo.toml"):
            original = path.read_bytes()
            path.write_bytes(b"changed")
            self.assertNotEqual(saved["source_sha256"], pipeline.inputs()["source_sha256"])
            path.write_bytes(original)
        harness.write_bytes(b"another harness")
        inputs = pipeline.inputs()
        self.assertEqual(inputs["source_sha256"], saved["source_sha256"])
        self.assertNotEqual(inputs["harness_sha256"], saved["harness_sha256"])
        (client / "src/lib.rs").unlink()
        with self.assertRaises(builder.BuildError):
            pipeline.inputs()

    def test_wrong_or_malformed_compiler_stops_before_build(self):
        info = self.fake_run(["rustc", "-vV"], cwd=self.root, env={
            "CARGO_NET_OFFLINE": "true", "RUSTUP_AUTO_INSTALL": "0",
        }, check=True, timeout=30).stdout
        for bad in (info.replace("1.87", "1.88"), info.replace("e" * 40, "private"),
                    info.replace(WINDOWS, "../private"), info + "host: duplicate\n"):
            self.run.side_effect = [subprocess.CompletedProcess([], 0, bad)]
            self.invoke()
            self.assertFalse(self.dest.exists())

    def test_failed_or_timed_out_build_leaves_no_result(self):
        for error in (subprocess.TimeoutExpired("private", 30), subprocess.CalledProcessError(2, "private")):
            def fail(command, **options):
                if command[0] == "cargo":
                    raise error
                return self.fake_run(command, **options)
            self.run.side_effect = fail
            self.invoke()
            self.assertFalse(self.dest.exists())

    def test_input_drift_or_corrupt_copy_leaves_no_result(self):
        with patch.object(builder, "inputs", side_effect=[{"source": "a"}, {"source": "b"}]):
            self.invoke()
            self.assertFalse(self.dest.exists())
        with patch.object(builder.shutil, "copy", side_effect=lambda _, path: path.write_bytes(b"wrong")):
            self.invoke()
            self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()
