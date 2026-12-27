"""Exercise inventories with tiny placeholder files and no platform builders."""

import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import release_inventory as inv


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.directory = self.root / "packages"
        self.directory.mkdir()
        self.output = self.root / "release-inventory.json"
        self.commit = "0a" * 20
        with (inv.ROOT / "Cargo.toml").open("rb") as source:
            self.version = tomllib.load(source)["workspace"]["package"]["version"]
        self.names = sorted(inv.manifest("v" + self.version))
        for name in reversed(self.names):
            (self.directory / name).write_bytes(b"fixture")
        (self.root / "Cargo.toml").write_text(
            f'[workspace.package]\nversion = "{self.version}"\nrust-version = "1.87"\n',
            encoding="utf-8",
        )
        self.lock = self.root / "Cargo.lock"
        checksum = "e" * 64
        self.lock.write_text(
            'version = 4\n[[package]]\nname = "local"\nversion = "1.0.0"\n'
            + "".join(
                '[[package]]\nname = "example"\nsource = "registry+https://example.invalid"\n'
                f'version = "{number}.0.0"\nchecksum = "{checksum}"\n'
                for number in (2, 1)
            ),
            encoding="utf-8",
        )

    def command(self, *args):
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            return inv.main(list(args))

    def test_workspace_round_trip_and_write_protection(self):
        args = [str(self.directory), str(self.output), "--commit", self.commit]
        self.assertEqual(self.command("create", *args), 0)
        self.assertEqual(self.command("verify", *args), 0)
        data = self.output.read_bytes()
        self.assertEqual(self.command("create", *args), 1)
        self.assertEqual(self.output.read_bytes(), data)
        self.assertEqual(self.command("create", str(self.directory), str(self.directory / "inv.json")), 1)
        self.assertEqual(self.command("verify", *args[:-1], "1" * 40), 1)
        self.assertEqual(self.command("verify", *args[:-2]), 0)
        record = json.loads(data)
        self.assertEqual(record["workspace_version"], self.version)
        self.assertEqual(record["git_commit"], self.commit)
        self.assertEqual(record["cargo_lock_sha256"], hashlib.sha256((inv.ROOT / "Cargo.lock").read_bytes()).hexdigest())
        self.assertTrue(record["registry_packages"])
        self.assertNotIn(b"\r", data)

    def test_deterministic_manifest_and_sorted_registry_versions(self):
        record = inv.inventory(self.directory, root=self.root)
        self.assertIsNone(record["git_commit"])
        self.assertEqual(record["rust_version"], "1.87")
        self.assertEqual([row["version"] for row in record["registry_packages"]], ["1.0.0", "2.0.0"])
        self.assertEqual([row["name"] for row in record["assets"]], self.names)
        self.assertEqual(record["assets"][0], {
            "name": self.names[0], "size_bytes": 7, "sha256": hashlib.sha256(b"fixture").hexdigest(),
        })
        other = self.root / "different-path"
        other.mkdir()
        for name in self.names:
            (other / name).write_bytes(b"fixture")
        data = inv.encode(record)
        self.assertEqual(inv.encode(inv.inventory(other, root=self.root)), data)
        self.assertNotIn(b"/", data)
        self.assertNotIn(b"\\", data)
        self.assertNotIn(b"example.invalid", data)

    def test_verify_from_an_independent_clean_checkout(self):
        # Run outside both checkouts so the copied CLI must find its own manifests.
        data = inv.encode(inv.inventory(self.directory, self.commit, self.root))
        self.output.write_bytes(data)
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory)
            scripts = release / "clean checkout" / ".github" / "scripts"
            scripts.mkdir(parents=True)
            for name in ("release_inventory.py", "validate_release.py"):
                shutil.copyfile(Path(inv.__file__).with_name(name), scripts / name)
            for name in ("Cargo.toml", "Cargo.lock"):
                shutil.copyfile(self.root / name, release / "clean checkout" / name)
            shutil.copytree(self.directory, release / "download")
            shutil.copyfile(self.output, release / self.output.name)
            def verify(*options):
                return subprocess.run(
                    [sys.executable, "-E", "-s", "-B", scripts / "release_inventory.py", "verify",
                     "download", self.output.name, "--commit", self.commit, *options],
                    cwd=release, capture_output=True, text=True, timeout=20,
                )

            result = verify()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"{len(self.names)} release packages and 2 registry entries", result.stdout)
            # Only the local package version changed during lock preparation.
            tagged = release / "clean checkout" / "Cargo.lock"
            stale = tagged.read_bytes().replace(b'1.0.0', b'0.9.0', 1)
            tagged.write_bytes(stale)
            self.assertIn("cargo_lock_sha256", verify().stderr)
            effective = release / "Cargo.lock"
            shutil.copyfile(self.lock, effective)
            result = verify("--lockfile", effective.name)
            self.assertEqual(result.returncode, 0, result.stderr)
            effective.write_bytes(effective.read_bytes().replace(b"e" * 64, b"a" * 64, 1))
            self.assertIn("cargo_lock_sha256, registry_packages", verify("--lockfile", effective.name).stderr)
            self.assertEqual(tagged.read_bytes(), stale)
            self.assertEqual((release / self.output.name).read_bytes(), data)

    def test_prepared_lock_is_required_when_pinned(self):
        args = [str(self.directory), str(self.output)]
        lock = inv.ROOT / "Cargo.lock"
        expected = hashlib.sha256(lock.read_bytes()).hexdigest()
        self.assertEqual(self.command("create", *args, "--lockfile", str(self.lock)), 1)
        for wrong in ("", "a" * 64, expected[:-1]):
            self.assertEqual(self.command("create", *args, "--lock-sha256", wrong), 1)
            self.assertFalse(self.output.exists())
        self.assertEqual(self.command("create", *args, "--lock-sha256", expected), 0)
        self.assertEqual(self.command("verify", *args, "--lock-sha256", expected), 0)
        for wrong in ("", "a" * 64, expected[:-1]):
            self.assertEqual(self.command("verify", *args, "--lock-sha256", wrong), 1)

    def test_release_adds_metadata_only_after_verifying_packages(self):
        workflow = (inv.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        publish = workflow.split("\n  release:\n", 1)[1].split("\n  smoke:\n", 1)[0]
        self.assertIn("EXPECTED_LOCK_SHA256: ${{ needs.validate.outputs.lock_sha256 }}", publish)
        self.assertIn("pattern: mirage-*", publish)
        for operation in ("create", "verify"):
            line = next(line for line in publish.splitlines() if f"release_inventory.py {operation} " in line)
            self.assertIn('--lock-sha256 "$EXPECTED_LOCK_SHA256"', line)
        steps = [
            'validate_release.py "$RELEASE_TAG" release-artifacts',
            'release_inventory.py create ', 'release_inventory.py verify ',
            'mv release-inventory.json release-artifacts/', 'cp Cargo.lock release-artifacts/',
            'sha256sum -- * > SHA256SUMS.txt', 'subject-path: "release-artifacts/*"',
            'files: release-artifacts/*',
        ]
        positions = [publish.index(step) for step in steps]
        self.assertEqual(positions, sorted(positions))

    def test_nonempty_truncation_rejects_each_package_without_rewriting_inventory(self):
        record = inv.inventory(self.directory, self.commit, self.root)
        self.output.write_bytes(inv.encode(record))
        downloaded = self.root / "download"
        shutil.copytree(self.directory, downloaded)
        for name in self.names:
            with self.subTest(name=name):
                asset = downloaded / name
                original = asset.read_bytes()
                asset.write_bytes(original[:-1])
                self.assertGreater(asset.stat().st_size, 0)
                with self.assertRaisesRegex(ValueError, re.escape(name)):
                    inv.verify(downloaded, self.output, self.commit, self.root)
                self.assertEqual(asset.read_bytes(), original[:-1])
                self.assertEqual(self.output.read_bytes(), inv.encode(record))
                asset.write_bytes(original)
        self.assertEqual(inv.verify(downloaded, self.output, self.commit, self.root), record)
        self.assertEqual(inv.verify(self.directory, self.output, self.commit, self.root), record)

    def test_changed_registry_checksum_detected_independently_of_lock_digest(self):
        record = inv.inventory(self.directory, self.commit, self.root)
        data = inv.encode(record)
        self.output.write_bytes(data)
        original = self.lock.read_bytes()
        changed = original.replace(b"e" * 64, b"a" * 64, 1)
        self.assertNotEqual(changed, original)
        self.lock.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "cargo_lock_sha256, registry_packages"):
            inv.verify(self.directory, self.output, self.commit, self.root)
        # A stale per-package list must also fail if the lock digest was updated.
        stale = self.root / "stale-inventory.json"
        stale.write_bytes(inv.encode({**record, "cargo_lock_sha256": hashlib.sha256(changed).hexdigest()}))
        with self.assertRaisesRegex(ValueError, "mismatch in registry_packages"):
            inv.verify(self.directory, stale, self.commit, self.root)
        self.assertEqual(self.lock.read_bytes(), changed)
        self.assertEqual(self.output.read_bytes(), data)
        self.lock.write_bytes(original)
        self.assertEqual(inv.verify(self.directory, self.output, self.commit, self.root), record)

    def test_changed_inputs_and_directory_membership(self):
        self.output.write_bytes(inv.encode(inv.inventory(self.directory, root=self.root)))
        asset = self.directory / self.names[0]
        asset.write_bytes(b"changed")  # Same size.
        with self.assertRaisesRegex(ValueError, self.names[0]):
            inv.verify(self.directory, self.output, root=self.root)
        asset.rename(self.directory / "extra.bin")
        with self.assertRaisesRegex(ValueError, r"Missing asset .*\nUnexpected asset"):
            inv.verify(self.directory, self.output, root=self.root)
        (self.directory / "extra.bin").unlink()
        for create, remove in ((asset.touch, asset.unlink), (asset.mkdir, asset.rmdir)):
            create()
            with self.assertRaisesRegex(ValueError, "nonempty regular asset"):
                inv.verify(self.directory, self.output, root=self.root)
            remove()
        asset.write_bytes(b"fixture")
        self.lock.write_bytes(self.lock.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "cargo_lock_sha256"):
            inv.verify(self.directory, self.output, root=self.root)

    def test_reject_changed_inventory_and_malformed_inputs(self):
        record = inv.inventory(self.directory, root=self.root)
        for assets in (record["assets"][1:], record["assets"] * 2, []):
            self.output.write_bytes(inv.encode({**record, "assets": assets}))
            with self.assertRaisesRegex(ValueError, "assets"):
                inv.verify(self.directory, self.output, root=self.root)
        for data in (b"null", b"{", inv.encode({**record, "schema_version": True})):
            self.output.write_bytes(data)
            with self.assertRaises(ValueError):
                inv.verify(self.directory, self.output, root=self.root)
        with self.assertRaisesRegex(ValueError, "commit"):
            inv.inventory(self.directory, "main", self.root)
        lock = self.lock.read_bytes()
        with self.assertRaisesRegex(ValueError, "checksum"):
            inv.registry_packages(lock.replace(b"e" * 64, b"bad"))
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            inv.registry_packages(lock.replace(b"2.0.0", b"1.0.0"))


if __name__ == "__main__":
    unittest.main()
