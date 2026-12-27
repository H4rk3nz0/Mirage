"""Offline checks for the workspace manifests and operator documentation."""

import json
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

from check_workspace_lock import check_versions


ROOT = Path(__file__).resolve().parents[2]
GUIDES = [ROOT / name for name in ("README.md", "QUICKSTART.md", "CHANGELOG.md")]
GUIDES.extend(sorted((ROOT / "docs").rglob("*.md")))


def manifest(path):
    with path.open("rb") as source:
        return tomllib.load(source)


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"invalid JSON constant {value!r}")


def headings(lines):
    # The guides use ATX headings and simple inline links. Keep repeated
    # headings addressable with GitHub's numbered suffix.
    seen = set()
    for _, line in lines:
        match = re.match(r"^#{1,6}\s+(.+)$", line)
        if match:
            slug = re.sub(r"[^\w -]", "", match[1].strip().lower()).replace(" ", "-")
            name = slug
            index = 0
            while name in seen:
                index += 1
                name = f"{slug}-{index}"
            seen.add(name)
    return seen


class WorkspaceTests(unittest.TestCase):
    def test_locked_workspace_versions(self):
        self.assertEqual(check_versions(ROOT), [])

    @unittest.skipUnless(shutil.which("cargo"), "requires Cargo")
    def test_build_prepares_missing_and_stale_lockfiles(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        manifest = root / "Cargo.toml"
        lock = root / "Cargo.lock"
        manifest.write_text(
            '[workspace]\nmembers = ["a", "b"]\nresolver = "2"\n'
            '[workspace.package]\nversion = "1.0.0-alpha.1"\n'
        )
        for name in ("a", "b"):
            member = root / name
            (member / "src").mkdir(parents=True)
            (member / "src/lib.rs").touch()
            (member / "Cargo.toml").write_text(
                f'[package]\nname = "{name}"\nversion.workspace = true\nedition = "2021"\n'
            )

        refresh = "cargo tree --workspace --depth 0"
        for path in (".github/actions/prepare-lock/action.yml", "scripts/build-release.sh"):
            self.assertIn(refresh, (ROOT / path).read_text(encoding="utf-8"))

        def tree(*extra):
            return subprocess.run(
                [*refresh.split(), "--offline", *extra], cwd=root, capture_output=True, timeout=30
            )

        for case in ("absent", "current", "version bump", "partial update"):
            with self.subTest(case=case):
                if case == "version bump":
                    manifest.write_bytes(manifest.read_bytes().replace(b"alpha.1", b"alpha.2"))
                if case == "partial update":
                    lock.write_bytes(lock.read_bytes().replace(b"alpha.2", b"alpha.1", 1))
                    self.assertEqual(len(check_versions(root)), 1)
                before = lock.read_bytes() if lock.exists() else None
                self.assertEqual(tree("--locked").returncode == 0, case == "current")
                tree().check_returncode()
                resolved = lock.read_bytes()
                self.assertEqual(check_versions(root), [])
                if case == "current":
                    self.assertEqual(resolved, before)
                tree("--locked").check_returncode()
                self.assertEqual(lock.read_bytes(), resolved)

    def test_partial_version_bump_and_missing_member(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["a", "b"]\n[workspace.package]\nversion = "1.2.3"\n'
        )
        for name in ("a", "b"):
            (root / name).mkdir()
            (root / name / "Cargo.toml").write_text(
                f'[package]\nname = "{name}"\nversion.workspace = true\n'
            )
        lock = '[[package]]\nname = "a"\nversion = "1.2.3"\n'
        lock += '[[package]]\nname = "b"\nversion = "1.2.3"\nsource = "registry+example"\n'
        for version in (None, "1.2.2", "1.2.3"):
            with self.subTest(version=version):
                local = f'[[package]]\nname = "b"\nversion = "{version}"\n' if version else ""
                (root / "Cargo.lock").write_text(lock + local)
                errors = check_versions(root)
                if version == "1.2.3":
                    self.assertEqual(errors, [])
                else:
                    self.assertEqual(len(errors), 1)
                    self.assertIn("b expects 1.2.3", errors[0])
                    self.assertIn(version or "missing", errors[0])

    def test_toolchain_and_members(self):
        workspace = manifest(ROOT / "Cargo.toml")["workspace"]
        toolchain = manifest(ROOT / "rust-toolchain.toml")["toolchain"]
        self.assertEqual(toolchain["channel"], workspace["package"]["rust-version"])
        self.assertCountEqual(workspace["members"], [
            path.parent.relative_to(ROOT).as_posix()
            for path in (ROOT / "crates").glob("*/Cargo.toml")
        ], "Each crate under crates/ must be checked by the workspace jobs")
        for member in workspace["members"]:
            with self.subTest(member=member):
                package = manifest(ROOT / member / "Cargo.toml")["package"]
                for field in ("version", "edition", "rust-version", "license"):
                    self.assertEqual(package.get(field), {"workspace": True}, field)

    def test_guide_examples_and_links(self):
        prose = {}
        for path in GUIDES:
            lines = path.read_text(encoding="utf-8").splitlines()
            prose[path] = []
            start = None
            for number, line in enumerate(lines, 1):
                if start is None:
                    if line.startswith("```"):
                        start = number
                        language = line[3:].strip()
                    else:
                        prose[path].append((number, line))
                elif line.rstrip() == "```":
                    if language == "json":
                        with self.subTest(file=path.relative_to(ROOT), line=start):
                            json.loads("\n".join(lines[start:number - 1]),
                                       object_pairs_hook=strict_object, parse_constant=invalid_constant)
                    start = None
            with self.subTest(file=path.relative_to(ROOT)):
                self.assertIsNone(start, f"Unclosed code fence at line {start}")

        anchors = {path: headings(lines) for path, lines in prose.items()}
        for path, lines in prose.items():
            for number, line in lines:
                for href in re.findall(r"\]\(([^ )]+)", line):
                    link = urlsplit(href)
                    if link.scheme or link.netloc:
                        continue
                    # These relative GitHub links lead to the repository releases page.
                    if href in ("../../releases", "../../../releases"):
                        continue
                    with self.subTest(file=path.relative_to(ROOT), line=number, link=href):
                        target = (path.parent / unquote(link.path)).resolve() if link.path else path
                        self.assertTrue(target.is_relative_to(ROOT), "link leaves workspace")
                        self.assertTrue(target.exists(), "missing link target")
                        if link.fragment and target in anchors:
                            self.assertIn(unquote(link.fragment), anchors[target])
