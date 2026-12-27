"""Exercise the portable upgrade rehearsal without executing any binaries."""

import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("upgrade", ROOT / "tools/rehearse_desktop_upgrade.py")
upgrade = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(upgrade)
PREVIOUS = max(upgrade.PINS) + 1
CANDIDATE = PREVIOUS + 1


class DesktopUpgradeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.active = self.root / "active"
        self.staged = self.root / "staged"
        self.backup = self.root / "rollback"

    def archive(self, milestone=PREVIOUS, *, omit=(), extra=(), reuse=()):
        path = self.root / f"{milestone}.zip"
        root = f"Mirage-milestone-{milestone}/"
        with zipfile.ZipFile(path, "w") as z:
            files = upgrade.FILES | ({"status.md"} if milestone >= 4 else set())
            for name in sorted(files.difference(omit)):
                source = PREVIOUS if name in reuse else milestone
                z.writestr(root + name, f"fixture {source} {name}")
            for name in extra:
                entry = zipfile.ZipInfo(root + name)
                if name == "link":
                    entry.external_attr = stat.S_IFLNK << 16
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    z.writestr(entry, "test")
        return path

    def stage_pair(self):
        a, b = self.archive(), self.archive(CANDIDATE)
        return (upgrade.stage(a, self.active, upgrade.digest(a)),
                upgrade.stage(b, self.staged, upgrade.digest(b)))

    def test_unknown_unpinned_or_changed_archive_rejected_before_extraction(self):
        archive = self.archive()
        for pin in (None, "0" * 64):
            with self.assertRaises(upgrade.CheckFailed):
                upgrade.stage(archive, self.active, pin)
            self.assertFalse(self.active.exists())
        # A new explicit digest cannot override a known preview's pin.
        for milestone in (3, 4, 5):
            fake = self.archive(milestone)
            with self.assertRaisesRegex(upgrade.CheckFailed, "pinned preview"):
                upgrade.stage(fake, self.active, upgrade.digest(fake))

    def test_missing_extra_duplicate_and_path_aliases_rejected(self):
        for missing, extra in [
            (["mirage-client.exe"], []), ([], ["extra.dll"]), ([], ["README.txt"]),
            (["README.txt"], ["../README.txt"]), (["README.txt"], [r"..\README.txt"]),
            (["README.txt"], ["readme.txt"]), (["README.txt"], ["README.txt:extra"]),
        ]:
            with self.subTest(missing=missing, extra=extra):
                archive = self.archive(omit=missing, extra=extra)
                with self.assertRaises(upgrade.CheckFailed):
                    upgrade.stage(archive, self.active, upgrade.digest(archive))
                self.assertFalse(self.active.exists())
                self.assertFalse((self.root / "README.txt").exists())

    def test_size_limit_and_symlink_protect_staging(self):
        archive = self.archive()
        with patch.object(upgrade, "MAX_MEMBER", 4), self.assertRaises(upgrade.CheckFailed):
            upgrade.stage(archive, self.active, upgrade.digest(archive))
        with patch.object(upgrade, "FILES", upgrade.FILES | {"link"}):
            archive = self.archive(omit=["link"], extra=["link"])
            with self.assertRaises(upgrade.CheckFailed):
                upgrade.stage(archive, self.active, upgrade.digest(archive))
        self.assertFalse(self.active.exists())

    def test_mixed_binaries_prevent_candidate_launch_and_restore_previous(self):
        old, new = self.stage_pair()
        gui = "mirage-client-gui.exe"
        (self.staged / gui).write_bytes((self.active / gui).read_bytes())
        with self.assertRaises(upgrade.PackageMismatch):
            with upgrade.upgrade(self.active, self.staged, self.backup, new):
                self.fail("mixed package was activated")
        old.verify(self.active)
        self.assertFalse(self.backup.exists())

    def test_rollback_on_success_and_command_failure(self):
        old, new = self.stage_pair()
        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
            with upgrade.upgrade(self.active, self.staged, self.backup, new):
                new.verify(self.active)
                raise RuntimeError("fixture failure")
        old.verify(self.active)
        new.verify(self.staged)
        with upgrade.upgrade(self.active, self.staged, self.backup, new):
            new.verify(self.active)
            old.verify(self.backup)
        old.verify(self.active)
        new.verify(self.staged)
        self.assertFalse(self.backup.exists())

    def test_missing_stage_restores_previous(self):
        old, new = self.stage_pair()
        with self.assertRaises(FileNotFoundError):
            with upgrade.upgrade(self.active, self.root / "missing", self.backup, new):
                self.fail("missing package was activated")
        old.verify(self.active)
        self.assertFalse(self.backup.exists())

    def test_private_environment_and_command_timeout(self):
        with patch.dict(os.environ, {"MIRAGE_INVITE": "private", "SYSTEMROOT": "system"}), \
                patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("private", 20)) as run:
            with self.assertRaises(upgrade.CheckFailed) as caught:
                upgrade.run(self.root, Path("test.exe"), "--version")
            self.assertNotIn("private", str(caught.exception))
            kwargs = run.call_args.kwargs
            self.assertNotIn("MIRAGE_INVITE", kwargs["env"])
            self.assertEqual(kwargs["env"]["APPDATA"], str(self.root))
            self.assertEqual(kwargs["timeout"], 20)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)

    def simulate(self, check, rejection="settings", *, reuse=()):
        previous, candidate = self.archive(), self.archive(CANDIDATE, reuse=reuse)

        def generate(home, _install, milestone):
            pair = {role: home / f"private-{milestone}-{role}" for role in upgrade.ROLES}
            for path in pair.values():
                path.write_bytes(b'{"invite":"private","other":"unchanged"}')
            return pair

        def reject(home, binary, *args, code):
            self.assertEqual(binary.name, "mirage-client.exe")
            self.assertEqual(code, 2)
            self.assertEqual(args[0], "--config")
            self.assertEqual(args[2:], ("--management-bind", "127.0.0.1:19443", "--check-config", "--json"))
            self.assertEqual(json.loads(args[1].read_bytes()),
                             {"invite": "unsupported://fixture", "other": "unchanged"})
            return json.dumps({"schema_version": 1, "role": "client", "ok": False,
                               "signature_verified": False, "summary": None, "error": rejection}).encode()

        with patch.object(upgrade, "versions", return_value="same-version"), \
                patch.object(upgrade, "run", reject), \
                patch.object(upgrade, "generate", generate), patch.object(upgrade, "check_pair", check):
            return upgrade.rehearse(self.root, previous, candidate,
                                    upgrade.digest(previous), upgrade.digest(candidate))

    def test_setup_only_change_swaps_setup_and_records_both_digests(self):
        setup = "mirage-setup.exe"
        retained = (upgrade.FILES | {"status.md"}) - {setup}
        with patch.object(upgrade.shutil, "copyfile", wraps=upgrade.shutil.copyfile) as copy:
            result = self.simulate(lambda *_: {}, reuse=retained)
        copy.assert_called_once_with(self.active / setup, self.staged / setup)
        self.assertEqual(result["mixed_executable"], {
            "name": setup, "previous_sha256": upgrade.digest(self.active / setup),
            "candidate_sha256": upgrade.digest(self.staged / setup),
        })
        old, new = result["packages"]
        self.assertEqual(old["gui_sha256"], new["gui_sha256"])
        self.assertEqual(old["client_sha256"], new["client_sha256"])
        self.assertTrue(result["mixed_package_rejected"])
        self.assertFalse(self.backup.exists())

    def test_documentation_only_change_rejected_before_launch(self):
        previous = self.archive()
        candidate = self.archive(CANDIDATE, reuse={name for name in upgrade.FILES if name.endswith(".exe")})
        with patch.object(upgrade, "run") as run, self.assertRaisesRegex(upgrade.CheckFailed, "changed executable"):
            upgrade.rehearse(self.root, previous, candidate, upgrade.digest(previous), upgrade.digest(candidate))
        run.assert_not_called()

    def test_matrix_checks_both_directions_without_publishing_synthetic_data(self):
        gui = "mirage-client-gui.exe"
        with patch.object(upgrade.shutil, "copyfile", wraps=upgrade.shutil.copyfile) as copy:
            result = self.simulate(lambda *_: {"summary": "private"})
        copy.assert_called_once_with(self.active / gui, self.staged / gui)
        self.assertNotIn("mixed_executable", result)
        self.assertEqual([(r["reader"], r["writer"]) for r in result["preflight"]],
                         [(CANDIDATE, PREVIOUS), (CANDIDATE, CANDIDATE),
                          (PREVIOUS, PREVIOUS), (PREVIOUS, CANDIDATE)])
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["configuration_files_preserved"], 4)
        recovery = result["recovery"]
        self.assertEqual(recovery["schema_version"], 1)
        self.assertEqual(recovery["checked_files"]["package_files"], 22)
        self.assertEqual([(s["phase"], s["active"]) for s in recovery["checkpoints"]],
                         [("baseline", PREVIOUS), ("failed_swap_rollback", PREVIOUS),
                          ("upgraded", CANDIDATE), ("rolled_back", PREVIOUS)])
        for step in recovery["checkpoints"]:
            self.assertTrue(step["file_bytes_and_permissions_preserved"])
            self.assertTrue(step["local_wintun_dll_absent"])
            self.assertEqual(step["unsupported_invite_exit"], 2)
        self.assertEqual("owner_group_dacl" in recovery["permission_checks"], os.name == "nt")
        self.assertIn("unsupported_gui_profile_schema", result["not_exercised"])
        self.assertNotIn("unsupported://", json.dumps(result))
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn(str(self.root), json.dumps(result))

    def candidate_active(self, active):
        return f"fixture {CANDIDATE} ".encode() in (active / "README.txt").read_bytes()

    def test_profile_mutation_is_detected_during_upgrade(self):
        def check(home, active, _files):
            if self.candidate_active(active):
                (home / "mirage" / "gui-profiles.json").write_bytes(b"[]")
            return {}

        with self.assertRaisesRegex(upgrade.CheckFailed, "profile or config changed"):
            self.simulate(check)
        self.assertFalse(self.candidate_active(self.active))

    def test_permission_only_change_to_read_only_config_fails_and_rolls_back(self):
        def check(home, active, files):
            if self.candidate_active(active):
                self.assertFalse(files["client"].stat().st_mode & stat.S_IWRITE)
                files["client"].chmod(stat.S_IREAD | stat.S_IWRITE)
            return {}

        with self.assertRaisesRegex(upgrade.CheckFailed, "Synthetic file permissions"):
            self.simulate(check)
        self.assertFalse(self.candidate_active(self.active))

    def test_permission_only_change_to_backup_fails(self):
        def check(home, active, files):
            if self.candidate_active(active):
                (self.backup / "README.txt").chmod(stat.S_IREAD)
            return {}

        with self.assertRaisesRegex(upgrade.CheckFailed, "Package file permissions"):
            self.simulate(check)
        self.assertFalse(self.candidate_active(self.active))

    def test_unexpected_local_driver_fails_without_loading_it(self):
        def check(home, active, files):
            if self.candidate_active(active):
                (home / "WinTun.DLL").write_bytes(b"placeholder")
            return {}

        with self.assertRaisesRegex(upgrade.CheckFailed, "Unexpected local Wintun"):
            self.simulate(check)
        self.assertFalse(self.candidate_active(self.active))

    def test_wrong_rejection_category_does_not_count_as_unsupported_invite(self):
        with self.assertRaisesRegex(upgrade.CheckFailed, "settings validation"):
            self.simulate(lambda *_: {}, rejection="config")

    def test_changed_preflight_semantics_fail_even_for_same_version(self):
        with self.assertRaisesRegex(upgrade.CheckFailed, "reinterpreted"):
            self.simulate(lambda _home, active, _files: (active / "README.txt").read_bytes())
