"""Mutate archived historical reports in memory. No programs run."""

import contextlib
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_portable_evidence as evidence


class PortableEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.records = [evidence.read(evidence.REPORTS / name) for name in evidence.HISTORY]

    def rejected(self, *changes):
        for index, path, replacement in changes:
            with self.subTest(record=index, path=path):
                data = deepcopy(self.records)
                obj = data[index]
                for key in path[:-1]:
                    obj = obj[key]
                obj[path[-1]] = replacement
                with self.assertRaises(ValueError):
                    evidence.check(*data)

    def test_full_chain_and_native_scope_message(self):
        evidence.check(*self.records[:3])
        evidence.check(*self.records[:4])
        evidence.check(*self.records[:5])
        evidence.check(*self.records[:6])
        with self.assertRaises(ValueError):
            evidence.check(*self.records[:5], console=self.records[6])
        with self.assertRaises(ValueError):
            evidence.check(*self.records[:3], None)
        with self.assertRaises(ValueError):
            evidence.check(*self.records[:3], cli=self.records[4])
        with self.assertRaises(ValueError):
            evidence.check(*self.records[:3], fourteen=self.records[5])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(evidence.main(), 0)
        self.assertIn("10, 13, 14 and 16", out.getvalue())
        self.assertIn("16 historical cases", out.getvalue())
        self.assertIn("original worker ownership passed. Process stability failed", out.getvalue())
        self.assertIn("clean worker ownership passed", out.getvalue())
        self.assertIn("Native checks remain pending", out.getvalue())

    def test_current_desktop_rejects_stale_packages_and_inflated_claims(self):
        current = evidence.read(evidence.REPORTS / "desktop-16.json")
        previous, console = self.records[-2:]
        for path, value in (
            (("executables_sha256", evidence.GUI), previous["executables_sha256"][evidence.GUI]),
            (("executables_sha256", evidence.CLIENT), "1" * 64),
            (("upgrade", "rollback_after_failure"), False),
            (("console", "direct", 0, "vt_after"), True),
            (("inspected_msi", "payload_sha256", evidence.GUI), "2" * 64),
            (("lifecycle", "clean", "ownership_ok"), False),
            (("lifecycle", "original", "process_counts_ok"), True),
            (("native_clipboard",), "passed"),
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                changed = deepcopy(current)
                row = changed
                for key in path[:-1]:
                    row = row[key]
                row[path[-1]] = value
                evidence.check_current(changed, previous, console, self.records[3])

    def test_preview_cli_identity_and_scope(self):
        old = self.records[0]["candidate_base"]["cli_sha256"]
        self.rejected(
            (4, ("source_sha256",), self.records[3]["base_source_sha256"]),
            (4, ("preview_sha256",), self.records[2]["preview"]["archive_sha256"]),
            (4, ("lock_sha256",), self.records[1]["cargo_lock_sha256"]),
            (4, ("checker_sha256",), "a" * 64),
            (4, ("previous", "keygen"), "b" * 64),
            (4, ("current", "client"), old["client"]),
            (4, ("current", "bridge"), old["bridge"]),
            (4, ("current", "keygen"), "c" * 64),
            (4, ("scope",), "sessions"),
            (4, ("sessions",), self.records[0]["sessions"]),
            (4, ("windows_build",), 29649),
            (4, ("target",), "aarch64-pc-windows-msvc"),
            (4, ("date",), "2026-12-26"),
        )

    def test_preview_cli_requires_both_runs_and_all_cases(self):
        rows = self.records[4]["cli"]["checks"]
        self.rejected(
            (4, ("identical_runs",), 1),
            (4, ("identical_runs",), 2.0),
            (4, ("schema_version",), True),
            (4, ("cli", "versions", "current"), evidence.PREVIOUS),
            (4, ("cli", "checks"), rows[:-1]),
            (4, ("cli", "checks", 3), rows[0]),
            (4, ("cli", "checks", 9, "role"), "bridge"),
            (4, ("cli", "checks", 4, "observed_exit"), False),
            (4, ("cli", "inputs_unchanged"), False),
        )

    def test_cli_harness_allows_checkout_line_endings_only(self):
        sources = evidence.ROOT / "tools"
        with tempfile.TemporaryDirectory() as root, patch.object(evidence, "ROOT", Path(root)):
            tools = Path(root) / "tools"
            tools.mkdir()
            for name in ("check_legacy_cli.py", "console_smoke.py"):
                raw = (sources / name).read_bytes().replace(b"\r\n", b"\n")
                (tools / name).write_bytes(raw.replace(b"\n", b"\r\n"))
            evidence.check(*self.records)
            for harness in tools.iterdir():
                raw = harness.read_bytes()
                harness.write_bytes(raw + b"# edited\n")
                with self.subTest(harness=harness.name), self.assertRaises(ValueError):
                    evidence.check(*self.records)
                harness.write_bytes(raw)

    def test_setup_only_change_and_rollback_to_thirteen(self):
        mixed = ("upgrade", "mixed_executable")
        old = self.records[3]["preview"]["executables_sha256"]
        self.rejected(
            (5, ("archive_sha256",), "e" * 64),
            (5, ("identical_packages",), 1),
            (5, ("identical_upgrade_runs",), 1),
            (5, ("executables_sha256", evidence.SETUP), old[evidence.SETUP]),
            *((5, ("executables_sha256", name), "d" * 64) for name in old if name != evidence.SETUP),
            (5, (*mixed, "name"), evidence.GUI),
            (5, (*mixed, "previous_sha256"), evidence.SETUP_14),
            (5, (*mixed, "candidate_sha256"), old[evidence.SETUP]),
            (5, ("upgrade", "packages", 1, "gui_sha256"), "a" * 64),
            (5, ("upgrade", "preflight", 2, "writer"), 14),
            (5, ("upgrade", "recovery", "checkpoints", 3, "active"), 14),
            (5, ("upgrade", "rollback_after_failure"), False),
            (5, ("upgrade", "not_exercised"), []),
        )

    def test_direct_setup_preserves_the_mode_and_cmd_has_its_own_control(self):
        self.rejected(
            (6, ("test_sha256",), self.records[5]["console"]["test_sha256"]),
            (6, ("executable_sha256",), "a" * 64),
            (6, ("direct", 0, "vt_after"), True),
            (6, ("direct", 1, "vt_at_choice"), False),
            (6, ("direct", 0, "escape_visible"), True),
            (6, ("cmd", 0, "vt_at_choice"), True),
            (6, ("cmd_exit_only", 0, "vt_after"), False),
        )

    def test_setup_console_off_on_and_redirected_output(self):
        console = self.records[5]["console"]
        self.rejected(
            (5, ("console", "test_sha256"), "a" * 64),
            (5, ("console", "source_sha256"), "b" * 64),
            (5, ("console", "lock_sha256"), "c" * 64),
            (5, ("console", "before_sha256"), console["after_sha256"]),
            (5, ("console", "after_sha256"), console["before_sha256"]),
            (5, ("console", "scope"), "installer"),
            (5, ("console", "identical_runs"), 2.0),
            (5, ("console", "before"), console["after"]),
            (5, ("console", "before", 1, "vt_at_choice"), False),
            (5, ("console", "after", 0, "vt_after"), False),
            (5, ("console", "after", 0, "escape_visible"), True),
            (5, ("console", "after", 1, "exit_code"), True),
            (5, ("console", "redirected", "checks"), 4),
            (5, ("console", "redirected", "same_text"), False),
            (5, ("console", "redirected", "escape_visible"), True),
        )

    def test_full_rebuild_and_rollback_to_ten(self):
        old = self.records[2]["preview"]["executables_sha256"]
        trial = ("portable", "results", 0)
        self.rejected(
            (3, ("preview", "rebuilt"), list(reversed(sorted(old)))),
            (3, ("preview", "rebuilt"), [evidence.GUI]),
            (3, ("preview", "unchanged_from_checkpoint"), 10),
            (3, ("preview", "executables_sha256", "mirage-setup.exe"), old["mirage-setup.exe"]),
            (3, ("preview", "local_user_paths_found"), 0),
            (3, ("portable", "identical_runs_per_pair"), 1),
            (3, (*trial, "packages", 0, "client_sha256"), "e" * 64),
            (3, (*trial, "recovery", "checkpoints", 3, "active"), 8),
            (3, ("windows_packaging", "shortcut_marker_verified"), False),
            (3, ("windows_packaging", "inspected_msi", "payload_sha256", evidence.CLIENT), old[evidence.CLIENT]),
            (3, ("lifecycle", "report"), "supervisors-3-windows.json"),
            (3, ("lifecycle", "test_exe_sha256"), "f" * 64),
            (3, ("lifecycle", "report_sha256"), "a" * 64),
            (3, ("lifecycle", "fixture_joins_ok"), False),
            (3, ("lifecycle", "process_counts_ok"), True),
        )

    def test_profile_history_and_callback_scope(self):
        ui = ("headless_desktop",)
        self.rejected(
            (1, (*ui, "unsupported_field_guard_before"), "passed"),
            (1, (*ui, "cases", 4), "restore"),
            (2, (*ui, "profile_fixture"), "failed"),
            (3, (*ui, "duplicate_names"), "accepted"),
            (3, (*ui, "keyboard_2x_long_names"), "pending"),
            (3, (*ui, "passed"), 54),
            (3, ("packet_flow", "scope"), "Android"),
            (3, ("packet_flow", "stop_and_cancel"), 1),
            (3, ("packet_flow", "callbacks_per_path"), 7),
            (3, ("packet_flow", "native_mobile"), "passed"),
        )

    def test_render_names_and_digests_across_both_previews(self):
        ui = "headless_desktop"
        self.rejected(
            (2, (ui, "renders_identical_to_preview_8"), 17),
            (3, (ui, "renders_identical_to_preview_10"), 17),
            (3, (ui, "render_sha256", "offline.bmp"), "e" * 64),
        )
        renders = self.records[2][ui]["render_sha256"]
        self.records[3][ui]["render_sha256"] = renders
        digest = renders.pop("ready.bmp")
        for name, value in (("other.bmp", digest), ("ready.bmp", "invalid"),
                            ("ready.bmp", renders["offline.bmp"])):
            with self.subTest(name=name), self.assertRaises(ValueError):
                renders[name] = value
                evidence.check(*self.records)
            del renders[name]

    def test_historical_supervisor_worker_and_outcome_drift(self):
        with tempfile.TemporaryDirectory() as root:
            copies = {}
            for version in range(1, 6):
                src = evidence.REPORTS / f"supervisors-{version}-windows.json"
                copies[version] = Path(root) / src.name
                copies[version].write_bytes(src.read_bytes())
            with patch.object(evidence, "REPORTS", Path(root)):
                evidence.check(*self.records)
                for version, key, value in ((1, "test_sha256", "a" * 64), (2, "stage", "work"),
                                            (4, "test_sha256", "b" * 64), (4, "validation_reaps", 999)):
                    path = copies[version]
                    saved = path.read_bytes()
                    record = json.loads(saved)
                    target = record["outcomes"]["restart"] if key == "validation_reaps" else record
                    target[key] = value
                    path.write_text(json.dumps(record), encoding="utf-8")
                    with self.subTest(version=version, key=key), self.assertRaises(ValueError):
                        evidence.check(*self.records)
                    path.write_bytes(saved)

    def test_supervisor_requires_correct_ownership_and_actual_count_drift(self):
        record = self.records[3]["lifecycle"]
        original = evidence.read(evidence.REPORTS / record["report"])
        bad_owner = deepcopy(original)
        bad_owner["outcomes"]["restart"]["validation_reaps"] -= 1
        timing_only = deepcopy(original)
        for sample in timing_only["samples"]:
            if sample["phase"] == "final":
                for role in ("idle", "restart"):
                    for key in ("handles", "threads", "by_type", "thread_handles"):
                        sample[role][key] = original["samples"][9][role][key]
        timing_only["samples"][0]["idle"]["elapsed_ms"] = 2000
        with tempfile.TemporaryDirectory() as root, patch.object(evidence, "REPORTS", Path(root)):
            for modified in (bad_owner, timing_only):
                raw = json.dumps(modified).encode()
                (Path(root) / record["report"]).write_bytes(raw)
                with self.assertRaises(ValueError):
                    evidence.supervisor({**record, "report_sha256": hashlib.sha256(raw).hexdigest()}, 5)

    def test_compatibility_checks_all_cases_and_both_directions(self):
        cli, sessions = self.records[0]["cli"], self.records[0]["sessions"]
        self.rejected(
            (0, ("cli", "checks"), cli["checks"][:-1]),
            (0, ("cli", "checks", 3), cli["checks"][0]),
            (0, ("cli", "checks", 6, "observed_exit"), 0),
            (0, ("cli", "checks", 0, "expected_exit"), False),
            (0, ("cli", "inputs_unchanged"), False),
            (0, ("sessions", "checks", 2), sessions["checks"][0]),
            (0, ("sessions", "checks", 1, "responder_exit"), 2),
            (0, ("sessions", "builds", 0, "wire_version"), 2),
            (0, ("sessions", "builds", 1, "version"), "0.1.8-alpha.1"),
        )

    def test_build_identity_and_ancestry(self):
        self.rejected(
            (0, ("candidate_bundle_sha256",), "a" * 64),
            (0, ("candidate_base", "cli_sha256", "bridge"), "b" * 64),
            (1, ("cargo_lock_sha256",), "c" * 64),
            (1, ("preview", "compiler"), "rustc 1.86.0"),
            (1, ("windows_packaging", "inspected_msi", "payload_sha256", "mirage-client.exe"), "a" * 64),
            (1, ("portable", "results", 1, "packages", 0, "gui_sha256"), "a" * 64),
            (2, ("portable", "results", 0, "packages", 0, "client_sha256"), "a" * 64),
            (2, ("preview", "archive_sha256"), "a" * 64),
            (2, ("preview", "executables_sha256", "mirage-setup.exe"), "a" * 64),
            (2, ("preview", "unchanged_from_checkpoint"), 5),
            (2, ("preview", "version"), "0.2.0"),
            (2, ("preview", "release", "lto"), 0),
            (2, ("date",), "2025-12-30"),
        )

    def test_supervisor_and_marker_evidence(self):
        self.rejected(
            (2, ("lifecycle", "report"), "supervisors-2-windows.json"),
            (2, ("lifecycle", "report_sha256"), "b" * 64),
            (2, ("lifecycle", "test_exe_sha256"), "c" * 64),
            (2, ("lifecycle", "process_counts_ok"), True),
            (2, ("lifecycle", "review_exit"), 0),
            (2, ("windows_packaging", "shortcut_marker_verified"), False),
            (2, ("windows_packaging", "inspected_msi", "payload_sha256", "mirage-client-gui.exe"), "a" * 64),
        )

    def test_preflight_rollback_scope_and_native_claims(self):
        trial = ("portable", "results", 0)
        steps = (*trial, "recovery", "checkpoints")
        self.rejected(
            (1, (*trial, "preflight", 0, "reader"), 4),
            (2, (*trial, "preflight", 1, "malformed_bridge_exit"), 0),
            (2, (*trial, "preflight", 2, "client_exit"), False),
            (2, (*trial, "recovery", "permission_checks"), ["mode"]),
            (2, (*steps, 1, "file_bytes_and_permissions_preserved"), False),
            (2, (*steps, 3, "active"), 10),
            (2, (*trial, "not_exercised"), []),
            (1, ("headless_desktop", "interactive_desktop"), "passed"),
            (2, ("headless_desktop", "native_clipboard"), "passed"),
            (2, ("windows_packaging", "hardware_driver"), "passed"),
            (2, ("windows_packaging", "distributed_msi"), 0),
            (2, ("windows_packaging", "native_installer_lifecycle"), "passed"),
        )

    def test_duplicate_fields_and_missing_records_fail(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "record.json"
            path.write_bytes(b'{"cli":{"ok":false,"ok":true}}')
            with self.assertRaises(ValueError):
                evidence.read(path)
            with patch.object(evidence, "REPORTS", Path(root)), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(evidence.main(), 1)


if __name__ == "__main__":
    unittest.main()
