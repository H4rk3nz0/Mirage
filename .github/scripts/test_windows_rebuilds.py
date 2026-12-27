"""Cross-check the saved Windows comparison against its individual build records."""

import unittest

from check_portable_evidence import REPORTS, ROOT, SOURCE_13, exact, fields, read, sha, text_digest
from compare_windows_products import PORTABLE, PRODUCTS
from windows_archive import MEMBERS


class RebuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = read(REPORTS / "windows-rebuilds.json")
        cls.first, cls.second = cls.report["runs"]

    def test_separate_builds_with_matching_inputs(self):
        self.assertNotEqual(self.first["build"], self.second["build"])
        self.assertEqual(self.first["source_zip_sha256"],
                         "9cd70b4f20130a43a6a98bcbd1ba3e475c673c509c52ebd0d653549d0f28fcd8")
        for key in ("source_zip_sha256", "cargo_lock_sha256", "toolchain", "platform", "command",
                    "release_profile", "rustflags", "rust_target", "mirage_feature_sets",
                    "requested_native_links", "build_script_outputs", "omitted_link_directives"):
            self.assertEqual(self.first[key], self.second[key], key)
        for run in (self.first, self.second):
            self.assertEqual(run["state"], "completed")
            self.assertEqual(run["build_exit"], 0)
            self.assertIs(run["incremental"], False)
            self.assertEqual(set(run["products"]), set(PRODUCTS))
            self.assertGreater(run["build_seconds"], 0)
        for field in ("attestation", "native_launch_and_install"):
            self.assertEqual(self.report[field], "pending")

    def test_difference_counts_and_digests(self):
        comparison = self.report["products"]
        rows = comparison["products"]
        self.assertEqual(set(rows), set(PRODUCTS))
        for name, row in rows.items():
            for side, run in (("first", self.first), ("second", self.second)):
                product = run["products"][name]
                self.assertEqual(product["version_exit"], 0)
                self.assertEqual(row[side], {"sha256": sha(product["sha256"]), "bytes": product["size"],
                                            "coff_timestamp": product["coff_timestamp"]})
        self.check_differences(comparison)

    def check_differences(self, comparison):
        rows = comparison["products"]
        for row in rows.values():
            for side in ("first", "second"):
                sha(row[side]["sha256"])
                self.assertGreater(row[side]["bytes"], 0)
                self.assertIn(row[side]["coff_timestamp"], range(2**32))
            a, b = row["first"], row["second"]
            total = row["differing_bytes"]
            outside = row["differing_bytes_outside_coff_timestamp"]
            self.assertLessEqual(abs(a["bytes"] - b["bytes"]), outside)
            self.assertLessEqual(total, max(a["bytes"], b["bytes"]))
            self.assertIn(total - outside, range(5))
            self.assertIs(row["only_coff_timestamp_differs"], total > 0 and outside == 0)
            self.assertIs(row["exact"], total == 0)
            self.assertIs(row["exact"], a["sha256"] == b["sha256"])
            if row["exact"]:
                self.assertEqual(a, b)
        self.assertIs(comparison["exact"], all(row["exact"] for row in rows.values()))

    def test_portable_comparison(self):
        rebuilt = read(REPORTS / "rebuild-13-windows.json")
        desktop = read(REPORTS / "desktop-13.json")
        preview = desktop["preview"]
        fields(rebuilt, "preview inputs", source_sha256=SOURCE_13, lock_sha256=desktop["cargo_lock_sha256"],
               preview_sha256=preview["archive_sha256"], target=preview["target"], sdk=preview["sdk"],
               msvc=preview["msvc"], flags=preview["release"], first_jobs=2, second_jobs=1,
               schema_version=1, scope="local-windows-x64-portable", date=desktop["date"])
        fields(rebuilt["toolchain"], "compiler", host=preview["target"], rustc="1.87.0", cargo="1.87.0")
        exact(rebuilt["second_attempts"], [
            {"stage": "mirage-client-gui", "cargo_exit": 101, "error": "allocation_failed",
             "allocation_bytes": 147456},
            {"stage": "mirage-client", "cargo_exit": None, "error": "runner_disconnected", "reused_target": True},
            {"stage": "completed", "cargo_exit": 0, "reused_target": True},
        ], "preview build attempts")
        features = rebuilt["second_build"]["mirage_feature_sets"]
        self.assertTrue({"mirage-bridge", "mirage-client", "mirage-client-gui"} <= features.keys())
        self.assertEqual(set(rebuilt["products"]), set(PORTABLE))
        for name, row in rebuilt["products"].items():
            self.assertEqual(row["first"]["sha256"], preview["executables_sha256"][name])
            self.assertIs(row["second_local_path_marker"], False)
        self.assertIs(rebuilt["local_paths_found"], False)
        self.check_differences(rebuilt)
        self.assertIs(rebuilt["archive_exact"], sha(rebuilt["repacked_sha256"]) == preview["archive_sha256"])
        self.assertIs(rebuilt["archive_exact"], rebuilt["exact"])

    def test_portable_session_example(self):
        history = read(REPORTS / "compatibility-018-020.json")
        desktop = read(REPORTS / "desktop-13.json")
        run = read(REPORTS / "sessions-13-windows.json")
        fixture = text_digest(ROOT / "crates/session/examples/wire_compat.rs")
        self.assertEqual(fixture, history["fixture_sha256"])
        expected = history["sessions"]
        candidate = sha(run["sessions"]["builds"][1]["binary_sha256"])
        for old in expected["builds"]:
            self.assertNotEqual(candidate, old["binary_sha256"])
        expected["builds"][1]["binary_sha256"] = candidate
        exact(run, {
            "schema_version": 1, "scope": "session-example-only", "date": desktop["date"],
            "windows_build": history["windows_build"], "target": history["host"],
            "profile": "release", "source_sha256": SOURCE_13, "lock_sha256": desktop["cargo_lock_sha256"],
            "previous_source_sha256": history["previous"]["archive_sha256"], "fixture_sha256": fixture,
            "checker_sha256": text_digest(ROOT / ".github/scripts/check_session_interop.mjs"),
            "identical_runs": 2, "sessions": expected,
        }, "preview 13 sessions")

    def test_recorded_sections_fit_the_products(self):
        for side, run in (("first", self.first), ("second", self.second)):
            details = self.report["sections"][side]
            self.assertEqual(set(details), set(PRODUCTS))
            for exe, record in details.items():
                self.assertIs(type(record["local_user_path"]), bool)
                self.assertIs(type(record["target_directory_marker"]), bool)
                self.assertIn(".text", record["sections"])
                for section in record["sections"].values():
                    sha(section["sha256"])
                    self.assertGreaterEqual(section["file_offset"], 0)
                    self.assertGreaterEqual(section["size"], 0)
                    self.assertLessEqual(section["file_offset"] + section["size"],
                                         run["products"][exe]["size"])

    def test_zip_controls_use_the_recorded_inputs(self):
        packages = self.report["packaging"]
        preview = read(REPORTS / "desktop-10.json")
        dll = preview["windows_packaging"]["inspected_msi"]["payload_sha256"]["wintun.dll"]
        for name, run in (("first-gui", self.first), ("second-gui", self.second), ("preview-cli", None)):
            package = packages[name]
            kind = "gui" if run else "cli"
            self.assertEqual(package["kind"], kind)
            self.assertEqual(sorted(package["inputs"]), MEMBERS[kind])
            self.assertEqual(package["inputs"]["wintun.dll"], dll)
            products = ({exe: item["sha256"] for exe, item in run["products"].items()}
                        if run else preview["preview"]["executables_sha256"])
            for exe in package["inputs"].keys() & products.keys():
                self.assertEqual(package["inputs"][exe], products[exe])
            self.assertIn(package["changed_input_rejected"], MEMBERS[kind])
            self.assertEqual(package["zlib"], self.report["packaging_tools"]["zlib"])
            self.assertEqual(package["compression"], "deflate")
            self.assertEqual(package["level"], 9)
            for key, flag in (("sha256", "exact"), ("legacy_sha256", "legacy_equal")):
                a, b = package[key]
                self.assertIs(package[flag], sha(a) == sha(b))
            self.assertIs(package["exact"], True)
        same = packages["first-gui"]["sha256"] == packages["second-gui"]["sha256"]
        self.assertIs(self.report["clean_gui_archives_equal"], same)
        self.assertIs(self.report["products"]["exact"], same)
