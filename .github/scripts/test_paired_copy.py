"""Exercise paired recording and replay with inert files and a mock observer."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
try:
    import paired_copy as pc
finally:
    sys.path.pop(0)


PAYLOAD = 2_147_483_648
HOST = {"os": "Windows", "os_build": "10.0.22631", "machine": "AMD64",
        "logical_cpus": 8, "cpu_model": "Synthetic CPU"}
FLAGS = "-D warnings -C link-arg=/DEBUG:NONE"


def success(n=10):
    return {"status": "ok", "exit_code": 0, "cpu_ns": n * 2048, "peak_rss_bytes": 4096 + n,
            "sample": {"schema_version": 1, "payload_bytes": PAYLOAD, "delivered_bytes": PAYLOAD,
                       "first_byte_ns": n, "completion_ns": n + 200}}


def failure(status="timeout", code=None):
    return {"status": status, "exit_code": code, "cpu_ns": None, "peak_rss_bytes": None, "sample": None}


class PairedCopyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.a, self.b, self.data = root / "A", root / "B", root / "samples.jsonl"
        self.name = "copy_trial.exe" if os.name == "nt" else "copy_trial"
        self.enterContext(patch.object(pc, "host", return_value=HOST.copy()))
        self.run_child = self.enterContext(patch.object(pc, "run_trial", return_value=success()))
        self.build(self.a)
        self.build(self.b)

    def build(self, folder, binary=b"fixture", **overrides):
        folder.mkdir(exist_ok=True)
        (folder / self.name).write_bytes(binary)
        manifest = {
            "schema_version": 1, "binary_sha256": hashlib.sha256(binary).hexdigest(),
            "source_sha256": "a" * 64, "lock_sha256": "b" * 64, "harness_sha256": "c" * 64,
            "rustc": "1.87.0", "rustc_commit": "d" * 40, "target": "x86_64-pc-windows-msvc",
            "profile": "release", "rustflags": FLAGS, "codegen_units": 16, "lto": False,
            **overrides,
        }
        (folder / "build.json").write_text(json.dumps(manifest), encoding="utf-8")

    def rows(self):
        return [json.loads(line) for line in self.data.read_bytes().splitlines()]

    def write_rows(self, rows):
        self.data.write_bytes(b"".join(json.dumps(row).encode() + b"\n" for row in rows))

    def cli(self, action, expected):
        args = [action, str(self.data)]
        if action == "record":
            args = ["record", str(self.a), str(self.b), str(self.data), "--seed", "1"]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(pc.main(args), expected)
        if expected == 2:
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn(str(self.data.parent), err.getvalue())
            return None
        self.assertEqual(err.getvalue(), "")
        return json.loads(out.getvalue())

    def test_balanced_order_same_binary_replay_and_exclusive_creation(self):
        report = self.cli("record", 0)
        rows = self.rows()
        self.assertEqual(rows[0]["seed"], 1)
        expected = [(phase, pair, side) for phase, count in (("warmup", 2), ("measure", 30))
                    for pair in range(1, count + 1) for side in ("BA" if pair % 2 else "AB")]
        self.assertEqual([(r["phase"], r["pair"], r["side"]) for r in rows[1:]], expected)
        self.assertEqual(self.run_child.call_args_list, [
            call((self.a if side == "A" else self.b) / self.name, 40) for _, _, side in expected
        ])
        self.assertEqual(report["kind"], "same_binary_control")
        self.assertTrue(report["target_matches_host_architecture"])
        self.assertEqual(report["cpu_scope"], "child_before_ack")
        self.assertIsNone(report["allocation_count"])
        self.assertEqual(report["complete_pairs"], 30)
        self.run_child.reset_mock()
        original = self.data.read_bytes()
        self.cli("record", 2)
        self.assertEqual(self.data.read_bytes(), original)
        self.assertEqual(self.cli("review", 0), report)
        self.run_child.assert_not_called()

    def test_same_inputs_control_and_host_architecture_annotation(self):
        flags = FLAGS + " -C link-arg=/Brepro"
        self.build(self.a, rustflags=flags)
        self.build(self.b, b"rebuilt", rustflags=flags)
        with patch.object(pc, "host", return_value={**HOST, "machine": "ARM64", "cpu_model": None}):
            report = self.cli("record", 0)
        self.assertEqual(report["kind"], "same_inputs_control")
        self.assertFalse(report["target_matches_host_architecture"])

    def test_failures_are_retained_without_retries_and_reviewed_offline(self):
        invalid = success()
        invalid["sample"]["delivered_bytes"] -= 1
        attempts = [success() for _ in range(64)]
        attempts[0], attempts[4], attempts[6] = failure(), failure("exit", 17), invalid
        self.run_child.side_effect = attempts
        report = self.cli("record", 1)
        self.assertEqual(self.run_child.call_count, 64)
        rows = self.rows()
        self.assertEqual(len(rows), 65)
        self.assertEqual(rows[5]["exit_code"], 17)
        self.assertEqual(rows[7]["status"], "payload")
        for key in ("sample", "cpu_ns", "peak_rss_bytes"):
            self.assertIsNone(rows[7][key])
        self.assertEqual(report["successes"], {"A": 29, "B": 29})
        self.assertEqual(report["complete_pairs"], 28)
        self.assertCountEqual(report["failures"], [
            {"phase": "warmup", "side": "B", "status": "timeout", "count": 1},
            {"phase": "measure", "side": "B", "status": "exit", "count": 1},
            {"phase": "measure", "side": "A", "status": "payload", "count": 1},
        ])
        self.run_child.reset_mock()
        self.assertEqual(self.cli("review", 1), report)
        self.run_child.assert_not_called()

    def test_preflight_rejects_bad_identity_or_mismatched_build_inputs(self):
        for changes in ({"binary_sha256": "e" * 64}, {"binary": b""}, {"lto": 0},
                        {"rustflags": FLAGS + " -C link-arg=/Brepro"}, {"rustc_commit": "e" * 40},
                        {"harness_sha256": "f" * 64}, {"profile": "debug"}):
            with self.subTest(fields=list(changes)):
                self.build(self.b, **changes)
                self.cli("record", 2)
                self.assertFalse(self.data.exists())
        self.run_child.assert_not_called()

    def test_nonregular_files_and_links_are_rejected_before_open(self):
        # Avoid filesystem-specific privileges for creating links and pipes.
        with patch.object(Path, "open", side_effect=AssertionError("unexpected read")):
            self.assertFalse(pc.unchanged(self.a, "a" * 64))
            with self.assertRaises(ValueError):
                pc.review(self.a)
            with patch.object(Path, "is_symlink", return_value=True):
                self.assertFalse(pc.unchanged(self.a / self.name, "a" * 64))
                with self.assertRaises(ValueError):
                    pc.record(self.a, self.b, self.data, 0)
        self.run_child.assert_not_called()

    def test_binary_changed_during_run_invalidates_all_its_rows(self):
        def change_after_launch(path, timeout):
            if path.parent == self.a:
                path.write_bytes(b"replaced")
            return success()

        self.run_child.side_effect = change_after_launch
        report = self.cli("record", 1)
        self.assertEqual(self.run_child.call_count, 33)
        left = [r for r in self.rows()[1:] if r["side"] == "A"]
        self.assertEqual([r["status"] for r in left], ["identity"] * 32)
        self.assertEqual(report["successes"], {"A": 0, "B": 30})
        self.assertEqual(report["complete_pairs"], 0)
        for metric in report["metrics"].values():
            self.assertEqual(metric, {"A": None, "B": None, "B_minus_A": None})

    def test_pairwise_deltas_use_only_complete_pairs_and_exclude_warmups(self):
        self.build(self.b, b"changed", source_sha256="f" * 64)
        # Even seed. AB, BA, AB, BA. Both marginal medians are 30, but
        # the four paired B-A deltas are 10, -30, 60 and -60 (median -10).
        observations = [success(9999)] * 4
        observations += [success(n) for n in (10, 20, 10, 40, 20, 80, 40, 100)]
        observations += [failure(), success(9999)] * 26
        self.run_child.side_effect = observations
        pc.record(self.a, self.b, self.data, 0)
        report = pc.review(self.data)
        self.assertEqual(report["kind"], "paired_builds")
        self.assertEqual(report["successes"], {"A": 17, "B": 17})
        self.assertEqual(report["complete_pairs"], 4)
        metrics = report["metrics"]
        self.assertEqual(metrics["first_byte_ns"], {
            "A": {"median": 30, "p95": 100, "iqr": 30},
            "B": {"median": 30, "p95": 80, "iqr": 30},
            "B_minus_A": {"median": -10, "p95": 60, "iqr": 70},
        })
        self.assertEqual(metrics["cpu_ns_per_mib"], metrics["first_byte_ns"])
        self.assertEqual(metrics["completion_ns"]["A"]["median"], 230)
        self.assertEqual(metrics["peak_rss_bytes"]["B"]["median"], 4126)
        self.assertEqual(pc.distribution(list(range(30, 0, -1))), {"median": 15.5, "p95": 29, "iqr": 15})

    def test_review_rejects_gaps_swaps_repeats_and_extra_records(self):
        pc.record(self.a, self.b, self.data, 0)
        lines = self.data.read_bytes().splitlines(keepends=True)
        for scenario, rows in {
            "missing warmup": lines[:1] + lines[2:],
            "missing last": lines[:-1],
            "swapped": lines[:5] + [lines[6], lines[5]] + lines[7:],
            "repeated": lines[:6] + lines[5:6] + lines[7:],
            "extra": lines + lines[-1:],
            "duplicate field": [b'{"seed":0,' + lines[0][1:]] + lines[1:],
        }.items():
            with self.subTest(scenario=scenario):
                self.data.write_bytes(b"".join(rows))
                self.cli("review", 2)

    def test_review_rejects_schema_type_and_counter_drift(self):
        pc.record(self.a, self.b, self.data, 0)
        original = self.rows()
        for changes in ({"pair": True}, {"status": "unknown"}, {"unexpected": 1},
                        {"exit_code": False}, {"cpu_ns": 1.5}, {"peak_rss_bytes": 0},
                        {"status": "timeout"}, failure("launch", 5), failure("timeout", 0),
                        failure("exit", 0), failure("payload", None),
                        *({"sample": {**success()["sample"], **bad}} for bad in (
                            {"schema_version": True}, {"delivered_bytes": PAYLOAD - 1},
                            {"first_byte_ns": 211}, {"completion_ns": "210"}, {"extra": 1},
                        ))):
            with self.subTest(changes=changes):
                self.write_rows(original[:5] + [{**original[5], **changes}] + original[6:])
                with self.assertRaises(ValueError):
                    pc.review(self.data)
        for changes in ({"schema_version": True}, {"seed": -1}, {"seed": 1}, {"measured_pairs": 29},
                        {"host": {**HOST, "logical_cpus": False}}, {"host": {**HOST, "cpu_model": []}}):
            with self.subTest(header=changes):
                self.write_rows([{**original[0], **changes}] + original[1:])
                with self.assertRaises(ValueError):
                    pc.review(self.data)


if __name__ == "__main__":
    unittest.main()
