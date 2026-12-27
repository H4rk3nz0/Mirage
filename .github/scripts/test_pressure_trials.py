"""Offline pressure recorder and reviewer tests with inert executables."""

from collections import Counter
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
try:
    import pressure_trials as pt
finally:
    sys.path.pop(0)


LEVELS = (0, 1, 8, 32, 128)
SLOTS = [("warmup" if r < 2 else "measure", r + 1 if r < 2 else r - 1, LEVELS[(r + i) % 5])
         for r in range(12) for i in range(5)]
HOST = {"os": "Windows", "os_build": "10.0.22631", "machine": "AMD64",
        "logical_cpus": 8, "cpu_model": "Fixture CPU"}
W = 65536


def success(lanes, cpu=5):
    total = (8 * lanes + 2) * W
    peak = (lanes + 2) * W
    return {
        "status": "ok", "exit_code": 0, "cpu_ns": cpu, "peak_rss_bytes": 7_000_000 + lanes,
        "sample": {
            "schema_version": 1, "lanes": lanes, "blocked": 1, "rounds": 4, "window": W, "samples": 34,
            "accepted_bytes": total, "delivered_bytes": total, "data_written": total, "data_read": total,
            "send_discarded": 0, "receive_discarded": 0, "outstanding_peak": peak,
            "send_peak": W, "receive_peak": peak - W, "payload_peak": peak,
            "send_capacity_peak": W, "receive_capacity_peak": peak - W, "capacity_peak": peak,
            "pending_frames_peak": 0, "retained_send_bytes": 0, "outstanding_final": 0,
            "app_payload_peak": 4 * W if not lanes else (2 + 3 * lanes) * W,
        },
    }


class PressureTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.build, self.data = root / "build", root / "trials.jsonl"
        self.build.mkdir()
        self.program = self.build / pt.PROGRAM
        self.program.write_bytes(b"inert")
        self.manifest = self.build / "build.json"
        self.recipe = {
            "schema_version": 1, "measurement": "queue_pressure",
            "binary_sha256": hashlib.sha256(b"inert").hexdigest(), "harness_sha256": "a" * 64,
            "source_sha256": "b" * 64, "lock_sha256": "c" * 64, "rustc_commit": "d" * 40,
            "rustc": "1.87.0", "target": "x86_64-pc-windows-msvc", "profile": "release",
            "rustflags": "-D warnings -C link-arg=/DEBUG:NONE -C link-arg=/Brepro",
            "codegen_units": 16, "lto": False,
        }
        self.manifest.write_text(json.dumps(self.recipe), encoding="utf-8")
        self.enterContext(patch.object(pt.pc, "host", return_value=HOST.copy()))
        self.child = self.enterContext(patch.object(pt, "run_trial",
                                                    side_effect=lambda p, t, *, lanes: success(lanes)))

    def cli(self, action, expected):
        args = [action, str(self.data)]
        if action == "record":
            args.insert(1, str(self.build))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(pt.main(args), expected)
        if expected == 2:
            self.assertFalse(out.getvalue())
            self.assertNotIn(str(self.data.parent), err.getvalue())
            return
        self.assertFalse(err.getvalue())
        return json.loads(out.getvalue())

    def rows(self):
        return [json.loads(line) for line in self.data.read_bytes().splitlines()]

    def reject(self, rows):
        self.data.write_bytes(b"".join(pt.line(row) for row in rows))
        with self.assertRaises(ValueError):
            pt.review(self.data)

    def test_rotation_resource_scope_exclusive_creation_and_standalone_replay(self):
        report = self.cli("record", 0)
        rows = self.rows()
        self.assertEqual([(r["phase"], r["round"], r["lanes"]) for r in rows[1:]], SLOTS)
        for i in range(5):
            self.assertEqual(Counter(r["lanes"] for r in rows[11 + i::5]), {n: 2 for n in LEVELS})
        self.assertEqual(self.child.call_args_list, [call(self.program, 75, lanes=n) for _, _, n in SLOTS])
        self.assertEqual(report["cpu_scope"], "child_before_ack")
        self.assertEqual([r["lanes"] for r in report["levels"]], list(LEVELS))
        self.assertTrue(all(r["successes"] == 10 for r in report["levels"]))
        original = self.data.read_bytes()
        self.cli("record", 2)
        self.assertEqual(self.data.read_bytes(), original)
        self.child.reset_mock()
        self.program.unlink()
        self.manifest.unlink()
        self.assertEqual(report, self.cli("review", 0))
        self.child.assert_not_called()
        cmd = [sys.executable, "-B", str(Path(pt.__file__).resolve()), "review", self.data.name]
        result = subprocess.run(cmd, cwd=self.data.parent, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), report)

    def test_cpu_normalization_includes_stalled_reader_and_zero_ticks_without_warmups(self):
        self.child.side_effect = [success(n, 999 if phase == "warmup" else r - 1 if n == 0 else 5)
                                  for phase, r, n in SLOTS]
        control, one, _, _, many = self.cli("record", 0)["levels"]
        self.assertEqual(control["zero_cpu_ticks"], 1)
        self.assertEqual(control["resources"]["cpu_ns"], {"median": 4.5, "p95": 9, "iqr": 5})
        self.assertEqual(control["resources"]["cpu_ns_per_mib"], {"median": 36, "p95": 72, "iqr": 40})
        self.assertEqual(one["resources"]["cpu_ns_per_mib"]["median"], 8)
        self.assertEqual(control["conservation_per_success"]["delivered_bytes"], 131072)
        self.assertEqual(many["resources"]["peak_rss_bytes"]["median"], 7_000_128)
        self.assertEqual(many["queue"]["payload_peak"]["median"], 130 * W)
        self.assertEqual(many["app_payload_peak"]["median"], 386 * W)

    def test_failures_are_retained_without_retries_or_invalid_counter_values(self):
        trials = [success(n) for _, _, n in SLOTS]
        trials[0] = pt.pc.failure("timeout")
        trials[10] = pt.pc.failure("exit", 8)
        trials[11]["sample"]["delivered_bytes"] -= 1
        trials[12]["cpu_ns"] = -1
        trials[13]["peak_rss_bytes"] = 0
        trials[14]["sample"]["unexpected"] = "hidden"
        self.child.side_effect = trials
        report = self.cli("record", 1)
        self.assertEqual(self.child.call_count, 60)
        self.assertEqual(sum(f["count"] for f in report["failures"]), 6)
        self.assertTrue(all(r["successes"] == 9 for r in report["levels"]))
        rows = self.rows()
        self.assertEqual(rows[11]["exit_code"], 8)
        self.assertEqual([r["status"] for r in rows[11:16]],
                         ["exit", "payload", "measurement", "measurement", "payload"])
        for row in rows[11:16]:
            self.assertTrue(all(row[k] is None for k in ("cpu_ns", "peak_rss_bytes", "sample")))
        self.assertNotIn(b"hidden", self.data.read_bytes())
        self.assertEqual(self.cli("review", 1), report)

    def test_identity_drift_prevents_further_launches(self):
        for path in (self.program, self.manifest):
            with self.subTest(path=path.name):
                original = path.read_bytes()

                def drift(program, timeout, *, lanes):
                    path.write_bytes(b"changed")
                    return success(lanes)

                self.child.reset_mock()
                self.child.side_effect = drift
                report = self.cli("record", 1)
                self.assertEqual(self.child.call_count, 1)
                self.assertIsNone(report["levels"][0]["resources"]["cpu_ns"])
                self.assertIsNone(report["levels"][0]["conservation_per_success"])
                rows = self.rows()
                self.assertEqual([r["status"] for r in rows[1:]], ["identity"] * 60)
                rows[2].update(success(1))
                self.reject(rows)
                path.write_bytes(original)
                self.data.unlink()

    def test_wrong_mode_recipe_or_binary_is_rejected_before_creation(self):
        for change in ({"binary_sha256": "e" * 64}, {"measurement": "allocations"}, {"extra": 1},
                       {"target": "x86_64-unknown-linux-gnu", "rustflags": "-D warnings"},
                       {"lto": 0}, {"profile": "debug"}, {"schema_version": True}):
            self.manifest.write_text(json.dumps({**self.recipe, **change}), encoding="utf-8")
            self.cli("record", 2)
            self.assertFalse(self.data.exists())
        self.child.assert_not_called()

    def test_counter_relationships_and_exact_workload_are_required(self):
        pt.record(self.build, self.data)
        rows = self.rows()
        sample = rows[1]["sample"]
        for name, value in sample.items():
            for replacement in (None, -1, bool(value), str(value), float(value)):
                with self.subTest(name=name, replacement=replacement):
                    self.assertFalse(pt.valid_sample({**sample, name: replacement}, 0))
            self.assertFalse(pt.valid_sample({k: v for k, v in sample.items() if k != name}, 0))
        for change in (
            {"unknown": 1}, {"schema_version": 2}, {"lanes": 1}, {"blocked": 2}, {"window": 1},
            {"samples": 33}, {"rounds": 3}, {"data_written": 0}, {"data_read": 1},
            {"accepted_bytes": 1}, {"delivered_bytes": 1}, {"send_discarded": 1},
            {"receive_discarded": 1}, {"outstanding_final": 1}, {"retained_send_bytes": 1},
            {"outstanding_peak": W}, {"app_payload_peak": W}, {"payload_peak": W},
            {"send_peak": 0}, {"receive_peak": W + 1}, {"send_capacity_peak": W - 1},
            {"receive_capacity_peak": W - 1}, {"capacity_peak": 2 * W - 1},
            {"capacity_peak": 2 * W + 1}, {"send_capacity_peak": 3 * W},
            {"send_capacity_peak": 2 * W}, {"receive_capacity_peak": 2 * W},
            {"pending_frames_peak": 2049},
        ):
            with self.subTest(change=change):
                rows[1]["sample"] = {**sample, **change}
                self.reject(rows)
        # The peak of the sum can be lower than the sum of the two peaks.
        self.assertTrue(pt.valid_sample({**sample, "send_capacity_peak": 2 * W,
                                        "receive_capacity_peak": 2 * W, "capacity_peak": 3 * W,
                                        "pending_frames_peak": 2048}, 0))

    def test_review_rejects_header_order_type_and_failed_row_drift(self):
        pt.record(self.build, self.data)
        rows = self.rows()
        for change in ({"schema_version": True}, {"measurement": "timing"}, {"levels": [False, 1, 8, 32, 128]},
                       {"build": None}, {"host": {**HOST, "os": []}}, {"warmup_rounds": 1},
                       {"measured_rounds": 9}, {"timeout_seconds": 75.0}, {"unknown": 1}):
            self.reject([{**rows[0], **change}, *rows[1:]])
        for change in ({"lanes": False}, {"round": True}, {"phase": "measure"}, {"status": []},
                       {"cpu_ns": False}, {"peak_rss_bytes": 0}, {"extra": 1}, {"exit_code": False},
                       {"status": "timeout"}, pt.pc.failure("exit", 0), pt.pc.failure("timeout", 1),
                       pt.pc.failure("launch", 0), pt.pc.failure("payload"), pt.pc.failure("output", 3)):
            self.reject([rows[0], {**rows[1], **change}, *rows[2:]])
        self.reject([rows[0], rows[2], rows[1], *rows[3:]])

    def test_extra_missing_duplicate_and_truncated_records_are_rejected(self):
        pt.record(self.build, self.data)
        raw = self.data.read_bytes()
        lines = raw.splitlines(keepends=True)
        for invalid in (raw + lines[-1], raw[:-1], b"".join(lines[:-1]), b" " * 8193 + raw,
                        raw.replace(b'"lanes":0', b'"lanes":0,"lanes":0', 1)):
            self.data.write_bytes(invalid)
            self.cli("review", 2)


if __name__ == "__main__":
    unittest.main()
