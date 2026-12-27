"""Allocation recording and offline review with inert files and a mock child."""

import contextlib
import copy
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
    import copy_allocations as ca
finally:
    sys.path.pop(0)


HOST = {"os": "Windows", "os_build": "10.0.22631", "machine": "AMD64",
        "logical_cpus": 8, "cpu_model": "Fixture CPU"}
ORDER = [(phase, pair, side) for phase, count in (("warmup", 2), ("measure", 30))
         for pair in range(1, count + 1) for side in ("AB" if pair % 2 else "BA")]
COUNTERS = ("allocations", "deallocations", "reallocations", "bytes_allocated",
            "bytes_deallocated", "bytes_reallocated")


def success(n=10):
    # Allocate eight bytes, shrink to seven and free the rest, n times.
    return {
        "status": "ok", "exit_code": 0, "cpu_ns": 999, "peak_rss_bytes": 4096,
        "sample": {
            "schema_version": 1, "measurement": "allocations",
            "payload_bytes": 2_147_483_648, "delivered_bytes": 2_147_483_648,
            "allocations": n, "deallocations": n, "reallocations": n,
            "bytes_allocated": n * 8, "bytes_deallocated": n * 8, "bytes_reallocated": -n,
        },
    }


class AllocationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.a, self.b, self.data = root / "A", root / "B", root / "data.jsonl"
        self.enterContext(patch.object(ca.pc, "host", return_value=HOST.copy()))
        self.child = self.enterContext(patch.object(ca, "run_trial", return_value=success()))
        self.build(self.a)
        self.build(self.b)

    def build(self, folder, binary=b"fixture", **changes):
        folder.mkdir(exist_ok=True)
        (folder / ca.PROGRAM).write_bytes(binary)
        manifest = {
            "schema_version": 1, "measurement": "allocations", "allocator": "stats_alloc-0.1.10",
            "binary_sha256": hashlib.sha256(binary).hexdigest(), "harness_sha256": "a" * 64,
            "source_sha256": "b" * 64, "lock_sha256": "c" * 64, "rustc_commit": "d" * 40,
            "rustc": "1.87.0", "target": "x86_64-pc-windows-msvc", "profile": "release",
            "rustflags": "-D warnings -C link-arg=/DEBUG:NONE -C link-arg=/Brepro",
            "codegen_units": 16, "lto": False, **changes,
        }
        (folder / "build.json").write_text(json.dumps(manifest), encoding="utf-8")

    def cli(self, action, expected):
        args = [action, str(self.data)]
        if action == "record":
            args = [action, str(self.a), str(self.b), str(self.data)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(ca.main(args), expected)
        if expected == 2:
            self.assertFalse(out.getvalue())
            self.assertNotIn(str(self.data.parent), err.getvalue())
            return
        self.assertFalse(err.getvalue())
        return json.loads(out.getvalue())

    def rows(self):
        return [json.loads(line) for line in self.data.read_bytes().splitlines()]

    def reject(self, rows):
        self.data.write_bytes(b"".join(ca.line(row) for row in rows))
        with self.assertRaises(ValueError):
            ca.review(self.data)

    def test_exact_order_exclusive_creation_and_offline_review_without_timing(self):
        report = self.cli("record", 0)
        rows = self.rows()
        self.assertEqual([(r["phase"], r["pair"], r["side"]) for r in rows[1:]], ORDER)
        self.assertEqual(self.child.call_args_list, [
            call((self.a if side == "A" else self.b) / ca.PROGRAM, 40, host_costs=False)
            for _, _, side in ORDER
        ])
        self.assertEqual(rows[0]["seed"], 0)
        self.assertEqual(report["measurement"], "allocations")
        self.assertEqual(report["allocator"], "stats_alloc-0.1.10")
        self.assertEqual(report["kind"], "same_binary_control")
        self.assertEqual(report["complete_pairs"], 30)
        self.assertEqual(set(report["metrics"]), set(COUNTERS))
        original = self.data.read_bytes()
        for field in (b"cpu_ns", b"peak_rss_bytes", b"first_byte_ns", b"completion_ns"):
            self.assertNotIn(field, original + json.dumps(report).encode())
        self.child.reset_mock()
        self.cli("record", 2)
        self.assertEqual(self.data.read_bytes(), original)
        for directory in (self.a, self.b):
            (directory / ca.PROGRAM).unlink()
            (directory / "build.json").unlink()
        self.assertEqual(self.cli("review", 0), report)
        self.child.assert_not_called()
        with self.assertRaises(ValueError):
            ca.pc.review(self.data)

    def test_review_script_replays_one_mocked_file_from_an_unrelated_directory(self):
        self.build(self.b, binary=b"rebuilt")
        report = self.cli("record", 0)
        self.assertEqual(report["kind"], "same_inputs_control")
        command = [sys.executable, "-B", str(Path(ca.__file__).resolve()), "review", self.data.name]
        result = subprocess.run(command, cwd=self.data.parent, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), report)

    def test_difference_distributions_use_paired_deltas_and_exclude_warmups(self):
        self.build(self.b, binary=b"variant", source_sha256="f" * 64)
        pairs = [(10, 5), (20, 30), (50, 40)]
        self.child.side_effect = [success(9999 if phase == "warmup" else
                                          pairs[(pair - 1) % 3]["AB".index(side)])
                                  for phase, pair, side in ORDER]
        report = self.cli("record", 0)
        self.assertEqual(report["kind"], "paired_builds")
        metrics = report["metrics"]
        self.assertEqual(metrics["allocations"]["A"]["median"], 20)
        self.assertEqual(metrics["allocations"]["B"]["median"], 30)
        self.assertEqual(metrics["allocations"]["B_minus_A"], {"median": -5, "p95": 10, "iqr": 20})
        self.assertEqual(metrics["bytes_reallocated"]["B_minus_A"]["median"], 5)
        self.assertEqual(metrics["bytes_allocated"]["B_minus_A"]["median"], -40)

    def test_failures_are_recorded_without_retry_or_partial_pair_metrics(self):
        trials = [success() for _ in ORDER]
        trials[0] = ca.pc.failure("timeout")
        trials[4] = ca.pc.failure("exit", 8)
        trials[5] = success(9999)
        trials[6]["sample"]["delivered_bytes"] -= 1
        trials[8]["sample"]["first_byte_ns"] = 100
        trials[10]["sample"]["measurement"] = "timing"
        trials[12]["sample"]["allocations"] = False
        self.child.side_effect = trials
        report = self.cli("record", 1)
        self.assertEqual(self.child.call_count, 64)
        self.assertEqual(report["complete_pairs"], 25)
        self.assertEqual(report["successes"], {"A": 27, "B": 28})
        self.assertEqual(report["metrics"]["allocations"]["B"]["p95"], 10)
        self.assertEqual(sum(f["count"] for f in report["failures"]), 6)
        rows = self.rows()
        self.assertEqual(rows[5]["exit_code"], 8)
        for index in (7, 9, 11, 13):
            self.assertEqual(rows[index]["status"], "payload")
            self.assertIsNone(rows[index]["sample"])
        self.assertEqual(self.cli("review", 1), report)

    def test_binary_or_manifest_drift_latches_identity_failure_for_that_side(self):
        for filename in (ca.PROGRAM, "build.json"):
            with self.subTest(filename=filename):
                path = self.a / filename
                original = path.read_bytes()

                def change(binary, timeout, *, host_costs):
                    self.assertFalse(host_costs)
                    path.write_bytes(b"changed" if binary.parent == self.a else original)
                    return success()

                self.child.reset_mock()
                self.child.side_effect = change
                report = self.cli("record", 1)
                self.assertEqual(self.child.call_count, 33)
                self.assertEqual(report["successes"], {"A": 0, "B": 30})
                self.assertEqual(report["complete_pairs"], 0)
                self.assertIsNone(report["metrics"]["allocations"]["B_minus_A"])
                rows = self.rows()
                self.assertEqual([r["status"] for r in rows[1:] if r["side"] == "A"], ["identity"] * 32)
                rows[4].update(ca.observation("ok", 0, success()["sample"]))
                self.reject(rows)
                self.data.unlink()

    def test_bad_build_identity_or_mode_refused_before_launch(self):
        for fields in ({"binary_sha256": "a" * 64}, {"allocator": "other"}, {"measurement": "timing"},
                       {"lto": 0}, {"schema_version": True}, {"harness_sha256": "e" * 64},
                       {"rustc_commit": "e" * 40}, {"extra": True}, {"binary": b""}):
            with self.subTest(fields=fields):
                self.build(self.b, **fields)
                self.cli("record", 2)
                self.assertFalse(self.data.exists())
        self.child.assert_not_called()

    def test_timing_manifest_and_nonregular_inputs_fail_before_recording(self):
        path = self.b / "build.json"
        timing = json.loads(path.read_bytes())
        del timing["measurement"], timing["allocator"]
        ca.pc.validate_build(timing)
        path.write_text(json.dumps(timing), encoding="utf-8")
        self.cli("record", 2)
        self.build(self.b)
        with patch.object(Path, "is_symlink", return_value=True):
            self.cli("record", 2)
        with self.assertRaises(ValueError):
            ca.review(self.a)
        self.assertFalse(self.data.exists())
        self.child.assert_not_called()

    def test_rejects_missing_unknown_negative_boolean_and_wrong_mode_samples(self):
        ca.record(self.a, self.b, self.data)
        rows = self.rows()
        sample = success()["sample"]
        invalid = [{**sample, k: False} for k in sample]
        invalid.extend({key: v for key, v in sample.items() if key != k} for k in sample)
        invalid.extend({**sample, k: -1} for k in COUNTERS if k != "bytes_reallocated")
        invalid.extend({**sample, **change} for change in (
            {"bytes_reallocated": -(2 ** 63) - 1}, {"deallocations": 2 ** 63},
            {"allocations": 1.5}, {"measurement": "timing"}, {"first_byte_ns": 5},
            {"delivered_bytes": 123}, {"payload_bytes": 0},
        ))
        for bad in invalid:
            with self.subTest(sample=bad):
                rows[1]["sample"] = bad
                self.reject(rows)

    def test_missing_or_impossible_resize_totals_fail_recording_and_replay(self):
        sample = success()["sample"]
        invalid = [
            {k: v for k, v in sample.items() if k != "reallocations"},
            {**sample, "reallocations": 0, "bytes_reallocated": -1},
            {**sample, "reallocations": 0, "bytes_reallocated": 1},
            {**sample, "bytes_reallocated": sample["bytes_allocated"] + 1},
            {**sample, "bytes_reallocated": -sample["bytes_deallocated"] - 1},
        ]
        trials = [success() for _ in ORDER]
        for trial, bad in zip(trials, invalid):
            trial["sample"] = bad
        self.child.side_effect = trials
        self.cli("record", 1)
        rows = self.rows()
        for row in rows[1:1 + len(invalid)]:
            self.assertEqual(row["status"], "payload")
            self.assertIsNone(row["sample"])
        for bad in invalid:
            with self.subTest(sample=bad):
                rows[1].update(ca.observation("ok", 0, bad))
                self.reject(rows)

    def test_zero_net_resize_and_inclusive_growth_and_shrink_limits(self):
        trials = [success(0) for _ in ORDER]
        for trial, (count, growth, shrink) in zip(trials[4:], [(0, 0, 0), (2, 9, 9), (1, 9, 0), (1, 0, 9)]):
            trial["sample"].update(reallocations=count, bytes_allocated=growth,
                                   bytes_deallocated=shrink, bytes_reallocated=growth - shrink)
        self.child.side_effect = trials
        report = self.cli("record", 0)
        self.assertEqual(report["complete_pairs"], 30)
        self.assertEqual(self.cli("review", 0), report)

    def test_rejects_header_order_status_and_row_drift(self):
        ca.record(self.a, self.b, self.data)
        rows = self.rows()
        for change in ({"seed": 2}, {"warmup_pairs": 1}, {"schema_version": True},
                       {"unknown": 1}, {"measurement": "timing"}, {"allocator": "unknown"},
                       {"builds": []}, {"host": {**HOST, "logical_cpus": True}}):
            with self.subTest(header=change):
                self.reject([{**rows[0], **change}, *rows[1:]])
        for location in ((), ("builds", "A")):
            for field in ("allocator", "measurement", "schema_version"):
                altered = copy.deepcopy(rows)
                target = altered[0]
                for key in location:
                    target = target[key]
                del target[field]
                self.reject(altered)
        for change in ({"pair": True}, {"phase": "measure"}, {"exit_code": False},
                       {"status": "timeout"}, {"cpu_ns": 10}, {"sample": None}, {"status": []},
                       ca.observation("exit", 0), ca.observation("launch", 1), ca.observation("payload"),
                       ca.observation("output", 3), ca.observation("timeout", 0)):
            with self.subTest(row=change):
                self.reject([rows[0], {**rows[1], **change}, *rows[2:]])
        self.reject([rows[0], rows[2], rows[1], *rows[3:]])

    def test_rejects_duplicate_keys_extra_missing_or_truncated_records(self):
        ca.record(self.a, self.b, self.data)
        raw = self.data.read_bytes()
        lines = raw.splitlines(keepends=True)
        for invalid in (b'{"seed":0,' + raw[1:], raw + lines[-1], raw[:-1], b"".join(lines[:-1]),
                        raw.replace(b'"allocations":10', b'"allocations":10,"allocations":10', 1),
                        b" " * 8193 + raw):
            self.data.write_bytes(invalid)
            self.cli("review", 2)


if __name__ == "__main__":
    unittest.main()
