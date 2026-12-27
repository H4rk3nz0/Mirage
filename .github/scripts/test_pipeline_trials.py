"""Exercise pipeline recording and replay with inert files and a mocked observer."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
try:
    import pipeline_trials as pt
finally:
    sys.path.pop(0)


HOST = {"os": "Windows", "os_build": "10.0.29648", "machine": "AMD64",
        "logical_cpus": 8, "cpu_model": "Fixture CPU"}
PAYLOAD = 1_048_576
ORDER = [(phase, pair, mode) for phase, count in (("warmup", 2), ("measure", 10))
         for pair in range(1, count + 1)
         for mode in (("memory", "loopback") if pair % 2 else ("loopback", "memory"))]


def success(mode):
    return {
        "status": "ok", "exit_code": 0, "cpu_ns": 100, "peak_rss_bytes": 8_000_000,
        "sample": {
            "schema_version": 1, "mode": mode, "payload_bytes": PAYLOAD, "delivered_bytes": PAYLOAD,
            "first_byte_ns": 12, "completion_ns": 1_000_000_000,
            "send_discarded": 0, "receive_discarded": 0,
            "client_read_bytes": PAYLOAD + 100, "client_written_bytes": 90,
            "bridge_read_bytes": 80, "bridge_written_bytes": PAYLOAD + 101,
        },
    }


class PipelineTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.build, self.path = root / "build", root / "results.jsonl"
        self.build.mkdir()
        self.program = self.build / pt.PROGRAM
        self.program.write_bytes(b"inert")
        self.manifest = self.build / "build.json"
        self.recipe = {
            "schema_version": 1, "measurement": "pipeline",
            "binary_sha256": hashlib.sha256(b"inert").hexdigest(), "harness_sha256": "a" * 64,
            "source_sha256": "b" * 64, "lock_sha256": "c" * 64, "rustc_commit": "d" * 40,
            "rustc": "1.87.0", "target": "x86_64-pc-windows-msvc", "profile": "release",
            "rustflags": "-D warnings -C link-arg=/DEBUG:NONE -C link-arg=/Brepro",
            "codegen_units": 16, "lto": False,
        }
        self.manifest.write_text(json.dumps(self.recipe), encoding="utf-8")
        self.enterContext(patch.object(pt.pc, "host", return_value=HOST.copy()))
        self.child = self.enterContext(patch.object(
            pt, "run_trial", autospec=True, side_effect=lambda p, t, *, carrier: success(carrier)))

    def cli(self, action, expected):
        args = [action, str(self.path)]
        if action == "record":
            args.insert(1, str(self.build))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(pt.main(args), expected)
        if expected == 2:
            self.assertFalse(out.getvalue())
            self.assertNotIn(str(self.path.parent), err.getvalue())
            return
        self.assertFalse(err.getvalue())
        return json.loads(out.getvalue())

    def rows(self):
        return [json.loads(raw) for raw in self.path.read_bytes().splitlines()]

    def reject(self, rows):
        self.path.write_bytes(b"".join(pt.line(row) for row in rows))
        with self.assertRaises(ValueError):
            pt.review(self.path)

    def test_exclusive_creation_order_and_no_execution_during_review(self):
        report = self.cli("record", 0)
        rows = self.rows()
        self.assertEqual([(r["phase"], r["pair"], r["mode"]) for r in rows[1:]], ORDER)
        self.assertEqual(self.child.call_args_list, [call(self.program, 45, carrier=m) for _, _, m in ORDER])
        self.assertEqual(report["complete_pairs"], 10)
        self.assertEqual(report["cpu_scope"], "child_before_ack")
        original = self.path.read_bytes()
        self.child.reset_mock()
        self.cli("record", 2)
        self.assertEqual(self.path.read_bytes(), original)
        self.program.unlink()
        self.manifest.unlink()
        self.assertEqual(self.cli("review", 0), report)
        self.child.assert_not_called()

    def test_rates_per_delivery_exclude_warmups_and_separate_modes(self):
        trials = [success(mode) for _, _, mode in ORDER]
        for (phase, pair, mode), trial in zip(ORDER, trials):
            if phase == "warmup":
                trial["cpu_ns"] = 9999
                trial["sample"]["completion_ns"] = 30_000_000_000
            elif mode == "loopback":
                trial["sample"]["completion_ns"] *= 4
            elif pair % 2 == 0:
                trial["sample"]["completion_ns"] *= 2
        trials[4]["cpu_ns"] = 0
        self.child.side_effect = trials
        memory, loopback = self.cli("record", 0)["modes"]
        self.assertEqual((memory["mode"], loopback["mode"]), ("memory", "loopback"))
        self.assertEqual(memory["zero_cpu_ticks"], 1)
        self.assertEqual(memory["resources"]["cpu_ns_per_mib"]["p95"], 100)
        self.assertEqual(memory["resources"]["peak_rss_bytes"]["median"], 8_000_000)
        self.assertEqual(memory["metrics"]["completion_ns"]["median"], 1_500_000_000)
        self.assertEqual(memory["metrics"]["first_byte_ns"]["median"], 12)
        self.assertEqual(memory["metrics"]["delivered_mib_per_s"]["median"], 0.75)
        self.assertEqual(loopback["metrics"]["delivered_mib_per_s"]["median"], 0.25)
        self.assertEqual(loopback["boundary_bytes"]["client_written_bytes"]["median"], 90)

    def test_failed_slots_are_retained_without_retries_or_exposing_bad_samples(self):
        trials = [success(m) for _, _, m in ORDER]
        trials[0] = pt.pc.failure("timeout")
        trials[4] = pt.pc.failure("exit", 17)
        trials[6]["sample"]["delivered_bytes"] -= 1
        trials[8]["cpu_ns"] = -1
        trials[10]["sample"]["mode"] = "private"
        self.child.side_effect = trials
        report = self.cli("record", 1)
        self.assertEqual(self.child.call_count, 24)
        self.assertEqual(report["complete_pairs"], 6)
        self.assertEqual([m["successes"] for m in report["modes"]], [8, 8])
        self.assertEqual(sum(f["count"] for f in report["failures"]), 5)
        rows = self.rows()
        self.assertEqual(rows[5]["exit_code"], 17)
        for i, status in ((1, "timeout"), (5, "exit"), (7, "payload"), (9, "measurement"), (11, "payload")):
            self.assertEqual(rows[i]["status"], status)
            self.assertTrue(all(rows[i][k] is None for k in ("sample", "cpu_ns", "peak_rss_bytes")))
        self.assertNotIn(b"private", self.path.read_bytes())
        self.assertEqual(report, self.cli("review", 1))

    def test_identity_change_stops_further_execution(self):
        for file in (self.program, self.manifest):
            original = file.read_bytes()

            def drift(binary, timeout, *, carrier):
                file.write_bytes(b"changed")
                return success(carrier)

            self.child.reset_mock()
            self.child.side_effect = drift
            report = self.cli("record", 1)
            self.assertEqual(self.child.call_count, 1)
            self.assertEqual(report["complete_pairs"], 0)
            self.assertIsNone(report["modes"][0]["metrics"]["completion_ns"])
            rows = self.rows()
            self.assertEqual([r["status"] for r in rows[1:]], ["identity"] * 24)
            rows[2].update(success("loopback"))
            self.reject(rows)
            self.path.unlink()
            file.write_bytes(original)

    def test_wrong_build_and_binary_rejected_before_launch(self):
        for change in ({"measurement": "queue_pressure"}, {"binary_sha256": "a" * 64},
                       {"unknown": 1}, {"lto": 0}, {"schema_version": True}):
            self.manifest.write_text(json.dumps({**self.recipe, **change}), encoding="utf-8")
            self.cli("record", 2)
            self.assertFalse(self.path.exists())
        self.child.assert_not_called()

    def test_linux_allowed_and_matching_darwin_build_rejected(self):
        darwin = {**self.recipe, "target": "aarch64-apple-darwin", "rustflags": "-D warnings"}
        host = {**HOST, "os": "Darwin", "machine": "arm64"}
        self.manifest.write_text(json.dumps(darwin), encoding="utf-8")
        with patch.object(pt.pc, "host", return_value=host):
            self.cli("record", 2)
        self.child.assert_not_called()
        self.assertFalse(self.path.exists())
        linux = {**self.recipe, "target": "x86_64-unknown-linux-gnu", "rustflags": "-D warnings"}
        self.manifest.write_text(json.dumps(linux), encoding="utf-8")
        with patch.object(pt.pc, "host", return_value={**HOST, "os": "Linux", "machine": "x86_64"}):
            self.assertEqual(self.cli("record", 0)["cpu_scope"], "child_through_exit")
        rows = self.rows()
        self.reject([{**rows[0], "host": host, "build": darwin}, *rows[1:]])

    def test_exact_sample_and_boundary_conservation(self):
        pt.record(self.build, self.path)
        rows = self.rows()
        sample = rows[1]["sample"]
        for key in sample:
            self.assertFalse(pt.valid_sample({k: v for k, v in sample.items() if k != key}, "memory"))
            for bad in (True, -1, 1.0, None, 2 ** 64):
                self.assertFalse(pt.valid_sample({**sample, key: bad}, "memory"))
        for change in (
            {"schema_version": 2}, {"extra": 0}, {"mode": "loopback"}, {"payload_bytes": PAYLOAD + 1},
            {"delivered_bytes": PAYLOAD - 1}, {"send_discarded": 1}, {"receive_discarded": 1},
            {"bridge_read_bytes": 0}, {"client_written_bytes": 79}, {"client_read_bytes": PAYLOAD},
            {"bridge_written_bytes": PAYLOAD + 99}, {"first_byte_ns": 0}, {"completion_ns": 11},
            {"completion_ns": 30_000_000_001},
        ):
            with self.subTest(change=change):
                rows[1]["sample"] = {**sample, **change}
                self.reject(rows)
        self.assertTrue(pt.valid_sample({**sample, "first_byte_ns": 30_000_000_000,
                                        "completion_ns": 30_000_000_000, "bridge_read_bytes": 90,
                                        "client_read_bytes": PAYLOAD + 101}, "memory"))

    def test_review_rejects_schema_order_failure_and_framing_changes(self):
        pt.record(self.build, self.path)
        original = self.path.read_bytes()
        rows = self.rows()
        for change in ({"measurement": "other"}, {"schema_version": True}, {"host": {**HOST, "os": []}},
                       {"modes": ["loopback", "memory"]}, {"measured_pairs": 9}, {"timeout_seconds": 45.0}):
            self.reject([{**rows[0], **change}, *rows[1:]])
        for change in ({"pair": True}, {"phase": "measure"}, {"exit_code": False}, {"status": []},
                       {"cpu_ns": True}, {"peak_rss_bytes": 0}, {"extra": 1}, {"status": "timeout"},
                       pt.pc.failure("exit", 0), pt.pc.failure("launch", 2), pt.pc.failure("payload")):
            self.reject([rows[0], {**rows[1], **change}, *rows[2:]])
        self.reject([rows[0], rows[2], rows[1], *rows[3:]])
        for raw in (original[:-1], original + b"\n", b" " * 8193 + original,
                    original.replace(b'"pair":1', b'"pair":1,"pair":1', 1)):
            self.path.write_bytes(raw)
            self.cli("review", 2)


if __name__ == "__main__":
    unittest.main()
