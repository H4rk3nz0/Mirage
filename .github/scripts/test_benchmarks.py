"""Check the published measurements and exercise CI parsing without running Rust."""

import csv
import io
import json
import math
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import check_benchmarks as bench


def cargo_stdout(path, tests):
    lines = [f"running {len(tests)} test" + ("s" if len(tests) != 1 else "")]
    for name, rows in tests.items():
        lines.append(f"test {name} ... {rows[0]}")
        lines.extend(rows[1:])
        lines.append("ok")
    lines.append(f"test result: ok. {len(tests)} passed; 0 failed; 0 ignored; 0 measured; "
                 "3 filtered out; finished in 1.12s")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def logs(directory):
    """Construct single-run stdout from archived CSVs in a different order."""
    with (bench.REFERENCE / "credit-comparison.csv").open(encoding="utf-8") as source:
        revised = {tuple(row[:3]): row[-1] for row in list(csv.reader(source))[1:]}
    raw = []
    with (bench.REFERENCE / "credit.csv").open(encoding="utf-8") as source:
        for window, reserve, up, read, gap, ms in list(csv.reader(source))[1:]:
            if reserve == "true":
                ms = revised[up, read, gap]
            raw.append(f"window={window} reserve={reserve} up={up} read={read} gap={gap} ms={ms}")
    cargo_stdout(directory / "credit.log", {
        "authenticated_download_sweep": [
            f"session gap={gap} reserve={reserve} ms={ms}"
            for (gap, reserve), ms in bench.AUTH.items()
        ],
        "reverse_credit_sweep": raw[::-1],
    })
    cargo_stdout(directory / "pacer.log", {"measure_paced_goodput": [
        f"{name} frames={frames} wire={wire} delivered={received} virtual_ms={ms} wall_us=99999999"
        for (name, frames, wire, received), ms in bench.PACER.items()
    ]})
    cargo_stdout(directory / "carrier.log", {"carrier::tests::measure_encrypted_passthrough": [
        f"cipher={cipher} wire_size={size} records={records} wall_us=123456"
        for cipher, size, records in bench.CARRIER
    ]})
    cargo_stdout(directory / "session.log", {"frames::tests::measure_session_frame_send": [
        f"cipher=session plaintext_size={size} records={records} wall_us=654321"
        for size, records in bench.SESSION
    ]})


def pressure_rows():
    rows = []
    for lanes, frames in ((1, 0), (8, 8), (32, 27), (128, 2048)):
        payload = (lanes + 2) * 65536
        received = (lanes + 1) * 65536
        rows.append(
            f"mux_pressure lanes={lanes} blocked=1 rounds=4 window=65536 completed={lanes} "
            f"bytes={lanes * 524288} samples=34 outstanding_peak={payload} send_peak=65536 "
            f"receive_peak={received} payload_peak={payload} send_capacity_peak=69632 "
            f"receive_capacity_peak={received + 8192} capacity_peak={payload + 8192} "
            f"pending_frames_peak={frames} outstanding_final=0 timeouts=0 "
            f"half_closed={lanes} retained_send_bytes=0"
        )
    return rows


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def replace(self, name, old, new):
        path = self.directory / name
        data = path.read_text(encoding="utf-8")
        self.assertIn(old, data)
        path.write_text(data.replace(old, new, 1), encoding="utf-8")

    def test_published_measurements(self):
        result = bench.check()
        self.assertEqual(result["archived_credit_rows"], 300)
        self.assertEqual(result["archived_pacer_pairs"], 300)
        self.assertEqual(result["archived_processing_pairs"], 420)
        self.assertEqual(len(result["archived_host_median_us"]), 14)
        self.assertEqual(result["credit_counts"], {"faster": 42, "equal": 18, "slower": 0})
        self.assertEqual(result["regressions"], [])

    @unittest.skipUnless(shutil.which("bash") or (os.name == "nt" and shutil.which("sh")), "requires Bash")
    def test_failed_measurement_keeps_independent_logs_and_fails_job(self):
        workflow = (Path(__file__).resolve().parents[1] / "workflows/ci.yml").read_text(encoding="utf-8")
        step = workflow.split("- name: Measure paced transfers", 1)[1].split("- name:", 1)[0]
        script = textwrap.dedent(step.split("run: |\n", 1)[1])
        # Fake two failing harnesses and check that all eight still run. This
        # exercises pipefail in the actual job, including its tee pipelines.
        stubs = """
        RUNNER_TEMP=.
        RUNNER_OS=test
        RUNNER_ARCH=test
        CARGO_PROFILE_RELEASE_LTO=false
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
        GITHUB_STEP_SUMMARY=summary
        git() { echo example-commit; }
        rustc() { echo rust-version; }
        if ! command -v tee >/dev/null; then
            tee() {
                while IFS= read -r line; do
                    echo "$line" >> "$1"
                    echo "$line"
                done
            }
        fi
        cargo() {
            echo "$*"
            case "$*" in
                *paced_goodput*|*measure_session_frame_send*) return 1 ;;
            esac
            return 0
        }
        python3() { echo "unexpected comparison"; exit 44; }
        """
        result = subprocess.run([shutil.which("bash") or shutil.which("sh"), "-c",
                                 textwrap.dedent(stubs) + script], cwd=self.directory, timeout=20,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout.count("::error::Offline"), 2, result.stdout)
        for name in ("pacer", "carrier", "session", "credit", "readers", "pressure", "activity"):
            self.assertIn("--ignored", (self.directory / (name + ".log")).read_text(encoding="utf-8"))
        wake = (self.directory / "wakes.log").read_text(encoding="utf-8")
        self.assertIn("pending_sentinel_wakes_and_recovery -- --exact", wake)
        self.assertNotIn("--ignored", wake)
        self.assertIn("2 harnesses", (self.directory / "summary").read_text(encoding="utf-8"))
        self.assertIn("example-commit", (self.directory / "benchmark-environment.txt").read_text(encoding="utf-8"))

    def test_authenticated_baselines_match_the_published_table(self):
        guide = (bench.REFERENCE.parent / "proteus-throughput.md").read_text(encoding="utf-8")
        table = {}
        for line in guide.splitlines():
            columns = [cell.strip() for cell in line.strip("|").split("|")]
            if len(columns) == 5 and columns[0].endswith(" ms") and columns[0][0].isdigit():
                gap = int(columns[0].removesuffix(" ms"))
                for index, reserve in ((1, "false"), (3, "true")):
                    table[gap, reserve] = int(columns[index].removesuffix(" ms").replace(",", ""))
        self.assertEqual(table, bench.AUTH)

    def test_reject_incomplete_or_inconsistent_archives(self):
        for name, old, new, reason in [
            ("credit.csv", "completion_ms", "seconds", "expected header"),
            ("credit-comparison.csv", "200,1668,937", "200,1667,937", "disagrees"),
            ("processing-comparison.csv", "pacer,mixed,1,previous", "pacer,small,1,previous", "duplicate"),
            ("processing-comparison.csv", "pacer,mixed,1,previous,21166\n", "", "missing"),
            ("processing-comparison.csv", "pacer,mixed,1,previous,21166", "pacer,mixed,1,previous,nan", "invalid"),
            ("pacer.csv", "1,small,262144", "1,small,262143", "unexpected workload"),
            ("pacer.csv", "161853,112576", "161853,112576,0", "field count"),
        ]:
            with self.subTest(name=name, reason=reason):
                shutil.copytree(bench.REFERENCE, self.directory, dirs_exist_ok=True)
                self.replace(name, old, new)
                with self.assertRaisesRegex(ValueError, reason):
                    bench.check(self.directory)

    def test_complete_logs_compare_current_and_never_gate_host_timing(self):
        logs(self.directory)
        self.replace("credit.log", "up=121 read=16384 gap=200 ms=937", "up=121 read=16384 gap=200 ms=939")
        report = bench.check(logs=self.directory)
        self.assertEqual(report["credit_counts"], {"faster": 0, "equal": 59, "slower": 1})
        self.assertEqual(report["host_us"]["pacer/mixed"], 99999999)
        self.assertEqual(report["host_us"]["pacer/fragmented"], 99999999)
        self.assertEqual(len(report["host_us"]), 14)
        self.assertEqual(report["regressions"], [])

    def test_separate_regressions_reach_summary_and_json(self):
        logs(self.directory)
        self.replace("credit.log", "up=121 read=16384 gap=200 ms=937", "up=121 read=16384 gap=200 ms=940")
        self.replace("credit.log", "session gap=200 reserve=true ms=937", "session gap=200 reserve=true ms=942")
        self.replace("pacer.log", "virtual_ms=4438", "virtual_ms=4441")
        path = self.directory / "report.json"
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(bench.main(["--logs", str(self.directory), "--json", str(path)]), 1)
        result = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(result["pacer"]["mixed"]["virtual_ms"], 4441)
        self.assertEqual(result["pacer"]["fragmented"]["virtual_ms"], 4438)
        self.assertEqual(len(result["regressions"]), 3)
        for failure in result["regressions"]:
            self.assertIn(failure, output.getvalue())

    def test_log_integrity(self):
        for name, old, new, reason in [
            ("pacer.log", "fragmented frames=", "mixed frames=", "duplicate"),
            ("pacer.log", "delivered=27000832", "delivered=27000831", "unexpected workload"),
            ("pacer.log", "virtual_ms=511", "virtual_ms=510", "before its last slot"),
            ("session.log", "records=512", "records=1", "unexpected workload"),
            ("carrier.log", "wall_us=123456", "wall_us=0", "invalid measurement"),
            ("carrier.log", "wall_us=123456", "wall_us=-1", "unexpected benchmark output"),
            ("credit.log", "session gap=10 reserve=true ms=734\n", "", "missing"),
            ("credit.log", "test result: ok.", "test result: FAILED.", "unexpected benchmark output"),
        ]:
            with self.subTest(name=name, reason=reason):
                logs(self.directory)
                self.replace(name, old, new)
                with self.assertRaisesRegex(ValueError, reason):
                    bench.check(logs=self.directory)

    def test_reader_quantiles_and_recoveries_are_checked_against_raw_samples(self):
        path = self.directory / "readers.log"
        rows = ["mux_run clock=host_monotonic unit=ns trials=5 warmups=0 watchdog_s=60 blocked=1"]
        for n in (1, 8, 32, 128):
            for trial in range(1, 6):
                for lane in range(1, n + 1):
                    value = n * (trial - 1) + lane
                    rows.append(f"mux_sample lanes={n} trial={trial} lane={lane} bytes={196625 + lane} "
                                f"first_ns={value} complete_ns={value * 2}")
                rows.append(f"mux_recovery lanes={n} trial={trial} bytes=196625 first_ns=2 complete_ns=6")
            for metric, scale in (("first_ns", 1), ("complete_ns", 2)):
                ranks = [math.ceil(n * 5 * p / 100) * scale for p in (50, 95, 99, 100)]
                rows.append(f"mux_summary lanes={n} metric={metric} samples={5 * n} p50={ranks[0]} "
                            f"p95={ranks[1]} p99={ranks[2]} max={ranks[3]}")
        cargo_stdout(path, {"measure_reader_latency": rows})
        report = bench.reader_latency(path)
        self.assertEqual(report["128"]["complete_ns"]["p99"], 1268)
        self.assertEqual(report["1"]["recovery_complete_ns"], [6] * 5)
        for old, new, reason in [
            ("p99=1268", "p99=1267", "inconsistent"),
            ("first_ns=1 complete_ns=2", "first_ns=3 complete_ns=2", "before first byte"),
            ("mux_recovery lanes=8 trial=1", "mux_recovery lanes=8 trial=2", "duplicate"),
            ("bytes=196626", "bytes=1", "unexpected workload"),
        ]:
            with self.subTest(new=new):
                cargo_stdout(path, {"measure_reader_latency": rows})
                self.replace(path.name, old, new)
                with self.assertRaisesRegex(ValueError, reason):
                    bench.reader_latency(path)

    def test_optional_pressure_log_and_legacy_compatibility(self):
        logs(self.directory)
        path = self.directory / "pressure.log"
        cargo_stdout(path, {"measure_queue_pressure": pressure_rows()[::-1]})
        output = self.directory / "report.json"
        options = ["--logs", str(self.directory), "--json", str(output)]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(bench.main(options), 0)
        self.assertNotIn("pressure", json.loads(output.read_text(encoding="utf-8")))
        with redirect_stdout(io.StringIO()) as summary:
            self.assertEqual(bench.main(options + ["--pressure-log", str(path)]), 0)
        report = json.loads(output.read_text(encoding="utf-8"))["pressure"]
        self.assertEqual(set(report), {"1", "8", "32", "128"})
        self.assertEqual(report["1"]["pending_frames_peak"], 0)
        self.assertEqual(report["128"]["pending_frames_peak"], 2048)
        self.assertEqual(report["128"]["outstanding_final"], 0)
        for lanes, row in report.items():
            self.assertEqual(row["half_closed"], int(lanes))
            self.assertEqual(row["retained_send_bytes"], 0)
        self.assertIn("| 128 | 34 | 67108864 | 8519680 | 8519680 | 8527872 | 2048 | 128 | 0 |", summary.getvalue())

    def test_activity_with_multiple_wakes_and_exact_payload(self):
        path = self.directory / "activity.log"
        rows = [f"mux_lane_activity lanes={n} blocked=1 polls={3*n} pending_returns={2*n} "
                f"pending_peak={n} wake_calls={4*n} completed={n} cancelled=0 pending_final=0 "
                f"healthy_bytes={n*196625 + n*(n+1)//2} recovered_bytes=196625" for n in (1, 8, 32, 128)]
        cargo_stdout(path, {"measure_lane_activity": rows})
        self.assertEqual(bench.lane_activity(path)["128"]["wake_calls"], 512)
        for field, value in [("polls", 4), ("pending_returns", 0), ("pending_peak", 2), ("wake_calls", 0),
                             ("completed", 2), ("cancelled", 1), ("pending_final", 1),
                             ("healthy_bytes", 196625), ("recovered_bytes", 196626)]:
            with self.subTest(field=field):
                damaged = [f"{field}={value}" if token.startswith(field + "=") else token
                           for token in rows[0].split()]
                cargo_stdout(path, {"measure_lane_activity": [" ".join(damaged), *rows[1:]]})
                with self.assertRaises(ValueError):
                    bench.lane_activity(path)
        for invalid in (rows[:-1], rows + rows[:1]):
            cargo_stdout(path, {"measure_lane_activity": invalid})
            with self.assertRaises(ValueError):
                bench.lane_activity(path)

    def test_cancelled_write_cannot_accept_a_late_wake_as_bytes(self):
        path = self.directory / "wakes.log"
        retained = ("mux_wake cancelled=0 prefix=997 polls=2 pending=1 ready=1 idle_wakes=0 live_wakes=1 "
                    "late_wakes=0 sentinel_bytes=8 forward_bytes=196616 reverse_bytes=65536")
        cancelled = ("mux_wake cancelled=1 prefix=997 polls=1 pending=1 ready=0 idle_wakes=0 live_wakes=0 "
                     "late_wakes=1 sentinel_bytes=0 forward_bytes=196608 reverse_bytes=65536")
        for late in (0, 1):
            rows = [retained, cancelled.replace("late_wakes=1", f"late_wakes={late}")]
            cargo_stdout(path, {"pending_sentinel_wakes_and_recovery": rows})
            self.assertEqual(bench.wake_pressure(path)["cancelled"]["late_wakes"], late)
        for rows in ([retained], [cancelled, cancelled],
                     [retained.replace("live_wakes=1", "live_wakes=0"), cancelled],
                     [retained.replace("polls=2", "polls=3"), cancelled],
                     [retained, cancelled.replace("idle_wakes=0", "idle_wakes=1")],
                     [retained, cancelled.replace("late_wakes=1", "late_wakes=2")],
                     [retained, cancelled.replace("sentinel_bytes=0", "sentinel_bytes=8")],
                     [retained, cancelled.replace("196608", "196616")],
                     [retained, cancelled.replace("65536", "65535")]):
            cargo_stdout(path, {"pending_sentinel_wakes_and_recovery": rows})
            with self.assertRaises(ValueError):
                bench.wake_pressure(path)

    def test_pressure_coverage_and_accounting(self):
        path = self.directory / "pressure.log"
        rows = pressure_rows()
        for invalid, reason in [(rows[:-1], "missing"), (rows + rows[:1], "duplicate")]:
            with self.subTest(reason=reason):
                cargo_stdout(path, {"measure_queue_pressure": invalid})
                with self.assertRaisesRegex(ValueError, reason):
                    bench.queue_pressure(path)
        for old, new, reason in [
            ("blocked=1", "blocked=2", "unexpected workload"),
            ("rounds=4", "rounds=3", "unexpected workload"),
            ("window=65536", "window=65535", "unexpected workload"),
            ("completed=1", "completed=0", "unexpected workload"),
            ("bytes=524288", "bytes=524287", "unexpected workload"),
            ("samples=34", "samples=33", "sample count"),
            ("outstanding_peak=196608", "outstanding_peak=196607", "outstanding peak"),
            ("send_peak=65536", "send_peak=65535", "payload peaks"),
            ("send_peak=65536", "send_peak=131073", "payload peaks"),
            ("receive_peak=131072", "receive_peak=131073", "payload peaks"),
            ("payload_peak=196608", "payload_peak=196607", "payload peaks"),
            ("send_capacity_peak=69632", "send_capacity_peak=65535", "capacity peaks"),
            ("receive_capacity_peak=139264", "receive_capacity_peak=131071", "capacity peaks"),
            ("receive_capacity_peak=139264", "receive_capacity_peak=204801", "capacity peaks"),
            ("capacity_peak=204800", "capacity_peak=196607", "capacity peaks"),
            ("capacity_peak=204800", "capacity_peak=208897", "capacity peaks"),
            ("pending_frames_peak=0", "pending_frames_peak=2049", "frame limit"),
            ("pending_frames_peak=0", "pending_frames_peak=00", "invalid measurement"),
            ("outstanding_final=0", "outstanding_final=1", "outstanding bytes"),
            ("timeouts=0", "timeouts=1", "timed out"),
            ("half_closed=128", "half_closed=127", "half-closed lane count"),
            ("half_closed=8", "half_closed=9", "half-closed lane count"),
            ("retained_send_bytes=0", "retained_send_bytes=1", "retained send capacity"),
            (" retained_send_bytes=0", "", "unexpected benchmark output"),
        ]:
            with self.subTest(new=new):
                cargo_stdout(path, {"measure_queue_pressure": rows})
                self.replace(path.name, old, new)
                with self.assertRaisesRegex(ValueError, reason):
                    bench.queue_pressure(path)

    def test_absent_or_truncated_log_is_an_input_error(self):
        for truncated in (False, True):
            with self.subTest(truncated=truncated):
                logs(self.directory)
                path = self.directory / "carrier.log"
                if truncated:
                    data = path.read_text(encoding="utf-8")
                    path.write_text(data.split("test result:")[0], encoding="utf-8")
                else:
                    path.unlink()
                with redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(bench.main(["--logs", str(self.directory)]), 2)
                self.assertIn("carrier.log", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
