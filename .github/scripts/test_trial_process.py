"""Offline observer tests. Only the current Python interpreter runs as a child."""

import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
try:
    import trial_process as trial
finally:
    sys.path.pop(0)


EXE = Path(sys.executable).absolute()
KEYS = {"status", "exit_code", "cpu_ns", "peak_rss_bytes", "sample"}
HANDSHAKE = """\
print('{"n":1}', flush=True)
if sys.stdin.buffer.readline() != b'\\n':
    sys.exit(19)
"""


class TrialProcessTests(unittest.TestCase):
    def observe(self, script, expected, timeout=5.0, host_costs=True, lanes=None):
        original = subprocess.Popen
        children = []

        def fixture(args, **kw):
            expected_args = [] if lanes is None else [str(lanes)]
            self.assertEqual(args, [str(EXE), *expected_args])
            self.assertFalse(kw["shell"])
            self.assertEqual(kw["stderr"], subprocess.DEVNULL)
            if os.name == "nt":
                self.assertTrue(kw["creationflags"] & subprocess.CREATE_NO_WINDOW)
            # Only the fixture injects an inline Python program.
            child = original(
                [args[0], "-I", "-S", "-B", "-c", "import sys, time, os\n" + script,
                 *args[1:]], **kw
            )
            children.append(child)
            return child

        log = io.StringIO()
        with patch.object(subprocess, "Popen", fixture), \
                contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            result = trial.run_trial(EXE, timeout, host_costs=host_costs, lanes=lanes)
        self.assertEqual(log.getvalue(), "")
        self.assertEqual(len(children), 1)
        child = children[0]
        self.assertIsNotNone(child.returncode)
        self.assertTrue(child.stdout.closed and child.stdin.closed)
        self.assertEqual(set(result), KEYS)
        self.assertEqual(result["status"], expected)
        if expected != "ok":
            for key in ("sample", "cpu_ns", "peak_rss_bytes"):
                self.assertIsNone(result[key])
        return result

    def test_unconfirmed_exit_aborts_recording(self):
        with patch.object(subprocess, "Popen") as process, \
                patch.object(trial, "_observe", side_effect=TimeoutError):
            child = process.return_value
            child.returncode = None
            child.kill.side_effect = OSError
            child.wait.side_effect = subprocess.TimeoutExpired("fixture", 1)
            with self.assertRaisesRegex(OSError, "exit could not be confirmed"):
                trial.run_trial(EXE, 5, host_costs=False)
            child.wait.assert_called_once_with(timeout=1.0)
            child.stdin.close.assert_called_once()
            child.stdout.close.assert_called_once()

    def test_pressure_accepts_one_bounded_numeric_lane_count(self):
        for n in (0, 1, 8, 32, 128):
            with self.subTest(n=n):
                self.observe(f"assert sys.argv[1:] == ['{n}']\n" + HANDSHAKE, "ok", lanes=n)
        with patch.object(subprocess, "Popen", autospec=True) as process:
            for bad in (True, False, 0.0, -1, 2, 127, 129, "32", "--help", [8]):
                self.assertEqual(trial.run_trial(EXE, 5, lanes=bad)["status"], "launch")
            process.assert_not_called()

    def test_pipeline_passes_exactly_one_carrier_argument(self):
        with patch.object(subprocess, "Popen", autospec=True) as process, \
                patch.object(trial, "_observe", autospec=True, return_value={"status": "ok"}):
            child = process.return_value
            child.returncode = 0
            for mode in ("memory", "loopback"):
                child.stdin, child.stdout = io.BytesIO(), io.BytesIO()
                self.assertEqual(trial.run_trial(EXE, 45, carrier=mode)["status"], "ok")
                self.assertEqual(process.call_args.args, ([str(EXE), mode],))
                self.assertFalse(process.call_args.kwargs["shell"])
                self.assertTrue(child.stdin.closed and child.stdout.closed)
            self.assertEqual(process.call_count, 2)

    def test_invalid_carriers_or_mixed_arguments_never_launch(self):
        class Derived(str):
            pass

        with patch.object(subprocess, "Popen", autospec=True) as process:
            for bad in (True, 0, 1.0, b"memory", ["loopback"], Derived("memory"), "",
                        "Memory", "loopback ", "memory --help", "--help"):
                self.assertEqual(trial.run_trial(EXE, 45, carrier=bad)["status"], "launch")
            for lanes in (0, 8):
                result = trial.run_trial(EXE, 45, lanes=lanes, carrier="memory")
                self.assertEqual(result["status"], "launch")
            process.assert_not_called()

    def test_fresh_children_measure_cpu_memory_and_acknowledge(self):
        result = self.observe(
            "print('diagnostic must not escape', file=sys.stderr)\n"
            "block = bytearray(1024 * 1024)\n"
            "until = time.process_time_ns() + 25_000_000\n"
            "while time.process_time_ns() < until: pass\n" + HANDSHAKE,
            "ok",
        )
        self.assertEqual(result["sample"], {"n": 1})
        self.assertEqual(result["exit_code"], 0)
        self.assertIs(type(result["cpu_ns"]), int)
        self.assertGreater(result["cpu_ns"], 0)
        self.assertIs(type(result["peak_rss_bytes"]), int)
        self.assertGreaterEqual(result["peak_rss_bytes"], 1024 * 1024)
        next_result = self.observe(HANDSHAKE.replace('"n":1', '"n":2'), "ok")
        self.assertEqual(next_result["sample"], {"n": 2})

    def test_exact_limit_split_writes_and_empty_object(self):
        result = self.observe(
            "os.write(1, b'{')\n"
            "os.write(1, b' ' * 4093 + b'}\\n')\n"
            "sys.stdin.buffer.readline()\n",
            "ok",
        )
        self.assertEqual(result["sample"], {})

    def test_never_launch_invalid_requests(self):
        with patch.object(subprocess, "Popen") as launch:
            result = trial.run_trial(Path(__file__).with_name("no-such-benchmark.exe"), 1)
            self.assertEqual(result, dict.fromkeys(KEYS) | {"status": "launch"})
            for duration in (0, -1, float("inf"), float("nan")):
                self.assertEqual(trial.run_trial(EXE, duration)["status"], "timeout")
            if os.name == "nt":
                self.assertEqual(trial.run_trial(Path(__file__), 1)["status"], "launch")
            launch.assert_not_called()

    def test_reject_invalid_or_excess_output_without_echo(self):
        for payload in (
            b"\xff\n", b"[]\n", b"\n", b'{"n":NaN}\n', b"private diagnostic\n",
            b"{}\n{}\n", b"{" + b" " * 4094 + b"}\n",
        ):
            with self.subTest(prefix=payload[:5]):
                self.observe(
                    f"os.write(1, {payload!r})\nsys.stdin.buffer.readline()", "output"
                )
        self.observe("os.write(1, b'x' * 1_000_000)\ntime.sleep(30)", "output")
        self.observe(HANDSHAKE + "print('more')", "output")
        self.observe("os.write(1, b'{}')", "output")
        self.observe("pass", "output")

    def test_duplicate_fields_are_rejected_even_when_nested_or_escaped(self):
        for payload in (b'{"n":1,"n":2}\n', b'{"item":{"n":1,"\\u006e":2}}\n'):
            self.observe(f"os.write(1, {payload!r})\nsys.stdin.buffer.readline()", "output")

    def test_child_exit_before_and_after_ack(self):
        for prefix in ("", HANDSHAKE):
            result = self.observe(prefix + "sys.exit(17)", "exit")
            self.assertEqual(result["exit_code"], 17)

    def test_stalls_before_and_after_ack_have_a_deadline(self):
        for prefix in ("os.write(1, b'{')\n", HANDSHAKE):
            start = time.monotonic()
            self.observe(prefix + "time.sleep(30)", "timeout", timeout=0.5)
            self.assertLess(time.monotonic() - start, 5.0)

    def test_sampling_error_reaps_child_without_emitting_partial_data(self):
        name = "_windows_cost" if os.name == "nt" else "_wait_posix"
        with patch.object(trial, name, side_effect=OSError("private path")):
            self.observe(HANDSHAKE, "measurement")

    def test_sample_only_still_checks_acknowledgement_and_reaps_the_child(self):
        name = "_windows_cost" if os.name == "nt" else "_wait_posix"
        with patch.object(trial, name, side_effect=AssertionError("unexpected host sampling")):
            sample = self.observe(HANDSHAKE, "ok", host_costs=False)
            self.assertEqual(sample["sample"], {"n": 1})
            self.assertIsNone(sample["cpu_ns"])
            self.assertIsNone(sample["peak_rss_bytes"])
            self.observe(HANDSHAKE + "sys.exit(17)", "exit", host_costs=False)

    @unittest.skipUnless(os.name == "nt", "Windows process handle")
    def test_failed_windows_measurement_releases_query_handle(self):
        kernel = trial._kernel
        with patch.object(kernel, "K32GetProcessMemoryInfo", return_value=False), \
                patch.object(kernel, "CloseHandle", wraps=kernel.CloseHandle) as close:
            self.observe(HANDSHAKE, "measurement")
            close.assert_called_once()

    @unittest.skipUnless(hasattr(os, "wait4"), "POSIX process accounting")
    def test_wait4_is_limited_to_the_child_pid(self):
        with patch.object(os, "wait4", wraps=os.wait4) as wait:
            self.observe(HANDSHAKE, "ok")
            ids = {call.args[0] for call in wait.call_args_list}
            self.assertEqual(len(ids), 1)
            self.assertGreater(ids.pop(), 0)


if __name__ == "__main__":
    unittest.main()
