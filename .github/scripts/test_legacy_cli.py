"""The compatibility checker runs against synthetic files and mocks only."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
try:
    import check_legacy_cli as legacy
finally:
    sys.path.pop(0)


class LegacyCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.old, self.new = (Path(temp.name) / n for n in ("old files", "new files"))
        self.version = tomllib.loads((legacy.ROOT / "Cargo.toml").read_text("utf-8"))["workspace"]["package"]["version"]
        self.suffix = ".exe" if os.name == "nt" else ""
        self.scratch = set()
        self.responses = {}
        self.change_input = False
        for root in (self.old, self.new):
            root.mkdir()
            for role in ("bridge", "client", "keygen"):
                (root / ("mirage-" + role + self.suffix)).write_bytes(b"inert")
        self.run = self.enterContext(patch.object(subprocess, "run", side_effect=self.fake))

    def fake(self, command, **options):
        exe = Path(command[0])
        self.assertTrue(exe.is_absolute())
        self.assertIn(exe.parent, (self.old, self.new))
        old = exe.parent == self.old
        role = exe.stem.removeprefix("mirage-")
        args = tuple(command[1:])
        cwd = options["cwd"]
        self.scratch.add(cwd)
        self.assertFalse(options["shell"])
        self.assertEqual(options["stdin"], subprocess.DEVNULL)
        self.assertNotIn("MIRAGE_INVITE", options["env"])
        self.assertEqual(options["env"]["XDG_STATE_HOME"], str(cwd))
        self.assertTrue(0 < options["timeout"] <= 15)
        if os.name == "nt":
            self.assertTrue(options["creationflags"] & subprocess.CREATE_NO_WINDOW)
        if (old, role, args) in self.responses:
            answer = self.responses[old, role, args]
            if isinstance(answer, BaseException):
                raise answer
            return answer
        if args == ("-V",):
            label = "0.1.8-alpha.1" if old else self.version
            stdout = f"mirage-{role} {label}\r\n".encode()
            return subprocess.CompletedProcess(command, 0, stdout, b"private")
        if role == "keygen":
            self.assertTrue(old)
            self.assertEqual(args, (
                "--bridge-endpoint", "127.0.0.1:8443", "--hysteria2",
                "--write-client-config", "old client.json", "--write-bridge-config", "old bridge.json",
            ))
            self.assertEqual(options["stdout"], subprocess.DEVNULL)
            self.assertEqual(options["stderr"], subprocess.DEVNULL)
            for name in ("old client.json", "old bridge.json"):
                (cwd / name).write_bytes(b'{"private":true}')
            return subprocess.CompletedProcess(command, 0)
        self.assertIn(role, ("client", "bridge"))
        self.assertIn("--check-config", args)
        self.assertNotIn("--doctor", args)
        data = (cwd / args[0]).read_bytes()
        if old:
            self.assertEqual(data, b"{", "historical checks must fail before runtime")
        if "--unexpected" in args and not old:
            return subprocess.CompletedProcess(command, 2, None, b"fatal: mirage-bridge: private")
        if data == b"{":
            return subprocess.CompletedProcess(command, 2, None, b"fatal: config error: private")
        self.assertEqual(data, b'{"private":true}')
        if self.change_input:
            (cwd / args[0]).write_bytes(b'{"private":null}')
        return subprocess.CompletedProcess(command, 0, f"mirage-{role} config OK\nprivate".encode())

    def compare(self, expected):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(legacy.main([str(self.old), str(self.new)]), expected)
        self.assertEqual(err.getvalue(), "")
        for marker in ("private", "old files", "new files", "old client.json", "127.0.0.1"):
            self.assertNotIn(marker, out.getvalue())
        self.assertTrue(self.scratch)
        self.assertTrue(all(not path.exists() for path in self.scratch))
        report = json.loads(out.getvalue())
        self.assertEqual(report["schema_version"], 1)
        self.assertIs(report["ok"], expected == 0)
        self.assertEqual(len(report["checks"]), 16)
        return report

    def test_only_offline_commands_use_identical_files_and_expected_headings(self):
        report = self.compare(0)
        self.assertTrue(report["inputs_unchanged"])
        self.assertEqual(self.run.call_count, 16)
        rows = report["checks"]
        self.assertTrue(all(row["status"] == "ok" and row["observed_exit"] == row["expected_exit"]
                            for row in rows))
        self.assertEqual(sum(row["expected_exit"] == 2 for row in rows), 7)
        self.assertEqual({r["case"] for r in rows if r["build"] == "previous"},
                         {"version", "generate", "malformed", "trailing_option"})
        calls = [tuple(call.args[0][1:]) for call in self.run.call_args_list]
        self.assertIn(("old client.json", "--management-bind", "127.0.0.1:19443", "--check-config"), calls)
        self.assertIn(("old bridge.json", "--check-config", "--admin-ui"), calls)
        self.assertIn(("old bridge.json", "--admin-ui", "127.0.0.1:9000", "--check-config"), calls)

    def test_timeout_bad_exit_and_wrong_error_stage_do_not_mask_later_cases(self):
        self.responses[True, "bridge", (legacy.BROKEN, *legacy.BRIDGE)] = subprocess.TimeoutExpired(
            "private", 15, output=b"private"
        )
        self.responses[False, "bridge", (legacy.BROKEN, "--check-config", "--unexpected")] = (
            subprocess.CompletedProcess([], 2, None, b"fatal: config error: private")
        )
        self.responses[False, "client", ("old client.json", *legacy.CLIENT)] = (
            subprocess.CompletedProcess([], 9, b"private")
        )
        report = self.compare(1)
        self.assertTrue(report["inputs_unchanged"])
        self.assertEqual(self.run.call_count, 16)
        self.assertEqual([(r["status"], r["observed_exit"]) for r in report["checks"] if r["status"] != "ok"],
                         [("timeout", None), ("heading", 2), ("exit", 9)])

    def test_wrong_build_or_missing_program_blocks_generation(self):
        self.responses[True, "client", ("-V",)] = subprocess.CompletedProcess([], 0, b"private")
        (self.new / ("mirage-bridge" + self.suffix)).unlink()
        rows = self.compare(1)["checks"]
        self.assertEqual(self.run.call_count, 4)
        self.assertEqual(rows[0]["status"], "heading")
        self.assertEqual(rows[4]["status"], "launch")
        self.assertTrue(all(r["status"] == "blocked" for r in rows[5:]))

    def test_missing_generated_files_prevent_any_checks(self):
        self.responses[True, "keygen", legacy.GENERATE] = subprocess.CompletedProcess([], 0)
        report = self.compare(1)
        self.assertFalse(report["inputs_unchanged"])
        self.assertEqual(self.run.call_count, 6)
        self.assertEqual(report["checks"][5]["status"], "inputs")

    def test_same_length_input_change_stops_remaining_checks_and_cleans_up(self):
        self.change_input = True
        report = self.compare(1)
        self.assertFalse(report["inputs_unchanged"])
        self.assertEqual(report["checks"][-4]["status"], "inputs")
        self.assertTrue(all(r["status"] == "blocked" for r in report["checks"][-3:]))

    def test_total_deadline_blocks_remaining_invocations(self):
        with patch.object(legacy, "TOTAL_TIMEOUT", 0):
            report = legacy.compare(self.old, self.new)
        self.assertFalse(report["ok"])
        self.assertTrue(all(r["status"] == "timeout" for r in report["checks"][:5]))
        self.run.assert_not_called()

    def test_active_or_missing_check_flags_block_even_under_optimized_python(self):
        with patch.object(legacy, "CLIENT", ("--doctor", "--check-config")), \
                patch.object(legacy, "BRIDGE", ("--admin-ui",)):
            rows = self.compare(1)["checks"]
        blocked = [r for r in rows if r["status"] == "blocked"]
        self.assertEqual(len(blocked), 6)
        self.assertEqual(self.run.call_count, 10)


if __name__ == "__main__":
    unittest.main()
