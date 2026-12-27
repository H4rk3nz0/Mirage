"""Exercise the PID file controls with a fake signal function. Never send a signal."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


BASH = shutil.which("bash") or (shutil.which("sh") if os.name == "nt" else None)
ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(BASH, "requires Bash")
class StopTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        source = (ROOT / "scripts/stop.sh").read_bytes().replace(b"\r\n", b"\n")
        (self.root / "stop.sh").write_bytes(source)
        self.pidfile = self.root / "worker.pid"

    def invoke(self, *args, behavior="success"):
        runner = """
            kill() {
                printf '%s %s\\n' "$1" "$2" >> signals
                case "$1" in
                    -0) [[ ! -e stopped ]] ;;
                    -TERM)
                        if [[ $mode == failure ]]; then return 1; fi
                        if [[ $mode == restart ]]; then echo 12346 > worker.pid; fi
                        : > stopped ;;
                    *) return 1 ;;
                esac
            }
            mode=$1
            shift
            source ./stop.sh "$@"
        """
        return subprocess.run(
            [BASH, "-c", runner, "mock-stop", behavior, *args], cwd=self.root,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10,
        )

    def test_invalid_pidfiles_never_reach_kill_or_get_deleted(self):
        for i, data in enumerate([b"", b"0", b"-1", b"1", b"+2", b"%1", b"2\x003",
                                  b"123 456", b"12\n34", b"4294967295", b"not a PID"]):
            (self.root / f"{i}.pid").write_bytes(data)
        for args in [("--list", "."), (".",)]:
            before = sorted(self.root.glob("*.pid"))
            run = self.invoke(*args)
            self.assertNotEqual(run.returncode, 0, run.stdout)
            self.assertFalse((self.root / "signals").exists())
            self.assertEqual(before, sorted(self.root.glob("*.pid")))

    def test_stop_removes_only_completed_pidfile(self):
        self.pidfile.write_bytes(b"12345\n")
        run = self.invoke("worker.pid")
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertFalse(self.pidfile.exists())
        self.assertEqual((self.root / "signals").read_text().splitlines(),
                         ["-0 12345", "-TERM 12345", "-0 12345"])

    def test_stop_failure_preserves_pidfile(self):
        self.pidfile.write_bytes(b"12345\n")
        run = self.invoke(".", behavior="failure")
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertEqual(self.pidfile.read_bytes(), b"12345\n")

    def test_restart_preserves_new_pidfile(self):
        self.pidfile.write_bytes(b"12345\n")
        run = self.invoke(".", behavior="restart")
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertEqual(self.pidfile.read_text().strip(), "12346")
