"""Check extracted Linux packages with synthetic commands on any host."""

import contextlib
import io
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
try:
    import check_linux_desktop as desktop
finally:
    sys.path.pop(0)


VERSION = "0.2.0-alpha.3"
ENTRY = "usr/share/applications/mirage.desktop"
ICON = "usr/share/icons/hicolor/256x256/apps/mirage.png"
GUI = "usr/bin/mirage-client-gui"
CLIENT = "usr/bin/mirage-client"
COMMAND = """
import sys
name, version, flag = sys.argv[1:]
print(name, version)
if flag == "--help":
    print("Usage:", name, "[options]")
"""


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o755)


class LinuxDesktopTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.deb, self.app = root / "extracted deb", root / "squashfs-root"
        self.build = root / "checked programs"
        self.launcher = root / "AppDir/AppRun"
        for name in (desktop.GUI, desktop.CLIENT):
            for directory in (self.build, self.deb / "usr/bin", self.app / "usr/bin"):
                write(directory / name, name.encode())
        write(self.deb / ENTRY, desktop.DESKTOP.read_bytes())
        write(self.deb / ICON, desktop.ICON.read_bytes())
        write(self.app / "mirage.desktop", desktop.DESKTOP.read_bytes() + b"\nX-AppImage-Version=1\n")
        write(self.app / "mirage.png", desktop.ICON.read_bytes())
        write(self.launcher, b"launcher")
        write(self.app / "AppRun", self.launcher.read_bytes())

    def check(self):
        desktop.check(self.deb, self.app, self.build, self.launcher, VERSION)

    def test_executes_both_flags_from_empty_unrelated_directories(self):
        # Run the same temporary Python fixture on Windows and Unix. The real
        # desktop programs and launcher only run in the Linux packaging job.
        popen = subprocess.Popen
        calls = []

        def fixture(args, **kw):
            binary, flag = args
            cwd = Path(kw["cwd"])
            self.assertEqual(list(cwd.iterdir()), [])
            self.assertNotIn(cwd, binary.parents)
            self.assertTrue(kw["start_new_session"])
            self.assertEqual(kw["stdin"], subprocess.DEVNULL)
            self.assertEqual(kw["stderr"], subprocess.DEVNULL)
            env = kw["env"]
            self.assertEqual(env["HOME"], env["XDG_CONFIG_HOME"])
            self.assertEqual(Path(env["HOME"]), cwd)
            for key in ("DISPLAY", "WAYLAND_DISPLAY", "MIRAGE_INVITE"):
                self.assertNotIn(key, env)
            calls.append((binary, flag, cwd))
            if os.name == "nt":
                env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
            name = desktop.GUI if binary.name == "AppRun" else binary.name
            return popen([sys.executable, "-I", "-B", "-c", COMMAND, name, VERSION, flag], **kw)

        with patch.object(subprocess, "Popen", side_effect=fixture):
            self.check()
        programs = [self.deb / GUI, self.deb / CLIENT, self.app / GUI, self.app / CLIENT,
                    self.app / "AppRun"]
        self.assertCountEqual([(path, flag) for path, flag, _ in calls],
                              [(p, flag) for p in programs for flag in ("--help", "--version")])
        self.assertFalse(any(cwd.exists() for _, _, cwd in calls))

    def test_damaged_or_missing_files_block_all_launches(self):
        with patch.object(desktop, "probe") as launch:
            for root, names in ((self.deb, (CLIENT, GUI, ENTRY, ICON)),
                                (self.app, (CLIENT, GUI, "mirage.desktop", "mirage.png", "AppRun"))):
                for name in names:
                    with self.subTest(root=root.name, name=name):
                        path = root / name
                        data = path.read_bytes()
                        path.write_bytes(b"!" + data[1:])
                        with self.assertRaises(desktop.CheckFailed):
                            self.check()
                        path.unlink()
                        with self.assertRaises(FileNotFoundError):
                            self.check()
                        write(path, data)
            launch.assert_not_called()

    def test_wrong_command_in_desktop_entry(self):
        entry = self.app / "mirage.desktop"
        entry.write_bytes(entry.read_bytes().replace(b"Exec=mirage-client-gui", b"Exec=mirage-client"))
        with self.assertRaises(desktop.CheckFailed):
            self.check()

    def test_symlinks_and_missing_execute_permission(self):
        # A Windows checkout may lack permission to create symlinks.
        lstat = Path.lstat
        for linked in (self.deb, self.app / "usr/bin", self.deb / CLIENT, self.app / "AppRun",
                       self.app / "mirage.png", self.deb / ENTRY):
            def info(path):
                return SimpleNamespace(st_mode=stat.S_IFLNK) if path == linked else lstat(path)

            with self.subTest(linked=linked), patch.object(Path, "lstat", info):
                with self.assertRaises(desktop.CheckFailed):
                    self.check()
        for denied in (self.deb / GUI, self.app / CLIENT, self.app / "AppRun"):
            with patch.object(os, "access", side_effect=lambda path, mode: path != denied):
                with self.assertRaisesRegex(desktop.CheckFailed, "execute permission"):
                    self.check()

    def test_failed_checks_do_not_print_output_or_paths(self):
        args = ["--deb", str(self.deb), "--appimage", str(self.app),
                "--checked-root", str(self.build), "--launcher", str(self.launcher),
                "--expected-version", VERSION]
        version = f"{desktop.GUI} {VERSION}\n".encode()
        for code, output in ((1, version), (0, b"private-output"), (0, version + b"extra"),
                             (0, version.replace(b"alpha", b"beta")), (0, version),
                             (0, version + b"Usage: mirage-client [options]\n")):
            stderr = io.StringIO()
            with patch.object(subprocess, "Popen") as popen, contextlib.redirect_stderr(stderr):
                child = popen.return_value.__enter__.return_value
                child.returncode = code
                child.communicate.return_value = output, None
                with self.assertRaises(SystemExit) as error:
                    desktop.main(args)
            self.assertEqual(error.exception.code, 1)
            self.assertNotIn("private-output", stderr.getvalue())
            self.assertNotIn(str(self.deb.parent), stderr.getvalue())

    def test_timeout_stops_the_launcher_group_and_exits_the_process_context(self):
        with patch.object(subprocess, "Popen") as popen, patch.object(os, "killpg", create=True) as kill:
            child = popen.return_value.__enter__.return_value
            child.pid = 1234
            child.communicate.side_effect = subprocess.TimeoutExpired("private-output", 10)
            with patch.object(signal, "SIGKILL", 9, create=True):
                with self.assertRaisesRegex(desktop.CheckFailed, "AppRun --help timed out"):
                    desktop.probe(self.app / "AppRun", desktop.GUI, VERSION, "--help")
            child.communicate.assert_called_once_with(timeout=10)
            kill.assert_called_once_with(1234, 9)
            popen.return_value.__exit__.assert_called_once()
            self.assertFalse(Path(popen.call_args.kwargs["cwd"]).exists())
