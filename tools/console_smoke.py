"""Windows-only. Run with Python -I -B console_smoke.py [--direct] ABSOLUTE_MIRAGE_SETUP_EXE."""

import ctypes as c
from ctypes import wintypes as w
import json
import msvcrt
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time


k = c.WinDLL("kernel32", use_last_error=True)
VT = 4


class Info(c.Structure):
    _fields_ = [("size", w._COORD), ("pos", w._COORD), ("attrs", w.WORD),
                ("window", w._SMALL_RECT), ("maximum", w._COORD)]


class Limits(c.Structure):
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION, including BasicLimitInformation.
    _fields_ = [("times", c.c_int64 * 2), ("flags", w.DWORD), ("working_sets", c.c_size_t * 2),
                ("active", w.DWORD), ("affinity", c.c_size_t), ("priority", w.DWORD),
                ("scheduling", w.DWORD), ("io", c.c_uint64 * 6), ("memory", c.c_size_t * 4)]


def api(name, result, *args):
    fn = getattr(k, name)
    fn.argtypes, fn.restype = args, result
    return fn


def require(ok, stage):
    if not ok:
        raise RuntimeError(stage)


def hidden():
    startup = sp.STARTUPINFO()
    startup.dwFlags |= sp.STARTF_USESHOWWINDOW
    startup.wShowWindow = sp.SW_HIDE
    return startup


def disposable_console():
    # No mode changes unless the worker is alone in a new hidden console.
    ids = (w.DWORD * 4)()
    count = api("GetConsoleProcessList", w.DWORD, w.LPDWORD, w.DWORD)(ids, 4)
    require(count == 1 and ids[0] == os.getpid(), "console_ownership")
    hwnd = api("GetConsoleWindow", w.HWND)()
    visible = c.WinDLL("user32").IsWindowVisible
    visible.argtypes, visible.restype = [w.HWND], w.BOOL
    require(hwnd and not visible(hwnd), "hidden_console")
    # Only this worker owns the job handle. Worker exit also closes the
    # job and terminates any lingering descendants, including on timeout.
    job = api("CreateJobObjectW", w.HANDLE, w.LPVOID, w.LPCWSTR)(None, None)
    limits = Limits(flags=0x2000)  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    configure = api("SetInformationJobObject", w.BOOL, w.HANDLE, c.c_int, w.LPVOID, w.DWORD)
    require(job and configure(job, 9, c.byref(limits), c.sizeof(limits)), "job_limits")
    assign = api("AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)
    require(assign(job, api("GetCurrentProcess", w.HANDLE)()), "job_assignment")


def mode(handle):
    value = w.DWORD()
    require(k.GetConsoleMode(handle, c.byref(value)), "read_mode")
    return value.value


def screen(handle):
    info, read = Info(), w.DWORD()
    require(k.GetConsoleScreenBufferInfo(handle, c.byref(info)), "buffer_size")
    length = info.size.X * min(100, info.size.Y)
    require(0 < length <= 1_000_000, "buffer_limit")
    buf = c.create_unicode_buffer(length)
    capture = api("ReadConsoleOutputCharacterW", w.BOOL, w.HANDLE, w.LPWSTR, w.DWORD,
                  w._COORD, w.LPDWORD)
    require(capture(handle, buf, length, w._COORD(0, 0), c.byref(read)), "capture")
    require(read.value == length, "short_capture")
    return buf[:length]


def worker(exe, vt, direct):
    disposable_console()
    require(not any(Path.cwd().iterdir()), "initial_directory")
    system = c.create_unicode_buffer(32768)
    require(0 < k.GetSystemDirectoryW(system, len(system)) < len(system), "system_directory")
    cmd = str(Path(system.value) / "cmd.exe")
    env = {"SystemRoot": str(Path(system.value).parent), "ComSpec": cmd}
    fd = os.open("CONOUT$", os.O_RDWR | os.O_BINARY)
    try:
        handle = w.HANDLE(msvcrt.get_osfhandle(fd))
        requested = (mode(handle) | 3) & ~VT
        if vt:
            requested |= VT
        require(k.SetConsoleMode(handle, requested), "set_mode")
        require(mode(handle) == requested, "initial_mode")
        line = [exe] if direct else f'"{cmd}" /d /q /v:off /s /c ""{exe}""'
        proc = sp.Popen(line, executable=exe if direct else cmd, startupinfo=hidden(), env=env,
                        stdin=sp.PIPE, stdout=fd, stderr=fd)
        try:
            deadline = time.monotonic() + 5
            while True:
                menu = screen(handle)
                if "Choice [1]:" in menu:
                    break
                require(proc.poll() is None, "early_exit")
                require(time.monotonic() < deadline, "menu_timeout")
                time.sleep(0.02)
            prompt_vt = bool(mode(handle) & VT)
            proc.communicate(input=b"1\n", timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=1)
        final = screen(handle)
        result = {
            "vt_requested": vt, "vt_at_choice": prompt_vt, "vt_after": bool(mode(handle) & VT),
            "banner": "M I R A G E" in menu and "/____\\" in menu,
            "menu": "What are you setting up?" in menu and "1. New deployment" in menu,
            "first_prompt": "Bridge bind address (all interfaces) [0.0.0.0:443]:" in final,
            "aborted": "Aborted." in final and "Transport settings" not in final,
            "literal_palette": "[38;5;" in final,
            "escape_visible": bool(re.search(r"[\x1b\x9b]|\[[0-9;?]*[a-zA-Z]", menu + final)),
            "exit_code": proc.returncode, "empty_directory": not any(Path.cwd().iterdir()),
        }
        # cmd.exe can enable VT on exit, even when it runs no other program.
        result["ok"] = (all(result[key] for key in ("banner", "menu", "first_prompt", "aborted",
                                                   "empty_directory"))
                        and prompt_vt == vt and (not direct or result["vt_after"] == vt)
                        and proc.returncode == 1 and not result["escape_visible"])
        return result
    finally:
        os.close(fd)


def run(exe, vt, direct):
    with tempfile.TemporaryDirectory(prefix="console-test-") as cwd:
        args = [sys.executable, "-I", "-B", str(Path(__file__).resolve())]
        if direct:
            args.append("--direct")
        args.extend([exe, str(int(vt))])
        env = {**os.environ, "MIRAGE_SMOKE_PARENT": str(os.getpid())}
        proc = sp.run(args, stdin=sp.DEVNULL, capture_output=True, timeout=15, cwd=cwd, env=env,
                      creationflags=sp.CREATE_NEW_CONSOLE, startupinfo=hidden())
        require(proc.returncode == 0 and len(proc.stdout) < 2048,
                f"worker_exit_{proc.returncode}_{len(proc.stdout)}_{len(proc.stderr)}")
        return json.loads(proc.stdout)


def main():
    args = sys.argv[1:]
    direct = args[:1] == ["--direct"]
    if direct:
        args = args[1:]
    require(len(args) in (1, 2), "usage")
    exe = args[0]
    path = Path(exe)
    require(path.is_absolute() and len(path.drive) == 2 and path.name.lower() == "mirage-setup.exe"
            and not re.search(r'[%!"^&|<>\r\n]', exe) and path.is_file(), "invalid_program")
    if len(args) == 2:
        require(os.environ.get("MIRAGE_SMOKE_PARENT") == str(os.getppid()), "private_worker")
        require(args[1] in ("0", "1"), "invalid_mode")
        try:
            row = worker(exe, args[1] == "1", direct)
        except (RuntimeError, OSError, sp.SubprocessError) as error:
            row = {"ok": False, "error": str(error) if isinstance(error, RuntimeError) else type(error).__name__}
        print(json.dumps(row))
        return 0
    results = [run(exe, vt, direct) for vt in (False, True)]
    print(json.dumps(results, indent=2))
    return int(not all(row["ok"] for row in results))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(json.dumps({"error": str(error) if isinstance(error, RuntimeError) else type(error).__name__}))
        sys.exit(2)
