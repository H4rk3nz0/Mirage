"""Measure one trusted local benchmark process and its single JSON response.

The only permitted argument is a lane count or a pipeline carrier.
The child flushes one UTF-8 JSON object followed by LF, waits for an LF
on stdin and exits. Windows counters are sampled before acknowledgement.
POSIX wait4 includes teardown. Benchmarks must run without descendants.
"""

import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time


_MAX_LINE = 4096
_WINDOWS = os.name == "nt"


def _result(status, exit_code=None, cpu_ns=None, peak_rss_bytes=None, sample=None):
    return {
        "status": status, "exit_code": exit_code, "cpu_ns": cpu_ns,
        "peak_rss_bytes": peak_rss_bytes, "sample": sample,
    }


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


if _WINDOWS:
    import ctypes as ct
    from ctypes import wintypes as wt
    import msvcrt

    class _MemoryCounters(ct.Structure):
        _fields_ = [
            ("cb", wt.DWORD), ("PageFaultCount", wt.DWORD),
            ("PeakWorkingSetSize", ct.c_size_t), ("WorkingSetSize", ct.c_size_t),
            ("QuotaPeakPagedPoolUsage", ct.c_size_t), ("QuotaPagedPoolUsage", ct.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ct.c_size_t), ("QuotaNonPagedPoolUsage", ct.c_size_t),
            ("PagefileUsage", ct.c_size_t), ("PeakPagefileUsage", ct.c_size_t),
        ]

    _kernel = ct.WinDLL("kernel32", use_last_error=True)
    _kernel.OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)
    _kernel.OpenProcess.restype = wt.HANDLE
    _kernel.GetProcessTimes.argtypes = (wt.HANDLE,) + (wt.LPFILETIME,) * 4
    _kernel.K32GetProcessMemoryInfo.argtypes = (wt.HANDLE, ct.POINTER(_MemoryCounters), wt.DWORD)
    _kernel.CloseHandle.argtypes = (wt.HANDLE,)
    _kernel.PeekNamedPipe.argtypes = (
        wt.HANDLE, wt.LPVOID, wt.DWORD, wt.LPDWORD, wt.LPDWORD, wt.LPDWORD,
    )

    def _windows_cost(pid):
        # PROCESS_QUERY_INFORMATION, restricted to this live child.
        handle = _kernel.OpenProcess(0x0400, False, pid)
        if not handle:
            raise ct.WinError(ct.get_last_error())
        try:
            created, exited, kernel, user = (wt.FILETIME() for _ in range(4))
            if not _kernel.GetProcessTimes(
                handle, ct.byref(created), ct.byref(exited), ct.byref(kernel), ct.byref(user)
            ):
                raise ct.WinError(ct.get_last_error())
            memory = _MemoryCounters()
            memory.cb = ct.sizeof(memory)
            if not _kernel.K32GetProcessMemoryInfo(handle, ct.byref(memory), memory.cb):
                raise ct.WinError(ct.get_last_error())
            ticks = sum((t.dwHighDateTime << 32) | t.dwLowDateTime for t in (kernel, user))
            return ticks * 100, memory.PeakWorkingSetSize
        finally:
            _kernel.CloseHandle(handle)

    def _read(fd, limit, deadline):
        # Even a child which never flushes a newline must obey the deadline.
        # Peek supports anonymous pipes on Windows versions of Python < 3.12.
        handle = msvcrt.get_osfhandle(fd)
        available = wt.DWORD()
        while True:
            _remaining(deadline)
            if not _kernel.PeekNamedPipe(handle, None, 0, None, ct.byref(available), None):
                error = ct.get_last_error()
                if error == 109:  # ERROR_BROKEN_PIPE means EOF on the read end.
                    return b""
                raise ct.WinError(error)
            if available.value:
                return os.read(fd, min(limit, available.value))
            time.sleep(min(0.002, _remaining(deadline)))

else:
    import selectors

    def _read(fd, limit, deadline):
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_READ)
            if not selector.select(_remaining(deadline)):
                raise TimeoutError
        return os.read(fd, limit)

    def _wait_posix(child, deadline):
        # Own the wait for exactly this PID. Calling poll() or wait() earlier
        # would consume its rusage. Aggregate RUSAGE_CHILDREN is never used.
        while True:
            pid, status, usage = os.wait4(child.pid, os.WNOHANG)
            if pid:
                child.returncode = os.waitstatus_to_exitcode(status)
                cpu_ns = round((usage.ru_utime + usage.ru_stime) * 1_000_000_000)
                units = 1 if sys.platform == "darwin" else 1024  # macOS bytes, Linux KiB
                return cpu_ns, usage.ru_maxrss * units
            time.sleep(min(0.002, _remaining(deadline)))


def _reject_constant(_value):
    raise ValueError


def _unique_keys(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError
    return record


def _message(fd, deadline):
    raw = bytearray()
    while b"\n" not in raw:
        chunk = _read(fd, _MAX_LINE + 1 - len(raw), deadline)
        if not chunk:
            return None
        raw.extend(chunk)
        if len(raw) > _MAX_LINE:
            raise ValueError
    if raw.index(b"\n") != len(raw) - 1:
        raise ValueError
    sample = json.loads(
        raw.decode("utf-8"), parse_constant=_reject_constant, object_pairs_hook=_unique_keys
    )
    if not isinstance(sample, dict):
        raise ValueError
    return sample


def _observe(child, deadline, host_costs):
    fd = child.stdout.fileno()
    try:
        sample = _message(fd, deadline)
    except (ValueError, RecursionError):
        return _result("output")
    cost = None
    acknowledged = False
    if sample is not None:
        if host_costs and _WINDOWS:
            cost = _windows_cost(child.pid)
        _remaining(deadline)
        try:
            acknowledged = child.stdin.write(b"\n") == 1
        except BrokenPipeError:
            pass
    child.stdin.close()
    if sample is not None and _read(fd, 1, deadline):
        return _result("output")
    if _WINDOWS or not host_costs:
        child.wait(timeout=_remaining(deadline))
    else:
        cost = _wait_posix(child, deadline)
    if child.returncode != 0:
        return _result("exit", child.returncode)
    if not acknowledged:
        return _result("output", child.returncode)
    if not host_costs:
        return _result("ok", child.returncode, sample=sample)
    if not cost or cost[0] < 0 or cost[1] <= 0:
        return _result("measurement", child.returncode)
    return _result("ok", child.returncode, *cost, sample)


def run_trial(executable: Path, timeout: float, *, host_costs=True, lanes=None, carrier=None) -> dict:
    """Run one child, returning the sample and requested counters only on success."""
    if not math.isfinite(timeout) or timeout <= 0:
        return _result("timeout")
    if host_costs and not _WINDOWS and (not hasattr(os, "wait4") or sys.platform not in ("linux", "darwin")):
        return _result("measurement")
    deadline = time.monotonic() + timeout
    try:
        path = Path(executable).absolute()
        # Absolute paths exclude PATH lookup. Windows may launch batch files
        # through a command interpreter even when shell=False.
        if (_WINDOWS and path.suffix.lower() != ".exe") or not path.is_file():
            return _result("launch")
        args = [str(path)]
        if carrier is not None:
            if lanes is not None or type(carrier) is not str or carrier not in ("memory", "loopback"):
                return _result("launch")
            args.append(carrier)
        elif lanes is not None:
            if type(lanes) is not int or lanes not in (0, 1, 8, 32, 128):
                return _result("launch")
            args.append(str(lanes))
        child = subprocess.Popen(
            args, shell=False, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, bufsize=0, close_fds=True,
            creationflags=subprocess.CREATE_NO_WINDOW if _WINDOWS else 0,
        )
    except (OSError, ValueError):
        return _result("launch")
    try:
        return _observe(child, deadline, host_costs)
    except (TimeoutError, subprocess.TimeoutExpired):
        return _result("timeout")
    except (OSError, OverflowError):
        return _result("measurement", child.returncode)
    finally:
        # Use a separate, bounded cleanup wait. Popen's context manager would
        # wait indefinitely on malformed output or an interrupted observation.
        child.stdin.close()
        child.stdout.close()
        if child.returncode is None:
            try:
                child.kill()
            except OSError:
                pass
            try:
                child.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                if child.returncode is None:
                    # A later trial could overlap a surviving child. Preserve
                    # the partial file and fail the entire recording instead.
                    raise OSError("Trial child exit could not be confirmed.") from None
