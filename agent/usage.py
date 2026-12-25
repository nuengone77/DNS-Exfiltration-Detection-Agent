"""CPU time and memory of the agent (A4, X6), with the standard library only."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _Memory(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), *((name, ctypes.c_size_t) for name in (
            "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
            "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage"))]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Memory), wintypes.DWORD]
    _kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE, *[ctypes.POINTER(wintypes.FILETIME)] * 4]


def rss_mb() -> float:
    """Memory in use by this process (Windows: working set). Without the short-lived wevtutil processes."""
    if sys.platform == "win32":
        memory = _Memory(cb=ctypes.sizeof(_Memory))
        if not _kernel32.K32GetProcessMemoryInfo(_kernel32.GetCurrentProcess(), ctypes.byref(memory), memory.cb):
            raise OSError(ctypes.get_last_error(), "GetProcessMemoryInfo")
        return memory.WorkingSetSize / 2**20
    return int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 2**20


def cpu_of_finished(process: subprocess.Popen[bytes]) -> float:
    """CPU seconds a program used that has ended. 0 if unknown."""
    if sys.platform != "win32":
        return 0.0
    times = [wintypes.FILETIME() for _ in range(4)]  # created, ended, kernel, user; in units of 100 ns
    if not _kernel32.GetProcessTimes(int(process._handle), *map(ctypes.byref, times)):
        return 0.0
    return sum((t.dwHighDateTime << 32) + t.dwLowDateTime for t in times[2:]) / 1e7


class CpuMeter:
    def __init__(self, others_s: Callable[[], float]) -> None:
        """others_s: CPU seconds of the programs the agent started."""
        self._others_s = others_s
        self._last = self._now()

    def _now(self) -> tuple[float, float]:
        return time.monotonic(), time.process_time() + self._others_s()

    def percent(self) -> float:
        """Since the last call. 100 = one CPU core fully used."""
        then, used = self._last
        self._last = now, use = self._now()
        return max(0.0, 100 * (use - used) / (now - then)) if now > then else 0.0
