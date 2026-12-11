"""Small, dependency-free checks for RAM and GPU memory.

The local Ollama model runs in a separate server. Before SENTINEL-F asks it to
load a model, these helpers tell the app whether the computer has enough free
memory. No admin rights, no external packages and no network access.
"""
from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

MiB = 1024 * 1024


@dataclass(frozen=True)
class ResourceSnapshot:
    ram_free_mb: int | None = None
    vram_free_mb: int | None = None
    vram_total_mb: int | None = None


class _WindowsMemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _windows_ram_mb(kernel32=None) -> int | None:
    """Free physical RAM through GlobalMemoryStatusEx.

    `kernel32` is injectable so the Windows path can be tested on Linux.
    """
    if kernel32 is None:
        kernel32 = ctypes.windll.kernel32
    status = _WindowsMemoryStatusEx()
    status.dwLength = ctypes.sizeof(_WindowsMemoryStatusEx)
    if not kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return int(status.ullAvailPhys // MiB)


def _linux_ram_mb(path: str | Path = "/proc/meminfo") -> int | None:
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in lines:
        if line.startswith("MemAvailable:"):
            try:
                return int(line.split()[1]) // 1024  # kB -> MiB
            except (IndexError, ValueError):
                return None
    return None


def available_ram_mb() -> int | None:
    """Free physical RAM in MiB, or None when the platform is unknown."""
    try:
        if sys.platform == "win32":
            return _windows_ram_mb()
        if sys.platform.startswith("linux"):
            return _linux_ram_mb()
    except Exception:
        return None
    return None


def parse_nvidia_smi(text: str) -> tuple[int, int] | None:
    """Parse the first line of `memory.free,memory.total` in MiB."""
    for line in (text or "").splitlines():
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 2:
            continue
        try:
            free, total = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        if free >= 0 and total > 0:
            return free, total
    return None


def free_vram_mb() -> tuple[int, int] | None:
    """Free and total NVIDIA VRAM in MiB, or None when it cannot be read."""
    exe = shutil.which("nvidia-smi")
    if not exe and sys.platform == "win32":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        candidate = Path(root) / "System32" / "nvidia-smi.exe"
        if candidate.exists():
            exe = str(candidate)
    if not exe:
        return None
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    try:
        result = subprocess.run(
            [exe, "--query-gpu=memory.free,memory.total",
             "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=2, check=False,
            creationflags=flags,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return parse_nvidia_smi(result.stdout)


def snapshot() -> ResourceSnapshot:
    """Best-effort RAM/VRAM snapshot. Unknown values stay None."""
    vram = free_vram_mb()
    return ResourceSnapshot(
        ram_free_mb=available_ram_mb(),
        vram_free_mb=vram[0] if vram else None,
        vram_total_mb=vram[1] if vram else None,
    )
