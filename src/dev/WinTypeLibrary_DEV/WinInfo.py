"""Windows version and interpreter architecture helpers."""

import ctypes
import sys
from ctypes import wintypes


def WinVersion() -> str:
    """Return a friendly Windows version name, or ``Unknown``."""
    if sys.platform != "win32":
        return "Unknown"
    version = sys.getwindowsversion()
    if version.major == 6:
        return {1: "Win7", 2: "Win8", 3: "Win8.1"}.get(version.minor, "Unknown")
    if version.major == 10:
        return "Win11" if version.build >= 22000 else "Win10"
    return "Unknown"


def IsWin7() -> bool:
    return WinVersion() == "Win7"


def IsWin8() -> bool:
    return WinVersion() == "Win8"


def IsWin8_1() -> bool:
    return WinVersion() == "Win8.1"


def IsWin10() -> bool:
    return WinVersion() == "Win10"


def IsWin11() -> bool:
    return WinVersion() == "Win11"


def Bits() -> int():
    if ctypes.sizeof(ctypes.c_void_p)==8:
        return 64
    kernel32=ctypes.WinDLL("kernel32",use_last_error=True)
    is_wow64=wintypes.BOOL()
    if not kernel32.IsWow64Process(
        kernel32.GetCurrentProcess(),
        ctypes.byref(is_wow64)
    ):
        return 32
    return 64 if is_wow64.value else 32


def Is64Bit() -> bool:
    return Bits() == 64


def Is32Bit() -> bool:
    return Bits() == 32
