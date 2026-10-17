"""Windows UAC and elevation helpers."""

import ctypes
import os
import sys
from ctypes import wintypes



def IsAdmin() -> bool:
    """Return whether the current process token is elevated."""
    if sys.platform != "win32":
        return False
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    token = wintypes.HANDLE()
    elevation = wintypes.DWORD()
    returned = wintypes.DWORD()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        return False
    try:
        return bool(advapi32.GetTokenInformation(token, 20, ctypes.byref(elevation), ctypes.sizeof(elevation), ctypes.byref(returned)) and elevation.value)
    finally:
        kernel32.CloseHandle(token)


def Elevator(FileName=None, *args) -> bool:
    """Request UAC elevation for a program; return True if launched."""
    if sys.platform != "win32":
        raise OSError("Elevator is available only on Windows")
    if FileName is None:
        FileName = sys.executable if getattr(sys, "frozen", False) else os.path.abspath(sys.argv[0])
    parameters = ctypes.c_wchar_p(" ".join(_quote_arg(str(arg)) for arg in args))
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteW.restype = ctypes.c_void_p
    result = shell32.ShellExecuteW(None, "runas", str(FileName), parameters, None, 1)
    if result is None or result <= 32:
        raise ElevationError(f"Could not start elevated process (ShellExecuteW result: {result})")
    return True


def _quote_arg(value: str) -> str:
    """Quote a command-line argument using Windows-compatible escaping."""
    import subprocess
    return subprocess.list2cmdline([value])
