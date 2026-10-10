import os
import sys
import ctypes
from ctypes import wintypes
"""
=============================
UAC FUNCTIONS
=============================
"""
def IsAdmin() -> bool:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    TOKEN_QUERY = 0x0008
    TokenElevation=20
    token=wintypes.HANDLE()
    elevation=wintypes.DWORD()
    size=wintypes.DWORD
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        TOKEN_QUERY,
        ctypes.byref(token)
    ):
        return False
    try:
        if not advapi32.GetTokenInformation(
        token,
        TokenElevation,
        ctypes.byref(elevation),
        ctypes.sizeof(elevation),
        ctypes.byref(size)

        ):
            return False
        return bool(elevation.value)
    finally:
        kernel32.CloseHandle(token)
def Elevator(FileName=None,*args) -> bool:
    try:
        shell32=ctypes.WinDLL("shell32", use_last_error=True)
        if FileName is None:
            FileName=sys.argv[0]
        Parameters=" ".join(
            f'"{arg}"' if " " in arg else arg
            for arg in args
        )
        Result=shell32.ShellExecuteW(
            None,
            "runas",
            FileName,
            Parameters or None,
            None,
            1
        )
        if Result<=32:
            raise ctypes.WinError(result)
        else:
            return True
    except Exception as Error:
        raise ElevationError(str(Error)) from Error
"""
=============================
PRIVILEGE FUNCTIONS
=============================
"""
