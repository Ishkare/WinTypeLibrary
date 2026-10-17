import ctypes
from ctypes import wintypes
"""
=============================
BOOL FUNCTIONS
=============================
"""
def IsWin7() -> bool:
    if WinVersion()=="Win7":
        return True
    return False
def IsWin8() -> bool:
    if WinVersion()=="Win8":
        return True
    return False
def IsWin8_1() -> bool:
    if WinVersion()=="Win8.1":
        return True
    return False
def IsWin10() -> bool:
    if WinVersion()=="Win10":
        return True
    return False
def IsWin11() -> bool:
    if WinVersion()=="Win11":
        return True
    return False
def Is64Bit() -> bool:
    if Bits() == 64:
        return True
    return False
def Is32Bit() -> bool:
    if Bits() == 32:
        return True
    return False
"""
=============================
STRING FUNCTIONS
=============================
"""
def WinVersion() -> str:
    Version=sys.getwindowsversion()
    if Version.major == 6 :
        if Version.minor == 1:
            return "Win7"
        if Version.minor == 2:
            return "Win8"
        if Version.minor == 3:
            return "Win8.1"
    elif Version.major == 10:
        if Version.build >= 22000:
            return "Win11"
        else:
            return "Win10"
    return "Unknown"

"""
=============================
INT FUNCTIONS
=============================
"""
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