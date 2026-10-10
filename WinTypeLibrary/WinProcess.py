import os
import ctypes
import sys
from ctypes import wintypes
"""
=============================
DICT FUNCTIONS
=============================
"""
def GetByPid(Pid:int) -> dict:
    if not isinstance(Pid, int):
        raise TypeError("PID should be a number")
    if Pid < 0:
        raise ValueError("PID cannot be negaitve number")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010

    TH32CS_SNAPPROCESS = 0x00000002
    TH32CS_SNAPTHREAD = 0x00000004
    TH32CS_SNAPMODULE = 0x00000008
    TH32CS_SNAPMODULE32 = 0x00000010

    STILL_ACTIVE = 259
    MAX_PATH = 260

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * MAX_PATH),
        ]

    class THREADENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", ctypes.c_long),
            ("tpDeltaPri", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
        ]

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("th32ModuleID", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("GlblcntUsage", wintypes.DWORD),
            ("ProccntUsage", wintypes.DWORD),
            ("modBaseAddr", ctypes.POINTER(ctypes.c_ubyte)),
            ("modBaseSize", wintypes.DWORD),
            ("hModule", wintypes.HMODULE),
            ("szModule", wintypes.WCHAR * 256),
            ("szExePath", wintypes.WCHAR * MAX_PATH),
        ]

    class MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    # ---------------- HANDLE ----------------

    handle = kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        False,
        Pid
    )

    if not handle:
        handle = kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION,
            False,
            Pid
        )

    if not handle:
        raise ProcessLookupError(
            f"The process with PID {Pid} was not found or is unavailable"
        )

    # ---------------- PROCESS ----------------

    name = None
    parent_pid = None

    snapshot = kernel32.CreateToolhelp32Snapshot(
        TH32CS_SNAPPROCESS,
        0
    )

    if snapshot != wintypes.HANDLE(-1).value:
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(entry)

            if kernel32.Process32FirstW(
                    snapshot,
                    ctypes.byref(entry)
            ):
                while True:
                    if entry.th32ProcessID == Pid:
                        name = entry.szExeFile
                        parent_pid = entry.th32ParentProcessID
                        break

                    if not kernel32.Process32NextW(
                            snapshot,
                            ctypes.byref(entry)
                    ):
                        break
        finally:
            kernel32.CloseHandle(snapshot)

    if name is None:
        kernel32.CloseHandle(handle)
        raise ProcessLookupError(
            f"The process with PID {Pid} no found"
        )

    # ---------------- PATH ----------------

    buffer = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(buffer))

    path = None

    if kernel32.QueryFullProcessImageNameW(
            handle,
            0,
            buffer,
            ctypes.byref(size)
    ):
        path = buffer.value

    # ---------------- RUNNING ----------------

    exit_code = wintypes.DWORD()
    is_running = None

    if kernel32.GetExitCodeProcess(
            handle,
            ctypes.byref(exit_code)
    ):
        is_running = exit_code.value == STILL_ACTIVE

    # ---------------- ARCHITECTURE ----------------

    wow64 = wintypes.BOOL()

    if kernel32.IsWow64Process(
            handle,
            ctypes.byref(wow64)
    ):
        architecture = (
            "x86"
            if wow64.value
            else (
                "x64"
                if ctypes.sizeof(ctypes.c_void_p) == 8
                else "x86"
            )
        )
    else:
        architecture = None

    # ---------------- SESSION ----------------

    session_id = wintypes.DWORD()

    if kernel32.ProcessIdToSessionId(
            Pid,
            ctypes.byref(session_id)
    ):
        session_id = session_id.value
    else:
        session_id = None

    # ---------------- TOKEN ----------------

    user = None
    integrity_level = None
    is_elevated = None

    token = wintypes.HANDLE()

    if advapi32.OpenProcessToken(
            handle,
            0x0008,
            ctypes.byref(token)
    ):
        try:
            elevation = wintypes.DWORD()
            returned = wintypes.DWORD()

            if advapi32.GetTokenInformation(
                    token,
                    20,
                    ctypes.byref(elevation),
                    ctypes.sizeof(elevation),
                    ctypes.byref(returned)
            ):
                is_elevated = bool(elevation.value)

        finally:
            kernel32.CloseHandle(token)

    # ---------------- MEMORY ----------------

    memory = None

    counters = MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(counters)

    if psapi.GetProcessMemoryInfo(
            handle,
            ctypes.byref(counters),
            counters.cb
    ):
        memory = {
            "working_set": counters.WorkingSetSize,
            "peak_working_set": counters.PeakWorkingSetSize,
            "pagefile_usage": counters.PagefileUsage,
            "peak_pagefile_usage": counters.PeakPagefileUsage,
            "page_faults": counters.PageFaultCount,
        }

    # ---------------- CPU ----------------

    cpu = None

    creation = wintypes.FILETIME()
    exit_time = wintypes.FILETIME()
    kernel_time = wintypes.FILETIME()
    user_time = wintypes.FILETIME()

    if kernel32.GetProcessTimes(
            handle,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time)
    ):
        def ft(value):
            return (
                    (value.dwHighDateTime << 32)
                    | value.dwLowDateTime
            ) / 10_000_000

        cpu = {
            "user_time": ft(user_time),
            "kernel_time": ft(kernel_time),
            "total_time": ft(user_time) + ft(kernel_time)
        }

    # ---------------- THREADS ----------------

    threads = []

    snapshot = kernel32.CreateToolhelp32Snapshot(
        TH32CS_SNAPTHREAD,
        0
    )

    if snapshot != wintypes.HANDLE(-1).value:
        try:
            entry = THREADENTRY32()
            entry.dwSize = ctypes.sizeof(entry)

            if kernel32.Thread32First(
                    snapshot,
                    ctypes.byref(entry)
            ):
                while True:
                    if entry.th32OwnerProcessID == Pid:
                        threads.append({
                            "tid": entry.th32ThreadID,
                            "pid": entry.th32OwnerProcessID,
                            "priority": entry.tpBasePri
                        })

                    if not kernel32.Thread32Next(
                            snapshot,
                            ctypes.byref(entry)
                    ):
                        break
        finally:
            kernel32.CloseHandle(snapshot)

    # ---------------- MODULES ----------------

    modules = []

    snapshot = kernel32.CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
        Pid
    )

    if snapshot != wintypes.HANDLE(-1).value:
        try:
            entry = MODULEENTRY32W()
            entry.dwSize = ctypes.sizeof(entry)

            if kernel32.Module32FirstW(
                    snapshot,
                    ctypes.byref(entry)
            ):
                while True:
                    modules.append({
                        "name": entry.szModule,
                        "path": entry.szExePath,
                        "base": ctypes.cast(
                            entry.modBaseAddr,
                            ctypes.c_void_p
                        ).value,
                        "size": entry.modBaseSize
                    })

                    if not kernel32.Module32NextW(
                            snapshot,
                            ctypes.byref(entry)
                    ):
                        break
        finally:
            kernel32.CloseHandle(snapshot)

    # ---------------- WINDOWS ----------------

    windows = []

    EnumProc = ctypes.WINFUNCTYPE(
        wintypes.BOOL,
        wintypes.HWND,
        wintypes.LPARAM
    )

    def enum_window(hwnd, lparam):
        window_pid = wintypes.DWORD()

        user32.GetWindowThreadProcessId(
            hwnd,
            ctypes.byref(window_pid)
        )

        if window_pid.value == Pid:
            length = user32.GetWindowTextLengthW(hwnd)
            title = ctypes.create_unicode_buffer(length + 1)

            user32.GetWindowTextW(
                hwnd,
                title,
                length + 1
            )

            windows.append({
                "hwnd": hwnd,
                "title": title.value,
                "visible": bool(
                    user32.IsWindowVisible(hwnd)
                )
            })

        return True

    callback = EnumProc(enum_window)

    user32.EnumWindows(
        callback,
        0
    )

    # ---------------- PRIORITY ----------------

    priority = kernel32.GetPriorityClass(handle)

    if not priority:
        priority = None

    # ---------------- AFFINITY ----------------

    process_mask = ctypes.c_size_t()
    system_mask = ctypes.c_size_t()

    if kernel32.GetProcessAffinityMask(
            handle,
            ctypes.byref(process_mask),
            ctypes.byref(system_mask)
    ):
        affinity = {
            "process": process_mask.value,
            "system": system_mask.value
        }
    else:
        affinity = None

    # ---------------- RESULT ----------------

    return {
        PID: Pid,
        name: name,
        path: path,
        parent_pid: parent_pid,

        is_running: is_running,
        architecture: architecture,

        user: user,
        session_id: session_id,
        integrity_level: integrity_level,
        is_elevated: is_elevated,

        memory: memory,
        cpu: cpu,

        threads: threads,
        modules: modules,
        windows: windows,

        priority: priority,
        affinity: affinity,

        handle: handle
    }
def GetPidForName(Name:str) -> dict:
    if not isinstance(Name, str):
        raise TypeError("Process name must be string")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    TH32CS_SNAPPROCESS = 0x00000002
    MAX_PATH = 260
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * MAX_PATH),
        ]

    snapshot = kernel32.CreateToolhelp32Snapshot(
        TH32CS_SNAPPROCESS,
        0
    )

    if snapshot == INVALID_HANDLE_VALUE:
        raise OSError(ctypes.get_last_error(), "Не удалось получить список процессов")

    pids = []

    try:
        process = PROCESSENTRY32W()
        process.dwSize = ctypes.sizeof(process)

        if not kernel32.Process32FirstW(
                snapshot,
                ctypes.byref(process)
        ):
            return []

        while True:
            if process.szExeFile.lower() == Name.lower():
                pids.append(process.th32ProcessID)

            if not kernel32.Process32NextW(
                    snapshot,
                    ctypes.byref(process)
            ):
                break

    finally:
        kernel32.CloseHandle(snapshot)

    return pids
"""
=============================
PEACES GetByPid FUNCTIONS
=============================
"""
def GetName(Pid: int) -> str:
    return Get(Pid)["name"]
def GetPath(Pid: int) -> str | None:
    return Get(Pid)["path"]
def GetParentPID(Pid: int) -> int | None:
    return Get(Pid)["parent_pid"]
def GetArchitecture(Pid: int) -> str | None:
    return Get(Pid)["architecture"]
def GetPriority(Pid: int) -> int | None:
    return Get(Pid)["priority"]
def GetAffinity(Pid: int) -> dict | None:
    return Get(Pid)["affinity"]
def GetMemory(Pid: int) -> dict | None:
    return Get(Pid)["memory"]
def GetThreads(Pid: int) -> list:
    return Get(Pid)["threads"]
def GetModules(Pid: int) -> list:
    return Get(Pid)["modules"]
def GetWindows(Pid: int) -> list:
    return Get(Pid)["windows"]
def List() -> list[dict]:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    TH32CS_SNAPPROCESS = 0x00000002
    MAX_PATH = 260
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * MAX_PATH),
        ]

    snapshot = kernel32.CreateToolhelp32Snapshot(
        TH32CS_SNAPPROCESS,
        0
    )

    if snapshot == INVALID_HANDLE_VALUE:
        raise OSError(
            ctypes.get_last_error(),
            "Не удалось получить список процессов"
        )

    processes = []

    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)

        if not kernel32.Process32FirstW(
            snapshot,
            ctypes.byref(entry)
        ):
            return []

        while True:
            processes.append({
                "pid": entry.th32ProcessID,
                "name": entry.szExeFile
            })

            if not kernel32.Process32NextW(
                snapshot,
                ctypes.byref(entry)
            ):
                break

    finally:
        kernel32.CloseHandle(snapshot)

    return processes
"""
=============================
ENABLE/DISABLE/GET PRIVILEGE FUNCTIONS
=============================
"""
def EnablePrivilege(PID, *Privileges):
    import ctypes
    from ctypes import wintypes
    if not Privileges:
        raise ValueError("AT least one privilege required")
    kernel32 = ctypes.WinDLL(
        "kernel32",
        use_last_error=True
    )

    advapi32 = ctypes.WinDLL(
        "advapi32",
        use_last_error=True
    )

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    TOKEN_QUERY = 0x0008
    TOKEN_ADJUST_PRIVILEGES = 0x0020

    TokenPrivileges = 3

    SE_PRIVILEGE_ENABLED_BY_DEFAULT = 0x00000001
    SE_PRIVILEGE_ENABLED = 0x00000002
    SE_PRIVILEGE_REMOVED = 0x00000004
    SE_PRIVILEGE_USED_FOR_ACCESS = 0x80000000

    ERROR_NOT_ALL_ASSIGNED = 1300

    class LUID(ctypes.Structure):
        _fields_ = [
            ("LowPart", wintypes.DWORD),
            ("HighPart", wintypes.LONG)
        ]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Luid", LUID),
            ("Attributes", wintypes.DWORD)
        ]

    class TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [
            ("PrivilegeCount", wintypes.DWORD),
            ("Privileges", LUID_AND_ATTRIBUTES)
        ]

    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD
    ]

    kernel32.OpenProcess.restype = wintypes.HANDLE

    kernel32.CloseHandle.argtypes = [
        wintypes.HANDLE
    ]

    kernel32.CloseHandle.restype = wintypes.BOOL

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE)
    ]

    advapi32.OpenProcessToken.restype = wintypes.BOOL

    advapi32.LookupPrivilegeValueW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.POINTER(LUID)
    ]

    advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL

    advapi32.AdjustTokenPrivileges.argtypes = [
        wintypes.HANDLE,
        wintypes.BOOL,
        ctypes.POINTER(TOKEN_PRIVILEGES),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p
    ]

    advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD)
    ]

    advapi32.GetTokenInformation.restype = wintypes.BOOL

    advapi32.LookupPrivilegeNameW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(LUID),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD)
    ]

    advapi32.LookupPrivilegeNameW.restype = wintypes.BOOL

    names = Privileges

    result = {
        "Enabled": [],
        "NotEnabled": []
    }

    if not all(isinstance(name, str) and name for name in names):
        raise TypeError("Privilege names must be non-empty strings")

    process = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION,
        False,
        PID
    )

    if not process:
        error = ctypes.WinError(ctypes.get_last_error())
        result["NotEnabled"].extend(
            (name, str(error)) for name in names
        )
        return result

    token = wintypes.HANDLE()

    try:
        if not advapi32.OpenProcessToken(
            process,
            TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            ctypes.byref(token)
        ):
            error = ctypes.WinError(ctypes.get_last_error())
            result["NotEnabled"].extend(
                (name, str(error)) for name in names
            )
            return result

        for name in names:
            try:
                luid = LUID()

                if not advapi32.LookupPrivilegeValueW(
                    None, name, ctypes.byref(luid)
                ):
                    raise ctypes.WinError(ctypes.get_last_error())

                privileges = TOKEN_PRIVILEGES()
                privileges.PrivilegeCount = 1
                privileges.Privileges.Luid = luid
                privileges.Privileges.Attributes = SE_PRIVILEGE_ENABLED

                ctypes.set_last_error(0)

                success = advapi32.AdjustTokenPrivileges(
                    token,
                    False,
                    ctypes.byref(privileges),
                    0,
                    None,
                    None
                )

                error = ctypes.get_last_error()

                if not success:
                    raise ctypes.WinError(error)

                if error == ERROR_NOT_ALL_ASSIGNED:
                    raise PermissionError(
                        "Privilege is not present in token"
                    )

                result["Enabled"].append(name)

            except Exception as error:
                result["NotEnabled"].append((name, str(error)))

        return result

    finally:
        if token:
            kernel32.CloseHandle(token)
        kernel32.CloseHandle(process)
def DisablePrivilege(PID:int,Privilege:str,*Privileges) -> bool:
    pass
def GetPrivileges(PID):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    TOKEN_QUERY = 0x0008
    TokenPrivileges = 3

    SE_PRIVILEGE_ENABLED_BY_DEFAULT = 0x00000001
    SE_PRIVILEGE_ENABLED = 0x00000002
    SE_PRIVILEGE_REMOVED = 0x00000004
    SE_PRIVILEGE_USED_FOR_ACCESS = 0x80000000

    class LUID(ctypes.Structure):
        _fields_ = [
            ("LowPart", wintypes.DWORD),
            ("HighPart", wintypes.LONG)
        ]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Luid", LUID),
            ("Attributes", wintypes.DWORD)
        ]

    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD
    ]
    kernel32.OpenProcess.restype = wintypes.HANDLE

    kernel32.CloseHandle.argtypes = [
        wintypes.HANDLE
    ]
    kernel32.CloseHandle.restype = wintypes.BOOL

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE)
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL

    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD)
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL

    advapi32.LookupPrivilegeNameW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(LUID),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD)
    ]
    advapi32.LookupPrivilegeNameW.restype = wintypes.BOOL

    process = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION,
        False,
        PID
    )

    if not process:
        raise ctypes.WinError(ctypes.get_last_error())

    token = wintypes.HANDLE()

    try:
        if not advapi32.OpenProcessToken(
            process,
            TOKEN_QUERY,
            ctypes.byref(token)
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        try:
            required = wintypes.DWORD()

            advapi32.GetTokenInformation(
                token,
                TokenPrivileges,
                None,
                0,
                ctypes.byref(required)
            )

            if required.value == 0:
                error = ctypes.get_last_error()

                if error:
                    raise ctypes.WinError(error)

                return []

            buffer = ctypes.create_string_buffer(required.value)

            if not advapi32.GetTokenInformation(
                token,
                TokenPrivileges,
                buffer,
                required.value,
                ctypes.byref(required)
            ):
                raise ctypes.WinError(ctypes.get_last_error())

            privilege_count = ctypes.cast(
                buffer,
                ctypes.POINTER(wintypes.DWORD)
            ).contents.value

            offset = ctypes.sizeof(wintypes.DWORD)
            item_size = ctypes.sizeof(LUID_AND_ATTRIBUTES)

            result = []

            for i in range(privilege_count):
                item = LUID_AND_ATTRIBUTES.from_buffer(
                    buffer,
                    offset + i * item_size
                )

                name_length = wintypes.DWORD(256)
                name_buffer = ctypes.create_unicode_buffer(
                    name_length.value
                )

                if not advapi32.LookupPrivilegeNameW(
                    None,
                    ctypes.byref(item.Luid),
                    name_buffer,
                    ctypes.byref(name_length)
                ):
                    raise ctypes.WinError(ctypes.get_last_error())

                privilege = name_buffer.value
                attributes = item.Attributes

                if attributes & SE_PRIVILEGE_ENABLED:
                    state = "Enabled"
                else:
                    state = "Disabled"

                attr = []

                if attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT:
                    attr.append(
                        "SE_PRIVILEGE_ENABLED_BY_DEFAULT"
                    )

                if attributes & SE_PRIVILEGE_ENABLED:
                    attr.append(
                        "SE_PRIVILEGE_ENABLED"
                    )

                if attributes & SE_PRIVILEGE_REMOVED:
                    attr.append(
                        "SE_PRIVILEGE_REMOVED"
                    )

                if attributes & SE_PRIVILEGE_USED_FOR_ACCESS:
                    attr.append(
                        "SE_PRIVILEGE_USED_FOR_ACCESS"
                    )

                known = (
                    SE_PRIVILEGE_ENABLED_BY_DEFAULT |
                    SE_PRIVILEGE_ENABLED |
                    SE_PRIVILEGE_REMOVED |
                    SE_PRIVILEGE_USED_FOR_ACCESS
                )

                unknown = attributes & ~known

                if unknown:
                    attr.append(unknown)

                result.append(
                    (privilege, state, *attr)
                )

            return result

        finally:
            kernel32.CloseHandle(token)

    finally:
        kernel32.CloseHandle(process)