"""Low-level operations for reading Windows process memory.

GetSection(PID, SectionName) returns the bytes of a PE section from the main executable module,
as represented in the process memory.
Only Python standard-library modules and the Windows API via ctypes are used.
"""
import ctypes
import struct
from ctypes import wintypes
__all__ = ['GetSection', 'GetSections', 'GetModules', 'GetModuleInfo', 'GetMemoryMap', 'GetMemoryInfo', 'GetProcessArchitecture', 'ReadMemory', 'ReadInt', 'ReadFloat', 'ReadDouble', 'ReadString', 'ReadPointer', 'ScanMemory', 'FindValue', 'CompareMemory', 'IsAddressValid', 'DumpSection', 'DumpModule', 'DumpProcess', 'GetDumpInfo', 'WriteMemory', 'WriteInt', 'WriteFloat', 'WriteString', 'ProtectMemory', 'AllocMemory', 'FreeMemory', 'GetPointerSize', 'GetMemoryStats', 'ReadMemorySafe', 'ScanModule', 'DumpRegion', 'ReadDump', 'CanReadMemory', 'GetPageSize']

def _winerror(message):
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    code = ctypes.get_last_error()
    if code:
        return OSError(code, f'{message}: {ctypes.FormatError(code).strip()}')
    return OSError(message)
def _read_memory(process, address, size):
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if size < 0:
        raise ValueError('Memory size cannot be negative')
    if size == 0:
        return b''
    buffer = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t()
    ok = kernel32.ReadProcessMemory(process, ctypes.c_void_p(address), buffer, size, ctypes.byref(read))
    if not ok or read.value != size:
        raise _winerror(f'Failed to read the full memory range at address 0x{address:X} (requested {size}, read {read.value})')
    return buffer.raw[:read.value]
def _main_module_base(pid):
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snapshot == INVALID_HANDLE_VALUE:
        raise _winerror('Failed to get the process module list')
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        if not kernel32.Module32FirstW(snapshot, ctypes.byref(entry)):
            raise _winerror('Failed to find the process main module')
        return (ctypes.cast(entry.modBaseAddr, ctypes.c_void_p).value, entry.modBaseSize)
    finally:
        kernel32.CloseHandle(snapshot)
def GetSection(PID, SectionName, ConvertToHex=False):
    """Return the bytes of the specified PE section in the main executable.

    Args:
        PID (int): Windows process identifier.
        SectionName (str): section name, e.g. '.text', '.data', '.rdata'.
        ConvertToHex (bool): if True, return a hexadecimal string.

    Returns:
        bytes | str: section contents as bytes, or a hexadecimal string when ConvertToHex=True.
        str: an empty string ("") if the section is not found.

    Raises:
        ValueError: if PID or the section name is invalid.
        OSError: if a Windows API call or memory read fails.

    Note: this function reads a section from the main executable, not same-named sections in DLLs.
    A 64-bit Python interpreter is recommended when reading a 64-bit process.
    """
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if kernel32 is None:
        raise OSError('GetSection is only available on Windows')
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if not isinstance(SectionName, str) or not SectionName:
        raise ValueError('SectionName must be a non-empty string')
    if not isinstance(ConvertToHex, bool):
        raise ValueError('ConvertToHex must be a bool')
    wanted = SectionName.encode('ascii', errors='strict')[:8].lower()
    if len(SectionName.encode('ascii', errors='strict')) > 8:
        raise ValueError('A PE section name cannot exceed 8 ASCII bytes')
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, PID)
    if not process:
        raise _winerror(f'Failed to open process PID={PID} for reading')
    try:
        base, module_size = _main_module_base(PID)
        dos = _read_memory(process, base, 64)
        if struct.unpack_from('<H', dos, 0)[0] != IMAGE_DOS_SIGNATURE:
            raise OSError('The main module has an invalid MZ header')
        nt_offset = struct.unpack_from('<I', dos, 60)[0]
        if nt_offset > module_size - 24:
            raise OSError('Invalid PE header offset')
        nt_head = _read_memory(process, base + nt_offset, 24)
        if struct.unpack_from('<I', nt_head, 0)[0] != IMAGE_NT_SIGNATURE:
            raise OSError('The main module has an invalid PE header')
        number_of_sections = struct.unpack_from('<H', nt_head, 6)[0]
        optional_size = struct.unpack_from('<H', nt_head, 20)[0]
        if number_of_sections == 0 or number_of_sections > 96:
            raise OSError('Invalid number of PE sections')
        optional = _read_memory(process, base + nt_offset + 24, optional_size)
        if len(optional) < 2:
            raise OSError('The PE optional header is malformed')
        magic = struct.unpack_from('<H', optional, 0)[0]
        if magic not in (IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC):
            raise OSError('Unknown PE optional-header format')
        section_table = base + nt_offset + 24 + optional_size
        table_size = number_of_sections * 40
        if section_table - base + table_size > module_size:
            raise OSError('The PE section table extends beyond the main module')
        table = _read_memory(process, section_table, table_size)
        for index in range(number_of_sections):
            offset = index * 40
            name = table[offset:offset + 8].split(b'\x00', 1)[0].lower()
            if name != wanted:
                continue
            virtual_size, virtual_address, raw_size = struct.unpack_from('<III', table, offset + 8)
            size = virtual_size or raw_size
            if size == 0:
                return b''
            if virtual_address >= module_size or size > module_size - virtual_address:
                raise OSError('The section extends beyond the main module')
            data = _read_memory(process, base + virtual_address, size)
            return data.hex() if ConvertToHex else data
        return ''
    finally:
        kernel32.CloseHandle(process)
def _list_modules(PID):
    """Return loaded process modules with their names, paths, base addresses, and sizes."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, PID)
    if snapshot == INVALID_HANDLE_VALUE:
        raise _winerror('Failed to get the process module list')
    modules = []
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = kernel32.Module32FirstW(snapshot, ctypes.byref(entry))
        if not ok:
            raise _winerror('Failed to enumerate process modules')
        while ok:
            base = ctypes.cast(entry.modBaseAddr, ctypes.c_void_p).value
            modules.append({'ModuleName': entry.szModule, 'ModulePath': entry.szExePath, 'BaseAddress': base, 'ModuleSize': int(entry.modBaseSize)})
            ok = kernel32.Module32NextW(snapshot, ctypes.byref(entry))
        return modules
    finally:
        kernel32.CloseHandle(snapshot)
def _read_module_sections(process, module):
    """Read the PE section table of a loaded module."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    base = module['BaseAddress']
    module_size = module['ModuleSize']
    dos = _read_memory(process, base, 64)
    if struct.unpack_from('<H', dos, 0)[0] != IMAGE_DOS_SIGNATURE:
        raise OSError(f"Module {module['ModuleName']!r} has an invalid MZ header")
    nt_offset = struct.unpack_from('<I', dos, 60)[0]
    if nt_offset > module_size - 24:
        raise OSError(f"Invalid PE header offset in {module['ModuleName']!r}")
    nt_head = _read_memory(process, base + nt_offset, 24)
    if struct.unpack_from('<I', nt_head, 0)[0] != IMAGE_NT_SIGNATURE:
        raise OSError(f"Module {module['ModuleName']!r} has an invalid PE header")
    number_of_sections = struct.unpack_from('<H', nt_head, 6)[0]
    optional_size = struct.unpack_from('<H', nt_head, 20)[0]
    if number_of_sections == 0 or number_of_sections > 96:
        raise OSError(f"Invalid number of PE sections in {module['ModuleName']!r}")
    optional = _read_memory(process, base + nt_offset + 24, optional_size)
    if len(optional) < 2:
        raise OSError(f"Malformed optional header in {module['ModuleName']!r}")
    magic = struct.unpack_from('<H', optional, 0)[0]
    if magic not in (IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC):
        raise OSError(f"Unknown PE format in {module['ModuleName']!r}")
    table_address = base + nt_offset + 24 + optional_size
    table_size = number_of_sections * 40
    if table_address - base + table_size > module_size:
        raise OSError(f"The section table extends beyond module {module['ModuleName']!r}")
    table = _read_memory(process, table_address, table_size)
    result = []
    for index in range(number_of_sections):
        offset = index * 40
        raw_name = table[offset:offset + 8].split(b'\x00', 1)[0]
        name = raw_name.decode('ascii', errors='replace')
        virtual_size, virtual_address, raw_size = struct.unpack_from('<III', table, offset + 8)
        characteristics = struct.unpack_from('<I', table, offset + 36)[0]
        result.append({'Name': name, 'Address': base + virtual_address, 'VirtualAddress': virtual_address, 'VirtualSize': virtual_size, 'RawSize': raw_size, 'Characteristics': characteristics, 'ModuleName': module['ModuleName'], 'ModulePath': module['ModulePath'], 'ModuleBase': base})
    return result
def GetSections(PID, ModuleName=None):
    """Return PE sections from one or all loaded process modules.

    Args:
        PID (int): Windows process identifier.
        ModuleName (str | None): module name (e.g. 'program.exe' or
            'example.dll'), or None to include all modules. A full module path is also accepted.

    Returns:
        list[dict]: sections with fields Name, Address, VirtualAddress, VirtualSize,
        RawSize, Characteristics, ModuleName, ModulePath and ModuleBase.
        An empty list is returned if the specified module is not found.

    Raises:
        ValueError: if PID or ModuleName is invalid.
        OSError: if a Windows API call or PE-header read fails.
    """
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if kernel32 is None:
        raise OSError('GetSections is only available on Windows')
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if ModuleName is not None and (not isinstance(ModuleName, str) or not ModuleName):
        raise ValueError('ModuleName must be a non-empty string or None')
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, PID)
    if not process:
        raise _winerror(f'Failed to open process PID={PID} for reading')
    try:
        modules = _list_modules(PID)
        if ModuleName is not None:
            wanted = ModuleName.casefold()
            modules = [m for m in modules if m['ModuleName'].casefold() == wanted or m['ModulePath'].casefold() == wanted]
            if not modules:
                return []
        sections = []
        for module in modules:
            try:
                sections.extend(_read_module_sections(process, module))
            except OSError:
                if ModuleName is not None:
                    raise
        return sections
    finally:
        kernel32.CloseHandle(process)

def _require_windows():
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if kernel32 is None:
        raise OSError('This function is only available on Windows')

def GetModules(PID):
    """Return the list of loaded process modules (EXE/DLL)."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    return _list_modules(PID)

def GetModuleInfo(PID, ModuleName):
    """Return module information by name or full path; return an empty dictionary if not found."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if not isinstance(ModuleName, str) or not ModuleName:
        raise ValueError('ModuleName must be a non-empty string')
    wanted = ModuleName.casefold()
    for module in GetModules(PID):
        if module['ModuleName'].casefold() == wanted or module['ModulePath'].casefold() == wanted:
            return module.copy()
    return {}

def GetMemoryMap(PID):
    """Enumerate the process virtual-memory regions."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID}')
    regions = []
    try:
        address = 0
        max_address = 2147483647 if ctypes.sizeof(ctypes.c_void_p) == 4 else 140737488355327
        mbi = MEMORY_BASIC_INFORMATION()
        while address < max_address:
            size = kernel32.VirtualQueryEx(process, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
            if not size:
                break
            base = ctypes.cast(mbi.BaseAddress, ctypes.c_void_p).value or 0
            region_size = int(mbi.RegionSize)
            if region_size <= 0:
                break
            regions.append({'BaseAddress': base, 'AllocationBase': ctypes.cast(mbi.AllocationBase, ctypes.c_void_p).value or 0, 'RegionSize': region_size, 'State': int(mbi.State), 'StateName': STATE_NAMES.get(int(mbi.State), hex(int(mbi.State))), 'Protect': int(mbi.Protect), 'ProtectName': PROTECT_NAMES.get(int(mbi.Protect) & 255, hex(int(mbi.Protect))), 'Type': int(mbi.Type), 'TypeName': TYPE_NAMES.get(int(mbi.Type), 'UNKNOWN')})
            next_address = base + region_size
            if next_address <= address:
                break
            address = next_address
        return regions
    finally:
        kernel32.CloseHandle(process)

def GetMemoryInfo(PID, Address):
    """Return information about the region containing Address, or an empty dictionary."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    for region in GetMemoryMap(PID):
        if region['BaseAddress'] <= Address < region['BaseAddress'] + region['RegionSize']:
            return region
    return {}

def GetProcessArchitecture(PID):
    """Return 'x86', 'x64', or 'ARM64' when detectable through the Windows API."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    _require_windows()
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID}')
    try:
        try:
            is_wow64 = wintypes.BOOL()
            fn = kernel32.IsWow64Process2
            fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.WORD)]
            fn.restype = wintypes.BOOL
            process_machine, native_machine = (wintypes.WORD(), wintypes.WORD())
            if fn(process, ctypes.byref(process_machine), ctypes.byref(native_machine)):
                machine = process_machine.value or native_machine.value
                return {332: 'x86', 34404: 'x64', 43620: 'ARM64'}.get(machine, f'unknown:{machine:#x}')
        except AttributeError:
            pass
        if not kernel32.IsWow64Process(process, ctypes.byref(is_wow64)):
            raise _winerror('IsWow64Process failed')
        if is_wow64.value:
            return 'x86'
        return 'x64' if ctypes.sizeof(ctypes.c_void_p) == 8 else 'x86'
    finally:
        kernel32.CloseHandle(process)

def ReadMemory(PID, Address, Size):
    """Read Size bytes from the process; raise OSError if the read is incomplete."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    _require_windows()
    if not isinstance(Address, int) or Address < 0 or (not isinstance(Size, int)) or (Size < 0):
        raise ValueError('Address and Size must be non-negative integers')
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} for reading')
    try:
        return _read_memory(process, Address, Size)
    finally:
        kernel32.CloseHandle(process)

def ReadInt(PID, Address, Size=4, Signed=False):
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if Size not in (1, 2, 4, 8):
        raise ValueError('Size must be 1, 2, 4, or 8')
    return int.from_bytes(ReadMemory(PID, Address, Size), 'little', signed=Signed)

def ReadFloat(PID, Address):
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    return struct.unpack('<f', ReadMemory(PID, Address, 4))[0]

def ReadDouble(PID, Address):
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    return struct.unpack('<d', ReadMemory(PID, Address, 8))[0]

def ReadString(PID, Address, Size, Encoding='utf-8'):
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    return ReadMemory(PID, Address, Size).split(b'\x00', 1)[0].decode(Encoding, errors='replace')

def ReadPointer(PID, Address):
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    arch = GetProcessArchitecture(PID)
    size = 4 if arch == 'x86' else 8
    return int.from_bytes(ReadMemory(PID, Address, size), 'little')

def CompareMemory(PID, Address, Data):
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if not isinstance(Data, (bytes, bytearray, memoryview)):
        raise TypeError('Data must be a bytes-like object')
    return ReadMemory(PID, Address, len(Data)) == bytes(Data)

def IsAddressValid(PID, Address):
    """Return True if the address is in a committed region without NOACCESS/GUARD protection."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    info = GetMemoryInfo(PID, Address)
    return bool(info and info['State'] == MEM_COMMIT and (not info['Protect'] & (PAGE_NOACCESS | PAGE_GUARD)))

def ScanMemory(PID, Pattern):
    """Find all exact occurrences of a byte pattern in readable regions."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if not isinstance(Pattern, (bytes, bytearray, memoryview)) or not Pattern:
        raise ValueError('Pattern must be a non-empty bytes-like object')
    pattern = bytes(Pattern)
    matches = []
    for region in GetMemoryMap(PID):
        prot = region['Protect']
        if region['State'] != MEM_COMMIT or prot & (PAGE_NOACCESS | PAGE_GUARD) or prot & 255 not in (2, 4, 8, 32, 64, 128):
            continue
        base, remaining = (region['BaseAddress'], region['RegionSize'])
        offset = 0
        overlap = b''
        chunk_size = 1024 * 1024
        while offset < remaining:
            count = min(chunk_size, remaining - offset)
            try:
                chunk = ReadMemory(PID, base + offset, count)
            except OSError:
                offset += count
                overlap = b''
                continue
            data = overlap + chunk
            start = 0
            while True:
                found = data.find(pattern, start)
                if found < 0:
                    break
                absolute = base + offset - len(overlap) + found
                matches.append(absolute)
                start = found + 1
            overlap = data[-(len(pattern) - 1):] if len(pattern) > 1 else b''
            offset += count
    return matches

def FindValue(PID, Value, Type='int'):
    """Find a value: Type can be 'int' (4 bytes), 'float', 'double', 'bytes', or 'string'."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if Type == 'int':
        pattern = int(Value).to_bytes(4, 'little', signed=False)
    elif Type == 'float':
        pattern = struct.pack('<f', float(Value))
    elif Type == 'double':
        pattern = struct.pack('<d', float(Value))
    elif Type == 'bytes':
        pattern = bytes(Value)
    elif Type == 'string':
        pattern = str(Value).encode('utf-8')
    else:
        raise ValueError('Type must be int, float, double, bytes, or string')
    return ScanMemory(PID, pattern)

def _dump_regions(PID, SavePath, regions):
    """WTMEM1 format: header, record count, then each region address, size, and data."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    import os
    count_pos = 8
    written = 0
    with open(SavePath, 'wb') as file:
        file.write(b'WTMEM1\x00\x00')
        file.write(struct.pack('<I', 0))
        for region in regions:
            if region['State'] != MEM_COMMIT or region['Protect'] & (PAGE_NOACCESS | PAGE_GUARD):
                continue
            base, remaining = (region['BaseAddress'], region['RegionSize'])
            offset = 0
            while offset < remaining:
                size = min(1024 * 1024, remaining - offset)
                try:
                    data = ReadMemory(PID, base + offset, size)
                except OSError:
                    offset += size
                    continue
                file.write(struct.pack('<QI', base + offset, len(data)))
                file.write(data)
                written += 1
                offset += size
        file.seek(count_pos)
        file.write(struct.pack('<I', written))
    return {'Path': os.path.abspath(SavePath), 'Chunks': written, 'Format': 'WTMEM1'}

def DumpProcess(PID, DmpFormat=False, SavePath=None):
    """Create a process dump.

    When DmpFormat=False, return a dictionary containing accessible memory regions.
    When DmpFormat=True, write a Windows minidump to SavePath and
    return information about the created file.
    """
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    _require_windows()
    import os
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if not isinstance(DmpFormat, bool):
        raise ValueError('DmpFormat must be a bool')
    if DmpFormat and (not isinstance(SavePath, (str, os.PathLike)) or not os.fspath(SavePath)):
        raise ValueError('SavePath is required when DmpFormat=True')
    PROCESS_DUP_HANDLE = 64
    access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE
    process = kernel32.OpenProcess(access, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} to create a dump')
    try:
        if not DmpFormat:
            regions_data = []
            for region in GetMemoryMap(PID):
                protect = region['Protect']
                if region['State'] != MEM_COMMIT or protect & (PAGE_NOACCESS | PAGE_GUARD) or protect & 255 not in (PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY):
                    continue
                base = region['BaseAddress']
                remaining = region['RegionSize']
                offset = 0
                while offset < remaining:
                    size = min(1024 * 1024, remaining - offset)
                    try:
                        data = _read_memory(process, base + offset, size)
                    except OSError:
                        offset += size
                        continue
                    regions_data.append({'Address': base + offset, 'Size': len(data), 'Data': data})
                    offset += size
            return {'PID': PID, 'Format': 'MemoryRegions', 'Regions': regions_data}
        dbghelp = ctypes.WinDLL('dbghelp.dll', use_last_error=True)
        write_dump = dbghelp.MiniDumpWriteDump
        write_dump.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        write_dump.restype = wintypes.BOOL
        with open(SavePath, 'w+b') as file:
            import msvcrt
            file_handle = wintypes.HANDLE(msvcrt.get_osfhandle(file.fileno()))
            ok = write_dump(process, PID, file_handle, 2, None, None, None)
            if not ok:
                code = ctypes.get_last_error()
                raise OSError(code, f'MiniDumpWriteDump failed: {ctypes.FormatError(code).strip()}')
            file.flush()
            return {'PID': PID, 'Path': os.path.abspath(SavePath), 'Format': 'WindowsMinidump', 'Size': os.path.getsize(SavePath)}
    finally:
        kernel32.CloseHandle(process)

def DumpSection(PID, SectionName, SavePath):
    """Save a PE section from the main executable to a file; return False if not found."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    data = GetSection(PID, SectionName)
    if data == '':
        return False
    with open(SavePath, 'wb') as file:
        file.write(data)
    return True

def DumpModule(PID, ModuleName, SavePath):
    """Save a loaded module as bytes of its virtual image."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    module = GetModuleInfo(PID, ModuleName)
    if not module:
        return False
    data = ReadMemory(PID, module['BaseAddress'], module['ModuleSize'])
    with open(SavePath, 'wb') as file:
        file.write(data)
    return True

def GetDumpInfo(Path):
    """Validate a WTMEM1 header and return metadata."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    import os
    with open(Path, 'rb') as file:
        header = file.read(12)
    if len(header) != 12 or header[:8] != b'WTMEM1\x00\x00':
        raise ValueError('Unknown dump format (expected WTMEM1)')
    return {'Path': os.path.abspath(Path), 'Format': 'WTMEM1', 'Chunks': struct.unpack('<I', header[8:])[0], 'Size': os.path.getsize(Path)}

def WriteMemory(PID, Address, Data):
    """Write bytes-like data to process memory. Return the number of bytes written."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if not isinstance(Address, int) or Address <= 0:
        raise ValueError('Address must be a positive address')
    if not isinstance(Data, (bytes, bytearray, memoryview)):
        raise TypeError('Data must be bytes, bytearray, or memoryview')
    data = bytes(Data)
    if not data:
        return 0
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} for writing')
    try:
        buffer = ctypes.create_string_buffer(data, len(data))
        written = ctypes.c_size_t()
        ok = kernel32.WriteProcessMemory(process, ctypes.c_void_p(Address), buffer, len(data), ctypes.byref(written))
        if not ok or written.value != len(data):
            raise _winerror(f'Failed to write the full memory range at address 0x{Address:X} (requested {len(data)}, written {written.value})')
        return written.value
    finally:
        kernel32.CloseHandle(process)

def WriteInt(PID, Address, Value, Size=4, Signed=False):
    """Write an integer using 1, 2, 4, or 8 bytes."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if Size not in (1, 2, 4, 8):
        raise ValueError('Size must be 1, 2, 4, or 8')
    data = int(Value).to_bytes(Size, 'little', signed=Signed)
    return WriteMemory(PID, Address, data)

def WriteFloat(PID, Address, Value):
    """Write a 32-bit floating-point number."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    return WriteMemory(PID, Address, struct.pack('<f', float(Value)))

def WriteString(PID, Address, Value, Encoding='utf-8', NullTerminated=True):
    """Write a string using the specified encoding; append a null byte by default."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if not isinstance(Value, str):
        raise TypeError('Value must be a string')
    if not isinstance(NullTerminated, bool):
        raise TypeError('NullTerminated must be a bool')
    data = Value.encode(Encoding)
    if NullTerminated:
        data += b'\x00'
    return WriteMemory(PID, Address, data)

def ProtectMemory(PID, Address, Size, Protection):
    """Change memory-region protection and return the previous protection flag."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if not isinstance(Address, int) or Address <= 0 or (not isinstance(Size, int)) or (Size <= 0):
        raise ValueError('Address and Size must be positive integers')
    if not isinstance(Protection, int) or Protection <= 0:
        raise ValueError('Protection must be a valid Windows memory-protection flag')
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} to change memory protection')
    try:
        old = wintypes.DWORD()
        if not kernel32.VirtualProtectEx(process, ctypes.c_void_p(Address), Size, Protection, ctypes.byref(old)):
            raise _winerror(f'Failed to change memory protection at address 0x{Address:X}')
        return old.value
    finally:
        kernel32.CloseHandle(process)

def AllocMemory(PID, Size, Protection=None):
    """Allocate memory in the process and return the base address."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if Protection is None:
        Protection = PAGE_READWRITE
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if not isinstance(Size, int) or Size <= 0:
        raise ValueError('Size must be a positive integer')
    if not isinstance(Protection, int) or Protection <= 0:
        raise ValueError('Protection must be a valid Windows memory-protection flag')
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} to allocate memory')
    try:
        address = kernel32.VirtualAllocEx(process, None, Size, MEM_COMMIT | MEM_RESERVE, Protection)
        if not address:
            raise _winerror(f'Failed to allocate {Size}  bytes in PID={PID}')
        return ctypes.cast(address, ctypes.c_void_p).value
    finally:
        kernel32.CloseHandle(process)

def FreeMemory(PID, Address, Size=0, Release=True):
    """Free process memory. Release=True requires Size=0 (_MEM_RELEASE)."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if not isinstance(Address, int) or Address <= 0:
        raise ValueError('Address must be a positive address')
    if not isinstance(Size, int) or Size < 0:
        raise ValueError('Size cannot be negative')
    if not isinstance(Release, bool):
        raise TypeError('Release must be a bool')
    if Release and Size != 0:
        raise ValueError('Size must be 0 when Release=True (_MEM_RELEASE)')
    if not Release and Size == 0:
        raise ValueError('Size must be greater than 0 when Release=False (_MEM_DECOMMIT)')
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} to free memory')
    try:
        free_type = MEM_RELEASE if Release else MEM_DECOMMIT
        if not kernel32.VirtualFreeEx(process, ctypes.c_void_p(Address), Size, free_type):
            raise _winerror(f'Failed to free memory at address 0x{Address:X}')
        return True
    finally:
        kernel32.CloseHandle(process)

def GetPointerSize(PID):
    """Return the target process pointer size in bytes (4 or 8)."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    arch = GetProcessArchitecture(PID)
    if arch == 'x86':
        return 4
    if arch in ('x64', 'ARM64'):
        return 8
    raise OSError(f'Cannot determine pointer size for architecture {arch!r}')

def GetPageSize():
    """Return the Windows system page size in bytes."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    _require_windows()

    class SYSTEM_INFO(ctypes.Structure):
        _fields_ = [('wProcessorArchitecture', wintypes.WORD), ('wReserved', wintypes.WORD), ('dwPageSize', wintypes.DWORD), ('lpMinimumApplicationAddress', ctypes.c_void_p), ('lpMaximumApplicationAddress', ctypes.c_void_p), ('dwActiveProcessorMask', ctypes.c_size_t), ('dwNumberOfProcessors', wintypes.DWORD), ('dwProcessorType', wintypes.DWORD), ('dwAllocationGranularity', wintypes.DWORD), ('wProcessorLevel', wintypes.WORD), ('wProcessorRevision', wintypes.WORD)]
    info = SYSTEM_INFO()
    kernel32.GetSystemInfo(ctypes.byref(info))
    return int(info.dwPageSize)

def CanReadMemory(PID, Address, Size):
    """Check whether the entire range is in readable committed regions.

    This only checks the memory map; the process state may change before reading.
    """
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if not isinstance(Address, int) or Address < 0 or (not isinstance(Size, int)) or (Size < 0):
        raise ValueError('Address and Size must be non-negative integers')
    if Size == 0:
        return True
    end = Address + Size
    if end <= Address:
        return False
    cursor = Address
    while cursor < end:
        region = GetMemoryInfo(PID, cursor)
        if not region or region['State'] != MEM_COMMIT:
            return False
        protection = region['Protect']
        base_protect = protection & 255
        if protection & (PAGE_GUARD | PAGE_NOACCESS) or base_protect not in (PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY):
            return False
        cursor = min(end, region['BaseAddress'] + region['RegionSize'])
    return True

def ReadMemorySafe(PID, Address, Size):
    """Read memory while handling errors.

    Return a Data/BytesRead/Complete/Error dictionary; partially read data
    is stored in Data and errors are not raised to the caller.
    """
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if not isinstance(Address, int) or Address < 0 or (not isinstance(Size, int)) or (Size < 0):
        raise ValueError('Address and Size must be non-negative integers')
    try:
        data = ReadMemory(PID, Address, Size)
        return {'Data': data, 'BytesRead': len(data), 'Complete': True, 'Error': None}
    except OSError as exc:
        return {'Data': b'', 'BytesRead': 0, 'Complete': False, 'Error': str(exc)}

def GetMemoryStats(PID):
    """Return summary statistics for the process virtual-memory regions."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    regions = GetMemoryMap(PID)
    committed = [r for r in regions if r['State'] == MEM_COMMIT]
    return {'PID': PID, 'RegionCount': len(regions), 'CommittedRegionCount': len(committed), 'ReservedRegionCount': sum((r['State'] == MEM_RESERVE for r in regions)), 'FreeRegionCount': sum((r['State'] == MEM_FREE for r in regions)), 'CommittedBytes': sum((r['RegionSize'] for r in committed)), 'PrivateBytes': sum((r['RegionSize'] for r in committed if r['Type'] == MEM_PRIVATE)), 'MappedBytes': sum((r['RegionSize'] for r in committed if r['Type'] == MEM_MAPPED)), 'ImageBytes': sum((r['RegionSize'] for r in committed if r['Type'] == MEM_IMAGE))}

def ScanModule(PID, ModuleName, Pattern):
    """Find all exact occurrences of Pattern within the specified module image."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if not isinstance(Pattern, (bytes, bytearray, memoryview)) or not Pattern:
        raise ValueError('Pattern must be a non-empty bytes-like object')
    module = GetModuleInfo(PID, ModuleName)
    if not module:
        return []
    pattern = bytes(Pattern)
    base, size = (module['BaseAddress'], module['ModuleSize'])
    matches = []
    chunk_size = 1024 * 1024
    offset = 0
    overlap = b''
    while offset < size:
        count = min(chunk_size, size - offset)
        try:
            chunk = ReadMemory(PID, base + offset, count)
        except OSError:
            offset += count
            overlap = b''
            continue
        data = overlap + chunk
        data_base = base + offset - len(overlap)
        start = 0
        while True:
            found = data.find(pattern, start)
            if found < 0:
                break
            matches.append(data_base + found)
            start = found + 1
        overlap = data[-(len(pattern) - 1):] if len(pattern) > 1 else b''
        offset += count
    return matches

def DumpRegion(PID, Address, Size, SavePath):
    """Save a memory range in WTMEM1 format, compatible with ReadDump."""
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    import os
    if not isinstance(Address, int) or Address < 0 or (not isinstance(Size, int)) or (Size <= 0):
        raise ValueError('Address must be non-negative and Size must be a positive integer')
    data = ReadMemory(PID, Address, Size)
    with open(SavePath, 'wb') as file:
        file.write(b'WTMEM1\x00\x00')
        file.write(struct.pack('<I', 1))
        file.write(struct.pack('<QI', Address, len(data)))
        file.write(data)
    return {'PID': PID, 'Address': Address, 'Size': len(data), 'Path': os.path.abspath(SavePath), 'Format': 'WTMEM1'}

def ReadDump(Path, Address, Size, DmpFormat=False):
    """Read a range from WTMEM1 or a Windows Minidump (.dmp).

    DmpFormat=False selects WTMEM1; True selects Windows Minidump.
    Return bytes. The requested range must fit entirely within one memory descriptor.
    """
    if not hasattr(ctypes, 'WinDLL'):
        kernel32 = None
    else:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    TH32CS_SNAPMODULE = 8
    TH32CS_SNAPMODULE32 = 16
    PROCESS_QUERY_INFORMATION = 1024
    PROCESS_VM_READ = 16
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IMAGE_DOS_SIGNATURE = 23117
    IMAGE_NT_SIGNATURE = 17744
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD), ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.POINTER(ctypes.c_ubyte)), ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE), ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]
    if kernel32 is not None:
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32FirstW.restype = wintypes.BOOL
        kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        kernel32.Module32NextW.restype = wintypes.BOOL
    MEM_COMMIT = 4096
    MEM_RESERVE = 8192
    MEM_FREE = 65536
    MEM_PRIVATE = 131072
    MEM_MAPPED = 262144
    MEM_IMAGE = 16777216
    PAGE_NOACCESS = 1
    PAGE_GUARD = 256
    PAGE_READONLY = 2
    PAGE_READWRITE = 4
    PAGE_WRITECOPY = 8
    PAGE_EXECUTE = 16
    PAGE_EXECUTE_READ = 32
    PAGE_EXECUTE_READWRITE = 64
    PAGE_EXECUTE_WRITECOPY = 128

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', wintypes.DWORD), ('PartitionId', wintypes.WORD), ('RegionSize', ctypes.c_size_t), ('State', wintypes.DWORD), ('Protect', wintypes.DWORD), ('Type', wintypes.DWORD)]
    if kernel32 is not None:
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    STATE_NAMES = {MEM_COMMIT: 'MEM_COMMIT', MEM_RESERVE: 'MEM_RESERVE', MEM_FREE: 'MEM_FREE'}
    TYPE_NAMES = {MEM_PRIVATE: 'MEM_PRIVATE', MEM_MAPPED: 'MEM_MAPPED', MEM_IMAGE: 'MEM_IMAGE'}
    PROTECT_NAMES = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY'}
    PROCESS_VM_OPERATION = 8
    PROCESS_VM_WRITE = 32
    MEM_DECOMMIT = 16384
    MEM_RELEASE = 32768
    PAGE_EXECUTE_READWRITE = 64
    if kernel32 is not None:
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.restype = wintypes.BOOL
        kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        kernel32.VirtualAllocEx.restype = ctypes.c_void_p
        kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        kernel32.VirtualFreeEx.restype = wintypes.BOOL
        kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.VirtualProtectEx.restype = wintypes.BOOL
    if not isinstance(Address, int) or Address < 0 or (not isinstance(Size, int)) or (Size < 0):
        raise ValueError('Address and Size must be non-negative integers')
    if Size == 0:
        return b''
    with open(Path, 'rb') as file:
        if not DmpFormat:
            header = file.read(12)
            if len(header) != 12 or header[:8] != b'WTMEM1\x00\x00':
                raise ValueError('Unknown dump format (expected WTMEM1)')
            chunks = struct.unpack('<I', header[8:])[0]
            for _ in range(chunks):
                record = file.read(12)
                if len(record) != 12:
                    raise ValueError('Corrupt dump: incomplete region record')
                base, length = struct.unpack('<QI', record)
                if base <= Address and Address + Size <= base + length:
                    file.seek(Address - base, 1)
                    data = file.read(Size)
                    if len(data) == Size:
                        return data
                    raise ValueError('Corrupt dump: not enough data')
                file.seek(length, 1)
            raise ValueError('The requested range is not present in the dump')
        header = file.read(32)
        if len(header) < 32 or header[:4] != b'MDMP':
            raise ValueError('The file is not a Windows Minidump (.dmp)')
        stream_count, directory_rva = struct.unpack_from('<II', header, 8)
        if stream_count > 100000:
            raise ValueError('Invalid Minidump stream count')
        file.seek(directory_rva)
        streams = {}
        for _ in range(stream_count):
            entry = file.read(12)
            if len(entry) != 12:
                raise ValueError('Corrupt Minidump stream directory')
            kind, data_size, rva = struct.unpack('<III', entry)
            if kind in (5, 9):
                streams[kind] = (data_size, rva)
        if 5 in streams:
            data_size, rva = streams[5]
            file.seek(rva)
            raw = file.read(4)
            if len(raw) == 4:
                count = struct.unpack('<I', raw)[0]
                if 0 <= data_size - 4 and count <= (data_size - 4) // 16:
                    for _ in range(count):
                        desc = file.read(16)
                        if len(desc) != 16:
                            raise ValueError('Corrupt MemoryList stream')
                        base, length, data_rva = struct.unpack('<QII', desc)
                        if base <= Address and Address + Size <= base + length:
                            file.seek(data_rva + Address - base)
                            result = file.read(Size)
                            if len(result) == Size:
                                return result
                            raise ValueError('Not enough data in Minidump')
        if 9 in streams:
            data_size, rva = streams[9]
            file.seek(rva)
            raw = file.read(16)
            if len(raw) == 16:
                count, data_rva = struct.unpack('<QQ', raw)
                if data_size >= 16 and count <= (data_size - 16) // 16:
                    entries = []
                    for _ in range(count):
                        desc = file.read(16)
                        if len(desc) != 16:
                            raise ValueError('Corrupt Memory64List stream')
                        base, length = struct.unpack('<QQ', desc)
                        entries.append((base, length, data_rva))
                        data_rva += length
                    for base, length, offset in entries:
                        if base <= Address and Address + Size <= base + length:
                            file.seek(offset + Address - base)
                            result = file.read(Size)
                            if len(result) == Size:
                                return result
                            raise ValueError('Not enough data in Minidump')
        raise ValueError('The range is not present in the Minidump or crosses a memory-region boundary')
