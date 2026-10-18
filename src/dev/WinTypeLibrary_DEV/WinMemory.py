"""Low-level operations for reading Windows process memory.

GetSection(PID, SectionName) returns the bytes of a PE section from the main executable module,
as represented in the process memory.
Only Python standard-library modules and the Windows API via ctypes are used.
"""
import ctypes as _ctypes
import struct as _struct
from ctypes import wintypes as _wintypes
__all__ = ['GetSection', 'GetSections', 'GetModules', 'GetModuleInfo', 'GetMemoryMap', 'GetMemoryInfo', 'GetProcessArchitecture', 'ReadMemory', 'ReadInt', 'ReadFloat', 'ReadDouble', 'ReadString', 'ReadPointer', 'ScanMemory', 'FindValue', 'CompareMemory', 'IsAddressValid', 'DumpSection', 'DumpModule', 'DumpProcess', 'GetDumpInfo', 'WriteMemory', 'WriteInt', 'WriteFloat', 'WriteString', 'ProtectMemory', 'AllocMemory', 'FreeMemory', 'GetPointerSize', 'GetMemoryStats', 'ReadMemorySafe', 'ScanModule', 'DumpRegion', 'ReadDump', 'CanReadMemory', 'GetPageSize']

def _winerror(message):
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    code = _ctypes.get_last_error()
    if code:
        return OSError(code, f'{message}: {_ctypes.FormatError(code).strip()}')
    return OSError(message)

def _read_memory(process, address, size):
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if size < 0:
        raise ValueError('Memory size cannot be negative')
    if size == 0:
        return b''
    buffer = _ctypes.create_string_buffer(size)
    read = _ctypes.c_size_t()
    ok = _kernel32.ReadProcessMemory(process, _ctypes.c_void_p(address), buffer, size, _ctypes.byref(read))
    if not ok or read.value != size:
        raise _winerror(f'Failed to read the full memory range at address 0x{address:X} (requested {size}, read {read.value})')
    return buffer.raw[:read.value]

def _main_module_base(pid):
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    snapshot = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPMODULE | _TH32CS_SNAPMODULE32, pid)
    if snapshot == _INVALID_HANDLE_VALUE:
        raise _winerror('Failed to get the process module list')
    try:
        entry = _MODULEENTRY32W()
        entry.dwSize = _ctypes.sizeof(entry)
        if not _kernel32.Module32FirstW(snapshot, _ctypes.byref(entry)):
            raise _winerror('Failed to find the process main module')
        return (_ctypes.cast(entry.modBaseAddr, _ctypes.c_void_p).value, entry.modBaseSize)
    finally:
        _kernel32.CloseHandle(snapshot)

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
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if _kernel32 is None:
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
    process = _kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ, False, PID)
    if not process:
        raise _winerror(f'Failed to open process PID={PID} for reading')
    try:
        base, module_size = _main_module_base(PID)
        dos = _read_memory(process, base, 64)
        if _struct.unpack_from('<H', dos, 0)[0] != _IMAGE_DOS_SIGNATURE:
            raise OSError('The main module has an invalid MZ header')
        nt_offset = _struct.unpack_from('<I', dos, 60)[0]
        if nt_offset > module_size - 24:
            raise OSError('Invalid PE header offset')
        nt_head = _read_memory(process, base + nt_offset, 24)
        if _struct.unpack_from('<I', nt_head, 0)[0] != _IMAGE_NT_SIGNATURE:
            raise OSError('The main module has an invalid PE header')
        number_of_sections = _struct.unpack_from('<H', nt_head, 6)[0]
        optional_size = _struct.unpack_from('<H', nt_head, 20)[0]
        if number_of_sections == 0 or number_of_sections > 96:
            raise OSError('Invalid number of PE sections')
        optional = _read_memory(process, base + nt_offset + 24, optional_size)
        if len(optional) < 2:
            raise OSError('The PE optional header is malformed')
        magic = _struct.unpack_from('<H', optional, 0)[0]
        if magic not in (_IMAGE_NT_OPTIONAL_HDR32_MAGIC, _IMAGE_NT_OPTIONAL_HDR64_MAGIC):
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
            virtual_size, virtual_address, raw_size = _struct.unpack_from('<III', table, offset + 8)
            size = virtual_size or raw_size
            if size == 0:
                return b''
            if virtual_address >= module_size or size > module_size - virtual_address:
                raise OSError('The section extends beyond the main module')
            data = _read_memory(process, base + virtual_address, size)
            return data.hex() if ConvertToHex else data
        return ''
    finally:
        _kernel32.CloseHandle(process)

def _list_modules(PID):
    """Return loaded process modules with their names, paths, base addresses, and sizes."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    snapshot = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPMODULE | _TH32CS_SNAPMODULE32, PID)
    if snapshot == _INVALID_HANDLE_VALUE:
        raise _winerror('Failed to get the process module list')
    modules = []
    try:
        entry = _MODULEENTRY32W()
        entry.dwSize = _ctypes.sizeof(entry)
        ok = _kernel32.Module32FirstW(snapshot, _ctypes.byref(entry))
        if not ok:
            raise _winerror('Failed to enumerate process modules')
        while ok:
            base = _ctypes.cast(entry.modBaseAddr, _ctypes.c_void_p).value
            modules.append({'ModuleName': entry.szModule, 'ModulePath': entry.szExePath, 'BaseAddress': base, 'ModuleSize': int(entry.modBaseSize)})
            ok = _kernel32.Module32NextW(snapshot, _ctypes.byref(entry))
        return modules
    finally:
        _kernel32.CloseHandle(snapshot)

def _read_module_sections(process, module):
    """Read the PE section table of a loaded module."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    base = module['BaseAddress']
    module_size = module['ModuleSize']
    dos = _read_memory(process, base, 64)
    if _struct.unpack_from('<H', dos, 0)[0] != _IMAGE_DOS_SIGNATURE:
        raise OSError(f"Module {module['ModuleName']!r} has an invalid MZ header")
    nt_offset = _struct.unpack_from('<I', dos, 60)[0]
    if nt_offset > module_size - 24:
        raise OSError(f"Invalid PE header offset in {module['ModuleName']!r}")
    nt_head = _read_memory(process, base + nt_offset, 24)
    if _struct.unpack_from('<I', nt_head, 0)[0] != _IMAGE_NT_SIGNATURE:
        raise OSError(f"Module {module['ModuleName']!r} has an invalid PE header")
    number_of_sections = _struct.unpack_from('<H', nt_head, 6)[0]
    optional_size = _struct.unpack_from('<H', nt_head, 20)[0]
    if number_of_sections == 0 or number_of_sections > 96:
        raise OSError(f"Invalid number of PE sections in {module['ModuleName']!r}")
    optional = _read_memory(process, base + nt_offset + 24, optional_size)
    if len(optional) < 2:
        raise OSError(f"Malformed optional header in {module['ModuleName']!r}")
    magic = _struct.unpack_from('<H', optional, 0)[0]
    if magic not in (_IMAGE_NT_OPTIONAL_HDR32_MAGIC, _IMAGE_NT_OPTIONAL_HDR64_MAGIC):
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
        virtual_size, virtual_address, raw_size = _struct.unpack_from('<III', table, offset + 8)
        characteristics = _struct.unpack_from('<I', table, offset + 36)[0]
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
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if _kernel32 is None:
        raise OSError('GetSections is only available on Windows')
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if ModuleName is not None and (not isinstance(ModuleName, str) or not ModuleName):
        raise ValueError('ModuleName must be a non-empty string or None')
    process = _kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ, False, PID)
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
        _kernel32.CloseHandle(process)

def _require_windows():
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if _kernel32 is None:
        raise OSError('This function is only available on Windows')

def GetModules(PID):
    """Return the list of loaded process modules (EXE/DLL)."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    return _list_modules(PID)

def GetModuleInfo(PID, ModuleName):
    """Return module information by name or full path; return an empty dictionary if not found."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if not isinstance(ModuleName, str) or not ModuleName:
        raise ValueError('ModuleName must be a non-empty string')
    wanted = ModuleName.casefold()
    for module in GetModules(PID):
        if module['ModuleName'].casefold() == wanted or module['ModulePath'].casefold() == wanted:
            return module.copy()
    return {}

def GetMemoryMap(PID):
    """Enumerate the process virtual-memory regions."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    process = _kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID}')
    regions = []
    try:
        address = 0
        max_address = 2147483647 if _ctypes.sizeof(_ctypes.c_void_p) == 4 else 140737488355327
        mbi = _MEMORY_BASIC_INFORMATION()
        while address < max_address:
            size = _kernel32.VirtualQueryEx(process, _ctypes.c_void_p(address), _ctypes.byref(mbi), _ctypes.sizeof(mbi))
            if not size:
                break
            base = _ctypes.cast(mbi.BaseAddress, _ctypes.c_void_p).value or 0
            region_size = int(mbi.RegionSize)
            if region_size <= 0:
                break
            regions.append({'BaseAddress': base, 'AllocationBase': _ctypes.cast(mbi.AllocationBase, _ctypes.c_void_p).value or 0, 'RegionSize': region_size, 'State': int(mbi.State), 'StateName': _STATE_NAMES.get(int(mbi.State), hex(int(mbi.State))), 'Protect': int(mbi.Protect), 'ProtectName': _PROTECT_NAMES.get(int(mbi.Protect) & 255, hex(int(mbi.Protect))), 'Type': int(mbi.Type), 'TypeName': _TYPE_NAMES.get(int(mbi.Type), 'UNKNOWN')})
            next_address = base + region_size
            if next_address <= address:
                break
            address = next_address
        return regions
    finally:
        _kernel32.CloseHandle(process)

def GetMemoryInfo(PID, Address):
    """Return information about the region containing Address, or an empty dictionary."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    for region in GetMemoryMap(PID):
        if region['BaseAddress'] <= Address < region['BaseAddress'] + region['RegionSize']:
            return region
    return {}

def GetProcessArchitecture(PID):
    """Return 'x86', 'x64', or 'ARM64' when detectable through the Windows API."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    _require_windows()
    process = _kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID}')
    try:
        try:
            is_wow64 = _wintypes.BOOL()
            fn = _kernel32.IsWow64Process2
            fn.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_wintypes.WORD), _ctypes.POINTER(_wintypes.WORD)]
            fn.restype = _wintypes.BOOL
            process_machine, native_machine = (_wintypes.WORD(), _wintypes.WORD())
            if fn(process, _ctypes.byref(process_machine), _ctypes.byref(native_machine)):
                machine = process_machine.value or native_machine.value
                return {332: 'x86', 34404: 'x64', 43620: 'ARM64'}.get(machine, f'unknown:{machine:#x}')
        except AttributeError:
            pass
        if not _kernel32.IsWow64Process(process, _ctypes.byref(is_wow64)):
            raise _winerror('IsWow64Process failed')
        if is_wow64.value:
            return 'x86'
        return 'x64' if _ctypes.sizeof(_ctypes.c_void_p) == 8 else 'x86'
    finally:
        _kernel32.CloseHandle(process)

def ReadMemory(PID, Address, Size):
    """Read Size bytes from the process; raise OSError if the read is incomplete."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    _require_windows()
    if not isinstance(Address, int) or Address < 0 or (not isinstance(Size, int)) or (Size < 0):
        raise ValueError('Address and Size must be non-negative integers')
    process = _kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} for reading')
    try:
        return _read_memory(process, Address, Size)
    finally:
        _kernel32.CloseHandle(process)

def ReadInt(PID, Address, Size=4, Signed=False):
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if Size not in (1, 2, 4, 8):
        raise ValueError('Size must be 1, 2, 4, or 8')
    return int.from_bytes(ReadMemory(PID, Address, Size), 'little', signed=Signed)

def ReadFloat(PID, Address):
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    return _struct.unpack('<f', ReadMemory(PID, Address, 4))[0]

def ReadDouble(PID, Address):
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    return _struct.unpack('<d', ReadMemory(PID, Address, 8))[0]

def ReadString(PID, Address, Size, Encoding='utf-8'):
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    return ReadMemory(PID, Address, Size).split(b'\x00', 1)[0].decode(Encoding, errors='replace')

def ReadPointer(PID, Address):
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    arch = GetProcessArchitecture(PID)
    size = 4 if arch == 'x86' else 8
    return int.from_bytes(ReadMemory(PID, Address, size), 'little')

def CompareMemory(PID, Address, Data):
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if not isinstance(Data, (bytes, bytearray, memoryview)):
        raise TypeError('Data must be a bytes-like object')
    return ReadMemory(PID, Address, len(Data)) == bytes(Data)

def IsAddressValid(PID, Address):
    """Return True if the address is in a committed region without NOACCESS/GUARD protection."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    info = GetMemoryInfo(PID, Address)
    return bool(info and info['State'] == _MEM_COMMIT and (not info['Protect'] & (_PAGE_NOACCESS | _PAGE_GUARD)))

def ScanMemory(PID, Pattern):
    """Find all exact occurrences of a byte pattern in readable regions."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if not isinstance(Pattern, (bytes, bytearray, memoryview)) or not Pattern:
        raise ValueError('Pattern must be a non-empty bytes-like object')
    pattern = bytes(Pattern)
    matches = []
    for region in GetMemoryMap(PID):
        prot = region['Protect']
        if region['State'] != _MEM_COMMIT or prot & (_PAGE_NOACCESS | _PAGE_GUARD) or prot & 255 not in (2, 4, 8, 32, 64, 128):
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
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if Type == 'int':
        pattern = int(Value).to_bytes(4, 'little', signed=False)
    elif Type == 'float':
        pattern = _struct.pack('<f', float(Value))
    elif Type == 'double':
        pattern = _struct.pack('<d', float(Value))
    elif Type == 'bytes':
        pattern = bytes(Value)
    elif Type == 'string':
        pattern = str(Value).encode('utf-8')
    else:
        raise ValueError('Type must be int, float, double, bytes, or string')
    return ScanMemory(PID, pattern)

def _dump_regions(PID, SavePath, regions):
    """WTMEM1 format: header, record count, then each region address, size, and data."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    import os
    count_pos = 8
    written = 0
    with open(SavePath, 'wb') as file:
        file.write(b'WTMEM1\x00\x00')
        file.write(_struct.pack('<I', 0))
        for region in regions:
            if region['State'] != _MEM_COMMIT or region['Protect'] & (_PAGE_NOACCESS | _PAGE_GUARD):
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
                file.write(_struct.pack('<QI', base + offset, len(data)))
                file.write(data)
                written += 1
                offset += size
        file.seek(count_pos)
        file.write(_struct.pack('<I', written))
    return {'Path': os.path.abspath(SavePath), 'Chunks': written, 'Format': 'WTMEM1'}

def DumpProcess(PID, DmpFormat=False, SavePath=None):
    """Create a process dump.

    When DmpFormat=False, return a dictionary containing accessible memory regions.
    When DmpFormat=True, write a Windows minidump to SavePath and
    return information about the created file.
    """
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    _require_windows()
    import os
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if not isinstance(DmpFormat, bool):
        raise ValueError('DmpFormat must be a bool')
    if DmpFormat and (not isinstance(SavePath, (str, os.PathLike)) or not os.fspath(SavePath)):
        raise ValueError('SavePath is required when DmpFormat=True')
    PROCESS_DUP_HANDLE = 64
    access = _PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ | PROCESS_DUP_HANDLE
    process = _kernel32.OpenProcess(access, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} to create a dump')
    try:
        if not DmpFormat:
            regions_data = []
            for region in GetMemoryMap(PID):
                protect = region['Protect']
                if region['State'] != _MEM_COMMIT or protect & (_PAGE_NOACCESS | _PAGE_GUARD) or protect & 255 not in (_PAGE_READONLY, _PAGE_READWRITE, _PAGE_WRITECOPY, _PAGE_EXECUTE_READ, _PAGE_EXECUTE_READWRITE, _PAGE_EXECUTE_WRITECOPY):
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
        dbghelp = _ctypes.WinDLL('dbghelp.dll', use_last_error=True)
        write_dump = dbghelp.MiniDumpWriteDump
        write_dump.argtypes = [_wintypes.HANDLE, _wintypes.DWORD, _wintypes.HANDLE, _wintypes.DWORD, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_void_p]
        write_dump.restype = _wintypes.BOOL
        with open(SavePath, 'w+b') as file:
            import msvcrt
            file_handle = _wintypes.HANDLE(msvcrt.get_osfhandle(file.fileno()))
            ok = write_dump(process, PID, file_handle, 2, None, None, None)
            if not ok:
                code = _ctypes.get_last_error()
                raise OSError(code, f'MiniDumpWriteDump failed: {_ctypes.FormatError(code).strip()}')
            file.flush()
            return {'PID': PID, 'Path': os.path.abspath(SavePath), 'Format': 'WindowsMinidump', 'Size': os.path.getsize(SavePath)}
    finally:
        _kernel32.CloseHandle(process)

def DumpSection(PID, SectionName, SavePath):
    """Save a PE section from the main executable to a file; return False if not found."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    data = GetSection(PID, SectionName)
    if data == '':
        return False
    with open(SavePath, 'wb') as file:
        file.write(data)
    return True

def DumpModule(PID, ModuleName, SavePath):
    """Save a loaded module as bytes of its virtual image."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    module = GetModuleInfo(PID, ModuleName)
    if not module:
        return False
    data = ReadMemory(PID, module['BaseAddress'], module['ModuleSize'])
    with open(SavePath, 'wb') as file:
        file.write(data)
    return True

def GetDumpInfo(Path):
    """Validate a WTMEM1 header and return metadata."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    import os
    with open(Path, 'rb') as file:
        header = file.read(12)
    if len(header) != 12 or header[:8] != b'WTMEM1\x00\x00':
        raise ValueError('Unknown dump format (expected WTMEM1)')
    return {'Path': os.path.abspath(Path), 'Format': 'WTMEM1', 'Chunks': _struct.unpack('<I', header[8:])[0], 'Size': os.path.getsize(Path)}

def WriteMemory(PID, Address, Data):
    """Write bytes-like data to process memory. Return the number of bytes written."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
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
    process = _kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION | _PROCESS_VM_OPERATION | _PROCESS_VM_WRITE, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} for writing')
    try:
        buffer = _ctypes.create_string_buffer(data, len(data))
        written = _ctypes.c_size_t()
        ok = _kernel32.WriteProcessMemory(process, _ctypes.c_void_p(Address), buffer, len(data), _ctypes.byref(written))
        if not ok or written.value != len(data):
            raise _winerror(f'Failed to write the full memory range at address 0x{Address:X} (requested {len(data)}, written {written.value})')
        return written.value
    finally:
        _kernel32.CloseHandle(process)

def WriteInt(PID, Address, Value, Size=4, Signed=False):
    """Write an integer using 1, 2, 4, or 8 bytes."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if Size not in (1, 2, 4, 8):
        raise ValueError('Size must be 1, 2, 4, or 8')
    data = int(Value).to_bytes(Size, 'little', signed=Signed)
    return WriteMemory(PID, Address, data)

def WriteFloat(PID, Address, Value):
    """Write a 32-bit floating-point number."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    return WriteMemory(PID, Address, _struct.pack('<f', float(Value)))

def WriteString(PID, Address, Value, Encoding='utf-8', NullTerminated=True):
    """Write a string using the specified encoding; append a null byte by default."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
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
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if not isinstance(Address, int) or Address <= 0 or (not isinstance(Size, int)) or (Size <= 0):
        raise ValueError('Address and Size must be positive integers')
    if not isinstance(Protection, int) or Protection <= 0:
        raise ValueError('Protection must be a valid Windows memory-protection flag')
    process = _kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION | _PROCESS_VM_OPERATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} to change memory protection')
    try:
        old = _wintypes.DWORD()
        if not _kernel32.VirtualProtectEx(process, _ctypes.c_void_p(Address), Size, Protection, _ctypes.byref(old)):
            raise _winerror(f'Failed to change memory protection at address 0x{Address:X}')
        return old.value
    finally:
        _kernel32.CloseHandle(process)

def AllocMemory(PID, Size, Protection=None):
    """Allocate memory in the process and return the base address."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if Protection is None:
        Protection = _PAGE_READWRITE
    _require_windows()
    if not isinstance(PID, int) or PID <= 0:
        raise ValueError('PID must be a positive integer')
    if not isinstance(Size, int) or Size <= 0:
        raise ValueError('Size must be a positive integer')
    if not isinstance(Protection, int) or Protection <= 0:
        raise ValueError('Protection must be a valid Windows memory-protection flag')
    process = _kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION | _PROCESS_VM_OPERATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} to allocate memory')
    try:
        address = _kernel32.VirtualAllocEx(process, None, Size, _MEM_COMMIT | _MEM_RESERVE, Protection)
        if not address:
            raise _winerror(f'Failed to allocate {Size}  bytes in PID={PID}')
        return _ctypes.cast(address, _ctypes.c_void_p).value
    finally:
        _kernel32.CloseHandle(process)

def FreeMemory(PID, Address, Size=0, Release=True):
    """Free process memory. Release=True requires Size=0 (_MEM_RELEASE)."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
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
    process = _kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION | _PROCESS_VM_OPERATION, False, PID)
    if not process:
        raise _winerror(f'Failed to open PID={PID} to free memory')
    try:
        free_type = _MEM_RELEASE if Release else _MEM_DECOMMIT
        if not _kernel32.VirtualFreeEx(process, _ctypes.c_void_p(Address), Size, free_type):
            raise _winerror(f'Failed to free memory at address 0x{Address:X}')
        return True
    finally:
        _kernel32.CloseHandle(process)

def GetPointerSize(PID):
    """Return the target process pointer size in bytes (4 or 8)."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    arch = GetProcessArchitecture(PID)
    if arch == 'x86':
        return 4
    if arch in ('x64', 'ARM64'):
        return 8
    raise OSError(f'Cannot determine pointer size for architecture {arch!r}')

def GetPageSize():
    """Return the Windows system page size in bytes."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    _require_windows()

    class SYSTEM_INFO(_ctypes.Structure):
        _fields_ = [('wProcessorArchitecture', _wintypes.WORD), ('wReserved', _wintypes.WORD), ('dwPageSize', _wintypes.DWORD), ('lpMinimumApplicationAddress', _ctypes.c_void_p), ('lpMaximumApplicationAddress', _ctypes.c_void_p), ('dwActiveProcessorMask', _ctypes.c_size_t), ('dwNumberOfProcessors', _wintypes.DWORD), ('dwProcessorType', _wintypes.DWORD), ('dwAllocationGranularity', _wintypes.DWORD), ('wProcessorLevel', _wintypes.WORD), ('wProcessorRevision', _wintypes.WORD)]
    info = SYSTEM_INFO()
    _kernel32.GetSystemInfo(_ctypes.byref(info))
    return int(info.dwPageSize)

def CanReadMemory(PID, Address, Size):
    """Check whether the entire range is in readable committed regions.

    This only checks the memory map; the process state may change before reading.
    """
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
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
        if not region or region['State'] != _MEM_COMMIT:
            return False
        protection = region['Protect']
        base_protect = protection & 255
        if protection & (_PAGE_GUARD | _PAGE_NOACCESS) or base_protect not in (_PAGE_READONLY, _PAGE_READWRITE, _PAGE_WRITECOPY, _PAGE_EXECUTE_READ, _PAGE_EXECUTE_READWRITE, _PAGE_EXECUTE_WRITECOPY):
            return False
        cursor = min(end, region['BaseAddress'] + region['RegionSize'])
    return True

def ReadMemorySafe(PID, Address, Size):
    """Read memory while handling errors.

    Return a Data/BytesRead/Complete/Error dictionary; partially read data
    is stored in Data and errors are not raised to the caller.
    """
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if not isinstance(Address, int) or Address < 0 or (not isinstance(Size, int)) or (Size < 0):
        raise ValueError('Address and Size must be non-negative integers')
    try:
        data = ReadMemory(PID, Address, Size)
        return {'Data': data, 'BytesRead': len(data), 'Complete': True, 'Error': None}
    except OSError as exc:
        return {'Data': b'', 'BytesRead': 0, 'Complete': False, 'Error': str(exc)}

def GetMemoryStats(PID):
    """Return summary statistics for the process virtual-memory regions."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    regions = GetMemoryMap(PID)
    committed = [r for r in regions if r['State'] == _MEM_COMMIT]
    return {'PID': PID, 'RegionCount': len(regions), 'CommittedRegionCount': len(committed), 'ReservedRegionCount': sum((r['State'] == _MEM_RESERVE for r in regions)), 'FreeRegionCount': sum((r['State'] == _MEM_FREE for r in regions)), 'CommittedBytes': sum((r['RegionSize'] for r in committed)), 'PrivateBytes': sum((r['RegionSize'] for r in committed if r['Type'] == _MEM_PRIVATE)), 'MappedBytes': sum((r['RegionSize'] for r in committed if r['Type'] == _MEM_MAPPED)), 'ImageBytes': sum((r['RegionSize'] for r in committed if r['Type'] == _MEM_IMAGE))}

def ScanModule(PID, ModuleName, Pattern):
    """Find all exact occurrences of Pattern within the specified module image."""
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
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
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    import os
    if not isinstance(Address, int) or Address < 0 or (not isinstance(Size, int)) or (Size <= 0):
        raise ValueError('Address must be non-negative and Size must be a positive integer')
    data = ReadMemory(PID, Address, Size)
    with open(SavePath, 'wb') as file:
        file.write(b'WTMEM1\x00\x00')
        file.write(_struct.pack('<I', 1))
        file.write(_struct.pack('<QI', Address, len(data)))
        file.write(data)
    return {'PID': PID, 'Address': Address, 'Size': len(data), 'Path': os.path.abspath(SavePath), 'Format': 'WTMEM1'}

def ReadDump(Path, Address, Size, DmpFormat=False):
    """Read a range from WTMEM1 or a Windows Minidump (.dmp).

    DmpFormat=False selects WTMEM1; True selects Windows Minidump.
    Return bytes. The requested range must fit entirely within one memory descriptor.
    """
    if not hasattr(_ctypes, 'WinDLL'):
        _kernel32 = None
    else:
        _kernel32 = _ctypes.WinDLL('_kernel32', use_last_error=True)
    _TH32CS_SNAPMODULE = 8
    _TH32CS_SNAPMODULE32 = 16
    _PROCESS_QUERY_INFORMATION = 1024
    _PROCESS_VM_READ = 16
    _INVALID_HANDLE_VALUE = _ctypes.c_void_p(-1).value
    _IMAGE_DOS_SIGNATURE = 23117
    _IMAGE_NT_SIGNATURE = 17744
    _IMAGE_NT_OPTIONAL_HDR32_MAGIC = 267
    _IMAGE_NT_OPTIONAL_HDR64_MAGIC = 523

    class _MODULEENTRY32W(_ctypes.Structure):
        _fields_ = [('dwSize', _wintypes.DWORD), ('th32ModuleID', _wintypes.DWORD), ('th32ProcessID', _wintypes.DWORD), ('GlblcntUsage', _wintypes.DWORD), ('ProccntUsage', _wintypes.DWORD), ('modBaseAddr', _ctypes.POINTER(_ctypes.c_ubyte)), ('modBaseSize', _wintypes.DWORD), ('hModule', _wintypes.HMODULE), ('szModule', _wintypes.WCHAR * 256), ('szExePath', _wintypes.WCHAR * 260)]
    if _kernel32 is not None:
        _kernel32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
        _kernel32.OpenProcess.restype = _wintypes.HANDLE
        _kernel32.ReadProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.ReadProcessMemory.restype = _wintypes.BOOL
        _kernel32.CloseHandle.argtypes = [_wintypes.HANDLE]
        _kernel32.CloseHandle.restype = _wintypes.BOOL
        _kernel32.CreateToolhelp32Snapshot.argtypes = [_wintypes.DWORD, _wintypes.DWORD]
        _kernel32.CreateToolhelp32Snapshot.restype = _wintypes.HANDLE
        _kernel32.Module32FirstW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32FirstW.restype = _wintypes.BOOL
        _kernel32.Module32NextW.argtypes = [_wintypes.HANDLE, _ctypes.POINTER(_MODULEENTRY32W)]
        _kernel32.Module32NextW.restype = _wintypes.BOOL
    _MEM_COMMIT = 4096
    _MEM_RESERVE = 8192
    _MEM_FREE = 65536
    _MEM_PRIVATE = 131072
    _MEM_MAPPED = 262144
    _MEM_IMAGE = 16777216
    _PAGE_NOACCESS = 1
    _PAGE_GUARD = 256
    _PAGE_READONLY = 2
    _PAGE_READWRITE = 4
    _PAGE_WRITECOPY = 8
    _PAGE_EXECUTE = 16
    _PAGE_EXECUTE_READ = 32
    _PAGE_EXECUTE_READWRITE = 64
    _PAGE_EXECUTE_WRITECOPY = 128

    class _MEMORY_BASIC_INFORMATION(_ctypes.Structure):
        _fields_ = [('BaseAddress', _ctypes.c_void_p), ('AllocationBase', _ctypes.c_void_p), ('AllocationProtect', _wintypes.DWORD), ('PartitionId', _wintypes.WORD), ('RegionSize', _ctypes.c_size_t), ('State', _wintypes.DWORD), ('Protect', _wintypes.DWORD), ('Type', _wintypes.DWORD)]
    if _kernel32 is not None:
        _kernel32.VirtualQueryEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.POINTER(_MEMORY_BASIC_INFORMATION), _ctypes.c_size_t]
        _kernel32.VirtualQueryEx.restype = _ctypes.c_size_t
    _STATE_NAMES = {_MEM_COMMIT: '_MEM_COMMIT', _MEM_RESERVE: '_MEM_RESERVE', _MEM_FREE: '_MEM_FREE'}
    _TYPE_NAMES = {_MEM_PRIVATE: '_MEM_PRIVATE', _MEM_MAPPED: '_MEM_MAPPED', _MEM_IMAGE: '_MEM_IMAGE'}
    _PROTECT_NAMES = {1: '_PAGE_NOACCESS', 2: '_PAGE_READONLY', 4: '_PAGE_READWRITE', 8: '_PAGE_WRITECOPY', 16: '_PAGE_EXECUTE', 32: '_PAGE_EXECUTE_READ', 64: '_PAGE_EXECUTE_READWRITE', 128: '_PAGE_EXECUTE_WRITECOPY'}
    _PROCESS_VM_OPERATION = 8
    _PROCESS_VM_WRITE = 32
    _MEM_DECOMMIT = 16384
    _MEM_RELEASE = 32768
    _PAGE_EXECUTE_READWRITE = 64
    if _kernel32 is not None:
        _kernel32.WriteProcessMemory.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_void_p, _ctypes.c_size_t, _ctypes.POINTER(_ctypes.c_size_t)]
        _kernel32.WriteProcessMemory.restype = _wintypes.BOOL
        _kernel32.VirtualAllocEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _wintypes.DWORD]
        _kernel32.VirtualAllocEx.restype = _ctypes.c_void_p
        _kernel32.VirtualFreeEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD]
        _kernel32.VirtualFreeEx.restype = _wintypes.BOOL
        _kernel32.VirtualProtectEx.argtypes = [_wintypes.HANDLE, _ctypes.c_void_p, _ctypes.c_size_t, _wintypes.DWORD, _ctypes.POINTER(_wintypes.DWORD)]
        _kernel32.VirtualProtectEx.restype = _wintypes.BOOL
    if not isinstance(Address, int) or Address < 0 or (not isinstance(Size, int)) or (Size < 0):
        raise ValueError('Address and Size must be non-negative integers')
    if Size == 0:
        return b''
    with open(Path, 'rb') as file:
        if not DmpFormat:
            header = file.read(12)
            if len(header) != 12 or header[:8] != b'WTMEM1\x00\x00':
                raise ValueError('Unknown dump format (expected WTMEM1)')
            chunks = _struct.unpack('<I', header[8:])[0]
            for _ in range(chunks):
                record = file.read(12)
                if len(record) != 12:
                    raise ValueError('Corrupt dump: incomplete region record')
                base, length = _struct.unpack('<QI', record)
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
        stream_count, directory_rva = _struct.unpack_from('<II', header, 8)
        if stream_count > 100000:
            raise ValueError('Invalid Minidump stream count')
        file.seek(directory_rva)
        streams = {}
        for _ in range(stream_count):
            entry = file.read(12)
            if len(entry) != 12:
                raise ValueError('Corrupt Minidump stream directory')
            kind, data_size, rva = _struct.unpack('<III', entry)
            if kind in (5, 9):
                streams[kind] = (data_size, rva)
        if 5 in streams:
            data_size, rva = streams[5]
            file.seek(rva)
            raw = file.read(4)
            if len(raw) == 4:
                count = _struct.unpack('<I', raw)[0]
                if 0 <= data_size - 4 and count <= (data_size - 4) // 16:
                    for _ in range(count):
                        desc = file.read(16)
                        if len(desc) != 16:
                            raise ValueError('Corrupt MemoryList stream')
                        base, length, data_rva = _struct.unpack('<QII', desc)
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
                count, data_rva = _struct.unpack('<QQ', raw)
                if data_size >= 16 and count <= (data_size - 16) // 16:
                    entries = []
                    for _ in range(count):
                        desc = file.read(16)
                        if len(desc) != 16:
                            raise ValueError('Corrupt Memory64List stream')
                        base, length = _struct.unpack('<QQ', desc)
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
