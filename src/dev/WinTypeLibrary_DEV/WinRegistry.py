"""High-level Windows Registry helpers for WinType."""
import ctypes
from ctypes import wintypes

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True) if hasattr(ctypes, "WinDLL") else None

# Predefined registry roots
HKCR = 0x80000000
HKCU = 0x80000001
HKLM = 0x80000002
HKU = 0x80000003
HKCC = 0x80000005

KEY_QUERY_VALUE = 0x0001
KEY_SET_VALUE = 0x0002
KEY_CREATE_SUB_KEY = 0x0004
KEY_ENUMERATE_SUB_KEYS = 0x0008
KEY_READ = 0x20019
KEY_WRITE = 0x20006

REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7
REG_QWORD = 11

REG_TYPES = {
    "NONE": REG_NONE, "REG_NONE": REG_NONE,
    "SZ": REG_SZ, "REG_SZ": REG_SZ,
    "EXPAND_SZ": REG_EXPAND_SZ, "REG_EXPAND_SZ": REG_EXPAND_SZ,
    "BINARY": REG_BINARY, "REG_BINARY": REG_BINARY,
    "DWORD": REG_DWORD, "REG_DWORD": REG_DWORD,
    "MULTI_SZ": REG_MULTI_SZ, "REG_MULTI_SZ": REG_MULTI_SZ,
    "QWORD": REG_QWORD, "REG_QWORD": REG_QWORD,
}
REG_TYPE_NAMES = {
    value: name for name, value in REG_TYPES.items() if name.startswith("REG_")
}
HKEY = wintypes.HANDLE

if advapi32 is not None:
    advapi32.RegCreateKeyExW.argtypes = [HKEY, wintypes.LPCWSTR, wintypes.DWORD,
        wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        ctypes.POINTER(HKEY), ctypes.POINTER(wintypes.DWORD)]
    advapi32.RegCreateKeyExW.restype = wintypes.LONG
    advapi32.RegOpenKeyExW.argtypes = [HKEY, wintypes.LPCWSTR, wintypes.DWORD,
        wintypes.DWORD, ctypes.POINTER(HKEY)]
    advapi32.RegOpenKeyExW.restype = wintypes.LONG
    advapi32.RegCloseKey.argtypes = [HKEY]
    advapi32.RegCloseKey.restype = wintypes.LONG
    advapi32.RegSetValueExW.argtypes = [HKEY, wintypes.LPCWSTR, wintypes.DWORD,
        wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
    advapi32.RegSetValueExW.restype = wintypes.LONG
    advapi32.RegQueryValueExW.argtypes = [HKEY, wintypes.LPCWSTR, ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    advapi32.RegQueryValueExW.restype = wintypes.LONG
    advapi32.RegDeleteValueW.argtypes = [HKEY, wintypes.LPCWSTR]
    advapi32.RegDeleteValueW.restype = wintypes.LONG
    advapi32.RegDeleteKeyW.argtypes = [HKEY, wintypes.LPCWSTR]
    advapi32.RegDeleteKeyW.restype = wintypes.LONG
    advapi32.RegDeleteTreeW.argtypes = [HKEY, wintypes.LPCWSTR]
    advapi32.RegDeleteTreeW.restype = wintypes.LONG
    advapi32.RegEnumKeyExW.argtypes = [HKEY, wintypes.DWORD, wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    advapi32.RegEnumKeyExW.restype = wintypes.LONG
    advapi32.RegEnumValueW.argtypes = [HKEY, wintypes.DWORD, wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    advapi32.RegEnumValueW.restype = wintypes.LONG
ERROR_NO_MORE_ITEMS = 259
ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
ERROR_MORE_DATA = 234


def _split_path(Path):
    if not isinstance(Path, str) or not Path.strip():
        raise ValueError("Path must be a non-empty string")
    path = Path.replace("/", "\\").strip("\\")
    root_name, separator, subkey = path.partition("\\")
    roots = {
        "HKCR": HKCR, "HKEY_CLASSES_ROOT": HKCR,
        "HKCU": HKCU, "HKEY_CURRENT_USER": HKCU,
        "HKLM": HKLM, "HKEY_LOCAL_MACHINE": HKLM,
        "HKU": HKU, "HKEY_USERS": HKU,
        "HKCC": HKCC, "HKEY_CURRENT_CONFIG": HKCC,
    }
    root = roots.get(root_name.upper())
    if root is None:
        raise ValueError(f"Unknown registry root: {root_name}")
    return root, subkey if separator else ""


def _open_key(Path, Access):
    if advapi32 is None:
        raise OSError("WinRegistry is available only on Windows")
    root, subkey = _split_path(Path)
    if not subkey:
        return HKEY(root), False
    key = HKEY()
    status = advapi32.RegOpenKeyExW(HKEY(root), subkey, 0, Access, ctypes.byref(key))
    if status == ERROR_FILE_NOT_FOUND or status == ERROR_PATH_NOT_FOUND:
        raise FileNotFoundError(f"Registry key not found: {Path}")
    if status:
        raise OSError(status, f"Cannot open registry key: {Path}")
    return key, True


def CreateKey(Path):
    """Create a registry key and missing intermediate keys."""
    root, subkey = _split_path(Path)
    if not subkey:
        return False
    key, disposition = HKEY(), wintypes.DWORD()
    status = advapi32.RegCreateKeyExW(HKEY(root), subkey, 0, None, 0,
        KEY_WRITE, None, ctypes.byref(key), ctypes.byref(disposition))
    if status:
        raise OSError(status, f"Cannot create registry key: {Path}")
    advapi32.RegCloseKey(key)
    return True


def SetValue(Path, Name, Value, Type=None):
    """Create/update a value. Type may be 'SZ', 'DWORD', 'BINARY', etc."""
    if not isinstance(Name, str):
        raise TypeError("Name must be a string")
    if Type is None:
        if isinstance(Value, bool):
            Type = REG_DWORD
        elif isinstance(Value, int):
            Type = REG_DWORD if 0 <= Value <= 0xFFFFFFFF else REG_QWORD
        elif isinstance(Value, str):
            Type = REG_SZ
        elif isinstance(Value, bytes):
            Type = REG_BINARY
        elif isinstance(Value, (list, tuple)) and all(isinstance(x, str) for x in Value):
            Type = REG_MULTI_SZ
        else:
            raise TypeError("Cannot infer registry type from Value")
    if isinstance(Type, str):
        Type = REG_TYPES.get(Type.upper())
        if Type is None:
            raise ValueError("Unsupported registry type")
    if Type not in REG_TYPE_NAMES:
        raise ValueError("Unsupported registry type")

    if Type == REG_DWORD:
        if not isinstance(Value, int) or isinstance(Value, bool):
            raise TypeError("REG_DWORD requires an integer")
        if not 0 <= Value <= 0xFFFFFFFF:
            raise ValueError("REG_DWORD must be an unsigned 32-bit integer")
        data = ctypes.c_uint32(Value)
        pointer, size = ctypes.cast(ctypes.byref(data), ctypes.c_void_p), ctypes.sizeof(data)
    elif Type == REG_QWORD:
        if not isinstance(Value, int) or isinstance(Value, bool):
            raise TypeError("REG_QWORD requires an integer")
        if not 0 <= Value <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError("REG_QWORD must be an unsigned 64-bit integer")
        data = ctypes.c_uint64(Value)
        pointer, size = ctypes.cast(ctypes.byref(data), ctypes.c_void_p), ctypes.sizeof(data)
    elif Type in (REG_SZ, REG_EXPAND_SZ):
        if not isinstance(Value, str):
            raise TypeError("REG_SZ/REG_EXPAND_SZ requires str")
        data = ctypes.create_unicode_buffer(Value)
        pointer, size = ctypes.cast(data, ctypes.c_void_p), len(Value.encode("utf-16-le")) + 2
    elif Type == REG_MULTI_SZ:
        if not isinstance(Value, (list, tuple)) or not all(isinstance(x, str) for x in Value):
            raise TypeError("REG_MULTI_SZ requires a list/tuple of strings")
        text = "\0".join(Value) + "\0\0"
        data = ctypes.create_unicode_buffer(text)
        pointer, size = ctypes.cast(data, ctypes.c_void_p), len(text.encode("utf-16-le"))
    elif Type in (REG_BINARY, REG_NONE):
        if not isinstance(Value, bytes):
            raise TypeError("REG_BINARY/REG_NONE requires bytes")
        data = ctypes.create_string_buffer(Value, max(1, len(Value)))
        pointer, size = ctypes.cast(data, ctypes.c_void_p), len(Value)
    else:
        raise ValueError("Unsupported registry type")

    key, close = _open_key(Path, KEY_SET_VALUE)
    try:
        status = advapi32.RegSetValueExW(key, Name, 0, Type, pointer, size)
        if status:
            raise OSError(status, f"Cannot set registry value: {Name}")
    finally:
        if close:
            advapi32.RegCloseKey(key)
    return True


def GetValue(Path, Name):
    """Return (value, type-name), e.g. (123, 'REG_DWORD')."""
    key, close = _open_key(Path, KEY_QUERY_VALUE)
    try:
        kind, size = wintypes.DWORD(), wintypes.DWORD()
        status = advapi32.RegQueryValueExW(key, Name, None, ctypes.byref(kind), None, ctypes.byref(size))
        if status == ERROR_FILE_NOT_FOUND:
            raise FileNotFoundError(f"Registry value not found: {Path}\\{Name}")
        if status:
            raise OSError(status, f"Cannot query registry value: {Name}")
        buffer = ctypes.create_string_buffer(max(1, size.value))
        status = advapi32.RegQueryValueExW(key, Name, None, ctypes.byref(kind), buffer, ctypes.byref(size))
        if status:
            raise OSError(status, f"Cannot read registry value: {Name}")
        raw, registry_type = buffer.raw[:size.value], kind.value
        if registry_type == REG_DWORD:
            value = int.from_bytes(raw[:4], "little")
        elif registry_type == REG_QWORD:
            value = int.from_bytes(raw[:8], "little")
        elif registry_type in (REG_SZ, REG_EXPAND_SZ):
            value = raw.decode("utf-16-le").rstrip("\0")
        elif registry_type == REG_MULTI_SZ:
            text = raw.decode("utf-16-le").rstrip("\0")
            value = text.split("\0") if text else []
        else:
            value = raw
        return value, REG_TYPE_NAMES.get(registry_type, registry_type)
    finally:
        if close:
            advapi32.RegCloseKey(key)


def KeyExists(Path):
    """Return whether a registry key exists."""
    try:
        key, close = _open_key(Path, KEY_READ)
        if close:
            advapi32.RegCloseKey(key)
        return True
    except FileNotFoundError:
        return False


def ValueExists(Path, Name):
    """Return whether a value exists in a registry key."""
    try:
        GetValue(Path, Name)
        return True
    except FileNotFoundError:
        return False


def DeleteValue(Path, Name):
    """Delete a value (parameter) from a registry key."""
    key, close = _open_key(Path, KEY_SET_VALUE)
    try:
        status = advapi32.RegDeleteValueW(key, Name)
        if status == ERROR_FILE_NOT_FOUND:
            return False
        if status:
            raise OSError(status, f"Cannot delete registry value: {Name}")
        return True
    finally:
        if close:
            advapi32.RegCloseKey(key)


def DeleteSection(Path):
    """Recursively delete a registry key, including all its subkeys and values."""
    root, subkey = _split_path(Path)
    if not subkey:
        raise ValueError("Cannot delete a registry root")
    status = advapi32.RegDeleteTreeW(HKEY(root), subkey)
    if status in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND):
        return False
    if status:
        raise OSError(status, f"Cannot recursively delete registry section: {Path}")
    return True


def ListSection(Path):
    """List immediate contents as ('name', 'section') or ('name', 'key', type, value)."""
    key, close = _open_key(Path, KEY_READ | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE)
    result = []
    try:
        index = 0
        while True:
            name_buffer = ctypes.create_unicode_buffer(32768)
            name_len = wintypes.DWORD(len(name_buffer))
            status = advapi32.RegEnumKeyExW(key, index, name_buffer, ctypes.byref(name_len), None, None, None, None)
            if status == ERROR_NO_MORE_ITEMS:
                break
            if status:
                raise OSError(status, f"Cannot enumerate subkeys: {Path}")
            result.append((name_buffer.value, "section"))
            index += 1

        index = 0
        while True:
            name_buffer = ctypes.create_unicode_buffer(16384)
            name_len = wintypes.DWORD(len(name_buffer))
            value_type, size = wintypes.DWORD(), wintypes.DWORD()
            status = advapi32.RegEnumValueW(key, index, name_buffer, ctypes.byref(name_len), None,
                ctypes.byref(value_type), None, ctypes.byref(size))
            if status == ERROR_NO_MORE_ITEMS:
                break
            if status == ERROR_MORE_DATA:
                # Retry this item with a sufficiently large data buffer.
                data = ctypes.create_string_buffer(max(size.value, 65536))
                name_len = wintypes.DWORD(len(name_buffer))
                status = advapi32.RegEnumValueW(key, index, name_buffer, ctypes.byref(name_len), None,
                    ctypes.byref(value_type), data, ctypes.byref(size))
                if status:
                    raise OSError(status, f"Cannot enumerate registry value in: {Path}")
                raw = data.raw[:size.value]
            elif status:
                raise OSError(status, f"Cannot enumerate registry value in: {Path}")
            else:
                data = ctypes.create_string_buffer(max(1, size.value))
                name_len = wintypes.DWORD(len(name_buffer))
                status = advapi32.RegEnumValueW(key, index, name_buffer, ctypes.byref(name_len), None,
                    ctypes.byref(value_type), data, ctypes.byref(size))
                if status == ERROR_MORE_DATA:
                    data = ctypes.create_string_buffer(max(size.value, 65536))
                    name_len = wintypes.DWORD(len(name_buffer))
                    status = advapi32.RegEnumValueW(key, index, name_buffer, ctypes.byref(name_len), None,
                        ctypes.byref(value_type), data, ctypes.byref(size))
                if status:
                    raise OSError(status, f"Cannot read registry value in: {Path}")
                raw = data.raw[:size.value]

            kind = value_type.value
            if kind == REG_DWORD:
                value = int.from_bytes(raw[:4], "little")
            elif kind == REG_QWORD:
                value = int.from_bytes(raw[:8], "little")
            elif kind in (REG_SZ, REG_EXPAND_SZ):
                value = raw.decode("utf-16-le").rstrip("\0")
            elif kind == REG_MULTI_SZ:
                text = raw.decode("utf-16-le").rstrip("\0")
                value = text.split("\0") if text else []
            else:
                value = raw
            result.append((name_buffer.value, "key", REG_TYPE_NAMES.get(kind, kind), value))
            index += 1
        return result
    finally:
        if close:
            advapi32.RegCloseKey(key)


__all__ = [
    "CreateKey", "SetValue", "GetValue", "KeyExists", "ValueExists",
    "DeleteValue", "DeleteSection", "ListSection",
    "HKCR", "HKCU", "HKLM", "HKU", "HKCC",
]


def _split_value_path(ValuePath):
    """Split a full registry value path into its key path and value name."""
    if not isinstance(ValuePath, str) or not ValuePath.strip():
        raise ValueError("Value path must be a non-empty string")
    normalized = ValuePath.rstrip("\\/")
    separator = max(normalized.rfind("\\"), normalized.rfind("/"))
    if separator < 0 or separator == len(normalized) - 1:
        raise ValueError("Value path must include a key path and value name")
    return normalized[:separator], normalized[separator + 1:]


def CopyValue(CopyPath, EndPath):
    """Copy a registry value using full paths: source-key\\name, destination-key\\name.

    Raises FileExistsError if the destination value already exists.
    The destination registry key must already exist.
    """
    source_key, source_name = _split_value_path(CopyPath)
    dest_key, dest_name = _split_value_path(EndPath)
    if not KeyExists(source_key):
        raise FileNotFoundError(f"Source registry key not found: {source_key}")
    if not KeyExists(dest_key):
        raise FileNotFoundError(f"Destination registry key not found: {dest_key}")
    if not ValueExists(source_key, source_name):
        raise FileNotFoundError(f"Source registry value not found: {CopyPath}")
    if ValueExists(dest_key, dest_name):
        raise FileExistsError(f"Destination registry value already exists: {EndPath}")
    value, value_type = GetValue(source_key, source_name)
    SetValue(dest_key, dest_name, value, value_type)
    return True


def CopySection(CopyPath, EndPath):
    """Recursively copy a registry section. Destination section must not exist."""
    if not KeyExists(CopyPath):
        raise FileNotFoundError(f"Source registry section not found: {CopyPath}")
    if KeyExists(EndPath):
        raise FileExistsError(f"Destination registry section already exists: {EndPath}")

    CreateKey(EndPath)
    try:
        for item in ListSection(CopyPath):
            if item[1] == "section":
                source_child = CopyPath.rstrip("\\/") + "\\" + item[0]
                dest_child = EndPath.rstrip("\\/") + "\\" + item[0]
                CopySection(source_child, dest_child)
            else:
                name, _, value_type, value = item
                SetValue(EndPath, name, value, value_type)
    except Exception:
        # Avoid leaving a partially copied destination tree on failure.
        try:
            DeleteSection(EndPath)
        except Exception:
            pass
        raise
    return True


__all__ = [
    "CreateKey", "SetValue", "GetValue", "KeyExists", "ValueExists",
    "DeleteValue", "DeleteSection", "ListSection", "CopySection", "CopyValue",
    "HKCR", "HKCU", "HKLM", "HKU", "HKCC",
]
