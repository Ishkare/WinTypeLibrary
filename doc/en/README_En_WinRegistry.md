# WinRegistry — Function Documentation

This module provides high-level helpers for reading, writing, enumerating, copying, and deleting Windows Registry keys and values.

## Contents
- [Registry roots](#registry-roots)
- [CreateKey](#createkey)
- [SetValue](#setvalue)
- [GetValue](#getvalue)
- [KeyExists](#keyexists)
- [ValueExists](#valueexists)
- [DeleteValue](#deletevalue)
- [DeleteSection](#deletesection)
- [ListSection](#listsection)
- [CopyValue](#copyvalue)
- [CopySection](#copysection)

## Platform notes

The module wraps the Windows Registry API. Registry operations require Windows and sufficient permissions for the requested key. Paths use a root name followed by an optional subkey, for example `HKCU\Software\Example`. Forward slashes are also normalized to backslashes.

## Registry roots

The module defines these root constants:

| Constant | Windows root |
|---|---|
| `HKCR` | `HKEY_CLASSES_ROOT` |
| `HKCU` | `HKEY_CURRENT_USER` |
| `HKLM` | `HKEY_LOCAL_MACHINE` |
| `HKU` | `HKEY_USERS` |
| `HKCC` | `HKEY_CURRENT_CONFIG` |

The long names (`HKEY_CLASSES_ROOT`, `HKEY_CURRENT_USER`, `HKEY_LOCAL_MACHINE`, `HKEY_USERS`, `HKEY_CURRENT_CONFIG`) are also accepted in paths.

## CreateKey

Creates a Registry key, including missing intermediate subkeys.

```python
CreateKey(Path) -> bool
```

### Arguments
- `Path` — full Registry path, including a supported root.

### Returns
`True` when a non-root key is created or opened by the Windows API. Returns `False` when `Path` names only a root hive.

### Raises
`ValueError` for an empty path or unknown root; `OSError` if Windows cannot create the key.

## SetValue

Creates or updates a value in an existing Registry key.

```python
SetValue(Path, Name, Value, Type=None) -> bool
```

### Arguments
- `Path` — Registry key path.
- `Name` — value name.
- `Value` — Python value to store.
- `Type` — Registry type name or numeric type. If omitted, the source infers `REG_DWORD` for integers, `REG_SZ` for strings, and `REG_BINARY` for bytes.

Supported types are `REG_NONE`, `REG_SZ`, `REG_EXPAND_SZ`, `REG_BINARY`, `REG_DWORD`, `REG_MULTI_SZ`, and `REG_QWORD`. The source also accepts short aliases such as `SZ`, `DWORD`, `BINARY`, `MULTI_SZ`, and `QWORD`.

Type-specific values:
- `REG_SZ` / `REG_EXPAND_SZ`: string.
- `REG_DWORD`: integer encoded as 4 bytes.
- `REG_QWORD`: integer encoded as 8 bytes.
- `REG_MULTI_SZ`: list or tuple of strings.
- `REG_BINARY` / `REG_NONE`: `bytes`.

**Returns:** `True` on success.

## GetValue

Reads a value and returns both its decoded value and Registry type name.

```python
GetValue(Path, Name) -> tuple
```

### Arguments
- `Path` — Registry key path.
- `Name` — value name.

### Returns

A pair `(value, type_name)`. DWORD and QWORD values are returned as integers; string types as strings; `REG_MULTI_SZ` as a list of strings; other types as raw bytes. The type name is normally a name such as `"REG_DWORD"` or `"REG_SZ"`.

### Raises
`FileNotFoundError` if the key or value is not found; `OSError` for other Registry API errors.

## KeyExists

Checks whether a Registry key exists.

```python
KeyExists(Path) -> bool
```

Returns `True` when the key can be opened; returns `False` when it does not exist.

## ValueExists

Checks whether a named value exists in a Registry key.

```python
ValueExists(Path, Name) -> bool
```

Returns `True` if `GetValue()` can read the value; returns `False` when the value is not found.

## DeleteValue

Deletes one value from a Registry key.

```python
DeleteValue(Path, Name) -> bool
```

Returns `True` when the value is deleted and `False` when it does not exist. Other Windows API errors raise `OSError`.

## DeleteSection

Recursively deletes a Registry key, including its subkeys and values.

```python
DeleteSection(Path) -> bool
```

Returns `True` when the key is deleted and `False` when it does not exist. Deleting a root hive is rejected with `ValueError`.

**Warning:** this operation is destructive and recursive. Check the full path before calling it.

## ListSection

Lists the immediate subkeys and values in a Registry key. It does not recursively enumerate descendants.

```python
ListSection(Path) -> list[tuple]
```

### Returns

The result contains two tuple shapes:
- `(subkey_name, "section")` for a child key.
- `(value_name, "key", type_name, value)` for a value.

Values are decoded using the same rules as `GetValue()`.

## CopyValue

Copies a value using full source and destination value paths.

```python
CopyValue(CopyPath, EndPath) -> bool
```

Both arguments must include a key path and a value name, for example `HKCU\Software\A\Setting`. The destination key must already exist, and the destination value must not exist.

Raises `FileNotFoundError` when the source/destination key or source value is missing; raises `FileExistsError` when the destination value already exists. Returns `True` on success.

## CopySection

Recursively copies a Registry key and its descendants.

```python
CopySection(CopyPath, EndPath) -> bool
```

The source key must exist and the destination key must not exist. If copying fails, the function attempts to delete the partially created destination tree before re-raising the error. Returns `True` on success.

## Example

```python
from WinRegistry import CreateKey, SetValue, GetValue, ListSection

CreateKey(r"HKCU\Software\WTLExample")
SetValue(r"HKCU\Software\WTLExample", "Enabled", 1, "DWORD")

value, value_type = GetValue(r"HKCU\Software\WTLExample", "Enabled")
print(value, value_type)  # 1 REG_DWORD

print(ListSection(r"HKCU\Software\WTLExample"))
```

`CopyValue` and `CopySection` are defined in the module, although they are not included in the module's current `__all__` list. They can be imported explicitly by name.
