# WinProcess — Function Documentation

This module inspects Windows processes and reads or changes privileges in a process access token.

## Contents
- [GetByPid](#getbypid)
- [GetPidForName](#getpidforname)
- [Convenience getters](#convenience-getters)
- [List](#list)
- [EnablePrivilege](#enableprivilege)
- [DisablePrivilege](#disableprivilege)
- [GetPrivileges](#getprivileges)

## GetByPid

Collects information about a process identified by its process ID.

```python
GetByPid(Pid: int) -> dict
```

### Arguments
- `Pid` — Windows process identifier. The source rejects non-integers and negative values.

### Returns

A dictionary with the following keys (some values can be `None` when the corresponding Windows query fails):

| Key | Meaning |
|---|---|
| `PID` | Process ID |
| `name` | Executable name |
| `path` | Full executable path |
| `parent_pid` | Parent process ID |
| `is_running` | Whether the process exit code is `STILL_ACTIVE` |
| `architecture` | Detected architecture label (`x86`, `x64`, or `None`) |
| `user` | Reserved field; currently `None` in the supplied source |
| `session_id` | Windows session ID |
| `integrity_level` | Reserved field; currently `None` in the supplied source |
| `is_elevated` | Whether the process token reports elevation |
| `memory` | Memory counters: `working_set`, `peak_working_set`, `pagefile_usage`, `peak_pagefile_usage`, `page_faults` |
| `cpu` | CPU times in seconds: `user_time`, `kernel_time`, `total_time` |
| `threads` | List of dictionaries containing `tid`, `pid`, and `priority` |
| `modules` | List of dictionaries containing module `name`, `path`, `base`, and `size` |
| `windows` | List of dictionaries containing `hwnd`, `title`, and `visible` |
| `priority` | Windows process priority-class value, or `None` |
| `affinity` | Dictionary with `process` and `system` processor masks, or `None` |
| `handle` | Open process handle returned by `OpenProcess` |

### Raises

- `TypeError` — `Pid` is not an integer.
- `ValueError` — `Pid` is negative.
- `ProcessLookupError` — process cannot be opened or is not found.

**Important:** the returned `handle` is a Windows handle. The supplied implementation does not expose a matching close helper in this module. Callers working directly with the handle should manage its lifetime appropriately.

## GetPidForName

Finds process IDs whose executable name matches the supplied name (case-insensitive).

```python
GetPidForName(Name: str) -> list[int]
```

### Arguments
- `Name` — executable file name, for example `"notepad.exe"`.

### Returns

A list of matching process IDs. An empty list is returned when there are no matches.

### Raises

- `TypeError` — `Name` is not a string.
- `OSError` — the process snapshot cannot be created.

## Convenience getters

The source contains these convenience functions:

```python
GetName(Pid)
GetPath(Pid)
GetParentPID(Pid)
GetArchitecture(Pid)
GetPriority(Pid)
GetAffinity(Pid)
GetMemory(Pid)
GetThreads(Pid)
GetModules(Pid)
GetWindows(Pid)
```

Each is intended to return the corresponding field from `GetByPid(Pid)`. **Source issue:** in the supplied `WinProcess.py`, these functions call `Get(Pid)`, but no function named `Get` is defined or imported in that file. As supplied, calling them raises `NameError`. Use `GetByPid(Pid)` and read the desired dictionary key, or correct the calls in the source before relying on these helpers.

## List

Returns a compact list of running process entries.

```python
List() -> list[dict]
```

**Returns:** a list of dictionaries with `pid` and `name` keys. Returns an empty list if the process snapshot contains no entries. Raises `OSError` if the snapshot cannot be created.

## EnablePrivilege

Attempts to enable one or more named privileges in the access token of the target process.

```python
EnablePrivilege(PID: int, *Privileges: str) -> dict
```

### Arguments
- `PID` — target process ID.
- `*Privileges` — one or more Windows privilege names, such as `"SeDebugPrivilege"`.

### Returns

A result dictionary with `Enabled` and `NotEnabled` lists. Successful privilege names are placed in `Enabled`; failures are represented as `(name, error_message)` pairs in `NotEnabled`.

## DisablePrivilege

Attempts to disable one or more named privileges in the target process token.

```python
DisablePrivilege(PID: int, *Privileges: str) -> dict
```

### Arguments
- `PID` — target process ID.
- `*Privileges` — one or more Windows privilege names.

### Returns

A result dictionary with `Disabled` and `NotDisabled` lists. Failed entries are represented as `(name, error_message)` pairs.

## GetPrivileges

Lists privileges present in the target process token.

```python
GetPrivileges(PID) -> list[tuple]
```

**Returns:** a list of tuples. Each tuple contains the privilege name, `"Enabled"` or `"Disabled"`, and any additional recognized attribute flags (or an unknown numeric flag value).

### Notes

- Enabling a privilege does not grant a privilege that is absent from the token. The source reports `ERROR_NOT_ALL_ASSIGNED` as a failure.
- These operations require sufficient access to the target process and its token.
- Privilege names are Windows token privilege names, not arbitrary labels.
