# Elevate — Function Documentation

This module contains helpers for checking the current process elevation state and starting a program through the Windows User Account Control (UAC) prompt.

## Contents
- [IsAdmin](#isadmin)
- [Elevator](#elevator)
- [_quote_arg](#_quote_arg)

## Platform notes

The module uses Windows APIs. `IsAdmin()` returns `False` outside Windows; `Elevator()` raises `OSError` outside Windows.

## IsAdmin

Checks whether the access token of the current process is elevated.

```python
IsAdmin() -> bool
```

**Returns:** `True` if Windows reports that the current process token is elevated; otherwise `False`. Failure to open or query the token also results in `False`.

## Elevator

Starts a program with the `runas` verb, which requests elevation through UAC.

```python
Elevator(FileName=None, *args) -> bool
```

### Arguments

- `FileName` — executable or script path to start. If omitted, the function uses the current executable for a frozen application or the absolute path of `sys.argv[0]` otherwise.
- `*args` — positional command-line arguments passed to the launched program. Each argument is quoted using Windows command-line escaping.

### Returns

`True` if `ShellExecuteW` reports that the launch succeeded.

### Raises

- `OSError` — when called outside Windows.
- `ElevationError` — the source attempts to raise this name if `ShellExecuteW` reports failure. The supplied `Elevate.py` does not define or import `ElevationError`; in that failure path Python may therefore raise `NameError` instead. This is a source-level issue, not a documented custom exception.

### Example

```python
from Elevate import IsAdmin, Elevator

if not IsAdmin():
    Elevator()  # Relaunch the current program and request UAC elevation.
```

The elevated process is a newly launched process. The current process is not elevated in place.

## _quote_arg

Internal helper used by `Elevator()` to quote one command-line argument using `subprocess.list2cmdline()`.

```python
_quote_arg(value: str) -> str
```

This helper is an implementation detail and is not intended as a public API.
