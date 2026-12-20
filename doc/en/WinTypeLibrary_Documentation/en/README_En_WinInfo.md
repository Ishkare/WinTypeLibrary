# WinInfo — Function Documentation

This module provides helpers for identifying the Windows version and the bitness of the current Python interpreter.

## Contents
- [WinVersion](#winversion)
- [IsWin7](#iswin7)
- [IsWin8](#iswin8)
- [IsWin8_1](#iswin8_1)
- [IsWin10](#iswin10)
- [IsWin11](#iswin11)
- [Bits](#bits)
- [Is64Bit](#is64bit)
- [Is32Bit](#is32bit)

## Platform notes

`WinVersion()` returns `"Unknown"` outside Windows. `Bits()` reports the bitness of the Python process, not necessarily the bitness of the operating system. On Windows, when Python is 32-bit, the function checks whether the current process is running under WOW64.

## WinVersion

Returns a friendly version label based on `sys.getwindowsversion()`.

```python
WinVersion() -> str
```

**Returns:** `"Win7"`, `"Win8"`, `"Win8.1"`, `"Win10"`, `"Win11"`, or `"Unknown"`. Windows 10 and Windows 11 are distinguished by build number 22000.

## IsWin7

Checks whether `WinVersion()` returns `"Win7"`.

```python
IsWin7() -> bool
```

**Returns:** `True` on the detected Windows 7 version; otherwise `False`.

## IsWin8

Checks whether `WinVersion()` returns `"Win8"`.

```python
IsWin8() -> bool
```

**Returns:** `True` on the detected Windows 8 version; otherwise `False`.

## IsWin8_1

Checks whether `WinVersion()` returns `"Win8.1"`.

```python
IsWin8_1() -> bool
```

**Returns:** `True` on the detected Windows 8.1 version; otherwise `False`.

## IsWin10

Checks whether `WinVersion()` returns `"Win10"`.

```python
IsWin10() -> bool
```

**Returns:** `True` on the detected Windows 10 version; otherwise `False`.

## IsWin11

Checks whether `WinVersion()` returns `"Win11"`.

```python
IsWin11() -> bool
```

**Returns:** `True` on the detected Windows 11 version; otherwise `False`.

## Bits

Returns the bitness of the current Python process.

```python
Bits() -> int
```

**Returns:** `32` or `64`. A 64-bit interpreter is identified from pointer size. For a 32-bit interpreter on Windows, the function checks WOW64 to distinguish a 32-bit OS from a 64-bit OS.

## Is64Bit

Checks whether `Bits()` returns `64`.

```python
Is64Bit() -> bool
```

**Returns:** `True` when the current Python process is 64-bit; otherwise `False`.

## Is32Bit

Checks whether `Bits()` returns `32`.

```python
Is32Bit() -> bool
```

**Returns:** `True` when the current Python process is 32-bit; otherwise `False`.

## Example

```python
from WinInfo import WinVersion, IsWin11, Bits, Is64Bit

print("Windows:", WinVersion())
print("Windows 11:", IsWin11())
print("Python bitness:", Bits())
print("64-bit Python:", Is64Bit())
```
