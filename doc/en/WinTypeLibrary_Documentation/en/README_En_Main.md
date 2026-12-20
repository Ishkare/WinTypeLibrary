# WinTypeLibrary (WTL) — Documentation

## Contents
- [About the project](#about-the-project)
  - [Main features](#main-features)
  - [Project status](#project-status)
  - [Requirements](#requirements)
  - [Installation and usage](#installation-and-usage)
  - [License](#license)
- [Repository structure](#repository-structure)
- [Module documentation](#module-documentation)

## About the project

**WinTypeLibrary (WTL)** is a Python library that exposes selected Windows system features through a set of reusable functions and classes built on the Windows API and `ctypes`.

The library is Windows-specific. Its modules cover system and interpreter information, process inspection, process memory operations, Registry access, Windows hooks, and UAC elevation.

### Main features

- **System information** — identify supported Windows versions and the Python interpreter bitness.
- **Process inspection** — retrieve process identity, architecture, memory counters, CPU times, threads, modules, windows, priority, affinity, and token privileges.
- **Memory operations** — inspect process memory maps, read and write values, scan memory, and create/read supported dumps.
- **Windows Registry** — create keys, read/write values, enumerate contents, copy keys and values, and delete entries.
- **Windows hooks** — receive hook events through a background thread and a thread-safe event queue.
- **Privilege elevation** — check whether the current process is elevated and request UAC elevation for another process instance.

### Project status

The supplied source archive contains the modules documented below. The source code should be treated as the authority for exact behavior. Some Windows API operations depend on process permissions, architecture compatibility, and the target Windows version.

### Requirements

- Windows. Most exported operations call Win32 APIs and are not available on other operating systems.
- Python 3.
- Sufficient access rights for the target process, Registry key, or requested system operation.
- For process-memory work, use a Python interpreter whose bitness is compatible with the target process when required by the Windows API.

### Installation and usage

The source archive contains standalone module files. Place the required `.py` modules in your project or package them together, then import the functions/classes you need.

```python
from WinInfo import WinVersion, Bits
from WinProcess import GetByPid, GetPidForName
from WinMemory import ReadMemory

print(WinVersion(), Bits())
```

The examples are illustrative: run Windows-specific operations on Windows and handle `OSError`, `ValueError`, `TypeError`, and permission-related exceptions as appropriate.

### License

The English project README in the supplied archive identifies the project as MIT-licensed. Include the repository's `LICENSE` file when redistributing the project.

## Repository structure

The supplied archives contain these source modules:

```text
WinTypeLibrary/
├── Elevate.py
├── WinHooks.py
├── WinInfo.py
├── WinMemory.py
├── WinProcess.py
└── WinRegistry.py
```

## Module documentation

| Module | Purpose | Documentation |
|---|---|---|
| `WinInfo.py` | Windows version and Python bitness helpers | [WinInfo](README_En_WinInfo.md) |
| `WinProcess.py` | Process information and token privileges | [WinProcess](README_En_WinProcess.md) |
| `WinMemory.py` | Process memory inspection, reading, writing, scanning, and dumps | [WinMemory](README_En_WinMemory.md) |
| `WinRegistry.py` | Windows Registry operations | [WinRegistry](README_En_WinRegistry.md) |
| `WinHooks.py` | Windows hook classes and event queue | [WinHooks](README_En_Hooks.md) |
| `Elevate.py` | UAC elevation helpers | [Elevate](README_En_Elevate.md) |

## Important notes

- The library is not a cross-platform abstraction. Importing behavior may vary by module, but actual Windows API operations require Windows.
- Reading or writing another process's memory can fail because of access restrictions, protected processes, architecture mismatch, or changing memory mappings.
- Registry modifications and process-memory writes can affect system stability. Verify paths, addresses, sizes, and permissions before calling these functions.
- Hook types have different Windows requirements. In particular, low-level keyboard and mouse hooks are the most practical global input hooks; several other hook types require a native DLL, and journal hooks are unsupported on Windows 11 and later.
