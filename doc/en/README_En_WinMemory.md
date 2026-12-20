# WinMemory — Function Documentation

Reference for the functions in `WinMemory.py`, based on the current source file.

## Contents
- Servise functions _(do not import them in your code)_
  - [_winerror](#_winerror)
  - [_read_memory](#_read_memory)
  - [_main_module_base](#_main_module_base)
  - [_list_modules](#_list_modules)
  - [_read_module_sections](#_read_module_sections)
  - [_require_windows](#_require_windows)
  - [_dump_regions](#_dump_regions)
- Get
  - [GetSection](#getsection)
  - [GetSections](#getsections)
  - [GetModules](#getmodules)
  - [GetModuleInfo](#getmoduleinfo)
  - [GetMemoryMap](#getmemorymap)
  - [GetMemoryInfo](#getmemoryinfo)
  - [GetProcessArchitecture](#getprocessarchitecture)
- Read
  - [ReadMemory](#readmemory)
  - [ReadInt](#readint)
  - [ReadFloat](#readfloat)
  - [ReadDouble](#readdouble)
  - [ReadString](#readstring)
  - [ReadPointer](#readpointer)
- Memory operations
  - [CompareMemory](#comparememory)
  - [IsAddressValid](#isaddressvalid)
  - [ScanMemory](#scanmemory)
  - [FindValue](#findvalue)
- Dump
  - [DumpProcess](#dumpprocess)
  - [DumpSection](#dumpsection)
  - [DumpModule](#dumpmodule)
  - [GetDumpInfo](#getdumpinfo)
  - [DumpRegion](#dumpregion)
  - [ReadDump](#readdump)
- Write in memory
  - [WriteMemory](#writememory)
  - [WriteInt](#writeint)
  - [WriteFloat](#writefloat)
  - [WriteString](#writestring)
- Check memory
  - [ProtectMemory](#protectmemory)
  - [AllocMemory](#allocmemory)
  - [FreeMemory](#freememory)
  - [GetPointerSize](#getpointersize)
  - [GetPageSize](#getpagesize)
  - [CanReadMemory](#canreadmemory)
  - [ReadMemorySafe](#readmemorysafe)
  - [GetMemoryStats](#getmemorystats)
  - [ScanModule](#scanmodule)
  

## _winerror

**Description:** Construct an OSError using the most recent Windows API error code.

```python
def _winerror(message):
    return OSError(message)
```

### Arguments

- `message` — Description of the failed operation.


### Returns

`OSError` — an exception object describing the failed Windows API operation, including its error code when available. The function returns this object for the caller to raise.

## _read_memory

**Description:** Read an exact byte range using an existing process handle.

```python
def _read_memory(process, address, size):
    return buffer.raw[:read.value]
```

### Arguments

- `process` — Existing Windows process handle.
- `address` — Starting virtual-memory address.
- `size` — Number of bytes to process.


### Returns

`bytes` — exactly the requested memory range. Returns `b""` when the requested size is zero; raises an error if the full range cannot be read.

## _main_module_base

**Description:** Get the main executable module's base address and image size.

```python
def _main_module_base(pid):
    return (ctypes.cast(entry.modBaseAddr, ctypes.c_void_p).value, entry.modBaseSize)
```

### Arguments

- `pid` — Target Windows process ID.


### Returns

`tuple[int, int]` — the main executable module’s base address and image size, in bytes.

## GetSection

**Description:** Read a PE section from the main executable module.

```python
def GetSection(PID, SectionName, ConvertToHex=False):
    return ''
```

### Arguments

- `PID` — Target Windows process ID.
- `SectionName` — PE section name, such as '.text' or '.data'.
- `ConvertToHex` — If True, return hexadecimal text instead of bytes. (default: `False`)


### Returns

bytes | str: section contents as bytes, or a hexadecimal string when ConvertToHex=True. str: an empty string ("") if the section is not found. Raises: ValueError: if PID or the section name is invalid. OSError: if a Windows API call or memory read fails. Note: this function reads a section from the main executable, not same-named sections in DLLs. A 64-bit Python interpreter is recommended when reading a 64-bit process.

### Raises

ValueError: if PID or the section name is invalid. OSError: if a Windows API call or memory read fails. Note: this function reads a section from the main executable, not same-named sections in DLLs. A 64-bit Python interpreter is recommended when reading a 64-bit process.

## _list_modules

**Description:** Internal helper that enumerates loaded modules.

```python
def _list_modules(PID):
    return modules
```

### Arguments

- `PID` — Target Windows process ID.


### Returns

`list[dict]` — loaded modules, each with its name, file path, base address, and size.

## _read_module_sections

**Description:** Internal helper that parses a loaded module's PE section table.

```python
def _read_module_sections(process, module):
    return result
```

### Arguments

- `process` — Existing Windows process handle.
- `module` — Module metadata dictionary.


### Returns

`list[dict]` — PE section metadata for the supplied module, including section name, addresses, sizes, and characteristics.

## GetSections

**Description:** Read PE section metadata from one or all loaded modules.

```python
def GetSections(PID, ModuleName=None):
    return sections
```

### Arguments

- `PID` — Target Windows process ID.
- `ModuleName` — Module name or full path; None selects all modules where supported. (default: `None`)


### Returns

list[dict]: sections with fields Name, Address, VirtualAddress, VirtualSize, RawSize, Characteristics, ModuleName, ModulePath and ModuleBase. An empty list is returned if the specified module is not found. Raises: ValueError: if PID or ModuleName is invalid. OSError: if a Windows API call or PE-header read fails.

### Raises

ValueError: if PID or ModuleName is invalid. OSError: if a Windows API call or PE-header read fails.

## _require_windows

**Description:** Raise OSError if the Windows API is unavailable.

```python
def _require_windows():
    return _list_modules(PID)
```

### Arguments

- No arguments.


### Returns

`None` — returns normally when the Windows API is available; otherwise raises `OSError`.

## GetModules

**Description:** List loaded EXE and DLL modules in a process.

```python
def GetModules(PID):
    return ...
```

### Arguments

- `PID` — Target Windows process ID.


### Returns

`list[dict]` — loaded EXE/DLL modules with their names, paths, base addresses, and sizes.

## GetModuleInfo

**Description:** Find module metadata by name or full path.

```python
def GetModuleInfo(PID, ModuleName):
    return {}
```

### Arguments

- `PID` — Target Windows process ID.
- `ModuleName` — Module name or full path; None selects all modules where supported.


### Returns

`dict` — metadata for the matching module, or an empty dictionary (`{}`) if no module matches the requested name or path.

## GetMemoryMap

**Description:** Enumerate virtual-memory regions in a process.

```python
def GetMemoryMap(PID):
    return regions
```

### Arguments

- `PID` — Target Windows process ID.


### Returns

`list[dict]` — virtual-memory regions for the target process, including base address, region size, state, protection, and region type.

## GetMemoryInfo

**Description:** Get the memory-region information for an address.

```python
def GetMemoryInfo(PID, Address):
    return {}
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.


### Returns

`dict` — information about the region containing the requested address, or an empty dictionary (`{}`) when no region information is available.

## GetProcessArchitecture

**Description:** Detect the target process architecture.

```python
def GetProcessArchitecture(PID):
    return 'x64' if ctypes.sizeof(ctypes.c_void_p) == 8 else 'x86'
```

### Arguments

- `PID` — Target Windows process ID.


### Returns

`str` — the detected target architecture label: `"x86"`, `"x64"`, or `"ARM64"` when detectable.

## ReadMemory

**Description:** Read an exact range of bytes from process memory.

```python
def ReadMemory(PID, Address, Size):
    return _read_memory(process, Address, Size)
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Size` — Number of bytes to read, write, or inspect.


### Returns

`bytes` — the requested bytes read from the target process at `Address`.

## ReadInt

**Description:** Read a little-endian integer from process memory.

```python
def ReadInt(PID, Address, Size=4, Signed=False):
    return int.from_bytes(ReadMemory(PID, Address, Size), 'little', signed=Signed)
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Size` — Number of bytes to read, write, or inspect. (default: `4`)
- `Signed` — Interpret or encode the integer as signed when True. (default: `False`)


### Returns

`int` — the bytes at the address interpreted as a little-endian integer, signed only when `Signed=True`.

## ReadFloat

**Description:** Read a 32-bit floating-point value from process memory.

```python
def ReadFloat(PID, Address):
    return struct.unpack('<f', ReadMemory(PID, Address, 4))[0]
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.


### Returns

`float` — a 32-bit IEEE-754 floating-point value read from process memory.

## ReadDouble

**Description:** Read a 64-bit floating-point value from process memory.

```python
def ReadDouble(PID, Address):
    return struct.unpack('<d', ReadMemory(PID, Address, 8))[0]
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.


### Returns

`float` — a 64-bit IEEE-754 floating-point value read from process memory.

## ReadString

**Description:** Read and decode a null-terminated string from process memory.

```python
def ReadString(PID, Address, Size, Encoding='utf-8'):
    return ReadMemory(PID, Address, Size).split(b'\x00', 1)[0].decode(Encoding, errors='replace')
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Size` — Number of bytes to read, write, or inspect.
- `Encoding` — Text encoding; defaults to UTF-8. (default: `'utf-8'`)


### Returns

`str` — decoded text from process memory, stopping at the first null byte and replacing invalid encoded sequences.

## ReadPointer

**Description:** Read a pointer value from process memory.

```python
def ReadPointer(PID, Address):
    return int.from_bytes(ReadMemory(PID, Address, size), 'little')
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.


### Returns

`int` — a pointer value read from process memory and interpreted as a little-endian integer.

## CompareMemory

**Description:** Compare process-memory bytes with supplied data.

```python
def CompareMemory(PID, Address, Data):
    return ReadMemory(PID, Address, len(Data)) == bytes(Data)
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Data` — Bytes-like data to compare or write.


### Returns

`bool` — `True` if the bytes at the specified address exactly match `Data`; otherwise `False`.

## IsAddressValid

**Description:** Check whether an address is committed and not marked NOACCESS or GUARD.

```python
def IsAddressValid(PID, Address):
    return bool(info and info['State'] == MEM_COMMIT and (not info['Protect'] & (PAGE_NOACCESS | PAGE_GUARD)))
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.


### Returns

`bool` — `True` if the address belongs to committed memory and is not marked `PAGE_NOACCESS` or `PAGE_GUARD`; otherwise `False`.

## ScanMemory

**Description:** Find exact occurrences of a byte pattern in readable memory regions.

```python
def ScanMemory(PID, Pattern):
    return matches
```

### Arguments

- `PID` — Target Windows process ID.
- `Pattern` — Byte pattern to search for.


### Returns

`list[int]` — addresses where the exact byte pattern was found in readable memory regions.

## FindValue

**Description:** Search memory for a value encoded according to the selected type.

```python
def FindValue(PID, Value, Type='int'):
    return ScanMemory(PID, pattern)
```

### Arguments

- `PID` — Target Windows process ID.
- `Value` — Value to encode or search for.
- `Type` — Value type: 'int', 'float', 'double', 'bytes', or 'string', as supported. (default: `'int'`)


### Returns

`list[int]` — addresses where the encoded value was found in process memory.

## _dump_regions

**Description:** Internal helper that writes selected regions to a dump file.

```python
def _dump_regions(PID, SavePath, regions):
    return {'Path': os.path.abspath(SavePath), 'Chunks': written, 'Format': 'WTMEM1'}
```

### Arguments

- `PID` — Target Windows process ID.
- `SavePath` — Destination file path.
- `regions` — Memory-region descriptors to save.


### Returns

`dict` — dump summary containing the absolute output path, number of written chunks, and dump format identifier (`WTMEM1`).

## DumpProcess

**Description:** Create a region-based dump or a Windows minidump.

```python
def DumpProcess(PID, DmpFormat=False, SavePath=None):
    return {'PID': PID, 'Format': 'MemoryRegions', 'Regions': regions_data}
```

### Arguments

- `PID` — Target Windows process ID.
- `DmpFormat` — Select Windows minidump format when True; otherwise use the region dump format. (default: `False`)
- `SavePath` — Destination file path. (default: `None`)


### Returns

`dict` — summary of the created process dump, including the PID, dump format, and region/dump metadata.

## DumpSection

**Description:** Save a PE section from the main executable to a file.

```python
def DumpSection(PID, SectionName, SavePath):
    return True
```

### Arguments

- `PID` — Target Windows process ID.
- `SectionName` — PE section name, such as '.text' or '.data'.
- `SavePath` — Destination file path.


### Returns

`bool` — `True` when the requested executable section is saved successfully; failures raise an exception.

## DumpModule

**Description:** Save a loaded module's virtual image to a file.

```python
def DumpModule(PID, ModuleName, SavePath):
    return True
```

### Arguments

- `PID` — Target Windows process ID.
- `ModuleName` — Module name or full path; None selects all modules where supported.
- `SavePath` — Destination file path.


### Returns

`bool` — `True` when the selected module image is saved successfully; failures raise an exception.

## GetDumpInfo

**Description:** Validate a WTMEM1 dump header and return file metadata.

```python
def GetDumpInfo(Path):
    return ...
```

### Arguments

- `Path` — Input dump file path.


### Returns

`dict | None` — metadata parsed from a valid `WTMEM1` dump header, or `None` when the file is not a valid supported dump.

## WriteMemory

**Description:** Write bytes-like data to process memory.

```python
def WriteMemory(PID, Address, Data):
    return 0
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Data` — Bytes-like data to compare or write.


### Returns

`int` — number of bytes written to the target process memory.

## WriteInt

**Description:** Encode and write an integer in little-endian byte order.

```python
def WriteInt(PID, Address, Value, Size=4, Signed=False):
    return WriteMemory(PID, Address, data)
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Value` — Value to encode or search for.
- `Size` — Number of bytes to read, write, or inspect. (default: `4`)
- `Signed` — Interpret or encode the integer as signed when True. (default: `False`)


### Returns

`int` — number of bytes written after encoding `Value` as a little-endian integer.

## WriteFloat

**Description:** Write a 32-bit floating-point value to process memory.

```python
def WriteFloat(PID, Address, Value):
    return WriteMemory(PID, Address, struct.pack('<f', float(Value)))
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Value` — Value to encode or search for.


### Returns

`int` — number of bytes written after encoding `Value` as a 32-bit float.

## WriteString

**Description:** Encode and write a string to process memory.

```python
def WriteString(PID, Address, Value, Encoding='utf-8', NullTerminated=True):
    return WriteMemory(PID, Address, data)
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Value` — Value to encode or search for.
- `Encoding` — Text encoding; defaults to UTF-8. (default: `'utf-8'`)
- `NullTerminated` — Append a null byte when True. (default: `True`)


### Returns

`int` — number of bytes written after encoding the string using `Encoding`, optionally including a null terminator.

## ProtectMemory

**Description:** Change protection flags for a process-memory range.

```python
def ProtectMemory(PID, Address, Size, Protection):
    return old.value
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Size` — Number of bytes to read, write, or inspect.
- `Protection` — Windows PAGE_* memory-protection flag.


### Returns

`int` — the previous memory-protection flag for the specified range.

## AllocMemory

**Description:** Allocate a memory range in the target process.

```python
def AllocMemory(PID, Size, Protection=None):
    return ctypes.cast(address, ctypes.c_void_p).value
```

### Arguments

- `PID` — Target Windows process ID.
- `Size` — Number of bytes to read, write, or inspect.
- `Protection` — Windows PAGE_* memory-protection flag. (default: `None`)


### Returns

`int | None` — base address of the allocated memory region, or `None` if allocation does not produce an address.

## FreeMemory

**Description:** Release or decommit memory in the target process.

```python
def FreeMemory(PID, Address, Size=0, Release=True):
    return True
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Size` — Number of bytes to read, write, or inspect. (default: `0`)
- `Release` — When True, release the allocation; otherwise decommit the specified range. (default: `True`)


### Returns

`bool` — `True` when the target memory allocation is released or decommitted successfully.

## GetPointerSize

**Description:** Get the pointer size of the target process.

```python
def GetPointerSize(PID):
    return 4
```

### Arguments

- `PID` — Target Windows process ID.


### Returns

`int` — pointer width for the target process, in bytes (typically `4` for x86 or `8` for x64).

## GetPageSize

**Description:** Get the Windows system memory page size.

```python
def GetPageSize():
    return int(info.dwPageSize)
```

### Arguments

- No arguments.


### Returns

`int` — system memory page size in bytes.

## CanReadMemory

**Description:** Check whether a memory range appears readable in the memory map.

```python
def CanReadMemory(PID, Address, Size):
    return True
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Size` — Number of bytes to read, write, or inspect.


### Returns

`bool` — `True` when the complete requested range appears readable according to the process memory map; otherwise `False`.

## ReadMemorySafe

**Description:** Read memory and return errors in a result dictionary instead of raising them.

```python
def ReadMemorySafe(PID, Address, Size):
    return {'Data': data, 'BytesRead': len(data), 'Complete': True, 'Error': None}
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Size` — Number of bytes to read, write, or inspect.


### Returns

`dict` — read result with the data, number of bytes read, whether the read completed, and an error description when applicable.

## GetMemoryStats

**Description:** Summarize virtual-memory region counts and byte totals.

```python
def GetMemoryStats(PID):
    return ...
```

### Arguments

- `PID` — Target Windows process ID.


### Returns

`dict` — summary statistics for the target process memory map, including region counts and byte totals by state/type.

## ScanModule

**Description:** Search a loaded module for an exact byte pattern.

```python
def ScanModule(PID, ModuleName, Pattern):
    return matches
```

### Arguments

- `PID` — Target Windows process ID.
- `ModuleName` — Module name or full path; None selects all modules where supported.
- `Pattern` — Byte pattern to search for.


### Returns

`list[int]` — addresses where the byte pattern occurs within the selected loaded module.

## DumpRegion

**Description:** Save a memory range in WTMEM1 format.

```python
def DumpRegion(PID, Address, Size, SavePath):
    return ...
```

### Arguments

- `PID` — Target Windows process ID.
- `Address` — Starting virtual-memory address.
- `Size` — Number of bytes to read, write, or inspect.
- `SavePath` — Destination file path.


### Returns

`dict` — summary of the saved memory range, including output path and dump metadata.

## ReadDump

**Description:** Read bytes from a WTMEM1 dump or Windows minidump.

```python
def ReadDump(Path, Address, Size, DmpFormat=False):
    return b''
```

### Arguments

- `Path` — Input dump file path.
- `Address` — Starting virtual-memory address.
- `Size` — Number of bytes to read, write, or inspect.
- `DmpFormat` — Select Windows minidump format when True; otherwise use the region dump format. (default: `False`)


### Returns

`bytes` — the requested byte range read from the specified dump file; returns `b""` if the requested range is unavailable or empty, depending on the dump format.
