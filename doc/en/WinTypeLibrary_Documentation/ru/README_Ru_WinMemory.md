# WinMemory — документация функций

Справочник по функциям `WinMemory.py`, составленный на основе предоставленного исходного файла.

## Содержание
- Служебные функции _(не импортируйте их в своём коде)_
  - [_winerror](#_winerror)
  - [_read_memory](#_read_memory)
  - [_main_module_base](#_main_module_base)
  - [_list_modules](#_list_modules)
  - [_read_module_sections](#_read_module_sections)
  - [_require_windows](#_require_windows)
  - [_dump_regions](#_dump_regions)
- Получение данных
  - [GetSection](#getsection)
  - [GetSections](#getsections)
  - [GetModules](#getmodules)
  - [GetModuleInfo](#getmoduleinfo)
  - [GetMemoryMap](#getmemorymap)
  - [GetMemoryInfo](#getmemoryinfo)
  - [GetProcessArchitecture](#getprocessarchitecture)
- Чтение
  - [ReadMemory](#readmemory)
  - [ReadInt](#readint)
  - [ReadFloat](#readfloat)
  - [ReadDouble](#readdouble)
  - [ReadString](#readstring)
  - [ReadPointer](#readpointer)
- Операции с памятью
  - [CompareMemory](#comparememory)
  - [IsAddressValid](#isaddressvalid)
  - [ScanMemory](#scanmemory)
  - [FindValue](#findvalue)
- Дампы
  - [DumpProcess](#dumpprocess)
  - [DumpSection](#dumpsection)
  - [DumpModule](#dumpmodule)
  - [GetDumpInfo](#getdumpinfo)
  - [DumpRegion](#dumpregion)
  - [ReadDump](#readdump)
- Запись в память
  - [WriteMemory](#writememory)
  - [WriteInt](#writeint)
  - [WriteFloat](#writefloat)
  - [WriteString](#writestring)
- Проверка памяти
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

**Описание:** Создаёт объект OSError с последним кодом ошибки Windows API.

```python
def _winerror(message):
    return OSError(message)
```

#### Аргументы

- `message` — Описание операции, завершившейся ошибкой.


#### Возвращает

`OSError` — объект исключения, описывающий неудачную операцию Windows API и содержащий код ошибки, если он доступен. Функция возвращает этот объект, чтобы вызывающий код мог его вызвать.

## _read_memory

**Описание:** Читает точный диапазон байтов через уже открытый дескриптор процесса.

```python
def _read_memory(process, address, size):
    return buffer.raw[:read.value]
```

#### Аргументы

- `process` — Уже открытый дескриптор процесса Windows.
- `address` — Начальный виртуальный адрес памяти.
- `size` — Количество байтов для обработки.


#### Возвращает

`bytes` — точно запрошенный диапазон памяти. При нулевом размере возвращает `b""`; если прочитать весь диапазон не удалось, вызывает ошибку.

## _main_module_base

**Описание:** Получает базовый адрес и размер образа главного исполняемого модуля.

```python
def _main_module_base(pid):
    return (ctypes.cast(entry.modBaseAddr, ctypes.c_void_p).value, entry.modBaseSize)
```

#### Аргументы

- `pid` — Идентификатор целевого процесса Windows.


#### Возвращает

`tuple[int, int]` — базовый адрес главного исполняемого модуля и размер его образа в байтах.

## GetSection

**Описание:** Читает секцию PE главного исполняемого модуля.

```python
def GetSection(PID, SectionName, ConvertToHex=False):
    return ''
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `SectionName` — Имя секции PE, например '.text' или '.data'.
- `ConvertToHex` — Если `True`, вернуть шестнадцатеричную строку вместо байтов. (по умолчанию: `False`)


#### Возвращает

`bytes | str` — содержимое секции в виде байтов или шестнадцатеричной строки при `ConvertToHex=True`. Если секция не найдена, возвращается пустая строка (`""`). Вызывает: `ValueError`, если PID или имя секции некорректны; `OSError`, если вызов Windows API или чтение памяти завершились ошибкой. Примечание: функция читает секцию главного исполняемого файла, а не одноимённые секции DLL. Для чтения 64-разрядного процесса рекомендуется 64-разрядный интерпретатор Python.

### Вызывает исключения

`ValueError`, если PID или имя секции некорректны; `OSError`, если вызов Windows API или чтение памяти завершились ошибкой. Примечание: функция читает секцию главного исполняемого файла, а не одноимённые секции DLL. Для чтения 64-разрядного процесса рекомендуется 64-разрядный интерпретатор Python.

## _list_modules

**Описание:** Внутренняя вспомогательная функция для перечисления загруженных модулей.

```python
def _list_modules(PID):
    return modules
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.


#### Возвращает

`list[dict]` — список загруженных модулей; для каждого указаны имя, путь к файлу, базовый адрес и размер.

## _read_module_sections

**Описание:** Внутренняя вспомогательная функция для разбора таблицы секций PE загруженного модуля.

```python
def _read_module_sections(process, module):
    return result
```

#### Аргументы

- `process` — Уже открытый дескриптор процесса Windows.
- `module` — Словарь с метаданными модуля.


#### Возвращает

`list[dict]` — метаданные секций PE указанного модуля, включая имя секции, адреса, размеры и характеристики.

## GetSections

**Описание:** Получает метаданные секций PE одного или всех загруженных модулей.

```python
def GetSections(PID, ModuleName=None):
    return sections
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `ModuleName` — Имя модуля или полный путь; `None` выбирает все модули, если это поддерживается. (по умолчанию: `None`)


#### Возвращает

list[dict]: Секции с полями Name, Address, VirtualAddress, VirtualSize, RawSize, Characteristics, ModuleName, ModulePath и ModuleBase. Если указанный модуль не найден, возвращается пустой список. Вызывает: `ValueError`, если PID или ModuleName некорректны; `OSError`, если вызов Windows API или чтение заголовка PE завершились ошибкой.

### Вызывает исключения

`ValueError`, если PID или ModuleName некорректны; `OSError`, если вызов Windows API или чтение заголовка PE завершились ошибкой.

## _require_windows

**Описание:** Вызывает OSError, если Windows API недоступен.

```python
def _require_windows():
    return _list_modules(PID)
```

#### Аргументы

- Аргументы отсутствуют.


#### Возвращает

`None` — функция завершается без ошибки, если Windows API доступен; в противном случае вызывает `OSError`.

## GetModules

**Описание:** Перечисляет загруженные EXE- и DLL-модули процесса.

```python
def GetModules(PID):
    return ...
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.


#### Возвращает

`list[dict]` — список загруженных EXE/DLL-модулей с их именами, путями, базовыми адресами и размерами.

## GetModuleInfo

**Описание:** Находит метаданные модуля по имени или полному пути.

```python
def GetModuleInfo(PID, ModuleName):
    return {}
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `ModuleName` — имя модуля или полный путь; `None` выбирает все модули, если это поддерживается.


#### Возвращает

`dict` — метаданные найденного модуля или пустой словарь (`{}`), если модуль с указанным именем или путём не найден.

## GetMemoryMap

**Описание:** Перечисляет регионы виртуальной памяти процесса.

```python
def GetMemoryMap(PID):
    return regions
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.


#### Возвращает

`list[dict]` — регионы виртуальной памяти целевого процесса, включая базовый адрес, размер, состояние, защиту и тип региона.

## GetMemoryInfo

**Описание:** Получает сведения о регионе памяти, содержащем указанный адрес.

```python
def GetMemoryInfo(PID, Address):
    return {}
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.


#### Возвращает

`dict` — сведения о регионе, содержащем указанный адрес, либо пустой словарь (`{}`), если сведения недоступны.

## GetProcessArchitecture

**Описание:** Определяет архитектуру целевого процесса.

```python
def GetProcessArchitecture(PID):
    return 'x64' if ctypes.sizeof(ctypes.c_void_p) == 8 else 'x86'
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.


#### Возвращает

`str` — метка определённой архитектуры целевого процесса: `"x86"`, `"x64"` или `"ARM64"`, если архитектуру удалось определить.

## ReadMemory

**Описание:** Читает точный диапазон байтов из памяти процесса.

```python
def ReadMemory(PID, Address, Size):
    return _read_memory(process, Address, Size)
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Size` — количество байтов для чтения, записи или проверки.


#### Возвращает

`bytes` — байты, прочитанные из целевого процесса по адресу `Address`.

## ReadInt

**Описание:** Читает целое число из памяти процесса в формате little-endian.

```python
def ReadInt(PID, Address, Size=4, Signed=False):
    return int.from_bytes(ReadMemory(PID, Address, Size), 'little', signed=Signed)
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Size` — Количество байтов для чтения, записи или проверки. (по умолчанию: `4`)
- `Signed` — Если `True`, интерпретировать или кодировать целое число как знаковое. (по умолчанию: `False`)


#### Возвращает

`int` — байты по указанному адресу, интерпретированные как целое число little-endian; число знаковое только при `Signed=True`.

## ReadFloat

**Описание:** Читает 32-разрядное число с плавающей точкой из памяти процесса.

```python
def ReadFloat(PID, Address):
    return struct.unpack('<f', ReadMemory(PID, Address, 4))[0]
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.


#### Возвращает

`float` — 32-разрядное число с плавающей точкой IEEE-754, прочитанное из памяти процесса.

## ReadDouble

**Описание:** Читает 64-разрядное число с плавающей точкой из памяти процесса.

```python
def ReadDouble(PID, Address):
    return struct.unpack('<d', ReadMemory(PID, Address, 8))[0]
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.


#### Возвращает

`float` — 64-разрядное число с плавающей точкой IEEE-754, прочитанное из памяти процесса.

## ReadString

**Описание:** Читает и декодирует строку с нулевым терминатором из памяти процесса.

```python
def ReadString(PID, Address, Size, Encoding='utf-8'):
    return ReadMemory(PID, Address, Size).split(b'\x00', 1)[0].decode(Encoding, errors='replace')
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Size` — количество байтов для чтения, записи или проверки.
- `Encoding` — Кодировка текста; по умолчанию UTF-8. (по умолчанию: `'utf-8'`)


#### Возвращает

`str` — декодированный текст из памяти процесса; чтение строки прекращается на первом нулевом байте, некорректные последовательности заменяются.

## ReadPointer

**Описание:** Читает значение указателя из памяти процесса.

```python
def ReadPointer(PID, Address):
    return int.from_bytes(ReadMemory(PID, Address, size), 'little')
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.


#### Возвращает

`int` — значение указателя, прочитанное из памяти процесса и интерпретированное как целое число little-endian.

## CompareMemory

**Описание:** Сравнивает байты памяти процесса с переданными данными.

```python
def CompareMemory(PID, Address, Data):
    return ReadMemory(PID, Address, len(Data)) == bytes(Data)
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Data` — Байтовые данные для сравнения или записи.


#### Возвращает

`bool` — `True`, если байты по указанному адресу точно совпадают с `Data`; иначе `False`.

## IsAddressValid

**Описание:** Проверяет, что адрес находится в зафиксированной области памяти и не помечен как NOACCESS или GUARD.

```python
def IsAddressValid(PID, Address):
    return bool(info and info['State'] == MEM_COMMIT and (not info['Protect'] & (PAGE_NOACCESS | PAGE_GUARD)))
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.


#### Возвращает

`bool` — `True`, если адрес относится к зафиксированной памяти и не помечен `PAGE_NOACCESS` или `PAGE_GUARD`; иначе `False`.

## ScanMemory

**Описание:** Ищет точные совпадения последовательности байтов в доступных для чтения регионах памяти.

```python
def ScanMemory(PID, Pattern):
    return matches
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Pattern` — последовательность байтов для поиска.


#### Возвращает

`list[int]` — адреса, по которым точная последовательность байтов найдена в доступных для чтения регионах памяти.

## FindValue

**Описание:** Ищет в памяти значение, закодированное в соответствии с выбранным типом.

```python
def FindValue(PID, Value, Type='int'):
    return ScanMemory(PID, pattern)
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Value` — Значение для кодирования или поиска.
- `Type` — Тип значения: 'int', 'float', 'double', 'bytes' или 'string' (в зависимости от поддержки). (по умолчанию: `'int'`)


#### Возвращает

`list[int]` — адреса, по которым закодированное значение найдено в памяти процесса.

## _dump_regions

**Описание:** Внутренняя вспомогательная функция для записи выбранных регионов в файл дампа.

```python
def _dump_regions(PID, SavePath, regions):
    return {'Path': os.path.abspath(SavePath), 'Chunks': written, 'Format': 'WTMEM1'}
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `SavePath` — Путь к выходному файлу.
- `regions` — Дескрипторы регионов памяти для сохранения.


#### Возвращает

`dict` — сводка дампа: абсолютный путь к выходному файлу, количество записанных фрагментов и идентификатор формата (`WTMEM1`).

## DumpProcess

**Описание:** Создаёт дамп регионов памяти или Windows minidump.

```python
def DumpProcess(PID, DmpFormat=False, SavePath=None):
    return {'PID': PID, 'Format': 'MemoryRegions', 'Regions': regions_data}
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `DmpFormat` — Если `True`, выбрать формат Windows minidump; иначе использовать формат дампа регионов. (по умолчанию: `False`)
- `SavePath` — Путь к выходному файлу. (по умолчанию: `None`)


#### Возвращает

`dict` — сводка созданного дампа процесса, включая PID, формат и метаданные регионов/дампа.

## DumpSection

**Описание:** Сохраняет секцию PE главного исполняемого файла в файл.

```python
def DumpSection(PID, SectionName, SavePath):
    return True
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `SectionName` — Имя секции PE, например '.text' или '.data'.
- `SavePath` — Путь к выходному файлу.


#### Возвращает

`bool` — `True`, если указанная секция исполняемого файла успешно сохранена; при ошибках вызывается исключение.

## DumpModule

**Описание:** Сохраняет виртуальный образ загруженного модуля в файл.

```python
def DumpModule(PID, ModuleName, SavePath):
    return True
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `ModuleName` — имя модуля или полный путь; `None` выбирает все модули, если это поддерживается.
- `SavePath` — Путь к выходному файлу.


#### Возвращает

`bool` — `True`, если образ выбранного модуля успешно сохранён; при ошибках вызывается исключение.

## GetDumpInfo

**Описание:** Проверяет заголовок дампа WTMEM1 и возвращает метаданные файла.

```python
def GetDumpInfo(Path):
    return ...
```

#### Аргументы

- `Path` — Путь к входному файлу дампа.


#### Возвращает

`dict | None` — метаданные, извлечённые из корректного заголовка дампа `WTMEM1`, либо `None`, если файл не является поддерживаемым дампом.

## WriteMemory

**Описание:** Записывает байтовые данные в память процесса.

```python
def WriteMemory(PID, Address, Data):
    return 0
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Data` — Байтовые данные для сравнения или записи.


#### Возвращает

`int` — количество байтов, записанных в память целевого процесса.

## WriteInt

**Описание:** Кодирует целое число в формате little-endian и записывает его в память процесса.

```python
def WriteInt(PID, Address, Value, Size=4, Signed=False):
    return WriteMemory(PID, Address, data)
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Value` — Значение для кодирования или поиска.
- `Size` — Количество байтов для чтения, записи или проверки. (по умолчанию: `4`)
- `Signed` — Если `True`, интерпретировать или кодировать целое число как знаковое. (по умолчанию: `False`)


#### Возвращает

`int` — количество байтов, записанных после кодирования `Value` как целого числа little-endian.

## WriteFloat

**Описание:** Записывает 32-разрядное число с плавающей точкой в память процесса.

```python
def WriteFloat(PID, Address, Value):
    return WriteMemory(PID, Address, struct.pack('<f', float(Value)))
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Value` — Значение для кодирования или поиска.


#### Возвращает

`int` — количество байтов, записанных после кодирования `Value` как 32-разрядного числа с плавающей точкой.

## WriteString

**Описание:** Кодирует строку и записывает её в память процесса.

```python
def WriteString(PID, Address, Value, Encoding='utf-8', NullTerminated=True):
    return WriteMemory(PID, Address, data)
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Value` — Значение для кодирования или поиска.
- `Encoding` — Кодировка текста; по умолчанию UTF-8. (по умолчанию: `'utf-8'`)
- `NullTerminated` — Если `True`, добавить нулевой байт в конец. (по умолчанию: `True`)


#### Возвращает

`int` — количество байтов, записанных после кодирования строки с помощью `Encoding`, включая нулевой терминатор, если он включён.

## ProtectMemory

**Описание:** Изменяет флаги защиты указанного диапазона памяти процесса.

```python
def ProtectMemory(PID, Address, Size, Protection):
    return old.value
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Size` — количество байтов для чтения, записи или проверки.
- `Protection` — Флаг защиты памяти Windows PAGE_*.


#### Возвращает

`int` — прежний флаг защиты памяти указанного диапазона.

## AllocMemory

**Описание:** Выделяет диапазон памяти в целевом процессе.

```python
def AllocMemory(PID, Size, Protection=None):
    return ctypes.cast(address, ctypes.c_void_p).value
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Size` — количество байтов для чтения, записи или проверки.
- `Protection` — Флаг защиты памяти Windows PAGE_*. (по умолчанию: `None`)


#### Возвращает

`int | None` — базовый адрес выделенного региона памяти или `None`, если адрес не был получен.

## FreeMemory

**Описание:** Освобождает или дефиксирует память в целевом процессе.

```python
def FreeMemory(PID, Address, Size=0, Release=True):
    return True
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Size` — количество байтов для чтения, записи или проверки. (по умолчанию: `0`)
- `Release` — Если `True`, освободить выделение; иначе деcommit-ить указанный диапазон. (по умолчанию: `True`)


#### Возвращает

`bool` — `True`, если выделенная память целевого процесса успешно освобождена или дефиксирована.

## GetPointerSize

**Описание:** Определяет размер указателя целевого процесса.

```python
def GetPointerSize(PID):
    return 4
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.


#### Возвращает

`int` — размер указателя целевого процесса в байтах (обычно `4` для x86 или `8` для x64).

## GetPageSize

**Описание:** Получает размер страницы памяти Windows.

```python
def GetPageSize():
    return int(info.dwPageSize)
```

#### Аргументы

- Аргументы отсутствуют.


#### Возвращает

`int` — размер системной страницы памяти в байтах.

## CanReadMemory

**Описание:** Проверяет по карте памяти, выглядит ли указанный диапазон доступным для чтения.

```python
def CanReadMemory(PID, Address, Size):
    return True
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Size` — количество байтов для чтения, записи или проверки.


#### Возвращает

`bool` — `True`, если согласно карте памяти весь запрошенный диапазон выглядит доступным для чтения; иначе `False`.

## ReadMemorySafe

**Описание:** Читает память и возвращает сведения об ошибках в словаре вместо их вызова.

```python
def ReadMemorySafe(PID, Address, Size):
    return {'Data': data, 'BytesRead': len(data), 'Complete': True, 'Error': None}
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Size` — количество байтов для чтения, записи или проверки.


#### Возвращает

`dict` — результат чтения с данными, количеством прочитанных байтов, признаком полного чтения и описанием ошибки, если она возникла.

## GetMemoryStats

**Описание:** Формирует сводную статистику по количеству регионов виртуальной памяти и объёму байтов.

```python
def GetMemoryStats(PID):
    return ...
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.


#### Возвращает

`dict` — сводная статистика карты памяти целевого процесса, включая количество регионов и общий объём байтов по состояниям и типам.

## ScanModule

**Описание:** Ищет точную последовательность байтов в загруженном модуле.

```python
def ScanModule(PID, ModuleName, Pattern):
    return matches
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `ModuleName` — имя модуля или полный путь; `None` выбирает все модули, если это поддерживается.
- `Pattern` — последовательность байтов для поиска.


#### Возвращает

`list[int]` — адреса вхождений последовательности байтов в выбранном загруженном модуле.

## DumpRegion

**Описание:** Сохраняет диапазон памяти в формате WTMEM1.

```python
def DumpRegion(PID, Address, Size, SavePath):
    return ...
```

#### Аргументы

- `PID` — Идентификатор целевого процесса Windows.
- `Address` — Начальный виртуальный адрес памяти.
- `Size` — количество байтов для чтения, записи или проверки.
- `SavePath` — Путь к выходному файлу.


#### Возвращает

`dict` — сводка сохранённого диапазона памяти, включая путь к выходному файлу и метаданные дампа.

## ReadDump

**Описание:** Читает байты из дампа WTMEM1 или Windows minidump.

```python
def ReadDump(Path, Address, Size, DmpFormat=False):
    return b''
```

#### Аргументы

- `Path` — Путь к входному файлу дампа.
- `Address` — Начальный виртуальный адрес памяти.
- `Size` — количество байтов для чтения, записи или проверки.
- `DmpFormat` — Если `True`, выбрать формат Windows minidump; иначе использовать формат дампа регионов. (по умолчанию: `False`)


#### Возвращает

`bytes` — запрошенный диапазон байтов из указанного файла дампа; в зависимости от формата возвращает `b""`, если диапазон недоступен или пуст.
