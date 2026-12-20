# WinRegistry — документация функций

Модуль предоставляет высокоуровневые функции для чтения, записи, перечисления, копирования и удаления разделов и значений реестра Windows.

## Содержание
- [Корневые разделы реестра](#корневые-разделы-реестра)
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

## Особенности платформы

Модуль является обёрткой над Windows Registry API. Для операций с реестром необходима Windows и достаточные права для доступа к указанному разделу. Путь состоит из имени корневого раздела и необязательного пути подраздела, например `HKCU\Software\Example`. Прямые слеши автоматически заменяются обратными.

## Корневые разделы реестра

Модуль определяет следующие константы:

| Константа | Корневой раздел Windows |
|---|---|
| `HKCR` | `HKEY_CLASSES_ROOT` |
| `HKCU` | `HKEY_CURRENT_USER` |
| `HKLM` | `HKEY_LOCAL_MACHINE` |
| `HKU` | `HKEY_USERS` |
| `HKCC` | `HKEY_CURRENT_CONFIG` |

В путях также принимаются полные имена (`HKEY_CLASSES_ROOT`, `HKEY_CURRENT_USER`, `HKEY_LOCAL_MACHINE`, `HKEY_USERS`, `HKEY_CURRENT_CONFIG`).

## CreateKey

Создаёт раздел реестра, включая отсутствующие промежуточные подразделы.

```python
CreateKey(Path) -> bool
```

### Аргументы
- `Path` — полный путь реестра с поддерживаемым корневым разделом.

### Возвращает
`True`, если Windows API создал или открыл некорневой раздел. Возвращает `False`, если `Path` указывает только на корневой раздел.

### Вызывает исключения
`ValueError` при пустом пути или неизвестном корневом разделе; `OSError`, если Windows не удалось создать раздел.

## SetValue

Создаёт или обновляет значение в существующем разделе реестра.

```python
SetValue(Path, Name, Value, Type=None) -> bool
```

### Аргументы
- `Path` — путь к разделу реестра.
- `Name` — имя значения.
- `Value` — значение Python, которое нужно сохранить.
- `Type` — имя или числовой код типа реестра. Если аргумент не задан, исходный код выбирает `REG_DWORD` для целых чисел, `REG_SZ` для строк и `REG_BINARY` для байтов.

Поддерживаются типы `REG_NONE`, `REG_SZ`, `REG_EXPAND_SZ`, `REG_BINARY`, `REG_DWORD`, `REG_MULTI_SZ` и `REG_QWORD`. Также принимаются короткие псевдонимы: `SZ`, `DWORD`, `BINARY`, `MULTI_SZ`, `QWORD`.

Типы данных:
- `REG_SZ` / `REG_EXPAND_SZ`: строка.
- `REG_DWORD`: целое число, записываемое как 4 байта.
- `REG_QWORD`: целое число, записываемое как 8 байт.
- `REG_MULTI_SZ`: список или кортеж строк.
- `REG_BINARY` / `REG_NONE`: объект `bytes`.

**Возвращает:** `True` при успешной записи.

## GetValue

Читает значение и возвращает декодированные данные вместе с именем типа реестра.

```python
GetValue(Path, Name) -> tuple
```

### Аргументы
- `Path` — путь к разделу реестра.
- `Name` — имя значения.

### Возвращает

Пару `(value, type_name)`. Значения DWORD и QWORD возвращаются как целые числа; строковые типы — как строки; `REG_MULTI_SZ` — как список строк; остальные типы — как необработанные байты. Имя типа обычно имеет вид `"REG_DWORD"` или `"REG_SZ"`.

### Вызывает исключения
`FileNotFoundError`, если раздел или значение не найдены; `OSError` при других ошибках Registry API.

## KeyExists

Проверяет существование раздела реестра.

```python
KeyExists(Path) -> bool
```

Возвращает `True`, если раздел удалось открыть; `False`, если он не существует.

## ValueExists

Проверяет существование значения с заданным именем в разделе реестра.

```python
ValueExists(Path, Name) -> bool
```

Возвращает `True`, если `GetValue()` смогла прочитать значение; `False`, если значение не найдено.

## DeleteValue

Удаляет одно значение из раздела реестра.

```python
DeleteValue(Path, Name) -> bool
```

Возвращает `True`, если значение удалено, и `False`, если оно не существует. Другие ошибки Windows API вызывают `OSError`.

## DeleteSection

Рекурсивно удаляет раздел реестра вместе со всеми подразделами и значениями.

```python
DeleteSection(Path) -> bool
```

Возвращает `True`, если раздел удалён, и `False`, если он не существует. Удаление корневого раздела отклоняется с `ValueError`.

**Предупреждение:** операция рекурсивная и разрушительная. Перед вызовом тщательно проверьте полный путь.

## ListSection

Перечисляет непосредственные подразделы и значения указанного раздела. Вложенные потомки рекурсивно не перечисляются.

```python
ListSection(Path) -> list[tuple]
```

### Возвращает

В результате используются два формата кортежей:
- `(имя_подраздела, "section")` — для дочернего раздела.
- `(имя_значения, "key", имя_типа, значение)` — для значения.

Значения декодируются по тем же правилам, что и в `GetValue()`.

## CopyValue

Копирует значение по полным путям источника и назначения.

```python
CopyValue(CopyPath, EndPath) -> bool
```

Оба аргумента должны включать путь к разделу и имя значения, например `HKCU\Software\A\Setting`. Раздел назначения должен уже существовать, а значение назначения — отсутствовать.

Вызывает `FileNotFoundError`, если отсутствует исходный/целевой раздел или исходное значение; вызывает `FileExistsError`, если целевое значение уже существует. При успехе возвращает `True`.

## CopySection

Рекурсивно копирует раздел реестра и его содержимое.

```python
CopySection(CopyPath, EndPath) -> bool
```

Исходный раздел должен существовать, целевой — отсутствовать. Если копирование завершается ошибкой, функция пытается удалить частично созданное дерево назначения и затем повторно вызывает исходное исключение. При успехе возвращает `True`.

## Пример

```python
from WinRegistry import CreateKey, SetValue, GetValue, ListSection

CreateKey(r"HKCU\Software\WTLExample")
SetValue(r"HKCU\Software\WTLExample", "Enabled", 1, "DWORD")

value, value_type = GetValue(r"HKCU\Software\WTLExample", "Enabled")
print(value, value_type)  # 1 REG_DWORD

print(ListSection(r"HKCU\Software\WTLExample"))
```

Функции `CopyValue` и `CopySection` определены в модуле, но не включены в текущий список `__all__`. Их можно импортировать явно по имени.
