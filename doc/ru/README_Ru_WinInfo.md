# WinInfo — документация функций

Модуль содержит вспомогательные функции для определения версии Windows и разрядности текущего интерпретатора Python.

## Содержание
- [WinVersion](#winversion)
- [IsWin7](#iswin7)
- [IsWin8](#iswin8)
- [IsWin8_1](#iswin8_1)
- [IsWin10](#iswin10)
- [IsWin11](#iswin11)
- [Bits](#bits)
- [Is64Bit](#is64bit)
- [Is32Bit](#is32bit)

## Особенности платформы

`WinVersion()` возвращает `"Unknown"` вне Windows. `Bits()` сообщает разрядность процесса Python, а не обязательно разрядность операционной системы. В Windows, если Python 32-разрядный, функция проверяет, запущен ли текущий процесс под WOW64.

## WinVersion

Возвращает удобную метку версии на основе `sys.getwindowsversion()`.

```python
WinVersion() -> str
```

**Возвращает:** `"Win7"`, `"Win8"`, `"Win8.1"`, `"Win10"`, `"Win11"` или `"Unknown"`. Windows 10 и Windows 11 различаются по номеру сборки: порог — 22000.

## IsWin7

Проверяет, возвращает ли `WinVersion()` значение `"Win7"`.

```python
IsWin7() -> bool
```

**Возвращает:** `True`, если обнаружена Windows 7; иначе `False`.

## IsWin8

Проверяет, возвращает ли `WinVersion()` значение `"Win8"`.

```python
IsWin8() -> bool
```

**Возвращает:** `True`, если обнаружена Windows 8; иначе `False`.

## IsWin8_1

Проверяет, возвращает ли `WinVersion()` значение `"Win8.1"`.

```python
IsWin8_1() -> bool
```

**Возвращает:** `True`, если обнаружена Windows 8.1; иначе `False`.

## IsWin10

Проверяет, возвращает ли `WinVersion()` значение `"Win10"`.

```python
IsWin10() -> bool
```

**Возвращает:** `True`, если обнаружена Windows 10; иначе `False`.

## IsWin11

Проверяет, возвращает ли `WinVersion()` значение `"Win11"`.

```python
IsWin11() -> bool
```

**Возвращает:** `True`, если обнаружена Windows 11; иначе `False`.

## Bits

Возвращает разрядность текущего процесса Python.

```python
Bits() -> int
```

**Возвращает:** `32` или `64`. 64-разрядный интерпретатор определяется по размеру указателя. Для 32-разрядного Python в Windows функция проверяет WOW64, чтобы отличить 32-разрядную ОС от 64-разрядной.

## Is64Bit

Проверяет, возвращает ли `Bits()` значение `64`.

```python
Is64Bit() -> bool
```

**Возвращает:** `True`, если текущий процесс Python 64-разрядный; иначе `False`.

## Is32Bit

Проверяет, возвращает ли `Bits()` значение `32`.

```python
Is32Bit() -> bool
```

**Возвращает:** `True`, если текущий процесс Python 32-разрядный; иначе `False`.

## Пример

```python
from WinInfo import WinVersion, IsWin11, Bits, Is64Bit

print("Windows:", WinVersion())
print("Windows 11:", IsWin11())
print("Python bitness:", Bits())
print("64-bit Python:", Is64Bit())
```
