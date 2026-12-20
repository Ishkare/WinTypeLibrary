# WinHooks — Class Documentation

`WinHooks.py` provides a `ctypes` wrapper around the Win32 `SetWindowsHookEx` API. A `Hook` instance installs a selected hook on a dedicated Python thread, receives events, and makes them available through a queue or callback.

## Contents
- [Hook types and constants](#hook-types-and-constants)
- [HookEvent](#hookevent)
- [Hook](#hook)
- [Specialized hook classes](#specialized-hook-classes)
- [Usage example](#usage-example)
- [Platform and compatibility notes](#platform-and-compatibility-notes)

## Hook types and constants

The module defines the following hook constants:

| Constant | Value | Description |
|---|---:|---|
| `WH_MSGFILTER` | -1 | Message filter |
| `WH_JOURNALRECORD` | 0 | Journal record |
| `WH_JOURNALPLAYBACK` | 1 | Journal playback |
| `WH_KEYBOARD` | 2 | Thread keyboard |
| `WH_GETMESSAGE` | 3 | Message retrieval |
| `WH_CALLWNDPROC` | 4 | Window procedure call |
| `WH_CBT` | 5 | Computer-based training |
| `WH_SYSMSGFILTER` | 6 | System message filter |
| `WH_MOUSE` | 7 | Thread mouse |
| `WH_DEBUG` | 9 | Debug hook |
| `WH_SHELL` | 10 | Shell hook |
| `WH_FOREGROUNDIDLE` | 11 | Foreground idle |
| `WH_CALLWNDPROCRET` | 12 | Window procedure return |
| `WH_KEYBOARD_LL` | 13 | Low-level keyboard |
| `WH_MOUSE_LL` | 14 | Low-level mouse |

`HOOK_NAMES` maps numeric hook identifiers to their symbolic names.

## HookEvent

An immutable dataclass representing one received hook event.

Fields:
- `hook_type` — numeric hook type.
- `hook_name` — symbolic hook name.
- `code` — hook code supplied by Windows.
- `wparam` — event message parameter.
- `lparam` — event data parameter.
- `timestamp` — event receipt time from `time.time()`.
- `data` — decoded low-level keyboard or mouse data when decoding is enabled; otherwise `None`.

### to_dict

```python
HookEvent.to_dict() -> dict
```

Returns the event fields as a dictionary using `dataclasses.asdict()`.

## Hook

Base hook runner.

```python
Hook(
    hook_type: int,
    thread_id: int = 0,
    event_callback=None,
    queue_size: int = 0,
    decode: bool = True
)
```

### Constructor arguments

- `hook_type` — one of the hook identifiers listed above.
- `thread_id` — target thread ID passed to `SetWindowsHookExW`; `0` requests a system-wide hook where supported.
- `event_callback` — optional callable invoked with each `HookEvent`.
- `queue_size` — maximum queued events. `0` creates an unbounded queue. When a bounded queue is full, the new event is dropped and `dropped_events` is incremented.
- `decode` — when `True`, decode low-level keyboard and mouse structures into the `data` field.

An unknown hook type raises `ValueError`.

### Properties

- `running` — `True` while the hook thread is alive and has not been marked stopped.
- `handle` — native hook handle, or `None` when no hook is installed.
- `dropped_events` — count of events discarded because the configured queue was full.

### start

```python
start(timeout: float = 5.0) -> Hook
```

Starts the hook thread, waits for installation, and returns the same `Hook` object. Raises `TimeoutError` if installation does not finish within `timeout`; propagates an installation error if Windows rejects the hook. Calling `start()` on an already running hook returns the object.

### get

```python
get(timeout=None) -> HookEvent
```

Reads the next event from the queue. It follows `queue.Queue.get()` behavior: it waits when the queue is empty, and `timeout` can limit the wait.

### poll

```python
poll() -> HookEvent | None
```

Returns the next queued event immediately, or `None` if the queue is empty.

### drain

```python
drain(limit=None) -> list[HookEvent]
```

Removes and returns all currently queued events, or up to `limit` events when a limit is supplied.

### stop

```python
stop(timeout: float = 5.0) -> None
```

Requests hook shutdown, posts a thread message to wake the message loop, and joins the hook thread. Raises `TimeoutError` if the thread does not stop within the timeout. `close` is an alias of `stop`.

The class also supports context-manager use: entering calls `start()`, and leaving calls `stop()`.

## Specialized hook classes

These classes select a hook type and pass other keyword arguments to `Hook`:

| Class | Default hook type |
|---|---|
| `KeyboardHook` | `WH_KEYBOARD_LL` |
| `MouseHook` | `WH_MOUSE_LL` |
| `MessageFilterHook` | `WH_MSGFILTER` |
| `JournalRecordHook` | `WH_JOURNALRECORD` |
| `JournalPlaybackHook` | `WH_JOURNALPLAYBACK` |
| `GetMessageHook` | `WH_GETMESSAGE` |
| `CallWndProcHook` | `WH_CALLWNDPROC` |
| `CBTHook` | `WH_CBT` |
| `SystemMessageFilterHook` | `WH_SYSMSGFILTER` |
| `DebugHook` | `WH_DEBUG` |
| `ShellHook` | `WH_SHELL` |
| `ForegroundIdleHook` | `WH_FOREGROUNDIDLE` |
| `CallWndProcRetHook` | `WH_CALLWNDPROCRET` |

`KeyboardHook` accepts only `WH_KEYBOARD` or `WH_KEYBOARD_LL`. `MouseHook` accepts only `WH_MOUSE` or `WH_MOUSE_LL`. Passing another type raises `ValueError`.

## Usage example

```python
from WinHooks import KeyboardHook, WH_KEYBOARD_LL

hook = KeyboardHook(
    hook_type=WH_KEYBOARD_LL,
    queue_size=256,
    event_callback=lambda event: print(event.hook_name, event.data)
)

hook.start()
try:
    event = hook.get(timeout=10)
    print(event.to_dict())
finally:
    hook.stop()
```

For non-blocking polling, use `poll()`. To process a batch, use `drain()`.

## Platform and compatibility notes

- Importing this module outside Windows is supported, but starting a hook raises `OSError`.
- Low-level keyboard and mouse hooks are the usual choices for global input events.
- Many non-low-level global hook types require a native DLL in the process that installs the hook; a pure Python callback is not sufficient for every hook type.
- Journal hooks (`WH_JOURNALRECORD` and `WH_JOURNALPLAYBACK`) are unsupported on Windows 11 and later.
- Exceptions raised by `event_callback` are intentionally swallowed by the source callback wrapper. Handle errors inside your callback if they need to be reported.
- If `queue_size` is bounded, events can be dropped under load. Monitor `dropped_events`.
