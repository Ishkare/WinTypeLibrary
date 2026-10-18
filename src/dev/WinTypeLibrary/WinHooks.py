"""WinHooks.py: ctypes wrapper for Win32 SetWindowsHookEx.

Low-level keyboard/mouse hooks are the usual choice for global input events.
Non-low-level global hooks generally need a native DLL. Journal hooks are
unsupported on Windows 11+. Importing this module off Windows is safe.
"""
from __future__ import annotations
import ctypes, os, queue, threading, time
from dataclasses import dataclass, asdict
from typing import Optional

WH_MSGFILTER=-1; WH_JOURNALRECORD=0; WH_JOURNALPLAYBACK=1
WH_KEYBOARD=2; WH_GETMESSAGE=3; WH_CALLWNDPROC=4; WH_CBT=5
WH_SYSMSGFILTER=6; WH_MOUSE=7; WH_DEBUG=9; WH_SHELL=10
WH_FOREGROUNDIDLE=11; WH_CALLWNDPROCRET=12; WH_KEYBOARD_LL=13; WH_MOUSE_LL=14
HOOK_NAMES={v:k for k,v in {"WH_MSGFILTER":WH_MSGFILTER,"WH_JOURNALRECORD":WH_JOURNALRECORD,"WH_JOURNALPLAYBACK":WH_JOURNALPLAYBACK,"WH_KEYBOARD":WH_KEYBOARD,"WH_GETMESSAGE":WH_GETMESSAGE,"WH_CALLWNDPROC":WH_CALLWNDPROC,"WH_CBT":WH_CBT,"WH_SYSMSGFILTER":WH_SYSMSGFILTER,"WH_MOUSE":WH_MOUSE,"WH_DEBUG":WH_DEBUG,"WH_SHELL":WH_SHELL,"WH_FOREGROUNDIDLE":WH_FOREGROUNDIDLE,"WH_CALLWNDPROCRET":WH_CALLWNDPROCRET,"WH_KEYBOARD_LL":WH_KEYBOARD_LL,"WH_MOUSE_LL":WH_MOUSE_LL}.items()}
ULONG_PTR=ctypes.c_size_t
class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_=[("vkCode",ctypes.c_uint32),("scanCode",ctypes.c_uint32),("flags",ctypes.c_uint32),("time",ctypes.c_uint32),("dwExtraInfo",ULONG_PTR)]
class POINT(ctypes.Structure):
    _fields_=[("x",ctypes.c_long),("y",ctypes.c_long)]
class MSLLHOOKSTRUCT(ctypes.Structure):
    _fields_=[("pt",POINT),("mouseData",ctypes.c_uint32),("flags",ctypes.c_uint32),("time",ctypes.c_uint32),("dwExtraInfo",ULONG_PTR)]
class MSG(ctypes.Structure):
    _fields_=[("hwnd",ctypes.c_void_p),("message",ctypes.c_uint32),("wParam",ctypes.c_size_t),("lParam",ctypes.c_ssize_t),("time",ctypes.c_uint32),("pt",POINT),("lPrivate",ctypes.c_uint32)]
@dataclass(frozen=True)
class HookEvent:
    hook_type:int; hook_name:str; code:int; wparam:int; lparam:int; timestamp:float; data:Optional[dict]=None
    def to_dict(self): return asdict(self)
def _api():
    if os.name!="nt": raise OSError("WinHooks can only start hooks on Windows.")
    u=ctypes.WinDLL("user32",use_last_error=True); k=ctypes.WinDLL("kernel32",use_last_error=True)
    cb=ctypes.WINFUNCTYPE(ctypes.c_ssize_t,ctypes.c_int,ctypes.c_size_t,ctypes.c_ssize_t)
    u.SetWindowsHookExW.argtypes=[ctypes.c_int,cb,ctypes.c_void_p,ctypes.c_uint32]; u.SetWindowsHookExW.restype=ctypes.c_void_p
    u.UnhookWindowsHookEx.argtypes=[ctypes.c_void_p]; u.UnhookWindowsHookEx.restype=ctypes.c_bool
    u.CallNextHookEx.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_size_t,ctypes.c_ssize_t]; u.CallNextHookEx.restype=ctypes.c_ssize_t
    u.PeekMessageW.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint,ctypes.c_uint,ctypes.c_uint]
    u.GetMessageW.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint,ctypes.c_uint]; u.GetMessageW.restype=ctypes.c_int
    u.TranslateMessage.argtypes=[ctypes.c_void_p]; u.DispatchMessageW.argtypes=[ctypes.c_void_p]
    u.PostThreadMessageW.argtypes=[ctypes.c_uint32,ctypes.c_uint,ctypes.c_size_t,ctypes.c_ssize_t]
    k.GetCurrentThreadId.restype=ctypes.c_uint32
    return u,k,cb
class Hook:
    """Hook runner. Events are read using get(), poll(), or drain()."""
    def __init__(self,hook_type:int,thread_id:int=0,event_callback=None,queue_size:int=0,decode:bool=True):
        if hook_type not in HOOK_NAMES: raise ValueError(f"Unknown hook type: {hook_type}")
        self.hook_type=int(hook_type); self.thread_id=int(thread_id); self.event_callback=event_callback; self.decode=decode
        self.events=queue.Queue(maxsize=max(0,int(queue_size))); self.dropped_events=0
        self._thread=None; self._ready=threading.Event(); self._stopped=threading.Event(); self._stop=threading.Event()
        self._error=None; self._handle=None; self._user32=None; self._tid=0; self._callback_ref=None
    @property
    def running(self): return self._thread is not None and self._thread.is_alive() and not self._stopped.is_set()
    @property
    def handle(self): return self._handle
    def start(self,timeout:float=5.0):
        if self.running: return self
        if self._thread is not None and self._thread.is_alive(): raise RuntimeError("Hook is starting.")
        self._ready.clear(); self._stopped.clear(); self._stop.clear(); self._error=None
        self._thread=threading.Thread(target=self._run,name=HOOK_NAMES[self.hook_type],daemon=True); self._thread.start()
        if not self._ready.wait(timeout): self.stop(); raise TimeoutError("Timed out installing hook.")
        if self._error: err=self._error; self._thread=None; raise err
        return self
    def _run(self):
        try:
            u,k,CB=_api(); self._user32=u; self._tid=int(k.GetCurrentThreadId())
            def proc(code,wparam,lparam):
                if code>=0:
                    try:
                        ev=self._event(code,wparam,lparam)
                        try: self.events.put_nowait(ev)
                        except queue.Full: self.dropped_events+=1
                        if self.event_callback:
                            try: self.event_callback(ev)
                            except Exception: pass
                    except Exception: pass
                return u.CallNextHookEx(self._handle,code,wparam,lparam)
            self._callback_ref=CB(proc); ctypes.set_last_error(0)
            self._handle=u.SetWindowsHookExW(self.hook_type,self._callback_ref,None,self.thread_id)
            if not self._handle: raise ctypes.WinError(ctypes.get_last_error() or 1)
            self._ready.set(); msg=MSG(); u.PeekMessageW(ctypes.byref(msg),None,0,0,0)
            while not self._stop.is_set():
                r=u.GetMessageW(ctypes.byref(msg),None,0,0)
                if r<=0: break
                u.TranslateMessage(ctypes.byref(msg)); u.DispatchMessageW(ctypes.byref(msg))
        except BaseException as e: self._error=e; self._ready.set()
        finally:
            if self._handle and self._user32:
                try: self._user32.UnhookWindowsHookEx(self._handle)
                except Exception: pass
            self._handle=None; self._callback_ref=None; self._stopped.set(); self._ready.set()
    def _event(self,code,wparam,lparam):
        data=None
        if self.decode and lparam:
            if self.hook_type==WH_KEYBOARD_LL:
                x=ctypes.cast(lparam,ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                data={"vk_code":int(x.vkCode),"scan_code":int(x.scanCode),"flags":int(x.flags),"time":int(x.time),"extra_info":int(x.dwExtraInfo)}
            elif self.hook_type==WH_MOUSE_LL:
                x=ctypes.cast(lparam,ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                data={"x":int(x.pt.x),"y":int(x.pt.y),"mouse_data":int(x.mouseData),"flags":int(x.flags),"time":int(x.time),"extra_info":int(x.dwExtraInfo)}
        return HookEvent(self.hook_type,HOOK_NAMES[self.hook_type],int(code),int(wparam),int(lparam),time.time(),data)
    def get(self,timeout=None): return self.events.get(timeout=timeout)
    def poll(self):
        try: return self.events.get_nowait()
        except queue.Empty: return None
    def drain(self,limit=None):
        out=[]
        while limit is None or len(out)<limit:
            ev=self.poll()
            if ev is None: break
            out.append(ev)
        return out
    def stop(self,timeout:float=5.0):
        t=self._thread
        if t is None: return
        self._stop.set()
        if self._user32 and self._tid:
            try: self._user32.PostThreadMessageW(self._tid,0x0012,0,0)
            except Exception: pass
        if t is not threading.current_thread(): t.join(timeout)
        if t.is_alive(): raise TimeoutError("Hook thread did not stop in time.")
        self._thread=None
    close=stop
    def __enter__(self): return self.start()
    def __exit__(self,*exc): self.stop(); return False
class KeyboardHook(Hook):
    def __init__(self,hook_type=WH_KEYBOARD_LL,**kw):
        if hook_type not in (WH_KEYBOARD,WH_KEYBOARD_LL): raise ValueError("Expected WH_KEYBOARD or WH_KEYBOARD_LL")
        super().__init__(hook_type,**kw)
class MouseHook(Hook):
    def __init__(self,hook_type=WH_MOUSE_LL,**kw):
        if hook_type not in (WH_MOUSE,WH_MOUSE_LL): raise ValueError("Expected WH_MOUSE or WH_MOUSE_LL")
        super().__init__(hook_type,**kw)
class MessageFilterHook(Hook):
    def __init__(self,**kw): super().__init__(WH_MSGFILTER,**kw)
class JournalRecordHook(Hook):
    def __init__(self,**kw): super().__init__(WH_JOURNALRECORD,**kw)
class JournalPlaybackHook(Hook):
    def __init__(self,**kw): super().__init__(WH_JOURNALPLAYBACK,**kw)
class GetMessageHook(Hook):
    def __init__(self,**kw): super().__init__(WH_GETMESSAGE,**kw)
class CallWndProcHook(Hook):
    def __init__(self,**kw): super().__init__(WH_CALLWNDPROC,**kw)
class CBTHook(Hook):
    def __init__(self,**kw): super().__init__(WH_CBT,**kw)
class SystemMessageFilterHook(Hook):
    def __init__(self,**kw): super().__init__(WH_SYSMSGFILTER,**kw)
class DebugHook(Hook):
    def __init__(self,**kw): super().__init__(WH_DEBUG,**kw)
class ShellHook(Hook):
    def __init__(self,**kw): super().__init__(WH_SHELL,**kw)
class ForegroundIdleHook(Hook):
    def __init__(self,**kw): super().__init__(WH_FOREGROUNDIDLE,**kw)
class CallWndProcRetHook(Hook):
    def __init__(self,**kw): super().__init__(WH_CALLWNDPROCRET,**kw)
__all__=["Hook","HookEvent","KeyboardHook","MouseHook","MessageFilterHook","JournalRecordHook","JournalPlaybackHook","GetMessageHook","CallWndProcHook","CBTHook","SystemMessageFilterHook","DebugHook","ShellHook","ForegroundIdleHook","CallWndProcRetHook","HOOK_NAMES","WH_MSGFILTER","WH_JOURNALRECORD","WH_JOURNALPLAYBACK","WH_KEYBOARD","WH_GETMESSAGE","WH_CALLWNDPROC","WH_CBT","WH_SYSMSGFILTER","WH_MOUSE","WH_DEBUG","WH_SHELL","WH_FOREGROUNDIDLE","WH_CALLWNDPROCRET","WH_KEYBOARD_LL","WH_MOUSE_LL","KBDLLHOOKSTRUCT","MSLLHOOKSTRUCT"]
