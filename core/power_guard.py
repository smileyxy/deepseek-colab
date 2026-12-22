"""Windows power/shutdown/logoff guard that triggers emergency G4 release before sleep or shutdown.

Clean no-op on non-Windows platforms.
"""
import os
import threading

CTRL_LOGOFF_EVENT = 5
CTRL_SHUTDOWN_EVENT = 6
WM_QUERYENDSESSION = 0x0011
WM_ENDSESSION = 0x0016
WM_POWERBROADCAST = 0x0218
PBT_APMSUSPEND = 0x0004
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001


def set_system_keep_awake(enable):
    """Prevent Windows automatic system sleep while allowing the monitor to turn off normally."""
    if os.name != 'nt':
        return False
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        k32.SetThreadExecutionState.argtypes = [wintypes.DWORD]
        k32.SetThreadExecutionState.restype = wintypes.DWORD
        flags = (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) if enable else ES_CONTINUOUS
        return bool(k32.SetThreadExecutionState(flags))
    except Exception:
        return False


def classify_event(msg, wparam=0):
    """Pure classifier used by both Win32 handler and cross-platform unit tests."""
    if msg in (WM_QUERYENDSESSION, WM_ENDSESSION):
        return 'windows_shutdown'
    if msg == WM_POWERBROADCAST and wparam == PBT_APMSUSPEND:
        return 'windows_sleep'
    if msg == CTRL_SHUTDOWN_EVENT:
        return 'console_shutdown'
    if msg == CTRL_LOGOFF_EVENT:
        return 'console_logoff'
    return None


class WindowsPowerGuard:
    """Listens for Windows sleep, logoff, and shutdown events and invokes callback(reason)."""

    def __init__(self, on_event, enabled=True, log_fn=None):
        self.on_event = on_event
        self.enabled = bool(enabled)
        self.log_fn = log_fn or (lambda msg: None)
        self._started = False
        self._stopped = threading.Event()
        self._fired = False
        self._lock = threading.Lock()
        self._hwnd = None
        self._handler_ref = None
        self._wndproc_ref = None
        self._thread = None

    def dispatch(self, reason):
        if not self.enabled or not reason:
            return False
        with self._lock:
            if self._fired:
                return False
            self._fired = True
        self.log_fn('power_guard: triggered (%s), releasing G4' % reason)
        try:
            self.on_event(reason)
        except Exception as exc:
            self.log_fn('power_guard callback error: %r' % exc)
        return True

    def reset(self):
        with self._lock:
            self._fired = False

    def start(self):
        if not self.enabled or os.name != 'nt' or self._started:
            return False
        self._started = True
        try:
            self._install_console_handler()
            self._thread = threading.Thread(target=self._run_message_loop, daemon=True)
            self._thread.start()
            return True
        except Exception as exc:
            self.log_fn('power_guard start warning: %r' % exc)
            return False

    def stop(self):
        self._stopped.set()
        if os.name == 'nt' and self._hwnd:
            try:
                import ctypes
                ctypes.windll.user32.PostMessageW(self._hwnd, 0x0010, 0, 0)  # WM_CLOSE
            except Exception:
                pass

    def _install_console_handler(self):
        import ctypes
        from ctypes import wintypes
        handler_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

        def _handler(ctrl_type):
            reason = classify_event(int(ctrl_type))
            if reason:
                self.dispatch(reason)
            return False

        self._handler_ref = handler_type(_handler)
        ctypes.windll.kernel32.SetConsoleCtrlHandler(self._handler_ref, True)

    def _run_message_loop(self):
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        wndproc_type = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.DefWindowProcW.restype = ctypes.c_ssize_t
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.PostMessageW.restype = wintypes.BOOL
        user32.DestroyWindow.argtypes = [wintypes.HWND]
        user32.DestroyWindow.restype = wintypes.BOOL
        user32.PostQuitMessage.argtypes = [ctypes.c_int]
        user32.PostQuitMessage.restype = None
        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
        ]
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        user32.GetMessageW.restype = wintypes.BOOL
        user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.TranslateMessage.restype = wintypes.BOOL
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.DispatchMessageW.restype = ctypes.c_ssize_t

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [
                ('style', wintypes.UINT),
                ('lpfnWndProc', wndproc_type),
                ('cbClsExtra', ctypes.c_int),
                ('cbWndExtra', ctypes.c_int),
                ('hInstance', wintypes.HINSTANCE),
                ('hIcon', wintypes.HICON),
                ('hCursor', wintypes.HANDLE),
                ('hbrBackground', wintypes.HBRUSH),
                ('lpszMenuName', wintypes.LPCWSTR),
                ('lpszClassName', wintypes.LPCWSTR),
            ]

        def _wndproc(hwnd, msg, wparam, lparam):
            reason = classify_event(int(msg), int(wparam))
            if reason:
                self.dispatch(reason)
                if msg == WM_QUERYENDSESSION:
                    return 1
            if msg == 0x0010:  # WM_CLOSE
                user32.DestroyWindow(hwnd)
                return 0
            if msg == 0x0002:  # WM_DESTROY
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._wndproc_ref = wndproc_type(_wndproc)
        cls_name = 'DeepSeekColabPowerGuard_%d' % os.getpid()
        hinst = kernel32.GetModuleHandleW(None)
        wc = WNDCLASSW()
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        user32.RegisterClassW(ctypes.byref(wc))
        # Must be a normal hidden top-level window (not HWND_MESSAGE) to receive WM_POWERBROADCAST & WM_QUERYENDSESSION
        hwnd = user32.CreateWindowExW(0, cls_name, cls_name, 0, 0, 0, 0, 0, None, None, hinst, None)
        self._hwnd = hwnd
        if not hwnd:
            return
        msg = wintypes.MSG()
        while not self._stopped.is_set() and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
