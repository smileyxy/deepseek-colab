"""Unified Windows desktop notifications: tray toast, taskbar flash (non-focus-stealing), and optional chime.

Pure Python stdlib (uses winsound + ctypes on Windows; clean no-op elsewhere).
"""
import os
import threading

from core import time_utils

FLASHW_TRAY = 0x00000002
FLASHW_TIMERNOFG = 0x0000000C


def play_chime(kind='ready'):
    """Play a gentle Windows system sound matching notification severity."""
    if os.name != 'nt':
        return False
    try:
        import winsound
        if kind == 'failed':
            code = winsound.MB_ICONEXCLAMATION
        elif kind == 'stopped':
            code = winsound.MB_OK
        else:
            code = winsound.MB_ICONASTERISK
        winsound.MessageBeep(code)
        return True
    except Exception:
        return False


def flash_taskbar(win=None, title='DeepSeek-Colab 控制台', count=4, force=False):
    """Flash the console taskbar button without stealing focus from the user's active window."""
    if os.name != 'nt':
        return False
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        user32.FindWindowW.restype = wintypes.HWND
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL

        class FLASHWINFO(ctypes.Structure):
            _fields_ = [
                ('cbSize', wintypes.UINT),
                ('hwnd', wintypes.HWND),
                ('dwFlags', wintypes.DWORD),
                ('uCount', wintypes.UINT),
                ('dwTimeout', wintypes.DWORD),
            ]

        user32.FlashWindowEx.argtypes = [ctypes.POINTER(FLASHWINFO)]
        user32.FlashWindowEx.restype = wintypes.BOOL

        hwnd = None
        try:
            native = getattr(win, 'native', None)
            if native is not None and getattr(native, 'Handle', None) is not None:
                hwnd = int(native.Handle.ToInt64())
        except Exception:
            hwnd = None
        if not hwnd:
            hwnd = user32.FindWindowW(None, title)
        if not hwnd:
            return False
        if not force and user32.GetForegroundWindow() == hwnd:
            return False
        if not user32.IsWindowVisible(hwnd):
            return False

        info = FLASHWINFO(
            cbSize=ctypes.sizeof(FLASHWINFO),
            hwnd=hwnd,
            dwFlags=FLASHW_TRAY | FLASHW_TIMERNOFG,
            uCount=max(1, int(count)),
            dwTimeout=0,
        )
        return bool(user32.FlashWindowEx(ctypes.byref(info)))
    except Exception:
        return False


class DesktopNotifier:
    """Dispatches desktop toast, optional taskbar flash, and optional chime with live state tracking."""

    def __init__(self, tray_notify_fn=None, flash_fn=None, sound_fn=None, get_settings_fn=None, log_fn=None):
        self.tray_notify_fn = tray_notify_fn
        self.flash_fn = flash_fn
        self.sound_fn = sound_fn
        self.get_settings_fn = get_settings_fn or (lambda: {'notify_enabled': True, 'notify_sound': True})
        self.log_fn = log_fn or (lambda msg: None)
        self._lock = threading.Lock()
        self._seq = 0
        self._last = None

    def notify(self, kind, title, message, force=False, sound_override=None, flash=True):
        cfg = self.get_settings_fn() or {}
        enabled = bool(cfg.get('notify_enabled', True))
        if not force and not enabled:
            return {
                'ok': True,
                'skipped': True,
                'desktop_sent': False,
                'flashed': False,
                'sound_played': False,
                'notification': self.last_notification(),
            }

        with self._lock:
            self._seq += 1
            rec = {
                'id': self._seq,
                'kind': str(kind or 'info'),
                'title': str(title or 'DeepSeek-Colab 控制台')[:60],
                'message': str(message or '')[:240],
                'at': time_utils.format_beijing(),
            }
            self._last = rec

        desktop_sent = False
        if self.tray_notify_fn is not None:
            try:
                desktop_sent = bool(self.tray_notify_fn(rec['title'], rec['message']))
            except Exception as exc:
                self.log_fn('notify tray warn: %r' % exc)

        flashed = False
        if flash and self.flash_fn is not None:
            try:
                flashed = bool(self.flash_fn(force=force))
            except Exception as exc:
                self.log_fn('notify flash warn: %r' % exc)

        want_sound = bool(cfg.get('notify_sound', True)) if sound_override is None else bool(sound_override)
        sound_played = False
        if want_sound and self.sound_fn is not None:
            try:
                sound_played = bool(self.sound_fn(rec['kind']))
            except Exception as exc:
                self.log_fn('notify sound warn: %r' % exc)

        return {
            'ok': True,
            'skipped': False,
            'desktop_sent': desktop_sent,
            'flashed': flashed,
            'sound_played': sound_played,
            'notification': dict(rec),
        }

    def last_notification(self):
        with self._lock:
            return dict(self._last) if self._last is not None else None
