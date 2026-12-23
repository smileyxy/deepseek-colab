"""Windows native desktop console: PyWebView (Edge WebView2) + pystray + Named Mutex + Power Guard.

Design invariants:
- Single instance via Windows Named Mutex `Global\\DeepSeekColabDesktopMutex_v1`; secondary launches
  wake the existing window via loopback `/api/admin/window/show` and exit cleanly.
- Hosts llm.py's unified gateway on loopback in a background thread so UI, OpenAI `/v1/*`,
  and local/remote Cloudflare Tunnel share one state machine.
- Close protection: IDLE -> exits immediately with zero lingering background process;
  RUNNING / STARTING -> asks user (Hide to Tray vs Stop & Release G4 and Exit).
"""
import json
import os
import sys
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

MUTEX_NAME = 'Local\\DeepSeekColabDesktopMutex_v1'
APP_AUMID = 'DeepSeekColab.Desktop.Console.v1'
APP_TITLE = 'DeepSeek-Colab 控制台'
ICON_PATH = os.path.join(ROOT, 'desktop', 'assets', 'app.ico')


def _set_windows_app_id(aumid=APP_AUMID):
    """Give the desktop window its own taskbar identity instead of grouping under pythonw.exe."""
    if os.name != 'nt':
        return False
    try:
        import ctypes
        shell32 = ctypes.windll.shell32
        shell32.SetCurrentProcessExplicitAppUserModelID.argtypes = [ctypes.c_wchar_p]
        shell32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long
        return shell32.SetCurrentProcessExplicitAppUserModelID(aumid) == 0
    except Exception:
        return False


def _ensure_icon_file(path=ICON_PATH):
    if os.path.isfile(path):
        return path
    try:
        from desktop import icon_gen
        return icon_gen.generate_ico(path)
    except Exception:
        return None


def _apply_win32_window_icon(win, icon_path, title=APP_TITLE, hold_list=None):
    """Load native-DPI small/big HICON handles and bind them via WM_SETICON on 64-bit Windows."""
    if os.name != 'nt' or not icon_path or not os.path.isfile(icon_path):
        return False
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        user32.GetSystemMetrics.argtypes = [ctypes.c_int]
        user32.GetSystemMetrics.restype = ctypes.c_int
        user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        user32.FindWindowW.restype = wintypes.HWND
        user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
        user32.LoadImageW.restype = wintypes.HANDLE
        user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.SendMessageW.restype = ctypes.c_ssize_t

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

        cx_sm = max(16, user32.GetSystemMetrics(49))  # SM_CXSMICON
        cy_sm = max(16, user32.GetSystemMetrics(50))  # SM_CYSMICON
        cx_bg = max(32, user32.GetSystemMetrics(11))  # SM_CXICON
        cy_bg = max(32, user32.GetSystemMetrics(12))  # SM_CYICON
        h_sm = user32.LoadImageW(None, icon_path, 1, cx_sm, cy_sm, 0x0010)  # IMAGE_ICON, LR_LOADFROMFILE
        h_bg = user32.LoadImageW(None, icon_path, 1, cx_bg, cy_bg, 0x0010)
        if h_sm:
            user32.SendMessageW(hwnd, 0x0080, 0, int(h_sm))  # WM_SETICON, ICON_SMALL
            if hold_list is not None:
                hold_list.append(h_sm)
        if h_bg:
            user32.SendMessageW(hwnd, 0x0080, 1, int(h_bg))  # WM_SETICON, ICON_BIG
            if hold_list is not None:
                hold_list.append(h_bg)
        return bool(h_sm or h_bg)
    except Exception:
        return False


def decide_close_action(gpu_state, saved_pref='ask', has_armed_schedule=False):
    """Pure close-protection state machine (unit tested across platforms).

    Returns: 'exit' | 'tray' | 'stop_exit' | 'ask' | 'ask_schedule'
    """
    st = str(gpu_state or 'off')
    if st in ('off',):
        if has_armed_schedule:
            return 'tray' if saved_pref == 'tray' else 'ask_schedule'
        return 'exit'
    if saved_pref in ('tray', 'stop_exit', 'exit'):
        return saved_pref
    return 'ask'


def copy_to_clipboard(text):
    if os.name != 'nt' or not text:
        return False
    try:
        import subprocess
        p = subprocess.Popen(['clip'], stdin=subprocess.PIPE, creationflags=0x08000000)
        p.communicate(text.encode('utf-16-le'))
        return p.returncode == 0
    except Exception:
        return False


class SingleInstanceMutex:
    """Windows Named Mutex wrapper with clean non-Windows fallback."""

    def __init__(self, name=MUTEX_NAME):
        self.name = name
        self._handle = None

    def acquire(self):
        if os.name != 'nt':
            return True
        import ctypes
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        h = k32.CreateMutexW(None, False, self.name)
        err = ctypes.get_last_error()
        if not h:
            return True
        self._handle = h
        # ERROR_ALREADY_EXISTS == 183
        return err != 183

    def release(self):
        if os.name == 'nt' and self._handle:
            import ctypes
            try:
                ctypes.WinDLL('kernel32').CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


def wake_existing_instance(port, admin_key=''):
    try:
        req = urllib.request.Request(
            'http://127.0.0.1:%d/api/admin/window/show' % int(port),
            data=b'{}',
            headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + admin_key},
            method='POST',
        )
        urllib.request.urlopen(req, timeout=2.5)
        return True
    except Exception:
        return False


def main():
    import llm
    from core import power_guard
    from desktop import notifier as notifier_mod
    from desktop import tray

    _set_windows_app_id()
    icon_file = _ensure_icon_file(ICON_PATH)

    llm.get_auth().ensure_initialized()
    if not os.path.exists(llm.KEY_FILE):
        llm.setup()
    port = llm.PORT
    admin_key = llm.get_auth().get_admin_key_value()

    mutex = SingleInstanceMutex()
    if not mutex.acquire():
        wake_existing_instance(port, admin_key=admin_key)
        return 0

    try:
        import webview  # type: ignore
    except ImportError:
        mutex.release()
        sys.exit('pywebview is not installed. Run: powershell -ExecutionPolicy Bypass -File desktop\\setup_desktop.ps1')

    # Start unified gateway on loopback
    srv = llm.Server(('127.0.0.1', port), llm.Handler)
    srv.mgr = llm.Manager()
    llm.ACTIVE_MGR[0] = srv.mgr
    srv.desktop_mode = True
    window_holder = {'win': None, 'allow_close': False, 'exiting': False, 'tray': None, 'icons': []}

    def show_window():
        w = window_holder['win']
        if w is not None:
            try:
                w.show()
                w.restore()
            except Exception:
                pass

    def hide_window():
        w = window_holder['win']
        if w is not None:
            try:
                w.hide()
            except Exception:
                pass

    def exit_cleanly(stop_vm=False):
        if window_holder.get('exiting'):
            return
        window_holder['exiting'] = True
        window_holder['allow_close'] = True
        try:
            srv.shutting_down.set()
        except Exception:
            pass
        if stop_vm and (srv.mgr.state != 'off' or os.path.exists(llm.SESSION)):
            srv.mgr.request_stop('desktop exit')
            srv.mgr.wait_off(limit=75)
        if getattr(srv, 'scheduler', None) is not None:
            srv.scheduler.stop()
        if window_holder['tray'] is not None:
            window_holder['tray'].stop()
        try:
            tm = llm.get_tunnel()
            if stop_vm:
                tm.stop_all(vmx_exec_fn=llm.vmx if srv.mgr.ready() else None)
            else:
                tm.stop_gateway()
        except Exception:
            pass
        w = window_holder['win']
        if w is not None:
            try:
                w.destroy()
            except Exception:
                pass
        threading.Thread(target=srv.shutdown, daemon=True).start()

    def on_close_decision(action):
        if action == 'tray':
            hide_window()
            if srv.mgr.state == 'off' and getattr(srv, 'scheduler', None) is not None and srv.scheduler.has_armed_schedules():
                if window_holder['tray'] is not None:
                    window_holder['tray'].notify('DeepSeek-Colab 后台待命', '控制台已收起到托盘，定时抢卡将在预设时段自动运行。')
        elif action == 'stop_exit':
            threading.Thread(target=exit_cleanly, kwargs={'stop_vm': True}, daemon=True).start()
        elif action == 'exit':
            threading.Thread(target=exit_cleanly, kwargs={'stop_vm': False}, daemon=True).start()

    srv.on_window_show = show_window
    srv.on_close_decision = on_close_decision

    pg = power_guard.WindowsPowerGuard(
        on_event=lambda r: srv.mgr.request_stop(r),
        enabled=bool(llm.SETTINGS.get('stop_on_sleep', True)),
        log_fn=lambda m: llm.log(m, echo=False),
    )
    pg.start()
    threading.Thread(target=srv.mgr.monitor, daemon=True).start()
    threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.5}, daemon=True).start()
    srv.mgr.discover_cloud_async()

    # Pre-mint a local Admin session cookie for the embedded WebView2 owner window
    sid, csrf = llm.get_auth().create_session('127.0.0.1')

    def _toggle_tunnel():
        tm = llm.get_tunnel()
        st = tm.status()
        try:
            if st.get('running'):
                tm.stop_all(vmx_exec_fn=llm.vmx if srv.mgr.ready() else None)
            elif tm.load_config()['mode'] == 'vm' and srv.mgr.ready():
                tm.start_vm(llm.vmx)
            else:
                tm.start_gateway(local_port=port)
        except Exception:
            pass

    def _on_tray_exit():
        if srv.mgr.state != 'off':
            show_window()
            w = window_holder['win']
            if w is not None:
                try:
                    w.evaluate_js('if (window.__DS_SHOW_CLOSE_DIALOG__) window.__DS_SHOW_CLOSE_DIALOG__();')
                    return
                except Exception:
                    pass
        threading.Thread(target=exit_cleanly, kwargs={'stop_vm': False}, daemon=True).start()

    tray_ctl = tray.TrayController(
        callbacks={
            'show': show_window,
            'copy_url': lambda: copy_to_clipboard('http://127.0.0.1:%d/v1' % port),
            'copy_key': lambda: copy_to_clipboard(llm.api_key() if os.path.exists(llm.KEY_FILE) else ''),
            'toggle_tunnel': lambda: threading.Thread(target=_toggle_tunnel, daemon=True).start(),
            'stop_gpu': lambda: srv.mgr.request_stop('tray stop'),
            'exit_app': _on_tray_exit,
        },
        get_state_fn=lambda: (srv.mgr.status(), srv.mgr.last_balance, llm.active_model_gen()),
    )
    window_holder['tray'] = tray_ctl
    tray_ctl.start()

    notifier = notifier_mod.DesktopNotifier(
        tray_notify_fn=tray_ctl.notify,
        flash_fn=lambda force=False: notifier_mod.flash_taskbar(window_holder['win'], APP_TITLE, count=4, force=force),
        sound_fn=notifier_mod.play_chime,
        get_settings_fn=lambda: dict(llm.SETTINGS),
        log_fn=lambda m: llm.log(m, echo=False),
    )
    srv.notifier = notifier
    srv.mgr.on_notify = notifier.notify

    srv.scheduler = llm.get_scheduler(srv.mgr, on_notify=lambda t, m: notifier.notify('info', t, m))
    srv.scheduler.start()

    url = 'http://127.0.0.1:%d/' % port
    win = webview.create_window(
        APP_TITLE,
        url=url,
        width=1360,
        height=860,
        min_size=(960, 620),
    )
    window_holder['win'] = win

    def on_shown():
        _apply_win32_window_icon(win, icon_file, APP_TITLE, window_holder['icons'])

    def on_loaded():
        _apply_win32_window_icon(win, icon_file, APP_TITLE, window_holder['icons'])
        try:
            js = (
                "document.cookie = 'ds_admin_sess=%s; Path=/; SameSite=Strict';"
                "window.__DS_CSRF__ = %s;"
                "if (window.__DS_AUTO_UNLOCK__) window.__DS_AUTO_UNLOCK__(%s);"
            ) % (sid, json.dumps(csrf), json.dumps(csrf))
            win.evaluate_js(js)
        except Exception:
            pass

    def on_closing():
        if window_holder['allow_close']:
            return True
        has_sch = getattr(srv, 'scheduler', None) is not None and srv.scheduler.has_armed_schedules()
        action = decide_close_action(srv.mgr.state, llm.SETTINGS.get('close_action', 'ask'), has_armed_schedule=has_sch)
        if action == 'exit':
            threading.Thread(target=exit_cleanly, kwargs={'stop_vm': False}, daemon=True).start()
            return False
        if action == 'tray':
            hide_window()
            return False
        if action == 'stop_exit':
            try:
                win.evaluate_js('if (window.__DS_SHOW_CLOSE_BUSY__) window.__DS_SHOW_CLOSE_BUSY__("stop_exit");')
            except Exception:
                pass
            threading.Thread(target=exit_cleanly, kwargs={'stop_vm': True}, daemon=True).start()
            return False
        show_window()
        mode_js = '"schedule"' if action == 'ask_schedule' else '"gpu"'
        try:
            win.evaluate_js('if (window.__DS_SHOW_CLOSE_DIALOG__) window.__DS_SHOW_CLOSE_DIALOG__(%s);' % mode_js)
        except Exception:
            hide_window()
        return False

    win.events.shown += on_shown
    win.events.loaded += on_loaded
    win.events.closing += on_closing

    try:
        webview.start(gui='edgechromium', icon=icon_file if (icon_file and os.path.isfile(icon_file)) else None)
    finally:
        if getattr(srv, 'scheduler', None) is not None:
            srv.scheduler.stop()
        pg.stop()
        tray_ctl.stop()
        try:
            srv.server_close()
        except Exception:
            pass
        mutex.release()
    return 0


if __name__ == '__main__':
    sys.exit(main())
