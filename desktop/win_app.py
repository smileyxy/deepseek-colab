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


def decide_close_action(gpu_state, saved_pref='ask'):
    """Pure close-protection state machine (unit tested across platforms).

    Returns: 'exit' | 'tray' | 'stop_exit' | 'ask'
    """
    st = str(gpu_state or 'off')
    if st in ('off',):
        return 'exit'
    if saved_pref in ('tray', 'stop_exit'):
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
    from desktop import tray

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
    srv.desktop_mode = True
    window_holder = {'win': None, 'allow_close': False, 'tray': None}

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
        window_holder['allow_close'] = True
        if stop_vm and (srv.mgr.state != 'off' or os.path.exists(llm.SESSION)):
            srv.mgr.request_stop('desktop exit')
            srv.mgr.wait_off(limit=90)
        if window_holder['tray'] is not None:
            window_holder['tray'].stop()
        try:
            llm.get_tunnel().stop_all(vmx_exec_fn=llm.vmx if srv.mgr.ready() else None)
        except Exception:
            pass
        try:
            srv.shutdown()
        except Exception:
            pass
        w = window_holder['win']
        if w is not None:
            try:
                w.destroy()
            except Exception:
                pass

    def on_close_decision(action):
        if action == 'tray':
            hide_window()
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

    tray_ctl = tray.TrayController(
        callbacks={
            'show': show_window,
            'copy_url': lambda: copy_to_clipboard('http://127.0.0.1:%d/v1' % port),
            'copy_key': lambda: copy_to_clipboard(llm.api_key() if os.path.exists(llm.KEY_FILE) else ''),
            'extend_idle': lambda: srv.mgr.extend_idle(30),
            'toggle_tunnel': lambda: threading.Thread(target=_toggle_tunnel, daemon=True).start(),
            'stop_gpu': lambda: srv.mgr.request_stop('tray stop'),
            'exit_app': lambda: threading.Thread(target=exit_cleanly, kwargs={'stop_vm': False}, daemon=True).start(),
        },
        get_state_fn=lambda: (srv.mgr.status(), srv.mgr.last_balance, llm.active_model_gen()),
    )
    window_holder['tray'] = tray_ctl
    tray_ctl.start()

    url = 'http://127.0.0.1:%d/' % port
    win = webview.create_window(
        'DeepSeek-Colab 控制台',
        url=url,
        width=1360,
        height=860,
        min_size=(960, 620),
    )
    window_holder['win'] = win

    def on_loaded():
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
        action = decide_close_action(srv.mgr.state, llm.SETTINGS.get('close_action', 'ask'))
        if action == 'exit':
            exit_cleanly(stop_vm=False)
            return True
        if action == 'tray':
            hide_window()
            return False
        if action == 'stop_exit':
            threading.Thread(target=exit_cleanly, kwargs={'stop_vm': True}, daemon=True).start()
            return False
        try:
            win.evaluate_js('if (window.__DS_SHOW_CLOSE_DIALOG__) window.__DS_SHOW_CLOSE_DIALOG__();')
        except Exception:
            hide_window()
        return False

    win.events.loaded += on_loaded
    win.events.closing += on_closing

    try:
        webview.start(gui='edgechromium')
    finally:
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
