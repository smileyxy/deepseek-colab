"""Offline tests for Windows desktop close-protection, tray icon/tooltip, favicon fallback, and power-guard."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import gateway, power_guard
from desktop import notifier, tray, win_app


class _DummyHandler:
    def __init__(self):
        self.code = None
        self.headers = {}
        self.wfile = _BufWriter()

    def send_response(self, code):
        self.code = code

    def send_header(self, k, v):
        self.headers[k] = v

    def end_headers(self):
        pass


class _BufWriter:
    def __init__(self):
        self.data = b''

    def write(self, b):
        self.data += b


class TestDesktopAndPowerGuard(unittest.TestCase):
    def test_close_protection_state_machine(self):
        # Closing the main window always hides to tray when tray is active
        self.assertEqual(win_app.decide_close_action('off', 'ask', trigger='window', has_tray=True), 'tray')
        self.assertEqual(win_app.decide_close_action('off', 'tray', trigger='window', has_tray=True), 'tray')
        self.assertEqual(win_app.decide_close_action('ready', 'ask', trigger='window', has_tray=True), 'tray')
        self.assertEqual(win_app.decide_close_action('starting', 'stop_exit', trigger='window', has_tray=True), 'tray')
        self.assertEqual(win_app.decide_close_action('off', 'ask', has_armed_schedule=True, trigger='window', has_tray=True), 'tray')
        # Fallback when tray is unavailable
        self.assertEqual(win_app.decide_close_action('off', 'ask', trigger='window', has_tray=False), 'exit')
        self.assertEqual(win_app.decide_close_action('ready', 'ask', trigger='window', has_tray=False), 'ask')
        self.assertEqual(win_app.decide_close_action('off', 'ask', has_armed_schedule=True, trigger='window', has_tray=False), 'ask_schedule')
        # Explicit tray exit
        self.assertEqual(win_app.decide_close_action('off', 'tray', trigger='tray_exit', has_tray=True), 'exit')
        self.assertEqual(win_app.decide_close_action('off', 'ask', trigger='tray_exit', has_tray=True), 'exit')
        self.assertEqual(win_app.decide_close_action('off', 'tray', has_armed_schedule=True, trigger='tray_exit', has_tray=True), 'ask_schedule')
        self.assertEqual(win_app.decide_close_action('ready', 'ask', trigger='tray_exit', has_tray=True), 'ask')
        self.assertEqual(win_app.decide_close_action('ready', 'tray', trigger='tray_exit', has_tray=True), 'ask')
        self.assertEqual(win_app.decide_close_action('starting', 'ask', trigger='tray_exit', has_tray=True), 'ask')
        self.assertEqual(win_app.decide_close_action('ready', 'stop_exit', trigger='tray_exit', has_tray=True), 'stop_exit')
        self.assertEqual(win_app.decide_close_action('ready', 'exit', trigger='tray_exit', has_tray=True), 'exit')

    def test_compute_centered_rect(self):
        # 1920x1080 monitor with 40px taskbar -> work area 1920x1040
        self.assertEqual(win_app.compute_centered_rect(0, 0, 1920, 1040, 1360, 860), (280, 90))
        # Multi-monitor negative origin offset
        self.assertEqual(win_app.compute_centered_rect(-1920, 40, 1920, 1040, 1360, 860), (-1640, 130))
        # Smaller work area clamps to top-left without negative overflow
        self.assertEqual(win_app.compute_centered_rect(0, 24, 1200, 720, 1360, 860), (0, 24))

    def test_tray_tooltip_and_icon_render(self):
        tip_off = tray.format_tooltip({'state': 'off'}, 182.4, '1214')
        self.assertIn('0 CU', tip_off)
        tip_run = tray.format_tooltip({'state': 'ready', 'idle_s': 120, 'idle_stop_min': 10}, 182.4, '1214')
        self.assertIn('8:00', tip_run)
        self.assertIn('182.40 CU', tip_run)
        if tray.HAS_TRAY:
            img = tray.render_tray_icon('ready', 32)
            self.assertEqual(img.size, (32, 32))

    def test_power_guard_classify_and_once_dispatch(self):
        self.assertEqual(power_guard.classify_event(power_guard.WM_QUERYENDSESSION), 'windows_shutdown')
        self.assertEqual(power_guard.classify_event(power_guard.WM_POWERBROADCAST, power_guard.PBT_APMSUSPEND), 'windows_sleep')
        self.assertEqual(power_guard.classify_event(power_guard.CTRL_SHUTDOWN_EVENT), 'console_shutdown')
        self.assertIsNone(power_guard.classify_event(power_guard.WM_POWERBROADCAST, 0x9999))

        fired = []
        pg = power_guard.WindowsPowerGuard(on_event=lambda r: fired.append(r), enabled=True)
        self.assertTrue(pg.dispatch('windows_sleep'))
        self.assertFalse(pg.dispatch('windows_shutdown'))
        self.assertEqual(fired, ['windows_sleep'])
        pg.reset()
        self.assertTrue(pg.dispatch('windows_shutdown'))
        self.assertEqual(fired, ['windows_sleep', 'windows_shutdown'])

    def test_favicon_route_serves_ico(self):
        h = _DummyHandler()
        gateway.serve_static_ui(h, '/favicon.ico')
        self.assertEqual(h.code, 200)
        self.assertEqual(h.headers.get('Content-Type'), 'image/x-icon')
        # Valid ICO magic header: 00 00 01 00
        self.assertEqual(h.wfile.data[:4], b'\x00\x00\x01\x00')

    def test_reticle_icon_multi_size_and_pixels(self):
        try:
            from PIL import Image
            from desktop import icon_gen
        except ImportError:
            self.skipTest('Pillow installed inside desktop/.venv only')
        with tempfile.TemporaryDirectory() as td:
            ico_path = os.path.join(td, 'test.ico')
            icon_gen.generate_ico(ico_path)
            with Image.open(ico_path) as im:
                sizes = set(im.info.get('sizes') or ())
                for want in ((16, 16), (32, 32), (256, 256)):
                    self.assertIn(want, sizes)
            rendered = icon_gen.draw_icon(64)
            cx, cy = 32, 32
            self.assertGreater(rendered.getpixel((cx, cy))[3], 200)

    def test_desktop_notifier_policy_sound_and_force(self):
        events = {'tray': [], 'flash': [], 'sound': []}
        cfg = {'notify_enabled': True, 'notify_sound': True}
        dn = notifier.DesktopNotifier(
            tray_notify_fn=lambda t, m: (events['tray'].append((t, m)) or True),
            flash_fn=lambda force=False: (events['flash'].append(force) or True),
            sound_fn=lambda k: (events['sound'].append(k) or True),
            get_settings_fn=lambda: cfg,
        )
        r1 = dn.notify('ready', 'G4 就绪', 'ok')
        self.assertTrue(r1['desktop_sent'] and r1['flashed'] and r1['sound_played'])
        self.assertEqual(r1['notification']['id'], 1)
        self.assertNotIn('T', r1['notification']['at'])

        # Disabled sound skips chime only
        cfg['notify_sound'] = False
        r2 = dn.notify('allocated', '已抢到', 'booting')
        self.assertTrue(r2['desktop_sent'] and r2['flashed'])
        self.assertFalse(r2['sound_played'])

        # Disabled master skips normal events, force=True still fires test
        cfg['notify_enabled'] = False
        r3 = dn.notify('stopped', '已释放', '0.00 CU')
        self.assertTrue(r3['skipped'])
        r4 = dn.notify('test', '测试', 'hello', force=True, sound_override=True)
        self.assertTrue(r4['desktop_sent'] and r4['flashed'] and r4['sound_played'])
        self.assertEqual(len(events['tray']), 3)
        self.assertEqual(len(events['sound']), 2)

    def test_windows_shortcut_launcher_scripts_crlf_and_bom(self):
        # cmd.exe requires CRLF (\r\n) and NO UTF-8 BOM on .bat files with chcp 65001 + UTF-8 text;
        # bare LF causes cmd.exe seek corruption and instant flash-close without running PowerShell.
        bat_path = os.path.join(ROOT, '创建桌面快捷方式.bat')
        with open(bat_path, 'rb') as f:
            bat_raw = f.read()
        self.assertFalse(bat_raw.startswith(b'\xef\xbb\xbf'), '.bat must not have UTF-8 BOM')
        self.assertGreater(bat_raw.count(b'\r\n'), 0, '.bat must use CRLF line endings')
        self.assertEqual(bat_raw.count(b'\n'), bat_raw.count(b'\r\n'), '.bat must not contain bare LF')

        # PowerShell 5.1 requires UTF-8 BOM for non-ASCII literals in create_shortcut.ps1
        ps1_path = os.path.join(ROOT, 'desktop', 'create_shortcut.ps1')
        with open(ps1_path, 'rb') as f:
            ps1_raw = f.read()
        self.assertTrue(ps1_raw.startswith(b'\xef\xbb\xbf'), 'create_shortcut.ps1 must keep UTF-8 BOM for PS 5.1')
        self.assertEqual(ps1_raw.count(b'\n'), ps1_raw.count(b'\r\n'), 'create_shortcut.ps1 must use CRLF')

        if os.name == 'nt':
            import subprocess
            with tempfile.TemporaryDirectory() as td:
                os.makedirs(os.path.join(td, 'desktop'), exist_ok=True)
                with open(os.path.join(td, 'desktop', 'create_shortcut.ps1'), 'wb') as f:
                    f.write(b'\xef\xbb\xbfWrite-Host "SHORTCUT_BAT_E2E_OK"\r\n')
                test_bat = os.path.join(td, 'run_test.bat')
                with open(test_bat, 'wb') as f:
                    f.write(bat_raw.replace(b'timeout /t 3 >nul', b'rem done'))
                p = subprocess.run(
                    ['cmd.exe', '/c', test_bat],
                    capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=15,
                )
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn('SHORTCUT_BAT_E2E_OK', p.stdout)
                self.assertEqual(p.stderr.strip(), '')


if __name__ == '__main__':
    unittest.main()
