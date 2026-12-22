"""Offline tests for Windows desktop close-protection, tray tooltip formatting, and power-guard event dispatch."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import power_guard
from desktop import tray, win_app


class TestDesktopAndPowerGuard(unittest.TestCase):
    def test_close_protection_state_machine(self):
        self.assertEqual(win_app.decide_close_action('off', 'ask'), 'exit')
        self.assertEqual(win_app.decide_close_action('off', 'tray'), 'exit')
        self.assertEqual(win_app.decide_close_action('ready', 'ask'), 'ask')
        self.assertEqual(win_app.decide_close_action('starting', 'ask'), 'ask')
        self.assertEqual(win_app.decide_close_action('ready', 'tray'), 'tray')
        self.assertEqual(win_app.decide_close_action('ready', 'stop_exit'), 'stop_exit')

    def test_tray_tooltip_and_icon_render(self):
        tip_off = tray.format_tooltip({'state': 'off'}, 182.4, '1214')
        self.assertIn('0 CU', tip_off)
        tip_run = tray.format_tooltip({'state': 'ready', 'idle_s': 120, 'idle_stop_min': 10}, 182.4, '1214')
        self.assertIn('8:00', tip_run)
        self.assertIn('182.4 CU', tip_run)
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


if __name__ == '__main__':
    unittest.main()
