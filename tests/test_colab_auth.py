"""Offline unit tests for Colab CLI auth manager, gateway endpoints, 40-item schedule history, and first-launch bootstrap."""
import base64
import datetime as dt
import json
import os
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import auth, colab_auth, gateway, ledger, scheduler


def tearDownModule():
    sys.modules.pop('llm', None)


class _BufWriter:
    def __init__(self):
        self.data = b''

    def write(self, b):
        self.data += b


class _BufHandler:
    def __init__(self, method='GET', headers=None):
        self.command = method
        self.headers = headers or {}
        self.code = None
        self.resp_headers = {}
        self.wfile = _BufWriter()

    def send_response(self, code):
        self.code = code

    def send_header(self, k, v):
        self.resp_headers[k] = v

    def end_headers(self):
        pass

    def json_body(self):
        return json.loads(self.wfile.data.decode('utf-8'))


class TestColabAuthManager(unittest.TestCase):
    def test_decode_id_token_email(self):
        payload = base64.urlsafe_b64encode(json.dumps({'email': 'tester@example.com'}).encode('utf-8')).decode('ascii').rstrip('=')
        tok = 'eyJhbGciOiJSUzI1NiJ9.%s.sig' % payload
        self.assertEqual(colab_auth.decode_id_token_email(tok), 'tester@example.com')
        self.assertEqual(colab_auth.decode_id_token_email('bad-token'), '')
        self.assertEqual(colab_auth.decode_id_token_email(''), '')

    def test_missing_cli_state(self):
        mgr = colab_auth.ColabAuthManager(
            colab_exe_fn=lambda: None,
            find_python_fn=lambda _exe=None: None,
            py_runner_fn=lambda *a, **kw: (_ for _ in ()).throw(AssertionError('should not invoke python when CLI missing')),
        )
        st = mgr.check_status(force=True)
        self.assertFalse(st['cli_installed'])
        self.assertFalse(st['logged_in'])
        self.assertEqual(st['state'], 'missing_cli')
        with self.assertRaises(ValueError):
            mgr.start_login(open_browser=False)

    def test_oauth_flow_status_complete_and_logout(self):
        seen_calls = []
        logged_in = {'v': False}
        opened_urls = []
        authed_balances = []

        def fake_runner(py_exe, code, payload=None, timeout=45):
            seen_calls.append((py_exe, payload or {}))
            if 'authorization_url' in code:
                return {
                    'ok': True,
                    'auth_url': 'https://accounts.google.com/o/oauth2/auth?state=s1',
                    'state': 's1',
                    'code_verifier': 'pkce-verifier-xyz',
                }
            if 'fetch_token' in code:
                if (payload or {}).get('code') != '4/0A-valid-code':
                    return {'ok': False, 'error': '授权码无效或已过期'}
                if (payload or {}).get('code_verifier') != 'pkce-verifier-xyz':
                    return {'ok': False, 'error': 'missing pkce verifier'}
                logged_in['v'] = True
                return {'ok': True, 'email': 'tester@example.com'}
            if 'delete_password' in code:
                logged_in['v'] = False
                return {'ok': True, 'deleted': True}
            # Status check
            if logged_in['v']:
                return {
                    'logged_in': True,
                    'state': 'authenticated',
                    'email': 'tester@example.com',
                    'balance': 420.5,
                    'eligible_gpus': ['G4', 'A100', 'L4'],
                    'has_g4': True,
                    'error': '',
                }
            return {
                'logged_in': False,
                'state': 'logged_out',
                'email': '',
                'balance': None,
                'eligible_gpus': [],
                'has_g4': False,
                'error': '',
            }

        mgr = colab_auth.ColabAuthManager(
            colab_exe_fn=lambda: '/fake/bin/colab',
            find_python_fn=lambda _exe=None: '/fake/venv/python',
            open_browser_fn=lambda url: opened_urls.append(url) or True,
            on_authenticated=lambda bal: authed_balances.append(bal),
            py_runner_fn=fake_runner,
        )

        st0 = mgr.check_status(force=True)
        self.assertTrue(st0['cli_installed'])
        self.assertFalse(st0['logged_in'])
        self.assertEqual(st0['state'], 'logged_out')

        # Completing before starting must raise
        with self.assertRaises(ValueError):
            mgr.complete_login('4/0A-valid-code')

        started = mgr.start_login(open_browser=True)
        self.assertTrue(started['ok'])
        self.assertTrue(started['browser_opened'])
        self.assertEqual(opened_urls, [started['auth_url']])

        # Wrong flow_id rejected
        with self.assertRaises(ValueError):
            mgr.complete_login('4/0A-valid-code', flow_id='caf_wrong')

        # Invalid auth code rejected cleanly without clearing pending flow
        with self.assertRaises(ValueError):
            mgr.complete_login('4/0A-bad', flow_id=started['flow_id'])

        # Valid code (with trailing whitespace) succeeds and passes PKCE verifier
        done = mgr.complete_login('  4/0A-valid-code \n', flow_id=started['flow_id'])
        self.assertTrue(done['ok'])
        self.assertTrue(done['status']['logged_in'])
        self.assertEqual(done['status']['state'], 'authenticated')
        self.assertEqual(done['status']['email'], 'tester@example.com')
        self.assertEqual(done['status']['balance'], 420.5)
        self.assertTrue(done['status']['has_g4'])
        self.assertEqual(authed_balances, [420.5])

        # Logout clears keyring & cached credentials (including cached public_api state)
        out = mgr.logout()
        self.assertTrue(out['ok'])
        self.assertFalse(out['status']['logged_in'])
        self.assertEqual(out['status']['state'], 'logged_out')
        self.assertIsNone(out['status']['balance'])
        self.assertFalse(out['status']['public_api']['configured'])
        self.assertEqual(out['status']['public_api']['quota_project'], '')

    def test_async_install_transitions_from_missing_to_logged_out(self):
        installed = {'v': False}
        on_inst_calls = []

        def fake_install():
            installed['v'] = True
            return True

        def fake_runner(py_exe, code, payload=None, timeout=45):
            return {
                'logged_in': False,
                'state': 'logged_out',
                'email': '',
                'balance': None,
                'eligible_gpus': [],
                'has_g4': False,
                'error': '',
            }

        mgr = colab_auth.ColabAuthManager(
            colab_exe_fn=lambda: '/fake/colab' if installed['v'] else None,
            find_python_fn=lambda _exe=None: '/fake/python' if installed['v'] else None,
            install_fn=fake_install,
            on_installed=lambda: on_inst_calls.append(1),
            py_runner_fn=fake_runner,
        )
        self.assertEqual(mgr.check_status(force=True)['state'], 'missing_cli')
        res = mgr.start_install_async()
        self.assertTrue(res['ok'])
        deadline = time.time() + 3.0
        while time.time() < deadline:
            cur = mgr.get_cached_status()
            if not cur['installing'] and cur['cli_installed']:
                break
            time.sleep(0.02)
        cur = mgr.get_cached_status()
        self.assertTrue(cur['cli_installed'])
        self.assertEqual(cur['state'], 'logged_out')
        self.assertEqual(cur['install_error'], '')
        self.assertEqual(on_inst_calls, [1])

    def test_gateway_colab_auth_routes_and_admin_state(self):
        with tempfile.TemporaryDirectory() as td:
            auth_mgr = auth.AuthManager(td)
            adm = auth_mgr.ensure_initialized()
            led = ledger.BillingLedger(td)
            state_box = {'logged_in': False}

            def fake_runner(py_exe, code, payload=None, timeout=45):
                if 'authorization_url' in code:
                    return {'ok': True, 'auth_url': 'https://accounts.google.com/o/oauth2/auth?x=1', 'code_verifier': 'v1'}
                if 'fetch_token' in code:
                    state_box['logged_in'] = True
                    return {'ok': True, 'email': 'tester@example.com'}
                if 'delete_password' in code:
                    state_box['logged_in'] = False
                    return {'ok': True, 'deleted': True}
                if state_box['logged_in']:
                    return {
                        'logged_in': True, 'state': 'authenticated', 'email': 'tester@example.com',
                        'balance': 100.0, 'eligible_gpus': ['G4'], 'has_g4': True, 'error': '',
                    }
                return {
                    'logged_in': False, 'state': 'logged_out', 'email': '',
                    'balance': None, 'eligible_gpus': [], 'has_g4': False, 'error': '',
                }

            ca = colab_auth.ColabAuthManager(
                colab_exe_fn=lambda: '/fake/colab',
                find_python_fn=lambda _exe=None: '/fake/python',
                install_fn=lambda: True,
                open_browser_fn=lambda url: False,
                py_runner_fn=fake_runner,
            )

            class _FakeMgr:
                state = 'off'
                last_balance = None
                def status(self):
                    return {'state': 'off', 'allocated': False, 'stages': {}, 'steps': []}
                def telemetry(self):
                    return {'vram_segments': [], 'ram_segments': []}
                def get_orphans(self):
                    return []

            ctx = {
                'auth': auth_mgr,
                'mgr': _FakeMgr(),
                'ledger': led,
                'colab_auth': ca,
                'get_colab_auth_status': ca.get_cached_status,
                'get_settings': lambda: {'model_gen': '1214', 'engram_mode': 'full', 'context': 262144},
                'get_layout_info': lambda mg, img, ctx_v: {'name': '262K-vision', 'SPEED': 105.4},
                'get_cached_balance': lambda: 100.0,
                'get_orphans': lambda: [],
                'tunnel': type('T', (), {'status': lambda self: {'running': False, 'url': ''}})(),
                'host': '127.0.0.1',
                'port': 18080,
                'desktop_mode': True,
            }

            hdrs = {'Authorization': 'Bearer ' + adm}

            h1 = _BufHandler('GET', hdrs)
            gateway.handle_admin_request(h1, '/api/admin/colab/status', 'refresh=1', b'', '127.0.0.1', ctx)
            self.assertEqual(h1.code, 200)
            self.assertEqual(h1.json_body()['colab_auth']['state'], 'logged_out')

            st_snap = gateway.build_admin_state(ctx)
            self.assertIn('colab_auth', st_snap)
            self.assertEqual(st_snap['colab_auth']['state'], 'logged_out')

            h2 = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(h2, '/api/admin/colab/login/start', '', b'{"open_browser": true}', '127.0.0.1', ctx)
            self.assertEqual(h2.code, 200)
            fid = h2.json_body()['flow_id']

            h3 = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(
                h3, '/api/admin/colab/login/complete', '',
                json.dumps({'code': '4/0A-demo', 'flow_id': fid}).encode('utf-8'), '127.0.0.1', ctx
            )
            self.assertEqual(h3.code, 200)
            self.assertTrue(h3.json_body()['colab_auth']['logged_in'])

            h4 = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(h4, '/api/admin/colab/logout', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h4.code, 200)
            self.assertFalse(h4.json_body()['colab_auth']['logged_in'])


class TestScheduleHistoryAndBootstrap(unittest.TestCase):
    def test_schedule_public_state_exposes_40_history_and_active_slot_next_window(self):
        with tempfile.TemporaryDirectory() as td:
            class _FakeMgr:
                state = 'off'
                fail_until = 0.0
                def status(self):
                    return {'state': self.state, 'stages': {}, 'active': 0, 'last_error': ''}
                def start_scheduled(self, *a, **kw):
                    self.state = 'starting'
                    return True
                def request_stop(self, *a, **kw):
                    self.state = 'off'

            mgr = _FakeMgr()
            sm = scheduler.ScheduleManager(td, mgr=mgr)
            sm.update_policy({'enabled': True, 'prevent_system_sleep': False})
            slot = sm.upsert_slot({'label': '临时抢卡', 'start_time': '11:45', 'end_time': '21:00', 'repeat': 'once'})

            # Record 45 history entries -> capped at 40 and all 40 returned by get_public_state
            for i in range(45):
                sm._add_history_locked(slot['id'], '临时抢卡', 'updated', '条目 #%d' % i)

            # Trigger active grab during window
            now = dt.datetime(2026, 12, 23, 12, 30)
            sm.tick(now)
            pub = sm.get_public_state(now, mgr_state='starting')
            self.assertEqual(len(pub['history']), 40)
            self.assertEqual(pub['history'][0]['kind'], 'start')
            self.assertIsNotNone(pub['next_window'])
            self.assertTrue(pub['next_window']['active_now'])
            self.assertIn('进行中', pub['next_window']['display_text'])
            self.assertIn('临时抢卡', pub['next_window']['display_text'])

    def test_ensure_local_state_without_colab_cli(self):
        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get('LLM_STATE')
            sys.modules.pop('llm', None)
            try:
                os.environ['LLM_STATE'] = td
                import llm
                ok = llm.ensure_local_state()
                self.assertTrue(ok)
                self.assertTrue(os.path.exists(os.path.join(td, 'api_key')))
                self.assertTrue(os.path.exists(os.path.join(td, 'admin_key')))
                self.assertTrue(os.path.exists(os.path.join(td, 'opencode.json')))
                with open(os.path.join(td, 'api_key'), 'r', encoding='utf-8') as f:
                    self.assertTrue(f.read().strip().startswith('sk-ds41-'))
                with open(os.path.join(td, 'admin_key'), 'r', encoding='utf-8') as f:
                    self.assertTrue(f.read().strip().startswith('adm-ds41-'))
            finally:
                sys.modules.pop('llm', None)
                if old_env is None:
                    os.environ.pop('LLM_STATE', None)
                else:
                    os.environ['LLM_STATE'] = old_env

    def test_windows_uv_appdata_and_trampoline_colab_discovery(self):
        from unittest import mock
        from core import allocator as g4_alloc

        with tempfile.TemporaryDirectory() as td:
            # Case 1: Standard Windows `uv tool install` layout (%APPDATA%\uv\tools\google-colab-cli\Scripts\python.exe)
            appdata = os.path.join(td, 'AppData', 'Roaming')
            uv_scripts = os.path.join(appdata, 'uv', 'tools', 'google-colab-cli', 'Scripts')
            os.makedirs(uv_scripts, exist_ok=True)
            uv_py = os.path.join(uv_scripts, 'python.exe')
            uv_exe = os.path.join(uv_scripts, 'colab.exe')
            with open(uv_py, 'wb') as f:
                f.write(b'MZ')
            with open(uv_exe, 'wb') as f:
                f.write(b'MZ')

            clean_env = {
                'HOME': td, 'USERPROFILE': td, 'APPDATA': appdata,
                'LOCALAPPDATA': os.path.join(td, 'AppData', 'Local'),
                'UV_TOOL_DIR': '', 'UV_TOOL_BIN_DIR': '', 'PIPX_HOME': '', 'PIPX_BIN_DIR': '',
                'LLM_COLAB_PYTHON': '',
            }
            with mock.patch.dict(os.environ, clean_env, clear=False), \
                    mock.patch.object(g4_alloc.shutil, 'which', return_value=None), \
                    mock.patch.object(g4_alloc, '_query_uv_tool_dir', return_value=''):
                self.assertEqual(os.path.normcase(g4_alloc.find_colab_exe() or ''), os.path.normcase(uv_exe))
                self.assertEqual(os.path.normcase(g4_alloc.find_colab_python() or ''), os.path.normcase(uv_py))

            # Case 2: Windows launcher trampoline .exe embedding custom venv python.exe path
            custom_scripts = os.path.join(td, 'CustomTools', 'google-colab-cli', 'Scripts')
            os.makedirs(custom_scripts, exist_ok=True)
            custom_py = os.path.join(custom_scripts, 'python.exe')
            with open(custom_py, 'wb') as f:
                f.write(b'MZ')
            fake_trampoline = os.path.join(td, 'bin', 'colab.exe')
            os.makedirs(os.path.dirname(fake_trampoline), exist_ok=True)
            with open(fake_trampoline, 'wb') as f:
                f.write(b'MZ\x00\x00' + custom_py.encode('utf-8') + b'\x00\x00')
            self.assertEqual(
                os.path.normcase(g4_alloc._extract_python_from_launcher(fake_trampoline) or ''),
                os.path.normcase(custom_py),
            )
            with mock.patch.dict(os.environ, dict(clean_env, APPDATA=os.path.join(td, 'EmptyAppData')), clear=False), \
                    mock.patch.object(g4_alloc.shutil, 'which', return_value=fake_trampoline), \
                    mock.patch.object(g4_alloc, '_query_uv_tool_dir', return_value=''):
                self.assertEqual(
                    os.path.normcase(g4_alloc.find_colab_python(fake_trampoline) or ''),
                    os.path.normcase(custom_py),
                )

            # Case 3: Dynamic `uv tool dir` fallback when static paths miss
            dyn_root = os.path.join(td, 'DynUvTools')
            dyn_py = os.path.join(dyn_root, 'google-colab-cli', 'Scripts', 'python.exe')
            os.makedirs(os.path.dirname(dyn_py), exist_ok=True)
            with open(dyn_py, 'wb') as f:
                f.write(b'MZ')
            with mock.patch.dict(os.environ, dict(clean_env, APPDATA=os.path.join(td, 'EmptyAppData')), clear=False), \
                    mock.patch.object(g4_alloc.shutil, 'which', return_value=None), \
                    mock.patch.object(g4_alloc, '_query_uv_tool_dir', side_effect=lambda bin_dir=False: '' if bin_dir else dyn_root):
                self.assertEqual(
                    os.path.normcase(g4_alloc.find_colab_python() or ''),
                    os.path.normcase(dyn_py),
                )


if __name__ == '__main__':
    unittest.main()
