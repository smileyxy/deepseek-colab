"""Offline regression tests for Admin Key management, strict loopback bypass, live CU/h rate alignment,
one-click Google Drive cache upload, desktop shortcut script, and UI polish contracts."""
import io
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(ROOT, 'vm')
for p in (ROOT, VM_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from core import accel, auth, colab_auth, gateway, ledger


class _FakeHandler:
    def __init__(self, command, headers=None, peer='127.0.0.1'):
        self.command = command
        self.headers = dict(headers or {})
        self.client_address = (peer, 54321)
        self.status = None
        self.resp_headers = {}
        self.wfile = io.BytesIO()

    def _peer_ip(self):
        return self.client_address[0]

    def send_response(self, code):
        self.status = code

    def send_header(self, k, v):
        self.resp_headers[k] = v

    def end_headers(self):
        pass

    def json_body(self):
        return json.loads(self.wfile.getvalue().decode('utf-8'))


class TestAdminKeyAndLoopbackBypass(unittest.TestCase):
    def test_admin_key_view_custom_set_rotate_and_bypass_persistence(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = auth.AuthManager(td)
            orig_key = mgr.ensure_initialized()
            info = mgr.get_admin_key_info(include_raw=True)
            self.assertEqual(info['raw_key'], orig_key)
            self.assertTrue(info['local_bypass'])
            self.assertFalse(info['env_override'])

            # Validation rejects short / whitespace keys
            for bad in ('short', '12345678901', 'has space inside 12345'):
                with self.assertRaises(ValueError):
                    mgr.set_admin_key(bad)

            sid_keep, _ = mgr.create_session('127.0.0.1')
            sid_other, _ = mgr.create_session('127.0.0.1')

            # Custom key update keeps active session and invalidates others
            custom = 'MyCustom-AdminKey-2026!'
            mgr.set_admin_key(custom, keep_sid=sid_keep)
            self.assertTrue(mgr.verify_admin_key(custom))
            self.assertFalse(mgr.verify_admin_key(orig_key))
            self.assertIsNotNone(mgr.check_session(sid_keep))
            self.assertIsNone(mgr.check_session(sid_other))
            with open(mgr.admin_key_file, 'r', encoding='utf-8') as f:
                self.assertEqual(f.read().strip(), custom)

            # Rotate generates new adm-ds41- key and keeps active session
            sid_other2, _ = mgr.create_session('127.0.0.1')
            rotated = mgr.rotate_admin_key(keep_sid=sid_keep)
            self.assertTrue(rotated.startswith('adm-ds41-'))
            self.assertTrue(mgr.verify_admin_key(rotated))
            self.assertFalse(mgr.verify_admin_key(custom))
            self.assertIsNotNone(mgr.check_session(sid_keep))
            self.assertIsNone(mgr.check_session(sid_other2))

            # Local bypass defaults True, and explicitly turning OFF persists across restart
            self.assertFalse(mgr.set_local_admin_bypass(False))
            mgr2 = auth.AuthManager(td)
            self.assertFalse(mgr2.get_local_admin_bypass())
            self.assertTrue(mgr2.set_local_admin_bypass(True))
            mgr3 = auth.AuthManager(td)
            self.assertTrue(mgr3.get_local_admin_bypass())

    def test_gateway_loopback_bypass_security_boundaries_and_admin_key_api(self):
        class FakeMgr:
            state = 'off'

            def status(self):
                return {'state': 'off', 'allocated': False}

        class FakeLedger:
            def summary(self, current_balance=None):
                return {}

            def recent_requests(self, limit=20):
                return []

        class FakeTunnel:
            def status(self):
                return {'running': False, 'url': '', 'mode': 'gateway', 'config': {}}

        with tempfile.TemporaryDirectory() as td:
            mgr_auth = auth.AuthManager(td)
            mgr_auth.ensure_initialized()
            ctx = {
                'mgr': FakeMgr(),
                'auth': mgr_auth,
                'ledger': FakeLedger(),
                'tunnel': FakeTunnel(),
                'host': '127.0.0.1',
                'port': 18080,
                'state_dir': td,
                'get_settings': lambda: {'model_gen': '1214', 'engram_mode': 'full', 'images': True, 'draft': True, 'context': 262144, 'uncensor': True},
                'get_layout_info': lambda g, i, c: {'name': 'default', 'SPEED': '105.4'},
                'get_cached_balance': lambda: None,
                'get_orphans': lambda: [],
            }

            # Default is bypass ON: direct loopback auto-authenticates and mints session cookie + CSRF
            h_ok = _FakeHandler('GET', {'Host': '127.0.0.1:18080'}, peer='127.0.0.1')
            gateway.handle_admin_request(h_ok, '/api/admin/session', '', b'', '127.0.0.1', ctx)
            self.assertEqual(h_ok.status, 200)
            body_ok = h_ok.json_body()
            self.assertTrue(body_ok['authenticated'])
            self.assertEqual(body_ok['mode'], 'local_bypass')
            self.assertTrue(body_ok['csrf_token'])
            self.assertIn('ds_admin_sess=', h_ok.resp_headers.get('Set-Cookie', ''))

            # Explicitly turning bypass OFF blocks direct loopback auto-login
            mgr_auth.set_local_admin_bypass(False)
            h0 = _FakeHandler('GET', {'Host': '127.0.0.1:18080'}, peer='127.0.0.1')
            gateway.handle_admin_request(h0, '/api/admin/session', '', b'', '127.0.0.1', ctx)
            self.assertEqual(h0.status, 200)
            self.assertFalse(h0.json_body()['authenticated'])
            mgr_auth.set_local_admin_bypass(True)

            # ANY proxy forwarding header MUST block bypass (even from 127.0.0.1 peer)
            for proxy_hdrs, peer in (
                ({'Host': '127.0.0.1:18080', 'X-Forwarded-For': '203.0.113.5'}, '127.0.0.1'),
                ({'Host': '127.0.0.1:18080', 'CF-Connecting-IP': '203.0.113.5'}, '127.0.0.1'),
                ({'Host': '127.0.0.1:18080', 'x-real-ip': '203.0.113.5'}, '127.0.0.1'),
                ({'Host': '127.0.0.1:18080', 'Forwarded': 'for=203.0.113.5'}, '127.0.0.1'),
                ({'Host': 'ds.example.com'}, '127.0.0.1'),
                ({'Host': '127.0.0.1:18080'}, '192.168.1.99'),
            ):
                h_blk = _FakeHandler('GET', proxy_hdrs, peer=peer)
                gateway.handle_admin_request(h_blk, '/api/admin/session', '', b'', peer, ctx)
                self.assertEqual(h_blk.status, 200)
                self.assertFalse(h_blk.json_body()['authenticated'], 'Expected bypass blocked for %r / %s' % (proxy_hdrs, peer))

            # Admin key endpoints via authenticated session
            sid, csrf = mgr_auth.create_session('127.0.0.1')
            auth_hdrs = {'Cookie': 'ds_admin_sess=' + sid, 'X-CSRF-Token': csrf, 'Host': '127.0.0.1:18080'}

            h_get = _FakeHandler('GET', auth_hdrs)
            gateway.handle_admin_request(h_get, '/api/admin/admin-key', '', b'', '127.0.0.1', ctx)
            self.assertEqual(h_get.status, 200)
            self.assertTrue(h_get.json_body()['raw_key'].startswith('adm-ds41-'))

            h_set = _FakeHandler('POST', auth_hdrs)
            gateway.handle_admin_request(
                h_set, '/api/admin/admin-key/update', '',
                json.dumps({'action': 'set', 'new_key': 'ConsoleSecret#2026'}).encode('utf-8'),
                '127.0.0.1', ctx,
            )
            self.assertEqual(h_set.status, 200)
            self.assertEqual(h_set.json_body()['admin_key']['raw_key'], 'ConsoleSecret#2026')

            h_short = _FakeHandler('POST', auth_hdrs)
            gateway.handle_admin_request(
                h_short, '/api/admin/admin-key/update', '',
                json.dumps({'action': 'set', 'new_key': 'short'}).encode('utf-8'),
                '127.0.0.1', ctx,
            )
            self.assertEqual(h_short.status, 400)

            h_tog = _FakeHandler('POST', auth_hdrs)
            gateway.handle_admin_request(
                h_tog, '/api/admin/admin-key/update', '',
                json.dumps({'action': 'toggle_bypass', 'local_bypass': False}).encode('utf-8'),
                '127.0.0.1', ctx,
            )
            self.assertEqual(h_tog.status, 200)
            self.assertFalse(h_tog.json_body()['admin_key']['local_bypass'])


class TestLiveCURateAndDriveCacheUpload(unittest.TestCase):
    def test_drive_cache_upload_and_gateway_autosave(self):
        fid = '1DriveUploadedCacheFileId0987654321'
        share_url = 'https://drive.google.com/file/d/%s/view?usp=sharing' % fid
        seen_payloads = []

        def fake_runner(py_exe, code, payload=None, timeout=360):
            seen_payloads.append((code, payload))
            return {
                'ok': True,
                'file_id': fid,
                'share_url': share_url,
                'direct_url': 'https://drive.usercontent.google.com/download?id=%s&export=download&confirm=t' % fid,
                'size_bytes': 51200000,
                'reused': False,
                'message': '已上传至 Google 云盘',
            }

        ca = colab_auth.ColabAuthManager(
            colab_exe_fn=lambda: r'C:\Tools\colab.exe',
            find_python_fn=lambda _e=None: r'C:\Tools\python.exe',
            py_runner_fn=fake_runner,
        )

        with tempfile.TemporaryDirectory() as td:
            missing_path = os.path.join(td, 'missing.tgz')
            with self.assertRaises(ValueError):
                ca.upload_build_cache_to_drive(missing_path, fingerprint='abcdef123456')

            tgz_path = os.path.join(td, 'llama-b11963-sm120.tgz')
            with open(tgz_path, 'wb') as f:
                f.write(b'\x1f\x8b\x08\x00' + b'x' * 1024)

            # Call via gateway POST /api/admin/accel/cache-upload
            mgr_auth = auth.AuthManager(td)
            mgr_auth.ensure_initialized()
            sid, csrf = mgr_auth.create_session('127.0.0.1')
            settings_box = {'build_cache': True, 'build_cache_url': ''}

            def _save_settings(upd):
                if 'build_cache_url' in upd:
                    accel.normalize_cache_url(upd['build_cache_url'])
                    settings_box['build_cache_url'] = upd['build_cache_url']
                return dict(settings_box)

            ctx = {
                'mgr': type('M', (), {'state': 'off', 'status': lambda self: {'state': 'off'}})(),
                'auth': mgr_auth,
                'ledger': type('L', (), {'summary': lambda self, **kw: {}, 'recent_requests': lambda self, limit=20: []})(),
                'tunnel': type('T', (), {'status': lambda self: {'running': False, 'url': '', 'mode': 'gateway', 'config': {}}})(),
                'colab_auth': ca,
                'build_cache_tgz': tgz_path,
                'state_dir': td,
                'host': '127.0.0.1',
                'port': 18080,
                'get_settings': lambda: dict(settings_box),
                'save_settings': _save_settings,
                'get_layout_info': lambda g, i, c: {'name': 'default', 'SPEED': '105.4'},
                'get_cached_balance': lambda: None,
                'get_orphans': lambda: [],
                'get_accel_status': lambda: {
                    'hf': accel.hf_token_status(td),
                    'build_cache': accel.local_cache_status(
                        tgz_path,
                        os.path.join(td, 'llama.sha256'),
                        VM_DIR,
                        build_cache_enabled=True,
                        remote_url=settings_box['build_cache_url'],
                    ),
                },
            }
            hdrs = {'Cookie': 'ds_admin_sess=' + sid, 'X-CSRF-Token': csrf}
            h = _FakeHandler('POST', hdrs)
            gateway.handle_admin_request(h, '/api/admin/accel/cache-upload', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h.status, 200)
            resp = h.json_body()
            self.assertTrue(resp['ok'])
            self.assertEqual(resp['url'], share_url)
            self.assertEqual(settings_box['build_cache_url'], share_url)
            self.assertEqual(resp['build_cache']['effective_mode'], 'remote')
            self.assertEqual(len(seen_payloads), 1)
            self.assertIn('googleapis.com/upload/drive/v3/files', seen_payloads[0][0])
            self.assertIn('x-goog-user-project', seen_payloads[0][0])
            self.assertIn('ensure_service_enabled', seen_payloads[0][0])
            self.assertTrue(seen_payloads[0][1].get('repo_root'))

    def test_live_cu_rate_status_and_stop_cloud_ledger_alignment(self):
        had_llm = 'llm' in sys.modules
        import llm

        orig_state = llm.STATE
        orig_log = llm.LOG
        orig_echo = list(llm.ECHO)
        orig_session = llm.SESSION
        orig_ledger = llm.LEDGER
        orig_usage = llm.usage
        orig_colab = llm.colab
        orig_session_alive = llm.session_alive
        orig_pub_py = llm._public_api_colab_py
        try:
            with tempfile.TemporaryDirectory() as td:
                llm.STATE = td
                llm.LOG = os.path.join(td, 'llm.log')
                llm.ECHO[:] = [False]
                llm.SESSION = os.path.join(td, 'session.json')
                llm.LEDGER = ledger.BillingLedger(td)
                llm._public_api_colab_py = lambda: None
                llm.colab = lambda args, timeout=60, stdin=None: (0, 'stopped')
                llm.session_alive = lambda name=llm.NAME: False

                mgr = llm.Manager()
                now = time.time()
                started = now - 3600.0  # 1 hour elapsed
                mgr.state = 'ready'
                mgr.sess = {
                    't0': started,
                    'started': started,
                    'allocated_at': started,
                    'stages': {'allocated': 0.0, 'ready': 10.0},
                    'balance_start': 2000.0,
                    'observed_rate_cu_per_hour': 12.37,
                }
                mgr.live_balance = 1987.63
                mgr.live_cu_rate = 12.40

                # 1. Status prefers actual balance drop over hardcoded 8.9 CU/h
                st = mgr.status()
                self.assertEqual(st['cu_source'], 'balance_delta')
                self.assertTrue(st['cu_rate_live'])
                self.assertAlmostEqual(st['cu'], 12.37, places=1)
                self.assertAlmostEqual(st['cu_rate'], 12.37, places=1)

                # 2. Before balance drops enough, status uses live official rate from usage()
                mgr.live_balance = 2000.0
                st_live = mgr.status()
                self.assertEqual(st_live['cu_source'], 'observed_rate')
                self.assertTrue(st_live['cu_rate_live'])
                self.assertAlmostEqual(st_live['cu_rate'], 12.40, places=2)
                self.assertAlmostEqual(st_live['cu'], 12.40, places=1)

                # 3. stop_cloud() receives post-stop rate=0.0 from usage() -> MUST use observed_rate_cu_per_hour (12.37), NOT 8.9!
                llm.usage = lambda: (1987.63, 0.0)
                llm.save_session(mgr.sess)
                llm.stop_cloud(mgr.sess, 'test ledger alignment')

                rows = llm.LEDGER.list_sessions(limit=5)
                self.assertEqual(len(rows), 1)
                self.assertAlmostEqual(rows[0]['estimated_cu'], 12.37, delta=0.2)
                self.assertAlmostEqual(rows[0]['balance_delta_cu'], 12.37, delta=0.05)
                self.assertAlmostEqual(rows[0]['rate_cu_per_hour'], 12.37, places=2)
        finally:
            llm.STATE = orig_state
            llm.LOG = orig_log
            llm.ECHO[:] = orig_echo
            llm.SESSION = orig_session
            llm.LEDGER = orig_ledger
            llm.usage = orig_usage
            llm.colab = orig_colab
            llm.session_alive = orig_session_alive
            llm._public_api_colab_py = orig_pub_py
            if not had_llm:
                sys.modules.pop('llm', None)

    def test_shortcut_batch_script_and_ui_contracts(self):
        bat_path = os.path.join(ROOT, '创建桌面快捷方式.bat')
        self.assertTrue(os.path.isfile(bat_path))
        with open(bat_path, 'r', encoding='utf-8') as f:
            bat_txt = f.read()
        self.assertIn('create_shortcut.ps1', bat_txt)
        self.assertIn('Bypass', bat_txt)

        with open(os.path.join(ROOT, 'ui', 'index.html'), 'r', encoding='utf-8') as f:
            html = f.read()
        with open(os.path.join(ROOT, 'ui', 'styles.css'), 'r', encoding='utf-8') as f:
            css = f.read()
        with open(os.path.join(ROOT, 'ui', 'app.js'), 'r', encoding='utf-8') as f:
            js = f.read()

        for marker in (
            'id="btn-open-admin-key"',
            'id="admin-key-modal"',
            'id="sw-adm-local-bypass"',
            'id="btn-cache-drive-upload"',
            'data-bench="pelican_bike"',
            'data-bench="pelican_plane"',
            'id="btn-clear-chat"',
            'data-idle-preset="120"',
            'data-idle-preset="180"',
        ):
            self.assertIn(marker, html)
        for marker in (
            'body.desktop-mode .topbar .brand',
            'grid-template-columns: 1fr auto 1fr;',
            'grid-auto-flow: column;',
            'grid-template-rows: repeat(5, auto);',
            '.accel-fb-close',
            '.svg-preview-img',
        ):
            self.assertIn(marker, css)
        for marker in (
            'extractSafeSvg',
            'pelican_bike',
            'pelican_plane',
            '/api/admin/admin-key/update',
            '/api/admin/accel/cache-upload',
            'accel-fb-close',
            'pauseLiveSync',
            'scheduleStreamRender',
            'lastBootSig',
            'lastSchTableSig',
        ):
            self.assertIn(marker, js)

    def test_perf_caching_etag_304_sse_digest_and_queue_defaults(self):
        from core import colab_public_api as pub_api, inference_queue as iq_mod
        from unittest import mock

        # 1. InferenceQueue defaults adapted for 14-concurrent DeepSeek Harness bursts
        q = iq_mod.InferenceQueue()
        self.assertEqual(q.max_queue, 20)
        self.assertEqual(q.queue_timeout_s, 1200.0)

        # 2. ensure_service_enabled retries with x-goog-user-project when prompted
        calls = []

        class _FakeResp:
            def __init__(self, status, body):
                self.status_code = status
                self.ok = 200 <= status < 300
                self.text = json.dumps(body)
                self.reason = 'OK' if self.ok else 'ERR'

        class _FakeSess:
            def post(self, url, headers=None, json=None, timeout=30.0):
                calls.append((url, dict(headers or {})))
                if len(calls) == 1:
                    return _FakeResp(403, {'error': {'message': 'requires a quota project (x-goog-user-project)'}})
                return _FakeResp(200, {'done': True})

        ok = pub_api.ensure_service_enabled(
            _FakeSess(), 'colab-cli-public-api-12345678', pub_api.DRIVE_SERVICE_NAME,
            sleep_fn=lambda _s: None,
        )
        self.assertTrue(ok)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][1].get('x-goog-user-project'), 'colab-cli-public-api-12345678')

        # 3. accel._cached_build_fingerprint hits cache instead of re-hashing vm/ every tick
        accel._FP_CACHE.clear()
        with mock.patch.object(accel.vm_models, 'compute_build_fingerprint', return_value='deadbeef' * 8) as m_fp:
            fp1 = accel._cached_build_fingerprint(VM_DIR)
            fp2 = accel._cached_build_fingerprint(VM_DIR)
            self.assertEqual(fp1, fp2)
            self.assertEqual(m_fp.call_count, 1)

        # 4. BillingLedger caches disk reads and invalidates cleanly on append
        with tempfile.TemporaryDirectory() as td:
            led = ledger.BillingLedger(td)
            led.record_session('s1', 100.0, 200.0, 'done', balance_start=100.0, balance_end=99.0)
            led.record_request('k1', 'ds41', '/v1/chat/completions', 2.0, 200, tokens=100, tok_per_s=50.0, ttft_ms=100.0)
            # Simulate process restart: new BillingLedger warms deque from disk ONCE
            led2 = ledger.BillingLedger(td)
            self.assertEqual(len(led2.list_sessions()), 1)
            self.assertEqual(len(led2.recent_requests()), 1)
            s1 = led2.summary(current_balance=99.0)
            s2 = led2.summary(current_balance=99.0)
            self.assertEqual(s1, s2)
            # Appending invalidates summary & sessions cache immediately
            led2.record_session('s2', 300.0, 400.0, 'done2', balance_start=99.0, balance_end=98.0)
            self.assertEqual(len(led2.list_sessions()), 2)
            self.assertEqual(led2.summary(current_balance=98.0)['sessions_count'], 2)

        # 5. gateway.serve_static_ui returns ETag and 304 Not Modified on matching If-None-Match
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, 'app.js'), 'w', encoding='utf-8') as f:
                f.write('console.log("ok");\n')
            h1 = _FakeHandler('GET', {})
            gateway.serve_static_ui(h1, '/app.js', ui_root=td)
            self.assertEqual(h1.status, 200)
            etag = h1.resp_headers.get('ETag')
            self.assertTrue(etag)
            self.assertGreater(len(h1.wfile.getvalue()), 0)

            h2 = _FakeHandler('GET', {'If-None-Match': etag})
            gateway.serve_static_ui(h2, '/app.js', ui_root=td)
            self.assertEqual(h2.status, 304)
            self.assertEqual(len(h2.wfile.getvalue()), 0)

        # 6. SSE diff digest ignores volatile server_time and off-state idle_s, catches real changes
        st_a = {'server_time': '2026-12-25 10:00:01', 'gpu': {'state': 'off', 'idle_s': 10}, 'balance': 100.0}
        st_b = {'server_time': '2026-12-25 10:00:09', 'gpu': {'state': 'off', 'idle_s': 18}, 'balance': 100.0}
        st_c = {'server_time': '2026-12-25 10:00:10', 'gpu': {'state': 'starting', 'idle_s': 19}, 'balance': 100.0}
        self.assertEqual(gateway._state_diff_digest(st_a), gateway._state_diff_digest(st_b))
        self.assertNotEqual(gateway._state_diff_digest(st_b), gateway._state_diff_digest(st_c))

    def test_desktop_unlock_handshake_no_csrf_mismatch_and_vbs_show_normal(self):
        class FakeMgr:
            state = 'off'
            def status(self):
                return {'state': 'off', 'allocated': False}

        started_calls = []
        with tempfile.TemporaryDirectory() as td:
            mgr_auth = auth.AuthManager(td)
            mgr_auth.ensure_initialized()
            # Explicitly disable browser local bypass -> desktop native window MUST still unlock cleanly!
            mgr_auth.set_local_admin_bypass(False)
            boot_tok = 'desktop-boot-secret-token-xyz123'
            ctx = {
                'mgr': FakeMgr(),
                'auth': mgr_auth,
                'ledger': type('L', (), {'summary': lambda self, **kw: {}, 'recent_requests': lambda self, limit=20: []})(),
                'tunnel': type('T', (), {'status': lambda self: {'running': False, 'url': '', 'mode': 'gateway', 'config': {}}})(),
                'host': '127.0.0.1',
                'port': 18080,
                'desktop_mode': True,
                'desktop_unlock_token': boot_tok,
                'start_async': lambda: started_calls.append(1),
                'save_settings': lambda u: u,
                'get_settings': lambda: {},
                'get_layout_info': lambda g, i, c: {'name': 'default', 'SPEED': '105.4'},
                'get_cached_balance': lambda: None,
                'get_orphans': lambda: [],
            }

            # Proxied or bad token strictly rejected
            h_bad = _FakeHandler('POST', {'Host': '127.0.0.1:18080'})
            gateway.handle_admin_request(h_bad, '/api/admin/desktop-unlock', '', json.dumps({'token': 'wrong'}).encode(), '127.0.0.1', ctx)
            self.assertEqual(h_bad.status, 401)

            h_proxy = _FakeHandler('POST', {'Host': '127.0.0.1:18080', 'X-Forwarded-For': '203.0.113.5'})
            gateway.handle_admin_request(h_proxy, '/api/admin/desktop-unlock', '', json.dumps({'token': boot_tok}).encode(), '127.0.0.1', ctx)
            self.assertEqual(h_proxy.status, 401)

            # Direct loopback desktop unlock sets HttpOnly cookie and returns matching CSRF
            h_ok = _FakeHandler('POST', {'Host': '127.0.0.1:18080'})
            gateway.handle_admin_request(h_ok, '/api/admin/desktop-unlock', '', json.dumps({'token': boot_tok}).encode(), '127.0.0.1', ctx)
            self.assertEqual(h_ok.status, 200)
            csrf = h_ok.json_body()['csrf_token']
            cookie_hdr = h_ok.resp_headers.get('Set-Cookie', '')
            self.assertIn('HttpOnly', cookie_hdr)
            sid_val = cookie_hdr.split(';', 1)[0]

            # Subsequent POST /api/admin/up succeeds (202) with ZERO CSRF mismatch!
            h_up = _FakeHandler('POST', {'Host': '127.0.0.1:18080', 'Cookie': sid_val, 'X-CSRF-Token': csrf})
            gateway.handle_admin_request(h_up, '/api/admin/up', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h_up.status, 202)
            self.assertEqual(len(started_calls), 1)

            # Re-calling desktop-unlock when an HttpOnly cookie already exists preserves the SAME CSRF (no clobber!)
            h_re = _FakeHandler('POST', {'Host': '127.0.0.1:18080', 'Cookie': sid_val})
            gateway.handle_admin_request(h_re, '/api/admin/desktop-unlock', '', json.dumps({'token': boot_tok}).encode(), '127.0.0.1', ctx)
            self.assertEqual(h_re.status, 200)
            self.assertEqual(h_re.json_body()['csrf_token'], csrf)

        # VBS launcher passes window style 1 (SW_SHOWNORMAL, not 0=SW_HIDE), win_app never writes document.cookie
        with open(os.path.join(ROOT, 'DeepSeek-Colab 控制台.vbs'), 'r', encoding='utf-8') as f:
            vbs = f.read()
        self.assertIn(', 1, False', vbs)
        self.assertNotIn(', 0, False', vbs)

        with open(os.path.join(ROOT, 'desktop', 'win_app.py'), 'r', encoding='utf-8') as f:
            wpy = f.read()
        self.assertIn('__DS_DESKTOP_UNLOCK__', wpy)
        self.assertNotIn('document.cookie', wpy)
        self.assertIn('_bring_window_to_front(win, APP_TITLE)', wpy)

        with open(os.path.join(ROOT, 'ui', 'styles.css'), 'r', encoding='utf-8') as f:
            css = f.read()
        self.assertIn('body.kbd-nav .nav-btn:focus-visible', css)

    def test_sliding_session_12h_loopback_bypass_and_no_self_ban(self):
        """After 12h+, active sessions slide TTL, loopback bypass re-mints GET without 401/lockscreen, and 127.0.0.1 is never self-banned."""
        class FakeMgr:
            state = 'off'

            def status(self):
                return {'state': 'off', 'allocated': False}

        with tempfile.TemporaryDirectory() as td:
            mgr_auth = auth.AuthManager(td, session_ttl_s=43200, ban_threshold=5)
            mgr_auth.ensure_initialized()
            ctx = {
                'mgr': FakeMgr(),
                'auth': mgr_auth,
                'ledger': type('L', (), {'summary': lambda self, **kw: {}, 'recent_requests': lambda self, limit=20: []})(),
                'tunnel': type('T', (), {'status': lambda self: {'running': False, 'url': '', 'mode': 'gateway', 'config': {}}})(),
                'host': '127.0.0.1',
                'port': 18080,
                'state_dir': td,
                'save_settings': lambda u: u,
                'get_settings': lambda: {'model_gen': '1214', 'engram_mode': 'full', 'images': True, 'draft': True, 'context': 262144, 'uncensor': True},
                'get_layout_info': lambda g, i, c: {'name': 'default', 'SPEED': '105.4'},
                'get_cached_balance': lambda: None,
                'get_orphans': lambda: [],
            }

            # 1. Sliding session TTL: accessing after 11h extends expires_at & requests Set-Cookie refresh!
            fake_now = [100000.0]
            with mock.patch.object(auth.time, 'time', side_effect=lambda: fake_now[0]):
                sid, csrf = mgr_auth.create_session('127.0.0.1')
                fake_now[0] += 11 * 3600  # 11h later (still valid)
                h_slide = _FakeHandler('GET', {'Host': '127.0.0.1:18080', 'Cookie': 'ds_admin_sess=' + sid})
                gateway.handle_admin_request(h_slide, '/api/admin/state', '', b'', '127.0.0.1', ctx)
                self.assertEqual(h_slide.status, 200)
                self.assertIn('ds_admin_sess=' + sid, h_slide.resp_headers.get('Set-Cookie', ''))
                # Jump another 11h (22h since login!) -> still valid thanks to sliding TTL
                fake_now[0] += 11 * 3600
                self.assertIsNotNone(mgr_auth.check_session(sid))

                # 2. If cookie truly expired (>12h idle) with local_admin_bypass=True:
                #    direct loopback GET /api/admin/state seamlessly re-mints session (200 + Set-Cookie + X-CSRF-Token)
                fake_now[0] += 13 * 3600
                h_exp = _FakeHandler('GET', {'Host': '127.0.0.1:18080', 'Cookie': 'ds_admin_sess=' + sid})
                gateway.handle_admin_request(h_exp, '/api/admin/state', '', b'', '127.0.0.1', ctx)
                self.assertEqual(h_exp.status, 200)
                self.assertIn('ds_admin_sess=', h_exp.resp_headers.get('Set-Cookie', ''))
                self.assertTrue(h_exp.resp_headers.get('X-CSRF-Token'))
                self.assertFalse(mgr_auth.is_ip_banned('127.0.0.1'))

                # 3. Direct loopback POST with expired cookie STILL requires CSRF (401), AND never self-bans 127.0.0.1
                for _ in range(7):
                    h_post = _FakeHandler('POST', {'Host': '127.0.0.1:18080', 'Cookie': 'ds_admin_sess=expired'})
                    gateway.handle_admin_request(h_post, '/api/admin/settings', '', b'{}', '127.0.0.1', ctx)
                    self.assertEqual(h_post.status, 401)
                self.assertFalse(mgr_auth.is_ip_banned('127.0.0.1'))

                # 4. When local_admin_bypass=False, direct loopback GET returns 401 without banning 127.0.0.1
                mgr_auth.set_local_admin_bypass(False)
                for _ in range(7):
                    h_off = _FakeHandler('GET', {'Host': '127.0.0.1:18080', 'Cookie': 'ds_admin_sess=expired'})
                    gateway.handle_admin_request(h_off, '/api/admin/state', '', b'', '127.0.0.1', ctx)
                    self.assertEqual(h_off.status, 401)
                self.assertFalse(mgr_auth.is_ip_banned('127.0.0.1'))
                mgr_auth.set_local_admin_bypass(True)

                # 5. Proxied/external GET /api/admin/state MUST still be blocked (401) and counted toward IP ban!
                for i in range(5):
                    h_ext = _FakeHandler(
                        'GET',
                        {'Host': '127.0.0.1:18080', 'CF-Connecting-IP': '203.0.113.77'},
                        peer='127.0.0.1',
                    )
                    gateway.handle_admin_request(h_ext, '/api/admin/state', '', b'', '203.0.113.77', ctx)
                    self.assertEqual(h_ext.status, 401)
                self.assertTrue(mgr_auth.is_ip_banned('203.0.113.77'))

        # Frontend ui/app.js must silently re-auth ALL methods (GET + POST) on 401, not only isMut
        with open(os.path.join(ROOT, 'ui', 'app.js'), 'r', encoding='utf-8') as f:
            js = f.read()
        self.assertIn('async function trySilentReauth()', js)
        self.assertNotIn('resp.status === 401 && isMut', js)
        self.assertIn("resp.headers.get('X-CSRF-Token')", js)

    def test_boot_steps_order_swap_and_led_matrix_loader_contract(self):
        with open(os.path.join(ROOT, 'ui', 'app.js'), 'r', encoding='utf-8') as f:
            js = f.read()
        with open(os.path.join(ROOT, 'ui', 'styles.css'), 'r', encoding='utf-8') as f:
            css = f.read()
        # Step 5 is build (llama.cpp) and Step 6 is model (138 GB backbone)
        idx_build = js.index("['build', 'llama.cpp b11963 就绪']")
        idx_model = js.index("['model', '骨干分片并发拉取 (138 GB)']")
        self.assertLess(idx_build, idx_model, 'Step 5 (build) must appear before Step 6 (model)')
        self.assertIn('BOOT_LED_SVG', js)
        self.assertIn('BOOT_PARALLEL_KEYS', js)
        self.assertIn("statusTxt = '已跳过'", js)
        self.assertIn('@keyframes dsLedChase', css)
        self.assertIn('.step-loader .led-px', css)
        self.assertIn('prefers-reduced-motion: reduce', css)


if __name__ == '__main__':
    unittest.main()
