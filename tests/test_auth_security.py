"""Offline security tests: dual-privilege auth, cold-start gate, RPM limit, IP ban, Host allowlist, redaction, VM gate."""
import datetime as dt
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(ROOT, 'vm')
for p in (ROOT, VM_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from core import auth, gateway, time_utils
import gate


class TestAuthAndSecurity(unittest.TestCase):
    def test_dual_privilege_isolation_and_cold_start_flag(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = auth.AuthManager(td, ban_threshold=5)
            adm = mgr.ensure_initialized()
            self.assertTrue(adm.startswith('adm-ds41-'))
            self.assertTrue(mgr.verify_admin_key(adm))
            # Client key cannot authenticate as admin
            k_no_wake = mgr.add_client_key('external', allow_cold_start=False, rpm_limit=2)
            self.assertFalse(mgr.verify_admin_key(k_no_wake['raw_key']))
            # Admin key is not a client inference key
            self.assertIsNone(mgr.verify_client_key(adm))

            verified = mgr.verify_client_key(k_no_wake['raw_key'])
            self.assertIsNotNone(verified)
            self.assertFalse(verified['allow_cold_start'])
            # RPM limit enforced (2 allowed, 3rd rejected)
            self.assertTrue(mgr.check_and_consume_rpm(verified))
            self.assertTrue(mgr.check_and_consume_rpm(verified))
            self.assertFalse(mgr.check_and_consume_rpm(verified))

            # Exported VM client keys contain ONLY SHA-256 hashes (no raw keys)
            exported = mgr.export_vm_client_keys()
            expect_hash = hashlib.sha256(k_no_wake['raw_key'].encode()).hexdigest()
            self.assertIn(expect_hash, exported['sha256_hashes'])
            self.assertNotIn(k_no_wake['raw_key'], json.dumps(exported))

            # Revoke immediately removes from active list & VM export
            mgr.update_client_key(k_no_wake['id'], enabled=False)
            self.assertIsNone(mgr.verify_client_key(k_no_wake['raw_key']))
            self.assertNotIn(expect_hash, mgr.export_vm_client_keys()['sha256_hashes'])

    def test_session_cookie_csrf(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = auth.AuthManager(td)
            sid, csrf = mgr.create_session('127.0.0.1')
            self.assertIsNotNone(mgr.check_session(sid, require_csrf=False))
            self.assertIsNone(mgr.check_session(sid, csrf_token='wrong', require_csrf=True))
            self.assertIsNotNone(mgr.check_session(sid, csrf_token=csrf, require_csrf=True))
            mgr.delete_session(sid)
            self.assertIsNone(mgr.check_session(sid))

    def test_ip_bruteforce_ban_and_security_log(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = auth.AuthManager(td, ban_threshold=5, ban_window_s=60, ban_duration_s=900)
            for _ in range(4):
                self.assertFalse(mgr.record_auth_failure('203.0.113.9', '/v1/models', 'bad_key'))
            self.assertTrue(mgr.record_auth_failure('203.0.113.9', '/v1/models', 'bad_key'))
            self.assertTrue(mgr.is_ip_banned('203.0.113.9'))
            with open(mgr.security_log_file, 'r', encoding='utf-8') as f:
                log_txt = f.read()
            self.assertIn('[AUTH-FAIL] ip=203.0.113.9 path=/v1/models', log_txt)
            self.assertIn('[AUTH-BAN] ip=203.0.113.9', log_txt)

    def test_trusted_proxy_anti_spoofing_and_host_allowlist(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = auth.AuthManager(td, allowed_hosts=['ds.example.com'], trust_proxy=True)
            # Untrusted public IP cannot spoof X-Forwarded-For
            self.assertEqual(mgr.real_client_ip('198.51.100.5', {'X-Forwarded-For': '1.2.3.4'}), '198.51.100.5')
            # Trusted Docker/loopback proxy can forward CF-Connecting-IP
            self.assertEqual(mgr.real_client_ip('172.18.0.5', {'CF-Connecting-IP': '198.51.100.77'}), '198.51.100.77')
            # Host header checks
            self.assertTrue(mgr.host_allowed('127.0.0.1:18080', loopback_only=True))
            self.assertTrue(mgr.host_allowed('ds.example.com', loopback_only=True))
            self.assertFalse(mgr.host_allowed('evil-rebind.attacker', loopback_only=True))
            mgr.set_dynamic_host('abc-123.trycloudflare.com')
            self.assertTrue(mgr.host_allowed('abc-123.trycloudflare.com', loopback_only=True))

    def test_redact_secrets_and_security_headers(self):
        sample = 'Authorization: Bearer mytok123 sk-ds41-abcdef123456 adm-ds41-xyz987654 hf_1234567890abcdef eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.abc user@example.com'
        red = auth.redact_secrets(sample)
        for leak in ('mytok123', 'abcdef123456', 'xyz987654', '1234567890abcdef', 'eyJzdWIi', 'user@example.com'):
            self.assertNotIn(leak, red)
        hdrs = auth.security_headers(is_html=True)
        self.assertIn('noindex', hdrs['X-Robots-Tag'])
        self.assertIn('Content-Security-Policy', hdrs)

    def test_vm_gate_multi_key_and_activity(self):
        with tempfile.TemporaryDirectory() as td:
            master = os.path.join(td, 'key')
            ckeys = os.path.join(td, 'client_keys.json')
            act = os.path.join(td, 'activity.json')
            with open(master, 'w', encoding='utf-8') as f:
                f.write('sk-master-001\n')
            client_tok = 'sk-client-999'
            with open(ckeys, 'w', encoding='utf-8') as f:
                f.write(json.dumps({'sha256_hashes': [hashlib.sha256(client_tok.encode()).hexdigest()]}))
            gate.MASTER_KEY_FILE = master
            gate.CLIENT_KEYS_FILE = ckeys
            gate.ACTIVITY_FILE = act
            gs = gate.GateState()
            self.assertTrue(gs.is_authorized('sk-master-001'))
            self.assertTrue(gs.is_authorized(client_tok))
            self.assertFalse(gs.is_authorized('sk-bad'))
            gs.enter_request()
            self.assertEqual(gs.inflight, 1)
            gs.leave_request()
            self.assertEqual(gs.inflight, 0)
            with open(act, 'r', encoding='utf-8') as f:
                self.assertEqual(json.load(f)['total_requests'], 1)
            fwd = gate.rebuild_head('POST /v1/chat/completions HTTP/1.1', [('Authorization', 'Bearer ' + client_tok), ('Host', 'x')], 'sk-master-001').decode()
            self.assertIn('Authorization: Bearer sk-master-001', fwd)
            self.assertNotIn(client_tok, fwd)

    def test_log_retention_pruning_and_manual_clear_preserves_bans(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. Timestamp parsing & line/rotation pruning
            self.assertEqual(time_utils.parse_beijing_line_ts('2026-12-20 08:30:00 ok'), dt.datetime(2026, 12, 20, 8, 30, 0))
            self.assertEqual(time_utils.parse_beijing_line_ts('2026-12-20T00:30:00Z ok'), dt.datetime(2026, 12, 20, 8, 30, 0))
            self.assertIsNone(time_utils.parse_beijing_line_ts('  continuation line without ts'))

            now_dt = dt.datetime(2026, 12, 23, 15, 0, 0)
            log_path = os.path.join(td, 'sample.log')
            rot_path = log_path + '.1'
            with open(log_path, 'w', encoding='utf-8') as f:
                f.write(
                    '2026-12-10 10:00:00 old beijing line\n'
                    '  old continuation\n'
                    '2026-12-15T23:59:59 old iso line\n'
                    '2026-12-20 12:00:00 fresh beijing line\n'
                    '  fresh continuation\n'
                    '2026-12-22T18:00:00Z fresh utc line\n'
                )
            with open(rot_path, 'w', encoding='utf-8') as f:
                f.write('2026-12-01 00:00:00 ancient rotated\n')
            old_epoch = (now_dt - dt.timedelta(days=10)).replace(tzinfo=time_utils.BEIJING_TZ).timestamp()
            os.utime(rot_path, (old_epoch, old_epoch))

            removed = time_utils.prune_log_file(log_path, retention_days=7, now_dt=now_dt)
            self.assertEqual(removed, 4)  # 3 expired lines + 1 stale .1 file
            self.assertFalse(os.path.exists(rot_path))
            with open(log_path, 'r', encoding='utf-8') as f:
                kept = f.read()
            self.assertNotIn('old beijing line', kept)
            self.assertNotIn('old continuation', kept)
            self.assertNotIn('old iso line', kept)
            self.assertIn('fresh beijing line', kept)
            self.assertIn('fresh continuation', kept)
            self.assertIn('fresh utc line', kept)

            # Fresh .1 backup within retention window is preserved
            with open(rot_path, 'w', encoding='utf-8') as f:
                f.write('2026-12-22 10:00:00 recent rotated\n')
            fresh_epoch = (now_dt - dt.timedelta(days=1)).replace(tzinfo=time_utils.BEIJING_TZ).timestamp()
            os.utime(rot_path, (fresh_epoch, fresh_epoch))
            self.assertEqual(time_utils.prune_log_file(log_path, retention_days=7, now_dt=now_dt), 0)
            self.assertTrue(os.path.exists(rot_path))

            # 2. Security log pruning and manual clear preserve active IP bans
            mgr = auth.AuthManager(td, ban_threshold=5, ban_window_s=60, ban_duration_s=900)
            for _ in range(5):
                mgr.record_auth_failure('203.0.113.42', '/v1/models', 'bad_key')
            self.assertTrue(mgr.is_ip_banned('203.0.113.42'))

            with open(mgr.security_log_file, 'r', encoding='utf-8') as f:
                orig_sec = f.read()
            with open(mgr.security_log_file, 'w', encoding='utf-8') as f:
                f.write('2026-12-01 09:00:00 [AUTH-FAIL] ip=198.51.100.1 path=/ reason=old\n' + orig_sec)
            mgr._recent_events.append({'at': '2026-12-01 09:00:00', 'kind': 'AUTH-FAIL', 'ip': '198.51.100.1', 'path': '/', 'reason': 'old'})

            pruned_sec = mgr.prune_security_log(retention_days=7, now_dt=time_utils.now_beijing_naive())
            self.assertGreaterEqual(pruned_sec, 1)
            self.assertTrue(mgr.is_ip_banned('203.0.113.42'))
            self.assertFalse(any(e['ip'] == '198.51.100.1' for e in mgr.security_summary()['recent_events']))

            mgr.clear_security_logs()
            self.assertTrue(mgr.is_ip_banned('203.0.113.42'))
            sec_sum = mgr.security_summary()
            self.assertEqual(sec_sum['recent_events'], [])
            self.assertTrue(any(b['ip'] == '203.0.113.42' for b in sec_sum['active_bans']))
            with open(mgr.security_log_file, 'r', encoding='utf-8') as f:
                self.assertEqual(f.read(), '')

    def test_gateway_desktop_mode_and_log_admin_endpoints(self):
        class FakeHandler:
            def __init__(self, command, headers):
                self.command = command
                self.headers = headers
                self.status = None
                self.resp_headers = {}
                self.wfile = io.BytesIO()

            def send_response(self, code):
                self.status = code

            def send_header(self, k, v):
                self.resp_headers[k] = v

            def end_headers(self):
                pass

            def json_body(self):
                return json.loads(self.wfile.getvalue().decode('utf-8'))

        class FakeMgr:
            state = 'off'

            def status(self):
                return {'state': 'off', 'allocated': False}

            def ready(self):
                return False

        class FakeLedger:
            def summary(self, current_balance=None):
                return {'sessions_count': 0}

            def recent_requests(self, limit=20):
                return []

        class FakeTunnel:
            def status(self):
                return {'running': False, 'url': '', 'mode': 'gateway', 'config': {}}

        with tempfile.TemporaryDirectory() as td:
            mgr_auth = auth.AuthManager(td)
            mgr_auth.ensure_initialized()
            sid, csrf = mgr_auth.create_session('127.0.0.1')
            cleared = []
            ctx = {
                'mgr': FakeMgr(),
                'auth': mgr_auth,
                'ledger': FakeLedger(),
                'tunnel': FakeTunnel(),
                'host': '127.0.0.1',
                'port': 18080,
                'desktop_mode': True,
                'get_settings': lambda: {'model_gen': '1214', 'engram_mode': 'full', 'images': True, 'draft': True, 'context': 262144, 'uncensor': True, 'log_retention_days': 14},
                'get_layout_info': lambda g, i, c: {'name': 'default', 'SPEED': '105.4'},
                'get_cached_balance': lambda: None,
                'get_orphans': lambda: [],
                'read_logs': lambda n: ['2026-12-23 14:00:00 hello'],
                'clear_logs': lambda target: (cleared.append(target) or {'ok': True, 'target': target}),
            }

            st_desktop = gateway.build_admin_state(ctx)
            self.assertTrue(st_desktop['desktop_mode'])
            ctx['desktop_mode'] = False
            self.assertFalse(gateway.build_admin_state(ctx)['desktop_mode'])

            cookie_hdr = {'Cookie': 'ds_admin_sess=' + sid, 'X-CSRF-Token': csrf}
            h_get = FakeHandler('GET', cookie_hdr)
            gateway.handle_admin_request(h_get, '/api/admin/logs', '', b'', '127.0.0.1', ctx)
            self.assertEqual(h_get.status, 200)
            self.assertEqual(h_get.json_body()['retention_days'], 14)

            h_clr = FakeHandler('POST', cookie_hdr)
            gateway.handle_admin_request(h_clr, '/api/admin/logs/clear', '', b'{"target":"local"}', '127.0.0.1', ctx)
            self.assertEqual(h_clr.status, 200)
            self.assertEqual(cleared, ['local'])

            h_bad = FakeHandler('POST', cookie_hdr)
            gateway.handle_admin_request(h_bad, '/api/admin/logs/clear', '', b'{"target":"bogus"}', '127.0.0.1', ctx)
            self.assertEqual(h_bad.status, 400)

    def test_llm_log_retention_and_clear_isolated(self):
        had_llm = 'llm' in sys.modules
        import llm

        orig_state = llm.STATE
        orig_log = llm.LOG
        orig_sf = llm.SETTINGS_FILE
        orig_settings = dict(llm.SETTINGS)
        orig_auth = llm.AUTH
        try:
            with tempfile.TemporaryDirectory() as td:
                llm.STATE = td
                llm.LOG = os.path.join(td, 'llm.log')
                llm.SETTINGS_FILE = os.path.join(td, 'settings.json')
                llm.AUTH = None

                now_dt = time_utils.now_beijing_naive()
                old_ts = (now_dt - dt.timedelta(days=10)).strftime(time_utils.STANDARD_FMT)
                fresh_ts = now_dt.strftime(time_utils.STANDARD_FMT)

                with open(llm.LOG, 'w', encoding='utf-8') as f:
                    f.write('%s old\n%s fresh\n' % (old_ts, fresh_ts))
                with open(llm.LOG + '.1', 'w', encoding='utf-8') as f:
                    f.write('old rotated\n')
                sec_path = os.path.join(td, 'security.log')
                with open(sec_path, 'w', encoding='utf-8') as f:
                    f.write('%s [AUTH-FAIL] old\n%s [AUTH-FAIL] fresh\n' % (old_ts, fresh_ts))

                saved = llm.save_settings_dict({'log_retention_days': 3})
                self.assertEqual(saved['log_retention_days'], 3)
                with self.assertRaises(ValueError):
                    llm.save_settings_dict({'log_retention_days': 0})

                res = llm.prune_all_logs(retention_days=3, now_dt=now_dt)
                self.assertEqual(res['retention_days'], 3)
                with open(llm.LOG, 'r', encoding='utf-8') as f:
                    txt = f.read()
                self.assertNotIn('old', txt)
                self.assertIn('fresh', txt)
                with open(sec_path, 'r', encoding='utf-8') as f:
                    stxt = f.read()
                self.assertNotIn('old', stxt)
                self.assertIn('fresh', stxt)

                llm.clear_logs('local')
                self.assertFalse(os.path.exists(llm.LOG + '.1'))
                with open(llm.LOG, 'r', encoding='utf-8') as f:
                    self.assertEqual(f.read(), '')

                llm.clear_logs('security')
                with open(sec_path, 'r', encoding='utf-8') as f:
                    self.assertEqual(f.read(), '')

                # Also exercise prune_all_logs when llm.AUTH is initialized
                with open(sec_path, 'w', encoding='utf-8') as f:
                    f.write('%s [AUTH-FAIL] old2\n%s [AUTH-FAIL] fresh2\n' % (old_ts, fresh_ts))
                res2 = llm.prune_all_logs(retention_days=3, now_dt=now_dt)
                self.assertGreaterEqual(res2['security'], 1)
                with open(sec_path, 'r', encoding='utf-8') as f:
                    stxt2 = f.read()
                self.assertNotIn('old2', stxt2)
                self.assertIn('fresh2', stxt2)
        finally:
            llm.STATE = orig_state
            llm.LOG = orig_log
            llm.SETTINGS_FILE = orig_sf
            llm.SETTINGS.clear()
            llm.SETTINGS.update(orig_settings)
            llm.AUTH = orig_auth
            if not had_llm:
                sys.modules.pop('llm', None)


if __name__ == '__main__':
    unittest.main()
