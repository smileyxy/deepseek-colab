"""Offline security tests: dual-privilege auth, cold-start gate, RPM limit, IP ban, Host allowlist, redaction, VM gate."""
import hashlib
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

from core import auth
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


if __name__ == '__main__':
    unittest.main()
