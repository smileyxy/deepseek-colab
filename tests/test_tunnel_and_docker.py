"""Offline tests for dual-mode Cloudflare Tunnel, headless keyring roundtrip, and Docker/SWAG/Fail2ban configs."""
import os
import re
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import headless_keyring, tunnel


class TestTunnelKeyringAndDeploy(unittest.TestCase):
    def test_gateway_tunnel_token_never_in_argv(self):
        argv, env_upd = tunnel.build_gateway_cloudflared_cmd('cloudflared', 18080, token='secret-tok-123', domain='ds.example.com')
        self.assertNotIn('secret-tok-123', ' '.join(argv))
        self.assertEqual(env_upd.get('TUNNEL_TOKEN'), 'secret-tok-123')
        q_argv, q_env = tunnel.build_gateway_cloudflared_cmd('cloudflared', 18080)
        self.assertIn('http://127.0.0.1:18080', q_argv)
        self.assertEqual(q_env, {})

    def test_vm_tunnel_script_contains_quick_and_named(self):
        sc_q = tunnel.build_vm_tunnel_start_cmd('', '', 18080)
        self.assertIn('VM_TUNNEL_URL=', sc_q)
        self.assertIn('vm_tunnel.pid', sc_q)
        sc_n = tunnel.build_vm_tunnel_start_cmd('tok-abc', 'ds.example.com', 18080)
        self.assertIn('env["TUNNEL_TOKEN"]', sc_n)

    def test_headless_keyring_encrypted_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = os.path.join(td, 'auth.bundle')
            target = os.path.join(td, 'colab_keyring.json')
            n_exp = headless_keyring.export_colab_auth(
                bundle,
                store_data={'google-colab-cli\x00oauth2': '{"refresh_token":"rt-test-123"}'},
                passphrase='strong-test-passphrase',
            )
            self.assertEqual(n_exp, 1)
            with open(bundle, 'r', encoding='utf-8') as f:
                raw_bundle = f.read()
            self.assertNotIn('rt-test-123', raw_bundle, 'exported bundle must be encrypted when passphrase given')
            with self.assertRaises(ValueError):
                headless_keyring.import_colab_auth(bundle, target_keyring_path=target, passphrase='wrong')
            n_imp = headless_keyring.import_colab_auth(bundle, target_keyring_path=target, passphrase='strong-test-passphrase')
            self.assertEqual(n_imp, 1)
            fk = headless_keyring.FileKeyring(path=target)
            self.assertEqual(fk.get_password('google-colab-cli', 'oauth2'), '{"refresh_token":"rt-test-123"}')

    def test_docker_swag_and_fail2ban_configs(self):
        with open(os.path.join(ROOT, 'Dockerfile'), 'r', encoding='utf-8') as f:
            df = f.read()
        self.assertIn('python:3.12-slim', df)
        self.assertIn('tini', df)
        self.assertIn('core.headless_keyring.FileKeyring', df)
        self.assertIn('/healthz', df)

        with open(os.path.join(ROOT, 'docker-compose.yml'), 'r', encoding='utf-8') as f:
            dc = f.read()
        self.assertIn('stop_grace_period: 45s', dc)
        self.assertIn('STOP_VM_ON_EXIT', dc)
        self.assertIn('no-new-privileges:true', dc)

        with open(os.path.join(ROOT, 'deploy', 'swag', 'deepseek-colab.subdomain.conf.sample'), 'r', encoding='utf-8') as f:
            swag = f.read()
        self.assertIn('location ^~ /v1/', swag)
        self.assertIn('proxy_buffering off;', swag)
        self.assertIn('proxy_read_timeout 3600s;', swag)
        self.assertIn('authelia-location.conf', swag)
        self.assertIn('auth_basic_user_file', swag)
        self.assertIn('X-Robots-Tag', swag)
        self.assertIn('location = /robots.txt', swag)

        # Verify Fail2ban regex matches our gateway log format
        with open(os.path.join(ROOT, 'deploy', 'swag', 'fail2ban', 'filter.d', 'deepseek-colab.conf'), 'r', encoding='utf-8') as f:
            f2b = f.read()
        m = re.search(r'failregex\s*=\s*(.+)', f2b)
        self.assertIsNotNone(m)
        pat = m.group(1).replace('<HOST>', r'(?:\d{1,3}\.){3}\d{1,3}')
        self.assertRegex('2026-12-22T15:40:12 [AUTH-FAIL] ip=203.0.113.41 path=/v1/models reason=bad_key', pat)
        self.assertRegex('2026-12-22T15:40:14 [AUTH-BAN] ip=203.0.113.41 path=/api/admin/login reason=bad action=banned', pat)


if __name__ == '__main__':
    unittest.main()
