"""Offline tests for dual-mode Cloudflare Tunnel, headless keyring roundtrip, and Docker/SWAG/Fail2ban configs."""
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import auth, gateway, headless_keyring, ledger, tunnel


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


class _FakeUrlResp:
    def __init__(self, data, headers=None):
        self._buf = io.BytesIO(data)
        self.headers = dict(headers or {'Content-Length': str(len(data))})

    def read(self, n=-1):
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self._buf.close()


class _BufHandler:
    def __init__(self, method='GET', headers=None):
        self.command = method
        self.headers = headers or {}
        self.code = None
        self.resp_headers = {}
        self.wfile = io.BytesIO()

    def send_response(self, code):
        self.code = code

    def send_header(self, k, v):
        self.resp_headers[k] = v

    def end_headers(self):
        pass

    def json_body(self):
        return json.loads(self.wfile.getvalue().decode('utf-8'))


class TestCloudflaredDiscoveryAndDownload(unittest.TestCase):
    def test_find_cloudflared_state_bin_env_and_windows_package_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. state/bin/cloudflared(.exe) found when PATH and standard dirs miss
            managed = tunnel.managed_cloudflared_path(td)
            os.makedirs(os.path.dirname(managed), exist_ok=True)
            with open(managed, 'wb') as f:
                f.write(b'MZ' + b'\x00' * 16)
            if os.name != 'nt':
                os.chmod(managed, 0o755)

            fake_empty_env = {
                'LLM_CLOUDFLARED': '',
                'LOCALAPPDATA': os.path.join(td, 'no_local'),
                'USERPROFILE': os.path.join(td, 'no_user'),
                'ProgramFiles': os.path.join(td, 'no_pf'),
                'ProgramFiles(x86)': os.path.join(td, 'no_pf86'),
                'ProgramData': os.path.join(td, 'no_pd'),
            }
            with mock.patch.dict(os.environ, fake_empty_env, clear=False), \
                 mock.patch.object(tunnel.shutil, 'which', return_value=None):
                self.assertEqual(tunnel.find_cloudflared(td), managed)

                # 2. Explicit LLM_CLOUDFLARED override wins
                override_bin = os.path.join(td, 'custom_cf.exe')
                with open(override_bin, 'wb') as f:
                    f.write(b'MZ' + b'\x00' * 16)
                if os.name != 'nt':
                    os.chmod(override_bin, 0o755)
                with mock.patch.dict(os.environ, {'LLM_CLOUDFLARED': override_bin}, clear=False):
                    self.assertEqual(tunnel.find_cloudflared(td), override_bin)

            # 3. On Windows, WinGet Links dir is discovered when state/bin doesn't exist
            if os.name == 'nt':
                winget_bin = os.path.join(td, 'localapp', 'Microsoft', 'WinGet', 'Links', 'cloudflared.exe')
                os.makedirs(os.path.dirname(winget_bin), exist_ok=True)
                with open(winget_bin, 'wb') as f:
                    f.write(b'MZ' + b'\x00' * 16)
                env_wg = dict(fake_empty_env, LOCALAPPDATA=os.path.join(td, 'localapp'))
                with mock.patch.dict(os.environ, env_wg, clear=False), \
                     mock.patch.object(tunnel.shutil, 'which', return_value=None):
                    self.assertEqual(tunnel.find_cloudflared(os.path.join(td, 'empty_state')), winget_bin)

    def test_release_sha256_parser_and_asset_mapping(self):
        sha_deb = 'a' * 64
        sha_bin = 'b' * 64
        sha_win = 'c' * 64
        sha_win386 = 'd' * 64
        body = (
            'SHA256 Checksums:\n'
            'cloudflared-linux-amd64.deb: %s\n'
            'cloudflared-linux-amd64: %s\n'
            '%s  cloudflared-windows-amd64.exe\n'
            '%s  cloudflared-windows-386.exe\n'
        ) % (sha_deb, sha_bin, sha_win, sha_win386)
        self.assertEqual(tunnel._parse_release_sha256(body, 'cloudflared-linux-amd64'), sha_bin)
        # Must NOT cross newline to pick next line's sha_win386!
        self.assertEqual(tunnel._parse_release_sha256(body, 'cloudflared-windows-amd64.exe'), sha_win)
        self.assertEqual(tunnel._parse_release_sha256(body, 'cloudflared-windows-386.exe'), sha_win386)
        self.assertEqual(tunnel._parse_release_sha256(body, 'cloudflared-darwin-arm64.tgz'), '')

        self.assertEqual(tunnel._cloudflared_asset_info('win32', 'AMD64'), ('cloudflared-windows-amd64.exe', 'cloudflared.exe', 'pe', False))
        self.assertEqual(tunnel._cloudflared_asset_info('linux', 'aarch64'), ('cloudflared-linux-arm64', 'cloudflared', 'elf', False))
        self.assertEqual(tunnel._cloudflared_asset_info('darwin', 'arm64'), ('cloudflared-darwin-arm64.tgz', 'cloudflared', 'macho', True))

    def test_download_cloudflared_verification_fallback_and_tgz(self):
        pe_bytes = b'MZ' + b'\x90' * 4096
        pe_sha = hashlib.sha256(pe_bytes).hexdigest()

        with tempfile.TemporaryDirectory() as td, \
             mock.patch.dict(os.environ, {'LLM_CLOUDFLARED_URL': ''}, clear=False):
            # 1. Happy path via GitHub Releases API (pinned asset URL + SHA256 digest + progress + smoke)
            prog_events = []

            def fake_urlopen_ok(req, timeout=30.0):
                u = req.full_url if hasattr(req, 'full_url') else str(req)
                if 'api.github.com' in u:
                    return _FakeUrlResp(json.dumps({
                        'body': 'cloudflared-windows-amd64.exe: ' + pe_sha,
                        'assets': [{
                            'name': 'cloudflared-windows-amd64.exe',
                            'browser_download_url': 'https://github.com/cloudflare/cloudflared/releases/download/2026.1.0/cloudflared-windows-amd64.exe',
                        }],
                    }).encode('utf-8'))
                self.assertIn('/releases/download/2026.1.0/cloudflared-windows-amd64.exe', u)
                return _FakeUrlResp(pe_bytes)

            with mock.patch.object(tunnel.subprocess, 'run', return_value=mock.Mock(returncode=0, stdout=b'cloudflared version 2026.1.0\n')):
                info = tunnel.download_cloudflared(
                    td,
                    progress_cb=prog_events.append,
                    min_bytes=1024,
                    run_smoke=True,
                    urlopen_fn=fake_urlopen_ok,
                    sys_platform='win32',
                    machine='AMD64',
                )
            self.assertTrue(info['sha256_verified'])
            self.assertEqual(info['sha256'], pe_sha)
            self.assertTrue(os.path.isfile(info['path']))
            self.assertIn('2026.1.0', info['version'])
            self.assertTrue(any(p.get('phase') == 'downloading' and p.get('percent') == 100 for p in prog_events))
            self.assertTrue(any(p.get('phase') == 'done' for p in prog_events))
            # No leftover .tmp files
            bin_files = os.listdir(os.path.join(td, 'bin'))
            self.assertEqual(bin_files, ['cloudflared.exe'])

            # 2. Tampered SHA256 MUST fail and leave no binary / .tmp behind
            td_bad = os.path.join(td, 'bad_sha')
            def fake_urlopen_tampered(req, timeout=30.0):
                u = req.full_url if hasattr(req, 'full_url') else str(req)
                if 'api.github.com' in u:
                    return _FakeUrlResp(json.dumps({
                        'assets': [{
                            'name': 'cloudflared-windows-amd64.exe',
                            'browser_download_url': 'https://github.com/cloudflare/cloudflared/releases/download/2026.1.0/cloudflared-windows-amd64.exe',
                            'digest': 'sha256:' + ('f' * 64),
                        }],
                    }).encode('utf-8'))
                return _FakeUrlResp(pe_bytes)

            with self.assertRaises(RuntimeError) as ctx_sha:
                tunnel.download_cloudflared(
                    td_bad, min_bytes=1024, run_smoke=False,
                    urlopen_fn=fake_urlopen_tampered, sys_platform='win32', machine='AMD64',
                )
            self.assertIn('SHA256', str(ctx_sha.exception))
            self.assertEqual(os.listdir(os.path.join(td_bad, 'bin')), [])

            # 2b. Truncated download (Content-Length mismatch) MUST fail even without SHA256
            td_trunc = os.path.join(td, 'trunc')
            with self.assertRaises(RuntimeError) as ctx_trunc:
                tunnel.download_cloudflared(
                    td_trunc, download_url='https://mirror.example/cf.exe',
                    min_bytes=1024, run_smoke=False,
                    urlopen_fn=lambda req, timeout=30.0: _FakeUrlResp(
                        pe_bytes[:2048], headers={'Content-Length': str(len(pe_bytes))}
                    ),
                    sys_platform='win32', machine='AMD64',
                )
            self.assertIn('下载未完成', str(ctx_trunc.exception))
            self.assertEqual(os.listdir(os.path.join(td_trunc, 'bin')), [])

            # 3. GitHub API rate-limited -> fallback to /releases/latest/download/ succeeds; HTML hijack rejected!
            td_fb = os.path.join(td, 'fallback')
            def fake_urlopen_rate_limited(req, timeout=30.0):
                u = req.full_url if hasattr(req, 'full_url') else str(req)
                if 'api.github.com' in u:
                    raise OSError('HTTP 403 rate limit')
                self.assertEqual(u, tunnel.CLOUDFLARED_LATEST_BASE + 'cloudflared-linux-amd64')
                return _FakeUrlResp(b'\x7fELF' + b'\x00' * 4096)

            info_fb = tunnel.download_cloudflared(
                td_fb, min_bytes=1024, run_smoke=False,
                urlopen_fn=fake_urlopen_rate_limited, sys_platform='linux', machine='x86_64',
            )
            self.assertFalse(info_fb['sha256_verified'])
            self.assertTrue(os.path.isfile(info_fb['path']))

            # HTML error page rejected by magic check
            td_html = os.path.join(td, 'html_err')
            with self.assertRaises(RuntimeError) as ctx_magic:
                tunnel.download_cloudflared(
                    td_html, download_url='https://mirror.example/cf.exe',
                    min_bytes=16, run_smoke=False,
                    urlopen_fn=lambda req, timeout=30.0: _FakeUrlResp(b'<html>502 Bad Gateway</html>' * 10),
                    sys_platform='win32', machine='AMD64',
                )
            self.assertIn('文件头校验失败', str(ctx_magic.exception))
            self.assertEqual(os.listdir(os.path.join(td_html, 'bin')), [])

            # Tiny file rejected by min_bytes
            td_small = os.path.join(td, 'small')
            with self.assertRaises(RuntimeError) as ctx_small:
                tunnel.download_cloudflared(
                    td_small, download_url='https://mirror.example/cf.exe',
                    min_bytes=1024, run_smoke=False,
                    urlopen_fn=lambda req, timeout=30.0: _FakeUrlResp(b'MZ1234'),
                    sys_platform='win32', machine='AMD64',
                )
            self.assertIn('异常过小', str(ctx_small.exception))

            # Non-http(s) custom URL rejected
            with self.assertRaises(RuntimeError):
                tunnel.download_cloudflared(
                    td_small, download_url='file:///C:/Windows/System32/cmd.exe',
                    min_bytes=16, run_smoke=False, sys_platform='win32', machine='AMD64',
                )

            # 4. macOS .tgz safe extraction skips traversal members and verifies Mach-O magic
            td_mac = os.path.join(td, 'macos')
            macho_bytes = b'\xcf\xfa\xed\xfe' + b'\x00' * 4096
            tgz_buf = io.BytesIO()
            with tarfile.open(fileobj=tgz_buf, mode='w:gz') as tf:
                bad_info = tarfile.TarInfo('../evil')
                bad_info.size = 4
                tf.addfile(bad_info, io.BytesIO(b'evil'))
                good_info = tarfile.TarInfo('cloudflared')
                good_info.size = len(macho_bytes)
                tf.addfile(good_info, io.BytesIO(macho_bytes))
            tgz_raw = tgz_buf.getvalue()
            info_mac = tunnel.download_cloudflared(
                td_mac, download_url='https://mirror.example/cloudflared-darwin-arm64.tgz',
                expected_sha256=hashlib.sha256(tgz_raw).hexdigest(),
                min_bytes=1024, run_smoke=False,
                urlopen_fn=lambda req, timeout=30.0: _FakeUrlResp(tgz_raw),
                sys_platform='darwin', machine='arm64',
            )
            self.assertTrue(info_mac['sha256_verified'])
            self.assertFalse(os.path.exists(os.path.join(td_mac, 'evil')))
            self.assertEqual(os.path.getsize(info_mac['path']), len(macho_bytes))

    def test_gateway_toggle_auto_install_and_cancel_auto_start(self):
        with tempfile.TemporaryDirectory() as td:
            auth_mgr = auth.AuthManager(td)
            adm = auth_mgr.ensure_initialized()
            led = ledger.BillingLedger(td)
            gate_evt = threading.Event()
            started_ports = []

            def fake_dl(state_dir, progress_cb=None):
                if progress_cb:
                    progress_cb({'phase': 'downloading', 'downloaded_bytes': 500, 'total_bytes': 1000, 'percent': 50})
                gate_evt.wait(timeout=5.0)
                target = tunnel.managed_cloudflared_path(state_dir)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, 'wb') as f:
                    f.write(b'MZ' + b'\x00' * 16)
                if progress_cb:
                    progress_cb({'phase': 'done', 'downloaded_bytes': 1000, 'total_bytes': 1000, 'percent': 100})
                return {'path': target, 'version': 'cloudflared 2026.1.0', 'size_bytes': 18, 'sha256_verified': True}

            tm = tunnel.CloudflareTunnelManager(td, local_port=18080, download_fn=fake_dl)

            def fake_start_gw(local_port=None):
                started_ports.append(local_port)
                with tm._lock:
                    tm._proc = type('_AliveProc', (), {'poll': lambda self: None})()
                    tm._running = True
                    tm._active_mode = 'gateway'
                    tm._active_url = 'https://demo.trycloudflare.com'
                    tm._install_error = ''
                return tm.status()

            def isolated_find_cf(state_dir=None):
                p = tunnel.managed_cloudflared_path(state_dir)
                return p if (p and os.path.isfile(p)) else None

            class _FakeMgr:
                state = 'off'
                def ready(self):
                    return False
                def status(self):
                    return {'state': 'off', 'allocated': False, 'stages': {}, 'steps': []}

            ctx = {
                'auth': auth_mgr,
                'mgr': _FakeMgr(),
                'ledger': led,
                'tunnel': tm,
                'vmx_fn': lambda *a, **k: (0, ''),
                'sync_vm_keys': lambda: None,
                'port': 18080,
                'host': '127.0.0.1',
            }
            hdrs = {'Authorization': 'Bearer ' + adm}

            with mock.patch.object(tunnel, 'find_cloudflared', side_effect=isolated_find_cf), \
                 mock.patch.object(tm, 'start_gateway', side_effect=fake_start_gw):
                # Toggle ON while missing -> immediately returns installing=True (non-blocking)
                h1 = _BufHandler('POST', hdrs)
                gateway.handle_admin_request(
                    h1, '/api/admin/tunnel/toggle', '',
                    json.dumps({'enable': True, 'mode': 'gateway'}).encode('utf-8'), '127.0.0.1', ctx
                )
                self.assertEqual(h1.code, 200)
                body1 = h1.json_body()
                self.assertTrue(body1['ok'])
                self.assertTrue(body1['installing'])

                # Release download -> auto-starts gateway tunnel!
                gate_evt.set()
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    st = tm.status()
                    if not st['install']['installing'] and st['running']:
                        break
                    time.sleep(0.02)
                st_done = tm.status()
                self.assertTrue(st_done['config']['cloudflared_found'])
                self.assertTrue(st_done['running'])
                self.assertEqual(started_ports, [18080])

                # Explicit install endpoint returns already_installed=True now
                h2 = _BufHandler('POST', hdrs)
                gateway.handle_admin_request(h2, '/api/admin/tunnel/cloudflared/install', '', b'{}', '127.0.0.1', ctx)
                self.assertEqual(h2.code, 200)
                self.assertTrue(h2.json_body()['already_installed'])

            # Also verify stop_gateway() DURING on_before_start() cancels auto_start cleanly!
            td2 = os.path.join(td, 'cancel_case')
            before_entered = threading.Event()
            before_release = threading.Event()
            started2 = []
            def fake_dl2(state_dir, progress_cb=None):
                target = tunnel.managed_cloudflared_path(state_dir)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, 'wb') as f:
                    f.write(b'MZ' + b'\x00' * 16)
                return {'path': target, 'version': 'cloudflared 2026.1.0', 'size_bytes': 18, 'sha256_verified': True}

            def slow_before_cb():
                before_entered.set()
                before_release.wait(timeout=5.0)

            tm2 = tunnel.CloudflareTunnelManager(td2, local_port=18080, download_fn=fake_dl2)
            with mock.patch.object(tunnel, 'find_cloudflared', side_effect=isolated_find_cf), \
                 mock.patch.object(tm2, 'start_gateway', side_effect=lambda local_port=None: started2.append(local_port)):
                tm2.install_cloudflared_async(auto_start=True, local_port=18080, on_before_start=slow_before_cb)
                self.assertTrue(before_entered.wait(timeout=5.0))
                # Stop arrives DURING before_cb() -> MUST cancel auto-start!
                tm2.stop_gateway()
                before_release.set()
                deadline = time.time() + 5.0
                while time.time() < deadline and tm2.status()['install']['installing']:
                    time.sleep(0.02)
                time.sleep(0.05)
                self.assertEqual(started2, [])

            # Also verify stale _install_error clears once binary appears or VM tunnel starts
            td3 = os.path.join(td, 'err_clear')
            tm3 = tunnel.CloudflareTunnelManager(
                td3, local_port=18080,
                download_fn=lambda sd, progress_cb=None: (_ for _ in ()).throw(RuntimeError('network down')),
            )
            with mock.patch.object(tunnel, 'find_cloudflared', side_effect=isolated_find_cf):
                tm3.install_cloudflared_async(auto_start=False)
                deadline = time.time() + 5.0
                while time.time() < deadline and tm3.status()['install']['installing']:
                    time.sleep(0.02)
                self.assertIn('network down', tm3.status()['install']['error'])
                # Starting VM tunnel clears stale download error
                tm3.start_vm(lambda code, timeout=90: (0, 'VM_TUNNEL_URL=https://vm.trycloudflare.com'))
                self.assertEqual(tm3.status()['install']['error'], '')

            # Also verify stop_gateway() + re-arming auto_start=True mid-download still reports progress & launches!
            td4 = os.path.join(td, 'rearm_case')
            rearm_gate = threading.Event()
            rearm_mid = threading.Event()
            started4 = []
            def fake_dl4(state_dir, progress_cb=None):
                if progress_cb:
                    progress_cb({'phase': 'downloading', 'downloaded_bytes': 200, 'total_bytes': 1000, 'percent': 20})
                rearm_mid.set()
                rearm_gate.wait(timeout=5.0)
                if progress_cb:
                    progress_cb({'phase': 'downloading', 'downloaded_bytes': 800, 'total_bytes': 1000, 'percent': 80})
                target = tunnel.managed_cloudflared_path(state_dir)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, 'wb') as f:
                    f.write(b'MZ' + b'\x00' * 16)
                return {'path': target, 'version': 'cloudflared 2026.1.0', 'size_bytes': 18, 'sha256_verified': True}

            tm4 = tunnel.CloudflareTunnelManager(td4, local_port=18080, download_fn=fake_dl4)
            with mock.patch.object(tunnel, 'find_cloudflared', side_effect=isolated_find_cf), \
                 mock.patch.object(tm4, 'start_gateway', side_effect=lambda local_port=None: started4.append(local_port)):
                tm4.install_cloudflared_async(auto_start=True, local_port=18080)
                self.assertTrue(rearm_mid.wait(timeout=5.0))
                tm4.stop_gateway()
                tm4.install_cloudflared_async(auto_start=True, local_port=18081)
                rearm_gate.set()
                deadline = time.time() + 5.0
                while time.time() < deadline and tm4.status()['install']['installing']:
                    time.sleep(0.02)
                self.assertEqual(tm4.status()['install']['progress'].get('percent'), 100)
                self.assertEqual(started4, [18081])


if __name__ == '__main__':
    unittest.main()
