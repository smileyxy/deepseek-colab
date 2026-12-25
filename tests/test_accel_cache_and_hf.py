"""Offline unit tests for cold-start acceleration: slim llama.cpp build cache, Google Drive/HTTPS URL, and read-only HF_TOKEN."""
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(ROOT, 'vm')
for p in (ROOT, VM_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import models as vm_models
from core import accel, auth, gateway


class _FakeResp:
    def __init__(self, data, headers=None):
        self._data = data
        self.headers = headers or {}

    def read(self, n=-1):
        return self._data if n < 0 else self._data[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestColdStartAcceleration(unittest.TestCase):
    def test_gdrive_and_https_url_normalization_and_probe(self):
        # Google Drive share URL variants -> direct download URL
        fid = '1AbCdEfGhIjKlMnOpQrStUvWxYz012345'
        expect = 'https://drive.usercontent.google.com/download?id=%s&export=download&confirm=t' % fid
        for variant in (
            'https://drive.google.com/file/d/%s/view?usp=sharing' % fid,
            'https://drive.google.com/file/d/%s/view?usp=drive_link' % fid,
            'https://drive.google.com/open?id=%s' % fid,
            'https://drive.google.com/uc?export=download&id=%s' % fid,
            expect,
        ):
            direct, kind = accel.normalize_cache_url(variant)
            self.assertEqual(direct, expect)
            self.assertEqual(kind, 'gdrive')

        # Generic HTTPS (GitHub Release / R2) preserved verbatim
        gh = 'https://github.com/example/repo/releases/download/v1/llama-b11963-sm120.tgz'
        self.assertEqual(accel.normalize_cache_url(gh), (gh, 'https'))
        self.assertEqual(accel.normalize_cache_url(''), ('', ''))

        # Invalid URLs rejected
        for bad in (
            'http://example.com/llama.tgz',
            'ftp://example.com/llama.tgz',
            'https://drive.google.com/drive/folders/abc',
            "https://example.com/a'b.tgz",
            'https://example.com/has space.tgz',
        ):
            with self.assertRaises(ValueError):
                accel.normalize_cache_url(bad)

        # Probe valid gzip with Content-Range size
        ok_res = accel.test_cache_url(
            'https://drive.google.com/file/d/%s/view?usp=sharing' % fid,
            urlopen_fn=lambda req, timeout=15: _FakeResp(
                b'\x1f\x8b\x08\x00' + b'\x00' * 28,
                headers={'Content-Range': 'bytes 0-31/33554432'},
            ),
        )
        self.assertTrue(ok_res['ok'])
        self.assertEqual(ok_res['kind'], 'gdrive')
        self.assertEqual(ok_res['size_bytes'], 33554432)
        self.assertIn('32.0 MB', ok_res['message'])

        # Probe HTML error page (unshared Google Drive file) gives actionable hint
        html_res = accel.test_cache_url(
            'https://drive.google.com/file/d/%s/view' % fid,
            urlopen_fn=lambda req, timeout=15: _FakeResp(b'<!DOCTYPE html><html>Sign in</html>'),
        )
        self.assertFalse(html_res['ok'])
        self.assertIn('知道链接的任何人可查看', html_res['message'])

        # Probe HTTP 404
        def _raise_404(req, timeout=15):
            raise urllib.error.HTTPError(req.full_url, 404, 'Not Found', {}, None)

        err_res = accel.test_cache_url(gh, urlopen_fn=_raise_404)
        self.assertFalse(err_res['ok'])
        self.assertIn('404', err_res['message'])

    def test_hf_token_private_storage_precedence_and_whoami_test(self):
        fake_tok = 'hf_FAKE0123456789'
        env_tok = 'hf_ENV9876543210'
        old_env = os.environ.pop('HF_TOKEN', None)
        try:
            with tempfile.TemporaryDirectory() as td:
                st0 = accel.hf_token_status(td)
                self.assertFalse(st0['configured'])
                self.assertEqual(st0['source'], 'none')

                with self.assertRaises(ValueError):
                    accel.save_hf_token(td, 'bad token with spaces')

                st1 = accel.save_hf_token(td, fake_tok)
                self.assertTrue(st1['configured'])
                self.assertEqual(st1['source'], 'file')
                self.assertTrue(st1['file_configured'])
                self.assertNotIn(fake_tok, json.dumps(st1))
                self.assertEqual(accel.get_hf_token(td), (fake_tok, 'file'))

                # Explicit env var takes precedence without erasing file
                os.environ['HF_TOKEN'] = env_tok
                st_env = accel.hf_token_status(td)
                self.assertEqual(st_env['source'], 'env')
                self.assertEqual(accel.get_hf_token(td), (env_tok, 'env'))
                del os.environ['HF_TOKEN']

                # Test connectivity: read token, write token warning, 401 failure
                r_read = accel.test_hf_token(
                    state_dir=td,
                    urlopen_fn=lambda req, timeout=12: _FakeResp(
                        json.dumps({'name': 'alice', 'auth': {'accessToken': {'role': 'read'}}}).encode('utf-8')
                    ),
                )
                self.assertTrue(r_read['ok'])
                self.assertEqual(r_read['username'], 'alice')
                self.assertIn('防限流', r_read['message'])

                r_write = accel.test_hf_token(
                    candidate_token=fake_tok,
                    urlopen_fn=lambda req, timeout=12: _FakeResp(
                        json.dumps({'name': 'bob', 'auth': {'accessToken': {'role': 'write'}}}).encode('utf-8')
                    ),
                )
                self.assertTrue(r_write['ok'])
                self.assertIn('只读', r_write['message'])

                def _raise_401(req, timeout=12):
                    raise urllib.error.HTTPError(req.full_url, 401, 'Unauthorized', {}, None)

                r_401 = accel.test_hf_token(candidate_token=fake_tok, urlopen_fn=_raise_401)
                self.assertFalse(r_401['ok'])
                self.assertIn('401', r_401['message'])

                # Clear file token
                st2 = accel.save_hf_token(td, '')
                self.assertFalse(st2['configured'])
                self.assertFalse(st2['file_configured'])
        finally:
            if old_env is not None:
                os.environ['HF_TOKEN'] = old_env
            else:
                os.environ.pop('HF_TOKEN', None)

    def test_vm_scripts_slim_cache_and_abi_checks(self):
        with open(os.path.join(VM_DIR, 'build.sh'), 'r', encoding='utf-8') as f:
            bsh = f.read()
        with open(os.path.join(VM_DIR, 'serve.sh'), 'r', encoding='utf-8') as f:
            ssh = f.read()

        # System CUDA libraries are no longer bundled into llama_built.tgz
        self.assertNotIn('cp -a /usr/local/cuda/lib64/', bsh)
        self.assertIn('.build_fingerprint', bsh)
        self.assertIn('/content/secrets/build_cache_url', bsh)
        self.assertIn('drive.usercontent.google.com/download', bsh)
        self.assertIn('ldd "$tmpd/llama-server"', bsh)
        self.assertIn('--version', bsh)
        self.assertIn('restored from cache', bsh)
        # serve.sh exposes system /usr/local/cuda/lib64 on LD_LIBRARY_PATH
        self.assertIn('/usr/local/cuda/lib64', ssh)
        # build.sh disables llama-server embedded WebUI (avoids shallow-clone b1 HF asset fetch failure)
        self.assertIn('-DLLAMA_BUILD_UI=OFF', bsh)
        self.assertIn('-DLLAMA_USE_PREBUILT_UI=OFF', bsh)
        self.assertIn('-DLLAMA_BUILD_NUMBER=11963', bsh)
        # Retry idempotency: resets dirty patched tree and clears stale build/timeline before re-deploy
        self.assertIn('git -C "$S" checkout -- .', bsh)
        self.assertIn('git -C "$S" clean -fdx', bsh)
        self.assertIn('rm -rf "$S/build"', bsh)
        with open(os.path.join(VM_DIR, 'boot.sh'), 'r', encoding='utf-8') as f:
            boot_sh = f.read()
        self.assertIn('"$R/timeline.txt"', boot_sh)
        self.assertIn('"$R/build.txt"', boot_sh)

    def test_boot_cmd_clears_stale_timeline_and_hardens_ssh_key(self):
        import llm
        cmd = llm.boot_cmd("CTX='262144'")
        self.assertIn('rm -f res/timeline.txt res/build.txt', cmd)
        with tempfile.TemporaryDirectory() as td:
            kpath = os.path.join(td, 'id_ed25519')
            with open(kpath, 'w', encoding='utf-8') as f:
                f.write('dummy-key\n')
            self.assertTrue(llm.harden_ssh_key_permissions(kpath))
            self.assertFalse(llm.harden_ssh_key_permissions(os.path.join(td, 'missing')))

    def test_local_cache_status_modes(self):
        want_fp = vm_models.compute_build_fingerprint(VM_DIR)
        with tempfile.TemporaryDirectory() as td:
            tgz = os.path.join(td, 'llama.tgz')
            sha = os.path.join(td, 'llama.sha256')

            st_pending = accel.local_cache_status(tgz, sha, VM_DIR, build_cache_enabled=True, remote_url='')
            self.assertEqual(st_pending['effective_mode'], 'pending')
            self.assertFalse(st_pending['local_exists'])

            with open(tgz, 'wb') as f:
                f.write(b'\x1f\x8b' + b'0' * 1024)
            with open(sha, 'w', encoding='utf-8') as f:
                f.write('0' * 64 + '\n')
            st_stale = accel.local_cache_status(tgz, sha, VM_DIR, build_cache_enabled=True, remote_url='')
            self.assertTrue(st_stale['local_stale'])
            self.assertFalse(st_stale['local_valid'])

            with open(sha, 'w', encoding='utf-8') as f:
                f.write(want_fp + '\n')
            st_local = accel.local_cache_status(tgz, sha, VM_DIR, build_cache_enabled=True, remote_url='')
            self.assertEqual(st_local['effective_mode'], 'local')
            self.assertTrue(st_local['local_valid'])

            st_remote = accel.local_cache_status(
                tgz, sha, VM_DIR, build_cache_enabled=True,
                remote_url='https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz012345/view?usp=sharing',
            )
            self.assertEqual(st_remote['effective_mode'], 'remote')
            self.assertEqual(st_remote['remote_kind'], 'gdrive')

            st_off = accel.local_cache_status(tgz, sha, VM_DIR, build_cache_enabled=False, remote_url=st_remote['remote_url'])
            self.assertEqual(st_off['effective_mode'], 'disabled')

    def test_llm_bundle_redaction_and_skip_local_upload_when_remote_url_set(self):
        had_llm = 'llm' in sys.modules
        import llm

        orig_state = llm.STATE
        orig_log = llm.LOG
        orig_echo = list(llm.ECHO)
        orig_key = llm.KEY_FILE
        orig_sf = llm.SETTINGS_FILE
        orig_tgz = llm.BUILD_CACHE_TGZ
        orig_sha = llm.BUILD_CACHE_SHA
        orig_settings = dict(llm.SETTINGS)
        orig_auth = llm.AUTH
        orig_cache = dict(llm._cache)
        orig_colab = llm.colab
        old_env = os.environ.pop('HF_TOKEN', None)
        try:
            with tempfile.TemporaryDirectory() as td:
                llm.STATE = td
                llm.LOG = os.path.join(td, 'llm.log')
                llm.ECHO[:] = [False]
                llm.KEY_FILE = os.path.join(td, 'api_key')
                llm.SETTINGS_FILE = os.path.join(td, 'settings.json')
                llm.BUILD_CACHE_TGZ = os.path.join(td, 'cache', 'llama.tgz')
                llm.BUILD_CACHE_SHA = os.path.join(td, 'cache', 'llama.sha256')
                llm.AUTH = None
                llm._cache.clear()
                with open(llm.KEY_FILE, 'w', encoding='utf-8') as f:
                    f.write('sk-test-master-001\n')

                # Save file-based HF token & Google Drive build cache URL
                fake_tok = 'hf_FAKE0123456789'
                accel.save_hf_token(td, fake_tok)
                fid = '1AbCdEfGhIjKlMnOpQrStUvWxYz012345'
                gdrive_share = 'https://drive.google.com/file/d/%s/view?usp=sharing' % fid
                llm.save_settings_dict({'build_cache': True, 'build_cache_url': gdrive_share})

                # File-based HF token is redacted from logs
                self.assertNotIn(fake_tok, llm.redact('Authorization: Bearer ' + fake_tok))

                # Bundle carries 0600 secrets/hf_hdr and normalized secrets/build_cache_url
                bundle = os.path.join(td, 'bundle.tgz')
                llm.build_bundle(bundle)
                with tarfile.open(bundle, 'r:gz') as tf:
                    names = {m.name: m.mode for m in tf.getmembers()}
                    self.assertIn('secrets/hf_hdr', names)
                    self.assertIn('secrets/build_cache_url', names)
                    self.assertEqual(names['secrets/hf_hdr'], 0o600)
                    self.assertEqual(names['secrets/build_cache_url'], 0o600)
                    self.assertEqual(tf.extractfile('secrets/hf_hdr').read().decode().strip(), 'Authorization: Bearer ' + fake_tok)
                    self.assertEqual(
                        tf.extractfile('secrets/build_cache_url').read().decode().strip(),
                        'https://drive.usercontent.google.com/download?id=%s&export=download&confirm=t' % fid,
                    )

                # When build_cache_url is configured, host skips synchronous local colab upload
                os.makedirs(os.path.dirname(llm.BUILD_CACHE_TGZ), exist_ok=True)
                with open(llm.BUILD_CACHE_TGZ, 'wb') as f:
                    f.write(b'\x1f\x8b1234')
                with open(llm.BUILD_CACHE_SHA, 'w', encoding='utf-8') as f:
                    f.write(vm_models.compute_build_fingerprint(llm.VM_DIR) + '\n')

                upload_calls = []
                llm.colab = lambda args, timeout=60: (upload_calls.append(args) or (0, ''))
                mgr = llm.Manager()
                mgr._maybe_upload_build_cache()
                self.assertEqual(upload_calls, [])

                # Clearing build_cache_url restores local upload
                llm.save_settings_dict({'build_cache_url': ''})
                mgr._maybe_upload_build_cache()
                self.assertEqual(len(upload_calls), 2)
        finally:
            llm.STATE = orig_state
            llm.LOG = orig_log
            llm.ECHO[:] = orig_echo
            llm.KEY_FILE = orig_key
            llm.SETTINGS_FILE = orig_sf
            llm.BUILD_CACHE_TGZ = orig_tgz
            llm.BUILD_CACHE_SHA = orig_sha
            llm.SETTINGS.clear()
            llm.SETTINGS.update(orig_settings)
            llm.AUTH = orig_auth
            llm._cache.clear()
            llm._cache.update(orig_cache)
            llm.colab = orig_colab
            if old_env is not None:
                os.environ['HF_TOKEN'] = old_env
            else:
                os.environ.pop('HF_TOKEN', None)
            if not had_llm:
                sys.modules.pop('llm', None)

    def test_gateway_accel_endpoints(self):
        class FakeHandler:
            def __init__(self, command, headers):
                self.command = command
                self.headers = headers
                self.status = None
                self.wfile = io.BytesIO()

            def send_response(self, code):
                self.status = code

            def send_header(self, k, v):
                pass

            def end_headers(self):
                pass

            def json_body(self):
                return json.loads(self.wfile.getvalue().decode('utf-8'))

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

        old_env = os.environ.pop('HF_TOKEN', None)
        try:
            with tempfile.TemporaryDirectory() as td:
                mgr_auth = auth.AuthManager(td)
                mgr_auth.ensure_initialized()
                sid, csrf = mgr_auth.create_session('127.0.0.1')
                settings_box = {'model_gen': '1214', 'engram_mode': 'full', 'images': True, 'draft': True, 'context': 262144, 'uncensor': True, 'build_cache': True, 'build_cache_url': ''}

                def _save_settings(upd):
                    if 'build_cache_url' in upd:
                        accel.normalize_cache_url(upd['build_cache_url'])
                        settings_box['build_cache_url'] = upd['build_cache_url']
                    return dict(settings_box)

                def _get_accel():
                    return {
                        'hf': accel.hf_token_status(td),
                        'build_cache': accel.local_cache_status(
                            os.path.join(td, 'cache', 'llama.tgz'),
                            os.path.join(td, 'cache', 'llama.sha256'),
                            VM_DIR,
                            build_cache_enabled=True,
                            remote_url=settings_box['build_cache_url'],
                        ),
                    }

                ctx = {
                    'mgr': FakeMgr(),
                    'auth': mgr_auth,
                    'ledger': FakeLedger(),
                    'tunnel': FakeTunnel(),
                    'host': '127.0.0.1',
                    'port': 18080,
                    'state_dir': td,
                    'get_settings': lambda: dict(settings_box),
                    'save_settings': _save_settings,
                    'get_layout_info': lambda g, i, c: {'name': 'default', 'SPEED': '105.4'},
                    'get_cached_balance': lambda: None,
                    'get_orphans': lambda: [],
                    'get_accel_status': _get_accel,
                    'test_hf_token': lambda tok='': {'ok': True, 'username': 'tester', 'message': 'ok'},
                    'test_cache_url': lambda url='': {'ok': True, 'kind': 'gdrive', 'message': 'gzip ok'},
                }
                hdrs = {'Cookie': 'ds_admin_sess=' + sid, 'X-CSRF-Token': csrf}

                # Save HF token -> never returned raw in state
                fake_tok = 'hf_FAKE0123456789'
                h1 = FakeHandler('POST', hdrs)
                gateway.handle_admin_request(h1, '/api/admin/accel/hf-token', '', json.dumps({'token': fake_tok}).encode(), '127.0.0.1', ctx)
                self.assertEqual(h1.status, 200)
                self.assertTrue(h1.json_body()['hf']['configured'])
                state_json = json.dumps(gateway.build_admin_state(ctx))
                self.assertNotIn(fake_tok, state_json)

                # Test HF token endpoint
                h2 = FakeHandler('POST', hdrs)
                gateway.handle_admin_request(h2, '/api/admin/accel/hf-token/test', '', b'{}', '127.0.0.1', ctx)
                self.assertEqual(h2.status, 200)
                self.assertTrue(h2.json_body()['ok'])

                # Save Google Drive cache URL & reject http://
                h3 = FakeHandler('POST', hdrs)
                gateway.handle_admin_request(
                    h3, '/api/admin/accel/cache-url', '',
                    json.dumps({'url': 'https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz012345/view'}).encode(),
                    '127.0.0.1', ctx,
                )
                self.assertEqual(h3.status, 200)
                self.assertEqual(h3.json_body()['build_cache']['effective_mode'], 'remote')

                h_bad = FakeHandler('POST', hdrs)
                gateway.handle_admin_request(h_bad, '/api/admin/accel/cache-url', '', b'{"url":"http://bad.example.com/a.tgz"}', '127.0.0.1', ctx)
                self.assertEqual(h_bad.status, 400)

                # Test cache URL endpoint
                h4 = FakeHandler('POST', hdrs)
                gateway.handle_admin_request(h4, '/api/admin/accel/cache-url/test', '', b'{"url":""}', '127.0.0.1', ctx)
                self.assertEqual(h4.status, 200)
                self.assertTrue(h4.json_body()['ok'])
        finally:
            if old_env is not None:
                os.environ['HF_TOKEN'] = old_env
            else:
                os.environ.pop('HF_TOKEN', None)


if __name__ == '__main__':
    unittest.main()
