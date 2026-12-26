"""Offline tests for readable local keys, async sync, live watchdog overrides, agent export, and close UX."""
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(ROOT, 'vm')
for p in (ROOT, VM_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from core import agent_export, auth, gateway, watchdog
from desktop import tray, win_app
import vm_watchdog


def _load_llm():
    import llm
    return llm


def tearDownModule():
    # Ensure test_llm.UnitTests can import llm cleanly with its own temp LLM_STATE/LLM_SESSION
    sys.modules.pop('llm', None)


class _BufHandler:
    def __init__(self, method='POST', headers=None):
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


class _BufWriter:
    def __init__(self):
        self.data = b''

    def write(self, b):
        self.data += b


class TestKeysAndAgentExport(unittest.TestCase):
    def test_readable_local_default_custom_keys_and_rotate(self):
        with tempfile.TemporaryDirectory() as td:
            legacy = os.path.join(td, 'api_key')
            orig_legacy = 'sk-ds41-' + 'a' * 48
            with open(legacy, 'w', encoding='utf-8') as f:
                f.write(orig_legacy + '\n')

            mgr = auth.AuthManager(td, legacy_api_key_file=legacy)
            mgr.ensure_initialized()

            # Default list keeps raw_key hidden
            masked_list = mgr.list_client_keys()
            self.assertEqual(masked_list[0]['id'], 'local-default')
            self.assertTrue(masked_list[0]['has_raw_key'])
            self.assertNotIn('raw_key', masked_list[0])

            # Admin list exposes raw_key for copy/import
            raw_list = mgr.list_client_keys(include_raw=True)
            self.assertEqual(raw_list[0]['raw_key'], orig_legacy)

            # Custom key also stores readable copy locally, never in VM export
            custom = mgr.add_client_key('Cursor', allow_cold_start=False, rpm_limit=30)
            self.assertTrue(custom['raw_key'].startswith('sk-ds41-'))
            fetched = mgr.get_client_key(custom['id'], include_raw=True)
            self.assertEqual(fetched['raw_key'], custom['raw_key'])

            vm_exp = mgr.export_vm_client_keys()
            self.assertNotIn(orig_legacy, json.dumps(vm_exp))
            self.assertNotIn(custom['raw_key'], json.dumps(vm_exp))
            self.assertIn(hashlib.sha256(orig_legacy.encode()).hexdigest(), vm_exp['sha256_hashes'])
            self.assertIn(hashlib.sha256(custom['raw_key'].encode()).hexdigest(), vm_exp['sha256_hashes'])

            # Rotate local-default updates legacy api_key file cleanly
            rotated = mgr.rotate_client_key('local-default')
            self.assertNotEqual(rotated['raw_key'], orig_legacy)
            with open(legacy, 'r', encoding='utf-8') as f:
                self.assertEqual(f.read().strip(), rotated['raw_key'])

    def test_sync_vm_client_keys_async_noop_when_off(self):
        llm = _load_llm()
        mgr = llm.Manager()
        mgr.state = 'off'
        t0 = time.time()
        started = llm.sync_vm_client_keys_async(mgr)
        self.assertFalse(started)
        self.assertLess(time.time() - t0, 0.1)

    def test_rotate_local_default_blocked_while_gpu_running(self):
        with tempfile.TemporaryDirectory() as td:
            mgr_auth = auth.AuthManager(td)
            adm = mgr_auth.ensure_initialized()

            class _RunningMgr:
                state = 'ready'

            ctx = {
                'auth': mgr_auth,
                'mgr': _RunningMgr(),
                'tunnel': type('T', (), {'status': lambda self: {'running': False, 'url': ''}})(),
                'sync_vm_keys': lambda: False,
                'sync_vm_keys_async': lambda: False,
            }
            h = _BufHandler('POST', {'Authorization': 'Bearer ' + adm})
            gateway.handle_admin_request(
                h, '/api/admin/keys/rotate', '', json.dumps({'id': 'local-default'}).encode('utf-8'), '127.0.0.1', ctx
            )
            self.assertEqual(h.code, 409)

    def test_watchdog_idle_disabled_and_live_overrides(self):
        t0 = 1000.0
        # idle_min=0 disables idle timeout even after 5 hours idle
        reason, _ = vm_watchdog.evaluate_triggers(
            t0 + 5 * 3600, t0, 0, 6, 900, 180, True,
            {'inflight': 0, 'last_active_ts': t0 + 10}, t0 + 5 * 3600 - 10, False, True, 0,
        )
        self.assertIsNone(reason)
        # Hard cap still fires
        reason, _ = vm_watchdog.evaluate_triggers(
            t0 + 6 * 3600 + 200, t0, 0, 6, 900, 180, True,
            {'inflight': 0, 'last_active_ts': t0 + 6 * 3600 + 190}, t0 + 6 * 3600 + 190, False, True, 0,
        )
        self.assertEqual(reason, 'hard_cap')
        # Host orphaned dead-man's switch still fires when PC disconnects
        reason, _ = vm_watchdog.evaluate_triggers(
            t0 + 1200, t0, 0, 6, 900, 180, True,
            {'inflight': 0, 'last_active_ts': t0 + 10}, t0 + 100, False, True, 0,
        )
        self.assertEqual(reason, 'host_orphaned')

        # Host heartbeat keeps sending when idle stop is disabled (idle_min <= 0)
        self.assertTrue(watchdog.should_send_host_heartbeat(5000, 4000, idle_s=3600, idle_min=0))
        self.assertFalse(watchdog.should_send_host_heartbeat(4200, 4000, idle_s=3600, idle_min=0))

        # Live runtime overrides file
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, 'watchdog_overrides.json'), 'w', encoding='utf-8') as f:
                json.dump({'idle_min': 0, 'max_hours': 12}, f)
            im, mh = vm_watchdog.load_runtime_overrides(td, 10, 6)
            self.assertEqual(im, 0.0)
            self.assertEqual(mh, 12.0)

    def test_dsh_import_preserves_existing_records_and_siblings(self):
        with tempfile.TemporaryDirectory() as td:
            cred = os.path.join(td, '.credentials.yaml')
            patch = os.path.join(td, 'profiles', 'desktop', 'cordis.patch.yml')
            os.makedirs(os.path.dirname(patch), exist_ok=True)
            with open(cred, 'w', encoding='utf-8') as f:
                f.write(
                    'version: 1\n'
                    'records:\n'
                    '  client-connection/browser-session:\n'
                    '    kind: grant\n'
                    '    payload:\n'
                    '      token: keep-me-intact\n'
                )
            with open(patch, 'w', encoding='utf-8') as f:
                f.write(
                    "- id: custom-keep\n"
                    "  name: '@example/keep'\n\n"
                    "- id: llm-pi-ai\n"
                    "  name: '@deepseek-ai/dsh-llm-pi-ai'\n"
                    "  config:\n"
                    "    providers:\n"
                    "      other-provider:\n"
                    "        displayName: Other\n"
                    "        baseURL: https://other.example.com/v1\n"
                )
            key = 'sk-ds41-' + 'b' * 48
            res = agent_export.import_to_dsh(
                key, 'http://127.0.0.1:18080/v1', model_gen='1214', context_window=262144, images=True, set_default=False, dsh_home=td
            )
            self.assertTrue(res['ok'])
            self.assertEqual(len(res['backup_files']), 2)
            with open(cred, encoding='utf-8') as f:
                cred_txt = f.read()
            self.assertIn('client-connection/browser-session:', cred_txt)
            self.assertIn('token: keep-me-intact', cred_txt)
            self.assertIn('DEEPSEEK_COLAB_API_KEY: "%s"' % key, cred_txt)
            self.assertIn('llm-pi-ai/deepseek-colab:', cred_txt)

            with open(patch, encoding='utf-8') as f:
                patch_txt = f.read()
            self.assertIn('- id: custom-keep', patch_txt)
            self.assertIn('other-provider:', patch_txt)
            self.assertIn('deepseek-colab:', patch_txt)
            self.assertIn('requiresReasoningContentOnAssistantMessages: true', patch_txt)
            self.assertIn('input: [text, image]', patch_txt)
            self.assertIn('defaultMaxTokens: 131072', patch_txt)
            self.assertNotIn('\n          maxTokens:', patch_txt)
            self.assertIn('- id: ds41\n', patch_txt)
            self.assertIn('- id: ds41-max\n', patch_txt)
            self.assertNotIn('deepseek-v4.1-flash-1214', patch_txt)
            self.assertNotIn('agent-default-model', patch_txt)

            # Re-run with set_default=True is idempotent for deepseek-colab and scales defaultMaxTokens for 131K
            agent_export.import_to_dsh(
                key, 'https://ds.example.com/v1', model_gen='1214', context_window=131072, images=False, set_default=True, dsh_home=td
            )
            with open(patch, encoding='utf-8') as f:
                patch_txt2 = f.read()
            self.assertEqual(patch_txt2.count('deepseek-colab:'), 1)
            self.assertIn('- id: agent-default-model', patch_txt2)
            self.assertIn('https://ds.example.com/v1', patch_txt2)
            self.assertIn('defaultMaxTokens: 65536', patch_txt2)
            self.assertNotIn('\n          maxTokens:', patch_txt2)
            self.assertIn('input: [text]', patch_txt2)

    def test_codex_opencode_continue_merge(self):
        with tempfile.TemporaryDirectory() as td:
            key = 'sk-ds41-' + 'c' * 48
            codex_cfg = os.path.join(td, 'config.toml')
            with open(codex_cfg, 'w', encoding='utf-8') as f:
                f.write(
                    'model = "gpt-test"\n'
                    'personality = "pragmatic"\n\n'
                    '[mcp_servers.demo]\n'
                    'url = "https://mcp.example.com"\n'
                )
            agent_export.import_to_codex(key, 'http://127.0.0.1:18080/v1', model_gen='1214', set_default=False, config_path=codex_cfg)
            with open(codex_cfg, encoding='utf-8') as f:
                txt = f.read()
            self.assertIn('model = "gpt-test"', txt)
            self.assertIn('[mcp_servers.demo]', txt)
            self.assertIn('[model_providers.deepseek_colab]', txt)
            self.assertIn('experimental_bearer_token = "%s"' % key, txt)
            self.assertIn('[profiles.deepseek_colab]', txt)

            agent_export.import_to_codex(key, 'http://127.0.0.1:18080/v1', model_gen='1214', set_default=True, config_path=codex_cfg)
            with open(codex_cfg, encoding='utf-8') as f:
                txt2 = f.read()
            self.assertIn('model_provider = "deepseek_colab"', txt2)
            self.assertIn('model = "ds41"', txt2)
            self.assertEqual(txt2.count('[model_providers.deepseek_colab]'), 1)

            oc_global = os.path.join(td, 'opencode.json')
            with open(oc_global, 'w', encoding='utf-8') as f:
                json.dump({'provider': {'existing': {'name': 'Keep'}}}, f)
            agent_export.import_to_opencode(key, 'http://127.0.0.1:18080/v1', state_dir=td, global_config_path=oc_global)
            with open(oc_global, encoding='utf-8') as f:
                oc_data = json.load(f)
            self.assertIn('existing', oc_data['provider'])
            self.assertIn('ds41', oc_data['provider'])
            oc_models = oc_data['provider']['ds41']['models']
            self.assertEqual(sorted(oc_models.keys()), ['ds41', 'ds41-max'])
            self.assertEqual(oc_models['ds41']['limit']['output'], 65536)
            self.assertEqual(oc_models['ds41-max']['limit']['output'], 131072)

            cont_cfg = os.path.join(td, 'continue.json')
            with open(cont_cfg, 'w', encoding='utf-8') as f:
                json.dump({'models': [{'title': 'Other', 'provider': 'openai'}]}, f)
            agent_export.import_to_continue(key, 'http://127.0.0.1:18080/v1', config_path=cont_cfg)
            with open(cont_cfg, encoding='utf-8') as f:
                cont_data = json.load(f)
            self.assertEqual(len(cont_data['models']), 2)
            self.assertIn('[Colab G4]', cont_data['models'][0]['title'])

    def test_stop_cloud_skips_ledger_for_unallocated_start(self):
        llm = _load_llm()
        with tempfile.TemporaryDirectory() as td:
            old_state, old_sess, old_log, old_alive, old_usage, old_ledger = (
                llm.STATE, llm.SESSION, llm.LOG, llm.session_alive, llm.usage, llm.LEDGER
            )
            try:
                llm.STATE = td
                llm.SESSION = os.path.join(td, 'session.json')
                llm.LOG = os.path.join(td, 'llm.log')
                llm.LEDGER = None
                sess = {'name': 'llm-ds41', 't0': time.time() - 600, 'stages': {}}
                llm.save_session(sess)
                llm.session_alive = lambda name=llm.NAME: False
                llm.usage = lambda: (_ for _ in ()).throw(AssertionError('usage must not be called for unallocated cancel'))

                still = llm.stop_cloud(sess, 'start failed')
                self.assertFalse(still)
                self.assertFalse(os.path.exists(llm.SESSION))
                self.assertFalse(os.path.exists(os.path.join(td, 'billing_ledger.jsonl')))
            finally:
                llm.STATE, llm.SESSION, llm.LOG, llm.session_alive, llm.usage, llm.LEDGER = (
                    old_state, old_sess, old_log, old_alive, old_usage, old_ledger
                )

    def test_close_action_exit_and_tray_idle_off_tooltip(self):
        self.assertEqual(win_app.decide_close_action('ready', 'exit', trigger='window', has_tray=True), 'tray')
        self.assertEqual(win_app.decide_close_action('ready', 'exit', trigger='tray_exit', has_tray=True), 'exit')
        tip = tray.format_tooltip({'state': 'ready', 'idle_enabled': False, 'idle_stop_min': 0}, 199.9, '1214')
        self.assertIn('空闲退租已关', tip)
        self.assertIn('199.90 CU', tip)


if __name__ == '__main__':
    unittest.main()
