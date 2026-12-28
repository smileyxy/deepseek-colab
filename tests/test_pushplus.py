"""Isolated offline unit & integration tests for PushPlus remote notifications.

Never touches real state/, live 18080, real Colab/PushPlus network endpoints, or user credentials.
"""
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import llm
from core import auth as auth_mod
from core import gateway as admin_gw
from core import pushplus as pp_mod


def _wait_until(pred, timeout=3.0, step=0.01):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(step)
    return bool(pred())


class _FakeResp:
    def __init__(self, body_obj, status=200):
        self.status = status
        self._raw = (json.dumps(body_obj) if isinstance(body_obj, (dict, list)) else str(body_obj)).encode('utf-8')

    def read(self, n=-1):
        return self._raw if n < 0 else self._raw[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestPushPlusCoreAndCards(unittest.TestCase):
    def test_default_events_only_enable_allocated_and_stopped(self):
        evs = pp_mod.normalize_events(None)
        self.assertTrue(evs['allocated'])
        self.assertTrue(evs['stopped'])
        for k in ('ready', 'failed', 'external_g4', 'low_ram', 'schedule_end'):
            self.assertFalse(evs[k], 'event %s must default to False' % k)

    def test_private_token_storage_env_precedence_and_validation(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {'PUSHPLUS_TOKEN': ''}, clear=False):
                st0 = pp_mod.token_status(td)
                self.assertFalse(st0['configured'])
                self.assertEqual(st0['source'], 'none')

                with self.assertRaises(ValueError):
                    pp_mod.save_pushplus_token(td, 'bad token with space')
                with self.assertRaises(ValueError):
                    pp_mod.save_pushplus_token(td, 'short')

                st1 = pp_mod.save_pushplus_token(td, 'DUMMY_PP_TOKEN_1234567890ABCDEF')
                self.assertTrue(st1['configured'])
                self.assertTrue(st1['file_configured'])
                self.assertEqual(st1['source'], 'file')
                self.assertNotIn('DUMMY_PP_TOKEN_1234567890ABCDEF', st1['masked'])
                self.assertTrue(os.path.isfile(pp_mod.pushplus_token_path(td)))

                # Env overrides file cleanly
                with mock.patch.dict(os.environ, {'PUSHPLUS_TOKEN': 'ENV_PP_TOKEN_9876543210FEDCBA'}, clear=False):
                    tok, src = pp_mod.get_pushplus_token(td)
                    self.assertEqual(tok, 'ENV_PP_TOKEN_9876543210FEDCBA')
                    self.assertEqual(src, 'env')

                # Clear deletes file cleanly
                st2 = pp_mod.save_pushplus_token(td, '')
                self.assertFalse(st2['configured'])
                self.assertFalse(st2['file_configured'])
                self.assertFalse(os.path.exists(pp_mod.pushplus_token_path(td)))

    def test_style2_html_card_rendering_escaping_and_redaction(self):
        secret_tok = 'PPTOK_SUPER_SECRET_1234567890'
        title, html_alloc = pp_mod.build_event_card(
            'allocated',
            '已抢到 G4 显卡',
            meta={'source': '定时「工作日」', 'config': 'DeepSeek 1214 · 262K · 看图', 'alloc_s': 42.2},
            extra_secrets=(secret_tok,),
        )
        self.assertIn('DeepSeek-Colab', title)
        self.assertIn('border-left:3px solid #1D4ED8', html_alloc)
        self.assertIn('background:#F8FAFC', html_alloc)
        self.assertIn('DeepSeek 1214 · 262K · 看图', html_alloc)
        self.assertIn('42 秒', html_alloc)

        _, html_stop = pp_mod.build_event_card(
            'stopped',
            'G4 已退租释放',
            meta={'reason': '空闲超时 10 分钟', 'ran_s': 8320, 'cu': 20.56, 'balance': 1737.08},
        )
        self.assertIn('border-left:3px solid #0F766E', html_stop)
        self.assertIn('02:18:40', html_stop)
        self.assertIn('20.56 CU（余额 1737.08 CU）', html_stop)

        # Injection & secret/PII/path redaction check
        fake_win_path = 'C:' + '\\Users\\alice\\secret.txt'
        _, html_fail = pp_mod.build_event_card(
            'failed',
            '<b>XSS</b> 异常',
            meta={
                'reason': f'fail {secret_tok} sk-ds41-ABCDEF123456 user@example.com {fake_win_path}',
                'action': '<script>alert(1)</script> 保留状态',
            },
            extra_secrets=(secret_tok,),
        )
        self.assertNotIn('<script>', html_fail)
        self.assertNotIn('<b>XSS</b>', html_fail)
        self.assertNotIn(secret_tok, html_fail)
        self.assertNotIn('ABCDEF123456', html_fail)
        self.assertNotIn('user@example.com', html_fail)
        self.assertNotIn(fake_win_path, html_fail)
        self.assertIn('[local-path]', html_fail)

        # auth.redact_secrets also scrubs pushplus token query param
        redacted = auth_mod.redact_secrets('GET https://www.pushplus.plus/send?token=abc123456789&title=hi')
        self.assertNotIn('abc123456789', redacted)
        self.assertIn('token=***', redacted)

    def test_send_pushplus_payload_errors_and_dispatcher_retry_dedup(self):
        sent = []

        def fake_urlopen(req, timeout=8.0):
            payload = json.loads(req.data.decode('utf-8'))
            sent.append((req.full_url, payload, timeout))
            if len(sent) == 1:
                raise urllib.error.HTTPError(req.full_url, 503, 'Service Unavailable', {}, None)
            return _FakeResp({'code': 200, 'msg': '请求成功'})

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {'PUSHPLUS_TOKEN': ''}, clear=False):
                pp_mod.save_pushplus_token(td, 'DUMMY_PP_TOKEN_AABBCCDD11223344')
                cfg = {
                    'pushplus_enabled': True,
                    'pushplus_channel': 'webhook',
                    'pushplus_topic': 'ops_group',
                    'pushplus_webhook': 'wh01',
                    'pushplus_events': {'allocated': True, 'stopped': True, 'ready': False},
                }
                logs = []
                disp = pp_mod.PushPlusDispatcher(
                    state_dir_fn=lambda: td,
                    get_settings_fn=lambda: dict(cfg),
                    log_fn=logs.append,
                    urlopen_fn=fake_urlopen,
                    sleep_fn=lambda _s: None,
                )

                # Unsubscribed event ('ready') must NOT send
                self.assertFalse(disp.dispatch_async('ready', '模型就绪'))

                # Subscribed event ('allocated') sends and retries once after 503 -> succeeds
                self.assertTrue(disp.dispatch_async('allocated', '已抢到 G4 显卡', meta={'alloc_s': 15}))
                self.assertTrue(_wait_until(lambda: len(sent) == 2 and (disp.status().get('last') or {}).get('ok') is True))
                url, body, _ = sent[1]
                self.assertEqual(url, pp_mod.PUSHPLUS_ENDPOINT)
                self.assertEqual(body['template'], 'html')
                self.assertEqual(body['channel'], 'webhook')
                self.assertEqual(body['topic'], 'ops_group')
                self.assertEqual(body['webhook'], 'wh01')

                # Immediate duplicate within 15s cooldown is deduplicated
                self.assertFalse(disp.dispatch_async('allocated', '已抢到 G4 显卡', meta={'alloc_s': 15}))

                # Non-retryable code=900 does not leak token
                def bad_token_open(req, timeout=8.0):
                    return _FakeResp({'code': 900, 'msg': '无效token DUMMY_PP_TOKEN_AABBCCDD11223344'})

                bad_res = pp_mod.send_pushplus(
                    'DUMMY_PP_TOKEN_AABBCCDD11223344', 't', '<p>hi</p>', urlopen_fn=bad_token_open
                )
                self.assertFalse(bad_res['ok'])
                self.assertFalse(bad_res['retryable'])
                self.assertEqual(bad_res['code'], 900)
                self.assertNotIn('DUMMY_PP_TOKEN_AABBCCDD11223344', bad_res['message'])


class TestPushPlusGatewayAndManagerIntegration(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = self._td.name
        self._orig = (
            llm.STATE, llm.SESSION, llm.LOG, llm.SETTINGS_FILE,
            dict(llm.SETTINGS), llm.PUSHPLUS, list(llm.ECHO),
        )
        llm.STATE = self.td
        llm.SESSION = os.path.join(self.td, 'session.json')
        llm.LOG = os.path.join(self.td, 'llm.log')
        llm.SETTINGS_FILE = os.path.join(self.td, 'settings.json')
        llm.ECHO[0] = False
        llm.SETTINGS.clear()
        llm.SETTINGS.update(llm.load_settings())
        llm.PUSHPLUS = None

    def tearDown(self):
        (
            llm.STATE, llm.SESSION, llm.LOG, llm.SETTINGS_FILE,
            orig_settings, llm.PUSHPLUS, orig_echo,
        ) = self._orig
        llm.SETTINGS.clear()
        llm.SETTINGS.update(orig_settings)
        llm.ECHO[:] = orig_echo
        self._td.cleanup()

    def test_headless_manager_emits_pushplus_even_when_desktop_notifier_is_none(self):
        dispatched = []
        fake_pp = pp_mod.PushPlusDispatcher(
            state_dir_fn=lambda: self.td,
            get_settings_fn=lambda: dict(llm.SETTINGS),
            urlopen_fn=lambda req, timeout=8.0: (
                dispatched.append(json.loads(req.data.decode('utf-8'))),
                _FakeResp({'code': 200, 'msg': 'ok'}),
            )[1],
            sleep_fn=lambda _s: None,
        )
        llm.PUSHPLUS = fake_pp
        with mock.patch.dict(os.environ, {'PUSHPLUS_TOKEN': ''}, clear=False):
            pp_mod.save_pushplus_token(self.td, 'DUMMY_HEADLESS_TOKEN_11223344')
            llm.save_settings_dict({'pushplus_enabled': True, 'notify_enabled': False})

            mgr = llm.Manager()
            mgr.on_notify = None  # headless serve mode!
            mgr._notify_all(
                'allocated',
                '已抢到 G4 显卡',
                'detail',
                push_event='allocated',
                push_meta={'source': '手动申请', 'config': 'DeepSeek 1214 · 262K · 看图', 'alloc_s': 28},
            )
            # Default settings do NOT enable 'ready', so this must be skipped
            mgr._notify_all('ready', 'G4 模型已就绪', 'detail', push_event='ready')

            self.assertTrue(_wait_until(lambda: len(dispatched) == 1))
            time.sleep(0.05)
            self.assertEqual(len(dispatched), 1)
            self.assertIn('已抢到 G4 显卡', dispatched[0]['title'])
            self.assertIn('手动申请', dispatched[0]['content'])

            # Token MUST NOT be saved inside settings.json
            with open(llm.SETTINGS_FILE, 'r', encoding='utf-8') as f:
                raw_cfg = f.read()
            self.assertNotIn('DUMMY_HEADLESS_TOKEN_11223344', raw_cfg)

    def test_admin_gateway_pushplus_config_test_and_auth_boundary(self):
        class FakeHandler:
            def __init__(self, command='POST', headers=None):
                self.command = command
                self.headers = headers or {}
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

        auth_mgr = auth_mod.AuthManager(self.td, admin_key_override='adm-ds41-TESTADMINKEY00001')
        auth_mgr.ensure_initialized()
        sent_tests = []
        disp = pp_mod.PushPlusDispatcher(
            state_dir_fn=lambda: self.td,
            get_settings_fn=lambda: dict(llm.SETTINGS),
            urlopen_fn=lambda req, timeout=8.0: (
                sent_tests.append(json.loads(req.data.decode('utf-8'))),
                _FakeResp({'code': 200, 'msg': 'ok'}),
            )[1],
        )
        llm.PUSHPLUS = disp
        ctx = {
            'auth': auth_mgr,
            'mgr': llm.Manager(),
            'state_dir': self.td,
            'get_settings': lambda: dict(llm.SETTINGS),
            'save_settings': llm.save_settings_dict,
            'get_pushplus_status': disp.status,
            'save_pushplus_token': lambda tok: pp_mod.save_pushplus_token(self.td, tok),
            'test_pushplus': disp.send_test,
        }

        with mock.patch.dict(os.environ, {'PUSHPLUS_TOKEN': ''}, clear=False):
            # 1. Unauthenticated access MUST be rejected (401)
            h_unauth = FakeHandler('POST', headers={})
            admin_gw.handle_admin_request(
                h_unauth, '/api/admin/pushplus/config', '', b'{"enabled":true}', '127.0.0.1', ctx
            )
            self.assertEqual(h_unauth.status, 401)

            authed_hdrs = {'Authorization': 'Bearer adm-ds41-TESTADMINKEY00001'}

            # 2. Enabling without token MUST fail cleanly with 400
            h_notok = FakeHandler('POST', headers=authed_hdrs)
            admin_gw.handle_admin_request(
                h_notok, '/api/admin/pushplus/config', '', b'{"enabled":true}', '127.0.0.1', ctx
            )
            self.assertEqual(h_notok.status, 400)

            # 3. Save token + channel + topic + custom events
            body_save = json.dumps({
                'enabled': True,
                'token': 'DUMMY_GW_TOKEN_112233445566',
                'channel': 'cp',
                'topic': 'team01',
                'events': {'allocated': True, 'stopped': True, 'failed': True},
            }).encode('utf-8')
            h_save = FakeHandler('POST', headers=authed_hdrs)
            admin_gw.handle_admin_request(h_save, '/api/admin/pushplus/config', '', body_save, '127.0.0.1', ctx)
            self.assertEqual(h_save.status, 200)
            res_save = h_save.json_body()
            self.assertTrue(res_save['ok'])
            pp_st = res_save['pushplus']
            self.assertTrue(pp_st['enabled'])
            self.assertTrue(pp_st['configured'])
            self.assertEqual(pp_st['channel'], 'cp')
            self.assertEqual(pp_st['topic'], 'team01')
            self.assertTrue(pp_st['events']['failed'])
            self.assertFalse(pp_st['events']['ready'])
            self.assertNotIn('DUMMY_GW_TOKEN_112233445566', json.dumps(res_save))

            # 4. Update config with blank token preserves existing token
            h_upd = FakeHandler('POST', headers=authed_hdrs)
            admin_gw.handle_admin_request(
                h_upd, '/api/admin/pushplus/config', '', b'{"enabled":true,"token":"","topic":"team02"}', '127.0.0.1', ctx
            )
            self.assertEqual(h_upd.status, 200)
            self.assertTrue(h_upd.json_body()['pushplus']['configured'])
            self.assertEqual(h_upd.json_body()['pushplus']['topic'], 'team02')

            # 5. Test endpoint sends Style-2 test card using saved token
            h_test = FakeHandler('POST', headers=authed_hdrs)
            admin_gw.handle_admin_request(h_test, '/api/admin/pushplus/test', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h_test.status, 200)
            res_test = h_test.json_body()
            self.assertTrue(res_test['ok'])
            self.assertEqual(len(sent_tests), 1)
            self.assertEqual(sent_tests[0]['token'], 'DUMMY_GW_TOKEN_112233445566')
            self.assertEqual(sent_tests[0]['channel'], 'cp')
            self.assertEqual(sent_tests[0]['topic'], 'team02')
            self.assertNotIn('DUMMY_GW_TOKEN_112233445566', json.dumps(res_test))

            # 6. Clear token disables PushPlus and deletes private file
            h_clr = FakeHandler('POST', headers=authed_hdrs)
            admin_gw.handle_admin_request(h_clr, '/api/admin/pushplus/config', '', b'{"clear_token":true}', '127.0.0.1', ctx)
            self.assertEqual(h_clr.status, 200)
            pp_after = h_clr.json_body()['pushplus']
            self.assertFalse(pp_after['configured'])
            self.assertFalse(pp_after['enabled'])


if __name__ == '__main__':
    unittest.main()
