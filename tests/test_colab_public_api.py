"""Offline unit tests for Colab Public API LRO client, zero-gcloud free GCP quota project
initializer, strict no-legacy-fallback guard, future CLI 1.0 auto-delegation, and gateway API.

Strictly offline: uses only fake HTTP sessions and isolated temporary directories.
"""
import base64
import io
import json
import os
import tempfile
import threading
import unittest
import uuid
from unittest import mock

from core import allocator as g4_allocator
from core import auth as auth_mod
from core import colab_public_api as pub_api
from core import gateway


class _FakeResp:
    def __init__(self, status_code=200, payload=None, text=None, reason='OK', headers=None):
        self.status_code = int(status_code)
        self.ok = 200 <= self.status_code < 300
        self.reason = reason
        self.headers = dict(headers or {})
        if text is not None:
            self.text = text
        elif payload is not None:
            self.text = json.dumps(payload, ensure_ascii=False)
        else:
            self.text = ''


class _FakeSession:
    def __init__(self, responder):
        self._responder = responder
        self.calls = []
        self.credentials = None

    def request(self, method, url, **kwargs):
        self.calls.append((method.upper(), url, kwargs))
        return self._responder(method.upper(), url, kwargs)

    def get(self, url, **kwargs):
        return self.request('GET', url, **kwargs)

    def post(self, url, **kwargs):
        return self.request('POST', url, **kwargs)


class _TooManyErr(Exception):
    pass


class _ReqErr(Exception):
    def __init__(self, msg, request=None, response=None, response_body=''):
        super().__init__(msg)
        self.request = request
        self.response = response
        self.status_code = getattr(response, 'status_code', 500)
        self.response_body = response_body


class TestPublicApiConfigPersistence(unittest.TestCase):
    def test_config_roundtrip_validation_and_081_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, 'public_api.json')
            cli_path = os.path.join(tmp, 'settings.json')
            with open(cli_path, 'w', encoding='utf-8') as f:
                json.dump({'enable_update_check': True, 'use_public_api': False}, f)

            with self.assertRaises(ValueError):
                pub_api.validate_project_id('INVALID_PROJECT!')

            with mock.patch.object(pub_api, '_cli_supports_native_quota_project', return_value=False):
                pub_api.save_public_api_config(
                    'colab-cli-public-api-abcd1234',
                    enabled=True,
                    public_api_supported=True,
                    config_path=pub_path,
                    cli_settings_path=cli_path,
                )

            # In 0.8.1 mode, settings.json keeps use_public_api=False so plain 0.8.1 CLI won't 403
            with open(cli_path, 'r', encoding='utf-8') as f:
                cli_saved = json.load(f)
            self.assertEqual(cli_saved.get('quota_project'), 'colab-cli-public-api-abcd1234')
            self.assertFalse(cli_saved.get('use_public_api', False))

            # Simulate 0.8.1 daily update-check stripping unknown fields from settings.json
            with open(cli_path, 'w', encoding='utf-8') as f:
                json.dump({'enable_update_check': True, 'latest_version': '0.8.1'}, f)

            # Dedicated public_api.json still preserves quota_project intact!
            loaded = pub_api.load_public_api_config(config_path=pub_path, cli_settings_path=cli_path)
            self.assertEqual(loaded['quota_project'], 'colab-cli-public-api-abcd1234')
            self.assertTrue(loaded['enabled'])
            self.assertTrue(loaded['public_api_supported'])

            # When future CLI 1.0 natively supports quota_project, settings.json also gets use_public_api=True
            with mock.patch.object(pub_api, '_cli_supports_native_quota_project', return_value=True):
                pub_api.save_public_api_config(
                    'colab-cli-public-api-abcd1234',
                    enabled=True,
                    public_api_supported=True,
                    config_path=pub_path,
                    cli_settings_path=cli_path,
                )
            with open(cli_path, 'r', encoding='utf-8') as f:
                cli_v1 = json.load(f)
            self.assertTrue(cli_v1.get('use_public_api'))


class TestPublicApiClientLRO(unittest.TestCase):
    def _rt_payload(self, name='runtimes/r-abc', endpoint='', acc='G4', url='https://rt.example'):
        conn = {'expireTime': '2099-01-01T00:00:00Z', 'url': url, 'token': 'tok-xyz'}
        if endpoint:
            conn['endpoint'] = endpoint
        return {
            '@type': 'type.googleapis.com/google.colab.v1beta.Runtime',
            'name': name,
            'connectionInfo': conn,
            'runtimeSpec': {'variant': 'VARIANT_GPU', 'accelerator': acc, 'shape': 'SHAPE_STANDARD'},
        }

    def test_assign_lro_polls_until_done_and_handles_omitted_endpoint(self):
        nbh = uuid.uuid4()
        rt_name = 'runtimes/r-%s' % nbh
        step = {'n': 0}

        def responder(method, url, kw):
            self.assertEqual(kw['headers'].get('x-goog-user-project'), 'colab-cli-public-api-11223344')
            step['n'] += 1
            if step['n'] == 1:
                self.assertEqual(method, 'POST')
                self.assertIn('/v1beta/runtimes', url)
                self.assertEqual(kw['params']['runtimeId'], 'r-%s' % nbh)
                self.assertEqual(kw['json']['runtimeSpec']['accelerator'], 'G4')
                return _FakeResp(200, {'name': 'operations/op-1', 'done': False})
            if step['n'] == 2:
                self.assertEqual(method, 'GET')
                self.assertIn('/v1/operations/op-1:wait', url)
                return _FakeResp(200, {'name': 'operations/op-1', 'done': False})
            return _FakeResp(200, {
                'name': 'operations/op-1',
                'done': True,
                'response': self._rt_payload(name=rt_name, endpoint='', acc='G4'),
            })

        sess = _FakeSession(responder)
        client = pub_api.PublicApiClient(
            sess, 'colab-cli-public-api-11223344',
            too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
            sleep_fn=lambda _: None,
        )
        res = client.assign(nbh, variant='GPU', accelerator='G4', shape='STANDARD')
        self.assertEqual(res.runtime_name, rt_name)
        # Fallback endpoint when COLAB_INTERNAL endpoint is stripped on public GCP project
        self.assertEqual(res.endpoint, 'r-%s' % nbh)
        self.assertEqual(res.accelerator.value, 'G4')
        self.assertEqual(res.runtime_proxy_info.url, 'https://rt.example')
        self.assertEqual(step['n'], 3)

    def test_assign_lro_grpc_error_mappings_and_already_exists_recovery(self):
        nbh = uuid.uuid4()
        rt_name = 'runtimes/r-%s' % nbh

        # 1. gRPC 9 FAILED_PRECONDITION -> TooManyAssignmentsError
        c9 = pub_api.PublicApiClient(
            _FakeSession(lambda m, u, k: _FakeResp(200, {'done': True, 'error': {'code': 9, 'message': 'too many'}})),
            'colab-cli-public-api-11223344', too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
        )
        with self.assertRaises(_TooManyErr):
            c9.assign(nbh, variant='GPU', accelerator='G4')

        # 2. gRPC 6 ALREADY_EXISTS -> idempotent GET /v1beta/runtimes/r-<nbh>
        def resp6(m, u, k):
            if m == 'POST':
                return _FakeResp(200, {'done': True, 'error': {'code': 6, 'message': 'exists'}})
            self.assertEqual(m, 'GET')
            self.assertTrue(u.endswith('/v1beta/' + rt_name))
            return _FakeResp(200, self._rt_payload(name=rt_name, endpoint='m-s-existing', acc='G4'))

        c6 = pub_api.PublicApiClient(
            _FakeSession(resp6), 'colab-cli-public-api-11223344',
            too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
        )
        rec = c6.assign(nbh, variant='GPU', accelerator='G4')
        self.assertEqual(rec.endpoint, 'm-s-existing')
        self.assertEqual(rec.runtime_name, rt_name)

        # 3. gRPC 8 RESOURCE_EXHAUSTED -> HTTP 429; gRPC 3 -> HTTP 400; gRPC 7 -> HTTP 403
        for gcode, expected_http in ((8, 429), (3, 400), (7, 403)):
            cx = pub_api.PublicApiClient(
                _FakeSession(lambda m, u, k, gc=gcode: _FakeResp(200, {'done': True, 'error': {'code': gc, 'message': 'err'}})),
                'colab-cli-public-api-11223344', too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
            )
            with self.assertRaises(_ReqErr) as ctx:
                cx.assign(nbh, variant='GPU', accelerator='G4')
            self.assertEqual(ctx.exception.status_code, expected_http)

    def test_assign_lro_cancel_interrupts_immediately(self):
        cancel_evt = threading.Event()

        def responder(m, u, k):
            cancel_evt.set()
            return _FakeResp(200, {'name': 'operations/op-cancel', 'done': False})

        client = pub_api.PublicApiClient(
            _FakeSession(responder), 'colab-cli-public-api-11223344',
            too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
        )
        with self.assertRaises(InterruptedError):
            client.assign(uuid.uuid4(), variant='GPU', accelerator='G4', cancel_event=cancel_evt)

    def test_list_get_and_unassign_public(self):
        calls = []

        def responder(m, u, k):
            calls.append((m, u, k.get('params')))
            if m == 'GET' and u.endswith('/v1beta/runtimes'):
                return _FakeResp(200, {'runtimes': [self._rt_payload(name='runtimes/r-1', endpoint='m-s-1', acc='G4', url='https://u1')]})
            if m == 'DELETE':
                return _FakeResp(200, {})
            return _FakeResp(404, {})

        client = pub_api.PublicApiClient(_FakeSession(responder), 'colab-cli-public-api-11223344')
        items = client.list_assignments()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].name, 'runtimes/r-1')
        self.assertEqual(items[0].endpoint, 'm-s-1')

        # Unassign by legacy endpoint resolves runtime_name via GET /v1beta/runtimes then DELETEs it
        client.unassign('m-s-1')
        del_calls = [c for c in calls if c[0] == 'DELETE']
        self.assertEqual(len(del_calls), 1)
        self.assertTrue(del_calls[0][1].endswith('/v1beta/runtimes/r-1'))
        self.assertEqual(del_calls[0][2], {'allowMissing': 'true'})

    def test_wrap_state_blocks_legacy_assign_when_unconfigured_and_allows_escape_hatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, 'public_api.json')
            cli_path = os.path.join(tmp, 'settings.json')
            fake_state = type('_S', (), {'client': type('_C', (), {'session': None})(), '_client': None})()

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('LLM_COLAB_ALLOW_LEGACY_ASSIGN', None)
                with self.assertRaises(RuntimeError) as ctx:
                    pub_api.wrap_state_for_public_api(
                        fake_state, config_path=pub_path, cli_settings_path=cli_path, require_public_api=True
                    )
                self.assertIn('一键开通 Public API', str(ctx.exception))

                # Read-only / emergency cleanup path (require_public_api=False) does NOT raise
                _, using_pub = pub_api.wrap_state_for_public_api(
                    fake_state, config_path=pub_path, cli_settings_path=cli_path, require_public_api=False
                )
                self.assertFalse(using_pub)

            # Explicit escape hatch allows legacy assign
            with mock.patch.dict(os.environ, {'LLM_COLAB_ALLOW_LEGACY_ASSIGN': '1'}):
                _, using_pub2 = pub_api.wrap_state_for_public_api(
                    fake_state, config_path=pub_path, cli_settings_path=cli_path, require_public_api=True
                )
                self.assertFalse(using_pub2)

    def test_native_v1_delegation(self):
        native_calls = []

        class _FutureV1Client:
            use_public_api = True
            quota_project = 'colab-cli-public-api-11223344'
            session = None

            def _assign_public(self, *a, **kw):
                pass

            def _unassign_public(self, *a, **kw):
                pass

            def list_assignments(self):
                native_calls.append('list')
                return []

            def assign(self, nbh, **kw):
                native_calls.append('assign')
                return 'v1-res'

            def unassign(self, ep, **kw):
                native_calls.append('unassign')
                return 'v1-del'

        c = pub_api.PublicApiClient(None, 'colab-cli-public-api-11223344', legacy_client=_FutureV1Client())
        self.assertTrue(c._native_v1)
        self.assertEqual(c.list_assignments(), [])
        self.assertEqual(c.assign(uuid.uuid4()), 'v1-res')
        self.assertEqual(c.unassign('ep1', runtime_name='runtimes/r-1'), 'v1-del')
        self.assertEqual(native_calls, ['list', 'assign', 'unassign'])


class TestZeroGcloudQuotaProjectInit(unittest.TestCase):
    def test_init_creates_free_project_enables_both_services_and_verifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, 'public_api.json')
            cli_path = os.path.join(tmp, 'settings.json')
            enabled_svcs = []
            created_ids = []

            def responder(m, u, k):
                if m == 'GET' and '/v1/projects' in u:
                    return _FakeResp(200, {'projects': []})
                if m == 'POST' and u.endswith('/v1/projects'):
                    created_ids.append(k['json']['projectId'])
                    return _FakeResp(200, {'name': 'operations/create-1', 'done': True})
                if m == 'POST' and ':enable' in u:
                    svc = u.split('/services/', 1)[1].split(':enable', 1)[0]
                    enabled_svcs.append(svc)
                    return _FakeResp(200, {'name': 'operations/en-1', 'done': True})
                if m == 'GET' and u.endswith('/v1beta/runtimes'):
                    self.assertIn('x-goog-user-project', k['headers'])
                    return _FakeResp(200, {'runtimes': []})
                return _FakeResp(404, {})

            sess = _FakeSession(responder)
            res = pub_api.init_free_quota_project(
                creds=None,
                config_path=pub_path,
                cli_settings_path=cli_path,
                base_session=sess,
                sleep_fn=lambda _: None,
            )
            self.assertTrue(res['ok'])
            self.assertTrue(res['created'])
            self.assertEqual(len(created_ids), 1)
            self.assertTrue(created_ids[0].startswith('colab-cli-public-api-'))
            self.assertEqual(enabled_svcs, ['serviceusage.googleapis.com', 'colaboratory.googleapis.com'])
            saved = pub_api.load_public_api_config(config_path=pub_path, cli_settings_path=cli_path)
            self.assertEqual(saved['quota_project'], created_ids[0])

    def test_init_reuses_existing_dedicated_project_idempotently(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, 'public_api.json')
            cli_path = os.path.join(tmp, 'settings.json')
            create_called = []

            def responder(m, u, k):
                if m == 'GET' and '/v1/projects' in u:
                    return _FakeResp(200, {'projects': [{'projectId': 'colab-cli-public-api-deadbeef', 'name': 'Colab CLI Public API'}]})
                if m == 'POST' and u.endswith('/v1/projects'):
                    create_called.append(True)
                    return _FakeResp(500, {})
                if m == 'POST' and ':enable' in u:
                    return _FakeResp(200, {'done': True})
                if m == 'GET' and u.endswith('/v1beta/runtimes'):
                    return _FakeResp(200, {'runtimes': []})
                return _FakeResp(404, {})

            res = pub_api.init_free_quota_project(
                creds=None, config_path=pub_path, cli_settings_path=cli_path,
                base_session=_FakeSession(responder), sleep_fn=lambda _: None,
            )
            self.assertTrue(res['ok'])
            self.assertFalse(res['created'])
            self.assertTrue(res['reused'])
            self.assertEqual(res['quota_project'], 'colab-cli-public-api-deadbeef')
            self.assertEqual(create_called, [])


class TestAllocatorAndGatewayPublicApiIntegration(unittest.TestCase):
    def test_grab_with_public_client_returns_runtime_name_and_403_fast_fails(self):
        class _FakeAcc:
            G4 = pub_api._EnumLike('G4', 'G4')
            NONE = pub_api._EnumLike('NONE', 'NONE')

        class _FakeVar:
            GPU = pub_api._EnumLike('GPU', 'GPU')

        class _FakeShape:
            STANDARD = pub_api._EnumLike('STANDARD', 0)
            HIGH_RAM = pub_api._EnumLike('HIGH_RAM', 1)

        class _FakeSessionState:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        class _FakeStore:
            def __init__(self):
                self.items = {}

            def add(self, s):
                self.items[s.name] = s

            def remove(self, name):
                self.items.pop(name, None)

        class _FakeStateObj:
            def __init__(self, client):
                self.client = client
                self.store = _FakeStore()

            def sync_sessions(self):
                return dict(self.store.items), list(self.client.list_assignments())

        # Case 1: Successful G4 LRO allocation returns runtime_name & persists session
        def ok_resp(m, u, k):
            if m == 'GET' and u.endswith('/v1beta/runtimes'):
                return _FakeResp(200, {'runtimes': []})
            if m == 'POST' and '/v1beta/runtimes' in u:
                rid = k['params']['runtimeId']
                return _FakeResp(200, {
                    'done': True,
                    'response': {
                        'name': 'runtimes/' + rid,
                        'connectionInfo': {'expireTime': '2099-01-01T00:00:00Z', 'url': 'https://rt', 'token': 't1'},
                        'runtimeSpec': {'variant': 'VARIANT_GPU', 'accelerator': 'G4', 'shape': 'SHAPE_STANDARD'},
                    },
                })
            return _FakeResp(200, {})

        pub_client = pub_api.PublicApiClient(
            _FakeSession(ok_resp), 'colab-cli-public-api-11223344',
            too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
        )
        st_obj = _FakeStateObj(pub_client)
        res = g4_allocator.grab_with_client(
            'llm-ds41', st_obj, gpu='G4', min_balance=0,
            verify_vram_fn=lambda s: {'status': 'ok', 'info': 'RTX PRO 6000 (97887 MiB)'},
            exc_too_many=_TooManyErr, exc_request=_ReqErr,
            exc_timeout=TimeoutError, exc_conn=ConnectionError,
            status_code_fn=lambda e: getattr(e, 'status_code', None),
            accelerator_enum=_FakeAcc, variant_enum=_FakeVar, shape_enum=_FakeShape,
            resolve_shape_fn=lambda a, high_mem=False: _FakeShape.STANDARD,
            session_state_cls=_FakeSessionState, post_resp_cls=pub_api.PublicAssignResult,
        )
        self.assertTrue(res['ok'])
        self.assertTrue(res['runtime_name'].startswith('runtimes/r-'))
        self.assertEqual(res['endpoint'], res['runtime_name'].replace('runtimes/', '', 1))

        # Case 2: HTTP 403 fast-fails with safe_to_clear_nbh=True (no retry loop!)
        def err403_resp(m, u, k):
            if m == 'GET' and u.endswith('/v1beta/runtimes'):
                return _FakeResp(200, {'runtimes': []})
            return _FakeResp(403, {'error': {'code': 403, 'message': 'quota project denied'}})

        c403 = pub_api.PublicApiClient(
            _FakeSession(err403_resp), 'colab-cli-public-api-11223344',
            too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
        )
        with self.assertRaises(g4_allocator.AllocationError) as ctx:
            g4_allocator.grab_with_client(
                'llm-ds41', _FakeStateObj(c403), gpu='G4', min_balance=0,
                exc_too_many=_TooManyErr, exc_request=_ReqErr,
                exc_timeout=TimeoutError, exc_conn=ConnectionError,
                status_code_fn=lambda e: getattr(e, 'status_code', None),
                accelerator_enum=_FakeAcc, variant_enum=_FakeVar, shape_enum=_FakeShape,
                resolve_shape_fn=lambda a, high_mem=False: _FakeShape.STANDARD,
                session_state_cls=_FakeSessionState, post_resp_cls=pub_api.PublicAssignResult,
            )
        self.assertEqual(ctx.exception.code, 6)
        self.assertTrue(ctx.exception.safe_to_clear_nbh)

    def test_gateway_public_api_init_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            auth_mgr = auth_mod.AuthManager(tmp)
            auth_mgr.ensure_initialized()
            adm_key = auth_mgr.get_admin_key_value()

            class _FakeCA:
                def init_public_api(self, existing_project_id=''):
                    if existing_project_id == 'bad!':
                        raise ValueError('GCP 项目 ID 格式无效')
                    return {
                        'ok': True,
                        'quota_project': existing_project_id or 'colab-cli-public-api-99887766',
                        'message': '已开通',
                        'colab_auth': {'logged_in': True, 'public_api': {'ready': True}},
                    }

            class _FakeHandler:
                def __init__(self):
                    self.command = 'POST'
                    self.headers = {'Authorization': 'Bearer ' + adm_key}
                    self.status = None
                    self.resp_headers = {}
                    self.wfile = io.BytesIO()

                def send_response(self, code):
                    self.status = code

                def send_header(self, k, v):
                    self.resp_headers[k] = v

                def end_headers(self):
                    pass

            ctx = {'auth': auth_mgr, 'mgr': type('_M', (), {'state': 'off'})(), 'colab_auth': _FakeCA()}

            h1 = _FakeHandler()
            gateway.handle_admin_request(h1, '/api/admin/colab/public-api/init', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h1.status, 200)
            body1 = json.loads(h1.wfile.getvalue().decode('utf-8'))
            self.assertTrue(body1['ok'])
            self.assertEqual(body1['quota_project'], 'colab-cli-public-api-99887766')

            h2 = _FakeHandler()
            gateway.handle_admin_request(
                h2, '/api/admin/colab/public-api/init', '', json.dumps({'existing_project_id': 'bad!'}).encode('utf-8'), '127.0.0.1', ctx
            )
            self.assertEqual(h2.status, 400)

    def test_public_api_cancel_preserves_inflight_lro_and_next_grab_reconciles(self):
        """P1 regression: cancelling mid-LRO must persist op_name, keep nbh, and reconcile on next grab."""
        class _FakeAcc:
            G4 = pub_api._EnumLike('G4', 'G4')
            NONE = pub_api._EnumLike('NONE', 'NONE')

        class _FakeVar:
            GPU = pub_api._EnumLike('GPU', 'GPU')

        class _FakeShape:
            STANDARD = pub_api._EnumLike('STANDARD', 0)
            HIGH_RAM = pub_api._EnumLike('HIGH_RAM', 1)

        class _FakeSessionState:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        class _FakeStore:
            def __init__(self):
                self.items = {}

            def add(self, s):
                self.items[s.name] = s

            def remove(self, name):
                self.items.pop(name, None)

        class _FakeStateObj:
            def __init__(self, client):
                self.client = client
                self.store = _FakeStore()

            def sync_sessions(self):
                return dict(self.store.items), list(self.client.list_assignments())

        with tempfile.TemporaryDirectory() as tmp:
            nbh_file = os.path.join(tmp, 'allocator_nbh.json')
            op_name = 'operations/op-g4-inflight-777'
            cancel_evt = threading.Event()
            phase = {'step': 'inflight', 'posts': 0, 'cancels': 0, 'op_gets': 0}

            def responder(method, url, kwargs):
                if method == 'GET' and url.endswith('/v1beta/runtimes'):
                    # Cloud has NOT finished provisioning yet during first cancel
                    return _FakeResp(200, {'runtimes': []})
                if method == 'POST' and url.endswith('/v1beta/runtimes'):
                    phase['posts'] += 1
                    cancel_evt.set()  # user cancels right after LRO starts!
                    return _FakeResp(200, {'name': op_name, 'done': False})
                if method == 'POST' and url.endswith('/v1/%s:cancel' % op_name):
                    phase['cancels'] += 1
                    return _FakeResp(405, {'error': {'message': 'cancel unsupported'}})
                if method == 'GET' and url.endswith('/v1/' + op_name):
                    phase['op_gets'] += 1
                    if phase['step'] == 'inflight':
                        return _FakeResp(200, {'name': op_name, 'done': False})
                    # By next grab attempt, Google finished allocating the G4!
                    return _FakeResp(200, {
                        'name': op_name,
                        'done': True,
                        'response': {
                            'name': 'runtimes/r-rec',
                            'connectionInfo': {
                                'endpoint': 'm-s-late-g4',
                                'url': 'https://rt-late',
                                'token': 'tok-late',
                                'expireTime': '2099-01-01T00:00:00Z',
                            },
                            'runtimeSpec': {'variant': 'VARIANT_GPU', 'accelerator': 'G4', 'shape': 'SHAPE_STANDARD'},
                        },
                    })
                return _FakeResp(404, {})

            client = pub_api.PublicApiClient(
                _FakeSession(responder), 'colab-cli-public-api-11223344',
                too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
                sleep_fn=lambda _s: None,
            )

            # 1. Cancel mid-LRO: MUST NOT clear nbh_file and MUST keep op_name persisted!
            with self.assertRaises(g4_allocator.AllocationError) as ctx:
                g4_allocator.grab_with_client(
                    'llm-ds41', _FakeStateObj(client), gpu='G4', min_balance=0,
                    cancel_event=cancel_evt, nbh_file=nbh_file,
                    exc_too_many=_TooManyErr, exc_request=_ReqErr,
                    exc_timeout=TimeoutError, exc_conn=ConnectionError,
                    status_code_fn=lambda e: getattr(e, 'status_code', None),
                    accelerator_enum=_FakeAcc, variant_enum=_FakeVar, shape_enum=_FakeShape,
                    resolve_shape_fn=lambda a, high_mem=False: _FakeShape.STANDARD,
                    session_state_cls=_FakeSessionState, post_resp_cls=pub_api.PublicAssignResult,
                )
            self.assertEqual(ctx.exception.code, 130)
            self.assertFalse(ctx.exception.safe_to_clear_nbh)
            self.assertEqual(phase['posts'], 1)
            self.assertEqual(phase['cancels'], 1)
            with open(nbh_file, 'r', encoding='utf-8') as f:
                saved = json.load(f)
            self.assertEqual(saved.get('op_name'), op_name)

            # 2. Next grab reconciles persisted op_name directly with ZERO duplicate POST /v1beta/runtimes!
            phase['step'] = 'settled'
            res = g4_allocator.grab_with_client(
                'llm-ds41', _FakeStateObj(client), gpu='G4', min_balance=0,
                nbh_file=nbh_file,
                verify_vram_fn=lambda _s: {'status': 'ok', 'info': 'RTX PRO 6000 (97887 MiB)'},
                exc_too_many=_TooManyErr, exc_request=_ReqErr,
                exc_timeout=TimeoutError, exc_conn=ConnectionError,
                status_code_fn=lambda e: getattr(e, 'status_code', None),
                accelerator_enum=_FakeAcc, variant_enum=_FakeVar, shape_enum=_FakeShape,
                resolve_shape_fn=lambda a, high_mem=False: _FakeShape.STANDARD,
                session_state_cls=_FakeSessionState, post_resp_cls=pub_api.PublicAssignResult,
            )
            self.assertTrue(res['ok'])
            self.assertEqual(res['endpoint'], 'm-s-late-g4')
            self.assertEqual(phase['posts'], 1, 'Must reconcile persisted op_name without issuing a second POST /v1beta/runtimes')

    def test_pre_post_request_id_persisted_before_network_drop_and_reused_on_retry(self):
        """Pre-POST requestId must hit disk before POST /v1beta/runtimes and be reused after mid-POST drop/cancel."""
        class _FakeAcc:
            G4 = pub_api._EnumLike('G4', 'G4')
            NONE = pub_api._EnumLike('NONE', 'NONE')

        class _FakeVar:
            GPU = pub_api._EnumLike('GPU', 'GPU')

        class _FakeShape:
            STANDARD = pub_api._EnumLike('STANDARD', 0)
            HIGH_RAM = pub_api._EnumLike('HIGH_RAM', 1)

        class _FakeSessionState:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        class _FakeStore:
            def __init__(self):
                self.items = {}

            def add(self, s):
                self.items[s.name] = s

            def remove(self, name):
                self.items.pop(name, None)

        class _FakeStateObj:
            def __init__(self, client):
                self.client = client
                self.store = _FakeStore()

            def sync_sessions(self):
                return dict(self.store.items), list(self.client.list_assignments())

        with tempfile.TemporaryDirectory() as tmp:
            nbh_file = os.path.join(tmp, 'allocator_nbh.json')
            seen_posts = []
            cancel_evt = threading.Event()
            mode = {'step': 'drop_mid_post'}

            def responder(method, url, kwargs):
                if method == 'GET' and url.endswith('/v1beta/runtimes'):
                    return _FakeResp(200, {'runtimes': []})
                if method == 'POST' and url.endswith('/v1beta/runtimes'):
                    rid = kwargs['params']['runtimeId']
                    req_id = kwargs['params']['requestId']
                    seen_posts.append((rid, req_id))
                    # CRITICAL: request_id MUST ALREADY be persisted on disk BEFORE POST hits network!
                    with open(nbh_file, 'r', encoding='utf-8') as f:
                        disk_rec = json.load(f)
                    self.assertEqual(disk_rec.get('request_id'), req_id)
                    if mode['step'] == 'drop_mid_post':
                        # Simulate user cancel / transport drop BEFORE op_name ever returns
                        cancel_evt.set()
                        raise InterruptedError('aborted mid-POST')
                    if mode['step'] == 'terminal_lro_503':
                        # Simulate LRO finishing with terminal gRPC 14 UNAVAILABLE -> must clear request_id
                        mode['step'] = 'ok'
                        return _FakeResp(200, {'name': 'operations/op-dead-503', 'done': True, 'error': {'code': 14, 'message': 'no G4'}})
                    return _FakeResp(200, {
                        'name': 'operations/op-ok',
                        'done': True,
                        'response': {
                            'name': 'runtimes/' + rid,
                            'connectionInfo': {
                                'endpoint': 'm-s-reqid-ok',
                                'url': 'https://rt-reqid',
                                'token': 'tok-reqid',
                                'expireTime': '2099-01-01T00:00:00Z',
                            },
                            'runtimeSpec': {'variant': 'VARIANT_GPU', 'accelerator': 'G4', 'shape': 'SHAPE_STANDARD'},
                        },
                    })
                return _FakeResp(404, {})

            client = pub_api.PublicApiClient(
                _FakeSession(responder), 'colab-cli-public-api-11223344',
                too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
                sleep_fn=lambda _s: None,
            )

            # 1. Mid-POST cancel before op_name arrives -> safe_to_clear_nbh MUST be False & request_id kept
            with self.assertRaises(g4_allocator.AllocationError) as ctx:
                g4_allocator.grab_with_client(
                    'llm-ds41', _FakeStateObj(client), gpu='G4', min_balance=0,
                    cancel_event=cancel_evt, nbh_file=nbh_file,
                    exc_too_many=_TooManyErr, exc_request=_ReqErr,
                    exc_timeout=TimeoutError, exc_conn=ConnectionError,
                    status_code_fn=lambda e: getattr(e, 'status_code', None),
                    accelerator_enum=_FakeAcc, variant_enum=_FakeVar, shape_enum=_FakeShape,
                    resolve_shape_fn=lambda a, high_mem=False: _FakeShape.STANDARD,
                    session_state_cls=_FakeSessionState, post_resp_cls=pub_api.PublicAssignResult,
                )
            self.assertEqual(ctx.exception.code, 130)
            self.assertFalse(ctx.exception.safe_to_clear_nbh)
            first_rid, first_req_id = seen_posts[0]

            # 2. Next grab MUST replay exact same (runtimeId, requestId); then after terminal LRO 503,
            #    retry MUST mint a fresh requestId while keeping runtimeId!
            mode['step'] = 'terminal_lro_503'
            res = g4_allocator.grab_with_client(
                'llm-ds41', _FakeStateObj(client), gpu='G4', min_balance=0,
                nbh_file=nbh_file, sleep_fn=lambda _s: None,
                verify_vram_fn=lambda _s: {'status': 'ok', 'info': 'RTX PRO 6000 (97887 MiB)'},
                exc_too_many=_TooManyErr, exc_request=_ReqErr,
                exc_timeout=TimeoutError, exc_conn=ConnectionError,
                status_code_fn=lambda e: getattr(e, 'status_code', None),
                accelerator_enum=_FakeAcc, variant_enum=_FakeVar, shape_enum=_FakeShape,
                resolve_shape_fn=lambda a, high_mem=False: _FakeShape.STANDARD,
                session_state_cls=_FakeSessionState, post_resp_cls=pub_api.PublicAssignResult,
            )
            self.assertTrue(res['ok'])
            self.assertEqual(len(seen_posts), 3)
            # Attempt 2 replayed exact pre-POST (runtimeId, requestId)
            self.assertEqual(seen_posts[1], (first_rid, first_req_id))
            # Attempt 3 (after terminal LRO 503) kept runtimeId but minted a FRESH requestId!
            self.assertEqual(seen_posts[2][0], first_rid)
            self.assertNotEqual(seen_posts[2][1], first_req_id)

    def _alloc_test_env(self):
        class _FakeAcc:
            G4 = pub_api._EnumLike('G4', 'G4')
            A100 = pub_api._EnumLike('A100', 'A100')
            NONE = pub_api._EnumLike('NONE', 'NONE')

        class _FakeVar:
            GPU = pub_api._EnumLike('GPU', 'GPU')

        class _FakeShape:
            STANDARD = pub_api._EnumLike('STANDARD', 0)
            HIGH_RAM = pub_api._EnumLike('HIGH_RAM', 1)

        class _FakeSessionState:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        class _FakeStore:
            def __init__(self):
                self.items = {}

            def add(self, s):
                self.items[s.name] = s

            def remove(self, name):
                self.items.pop(name, None)

        class _FakeStateObj:
            def __init__(self, client):
                self.client = client
                self.store = _FakeStore()

            def sync_sessions(self):
                return dict(self.store.items), list(self.client.list_assignments())

        kw = dict(
            exc_too_many=_TooManyErr,
            exc_request=_ReqErr,
            exc_timeout=TimeoutError,
            exc_conn=ConnectionError,
            status_code_fn=lambda e: getattr(e, 'status_code', None),
            accelerator_enum=_FakeAcc,
            variant_enum=_FakeVar,
            shape_enum=_FakeShape,
            resolve_shape_fn=lambda a, high_mem=False: _FakeShape.STANDARD,
            session_state_cls=_FakeSessionState,
            post_resp_cls=pub_api.PublicAssignResult,
        )
        return _FakeStateObj, kw

    def test_pending_nbh_record_never_expires_by_ttl_and_validates_consistency(self):
        """P1-1: Pending record older than 7200s MUST NOT expire; corrupt/mismatched records MUST fail closed."""
        import time as _time
        with tempfile.TemporaryDirectory() as tmp:
            nbh_file = os.path.join(tmp, 'allocator_nbh.json')
            u = uuid.uuid4()
            req_id = str(uuid.uuid4())
            op_name = 'operations/op-old-pending-1'
            # 1. Aged pending record (updated_at = now - 7201) MUST keep exact nbh, op_name, request_id
            rec = {
                'session': 'llm-ds41',
                'nbh': str(u),
                'state': 'pending_lro',
                'runtime_id': 'runtimes/r-%s' % u,
                'op_name': op_name,
                'request_id': req_id,
                'spec': {'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
                'updated_at': _time.time() - 7201.0,
            }
            with open(nbh_file, 'w', encoding='utf-8') as f:
                json.dump(rec, f)

            got_u, got_op, got_req = g4_allocator.load_nbh_record(
                nbh_file, 'llm-ds41', max_age_s=7200.0,
                expected_spec={'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
            )
            self.assertEqual(got_u, u)
            self.assertEqual(got_op, op_name)
            self.assertEqual(got_req, req_id)
            # Pending file must also resist clear_persisted_nbh(allow_pending=False)
            self.assertFalse(g4_allocator.clear_persisted_nbh(nbh_file, allow_pending=False))
            self.assertTrue(os.path.isfile(nbh_file))

            # 2. Mismatched spec on pending record -> fail-closed, file untouched
            with self.assertRaises(g4_allocator.AllocationError) as c_spec:
                g4_allocator.load_nbh_record(
                    nbh_file, 'llm-ds41',
                    expected_spec={'variant': 'GPU', 'accelerator': 'A100', 'shape': 'STANDARD'},
                )
            self.assertEqual(c_spec.exception.code, 12)
            self.assertFalse(c_spec.exception.safe_to_clear_nbh)

            # 3. Mismatched runtime_id vs nbh -> fail-closed
            bad_rt = dict(rec, runtime_id='runtimes/r-%s' % uuid.uuid4())
            with open(nbh_file, 'w', encoding='utf-8') as f:
                json.dump(bad_rt, f)
            with self.assertRaises(g4_allocator.AllocationError) as c_rt:
                g4_allocator.load_nbh_record(nbh_file, 'llm-ds41')
            self.assertEqual(c_rt.exception.code, 12)
            self.assertFalse(c_rt.exception.safe_to_clear_nbh)

            # 4. Invalid request_id UUID -> fail-closed
            bad_req = dict(rec, request_id='not-a-uuid')
            with open(nbh_file, 'w', encoding='utf-8') as f:
                json.dump(bad_req, f)
            with self.assertRaises(g4_allocator.AllocationError) as c_req:
                g4_allocator.load_nbh_record(nbh_file, 'llm-ds41')
            self.assertEqual(c_req.exception.code, 12)
            self.assertFalse(c_req.exception.safe_to_clear_nbh)

            # 5. Corrupt JSON -> fail-closed (never silently overwritten)
            with open(nbh_file, 'w', encoding='utf-8') as f:
                f.write('{corrupt json')
            with self.assertRaises(g4_allocator.AllocationError) as c_corrupt:
                g4_allocator.load_nbh_record(nbh_file, 'llm-ds41')
            self.assertEqual(c_corrupt.exception.code, 12)
            self.assertFalse(c_corrupt.exception.safe_to_clear_nbh)
            with open(nbh_file, 'r', encoding='utf-8') as f:
                self.assertEqual(f.read(), '{corrupt json')

    def test_pre_post_persistence_oserror_aborts_before_post_and_op_save_failure_stays_fail_closed(self):
        """P1-2: on_request_id OSError MUST stop before POST (POST count==0); on_operation OSError MUST stay fail-closed."""
        _FakeStateObj, kw = self._alloc_test_env()

        # Part A: Direct PublicApiClient.assign with on_request_id raising OSError -> 0 POSTs
        post_calls = []

        def resp_a(m, u, k):
            if m == 'POST':
                post_calls.append(u)
            return _FakeResp(200, {'name': 'operations/should-not-happen', 'done': False})

        c_direct = pub_api.PublicApiClient(
            _FakeSession(resp_a), 'colab-cli-public-api-11223344',
            too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
        )

        def fail_disk(_req, _rt):
            raise OSError('No space left on device')

        with self.assertRaises(OSError):
            c_direct.assign(uuid.uuid4(), variant='GPU', accelerator='G4', on_request_id=fail_disk)
        self.assertEqual(post_calls, [], 'POST must NEVER be dispatched when on_request_id raises OSError')

        # Part B: Full grab_with_client with disk full during pre-POST persistence -> 0 POSTs & original record preserved
        with tempfile.TemporaryDirectory() as tmp:
            nbh_file = os.path.join(tmp, 'allocator_nbh.json')
            orig_u = uuid.uuid4()
            g4_allocator._write_nbh_file(
                nbh_file, 'llm-ds41', orig_u,
                spec={'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
                state='idle',
            )
            with open(nbh_file, 'r', encoding='utf-8') as f:
                orig_raw = f.read()
            posts_b = []

            def resp_b(m, u, k):
                if m == 'GET' and u.endswith('/v1beta/runtimes'):
                    return _FakeResp(200, {'runtimes': []})
                if m == 'POST':
                    posts_b.append(u)
                    return _FakeResp(200, {'name': 'operations/bad', 'done': False})
                return _FakeResp(404, {})

            c_b = pub_api.PublicApiClient(
                _FakeSession(resp_b), 'colab-cli-public-api-11223344',
                too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
            )
            real_write = g4_allocator._write_nbh_file

            def fail_on_pending_create(*a, **k):
                if k.get('request_id'):
                    raise OSError('ENOSPC: disk full')
                return real_write(*a, **k)

            with mock.patch.object(g4_allocator, '_write_nbh_file', side_effect=fail_on_pending_create):
                with self.assertRaises(g4_allocator.AllocationError) as ctx_b:
                    g4_allocator.grab_with_client(
                        'llm-ds41', _FakeStateObj(c_b), gpu='G4', min_balance=0,
                        nbh_file=nbh_file, no_wait=True, **kw
                    )
            self.assertEqual(ctx_b.exception.code, 12)
            self.assertFalse(ctx_b.exception.safe_to_clear_nbh)
            self.assertEqual(posts_b, [], 'grab_with_client must abort before POST when pre-POST persistence fails')
            with open(nbh_file, 'r', encoding='utf-8') as f:
                after_b = json.load(f)
            orig_b = json.loads(orig_raw)
            self.assertEqual(after_b['nbh'], orig_b['nbh'])
            self.assertEqual(after_b['state'], 'idle')
            self.assertNotIn('request_id', after_b)
            self.assertNotIn('op_name', after_b)

            # Also verify an existing pending_create record stays byte-for-byte untouched on ENOSPC!
            req_existing = str(uuid.uuid4())
            g4_allocator._write_nbh_file(
                nbh_file, 'llm-ds41', orig_u,
                runtime_id='runtimes/r-%s' % orig_u,
                request_id=req_existing,
                spec={'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
            )
            with open(nbh_file, 'r', encoding='utf-8') as f:
                orig_pending_raw = f.read()
            with mock.patch.object(g4_allocator, '_write_nbh_file', side_effect=OSError('ENOSPC: disk full')):
                with self.assertRaises(g4_allocator.AllocationError) as ctx_b2:
                    g4_allocator.grab_with_client(
                        'llm-ds41', _FakeStateObj(c_b), gpu='G4', min_balance=0,
                        nbh_file=nbh_file, no_wait=True, **kw
                    )
            self.assertEqual(ctx_b2.exception.code, 12)
            self.assertFalse(ctx_b2.exception.safe_to_clear_nbh)
            self.assertEqual(posts_b, [])
            with open(nbh_file, 'r', encoding='utf-8') as f:
                self.assertEqual(f.read(), orig_pending_raw)

        # Part C: Pre-POST succeeds, POST returns op_name, then on_operation disk write fails (ENOSPC)
        #         and poll fails -> pre-persisted request_id MUST remain on disk & safe_to_clear_nbh MUST be False!
        with tempfile.TemporaryDirectory() as tmp:
            nbh_file = os.path.join(tmp, 'allocator_nbh.json')

            def resp_c(m, u, k):
                if m == 'GET' and u.endswith('/v1beta/runtimes'):
                    return _FakeResp(200, {'runtimes': []})
                if m == 'POST' and u.endswith('/v1beta/runtimes'):
                    return _FakeResp(200, {'name': 'operations/op-diskfull', 'done': False})
                if m == 'GET' and 'operations/op-diskfull' in u:
                    return _FakeResp(429, {'error': {'code': 429, 'message': 'rate limited'}})
                return _FakeResp(404, {})

            c_c = pub_api.PublicApiClient(
                _FakeSession(resp_c), 'colab-cli-public-api-11223344',
                too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
                sleep_fn=lambda _: None,
            )
            real_write = g4_allocator._write_nbh_file

            def fail_only_on_op(*a, **k):
                if k.get('op_name'):
                    raise OSError('ENOSPC saving op_name')
                return real_write(*a, **k)

            with mock.patch.object(g4_allocator, '_write_nbh_file', side_effect=fail_only_on_op):
                with self.assertRaises(g4_allocator.AllocationError) as ctx_c:
                    g4_allocator.grab_with_client(
                        'llm-ds41', _FakeStateObj(c_c), gpu='G4', min_balance=0,
                        nbh_file=nbh_file, no_wait=True, **kw
                    )
            self.assertFalse(ctx_c.exception.safe_to_clear_nbh)
            with open(nbh_file, 'r', encoding='utf-8') as f:
                disk_c = json.load(f)
            self.assertTrue(disk_c.get('request_id'), 'Pre-persisted request_id must remain intact when op_name save fails')

    def test_poll_and_precheck_failures_never_clear_pending_or_mint_new_request_id(self):
        """P1-3: GET poll 429/403/400/401/404/412 and failed LRO precheck MUST preserve op_name & request_id fail-closed."""
        _FakeStateObj, kw = self._alloc_test_env()

        # Case 1: POST returns operations/still-pending, then poll GET returns 429 or 403/400/401/404/412 (no_wait=True)
        for poll_status in (429, 403, 401, 400, 404, 412):
            with tempfile.TemporaryDirectory() as tmp:
                nbh_file = os.path.join(tmp, 'allocator_nbh.json')

                def responder(m, u, k, ps=poll_status):
                    if m == 'GET' and u.endswith('/v1beta/runtimes'):
                        return _FakeResp(200, {'runtimes': []})
                    if m == 'POST' and u.endswith('/v1beta/runtimes'):
                        return _FakeResp(200, {'name': 'operations/still-pending', 'done': False})
                    if m == 'GET' and 'operations/still-pending' in u:
                        return _FakeResp(ps, {'error': {'code': ps, 'message': 'poll failure %d' % ps}})
                    return _FakeResp(404, {})

                client = pub_api.PublicApiClient(
                    _FakeSession(responder), 'colab-cli-public-api-11223344',
                    too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
                    sleep_fn=lambda _: None,
                )
                with self.assertRaises(g4_allocator.AllocationError) as ctx:
                    g4_allocator.grab_with_client(
                        'llm-ds41', _FakeStateObj(client), gpu='G4', min_balance=0,
                        nbh_file=nbh_file, no_wait=True, **kw
                    )
                self.assertFalse(
                    ctx.exception.safe_to_clear_nbh,
                    'Poll HTTP %d while operations/still-pending MUST keep safe_to_clear_nbh=False' % poll_status,
                )
                with open(nbh_file, 'r', encoding='utf-8') as f:
                    saved = json.load(f)
                self.assertEqual(saved.get('op_name'), 'operations/still-pending', 'op_name wiped on poll HTTP %d' % poll_status)
                self.assertTrue(saved.get('request_id'), 'request_id wiped on poll HTTP %d' % poll_status)

        # Case 2: Pre-existing pending op_name -> recovery GET /v1/{op} fails with 404/403/429/500/Timeout
        #         MUST NEVER mint a new requestId, NEVER issue a new POST, NEVER clear record!
        for pre_err in (404, 403, 429, 500, 'timeout'):
            with tempfile.TemporaryDirectory() as tmp:
                nbh_file = os.path.join(tmp, 'allocator_nbh.json')
                u = uuid.uuid4()
                req_orig = str(uuid.uuid4())
                g4_allocator._write_nbh_file(
                    nbh_file, 'llm-ds41', u,
                    op_name='operations/op-precheck-fail',
                    runtime_id='runtimes/r-%s' % u,
                    request_id=req_orig,
                    spec={'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
                )
                posts = []

                def pre_resp(m, u_url, k, pe=pre_err):
                    if m == 'GET' and u_url.endswith('/v1beta/runtimes'):
                        return _FakeResp(200, {'runtimes': []})
                    if m == 'POST':
                        posts.append(k.get('params'))
                        return _FakeResp(200, {'name': 'operations/illegal-new-post', 'done': False})
                    if m == 'GET' and '/v1/operations/op-precheck-fail' in u_url:
                        if pe == 'timeout':
                            raise TimeoutError('lro lookup timeout')
                        return _FakeResp(pe, {'error': {'code': pe, 'message': 'precheck err'}})
                    if m == 'GET' and '/v1beta/runtimes/r-' in u_url:
                        return _FakeResp(404, {'error': {'code': 404, 'message': 'not found yet'}})
                    return _FakeResp(404, {})

                client = pub_api.PublicApiClient(
                    _FakeSession(pre_resp), 'colab-cli-public-api-11223344',
                    too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
                    sleep_fn=lambda _: None,
                )
                with self.assertRaises(g4_allocator.AllocationError) as ctx:
                    g4_allocator.grab_with_client(
                        'llm-ds41', _FakeStateObj(client), gpu='G4', min_balance=0,
                        nbh_file=nbh_file, no_wait=True, **kw
                    )
                self.assertEqual(posts, [], 'Precheck failure (%s) MUST NOT issue any new POST' % pre_err)
                self.assertFalse(ctx.exception.safe_to_clear_nbh)
                with open(nbh_file, 'r', encoding='utf-8') as f:
                    saved = json.load(f)
                self.assertEqual(saved.get('op_name'), 'operations/op-precheck-fail')
                self.assertEqual(saved.get('request_id'), req_orig)

        # Case 3: Prior pending_create replayed when user cancels -> ZERO POSTs (read-only only!)
        with tempfile.TemporaryDirectory() as tmp:
            nbh_file = os.path.join(tmp, 'allocator_nbh.json')
            u = uuid.uuid4()
            req_orig = str(uuid.uuid4())
            g4_allocator._write_nbh_file(
                nbh_file, 'llm-ds41', u,
                runtime_id='runtimes/r-%s' % u,
                request_id=req_orig,
                spec={'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
            )
            posts = []
            cancel_evt = threading.Event()
            cancel_evt.set()

            def ro_resp(m, u_url, k):
                if m == 'GET' and u_url.endswith('/v1beta/runtimes'):
                    return _FakeResp(200, {'runtimes': []})
                if m == 'POST':
                    posts.append(u_url)
                return _FakeResp(404, {})

            client = pub_api.PublicApiClient(
                _FakeSession(ro_resp), 'colab-cli-public-api-11223344',
                too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
            )
            with self.assertRaises(g4_allocator.AllocationError) as ctx_can:
                g4_allocator.grab_with_client(
                    'llm-ds41', _FakeStateObj(client), gpu='G4', min_balance=0,
                    nbh_file=nbh_file, cancel_event=cancel_evt, **kw
                )
            self.assertEqual(posts, [], 'Cancelled grab MUST be strictly read-only (0 POSTs)')
            self.assertEqual(ctx_can.exception.code, 130)
            self.assertFalse(ctx_can.exception.safe_to_clear_nbh)

    def test_public_proxy_info_zero_ttl_and_412_error_info_quota_vs_stockout(self):
        """P2-1 & P2-2: Explicit 0 TTL preserved; HTTP 412 ErrorInfo QUOTA_EXCEEDED fast-fails instead of looping as stockout."""
        _FakeStateObj, kw = self._alloc_test_env()

        # P2-1: Explicit 0 MUST NOT become 3600
        self.assertEqual(pub_api.PublicProxyInfo('', '', 0).token_expires_in_seconds, 0)
        self.assertEqual(pub_api.PublicProxyInfo('', '', None).token_expires_in_seconds, 3600)
        self.assertEqual(pub_api.PublicProxyInfo('', '').token_expires_in_seconds, 3600)

        # P2-2a: HTTP 412 with google.rpc.ErrorInfo.reason=QUOTA_EXCEEDED -> raises request error (NOT TooManyAssignmentsError)
        #        with error_reason='QUOTA_EXCEEDED', and grab_with_client fast-fails with code=6 (not stockout code=5)!
        quota_412_body = {
            'error': {
                'code': 412,
                'status': 'FAILED_PRECONDITION',
                'message': 'GPU quota exceeded for this project',
                'details': [{
                    '@type': 'type.googleapis.com/google.rpc.ErrorInfo',
                    'reason': 'QUOTA_EXCEEDED',
                    'domain': 'colaboratory.googleapis.com',
                }],
            }
        }
        post_cnt = {'n': 0}

        def resp_quota(m, u, k):
            if m == 'GET' and u.endswith('/v1beta/runtimes'):
                return _FakeResp(200, {'runtimes': []})
            if m == 'POST':
                post_cnt['n'] += 1
                return _FakeResp(412, quota_412_body)
            return _FakeResp(404, {})

        c_quota = pub_api.PublicApiClient(
            _FakeSession(resp_quota), 'colab-cli-public-api-11223344',
            too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
        )
        with self.assertRaises(_ReqErr) as req_ctx:
            c_quota.assign(uuid.uuid4(), variant='GPU', accelerator='G4')
        self.assertEqual(req_ctx.exception.status_code, 412)
        self.assertEqual(getattr(req_ctx.exception, 'error_reason', ''), 'QUOTA_EXCEEDED')

        # In grab_with_client, QUOTA_EXCEEDED fast-fails immediately (code=6) without retrying as stockout
        post_cnt['n'] = 0
        with self.assertRaises(g4_allocator.AllocationError) as grab_q:
            g4_allocator.grab_with_client(
                'llm-ds41', _FakeStateObj(c_quota), gpu='G4', min_balance=0,
                queue_timeout_s=600, no_wait=False, sleep_fn=lambda _: None, **kw
            )
        self.assertEqual(grab_q.exception.code, 6)
        self.assertIn('QUOTA_EXCEEDED', str(grab_q.exception))
        self.assertEqual(post_cnt['n'], 1)
        self.assertTrue(grab_q.exception.safe_to_clear_nbh)

        # P2-2b: Generic HTTP 412 / STOCKOUT without quota denial reason still maps to TooManyAssignmentsError -> code=5
        def resp_stockout(m, u, k):
            if m == 'GET' and u.endswith('/v1beta/runtimes'):
                return _FakeResp(200, {'runtimes': []})
            if m == 'POST':
                return _FakeResp(412, {'error': {'code': 412, 'status': 'FAILED_PRECONDITION', 'message': 'no G4 available'}})
            return _FakeResp(404, {})

        c_stock = pub_api.PublicApiClient(
            _FakeSession(resp_stockout), 'colab-cli-public-api-11223344',
            too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
        )
        with self.assertRaises(g4_allocator.AllocationError) as grab_s:
            g4_allocator.grab_with_client(
                'llm-ds41', _FakeStateObj(c_stock), gpu='G4', min_balance=0,
                no_wait=True, **kw
            )
        self.assertEqual(grab_s.exception.code, 5)
        self.assertTrue(grab_s.exception.safe_to_clear_nbh)

    def test_fsync_failure_blocks_post_and_preserves_existing_pending_record(self):
        """fsync OSError MUST fail PersistenceError, prevent any POST, and keep existing pending record untouched."""
        _FakeStateObj, kw = self._alloc_test_env()

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Direct _write_nbh_file when os.fsync fails -> raises PersistenceError & creates NO target/tmp file
            fresh_nbh = os.path.join(tmp, 'fresh_nbh.json')
            with mock.patch.object(g4_allocator.os, 'fsync', side_effect=OSError('simulated disk flush failure')):
                with self.assertRaises(g4_allocator.PersistenceError):
                    g4_allocator._write_nbh_file(fresh_nbh, 'llm-ds41', uuid.uuid4(), request_id=str(uuid.uuid4()))
            self.assertFalse(os.path.exists(fresh_nbh), 'Failed fsync must not publish allocator_nbh.json')
            self.assertEqual([n for n in os.listdir(tmp) if n.endswith('.tmp')], [])

            # 2. Full grab_with_client + real PublicApiClient when os.fsync fails on pre-POST persist:
            #    pre-existing pending_create record stays byte-for-byte intact and POST count == 0!
            nbh_file = os.path.join(tmp, 'allocator_nbh.json')
            orig_u = uuid.uuid4()
            orig_req = str(uuid.uuid4())
            g4_allocator._write_nbh_file(
                nbh_file, 'llm-ds41', orig_u,
                runtime_id='runtimes/r-%s' % orig_u,
                request_id=orig_req,
                spec={'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
            )
            with open(nbh_file, 'r', encoding='utf-8') as f:
                orig_raw = f.read()

            posts = []

            def responder(m, u, k):
                if m == 'GET' and u.endswith('/v1beta/runtimes'):
                    return _FakeResp(200, {'runtimes': []})
                if m == 'POST':
                    posts.append(u)
                    return _FakeResp(200, {'name': 'operations/must-not-run', 'done': False})
                return _FakeResp(404, {})

            client = pub_api.PublicApiClient(
                _FakeSession(responder), 'colab-cli-public-api-11223344',
                too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
            )
            with mock.patch.object(g4_allocator.os, 'fsync', side_effect=OSError('simulated disk flush failure')):
                with self.assertRaises(g4_allocator.AllocationError) as ctx:
                    g4_allocator.grab_with_client(
                        'llm-ds41', _FakeStateObj(client), gpu='G4', min_balance=0,
                        nbh_file=nbh_file, no_wait=True, **kw
                    )
            self.assertEqual(ctx.exception.code, 12)
            self.assertFalse(ctx.exception.safe_to_clear_nbh)
            self.assertEqual(posts, [], 'os.fsync OSError MUST prevent any POST /v1beta/runtimes')
            with open(nbh_file, 'r', encoding='utf-8') as f:
                self.assertEqual(f.read(), orig_raw, 'Existing pending record must stay byte-for-byte intact')

    def test_assign_type_error_after_post_never_retries_or_clears_record(self):
        """Internal TypeError raised after POST inside assign() MUST NOT trigger a second POST or wipe persisted IDs."""
        _FakeStateObj, kw = self._alloc_test_env()

        with tempfile.TemporaryDirectory() as tmp:
            nbh_file = os.path.join(tmp, 'allocator_nbh.json')
            posts = []

            def responder(m, u, k):
                if m == 'GET' and u.endswith('/v1beta/runtimes'):
                    return _FakeResp(200, {'runtimes': []})
                if m == 'POST' and u.endswith('/v1beta/runtimes'):
                    posts.append(k.get('params'))
                    return _FakeResp(200, {
                        'name': 'operations/op-after-post-typeerr',
                        'done': True,
                        'response': {
                            'name': 'runtimes/' + k['params']['runtimeId'],
                            'connectionInfo': {'url': 'https://rt', 'token': 'tok', 'expireTime': '2099-01-01T00:00:00Z'},
                            'runtimeSpec': {'variant': 'VARIANT_GPU', 'accelerator': 'G4', 'shape': 'SHAPE_STANDARD'},
                        },
                    })
                return _FakeResp(404, {})

            client = pub_api.PublicApiClient(
                _FakeSession(responder), 'colab-cli-public-api-11223344',
                too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
            )
            # Simulate an unexpected internal TypeError during response parsing AFTER POST succeeded
            with mock.patch.object(client, '_parse_runtime', side_effect=TypeError('unexpected parse type error')):
                with self.assertRaises(TypeError):
                    g4_allocator.grab_with_client(
                        'llm-ds41', _FakeStateObj(client), gpu='G4', min_balance=0,
                        nbh_file=nbh_file, no_wait=True, **kw
                    )
            self.assertEqual(len(posts), 1, 'TypeError inside assign() after POST must NEVER trigger a second POST')
            with open(nbh_file, 'r', encoding='utf-8') as f:
                saved = json.load(f)
            self.assertEqual(saved.get('op_name'), 'operations/op-after-post-typeerr')
            self.assertEqual(saved.get('request_id'), posts[0]['requestId'])

            # Also verify minimal test double signature without extra kwargs works cleanly on single call
            called_minimal = []

            class _MinimalPubClient:
                use_public_api = True

                def get_consumption_user_info(self):
                    return type('I', (), {'paid_compute_units_balance': 100.0})()

                def list_assignments(self):
                    return []

                def assign(self, nbh, variant=None, accelerator=None, shape=None):
                    called_minimal.append(str(nbh))
                    return pub_api.PublicAssignResult(
                        'runtimes/r-%s' % nbh, 'm-s-min', 'G4', 'GPU',
                        pub_api.PublicProxyInfo('https://rt', 'tok', 3600),
                    )

            res_min = g4_allocator.grab_with_client(
                'llm-ds41', _FakeStateObj(_MinimalPubClient()), gpu='G4', min_balance=0,
                verify_vram_fn=lambda _s: {'status': 'ok', 'info': 'RTX PRO 6000 (97887 MiB)'}, **kw
            )
            self.assertTrue(res_min['ok'])
            self.assertEqual(len(called_minimal), 1)


class TestPublicApiAccountScopingAndUserProjectDenied(unittest.TestCase):
    @staticmethod
    def _fake_jwt(email):
        payload = base64.urlsafe_b64encode(
            json.dumps({'email': email}).encode('utf-8')
        ).decode('ascii').rstrip('=')
        return 'eyJhbGciOiJSUzI1NiJ9.%s.sig' % payload

    def test_legacy_config_without_account_email_remains_compatible(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, 'public_api.json')
            cli_path = os.path.join(tmp, 'settings.json')
            with open(pub_path, 'w', encoding='utf-8') as f:
                json.dump({
                    'quota_project': 'colab-cli-public-api-11223344',
                    'enabled': True,
                    'public_api_supported': True,
                }, f)

            loaded = pub_api.load_public_api_config(
                config_path=pub_path, cli_settings_path=cli_path, account_email='alice@example.com'
            )
            self.assertEqual(loaded['quota_project'], 'colab-cli-public-api-11223344')
            self.assertFalse(loaded['account_mismatch'])

    def test_account_switch_logout_restore_and_wrap_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, 'public_api.json')
            cli_path = os.path.join(tmp, 'settings.json')
            with open(cli_path, 'w', encoding='utf-8') as f:
                json.dump({'use_public_api': True}, f)

            # 1. Alice binds project A
            with mock.patch.object(pub_api, '_cli_supports_native_quota_project', return_value=True):
                pub_api.save_public_api_config(
                    'colab-cli-public-api-aaaa1111',
                    enabled=True,
                    public_api_supported=True,
                    config_path=pub_path,
                    cli_settings_path=cli_path,
                    account_email='Alice@Example.com',
                )

            # 2. Bob is logged in externally (e.g. via CLI) -> mismatch detected BEFORE any HTTP call!
            bob_creds = type('_Creds', (), {'id_token': self._fake_jwt('bob@example.com')})()
            bob_sess = _FakeSession(lambda *a, **kw: (_ for _ in ()).throw(AssertionError('must not send HTTP on mismatch')))
            bob_sess.credentials = bob_creds

            bob_cfg = pub_api.load_public_api_config(
                config_path=pub_path, cli_settings_path=cli_path, account_email='bob@example.com'
            )
            self.assertEqual(bob_cfg['quota_project'], '')
            self.assertTrue(bob_cfg['account_mismatch'])
            self.assertEqual(bob_cfg['stale_quota_project'], 'colab-cli-public-api-aaaa1111')

            probe = pub_api.probe_public_api_status(
                bob_creds, config_path=pub_path, cli_settings_path=cli_path, session=bob_sess
            )
            self.assertFalse(probe['ready'])
            self.assertFalse(probe['configured'])
            self.assertTrue(probe['account_mismatch'])
            self.assertEqual(probe['error_reason'], 'ACCOUNT_MISMATCH')
            self.assertEqual(len(bob_sess.calls), 0)

            fake_state = type('_S', (), {'client': type('_C', (), {'session': bob_sess})(), '_client': None})()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('LLM_COLAB_ALLOW_LEGACY_ASSIGN', None)
                with self.assertRaises(RuntimeError) as ctx:
                    pub_api.wrap_state_for_public_api(
                        fake_state, config_path=pub_path, cli_settings_path=cli_path, require_public_api=True
                    )
                self.assertIn('其他账号', str(ctx.exception))
                self.assertNotIn('alice@example.com', str(ctx.exception).lower())

                # Non-requiring path safely returns False instead of sending Alice's quota project
                _, via_pub = pub_api.wrap_state_for_public_api(
                    fake_state, config_path=pub_path, cli_settings_path=cli_path, require_public_api=False
                )
                self.assertFalse(via_pub)

            # 3. Switching in UI from Alice -> Bob clears active project (incl. settings.json) while keeping Alice's map
            with mock.patch.object(pub_api, '_cli_supports_native_quota_project', return_value=True):
                sw = pub_api.switch_public_api_account(
                    new_email='bob@example.com',
                    prev_email='alice@example.com',
                    config_path=pub_path,
                    cli_settings_path=cli_path,
                )
            self.assertTrue(sw['cleared'])
            self.assertEqual(sw['quota_project'], '')
            with open(cli_path, 'r', encoding='utf-8') as f:
                cli_after_sw = json.load(f)
            self.assertNotIn('quota_project', cli_after_sw)
            self.assertFalse(cli_after_sw.get('use_public_api', False))

            # 4. Bob initializes his own project B -> both A and B preserved
            pub_api.save_public_api_config(
                'colab-cli-public-api-bbbb2222',
                enabled=True,
                public_api_supported=True,
                config_path=pub_path,
                cli_settings_path=cli_path,
                account_email='bob@example.com',
            )

            # 5. Switching back to Alice seamlessly restores project A
            sw_back = pub_api.switch_public_api_account(
                new_email='alice@example.com',
                prev_email='bob@example.com',
                config_path=pub_path,
                cli_settings_path=cli_path,
            )
            self.assertFalse(sw_back['cleared'])
            self.assertEqual(sw_back['quota_project'], 'colab-cli-public-api-aaaa1111')

            # 6. Logout unbinds active project while preserving per-account mappings
            ub = pub_api.unbind_active_public_api_account(
                prev_email='alice@example.com',
                config_path=pub_path,
                cli_settings_path=cli_path,
            )
            self.assertTrue(ub['changed'])
            raw_after_logout = pub_api.load_public_api_config(config_path=pub_path, cli_settings_path=cli_path)
            self.assertEqual(raw_after_logout['quota_project'], '')
            self.assertEqual(raw_after_logout['account_projects'].get('alice@example.com'), 'colab-cli-public-api-aaaa1111')
            self.assertEqual(raw_after_logout['account_projects'].get('bob@example.com'), 'colab-cli-public-api-bbbb2222')

            # Even if stale settings.json still had Alice's old project, unbound public_api.json blocks it;
            # but a brand-new project written by future CLI 1.0 `colab init-gcp-project` IS picked up.
            with open(cli_path, 'w', encoding='utf-8') as f:
                json.dump({'quota_project': 'colab-cli-public-api-aaaa1111'}, f)
            self.assertEqual(
                pub_api.load_public_api_config(config_path=pub_path, cli_settings_path=cli_path)['quota_project'],
                '',
            )
            with open(cli_path, 'w', encoding='utf-8') as f:
                json.dump({'quota_project': 'colab-cli-public-api-cccc3333'}, f)
            self.assertEqual(
                pub_api.load_public_api_config(config_path=pub_path, cli_settings_path=cli_path)['quota_project'],
                'colab-cli-public-api-cccc3333',
            )

    def test_ambiguous_legacy_switch_does_not_misattribute_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, 'public_api.json')
            cli_path = os.path.join(tmp, 'settings.json')
            with open(pub_path, 'w', encoding='utf-8') as f:
                json.dump({'quota_project': 'colab-cli-public-api-aaaa1111', 'enabled': True}, f)

            # Previous token missing (prev_email=''), legacy file has no account_email -> must NOT bind Bob
            res = pub_api.switch_public_api_account(
                new_email='bob@example.com',
                prev_email='',
                config_path=pub_path,
                cli_settings_path=cli_path,
            )
            self.assertFalse(res['changed'])
            loaded = pub_api.load_public_api_config(config_path=pub_path, cli_settings_path=cli_path)
            self.assertEqual(loaded['account_email'], '')
            self.assertNotIn('bob@example.com', loaded['account_projects'])

    def test_user_project_denied_403_in_probe_and_grab_sync_sessions(self):
        err_payload = {
            'error': {
                'code': 403,
                'message': 'Caller does not have required permission to use project colab-cli-public-api-dead9999. Grant the caller the roles/serviceusage.serviceUsageConsumer role, or a custom role with the serviceusage.services.use permission.',
                'status': 'PERMISSION_DENIED',
                'details': [{
                    '@type': 'type.googleapis.com/google.rpc.ErrorInfo',
                    'reason': 'USER_PROJECT_DENIED',
                    'domain': 'googleapis.com',
                }],
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, 'public_api.json')
            cli_path = os.path.join(tmp, 'settings.json')
            with open(pub_path, 'w', encoding='utf-8') as f:
                json.dump({'quota_project': 'colab-cli-public-api-dead9999', 'enabled': True}, f)

            sess = _FakeSession(lambda m, u, kw: _FakeResp(403, err_payload, reason='Forbidden'))
            probe = pub_api.probe_public_api_status(
                creds=None, config_path=pub_path, cli_settings_path=cli_path, session=sess
            )
            self.assertFalse(probe['ready'])
            self.assertEqual(probe['http_status'], 403)
            self.assertEqual(probe['error_reason'], 'USER_PROJECT_DENIED')
            self.assertIn('USER_PROJECT_DENIED', probe['error'])
            self.assertIn('重新开通 Public API', probe['error'])

            # Also verify grab_with_client translates sync_sessions() 403 USER_PROJECT_DENIED cleanly
            pub_client = pub_api.PublicApiClient(
                sess, 'colab-cli-public-api-dead9999',
                too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
            )

            class _StateObj:
                def __init__(self, client):
                    self.client = client

                def sync_sessions(self):
                    return {}, self.client.list_assignments()

            pub_client.get_consumption_user_info = lambda: type('I', (), {'paid_compute_units_balance': 50.0})()
            kw = dict(
                accelerator_enum=type('A', (), {'G4': pub_api._EnumLike('G4', 'G4'), 'NONE': pub_api._EnumLike('NONE', 'NONE')}),
                variant_enum=type('V', (), {'GPU': pub_api._EnumLike('GPU', 'GPU')}),
                resolve_shape_fn=lambda a, high_mem=False: pub_api._EnumLike('STANDARD', 0),
                session_state_cls=lambda **d: type('SS', (), d)(),
                exc_too_many=_TooManyErr,
                exc_request=_ReqErr,
                exc_timeout=TimeoutError,
                exc_conn=ConnectionError,
                status_code_fn=lambda e: getattr(e, 'status_code', None),
            )
            with self.assertRaises(g4_allocator.AllocationError) as ctx:
                g4_allocator.grab_with_client('llm-ds41', _StateObj(pub_client), gpu='G4', min_balance=0, **kw)
            self.assertEqual(ctx.exception.code, 6)
            self.assertFalse(ctx.exception.safe_to_clear_nbh)
            self.assertIn('USER_PROJECT_DENIED', str(ctx.exception))
            self.assertIn('重新开通 Public API', str(ctx.exception))

            # Non-USER_PROJECT_DENIED sync error preserves original exception (no over-catching)
            sess_500 = _FakeSession(lambda m, u, kw: _FakeResp(500, {'error': {'code': 500, 'message': 'internal'}}))
            pub_500 = pub_api.PublicApiClient(
                sess_500, 'colab-cli-public-api-dead9999',
                too_many_exc_cls=_TooManyErr, request_exc_cls=_ReqErr,
            )
            pub_500.get_consumption_user_info = lambda: type('I', (), {'paid_compute_units_balance': 50.0})()
            with self.assertRaises(_ReqErr):
                g4_allocator.grab_with_client('llm-ds41', _StateObj(pub_500), gpu='G4', min_balance=0, **kw)

    def test_audit_regressions_userinfo_fallback_lazy_state_and_unbound_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = os.path.join(tmp, 'public_api.json')
            cli_path = os.path.join(tmp, 'settings.json')

            # 1. Bug #2: wrap_state_for_public_api MUST NOT evaluate lazy state_obj.client when unconfigured or logged out!
            client_accessed = []

            class _LazyColabState:
                _client = None
                auth_provider = 'oauth2'

                @property
                def client(self):
                    client_accessed.append(True)
                    raise AssertionError('must not evaluate lazy state_obj.client when unconfigured or logged out!')

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('LLM_COLAB_ALLOW_LEGACY_ASSIGN', None)
                with self.assertRaises(RuntimeError):
                    pub_api.wrap_state_for_public_api(
                        _LazyColabState(), config_path=pub_path, cli_settings_path=cli_path, require_public_api=True
                    )
                _, using_pub = pub_api.wrap_state_for_public_api(
                    _LazyColabState(), config_path=pub_path, cli_settings_path=cli_path, require_public_api=False
                )
                self.assertFalse(using_pub)
            self.assertEqual(client_accessed, [])

            # Even when account_projects is populated (after logout), if no stored credentials exist, do NOT touch .client!
            pub_api.save_public_api_config(
                'colab-cli-public-api-aaaa1111', config_path=pub_path, cli_settings_path=cli_path,
                account_email='alice@example.com',
            )
            pub_api.unbind_active_public_api_account(
                prev_email='alice@example.com', config_path=pub_path, cli_settings_path=cli_path
            )
            with mock.patch.object(pub_api, '_state_has_ready_credentials', return_value=False):
                _, using_pub2 = pub_api.wrap_state_for_public_api(
                    _LazyColabState(), config_path=pub_path, cli_settings_path=cli_path, require_public_api=False
                )
                self.assertFalse(using_pub2)
                with self.assertRaises(RuntimeError) as ctx_lo:
                    pub_api.wrap_state_for_public_api(
                        _LazyColabState(), config_path=pub_path, cli_settings_path=cli_path, require_public_api=True
                    )
                self.assertIn('未检测到本地 Google Colab 登录凭据', str(ctx_lo.exception))
            self.assertEqual(client_accessed, [])

            # 2. Bug #1: Real keyring tokens often have id_token=None, account=''; init_free_quota_project and
            # wrap_state_for_public_api (when account scoping exists) resolve caller email via oauth2/v3/userinfo!
            def bob_init_responder(m, u, kw):
                if 'oauth2/v3/userinfo' in u:
                    return _FakeResp(200, {'email': 'bob@example.com'})
                if m == 'GET' and '/v1/projects' in u:
                    return _FakeResp(200, {'projects': [{'projectId': 'colab-cli-public-api-bbbb2222', 'name': 'B'}]})
                if m == 'POST' and ':enable' in u:
                    return _FakeResp(200, {'done': True})
                if m == 'GET' and u.endswith('/v1beta/runtimes'):
                    return _FakeResp(200, {'runtimes': []})
                return _FakeResp(404, {})

            bob_creds_no_id = type('_Creds', (), {'id_token': None, 'account': ''})()
            res_init = pub_api.init_free_quota_project(
                creds=bob_creds_no_id,
                config_path=pub_path,
                cli_settings_path=cli_path,
                base_session=_FakeSession(bob_init_responder),
                sleep_fn=lambda _: None,
            )
            self.assertTrue(res_init['ok'])
            cfg_after = pub_api.load_public_api_config(config_path=pub_path, cli_settings_path=cli_path)
            self.assertEqual(cfg_after['account_email'], 'bob@example.com')
            self.assertEqual(cfg_after['account_projects'].get('bob@example.com'), 'colab-cli-public-api-bbbb2222')
            self.assertEqual(cfg_after['account_projects'].get('alice@example.com'), 'colab-cli-public-api-aaaa1111')

            # External `colab auth login` switched back to Alice (token has no id_token/account) -> wrap resolves Alice's proj-A!
            alice_sess = _FakeSession(lambda m, u, kw: _FakeResp(200, {'email': 'alice@example.com'}) if 'userinfo' in u else _FakeResp(404, {}))
            alice_sess.credentials = type('_Creds', (), {'id_token': None, 'account': ''})()
            st_alice = type('_S', (), {'client': type('_C', (), {'session': alice_sess})(), '_client': None})()
            _, ok_alice = pub_api.wrap_state_for_public_api(
                st_alice, config_path=pub_path, cli_settings_path=cli_path, require_public_api=True
            )
            self.assertTrue(ok_alice)
            self.assertEqual(st_alice._client.quota_project, 'colab-cli-public-api-aaaa1111')

            # External `colab auth login` switched to Charlie (no project) -> wrap blocks Bob's proj-B instead of 403!
            charlie_sess = _FakeSession(lambda m, u, kw: _FakeResp(200, {'email': 'charlie@example.com'}) if 'userinfo' in u else _FakeResp(404, {}))
            charlie_sess.credentials = type('_Creds', (), {'id_token': None, 'account': ''})()
            st_charlie = type('_S', (), {'client': type('_C', (), {'session': charlie_sess})(), '_client': None})()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('LLM_COLAB_ALLOW_LEGACY_ASSIGN', None)
                with self.assertRaises(RuntimeError) as ctx_ch:
                    pub_api.wrap_state_for_public_api(
                        st_charlie, config_path=pub_path, cli_settings_path=cli_path, require_public_api=True
                    )
                self.assertIn('其他账号', str(ctx_ch.exception))

            # 3. Bug #4: Unbinding legacy config with empty account_projects STILL blocks stale settings.json AND clears public_api_supported
            pub_path2 = os.path.join(tmp, 'public_api_legacy.json')
            cli_path2 = os.path.join(tmp, 'settings_legacy.json')
            with open(pub_path2, 'w', encoding='utf-8') as f:
                json.dump({'quota_project': 'colab-cli-public-api-55556666', 'enabled': True, 'public_api_supported': True}, f)
            with open(cli_path2, 'w', encoding='utf-8') as f:
                json.dump({'quota_project': 'colab-cli-public-api-55556666', 'public_api_supported': True}, f)

            # Simulate settings.json write failure during unbind (only public_api.json updated)
            orig_atomic = pub_api._atomic_write_json
            def _fail_cli_write(path, obj):
                if path == cli_path2:
                    raise OSError('simulated read-only settings.json')
                return orig_atomic(path, obj)

            with mock.patch.object(pub_api, '_atomic_write_json', side_effect=_fail_cli_write):
                pub_api.unbind_active_public_api_account(
                    prev_email='', config_path=pub_path2, cli_settings_path=cli_path2
                )
            reloaded = pub_api.load_public_api_config(config_path=pub_path2, cli_settings_path=cli_path2)
            self.assertEqual(reloaded['quota_project'], '')
            self.assertIsNone(reloaded['public_api_supported'])


if __name__ == '__main__':
    unittest.main()
