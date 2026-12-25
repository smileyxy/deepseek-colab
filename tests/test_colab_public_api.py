"""Offline unit tests for Colab Public API LRO client, zero-gcloud free GCP quota project
initializer, strict no-legacy-fallback guard, future CLI 1.0 auto-delegation, and gateway API.

Strictly offline: uses only fake HTTP sessions and isolated temporary directories.
"""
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
            saved = json.loads(open(nbh_file, encoding='utf-8').read())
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


if __name__ == '__main__':
    unittest.main()
