"""Offline tests for zero-risk G4 allocator, vm_watchdog self-destruct, watchdog fusion, and dual-track ledger."""
import os
import sys
import tempfile
import threading
import time
import unittest
from enum import Enum

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(ROOT, 'vm')
for p in (ROOT, VM_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from core import allocator, ledger, watchdog
import vm_watchdog


class FakeAcc(Enum):
    NONE = 'NONE'
    T4 = 'T4'
    G4 = 'G4'


class FakeVar(Enum):
    DEFAULT = 'DEFAULT'
    GPU = 'GPU'


class FakeShape(Enum):
    STANDARD = 'STANDARD'
    HIGH_RAM = 'HIGH_RAM'


class FakeTooMany(Exception):
    pass


class FakeReqErr(Exception):
    def __init__(self, code):
        super().__init__('HTTP %s' % code)
        self.status_code = code


class FakeTimeout(Exception):
    pass


class FakeConnErr(Exception):
    pass


class FakeAssign:
    def __init__(self, endpoint, accelerator, variant=FakeVar.GPU):
        self.endpoint = endpoint
        self.accelerator = accelerator
        self.variant = variant
        self.runtime_proxy_token = 'tok'
        self.runtime_proxy_info = None


class FakeStore:
    def __init__(self):
        self.items = {}

    def add(self, s):
        self.items[s.name] = s

    def remove(self, name):
        self.items.pop(name, None)


class FakeSessionState:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class FakeState:
    def __init__(self, client, local_sessions=None, assignments=None):
        self.client = client
        self.store = FakeStore()
        self._local = local_sessions or {}
        self._assignments = assignments or []

    def sync_sessions(self):
        return dict(self._local), list(self._assignments)


class TestAllocator(unittest.TestCase):
    def _kwargs(self):
        return dict(
            exc_too_many=FakeTooMany,
            exc_request=FakeReqErr,
            exc_timeout=FakeTimeout,
            exc_conn=FakeConnErr,
            status_code_fn=lambda e: e.status_code,
            accelerator_enum=FakeAcc,
            variant_enum=FakeVar,
            shape_enum=FakeShape,
            resolve_shape_fn=lambda acc, high_mem=False: FakeShape.HIGH_RAM,
            session_state_cls=FakeSessionState,
            post_resp_cls=None,
            sleep_fn=lambda _: None,
            rng=lambda a, b: 0.0,
        )

    def test_balance_gate_blocks_before_assign(self):
        calls = []

        class Client:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 2.0})()

            def assign(self, *a, **kw):
                calls.append(1)

        with self.assertRaises(allocator.AllocationError) as ctx:
            allocator.grab_with_client('s1', FakeState(Client()), min_balance=5.0, **self._kwargs())
        self.assertEqual(ctx.exception.code, 2)
        self.assertEqual(calls, [])

    def test_adopt_live_matching_g4(self):
        ep = 'ep-live-1'
        existing = FakeSessionState(name='s1', endpoint=ep, accelerator=FakeAcc.G4)
        live = FakeAssign(ep, FakeAcc.G4)

        class Client:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, *a, **kw):
                raise AssertionError('must not assign when matching G4 is alive')

        res = allocator.grab_with_client('s1', FakeState(Client(), {'s1': existing}, [live]), **self._kwargs())
        self.assertTrue(res['adopted'])
        self.assertEqual(res['attempts'], 0)

    def test_412_own_gpu_fast_fails(self):
        own = FakeAssign('ep-other', FakeAcc.T4, FakeVar.GPU)

        class Client:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, *a, **kw):
                raise FakeTooMany()

            def list_assignments(self):
                return [own]

        with self.assertRaises(allocator.AllocationError) as ctx:
            allocator.grab_with_client('s1', FakeState(Client(), {}, [own]), **self._kwargs())
        self.assertEqual(ctx.exception.code, 4)

    def test_timeout_and_503_keep_same_nbh_idempotent(self):
        seen_nbhs = []
        seq = [FakeTimeout('net'), FakeReqErr(503), FakeTooMany('412'), FakeAssign('ep-g4', FakeAcc.G4)]

        class Client:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, nbh, **kw):
                seen_nbhs.append(str(nbh))
                item = seq.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item

            def list_assignments(self):
                return []

        res = allocator.grab_with_client(
            's1', FakeState(Client()), verify_vram_fn=lambda _: (True, 'RTX PRO 6000 (97887 MiB)'), **self._kwargs()
        )
        self.assertTrue(res['ok'])
        self.assertEqual(len(seen_nbhs), 4)
        self.assertEqual(len(set(seen_nbhs)), 1, 'must reuse identical notebook_hash across timeout, 503, and 412 stockout')

    def test_503_ownership_proof_rejects_external_web_g4_and_recovers_owned_nbh(self):
        # Case A (Point 4 CRITICAL): HTTP 503 followed by a web-created G4 in cloud where
        # GET /tun/m/assign?nbh=<OUR_NBH> returns only an XSRF token (NOT Assignment).
        # MUST NOT hijack the user's web G4! Must raise code=4 for manual adoption.
        web_g4 = FakeAssign('ep-web-g4', FakeAcc.G4)
        unassigned_a = []
        sync_calls_a = [0]

        class ClientWebRace:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, nbh, **kw):
                raise FakeReqErr(503)

            def _get_assignment(self, nbh, **kw):
                # XSRF token response (no .endpoint) -> proves OUR nbh does NOT own ep-web-g4
                return type('GetResp', (), {'token': 'xsrf-only'})()

            def list_assignments(self):
                return [web_g4]

            def unassign(self, ep):
                unassigned_a.append(ep)

        class StateWebRace(FakeState):
            def sync_sessions(self):
                sync_calls_a[0] += 1
                if sync_calls_a[0] == 1:
                    return {}, []
                return {}, [web_g4]

        st_a = StateWebRace(ClientWebRace())
        with self.assertRaises(allocator.AllocationError) as ctx_web:
            allocator.grab_with_client(
                's1', st_a, verify_vram_fn=lambda _: (True, 'RTX PRO 6000 (97887 MiB)'), **self._kwargs()
            )
        self.assertEqual(ctx_web.exception.code, 4, 'external web G4 during 503 must raise code=4, never hijack')
        self.assertEqual(st_a.store.items, {}, 'must not bind external web G4 automatically')
        self.assertEqual(unassigned_a, [], 'must never unassign external web G4')

        # Case B: HTTP 503 where OUR OWN nbh actually succeeded late on Google's backend:
        # GET /tun/m/assign?nbh=<OUR_NBH> returns Assignment(endpoint='ep-owned-g4') matching cloud G4.
        # Must recover cleanly with only 1 assign() call!
        owned_g4 = FakeAssign('ep-owned-g4', FakeAcc.G4)
        assign_calls_b = []
        sync_calls_b = [0]

        class ClientOwnedRace:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, nbh, **kw):
                assign_calls_b.append(str(nbh))
                raise FakeReqErr(503)

            def _get_assignment(self, nbh, **kw):
                return owned_g4

            def list_assignments(self):
                return [owned_g4]

        class StateOwnedRace(FakeState):
            def sync_sessions(self):
                sync_calls_b[0] += 1
                if sync_calls_b[0] == 1:
                    return {}, []
                return {}, [owned_g4]

        res_rec = allocator.grab_with_client(
            's1', StateOwnedRace(ClientOwnedRace()), verify_vram_fn=lambda _: (True, 'RTX PRO 6000 (97887 MiB)'), **self._kwargs()
        )
        self.assertTrue(res_rec['ok'])
        self.assertEqual(res_rec['endpoint'], 'ep-owned-g4')
        self.assertEqual(len(assign_calls_b), 1, 'server-proven owned G4 must be recovered without second assign()')

        # Case C (Point 1 & Point 2): No redundant post-503 list_assignments() call, AND
        # pre-retry sync_sessions() failure is FAIL-CLOSED (does not call assign() blindly!).
        assign_calls_c = []
        list_calls_c = [0]
        sync_seq_c = [({}, []), RuntimeError('transient sync outage'), ({}, [])]
        assign_seq_c = [FakeReqErr(503), FakeAssign('ep-ok-c', FakeAcc.G4)]

        class ClientSyncFail:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, nbh, **kw):
                assign_calls_c.append(str(nbh))
                it = assign_seq_c.pop(0)
                if isinstance(it, Exception):
                    raise it
                return it

            def list_assignments(self):
                list_calls_c[0] += 1
                return []

        class StateSyncFail(FakeState):
            def sync_sessions(self):
                nxt = sync_seq_c.pop(0)
                if isinstance(nxt, Exception):
                    raise nxt
                return nxt

        res_c = allocator.grab_with_client(
            's1', StateSyncFail(ClientSyncFail()), verify_vram_fn=lambda _: (True, 'RTX PRO 6000 (97887 MiB)'), **self._kwargs()
        )
        self.assertTrue(res_c['ok'])
        self.assertEqual(len(assign_calls_c), 2, 'must skip assign() when pre-retry sync fails and only retry after sync succeeds')
        self.assertEqual(len(set(assign_calls_c)), 1, 'must preserve identical nbh across 503 and sync retry')
        self.assertEqual(list_calls_c[0], 0, '503 retry loop must not make redundant post-503 list_assignments() calls')

        # Case D: 429 rate limit preserves identical nbh, redacts secrets, and strips HTML 503 tags
        seen_429 = []
        seq_d = [FakeReqErr(429), FakeAssign('ep-ok-d', FakeAcc.G4)]

        class Client429:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, nbh, **kw):
                seen_429.append(str(nbh))
                it = seq_d.pop(0)
                if isinstance(it, Exception):
                    raise it
                return it

            def list_assignments(self):
                return []

        res_d = allocator.grab_with_client(
            's1', FakeState(Client429()), verify_vram_fn=lambda _: (True, 'RTX PRO 6000 (97887 MiB)'), **self._kwargs()
        )
        self.assertTrue(res_d['ok'])
        self.assertEqual(seen_429[0], seen_429[1], '429 rate limit must preserve identical nbh')

        fake_exc = type('E', (Exception,), {
            'response': type('R', (), {'text': ")]}'\n{\"outcome\":5,\"token\":\"secret-abc-123\"}"})()
        })()
        snip = allocator._extract_error_snippet(fake_exc)
        self.assertIn('outcome', snip)
        self.assertNotIn('secret-abc-123', snip)

        html_exc = type('E', (Exception,), {
            'response': type('R', (), {
                'text': '<!DOCTYPE html><html lang=en><head><meta charset=utf-8><style>body{color:red}</style><title>Error 503 (Server Error)!!1</title></head><body><p><b>503.</b> That&#39;s an error. The service is temporarily unavailable.</p></body></html>'
            })()
        })()
        html_snip = allocator._extract_error_snippet(html_exc)
        self.assertIn('Error 503 (Server Error)', html_snip)
        self.assertIn("That's an error", html_snip)
        self.assertNotIn('<meta', html_snip)
        self.assertNotIn('color:red', html_snip)

    def test_vram_error_text_with_mib_never_unassigns_only_structured_downgrade_does(self):
        # 1. Error text containing '< 85000 MiB' (both structured inconclusive AND legacy 2-tuple) -> MUST NEVER unassign!
        for bad_ret in (
            {'status': 'inconclusive', 'info': 'CUDA error: failed allocating 2048 MiB buffer'},
            (False, 'RuntimeError: requested 1024 MiB but driver busy'),
            (False, 'colab exec timeout'),
        ):
            unassigned_to = []

            class ClientTimeoutVram:
                def get_consumption_user_info(self):
                    return type('I', (), {'paid_compute_units_balance': 100.0})()

                def assign(self, nbh, **kw):
                    return FakeAssign('ep-g4-slow-kernel', FakeAcc.G4)

                def unassign(self, ep):
                    unassigned_to.append(ep)

                def list_assignments(self):
                    return []

            st_to = FakeState(ClientTimeoutVram())
            with self.assertRaises(allocator.AllocationError) as c_to:
                allocator.grab_with_client(
                    's1', st_to, verify_vram_fn=lambda _, r=bad_ret: r, **self._kwargs()
                )
            self.assertEqual(c_to.exception.code, 10)
            self.assertEqual(unassigned_to, [], 'error text containing MiB must NEVER trigger unassign: %r' % (bad_ret,))
            self.assertNotIn('s1', st_to.store.items, 'must detach local alias so orphan banner surfaces preserved G4')

        # 2. Explicit structured downgrade verdict -> MUST unassign & retry!
        unassigned_dg = []
        seq_dg = [FakeAssign('ep-fake-g4', FakeAcc.G4), FakeAssign('ep-real-g4', FakeAcc.G4)]
        vram_seq = [
            {'status': 'downgrade', 'info': 'Tesla T4 (15360 MiB)', 'mib': 15360},
            {'status': 'ok', 'info': 'RTX PRO 6000 (97887 MiB)', 'mib': 97887},
        ]

        class ClientDowngradeVram:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, nbh, **kw):
                return seq_dg.pop(0)

            def unassign(self, ep):
                unassigned_dg.append(ep)

            def list_assignments(self):
                return []

        res_dg = allocator.grab_with_client(
            's1', FakeState(ClientDowngradeVram()), verify_vram_fn=lambda _: vram_seq.pop(0), **self._kwargs()
        )
        self.assertTrue(res_dg['ok'])
        self.assertEqual(unassigned_dg, ['ep-fake-g4'])
        self.assertEqual(res_dg['endpoint'], 'ep-real-g4')
        self.assertNotEqual(res_dg['nbh_history'][0], res_dg['nbh_history'][1])

    def test_retry_after_uncapped_seconds_and_http_date_and_strict_deadline(self):
        # 1. Server Retry-After: 600s must NOT be capped to 180s or 300s across any profile
        for prof in ('standard', 'fast', 'balanced', 'gentle'):
            d = allocator.jitter_delay(1, retry_after='600', rng=lambda a, b: 0.0, backoff_profile=prof, is_rate_limited=True)
            self.assertGreaterEqual(d, 600.0, 'profile %s must honor full 600s Retry-After' % prof)

        # 2. HTTP-date format Retry-After (RFC 7231)
        import datetime as _dt
        from email.utils import format_datetime
        base_dt = _dt.datetime(2026, 12, 24, 3, 20, 0, tzinfo=_dt.timezone.utc)
        target_dt = base_dt + _dt.timedelta(seconds=600)
        http_date = format_datetime(target_dt, usegmt=True)
        parsed = allocator.parse_retry_after(http_date, now_ts=base_dt.timestamp())
        self.assertAlmostEqual(parsed, 600.0, delta=0.5)
        d_date = allocator.jitter_delay(
            1, retry_after=http_date, rng=lambda a, b: 0.0,
            backoff_profile='gentle', is_rate_limited=True, now_ts=base_dt.timestamp(),
        )
        self.assertAlmostEqual(d_date, 600.0, delta=0.5)

        # 3. Strict deadline: 1s budget with 503 -> NEVER sleeps 45s and NEVER fires attempt #2!
        now = [0.0]
        calls = []
        sleeps = []

        class Client503Short:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, nbh, **kw):
                calls.append(now[0])
                now[0] += 0.2
                raise FakeReqErr(503)

            def list_assignments(self):
                return []

        def _sleep_adv(s):
            sleeps.append(s)
            now[0] += s

        kw = {k: v for k, v in self._kwargs().items() if k != 'sleep_fn'}
        with self.assertRaises(allocator.AllocationError) as ctx_1s:
            allocator.grab_with_client(
                's1', FakeState(Client503Short()), queue_timeout_s=1.0,
                clock_fn=lambda: now[0], sleep_fn=_sleep_adv, backoff_profile='gentle', **kw
            )
        self.assertEqual(ctx_1s.exception.code, 7)
        self.assertEqual(len(calls), 1, 'must NEVER issue a second assign() after 1s deadline')
        self.assertEqual(sleeps, [], 'must not sleep 45s past a 1s deadline')

        # 4. Top-of-loop / post-sync deadline guard: even if sleep overshoots or sync is slow,
        # NO second assign() is ever issued once clock >= deadline!
        now2 = [0.0]
        calls2 = []

        class ClientSlowSync:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, nbh, **kw):
                calls2.append(now2[0])
                raise FakeReqErr(503)

            def list_assignments(self):
                return []

        sync_n = [0]

        class StateSlowSync(FakeState):
            def sync_sessions(self):
                sync_n[0] += 1
                if sync_n[0] >= 2:
                    now2[0] += 100.0  # slow sync pushes clock past deadline!
                return {}, []

        with self.assertRaises(allocator.AllocationError) as ctx_slow:
            allocator.grab_with_client(
                's1', StateSlowSync(ClientSlowSync()), queue_timeout_s=30.0,
                clock_fn=lambda: now2[0], sleep_fn=lambda s: now2.__setitem__(0, now2[0] + s),
                backoff_profile='standard', **kw
            )
        self.assertEqual(ctx_slow.exception.code, 7)
        self.assertEqual(len(calls2), 1, 'slow sync pushing clock past deadline must block attempt #2')

    def test_adopt_external_assignment_binds_g4_and_never_unassigns_on_vram_fail(self):
        with tempfile.TemporaryDirectory() as td:
            nbh_file = os.path.join(td, 'allocator_nbh.json')
            with open(nbh_file, 'w', encoding='utf-8') as f:
                f.write('{"nbh":"11111111-1111-1111-1111-111111111111","session":"llm-ds41"}')

            unassigned = []

            class Client:
                def unassign(self, ep):
                    unassigned.append(ep)

            g4_item = FakeAssign('gpu-g4-s-ext-01', FakeAcc.G4)
            t4_item = FakeAssign('gpu-t4-s-ext-02', FakeAcc.T4)

            # 1. Refuses non-G4 endpoint without touching store or cloud
            st1 = FakeState(Client(), {}, [t4_item])
            with self.assertRaises(allocator.AllocationError) as c_t4:
                allocator.adopt_external_assignment(
                    'llm-ds41', st1, endpoint='gpu-t4-s-ext-02', gpu='G4',
                    session_state_cls=FakeSessionState,
                )
            self.assertEqual(c_t4.exception.code, 3)
            self.assertEqual(st1.store.items, {})
            self.assertEqual(unassigned, [])

            # 2. VRAM check failure removes local alias but NEVER unassigns user's cloud G4
            st2 = FakeState(Client(), {}, [g4_item])
            with self.assertRaises(allocator.AllocationError) as c_vram:
                allocator.adopt_external_assignment(
                    'llm-ds41', st2, endpoint='gpu-g4-s-ext-01', gpu='G4',
                    verify_vram_fn=lambda _s: (False, 'nvidia-smi timeout'),
                    nbh_file=nbh_file, session_state_cls=FakeSessionState,
                )
            self.assertEqual(c_vram.exception.code, 10)
            self.assertNotIn('llm-ds41', st2.store.items)
            self.assertEqual(unassigned, [], 'adopt failure must NEVER unassign the external cloud G4')
            self.assertTrue(os.path.exists(nbh_file))

            # 3. Valid G4 adoption binds session, verifies VRAM, and clears persisted nbh
            st3 = FakeState(Client(), {}, [t4_item, g4_item])
            res = allocator.adopt_external_assignment(
                'llm-ds41', st3, endpoint='', gpu='G4',
                verify_vram_fn=lambda _s: (True, 'RTX PRO 6000 (97887 MiB)'),
                nbh_file=nbh_file, session_state_cls=FakeSessionState,
            )
            self.assertTrue(res['ok'])
            self.assertTrue(res['adopted_external'])
            self.assertEqual(res['endpoint'], 'gpu-g4-s-ext-01')
            self.assertIn('llm-ds41', st3.store.items)
            self.assertEqual(st3.store.items['llm-ds41'].endpoint, 'gpu-g4-s-ext-01')
            self.assertFalse(os.path.exists(nbh_file))

    def test_downgrade_t4_unassigned_immediately(self):
        unassigned = []
        seq = [FakeAssign('ep-t4', FakeAcc.T4), FakeAssign('ep-g4', FakeAcc.G4)]

        class Client:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def assign(self, nbh, **kw):
                return seq.pop(0)

            def unassign(self, ep):
                unassigned.append(ep)

            def list_assignments(self):
                return []

        res = allocator.grab_with_client(
            's1', FakeState(Client()), verify_vram_fn=lambda _: (True, 'RTX PRO 6000 (97887 MiB)'), **self._kwargs()
        )
        self.assertEqual(unassigned, ['ep-t4'])
        self.assertEqual(res['endpoint'], 'ep-g4')
        self.assertNotEqual(res['nbh_history'][0], res['nbh_history'][1])

    def test_cancel_never_unassigns_cloud_gpu_and_preserves_web_g4(self):
        evt = threading.Event()
        evt.set()
        unassigned = []
        logs = []

        class Client:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def list_assignments(self):
                return [FakeAssign('ep-web-g4', FakeAcc.G4)]

            def unassign(self, ep):
                unassigned.append(ep)

        with self.assertRaises(allocator.AllocationError) as ctx:
            allocator.grab_with_client('s1', FakeState(Client()), cancel_event=evt, log_fn=logs.append, **self._kwargs())
        self.assertEqual(ctx.exception.code, 130)
        self.assertEqual(unassigned, [], 'cancel must NEVER call client.unassign() on any cloud GPU')
        self.assertFalse(ctx.exception.safe_to_clear_nbh)
        self.assertTrue(any('preserved' in m for m in logs))

    def test_412_with_new_external_t4_or_g4_never_unassigns(self):
        unassigned = []
        for ext_acc in (FakeAcc.T4, FakeAcc.G4):
            class Client:
                def get_consumption_user_info(self):
                    return type('I', (), {'paid_compute_units_balance': 100.0})()

                def assign(self, nbh, **kw):
                    raise FakeTooMany('412')

                def list_assignments(self):
                    return [FakeAssign('ep-user-web', ext_acc, FakeVar.GPU)]

                def unassign(self, ep):
                    unassigned.append(ep)

            with self.assertRaises(allocator.AllocationError) as ctx:
                allocator.grab_with_client('s1', FakeState(Client()), **self._kwargs())
            self.assertEqual(ctx.exception.code, 4)
        self.assertEqual(unassigned, [], 'HTTP 412 with external GPU must NEVER unassign user runtime')

    def test_win_no_window_flags(self):
        from unittest import mock

        with mock.patch.object(allocator.os, 'name', 'nt'):
            self.assertEqual(allocator._win_no_window_flags(), allocator.CREATE_NO_WINDOW)
            self.assertEqual(allocator.CREATE_NO_WINDOW, 0x08000000)
        with mock.patch.object(allocator.os, 'name', 'posix'):
            self.assertEqual(allocator._win_no_window_flags(), 0)

    def test_run_allocator_subprocess_passes_create_no_window(self):
        import io
        from unittest import mock

        popen_calls = []

        class FakeProc:
            def __init__(self, args, **kw):
                popen_calls.append((args, kw))
                self.stdout = io.StringIO('ALLOC_JSON={"endpoint":"ep1"}\n')
                self.returncode = 0

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

            def terminate(self):
                pass

            def kill(self):
                pass

        with mock.patch.object(allocator.os, 'name', 'nt'), \
                mock.patch.object(allocator.subprocess, 'Popen', side_effect=FakeProc):
            res = allocator.run_allocator_subprocess('fake-py', 'fake-colab', 's1', queue_timeout_s=5)
        self.assertEqual(res, {'endpoint': 'ep1'})
        self.assertEqual(len(popen_calls), 1)
        args, kw = popen_calls[0]
        self.assertEqual(kw.get('creationflags'), allocator.CREATE_NO_WINDOW)
        helper_code = args[3]
        self.assertIn('CREATE_NO_WINDOW', helper_code)
        self.assertIn('import json, os, subprocess, sys', helper_code)

    def test_run_allocator_subprocess_cancel_before_baseline_is_readonly_and_no_window(self):
        import io
        from unittest import mock

        evt = threading.Event()
        evt.set()
        run_calls = []

        class FakeProc:
            def __init__(self, args, **kw):
                # Reproduces exact startup race: cancelled BEFORE ALLOC_BASELINE is printed!
                self.stdout = io.StringIO('')
                self.returncode = None

            def poll(self):
                return self.returncode

            def terminate(self):
                self.returncode = -15

            def wait(self, timeout=None):
                return self.returncode

            def kill(self):
                self.returncode = -9

        def fake_run(args, **kw):
            run_calls.append((args, kw))
            return mock.Mock(
                returncode=0,
                stdout='CANCEL_CLOUD=[{"endpoint":"gpu-g4-web","accelerator":"G4"}]\nINSPECT_PRESERVED=[{"endpoint":"gpu-g4-web","accelerator":"G4"}]\n',
            )

        with mock.patch.object(allocator.os, 'name', 'nt'), \
                mock.patch.object(allocator.subprocess, 'Popen', side_effect=FakeProc), \
                mock.patch.object(allocator.subprocess, 'run', side_effect=fake_run):
            with self.assertRaises(allocator.AllocationError) as ctx:
                allocator.run_allocator_subprocess(
                    'fake-py', 'fake-colab', 's1', queue_timeout_s=5, cancel_event=evt
                )
        self.assertEqual(ctx.exception.code, 130)
        self.assertFalse(ctx.exception.safe_to_clear_nbh)
        self.assertEqual(len(run_calls), 1)
        self.assertEqual(run_calls[0][1].get('creationflags'), allocator.CREATE_NO_WINDOW)
        inspect_src = run_calls[0][0][3]
        self.assertNotIn('unassign', inspect_src, 'cancel inspect script must NEVER call client.unassign()')
        self.assertIn('INSPECT_LRO_PENDING=', inspect_src)
        self.assertIn('INSPECT_REQ_PENDING=', inspect_src)

    def test_run_allocator_subprocess_cooperative_stdin_cancel_and_lro_fallback_inspect(self):
        import io
        from unittest import mock

        # Case 1: Child receives CANCEL\n via stdin and emits cooperative ALLOC_ERR(code=130, safe_to_clear_nbh=False)
        evt = threading.Event()
        evt.set()
        written_stdin = []
        fallback_runs = []

        class CoopStdin:
            def write(self, data):
                written_stdin.append(data)

            def flush(self):
                pass

            def close(self):
                pass

        class CoopProc:
            def __init__(self, args, **kw):
                self.helper_src = args[3]
                self.stdin = CoopStdin()
                self.stdout = io.StringIO('ALLOC_ERR={"message":"allocation cancelled","code":130,"safe_to_clear_nbh":false}\n')
                self.returncode = None

            def poll(self):
                if written_stdin:
                    self.returncode = 130
                return self.returncode

            def terminate(self):
                self.returncode = -15

            def wait(self, timeout=None):
                return self.returncode or 130

            def kill(self):
                self.returncode = -9

        proc_holder = []

        def make_coop(args, **kw):
            p = CoopProc(args, **kw)
            proc_holder.append(p)
            return p

        with mock.patch.object(allocator.os, 'name', 'nt'), \
                mock.patch.object(allocator.subprocess, 'Popen', side_effect=make_coop), \
                mock.patch.object(allocator.subprocess, 'run', side_effect=lambda *a, **k: fallback_runs.append(a)):
            with self.assertRaises(allocator.AllocationError) as ctx:
                allocator.run_allocator_subprocess(
                    'fake-py', 'fake-colab', 's1', queue_timeout_s=5, cancel_event=evt, nbh_file='state/nbh.json'
                )
        self.assertEqual(ctx.exception.code, 130)
        self.assertFalse(ctx.exception.safe_to_clear_nbh)
        self.assertIn('CANCEL\n', written_stdin)
        self.assertEqual(fallback_runs, [], 'Cooperative cancel verdict should skip redundant fallback inspect')
        self.assertIn('cancel_event=sub_cancel', proc_holder[0].helper_src)

        # Case 2: Fallback inspect reports INSPECT_REQ_PENDING -> safe_to_clear_nbh MUST stay False
        evt2 = threading.Event()
        evt2.set()

        class HungProc:
            def __init__(self, args, **kw):
                self.stdout = io.StringIO('')
                self.returncode = None

            def poll(self):
                return self.returncode

            def terminate(self):
                self.returncode = -15

            def wait(self, timeout=None):
                return self.returncode

            def kill(self):
                self.returncode = -9

        with mock.patch.object(allocator.os, 'name', 'nt'), \
                mock.patch.object(allocator.subprocess, 'Popen', side_effect=HungProc), \
                mock.patch.object(
                    allocator.subprocess, 'run',
                    return_value=mock.Mock(returncode=0, stdout='INSPECT_REQ_PENDING=abcd1234\nCANCEL_CLOUD=[]\n'),
                ):
            with self.assertRaises(allocator.AllocationError) as ctx2:
                allocator.run_allocator_subprocess(
                    'fake-py', 'fake-colab', 's1', queue_timeout_s=5, cancel_event=evt2, nbh_file='state/nbh.json'
                )
        self.assertEqual(ctx2.exception.code, 130)
        self.assertFalse(ctx2.exception.safe_to_clear_nbh)

    def test_real_windows_subprocess_fallback_inspect_and_cooperative_cancel_fail_closed(self):
        """P1-4: Execute REAL generated inspect_code & helper_code in real child Python processes (isolated fake colab_cli)."""
        import io
        import json
        import sys
        import uuid
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            fake_pkg = os.path.join(tmp, 'colab_cli')
            os.makedirs(fake_pkg, exist_ok=True)
            with open(os.path.join(fake_pkg, '__init__.py'), 'w', encoding='utf-8') as f:
                f.write('')

            # Fake colab_cli modules driven purely by env vars — ZERO real network/account/GPU!
            with open(os.path.join(fake_pkg, 'client.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'class TooManyAssignmentsError(Exception): pass\n'
                    'class ColabRequestError(Exception):\n'
                    '    def __init__(self, msg, request=None, response=None, response_body=""):\n'
                    '        super().__init__(msg)\n'
                    '        self.response = response\n'
                    '        self.status_code = getattr(response, "status_code", 500)\n'
                    '        self.response_body = response_body\n'
                    'class Accelerator:\n'
                    '    G4 = type("E", (), {"name": "G4", "value": "G4"})()\n'
                    '    NONE = type("E", (), {"name": "NONE", "value": "NONE"})()\n'
                    'class Variant:\n'
                    '    GPU = type("E", (), {"name": "GPU", "value": "GPU"})()\n'
                    'class Shape:\n'
                    '    STANDARD = type("E", (), {"name": "STANDARD", "value": 0})()\n'
                    '    HIGH_RAM = type("E", (), {"name": "HIGH_RAM", "value": 1})()\n'
                    'def resolve_assign_shape(a, high_mem=False): return Shape.STANDARD\n'
                    'class PostAssignmentResponse: pass\n'
                )
            with open(os.path.join(fake_pkg, 'utils.py'), 'w', encoding='utf-8') as f:
                f.write('def get_status_code(e): return getattr(e, "status_code", None)\n')
            with open(os.path.join(fake_pkg, 'state.py'), 'w', encoding='utf-8') as f:
                f.write('class SessionState:\n    def __init__(self, **kw): self.__dict__.update(kw)\n')
            with open(os.path.join(fake_pkg, 'common.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import json, os, time\n'
                    'class _FakeResp:\n'
                    '    def __init__(self, code, payload):\n'
                    '        self.status_code = code\n'
                    '        self.ok = 200 <= code < 300\n'
                    '        self.reason = "ERR"\n'
                    '        self.headers = {}\n'
                    '        self.text = json.dumps(payload)\n'
                    'class _FakeSess:\n'
                    '    credentials = None\n'
                    '    def request(self, method, url, **kw):\n'
                    '        mode = os.environ.get("FAKE_COLAB_MODE", "pub_unavailable")\n'
                    '        if method == "GET" and url.endswith("/v1beta/runtimes"):\n'
                    '            return _FakeResp(200, {"runtimes": []})\n'
                    '        if method == "POST" and url.endswith("/v1beta/runtimes"):\n'
                    '            return _FakeResp(200, {"name": "operations/op-real-sub", "done": False})\n'
                    '        if method == "POST" and ":cancel" in url:\n'
                    '            return _FakeResp(405, {"error": {"code": 405, "message": "unsupported"}})\n'
                    '        if method == "GET" and "operations/" in url:\n'
                    '            if mode == "lro_get_403":\n'
                    '                return _FakeResp(403, {"error": {"code": 403, "message": "denied"}})\n'
                    '            if mode == "coop_wait_cancel":\n'
                    '                time.sleep(0.15)\n'
                    '                return _FakeResp(200, {"name": "operations/op-real-sub", "done": False})\n'
                    '            return _FakeResp(200, {"name": "operations/op-real-sub", "done": False})\n'
                    '        return _FakeResp(404, {"error": {"code": 404, "message": "nf"}})\n'
                    'class _FakeClient:\n'
                    '    def __init__(self):\n'
                    '        self.session = _FakeSess()\n'
                    '        self.unassign_calls = []\n'
                    '    def get_consumption_user_info(self):\n'
                    '        return type("I", (), {"paid_compute_units_balance": 100.0})()\n'
                    '    def list_assignments(self):\n'
                    '        return []\n'
                    '    def unassign(self, ep):\n'
                    '        self.unassign_calls.append(ep)\n'
                    'class _FakeStore:\n'
                    '    def __init__(self): self.d = {}\n'
                    '    def list(self): return dict(self.d)\n'
                    '    def add(self, s): self.d[s.name] = s\n'
                    '    def remove(self, n): self.d.pop(n, None)\n'
                    'class _FakeState:\n'
                    '    def __init__(self):\n'
                    '        self._client = _FakeClient()\n'
                    '        self.store = _FakeStore()\n'
                    '    @property\n'
                    '    def client(self):\n'
                    '        return self._client\n'
                    '    def sync_sessions(self):\n'
                    '        return dict(self.store.d), list(self.client.list_assignments())\n'
                    'state = _FakeState()\n'
                )

            pub_cfg_dir = os.path.join(tmp, '.config', 'colab-cli')
            os.makedirs(pub_cfg_dir, exist_ok=True)
            pub_cfg_path = os.path.join(pub_cfg_dir, 'public_api.json')
            nbh_path = os.path.join(tmp, 'allocator_nbh.json')
            u_id = uuid.uuid4()
            req_id = str(uuid.uuid4())
            allocator._write_nbh_file(
                nbh_path, 's1', u_id,
                op_name='operations/still-pending',
                runtime_id='runtimes/r-%s' % u_id,
                request_id=req_id,
                spec={'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
            )

            # Helper that simulates a hung parent child so run_allocator_subprocess executes the REAL generated inspect_code!
            class _HungChild:
                def __init__(self, args, **kw):
                    self.stdout = io.StringIO('')
                    self.returncode = None

                def poll(self):
                    return self.returncode

                def terminate(self):
                    self.returncode = -15

                def wait(self, timeout=None):
                    return self.returncode

                def kill(self):
                    self.returncode = -9

            orig_popen = allocator.subprocess.Popen

            def _popen_hung_first_real_inspect():
                """First Popen (helper_code) simulates hung child; second Popen (subprocess.run inspect_code) runs REAL Python!"""
                called = {'n': 0}

                def _side_effect(args, **kw):
                    called['n'] += 1
                    if called['n'] == 1:
                        return _HungChild(args, **kw)
                    return orig_popen(args, **kw)

                return _side_effect

            base_env = dict(
                os.environ,
                PYTHONPATH=tmp + (os.pathsep + os.environ['PYTHONPATH'] if os.environ.get('PYTHONPATH') else ''),
                USERPROFILE=tmp,
                HOME=tmp,
            )

            # 1. Public API config missing (using_pub=False), pending op/request_id in nbh_path, list=[]
            #    REAL inspect_code executes in a real child Python process: MUST NOT emit INSPECT_CLEAN=1,
            #    MUST emit INSPECT_PUB_UNAVAILABLE=1 and yield safe_to_clear_nbh=False!
            evt1 = threading.Event()
            evt1.set()
            logs1 = []
            with mock.patch.dict(os.environ, dict(base_env, FAKE_COLAB_MODE='pub_unavailable'), clear=True), \
                    mock.patch.object(allocator.subprocess, 'Popen', side_effect=_popen_hung_first_real_inspect()):
                with self.assertRaises(allocator.AllocationError) as ctx1:
                    allocator.run_allocator_subprocess(
                        sys.executable, 's1', gpu='G4', colab_exe='colab', queue_timeout_s=5,
                        cancel_event=evt1, nbh_file=nbh_path, log_fn=logs1.append,
                    )
            self.assertEqual(ctx1.exception.code, 130)
            self.assertFalse(ctx1.exception.safe_to_clear_nbh, 'Missing Public API config with pending nbh MUST fail closed!')
            self.assertTrue(any('Public API client was unavailable' in m for m in logs1), 'Expected real inspect_code log, got: %r' % (logs1,))

            # 2. Public API config valid, but GET operation fails with 403 -> REAL inspect_code fails closed!
            with open(pub_cfg_path, 'w', encoding='utf-8') as f:
                json.dump({'enabled': True, 'quota_project': 'colab-cli-public-api-11223344', 'public_api_supported': True}, f)
            evt2 = threading.Event()
            evt2.set()
            logs2 = []
            with mock.patch.dict(os.environ, dict(base_env, FAKE_COLAB_MODE='lro_get_403'), clear=True), \
                    mock.patch.object(allocator.subprocess, 'Popen', side_effect=_popen_hung_first_real_inspect()):
                with self.assertRaises(allocator.AllocationError) as ctx2:
                    allocator.run_allocator_subprocess(
                        sys.executable, 's1', gpu='G4', colab_exe='colab', queue_timeout_s=5,
                        cancel_event=evt2, nbh_file=nbh_path, log_fn=logs2.append,
                    )
            self.assertEqual(ctx2.exception.code, 130)
            self.assertFalse(ctx2.exception.safe_to_clear_nbh, 'Uncertain GET operation (403) MUST fail closed!')
            self.assertTrue(any('operations/still-pending' in m for m in logs2), 'Expected real LRO pending log, got: %r' % (logs2,))

            # 3. Corrupt nbh JSON -> REAL inspect_code fails closed!
            with open(nbh_path, 'w', encoding='utf-8') as f:
                f.write('{corrupt')
            evt3 = threading.Event()
            evt3.set()
            logs3 = []
            with mock.patch.dict(os.environ, dict(base_env, FAKE_COLAB_MODE='lro_get_403'), clear=True), \
                    mock.patch.object(allocator.subprocess, 'Popen', side_effect=_popen_hung_first_real_inspect()):
                with self.assertRaises(allocator.AllocationError) as ctx3:
                    allocator.run_allocator_subprocess(
                        sys.executable, 's1', gpu='G4', colab_exe='colab', queue_timeout_s=5,
                        cancel_event=evt3, nbh_file=nbh_path, log_fn=logs3.append,
                    )
            self.assertEqual(ctx3.exception.code, 130)
            self.assertFalse(ctx3.exception.safe_to_clear_nbh, 'Corrupt nbh file MUST fail closed!')
            self.assertTrue(any('unreadable' in m for m in logs3), 'Expected real unreadable log, got: %r' % (logs3,))

            # 4. Clean idle nbh file + empty cloud -> REAL inspect_code confirms safe_to_clear_nbh=True!
            allocator._write_nbh_file(nbh_path, 's1', uuid.uuid4(), state='idle')
            evt4 = threading.Event()
            evt4.set()
            with mock.patch.dict(os.environ, dict(base_env, FAKE_COLAB_MODE='coop_wait_cancel'), clear=True), \
                    mock.patch.object(allocator.subprocess, 'Popen', side_effect=_popen_hung_first_real_inspect()):
                with self.assertRaises(allocator.AllocationError) as ctx4:
                    allocator.run_allocator_subprocess(
                        sys.executable, 's1', gpu='G4', colab_exe='colab', queue_timeout_s=5,
                        cancel_event=evt4, nbh_file=nbh_path,
                    )
            self.assertEqual(ctx4.exception.code, 130)
            self.assertTrue(ctx4.exception.safe_to_clear_nbh)

            # 5. REAL end-to-end Windows subprocess entry (NO Popen mock!):
            #    Spawns real child Python running generated helper_code -> POSTs LRO -> parent cancels via stdin ->
            #    child runs cooperative _inspect_after_cancel() -> returns code=130, safe_to_clear_nbh=False & preserves op_name!
            os.remove(nbh_path)
            evt5 = threading.Event()

            def _trigger_cancel_on_status(msg):
                if 'requesting G4' in msg:
                    threading.Timer(0.25, evt5.set).start()

            with mock.patch.dict(os.environ, dict(base_env, FAKE_COLAB_MODE='coop_wait_cancel'), clear=True):
                with self.assertRaises(allocator.AllocationError) as ctx5:
                    allocator.run_allocator_subprocess(
                        sys.executable, 's1', gpu='G4', colab_exe='colab', queue_timeout_s=15,
                        cancel_event=evt5, nbh_file=nbh_path, status_fn=_trigger_cancel_on_status,
                    )
            self.assertEqual(ctx5.exception.code, 130)
            self.assertFalse(ctx5.exception.safe_to_clear_nbh)
            with open(nbh_path, 'r', encoding='utf-8') as f:
                persisted5 = json.load(f)
            self.assertEqual(persisted5.get('op_name'), 'operations/op-real-sub')
            self.assertTrue(persisted5.get('request_id'))

    def test_adopt_external_assignment_preserves_unrelated_pending_and_clears_matching_pending(self):
        """Adopting an external G4 MUST preserve unrelated pending LRO records and only clear matching runtime/idle."""
        import json
        import uuid

        class _Sess:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        with tempfile.TemporaryDirectory() as tmp:
            nbh_path = os.path.join(tmp, 'allocator_nbh.json')
            other_u = uuid.uuid4()
            other_req = str(uuid.uuid4())
            allocator._write_nbh_file(
                nbh_path, 's1', other_u,
                op_name='operations/pending',
                runtime_id='runtimes/r-%s' % other_u,
                request_id=other_req,
                spec={'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
            )
            with open(nbh_path, 'r', encoding='utf-8') as f:
                orig_raw = f.read()

            # 1. Adopt external G4 with a DIFFERENT endpoint ('external') -> ok=True, pending file preserved untouched!
            ext_assign = FakeAssign('external', FakeAcc.G4, FakeVar.GPU)
            ext_assign.name = 'runtimes/r-external-other'
            logs_diff = []
            res_diff = allocator.adopt_external_assignment(
                's1', FakeState(object(), {}, [ext_assign]),
                endpoint='external', gpu='G4', nbh_file=nbh_path,
                log_fn=logs_diff.append, session_state_cls=_Sess,
            )
            self.assertTrue(res_diff['ok'])
            self.assertTrue(res_diff['pending_nbh_preserved'])
            self.assertTrue(os.path.isfile(nbh_path), 'Unrelated pending LRO file must NOT be deleted on external adopt')
            with open(nbh_path, 'r', encoding='utf-8') as f:
                self.assertEqual(f.read(), orig_raw)
            self.assertTrue(any('preserved unrelated pending' in m for m in logs_diff))

            # 2. Adopt the EXACT matching runtime (`runtimes/r-<other_u>`) -> ok=True and pending file IS cleared!
            match_assign = FakeAssign('r-%s' % other_u, FakeAcc.G4, FakeVar.GPU)
            match_assign.name = 'runtimes/r-%s' % other_u
            res_match = allocator.adopt_external_assignment(
                's1', FakeState(object(), {}, [match_assign]),
                endpoint='r-%s' % other_u, gpu='G4', nbh_file=nbh_path,
                session_state_cls=_Sess,
            )
            self.assertTrue(res_match['ok'])
            self.assertFalse(res_match['pending_nbh_preserved'])
            self.assertFalse(os.path.exists(nbh_path), 'Matching pending runtime should be cleared on adoption')


class TestWatchdogAndLedger(unittest.TestCase):
    def test_vm_watchdog_triggers(self):
        t0 = 1000.0
        # Normal healthy state
        r, c = vm_watchdog.evaluate_triggers(t0 + 200, t0, 10, 6, 900, 180, True, {'inflight': 0, 'last_active_ts': t0 + 100}, t0 + 150, False, True, 0)
        self.assertIsNone(r)
        # Idle timeout fires after idle_min + grace
        r, _ = vm_watchdog.evaluate_triggers(t0 + 900, t0, 10, 6, 900, 180, True, {'inflight': 0, 'last_active_ts': t0 + 100}, t0 + 890, False, True, 0)
        self.assertEqual(r, 'vm_idle_timeout')
        # Inflight blocks idle timeout
        r, _ = vm_watchdog.evaluate_triggers(t0 + 900, t0, 10, 6, 900, 180, True, {'inflight': 1, 'last_active_ts': t0 + 100}, t0 + 890, False, True, 0)
        self.assertIsNone(r)
        # Host orphaned triggers when no VM tunnel and heartbeat stale
        r, _ = vm_watchdog.evaluate_triggers(t0 + 1200, t0, 60, 6, 900, 180, True, {'inflight': 0, 'last_active_ts': t0 + 1100}, t0 + 100, False, True, 0)
        self.assertEqual(r, 'host_orphaned')
        # VM direct tunnel prevents host_orphaned while active
        r, _ = vm_watchdog.evaluate_triggers(t0 + 1200, t0, 60, 6, 900, 180, True, {'inflight': 0, 'last_active_ts': t0 + 1100}, t0 + 100, True, True, 0)
        self.assertIsNone(r)
        # 2 consecutive server deaths trigger server_crashed
        r1, c1 = vm_watchdog.evaluate_triggers(t0 + 300, t0, 10, 6, 900, 180, True, {'inflight': 0, 'last_active_ts': t0 + 290}, t0 + 290, False, False, 0)
        self.assertIsNone(r1)
        r2, _ = vm_watchdog.evaluate_triggers(t0 + 315, t0, 10, 6, 900, 180, True, {'inflight': 0, 'last_active_ts': t0 + 290}, t0 + 290, False, False, c1)
        self.assertEqual(r2, 'server_crashed')
        # Hard cap fires even with inflight requests
        r, _ = vm_watchdog.evaluate_triggers(t0 + 6 * 3600 + 200, t0, 10, 6, 900, 180, True, {'inflight': 2, 'last_active_ts': t0 + 6 * 3600 + 190}, t0 + 6 * 3600 + 190, True, True, 0)
        self.assertEqual(r, 'hard_cap')

    def test_activity_fusion_and_heartbeat_gate(self):
        self.assertEqual(watchdog.effective_idle_seconds(200, 100, {'last_active_ts': 180}), 20.0)
        self.assertTrue(watchdog.should_send_host_heartbeat(1000, 200, idle_s=120, idle_min=10))
        self.assertFalse(watchdog.should_send_host_heartbeat(1000, 200, idle_s=700, idle_min=10))
        orphans = watchdog.find_orphan_sessions('  [llm-ds41] G4\n  [?] T4\n  [old-job] A100\n', 'llm-ds41')
        self.assertEqual([o['name'] for o in orphans], ['?', 'old-job'])
        self.assertFalse(orphans[0]['adoptable'])
        self.assertEqual(orphans[0]['accelerator'], 'T4')

        modern_out = (
            'Active sessions:\n'
            '  [?] gpu-g4-s-demo-9999 | Hardware: G4 | Shape: Standard | Variant: GPU\n'
            '  [?] m-s-cpu-1111 | Hardware: None | Shape: Standard | Variant: Default\n'
        )
        modern_orphans = watchdog.find_orphan_sessions(modern_out, 'llm-ds41')
        self.assertEqual(len(modern_orphans), 2)
        self.assertTrue(modern_orphans[0]['adoptable'])
        self.assertEqual(modern_orphans[0]['accelerator'], 'G4')
        self.assertEqual(modern_orphans[0]['endpoint'], 'gpu-g4-s-demo-9999')
        self.assertEqual(modern_orphans[0]['display'], 'G4 (gpu-g4-s-demo-9999)')
        self.assertFalse(modern_orphans[1]['adoptable'])
        self.assertEqual(modern_orphans[1]['accelerator'], 'CPU')
        self.assertEqual(watchdog.find_adoptable_g4(modern_orphans)['endpoint'], 'gpu-g4-s-demo-9999')

    def test_dual_track_billing_ledger(self):
        with tempfile.TemporaryDirectory() as td:
            lg = ledger.BillingLedger(td, default_rate_cu_per_hour=8.9)
            rec = lg.record_session(
                'llm-ds41', started_ts=time.time() - 1800, stopped_ts=time.time(),
                reason='idle', balance_start=100.0, balance_end=95.5, requests_served=12, avg_tok_per_s=106.2,
            )
            self.assertAlmostEqual(rec['estimated_cu'], 4.45, places=1)
            self.assertAlmostEqual(rec['balance_delta_cu'], 4.5, places=2)
            lg.record_request('k1', 'ds41', '/v1/chat/completions', 2.5, 200, tokens=250, tok_per_s=105.8, ttft_ms=8200)
            s = lg.summary(current_balance=95.5)
            self.assertEqual(s['sessions_count'], 1)
            self.assertEqual(s['avg_tok_per_s'], 105.8)


if __name__ == '__main__':
    unittest.main()
