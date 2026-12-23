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
        seq = [FakeTimeout('net'), FakeReqErr(503), FakeAssign('ep-g4', FakeAcc.G4)]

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
        self.assertEqual(len(seen_nbhs), 3)
        self.assertEqual(len(set(seen_nbhs)), 1, 'must reuse identical notebook_hash across timeout & 503')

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

    def test_cancel_sweeps_leaked_endpoint(self):
        evt = threading.Event()
        evt.set()
        unassigned = []

        class Client:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 100.0})()

            def list_assignments(self):
                return [FakeAssign('ep-leaked', FakeAcc.G4)]

            def unassign(self, ep):
                unassigned.append(ep)

        with self.assertRaises(allocator.AllocationError) as ctx:
            allocator.grab_with_client('s1', FakeState(Client()), cancel_event=evt, **self._kwargs())
        self.assertEqual(ctx.exception.code, 130)
        self.assertEqual(unassigned, ['ep-leaked'])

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

    def test_run_allocator_subprocess_cancel_sweep_passes_create_no_window(self):
        import io
        from unittest import mock

        evt = threading.Event()
        evt.set()
        run_calls = []

        class FakeProc:
            def __init__(self, args, **kw):
                self.stdout = io.StringIO('ALLOC_BASELINE=[]\n')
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
            return mock.Mock(returncode=0)

        with mock.patch.object(allocator.os, 'name', 'nt'), \
                mock.patch.object(allocator.subprocess, 'Popen', side_effect=FakeProc), \
                mock.patch.object(allocator.subprocess, 'run', side_effect=fake_run):
            with self.assertRaises(allocator.AllocationError) as ctx:
                allocator.run_allocator_subprocess(
                    'fake-py', 'fake-colab', 's1', queue_timeout_s=5, cancel_event=evt
                )
        self.assertEqual(ctx.exception.code, 130)
        self.assertEqual(len(run_calls), 1)
        self.assertEqual(run_calls[0][1].get('creationflags'), allocator.CREATE_NO_WINDOW)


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
