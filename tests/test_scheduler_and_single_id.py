"""Offline tests for single-ID anti-duplicate allocator, multi-slot scheduler, warmup hold, and 2-decimal balance."""
import datetime as dt
import os
import sys
import tempfile
import time
import unittest
from enum import Enum

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import allocator, scheduler
from desktop import tray, win_app


def tearDownModule():
    sys.modules.pop('llm', None)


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


class TestSingleIdAllocatorAndScheduler(unittest.TestCase):
    def _alloc_kwargs(self):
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

    def test_persisted_nbh_reused_across_412_503_timeouts_and_calls_until_cleared_or_expired(self):
        with tempfile.TemporaryDirectory() as td:
            nbh_file = os.path.join(td, 'allocator_nbh.json')
            seen_nbhs = []
            seq1 = [FakeTooMany('412'), FakeReqErr(503)]

            class Client1:
                def get_consumption_user_info(self):
                    return type('I', (), {'paid_compute_units_balance': 500.0})()

                def assign(self, nbh, **kw):
                    seen_nbhs.append(str(nbh))
                    raise seq1.pop(0)

                def list_assignments(self):
                    return []

            now = [0.0]

            def _fake_sleep(s):
                now[0] += s

            with self.assertRaises(allocator.AllocationError):
                allocator.grab_with_client(
                    'llm-ds41', FakeState(Client1()), queue_timeout_s=30.0, no_wait=False,
                    clock_fn=lambda: now[0], sleep_fn=_fake_sleep,
                    nbh_file=nbh_file, **{k: v for k, v in self._alloc_kwargs().items() if k != 'sleep_fn'}
                )
            self.assertEqual(len(seen_nbhs), 2)
            self.assertEqual(len(set(seen_nbhs)), 1, 'same grab round must keep identical nbh across 412 and 503')

            # Second separate call starts with the exact same persisted notebook_hash,
            # and keeps it across timeout + 503 + final success!
            seq2 = [FakeTimeout('drop1'), FakeReqErr(503), FakeAssign('ep-g4-ok', FakeAcc.G4)]

            class Client2:
                def get_consumption_user_info(self):
                    return type('I', (), {'paid_compute_units_balance': 500.0})()

                def assign(self, nbh, **kw):
                    seen_nbhs.append(str(nbh))
                    it = seq2.pop(0)
                    if isinstance(it, Exception):
                        raise it
                    return it

                def list_assignments(self):
                    return []

            res = allocator.grab_with_client(
                'llm-ds41', FakeState(Client2()), nbh_file=nbh_file,
                verify_vram_fn=lambda _: (True, 'RTX PRO 6000 (97887 MiB)'), **self._alloc_kwargs()
            )
            self.assertTrue(res['ok'])
            self.assertEqual(len(seen_nbhs), 5)
            self.assertEqual(len(set(seen_nbhs)), 1, 'persisted nbh must stay identical across 412, 503, timeout, and retries')

            # Stale nbh from >2 hours ago mints a fresh UUID for a new day/session
            fresh_nbh = allocator.load_or_create_nbh(nbh_file, 'llm-ds41', max_age_s=7200.0, clock_fn=lambda: time.time() + 8000.0)
            self.assertNotEqual(str(fresh_nbh), seen_nbhs[0])

            # Clearing persisted nbh mints a new UUID for the next session lifecycle
            allocator.clear_persisted_nbh(nbh_file)
            self.assertFalse(os.path.exists(nbh_file))

    def test_pre_assign_blocks_duplicate_g4_in_cloud(self):
        assign_called = []

        class Client:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 500.0})()

            def assign(self, *a, **kw):
                assign_called.append(1)
                return FakeAssign('ep-dup', FakeAcc.G4)

        existing_g4 = FakeAssign('ep-already', FakeAcc.G4)
        with self.assertRaises(allocator.AllocationError) as ctx:
            allocator.grab_with_client('llm-ds41', FakeState(Client(), {}, [existing_g4]), **self._alloc_kwargs())
        self.assertEqual(ctx.exception.code, 4)
        self.assertEqual(assign_called, [], 'must never call assign() when a G4 already exists in cloud')

    def test_gentle_backoff_profile(self):
        self.assertEqual(allocator.jitter_delay(1, rng=lambda a, b: 0.0, backoff_profile='gentle'), 45.0)
        self.assertEqual(allocator.jitter_delay(2, rng=lambda a, b: 10.0, backoff_profile='gentle'), 55.0)
        self.assertEqual(allocator.jitter_delay(2, rng=lambda a, b: -10.0, backoff_profile='gentle'), 35.0)
        self.assertEqual(allocator.jitter_delay(3, rng=lambda a, b: -30.0, backoff_profile='gentle'), 90.0)
        self.assertEqual(allocator.jitter_delay(5, rng=lambda a, b: 30.0, backoff_profile='gentle'), 150.0)

    def test_slot_window_normal_and_cross_midnight(self):
        slot_day = {'id': 's1', 'start_time': '08:30', 'end_time': '10:00', 'repeat': 'workdays', 'days': [1, 2, 3, 4, 5]}
        # Tuesday 09:00 -> active
        ev1 = scheduler.evaluate_slot_window(slot_day, dt.datetime(2026, 12, 22, 9, 0))
        self.assertTrue(ev1['in_window'])
        self.assertEqual(ev1['remaining_s'], 3600.0)
        # Saturday 09:00 -> not active (workdays)
        ev2 = scheduler.evaluate_slot_window(slot_day, dt.datetime(2026, 12, 26, 9, 0))
        self.assertFalse(ev2['in_window'])

        slot_night = {'id': 's2', 'start_time': '23:00', 'end_time': '01:30', 'repeat': 'daily', 'days': [1, 2, 3, 4, 5, 6, 7]}
        ev_n1 = scheduler.evaluate_slot_window(slot_night, dt.datetime(2026, 12, 22, 23, 30))
        ev_n2 = scheduler.evaluate_slot_window(slot_night, dt.datetime(2026, 12, 23, 0, 30))
        self.assertTrue(ev_n1['in_window'])
        self.assertTrue(ev_n2['in_window'])
        self.assertEqual(ev_n1['window_key'], ev_n2['window_key'], 'cross-midnight window must share anchor window_key')

    def test_scheduler_lifecycle_daily_lock_once_and_reset(self):
        with tempfile.TemporaryDirectory() as td:
            class _FakeMgr:
                def __init__(self):
                    self.state = 'off'
                    self.fail_until = 0.0
                    self.calls = []
                    self.stops = []

                def status(self):
                    return {'state': self.state, 'stages': {}, 'active': 0, 'last_error': ''}

                def start_scheduled(self, queue_timeout_s, backoff_profile='gentle', warmup_hold_min=30, slot_label=''):
                    self.calls.append((queue_timeout_s, backoff_profile, warmup_hold_min, slot_label))
                    self.state = 'starting'
                    return True

                def request_stop(self, reason):
                    self.stops.append(reason)
                    self.state = 'off'

            notified = []
            tunnels = []
            mgr = _FakeMgr()
            sm = scheduler.ScheduleManager(
                td, mgr=mgr,
                on_notify=lambda t, m: notified.append((t, m)),
                on_auto_tunnel=lambda: tunnels.append(1),
            )
            sm.update_policy({'enabled': True, 'skip_remaining_today': True, 'warmup_hold_min': 25, 'auto_start_tunnel': True, 'prevent_system_sleep': False})
            s1 = sm.upsert_slot({'label': '早间', 'start_time': '08:00', 'end_time': '10:00', 'repeat': 'once', 'stop_at_end': True})
            sm.upsert_slot({'label': '晚间', 'start_time': '18:00', 'end_time': '20:00', 'repeat': 'daily'})

            # Enters morning slot -> starts gentle grab once
            sm.tick(dt.datetime(2026, 12, 22, 8, 10))
            self.assertEqual(len(mgr.calls), 1)
            self.assertEqual(mgr.calls[0][1], 'gentle')
            self.assertEqual(mgr.calls[0][2], 25)

            # Reaches READY -> marks grabbed, disables one-shot, sets daily lock & triggers tunnel
            # (Desktop READY toast is emitted centrally by Manager so it never double-notifies)
            mgr.state = 'ready'
            sm.tick(dt.datetime(2026, 12, 22, 8, 20))
            self.assertEqual(len(notified), 0)
            self.assertEqual(len(tunnels), 1)
            pub = sm.get_public_state(dt.datetime(2026, 12, 22, 8, 25), mgr_state='ready')
            morning = next(x for x in pub['slots'] if x['id'] == s1['id'])
            self.assertFalse(morning['enabled'], 'once slot must auto-disable after grabbing')

            # Reaches end_time with stop_at_end=True and active=0 -> auto-stops
            sm.tick(dt.datetime(2026, 12, 22, 10, 5))
            self.assertEqual(len(mgr.stops), 1)

            # Evening slot on same day is skipped because daily lock is active
            sm.tick(dt.datetime(2026, 12, 22, 18, 30))
            self.assertEqual(len(mgr.calls), 1, 'skip_remaining_today must skip evening slot after morning grab')

            # Resetting daily lock allows evening slot to trigger
            sm.reset_daily_lock()
            sm.tick(dt.datetime(2026, 12, 22, 18, 35))
            self.assertEqual(len(mgr.calls), 2)

    def test_manager_warmup_hold_and_first_request_release(self):
        import llm
        old_idle = llm.IDLE_MIN
        old_en = llm.SETTINGS.get('idle_enabled')
        try:
            llm.IDLE_MIN = 10.0
            llm.SETTINGS['idle_enabled'] = True
            mgr = llm.Manager()
            mgr.ready_ts = time.time()
            mgr.scheduled_hold_until = mgr.ready_ts + 1800.0
            mgr.scheduled_first_req_seen = False
            self.assertAlmostEqual(mgr._effective_idle_limit_s(), 1800.0, delta=2.0)

            mgr.active = 1
            mgr.leave(served=1)
            self.assertTrue(mgr.scheduled_first_req_seen)
            self.assertAlmostEqual(mgr._effective_idle_limit_s(), 600.0, delta=2.0)
        finally:
            llm.IDLE_MIN = old_idle
            llm.SETTINGS['idle_enabled'] = old_en

    def test_schedule_close_action_and_2_decimal_balance_tooltip(self):
        self.assertEqual(win_app.decide_close_action('off', 'ask', has_armed_schedule=False, trigger='window', has_tray=True), 'tray')
        self.assertEqual(win_app.decide_close_action('off', 'ask', has_armed_schedule=True, trigger='window', has_tray=True), 'tray')
        self.assertEqual(win_app.decide_close_action('off', 'ask', has_armed_schedule=False, trigger='tray_exit', has_tray=True), 'exit')
        self.assertEqual(win_app.decide_close_action('off', 'ask', has_armed_schedule=True, trigger='tray_exit', has_tray=True), 'ask_schedule')
        self.assertEqual(win_app.decide_close_action('off', 'tray', has_armed_schedule=True, trigger='tray_exit', has_tray=True), 'ask_schedule')
        tip = tray.format_tooltip({'state': 'off'}, 1999.99, '1214')
        self.assertIn('1999.99 CU', tip)

    def test_beijing_time_format_and_normalization(self):
        from core import time_utils
        self.assertEqual(time_utils.format_beijing(0), '1970-01-01 08:00:00')
        self.assertEqual(
            time_utils.normalize_beijing_text('2026-12-22T12:45:38Z | 2026-12-22T20:45:38'),
            '2026-12-22 20:45:38 | 2026-12-22 20:45:38',
        )

    def test_run_start_cancelled_skips_fail_cooldown_and_isolates_log(self):
        import llm
        with tempfile.TemporaryDirectory() as td:
            old_state, old_sess, old_log = llm.STATE, llm.SESSION, llm.LOG
            old_push = llm.push_vm_watchdog_overrides_async
            try:
                llm.STATE = td
                llm.SESSION = os.path.join(td, 'session.json')
                llm.LOG = os.path.join(td, 'llm.log')
                llm.push_vm_watchdog_overrides_async = lambda *a, **kw: False
                mgr = llm.Manager()
                stopped_reasons = []
                mgr._stop = lambda r: stopped_reasons.append(r)

                def _cancelled_start(new):
                    mgr.stop_reason = 'console manual stop'
                    mgr.cancel_event.set()
                    raise llm.StartError('allocation cancelled')

                mgr._start = _cancelled_start
                mgr.state = 'starting'
                mgr._run_start(1, True)
                self.assertEqual(mgr.fail_msg, '')
                self.assertEqual(mgr.fail_until, 0.0)
                self.assertEqual(stopped_reasons, ['console manual stop'])
                with open(llm.LOG, 'r', encoding='utf-8') as f:
                    txt = f.read()
                self.assertIn('start cancelled (console manual stop)', txt)
                self.assertNotIn('start failed', txt)
                self.assertNotIn('T', txt.split(' ', 1)[0])
            finally:
                llm.STATE, llm.SESSION, llm.LOG = old_state, old_sess, old_log
                llm.push_vm_watchdog_overrides_async = old_push

    def test_manager_unified_4_event_notifications(self):
        import llm
        with tempfile.TemporaryDirectory() as td:
            old_state, old_sess, old_log = llm.STATE, llm.SESSION, llm.LOG
            old_push = llm.push_vm_watchdog_overrides_async
            try:
                llm.STATE = td
                llm.SESSION = os.path.join(td, 'session.json')
                llm.LOG = os.path.join(td, 'llm.log')
                llm.push_vm_watchdog_overrides_async = lambda *a, **kw: False
                mgr = llm.Manager()
                got = []
                mgr.on_notify = lambda k, t, m: got.append((k, t, m))

                # Ready notification (scheduled source with warmup hold)
                mgr._start_source = 'scheduled'
                mgr._start_slot_label = '早间蹲卡'
                mgr._pending_warmup_min = 25
                mgr._start = lambda new: True
                mgr._run_start(1, True)

                # Failed notification (genuine failure)
                mgr.stop_reason = None
                mgr.cancel_event.clear()
                mgr._stop = lambda r: None
                mgr._start = lambda new: (_ for _ in ()).throw(llm.StartError('HTTP 400 no entitlement'))
                mgr._run_start(2, True)

                # Cancelled must NOT emit failed notification
                mgr.stop_reason = 'manual stop'
                mgr.cancel_event.set()
                mgr._start = lambda new: (_ for _ in ()).throw(llm.StartError('allocation cancelled'))
                mgr._run_start(3, True)

                # Wait briefly for daemon notification threads
                deadline = time.time() + 2.0
                while len(got) < 2 and time.time() < deadline:
                    time.sleep(0.02)
                kinds = [x[0] for x in got]
                self.assertIn('ready', kinds)
                self.assertIn('failed', kinds)
                self.assertEqual(len(kinds), 2)
                ready_msg = next(x[2] for x in got if x[0] == 'ready')
                self.assertIn('早间蹲卡', ready_msg)
                self.assertIn('25', ready_msg)
            finally:
                llm.STATE, llm.SESSION, llm.LOG = old_state, old_sess, old_log
                llm.push_vm_watchdog_overrides_async = old_push

    def test_queueing_status_reports_zero_cost_and_defers_watchdog(self):
        import llm
        with tempfile.TemporaryDirectory() as td:
            old_state, old_sess, old_log = llm.STATE, llm.SESSION, llm.LOG
            old_key, old_ssh = llm.KEY_FILE, llm.SSH_KEY
            old_missing, old_usage = llm.missing_vm_files, llm.usage
            old_spawn, old_bundle = llm.spawn_watchdog, llm.build_bundle
            try:
                llm.STATE = td
                llm.SESSION = os.path.join(td, 'session.json')
                llm.LOG = os.path.join(td, 'llm.log')
                llm.KEY_FILE = os.path.join(td, 'api_key')
                llm.SSH_KEY = os.path.join(td, 'id_ed25519')
                for p in (llm.KEY_FILE, llm.SSH_KEY):
                    with open(p, 'w', encoding='utf-8') as f:
                        f.write('dummy')

                mgr = llm.Manager()
                mgr.state = 'starting'
                mgr.sess = {'queue_t0': time.time() - 180, 't0': None, 'stages': {}}
                st = mgr.status()
                self.assertFalse(st['allocated'])
                self.assertIsNone(st['ran'])
                self.assertIsNone(st['cu'])
                self.assertGreaterEqual(st['queue_s'], 175)
                tip_q = tray.format_tooltip(st, 1999.99, '1214')
                self.assertIn('排队抢卡中', tip_q)
                self.assertIn('0 CU', tip_q)

                # Defensive guard: stale t0 without allocated stage still reports 0 cost
                mgr.sess = {'queue_t0': time.time() - 120, 't0': time.time() - 120, 'stages': {}}
                st_guard = mgr.status()
                self.assertFalse(st_guard['allocated'])
                self.assertIsNone(st_guard['ran'])
                self.assertIsNone(st_guard['cu'])

                # Once allocated, timer ticks strictly from post-allocation t0
                mgr.sess = {'queue_t0': time.time() - 210, 't0': time.time() - 30, 'stages': {'allocated': 180.0}}
                st_a = mgr.status()
                self.assertTrue(st_a['allocated'])
                self.assertIsNone(st_a['queue_s'])
                self.assertTrue(25 <= st_a['ran'] <= 35)
                self.assertGreater(st_a['cu'], 0)
                tip_a = tray.format_tooltip(st_a, 1999.99, '1214')
                self.assertIn('G4 启动中', tip_a)

                # _launch() must NOT spawn watchdog before _allocate_g4 succeeds,
                # and MUST spawn it afterwards with exact post-allocation t0.
                events = []
                spawn_args = []
                llm.missing_vm_files = lambda: []
                llm.usage = lambda: (100.0, 8.9)
                llm.spawn_watchdog = lambda t_val: (events.append('watchdog'), spawn_args.append(t_val), {'pid': 99999, 'start': 'x'})[2]
                llm.build_bundle = lambda path: (_ for _ in ()).throw(llm.StartError('stop after alloc'))
                mgr2 = llm.Manager()
                mgr2._allocate_g4 = lambda bal: (events.append('allocate'), {'endpoint': 'ep-1'})[1]
                with self.assertRaises(llm.StartError):
                    mgr2._launch()
                self.assertEqual(events, ['allocate', 'watchdog'])
                self.assertEqual(len(spawn_args), 1)
                self.assertIn('allocated', mgr2.sess['stages'])
                self.assertAlmostEqual(spawn_args[0], mgr2.sess['t0'], delta=1e-6)
            finally:
                llm.STATE, llm.SESSION, llm.LOG = old_state, old_sess, old_log
                llm.KEY_FILE, llm.SSH_KEY = old_key, old_ssh
                llm.missing_vm_files, llm.usage = old_missing, old_usage
                llm.spawn_watchdog, llm.build_bundle = old_spawn, old_bundle

    def test_active_slot_hot_reload_extend_disable_delete_and_master_off(self):
        with tempfile.TemporaryDirectory() as td:
            class _FakeMgr:
                def __init__(self):
                    self.state = 'off'
                    self.allocated = False
                    self.stages = {}
                    self.last_error = ''
                    self.fail_until = 0.0
                    self.calls = []
                    self.stops = []

                def status(self):
                    return {
                        'state': self.state,
                        'allocated': self.allocated,
                        'stages': dict(self.stages),
                        'active': 0,
                        'last_error': self.last_error,
                    }

                def start_scheduled(self, queue_timeout_s, backoff_profile='gentle', warmup_hold_min=30, slot_label=''):
                    self.calls.append((queue_timeout_s, slot_label))
                    self.state = 'starting'
                    self.allocated = False
                    self.stages = {}
                    self.last_error = ''
                    return True

                def request_stop(self, reason):
                    self.stops.append(reason)
                    self.state = 'off'
                    self.allocated = False
                    self.stages = {}

            mgr = _FakeMgr()
            sm = scheduler.ScheduleManager(td, mgr=mgr)
            sm.update_policy({'enabled': True, 'prevent_system_sleep': False})
            slot = sm.upsert_slot({
                'label': 'test', 'start_time': '11:45', 'end_time': '14:00', 'repeat': 'once', 'enabled': True,
            }, now_dt=dt.datetime(2026, 12, 23, 11, 40))

            # Starts at 11:45:02
            sm.tick(dt.datetime(2026, 12, 23, 11, 45, 2))
            self.assertEqual(len(mgr.calls), 1)

            # User extends end_time from 14:00 to 18:00 while actively queueing
            sm.upsert_slot({
                'id': slot['id'], 'label': 'test', 'start_time': '11:45', 'end_time': '18:00',
                'repeat': 'once', 'enabled': True,
            }, now_dt=dt.datetime(2026, 12, 23, 12, 30))

            # At 14:00:05 it MUST NOT stop at old 14:00 deadline!
            sm.tick(dt.datetime(2026, 12, 23, 14, 0, 5))
            self.assertEqual(mgr.stops, [])
            self.assertEqual(mgr.state, 'starting')

            # If old allocator timed out at 14:00:10 before new 18:00 end_time, scheduler resumes automatically
            mgr.state = 'off'
            mgr.last_error = 'Colab returned HTTP 503 until timeout'
            sm.tick(dt.datetime(2026, 12, 23, 14, 0, 10))
            self.assertEqual(len(mgr.calls), 2, 'extended window must automatically resume after old allocator timeout')
            self.assertGreater(mgr.calls[1][0], 14000)

            # At 18:00:05 it stops cleanly at the new deadline
            sm.tick(dt.datetime(2026, 12, 23, 18, 0, 5))
            self.assertEqual(len(mgr.stops), 1)
            self.assertEqual(mgr.state, 'off')

            # Disabling an actively queueing slot immediately cancels queue
            slot2 = sm.upsert_slot({
                'label': 'afternoon', 'start_time': '15:00', 'end_time': '17:00', 'repeat': 'daily', 'enabled': True,
            }, now_dt=dt.datetime(2026, 12, 24, 15, 0))
            sm.tick(dt.datetime(2026, 12, 24, 15, 5))
            self.assertEqual(mgr.state, 'starting')
            sm.upsert_slot({
                'id': slot2['id'], 'label': 'afternoon', 'start_time': '15:00', 'end_time': '17:00',
                'repeat': 'daily', 'enabled': False,
            }, now_dt=dt.datetime(2026, 12, 24, 15, 10))
            self.assertEqual(mgr.state, 'off')
            self.assertEqual(mgr.stops[-1], '定时时段已停用')

            # Deleting an actively queueing slot immediately cancels queue
            slot3 = sm.upsert_slot({
                'label': 'eve', 'start_time': '19:00', 'end_time': '21:00', 'repeat': 'daily', 'enabled': True,
            }, now_dt=dt.datetime(2026, 12, 24, 19, 0))
            sm.tick(dt.datetime(2026, 12, 24, 19, 5))
            self.assertEqual(mgr.state, 'starting')
            self.assertTrue(sm.delete_slot(slot3['id']))
            self.assertEqual(mgr.state, 'off')
            self.assertEqual(mgr.stops[-1], '定时时段已删除')

            # Master switch OFF cancels unallocated queue, but MUST NOT kill already-allocated GPU
            slot4 = sm.upsert_slot({
                'label': 'night', 'start_time': '21:00', 'end_time': '23:00', 'repeat': 'daily', 'enabled': True,
            }, now_dt=dt.datetime(2026, 12, 24, 21, 0))
            sm.tick(dt.datetime(2026, 12, 24, 21, 5))
            mgr.allocated = True
            mgr.stages = {'allocated': 12.0}
            sm.update_policy({'enabled': False})
            self.assertEqual(mgr.state, 'starting', 'must never kill an already-allocated GPU when disabling schedule')
            mgr.allocated = False
            mgr.stages = {}
            sm.update_policy({'enabled': True})
            sm.update_policy({'enabled': False})
            self.assertEqual(mgr.state, 'off')
            self.assertEqual(mgr.stops[-1], '定时总开关已关闭')

    def test_three_tier_backoff_and_429_rate_limit_escalation(self):
        # Fast: 8-15s normal, >=60s on HTTP 429
        self.assertEqual(allocator.jitter_delay(1, rng=lambda a, b: a, backoff_profile='fast'), 8.0)
        self.assertEqual(allocator.jitter_delay(4, rng=lambda a, b: b, backoff_profile='fast'), 15.0)
        self.assertGreaterEqual(allocator.jitter_delay(1, rng=lambda a, b: a, backoff_profile='fast', is_rate_limited=True), 60.0)
        self.assertGreaterEqual(allocator.jitter_delay(1, retry_after=120, rng=lambda a, b: a, backoff_profile='fast', is_rate_limited=True), 120.0)

        # Balanced: 20-35s normal, >=60s on HTTP 429
        self.assertEqual(allocator.jitter_delay(1, rng=lambda a, b: a, backoff_profile='balanced'), 20.0)
        self.assertEqual(allocator.jitter_delay(5, rng=lambda a, b: b, backoff_profile='balanced'), 35.0)
        self.assertGreaterEqual(allocator.jitter_delay(2, rng=lambda a, b: a, backoff_profile='balanced', is_rate_limited=True), 60.0)

        # Gentle: 35-55s first 2, 90-150s after, >=90s on HTTP 429
        self.assertGreaterEqual(allocator.jitter_delay(1, rng=lambda a, b: a, backoff_profile='gentle', is_rate_limited=True), 90.0)

        # Bounded progressive 503 relaxation (steps up on long streaks, stays capped, resets when consecutive_503=0)
        self.assertEqual(allocator.jitter_delay(5, rng=lambda a, b: 0.0, backoff_profile='gentle', consecutive_503=5), 120.0)
        self.assertEqual(allocator.jitter_delay(6, rng=lambda a, b: 0.0, backoff_profile='gentle', consecutive_503=6), 150.0)
        self.assertEqual(allocator.jitter_delay(12, rng=lambda a, b: 0.0, backoff_profile='gentle', consecutive_503=12), 210.0)
        self.assertEqual(allocator.jitter_delay(7, rng=lambda a, b: 0.0, backoff_profile='balanced', consecutive_503=7), 47.5)
        self.assertEqual(allocator.jitter_delay(16, rng=lambda a, b: 0.0, backoff_profile='balanced', consecutive_503=16), 75.0)
        self.assertEqual(allocator.jitter_delay(11, rng=lambda a, b: 0.0, backoff_profile='fast', consecutive_503=11), 22.5)
        self.assertEqual(allocator.jitter_delay(25, rng=lambda a, b: 0.0, backoff_profile='fast', consecutive_503=25), 37.5)
        # Reset back to 0 restores base cadence immediately
        self.assertEqual(allocator.jitter_delay(26, rng=lambda a, b: 0.0, backoff_profile='fast', consecutive_503=0), 11.5)

    def test_safe_to_clear_nbh_rules_across_error_types(self):
        import threading

        # 1. Explicit 412 stockout -> safe_to_clear_nbh=True
        class Client412:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 500.0})()
            def assign(self, nbh, **kw):
                raise FakeTooMany('412')
            def list_assignments(self):
                return []

        with self.assertRaises(allocator.AllocationError) as c412:
            allocator.grab_with_client('llm-ds41', FakeState(Client412()), no_wait=True, **self._alloc_kwargs())
        self.assertEqual(c412.exception.code, 5)
        self.assertTrue(c412.exception.safe_to_clear_nbh)

        # 2. Uncertain HTTP 503 until timeout -> safe_to_clear_nbh=False (preserve nbh for GET reconciliation)
        class Client503:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 500.0})()
            def assign(self, nbh, **kw):
                raise FakeReqErr(503)
            def list_assignments(self):
                return []

        now = [0.0]
        with self.assertRaises(allocator.AllocationError) as c503:
            allocator.grab_with_client(
                'llm-ds41', FakeState(Client503()), queue_timeout_s=2.0, no_wait=False,
                clock_fn=lambda: now[0], sleep_fn=lambda _s: now.__setitem__(0, now[0] + 5.0),
                **{k: v for k, v in self._alloc_kwargs().items() if k != 'sleep_fn'}
            )
        self.assertEqual(c503.exception.code, 7)
        self.assertFalse(c503.exception.safe_to_clear_nbh)

        # 2b. Explicit HTTP 429 rate-limit until timeout with empty cloud -> safe_to_clear_nbh=True
        class Client429:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 500.0})()
            def assign(self, nbh, **kw):
                raise FakeReqErr(429)
            def list_assignments(self):
                return []

        now429 = [0.0]
        with self.assertRaises(allocator.AllocationError) as c429:
            allocator.grab_with_client(
                'llm-ds41', FakeState(Client429()), queue_timeout_s=2.0, no_wait=False,
                clock_fn=lambda: now429[0], sleep_fn=lambda _s: now429.__setitem__(0, now429[0] + 5.0),
                **{k: v for k, v in self._alloc_kwargs().items() if k != 'sleep_fn'}
            )
        self.assertEqual(c429.exception.code, 7)
        self.assertTrue(c429.exception.safe_to_clear_nbh)

        # 3. Uncertain network timeout -> safe_to_clear_nbh=False (must keep nbh)
        class ClientNetTimeout:
            def get_consumption_user_info(self):
                return type('I', (), {'paid_compute_units_balance': 500.0})()
            def assign(self, nbh, **kw):
                raise FakeTimeout('read timeout')
            def list_assignments(self):
                return []

        now2 = [0.0]
        with self.assertRaises(allocator.AllocationError) as cnet:
            allocator.grab_with_client(
                'llm-ds41', FakeState(ClientNetTimeout()), queue_timeout_s=2.0, no_wait=False,
                clock_fn=lambda: now2[0], sleep_fn=lambda _s: now2.__setitem__(0, now2[0] + 5.0),
                **{k: v for k, v in self._alloc_kwargs().items() if k != 'sleep_fn'}
            )
        self.assertEqual(cnet.exception.code, 8)
        self.assertFalse(cnet.exception.safe_to_clear_nbh)

        # 4. Cancelled with clean sweep -> safe_to_clear_nbh=True; sweep failure -> False
        ev = threading.Event()
        ev.set()
        with self.assertRaises(allocator.AllocationError) as ccan_ok:
            allocator.grab_with_client('llm-ds41', FakeState(Client503()), cancel_event=ev, **self._alloc_kwargs())
        self.assertEqual(ccan_ok.exception.code, 130)
        self.assertTrue(ccan_ok.exception.safe_to_clear_nbh)

        class ClientSweepFail(Client503):
            def list_assignments(self):
                raise RuntimeError('network down')

        with self.assertRaises(allocator.AllocationError) as ccan_fail:
            allocator.grab_with_client('llm-ds41', FakeState(ClientSweepFail()), cancel_event=ev, **self._alloc_kwargs())
        self.assertEqual(ccan_fail.exception.code, 130)
        self.assertFalse(ccan_fail.exception.safe_to_clear_nbh)

    def test_stop_cloud_respects_clear_nbh_flag(self):
        import llm
        with tempfile.TemporaryDirectory() as td:
            old_state, old_sess, old_log = llm.STATE, llm.SESSION, llm.LOG
            old_alive = llm.session_alive
            try:
                llm.STATE = td
                llm.SESSION = os.path.join(td, 'session.json')
                llm.LOG = os.path.join(td, 'llm.log')
                llm.session_alive = lambda: False
                nbh_path = os.path.join(td, 'allocator_nbh.json')
                with open(nbh_path, 'w', encoding='utf-8') as f:
                    f.write('{"nbh":"11111111-1111-1111-1111-111111111111","session":"llm-ds41"}')

                # Unallocated stop with clear_nbh=False preserves nbh
                llm.stop_cloud({'name': 'llm-ds41', 't0': None, 'stages': {}}, 'hot reload', clear_nbh=False)
                self.assertTrue(os.path.exists(nbh_path))

                # Unallocated stop with clear_nbh=True removes idle nbh after confirming session_alive() is False
                llm.stop_cloud({'name': 'llm-ds41', 't0': None, 'stages': {}}, 'window end', clear_nbh=True)
                self.assertFalse(os.path.exists(nbh_path))
            finally:
                llm.STATE, llm.SESSION, llm.LOG = old_state, old_sess, old_log
                llm.session_alive = old_alive

    def test_stop_cloud_preserves_unrelated_pending_and_clears_matching_pending(self):
        import uuid
        from unittest import mock
        from core import ledger as ledger_mod
        import llm
        with tempfile.TemporaryDirectory() as td:
            alive_seq = [True, False]
            fake_tunnel = type('_T', (), {'status': lambda self: {'mode': 'gateway', 'running': False}})()
            iso_ledger = ledger_mod.BillingLedger(td)
            nbh_path = os.path.join(td, 'allocator_nbh.json')
            pending_u = uuid.uuid4()
            allocator._write_nbh_file(
                nbh_path, 'llm-ds41', pending_u,
                op_name='operations/other-lro',
                runtime_id='runtimes/r-%s' % pending_u,
                request_id=str(uuid.uuid4()),
                spec={'variant': 'GPU', 'accelerator': 'G4', 'shape': 'STANDARD'},
            )
            with open(nbh_path, 'r', encoding='utf-8') as f:
                orig_raw = f.read()

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', os.path.join(td, 'session.json')), \
                    mock.patch.object(llm, 'LOG', os.path.join(td, 'llm.log')), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'session_alive', side_effect=lambda: alive_seq.pop(0) if alive_seq else False), \
                    mock.patch.object(llm, 'usage', return_value=(100.0, 0.0)), \
                    mock.patch.object(llm, 'vmx', return_value=(0, 'CLEANED')), \
                    mock.patch.object(llm, 'kill_rec'), \
                    mock.patch.object(llm, 'get_tunnel', return_value=fake_tunnel), \
                    mock.patch.object(llm, 'get_ledger', return_value=iso_ledger), \
                    mock.patch.object(llm, '_public_api_colab_py', return_value='fake-py'), \
                    mock.patch.object(allocator, 'run_stop_session_subprocess', return_value=True):
                # 1. Stopping a DIFFERENT allocated runtime must NOT delete unrelated pending LRO record!
                still1 = llm.stop_cloud(
                    {
                        'name': 'llm-ds41',
                        't0': time.time() - 60,
                        'stages': {'allocated': 1},
                        'endpoint': 'm-s-different-ep',
                        'runtime_name': 'runtimes/r-different-runtime',
                    },
                    'manual down',
                )
                self.assertFalse(still1)
                self.assertTrue(os.path.isfile(nbh_path), 'stop_cloud must preserve unrelated pending LRO record')
                with open(nbh_path, 'r', encoding='utf-8') as f:
                    self.assertEqual(f.read(), orig_raw)
                with open(os.path.join(td, 'llm.log'), 'r', encoding='utf-8') as f:
                    self.assertIn('preserved unrelated pending allocator_nbh.json', f.read())

                # 2. Stopping the EXACT matching runtime DOES clear the matching pending record!
                alive_seq[:] = [True, False]
                still2 = llm.stop_cloud(
                    {
                        'name': 'llm-ds41',
                        't0': time.time() - 60,
                        'stages': {'allocated': 1},
                        'endpoint': 'm-s-any',
                        'runtime_name': 'runtimes/r-%s' % pending_u,
                    },
                    'manual down',
                )
                self.assertFalse(still2)
                self.assertFalse(os.path.exists(nbh_path), 'stop_cloud should clear pending record matching stopped runtime')

    def test_scheduler_restart_recovery_clears_stale_status_and_auto_resumes(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            # Simulate schedules.json left behind after desktop app restarted mid-grab
            raw_cfg = {
                'enabled': True,
                'skip_remaining_today': True,
                'warmup_hold_min': 30,
                'auto_start_tunnel': False,
                'prevent_system_sleep': False,
                'backoff_profile': 'balanced',
                'daily_grabbed_date': '',
                'daily_grabbed_slot_id': '',
                'slots': [{
                    'id': 'sch_work',
                    'label': '工作日',
                    'start_time': '05:00',
                    'end_time': '15:00',
                    'repeat': 'workdays',
                    'days': [1, 2, 3, 4, 5],
                    'stop_at_end': False,
                    'enabled': True,
                    'last_grabbed_window_key': '',
                    'last_attempt_window_key': '2026-12-24_sch_work_05:00_15:00',
                    'last_status': '正在排队抢卡',
                }],
                'history': [],
            }
            with open(os.path.join(td, 'schedules.json'), 'w', encoding='utf-8') as f:
                json.dump(raw_cfg, f, ensure_ascii=False)

            class _FakeMgr:
                def __init__(self):
                    self.state = 'off'
                    self.fail_until = 0.0
                    self.calls = []
                def status(self):
                    return {'state': self.state, 'allocated': False, 'stages': {}, 'active': 0, 'last_error': '', 'last_stop': None}
                def start_scheduled(self, queue_timeout_s, backoff_profile='gentle', warmup_hold_min=30, slot_label=''):
                    self.calls.append((queue_timeout_s, backoff_profile, warmup_hold_min, slot_label))
                    self.state = 'starting'
                    return True
                def request_stop(self, reason, preserve_nbh=False):
                    self.state = 'off'

            mgr = _FakeMgr()
            sm = scheduler.ScheduleManager(td, mgr=mgr)

            # Before first tick: must NEVER claim '正在排队抢卡' or active_now=True while mgr_state=='off'
            pub_before = sm.get_public_state(dt.datetime(2026, 12, 24, 8, 40), mgr_state='off')
            slot_before = pub_before['slots'][0]
            self.assertNotIn('正在', slot_before['computed_status'])
            self.assertEqual(slot_before['computed_status'], '重启待续抢')
            self.assertEqual(pub_before['active_slot_id'], '')
            self.assertFalse(pub_before['next_window']['active_now'])

            # Outside the old window (16:00), stale status must show '等待时段'
            pub_after_win = sm.get_public_state(dt.datetime(2026, 12, 24, 16, 0), mgr_state='off')
            self.assertEqual(pub_after_win['slots'][0]['computed_status'], '等待时段')

            # Inside the active window: first tick auto-resumes with persisted backoff_profile and logs 'resume'
            sm.tick(dt.datetime(2026, 12, 24, 8, 40))
            self.assertEqual(len(mgr.calls), 1)
            self.assertEqual(mgr.calls[0][1], 'balanced')
            pub_live = sm.get_public_state(dt.datetime(2026, 12, 24, 8, 41), mgr_state='starting')
            self.assertEqual(pub_live['slots'][0]['computed_status'], '正在抢卡')
            self.assertTrue(pub_live['next_window']['active_now'])
            self.assertEqual(pub_live['history'][0]['kind'], 'resume')
            self.assertIn('重启', pub_live['history'][0]['message'])

    def test_manual_cancel_pauses_window_exposes_retry_and_hot_switches_cadence(self):
        with tempfile.TemporaryDirectory() as td:
            class _FakeMgr:
                def __init__(self):
                    self.state = 'off'
                    self.allocated = False
                    self.stages = {}
                    self.last_error = ''
                    self.last_stop = None
                    self.fail_until = 0.0
                    self.calls = []
                    self.stops = []

                def status(self):
                    return {
                        'state': self.state,
                        'allocated': self.allocated,
                        'stages': dict(self.stages),
                        'active': 0,
                        'last_error': self.last_error,
                        'last_stop': self.last_stop,
                    }

                def start_scheduled(self, queue_timeout_s, backoff_profile='gentle', warmup_hold_min=30, slot_label=''):
                    self.calls.append((queue_timeout_s, backoff_profile, slot_label))
                    self.state = 'starting'
                    self.allocated = False
                    self.stages = {}
                    self.last_error = ''
                    return True

                def request_stop(self, reason, preserve_nbh=False):
                    self.stops.append((reason, preserve_nbh))
                    self.state = 'off'
                    self.last_stop = {'reason': reason}

            mgr = _FakeMgr()
            sm = scheduler.ScheduleManager(td, mgr=mgr)
            sm.update_policy({'enabled': True, 'prevent_system_sleep': False, 'backoff_profile': 'gentle'})
            with self.assertRaises(ValueError):
                sm.update_policy({'backoff_profile': 'turbo'})
            slot = sm.upsert_slot({
                'label': '工作日', 'start_time': '05:00', 'end_time': '15:00', 'repeat': 'workdays', 'enabled': True,
            }, now_dt=dt.datetime(2026, 12, 24, 8, 0))

            # 1. Start queueing with gentle cadence
            sm.tick(dt.datetime(2026, 12, 24, 8, 5))
            self.assertEqual(len(mgr.calls), 1)
            self.assertEqual(mgr.calls[0][1], 'gentle')

            # 2. Hot-switch cadence to fast while queueing -> cancels with preserve_nbh=True and resumes with fast
            sm.update_policy({'backoff_profile': 'fast'})
            self.assertEqual(mgr.stops[-1], ('切换抢卡重试节奏', True))
            sm.tick(dt.datetime(2026, 12, 24, 8, 6))
            self.assertEqual(len(mgr.calls), 2)
            self.assertEqual(mgr.calls[1][1], 'fast')

            # 3. User clicks top-right cancel -> pauses window with '已手动取消', does NOT auto-restart on next tick
            mgr.state = 'off'
            mgr.last_error = ''
            mgr.last_stop = {'reason': 'console manual stop'}
            sm.tick(dt.datetime(2026, 12, 24, 8, 10))
            sm.tick(dt.datetime(2026, 12, 24, 8, 11))
            self.assertEqual(len(mgr.calls), 2, 'manual cancel must not auto-restart on subsequent ticks')
            pub_cancelled = sm.get_public_state(dt.datetime(2026, 12, 24, 8, 12), mgr_state='off')
            s_row = pub_cancelled['slots'][0]
            self.assertEqual(s_row['computed_status'], '已手动取消')
            self.assertTrue(s_row['can_retry_now'])
            self.assertEqual(pub_cancelled['active_slot_id'], '')
            self.assertFalse(pub_cancelled['next_window']['active_now'])

            # 4. User clicks inline '立即重抢' -> clears fail cooldown and resumes immediately
            mgr.fail_until = time.time() + 120.0
            pub_retried = sm.retry_slot(slot['id'], now_dt=dt.datetime(2026, 12, 24, 8, 15))
            self.assertEqual(len(mgr.calls), 3)
            self.assertEqual(mgr.calls[2][1], 'fast')
            self.assertEqual(pub_retried['slots'][0]['computed_status'], '正在抢卡')
            self.assertFalse(pub_retried['slots'][0]['can_retry_now'])
            self.assertEqual(pub_retried['history'][0]['kind'], 'resume')

    def test_gateway_schedule_retry_route(self):
        import io
        import json
        from core import auth, gateway, ledger

        class _BufHandler:
            def __init__(self, command, headers):
                self.command = command
                self.headers = headers
                self.code = None
                self.resp_headers = {}
                self.wfile = io.BytesIO()
                self.close_connection = False

            def send_response(self, code):
                self.code = code

            def send_header(self, k, v):
                self.resp_headers[k] = v

            def end_headers(self):
                pass

            def json_body(self):
                return json.loads(self.wfile.getvalue().decode('utf-8'))

        with tempfile.TemporaryDirectory() as td:
            auth_mgr = auth.AuthManager(td)
            adm = auth_mgr.ensure_initialized()
            led = ledger.BillingLedger(td)

            class _FakeMgr:
                def __init__(self):
                    self.state = 'off'
                    self.fail_until = 0.0
                    self.calls = 0

                def status(self):
                    return {'state': self.state, 'allocated': False, 'stages': {}, 'steps': [], 'active': 0, 'last_error': '', 'last_stop': {'reason': 'console manual stop'}}

                def start_scheduled(self, queue_timeout_s, backoff_profile='gentle', warmup_hold_min=30, slot_label=''):
                    self.calls += 1
                    self.state = 'starting'
                    return True

                def request_stop(self, reason, preserve_nbh=False):
                    self.state = 'off'

            mgr = _FakeMgr()
            sm = scheduler.ScheduleManager(td, mgr=mgr)
            sm.update_policy({'enabled': True, 'prevent_system_sleep': False})
            # 00:00-23:59 slot guarantees always inside current Beijing time window
            slot = sm.upsert_slot({'label': '全天', 'start_time': '00:00', 'end_time': '23:59', 'repeat': 'daily', 'enabled': True})
            sm.tick()
            mgr.state = 'off'
            sm.tick()  # marks manual cancel

            ctx = {
                'auth': auth_mgr,
                'mgr': mgr,
                'ledger': led,
                'scheduler': sm,
                'get_settings': lambda: {'model_gen': '1214', 'engram_mode': 'full', 'context': 262144},
                'get_layout_info': lambda mg, img, ctx_v: {'name': '262K-vision', 'SPEED': 105.4},
                'get_cached_balance': lambda: 100.0,
                'get_orphans': lambda: [],
                'tunnel': type('T', (), {'status': lambda self: {'running': False, 'url': ''}})(),
                'host': '127.0.0.1',
                'port': 18080,
            }
            hdrs = {'Authorization': 'Bearer ' + adm}

            # Valid retry -> 200 and resumes grabbing
            h1 = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(h1, '/api/admin/schedules/slot/' + slot['id'] + '/retry', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h1.code, 200)
            self.assertTrue(h1.json_body()['ok'])
            self.assertEqual(mgr.calls, 2)

            # Retry while already running -> 400
            h2 = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(h2, '/api/admin/schedules/slot/' + slot['id'] + '/retry', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h2.code, 400)

            # Unknown slot when off -> 404
            mgr.state = 'off'
            h3 = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(h3, '/api/admin/schedules/slot/sch_missing/retry', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h3.code, 404)

    def test_external_g4_auto_yield_and_adopt_ready_daily_lock(self):
        with tempfile.TemporaryDirectory() as td:
            class _FakeMgr:
                def __init__(self):
                    self.state = 'off'
                    self.fail_until = 0.0
                    self.orphans = []
                    self.calls = []
                    self.stops = []

                def status(self):
                    return {'state': self.state, 'allocated': False, 'stages': {}, 'active': 0, 'last_error': '', 'last_stop': None}

                def start_scheduled(self, queue_timeout_s, backoff_profile='gentle', warmup_hold_min=30, slot_label=''):
                    self.calls.append((queue_timeout_s, backoff_profile, slot_label))
                    self.state = 'starting'
                    return True

                def request_stop(self, reason, preserve_nbh=False):
                    self.stops.append(reason)
                    self.state = 'off'

            tunnels = []
            mgr = _FakeMgr()
            ext_g4 = {
                'name': '?',
                'endpoint': 'gpu-g4-s-ext-100',
                'accelerator': 'G4',
                'adoptable': True,
                'display': 'G4 (gpu-g4-s-ext-100)',
            }
            mgr.orphans = [ext_g4]
            sm = scheduler.ScheduleManager(td, mgr=mgr, on_auto_tunnel=lambda: tunnels.append(1))
            sm.update_policy({'enabled': True, 'skip_remaining_today': True, 'auto_start_tunnel': True, 'prevent_system_sleep': False})
            s_morn = sm.upsert_slot({'label': '上午', 'start_time': '08:00', 'end_time': '12:00', 'repeat': 'daily', 'enabled': True})
            sm.upsert_slot({'label': '下午', 'start_time': '14:00', 'end_time': '18:00', 'repeat': 'daily', 'enabled': True})

            # 1. External G4 present -> scheduler auto-yields (0 start calls) and deduplicates history
            sm.tick(dt.datetime(2026, 12, 24, 9, 0))
            sm.tick(dt.datetime(2026, 12, 24, 9, 1))
            self.assertEqual(len(mgr.calls), 0, 'must auto-yield when external cloud G4 exists')
            pub = sm.get_public_state(dt.datetime(2026, 12, 24, 9, 2), mgr_state='off')
            self.assertTrue(pub['external_g4_yield'])
            self.assertEqual(pub['slots'][0]['computed_status'], '外部 G4 避让中')
            self.assertFalse(pub['slots'][0]['can_retry_now'])
            yield_hist = [h for h in pub['history'] if '外部 G4' in h['message']]
            self.assertEqual(len(yield_hist), 1, 'yield history must be deduplicated per endpoint')
            with self.assertRaises(ValueError):
                sm.retry_slot(s_morn['id'], now_dt=dt.datetime(2026, 12, 24, 9, 2))

            # 2. External G4 released -> scheduler automatically resumes grabbing on next tick
            mgr.orphans = []
            sm.tick(dt.datetime(2026, 12, 24, 9, 5))
            self.assertEqual(len(mgr.calls), 1)
            self.assertEqual(mgr.state, 'starting')

            # 3. External G4 appears while queueing unallocated -> cancels queue cleanly to yield
            mgr.orphans = [ext_g4]
            sm.tick(dt.datetime(2026, 12, 24, 9, 6))
            self.assertEqual(mgr.state, 'off')
            self.assertEqual(len(mgr.stops), 1)
            self.assertIn('外部', mgr.stops[0])

            # 4. External G4 adopted and reaches READY -> sets daily lock, triggers auto tunnel, skips afternoon slot
            mgr.orphans = []
            mgr.state = 'ready'
            sm.mark_external_g4_ready(endpoint='gpu-g4-s-ext-100', now_dt=dt.datetime(2026, 12, 24, 9, 15))
            deadline = time.time() + 1.0
            while not tunnels and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(tunnels), 1)
            pub_ready = sm.get_public_state(dt.datetime(2026, 12, 24, 9, 20), mgr_state='ready')
            self.assertTrue(pub_ready['daily_locked_today'])
            self.assertEqual(pub_ready['history'][0]['kind'], 'ready')
            self.assertIn('gpu-g4-s-ext-100', pub_ready['history'][0]['message'])

            # Afternoon slot is skipped on same day after external G4 is stopped
            mgr.state = 'off'
            sm.tick(dt.datetime(2026, 12, 24, 15, 0))
            self.assertEqual(len(mgr.calls), 1, 'daily lock from adopted external G4 must skip remaining slots today')

    def test_gateway_orphan_adopt_refresh_and_clean_routes(self):
        import io
        import json
        from core import auth, gateway, ledger

        class _BufHandler:
            def __init__(self, command, headers):
                self.command = command
                self.headers = headers
                self.code = None
                self.resp_headers = {}
                self.wfile = io.BytesIO()
                self.close_connection = False

            def send_response(self, code):
                self.code = code

            def send_header(self, k, v):
                self.resp_headers[k] = v

            def end_headers(self):
                pass

            def json_body(self):
                return json.loads(self.wfile.getvalue().decode('utf-8'))

        with tempfile.TemporaryDirectory() as td:
            auth_mgr = auth.AuthManager(td)
            adm = auth_mgr.ensure_initialized()
            led = ledger.BillingLedger(td)
            adopted = []
            cleaned = []
            saved = []
            orphans_box = [{'name': '?', 'endpoint': 'gpu-g4-s-demo-1', 'accelerator': 'G4', 'adoptable': True, 'display': 'G4 (gpu-g4-s-demo-1)'}]

            class _FakeMgr:
                def __init__(self):
                    self.state = 'off'

                def status(self):
                    return {'state': self.state, 'allocated': False, 'stages': {}, 'steps': [], 'active': 0}

            mgr = _FakeMgr()

            def _adopt(ep=''):
                if ep == 'gpu-t4-bad':
                    raise ValueError('只能接管 G4 显卡实例')
                adopted.append(ep)
                mgr.state = 'starting'
                orphans_box.clear()
                return True

            ctx = {
                'auth': auth_mgr,
                'mgr': mgr,
                'ledger': led,
                'scheduler': None,
                'get_settings': lambda: {'model_gen': '1214', 'engram_mode': 'full', 'context': 262144},
                'save_settings': lambda d: (saved.append(dict(d)), dict(d))[1],
                'get_layout_info': lambda mg, img, ctx_v: {'name': '262K-vision', 'SPEED': 105.4},
                'get_cached_balance': lambda: 100.0,
                'get_orphans': lambda: list(orphans_box),
                'refresh_orphans': lambda: list(orphans_box),
                'adopt_external': _adopt,
                'clean_orphans': lambda ep='': (cleaned.append(ep), [ep or 'all'])[1],
                'tunnel': type('T', (), {'status': lambda self: {'running': False, 'url': ''}})(),
                'host': '127.0.0.1',
                'port': 18080,
            }
            hdrs = {'Authorization': 'Bearer ' + adm}

            # Refresh
            h_ref = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(h_ref, '/api/admin/orphans/refresh', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h_ref.code, 200)
            self.assertEqual(len(h_ref.json_body()['orphans']), 1)

            # Reject non-G4 with 400
            h_bad = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(h_bad, '/api/admin/orphans/adopt', '', b'{"endpoint":"gpu-t4-bad"}', '127.0.0.1', ctx)
            self.assertEqual(h_bad.code, 400)

            # Adopt G4 with settings patch -> 202
            h_ok = _BufHandler('POST', hdrs)
            body_ok = json.dumps({'endpoint': 'gpu-g4-s-demo-1', 'settings': {'context': 131072}}).encode('utf-8')
            gateway.handle_admin_request(h_ok, '/api/admin/orphans/adopt', '', body_ok, '127.0.0.1', ctx)
            self.assertEqual(h_ok.code, 202)
            self.assertEqual(adopted, ['gpu-g4-s-demo-1'])
            self.assertEqual(saved, [{'context': 131072}])

            # Adopt while busy -> 409
            h_busy = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(h_busy, '/api/admin/orphans/adopt', '', b'{}', '127.0.0.1', ctx)
            self.assertEqual(h_busy.code, 409)

            # Clean endpoint -> 200
            h_cln = _BufHandler('POST', hdrs)
            gateway.handle_admin_request(h_cln, '/api/admin/orphans/clean', '', b'{"endpoint":"gpu-g4-s-demo-1"}', '127.0.0.1', ctx)
            self.assertEqual(h_cln.code, 200)
            self.assertEqual(cleaned, ['gpu-g4-s-demo-1'])

    def test_scheduler_waits_for_initial_cloud_scan_before_starting(self):
        import llm
        with tempfile.TemporaryDirectory() as td:
            class _FakeMgr:
                def __init__(self):
                    self.state = 'off'
                    self.fail_until = 0.0
                    self.orphans = []
                    self.scan_pending = True
                    self.calls = []

                def is_initial_cloud_scan_pending(self):
                    return self.scan_pending

                def status(self):
                    return {'state': self.state, 'allocated': False, 'stages': {}, 'active': 0, 'last_error': '', 'last_stop': None}

                def start_scheduled(self, *a, **kw):
                    self.calls.append(a)
                    self.state = 'starting'
                    return True

                def request_stop(self, reason, preserve_nbh=False):
                    self.state = 'off'

            mgr = _FakeMgr()
            sm = scheduler.ScheduleManager(td, mgr=mgr)
            sm.update_policy({'enabled': True, 'prevent_system_sleep': False})
            sm.upsert_slot({'label': '工作日', 'start_time': '05:00', 'end_time': '15:00', 'repeat': 'daily', 'enabled': True})

            # While startup cloud scan is still running -> MUST NOT start grabbing!
            sm.tick(dt.datetime(2026, 12, 24, 9, 22))
            self.assertEqual(mgr.calls, [], 'scheduler must wait for startup cloud scan before starting')
            pub_wait = sm.get_public_state(dt.datetime(2026, 12, 24, 9, 22), mgr_state='off')
            self.assertEqual(pub_wait['slots'][0]['computed_status'], '启动扫描云端中')

            # Startup scan completes and finds user's web-grabbed G4 -> yields directly with ZERO starts!
            mgr.orphans = [{'name': '?', 'endpoint': 'gpu-g4-s-web-1', 'accelerator': 'G4', 'adoptable': True, 'display': 'G4 (gpu-g4-s-web-1)'}]
            mgr.scan_pending = False
            sm.tick(dt.datetime(2026, 12, 24, 9, 22, 10))
            self.assertEqual(mgr.calls, [], 'must transition straight to external G4 yield with 0 grab starts')
            pub_yield = sm.get_public_state(dt.datetime(2026, 12, 24, 9, 22, 10), mgr_state='off')
            self.assertEqual(pub_yield['slots'][0]['computed_status'], '外部 G4 避让中')

            # Verify real Manager's scan barrier and deduplicated external G4 notification
            real_mgr = llm.Manager()
            notes = []
            real_mgr.on_notify = lambda k, t, m: notes.append((k, t, m))
            self.assertFalse(real_mgr.is_initial_cloud_scan_pending())
            real_mgr._cloud_scan_started = True
            real_mgr._cloud_scan_started_at = time.time()
            self.assertTrue(real_mgr.is_initial_cloud_scan_pending())
            real_mgr._initial_cloud_scan_done.set()
            self.assertFalse(real_mgr.is_initial_cloud_scan_pending())
            real_mgr.orphans = [{'name': '?', 'endpoint': 'gpu-g4-s-web-1', 'accelerator': 'G4', 'adoptable': True, 'display': 'G4 (gpu-g4-s-web-1)'}]
            real_mgr._notify_new_external_g4()
            real_mgr._notify_new_external_g4()  # deduplicated
            deadline = time.time() + 1.0
            while not notes and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(notes), 1)
            self.assertIn('gpu-g4-s-web-1', notes[0][2])


if __name__ == '__main__':
    unittest.main()
