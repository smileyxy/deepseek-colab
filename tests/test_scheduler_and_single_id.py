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

    def test_persisted_nbh_reused_across_412_503_and_calls(self):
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

            def _fake_sleep(_s):
                now[0] += 5.0

            with self.assertRaises(allocator.AllocationError):
                allocator.grab_with_client(
                    'llm-ds41', FakeState(Client1()), queue_timeout_s=4.0, no_wait=False,
                    clock_fn=lambda: now[0], sleep_fn=_fake_sleep,
                    nbh_file=nbh_file, **{k: v for k, v in self._alloc_kwargs().items() if k != 'sleep_fn'}
                )
            self.assertEqual(len(seen_nbhs), 2)
            self.assertEqual(len(set(seen_nbhs)), 1)

            # Second separate call reuses the exact same persisted notebook_hash
            class Client2:
                def get_consumption_user_info(self):
                    return type('I', (), {'paid_compute_units_balance': 500.0})()

                def assign(self, nbh, **kw):
                    seen_nbhs.append(str(nbh))
                    return FakeAssign('ep-g4-ok', FakeAcc.G4)

                def list_assignments(self):
                    return []

            res = allocator.grab_with_client(
                'llm-ds41', FakeState(Client2()), nbh_file=nbh_file,
                verify_vram_fn=lambda _: (True, 'RTX PRO 6000 (97887 MiB)'), **self._alloc_kwargs()
            )
            self.assertTrue(res['ok'])
            self.assertEqual(len(seen_nbhs), 3)
            self.assertEqual(len(set(seen_nbhs)), 1, 'persisted nbh must stay identical across 412, 503, and retries')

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
            try:
                llm.STATE = td
                llm.SESSION = os.path.join(td, 'session.json')
                llm.LOG = os.path.join(td, 'llm.log')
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

    def test_manager_unified_4_event_notifications(self):
        import llm
        with tempfile.TemporaryDirectory() as td:
            old_state, old_sess, old_log = llm.STATE, llm.SESSION, llm.LOG
            try:
                llm.STATE = td
                llm.SESSION = os.path.join(td, 'session.json')
                llm.LOG = os.path.join(td, 'llm.log')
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


if __name__ == '__main__':
    unittest.main()
