"""Isolated offline unit tests for real-time per-slot decode throughput telemetry.

Covers:
- Single-slot and dual-slot monotonic delta accuracy + sliding-window smoothing (8s / ~2s ticks)
- Idle, prefill-only (never mixing prefill/prompt tokens), sampling (first decode sample -> --, never fake 0)
- Mixed active slots (generating + idle, generating + prefill, generating + sampling)
- Task ID change on same slot, task swap across slots, counter reset, long gap, gate restart, frozen sample_mono
- Timeout / stale degradation, tunnel disconnect / reconnect (no pre-drop delta spike)
- Missing counter fields and legacy VM backward compatibility (`supported=False` -> unknown `--`)
- `vm/gate.py` `/slots` extraction (`next_token[0].n_decoded`, `id_task`, `sample_mono`) + decoupled 1.5s/5s cache
- `llm.py` single-flight non-blocking `_poll_vm_metrics_async` & `core/gateway.py` `_state_diff_digest`
"""
import importlib.util
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import llm
from core import gateway as gw_mod
from core import live_throughput as lt_mod

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_vm_gate():
    spec = importlib.util.spec_from_file_location('vm_gate_live_test', os.path.join(ROOT, 'vm', 'gate.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _mk_slots(items, sample_mono=None, gate_id='g-1', supports=True):
    d = {
        'total': len(items),
        'busy': sum(1 for x in items if x.get('is_processing')),
        'idle': sum(1 for x in items if not x.get('is_processing')),
        'items': items,
        'gate_id': gate_id,
    }
    if sample_mono is not None:
        d['sample_mono'] = sample_mono
    if supports is not None:
        d['supports_live_decode'] = supports
    return d


class TestLiveDecodeTracker(unittest.TestCase):
    def test_extract_slot_n_decoded_ignores_prefill_and_supports_all_llama_shapes(self):
        # Strictly reads n_decoded (top-level or next_token list/dict); NEVER reads n_past / n_prompt_tokens
        self.assertIsNone(lt_mod.extract_slot_n_decoded({'id': 0, 'n_past': 80000, 'n_prompt_tokens': 80000, 'n_tokens': 80000}))
        self.assertEqual(lt_mod.extract_slot_n_decoded({'id': 0, 'n_decoded': 123, 'n_past': 50000}), 123)
        self.assertEqual(lt_mod.extract_slot_n_decoded({'id': 0, 'next_token': [{'n_decoded': 45, 'has_next_token': True}]}), 45)
        self.assertEqual(lt_mod.extract_slot_n_decoded({'id': 0, 'next_token': {'n_decoded': 67}}), 67)
        self.assertEqual(lt_mod.extract_slot_n_decoded({'id': 0, 'next_token': [{'n_decoded': 0}]}), 0)
        self.assertIsNone(lt_mod.extract_slot_id_task({'id': 0}))
        self.assertIsNone(lt_mod.extract_slot_id_task({'id': 0, 'id_task': True}))
        self.assertEqual(lt_mod.extract_slot_id_task({'id': 0, 'id_task': 42}), 42)

    def test_idle_prefill_sampling_and_single_slot_rate_excludes_prefill_time(self):
        now = [100.0]
        tr = lt_mod.LiveDecodeTracker(window_s=8.0, stale_after_s=10.0, monotonic_fn=lambda: now[0])

        # 1. Idle -> total 0.0, status 'idle'
        s1 = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
        ], sample_mono=10.0))
        self.assertEqual(s1['status'], 'idle')
        self.assertEqual(s1['total_tok_per_s'], 0.0)
        self.assertEqual([x['state'] for x in s1['slots']], ['idle', 'idle'])

        # 2. Long prefill (80K prompt tokens, n_decoded == 0) across multiple ticks -> strictly 'prefill', total None!
        for t_vm in (12.0, 14.0, 16.0):
            now[0] += 2.0
            sp = tr.ingest_slots(_mk_slots([
                {'id': 0, 'is_processing': True, 'id_task': 10, 'n_decoded': 0, 'n_past': 80000, 'n_prompt_tokens': 80000},
                {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            ], sample_mono=t_vm))
            self.assertEqual(sp['status'], 'prefill')
            self.assertIsNone(sp['total_tok_per_s'])
            self.assertEqual(sp['slots'][0]['state'], 'prefill')
            self.assertIsNone(sp['slots'][0]['tok_per_s'])

        # 3. First decode sample (n_decoded jumps 0 -> 12): MUST be 'sampling' (total None, NOT 12/2=6.0 biased by prefill!)
        now[0] += 2.0
        ss = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 10, 'next_token': [{'n_decoded': 12}]},
            {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
        ], sample_mono=18.0))
        self.assertEqual(ss['status'], 'sampling')
        self.assertIsNone(ss['total_tok_per_s'])
        self.assertEqual(ss['slots'][0]['state'], 'sampling')
        self.assertIsNone(ss['slots'][0]['tok_per_s'])

        # 4. Second decode sample (12 -> 148 over 2.0s => 68.0 tok/s) -> 'generating'!
        now[0] += 2.0
        sg1 = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 10, 'next_token': [{'n_decoded': 148}]},
            {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
        ], sample_mono=20.0))
        self.assertEqual(sg1['status'], 'generating')
        self.assertEqual(sg1['total_tok_per_s'], 68.0)
        self.assertFalse(sg1['partial'])
        self.assertEqual(sg1['slots'][0]['tok_per_s'], 68.0)
        self.assertEqual(sg1['slots'][1]['state'], 'idle')

        # 5. Smoothed sliding window (8s): add samples at 22, 24, 26, 28s
        for t_vm, nd in ((22.0, 288), (24.0, 428), (26.0, 568), (28.0, 708)):
            now[0] += 2.0
            sg = tr.ingest_slots(_mk_slots([
                {'id': 0, 'is_processing': True, 'id_task': 10, 'n_decoded': nd},
                {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            ], sample_mono=t_vm))
        # Window [20.0 -> 28.0] = 8.0s, dn = 708 - 148 = 560 => exactly 70.0 tok/s
        self.assertEqual(sg['total_tok_per_s'], 70.0)
        self.assertEqual(sg['slots'][0]['tok_per_s'], 70.0)

    def test_dual_slot_sum_and_mixed_prefill_or_sampling(self):
        now = [200.0]
        tr = lt_mod.LiveDecodeTracker(window_s=8.0, monotonic_fn=lambda: now[0])

        # Tick 1: Slot 0 starts decoding (n=10), Slot 1 prefilling (n=0)
        tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 21, 'n_decoded': 10},
            {'id': 1, 'is_processing': True, 'id_task': 22, 'n_decoded': 0},
        ], sample_mono=50.0))

        # Tick 2 (+2s): Slot 0 generates 64.8 tokens (~65) -> 32.5 tok/s; Slot 1 starts decoding (n=5 -> sampling)
        now[0] += 2.0
        s2 = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 21, 'n_decoded': 75},
            {'id': 1, 'is_processing': True, 'id_task': 22, 'n_decoded': 5},
        ], sample_mono=52.0))
        self.assertEqual(s2['status'], 'generating')
        self.assertEqual(s2['total_tok_per_s'], 32.5)
        self.assertTrue(s2['partial'], 'Slot 1 is still sampling so partial flag must be True')
        self.assertEqual(s2['slots'][0]['tok_per_s'], 32.5)
        self.assertEqual(s2['slots'][1]['state'], 'sampling')
        self.assertIsNone(s2['slots'][1]['tok_per_s'])

        # Tick 3 (+2s): Slot 0 +65 (140 -> 32.5 tok/s), Slot 1 +66 (71 -> 33.0 tok/s) => sum 65.5 tok/s!
        now[0] += 2.0
        s3 = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 21, 'n_decoded': 140},
            {'id': 1, 'is_processing': True, 'id_task': 22, 'n_decoded': 71},
        ], sample_mono=54.0))
        self.assertEqual(s3['status'], 'generating')
        self.assertFalse(s3['partial'])
        self.assertEqual(s3['slots'][0]['tok_per_s'], 32.5)
        self.assertEqual(s3['slots'][1]['tok_per_s'], 33.0)
        self.assertEqual(s3['total_tok_per_s'], 65.5)

        # Tick 4 (+2s): Slot 1 finishes and new task #23 enters prefill; Slot 0 keeps generating
        now[0] += 2.0
        s4 = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 21, 'n_decoded': 205},
            {'id': 1, 'is_processing': True, 'id_task': 23, 'n_decoded': 0},
        ], sample_mono=56.0))
        self.assertEqual(s4['status'], 'generating')
        self.assertFalse(s4['partial'])
        self.assertEqual(s4['total_tok_per_s'], 32.5)
        self.assertEqual(s4['slots'][1]['state'], 'prefill')
        self.assertIsNone(s4['slots'][1]['tok_per_s'])

    def test_task_switch_slot_swap_counter_reset_and_gap_never_spike(self):
        now = [300.0]
        tr = lt_mod.LiveDecodeTracker(window_s=8.0, max_gap_s=10.0, monotonic_fn=lambda: now[0])

        # Establish steady Slot 0 task #100 at 50 tok/s
        tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 100, 'n_decoded': 20},
            {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
        ], sample_mono=10.0))
        now[0] += 2.0
        s_ok = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 100, 'n_decoded': 120},
            {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
        ], sample_mono=12.0))
        self.assertEqual(s_ok['total_tok_per_s'], 50.0)

        # 1. Task ID changes on Slot 0 with huge counter jump (120 -> 5000): MUST NOT spike!
        now[0] += 2.0
        s_sw = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 101, 'n_decoded': 5000},
            {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
        ], sample_mono=14.0))
        self.assertEqual(s_sw['status'], 'sampling')
        self.assertIsNone(s_sw['total_tok_per_s'])

        # 2. Task #101 swaps from Slot 0 to Slot 1 with higher count (5000 -> 5500): MUST NOT spike!
        now[0] += 2.0
        s_swap = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            {'id': 1, 'is_processing': True, 'id_task': 101, 'n_decoded': 5500},
        ], sample_mono=16.0))
        self.assertEqual(s_swap['status'], 'sampling')
        self.assertIsNone(s_swap['total_tok_per_s'])

        # Establish valid rate on Slot 1 task #101 (5500 -> 5580 in 2s => 40.0 tok/s)
        now[0] += 2.0
        s_s1 = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            {'id': 1, 'is_processing': True, 'id_task': 101, 'n_decoded': 5580},
        ], sample_mono=18.0))
        self.assertEqual(s_s1['total_tok_per_s'], 40.0)

        # 3. Counter reset under SAME id_task (5580 -> 10): MUST re-anchor cleanly (no negative/spike!)
        now[0] += 2.0
        s_rst = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            {'id': 1, 'is_processing': True, 'id_task': 101, 'n_decoded': 10},
        ], sample_mono=20.0))
        self.assertEqual(s_rst['status'], 'sampling')
        self.assertIsNone(s_rst['total_tok_per_s'])

        # Re-establish rate (10 -> 90 in 2s => 40.0 tok/s), then simulate 15s blind sampling gap (> max_gap_s=10)
        now[0] += 2.0
        tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            {'id': 1, 'is_processing': True, 'id_task': 101, 'n_decoded': 90},
        ], sample_mono=22.0))
        now[0] += 15.0
        s_gap = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            {'id': 1, 'is_processing': True, 'id_task': 101, 'n_decoded': 990},
        ], sample_mono=37.0))
        self.assertEqual(s_gap['status'], 'sampling')
        self.assertIsNone(s_gap['total_tok_per_s'])

        # 4. Gate instance restart (gate_id changes) with counter jump -> MUST reset cleanly, no spike!
        now[0] += 2.0
        tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            {'id': 1, 'is_processing': True, 'id_task': 101, 'n_decoded': 1070},
        ], sample_mono=39.0, gate_id='g-1'))
        now[0] += 2.0
        s_re = tr.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
            {'id': 1, 'is_processing': True, 'id_task': 101, 'n_decoded': 2000},
        ], sample_mono=5.0, gate_id='g-2'))
        self.assertEqual(s_re['status'], 'sampling')
        self.assertIsNone(s_re['total_tok_per_s'])

    def test_timeout_stale_frozen_clock_disconnect_reconnect_and_legacy_vm_compat(self):
        now = [500.0]
        tr = lt_mod.LiveDecodeTracker(window_s=8.0, stale_after_s=8.0, max_consecutive_errors=3, monotonic_fn=lambda: now[0])

        # Build live 50 tok/s
        tr.ingest_slots(_mk_slots([{'id': 0, 'is_processing': True, 'id_task': 1, 'n_decoded': 10}], sample_mono=1.0))
        now[0] += 2.0
        s_live = tr.ingest_slots(_mk_slots([{'id': 0, 'is_processing': True, 'id_task': 1, 'n_decoded': 110}], sample_mono=3.0))
        self.assertEqual(s_live['total_tok_per_s'], 50.0)

        # 1. Duplicate cached sample (identical sample_mono=3.0) does NOT divide by 0;
        #    if frozen beyond stale_after_s, degrades properly to 'stale'!
        now[0] += 1.0
        s_dup = tr.ingest_slots(_mk_slots([{'id': 0, 'is_processing': True, 'id_task': 1, 'n_decoded': 110}], sample_mono=3.0))
        self.assertEqual(s_dup['total_tok_per_s'], 50.0)
        now[0] += 9.0
        s_frozen = tr.ingest_slots(_mk_slots([{'id': 0, 'is_processing': True, 'id_task': 1, 'n_decoded': 110}], sample_mono=3.0))
        self.assertEqual(s_frozen['status'], 'stale')
        self.assertIsNone(s_frozen['total_tok_per_s'])

        # 2. Consecutive poll failures -> degrades to 'stale' with None (never old rate or fake 0)
        tr.reset('reconnected')
        tr.ingest_slots(_mk_slots([{'id': 0, 'is_processing': True, 'id_task': 2, 'n_decoded': 20}], sample_mono=20.0))
        now[0] += 2.0
        tr.ingest_slots(_mk_slots([{'id': 0, 'is_processing': True, 'id_task': 2, 'n_decoded': 120}], sample_mono=22.0))
        for _ in range(3):
            now[0] += 1.0
            tr.record_error('timeout')
        s_err = tr.snapshot(vm_ready=True, tunnel_ok=True)
        self.assertEqual(s_err['status'], 'stale')
        self.assertIsNone(s_err['total_tok_per_s'])

        # 3. Disconnect & reconnect: reset clears pre-drop samples -> first post-reconnect sample is 'sampling'
        tr.reset('disconnected')
        s_disc = tr.snapshot(vm_ready=True, tunnel_ok=False)
        self.assertEqual(s_disc['status'], 'disconnected')
        self.assertIsNone(s_disc['total_tok_per_s'])
        now[0] += 2.0
        s_after_re = tr.ingest_slots(_mk_slots([{'id': 0, 'is_processing': True, 'id_task': 2, 'n_decoded': 999}], sample_mono=30.0))
        self.assertEqual(s_after_re['status'], 'sampling')
        self.assertIsNone(s_after_re['total_tok_per_s'])

        # 4. Old running VM (slots items lack id_task & n_decoded & supports_live_decode omitted) -> 'unknown' ('unsupported_vm')
        tr_old = lt_mod.LiveDecodeTracker(monotonic_fn=lambda: now[0])
        s_old = tr_old.ingest_slots({
            'total': 2, 'busy': 1, 'idle': 1,
            'items': [
                {'id': 0, 'is_processing': True, 'n_ctx': 262144},
                {'id': 1, 'is_processing': False, 'n_ctx': 262144},
            ],
        })
        self.assertFalse(s_old['supported'])
        self.assertEqual(s_old['status'], 'unknown')
        self.assertEqual(s_old['reason'], 'unsupported_vm')
        self.assertIsNone(s_old['total_tok_per_s'])

        # 5. Missing n_decoded on active slot despite supported schema -> slot 'unknown', total None
        tr_miss = lt_mod.LiveDecodeTracker(monotonic_fn=lambda: now[0])
        s_miss = tr_miss.ingest_slots(_mk_slots([
            {'id': 0, 'is_processing': True, 'id_task': 9, 'n_decoded': None},
            {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
        ], sample_mono=40.0))
        self.assertEqual(s_miss['status'], 'unknown')
        self.assertIsNone(s_miss['total_tok_per_s'])
        self.assertEqual(s_miss['slots'][0]['state'], 'unknown')


class TestGateAndManagerLiveDecodeIntegration(unittest.TestCase):
    def test_vm_gate_collect_slots_extracts_id_task_n_decoded_and_decouples_cache_ttl(self):
        gate = _load_vm_gate()
        slot_calls = {'n': 0}

        class _MockLlama(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == '/slots':
                    slot_calls['n'] += 1
                    body = json.dumps([
                        {'id': 0, 'id_task': 7, 'is_processing': True, 'n_ctx': 262144, 'next_token': [{'n_decoded': 100 * slot_calls['n']}]},
                        {'id': 1, 'id_task': -1, 'is_processing': False, 'n_ctx': 262144, 'next_token': [{'n_decoded': 0}]},
                    ]).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(('127.0.0.1', 0), _MockLlama)
        t = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        t.start()
        try:
            gate.TARGET = srv.server_address[1]
            st = gate.GateState()
            gpu_calls = {'n': 0}
            st._collect_gpu = lambda: (gpu_calls.__setitem__('n', gpu_calls['n'] + 1), {'util_pct': 95, 'mem_used_mib': 95000, 'mem_total_mib': 97887, 'temp_c': 55})[1]
            st._collect_cpu_mem = lambda: {'util_pct': 18.0, 'mem_used_gib': 176.5, 'mem_total_gib': 188.0}
            st.master_key = lambda: 'test-key'

            fake_wall = [1000.0]
            fake_mono = [50.0]
            with mock.patch.object(gate.time, 'time', side_effect=lambda: fake_wall[0]), \
                    mock.patch.object(gate.time, 'monotonic', side_effect=lambda: fake_mono[0]):
                m1 = st.collect_metrics_sync()
                self.assertTrue(m1['slots']['supports_live_decode'])
                self.assertEqual(m1['slots']['items'][0]['id_task'], 7)
                self.assertEqual(m1['slots']['items'][0]['n_decoded'], 100)
                self.assertIsNotNone(m1['slots']['sample_mono'])
                self.assertTrue(m1['slots']['gate_id'])
                self.assertEqual(slot_calls['n'], 1)
                self.assertEqual(gpu_calls['n'], 1)

                # Simulate NTP wall-clock rollback (-60s) while monotonic advances +2.0s:
                # /slots MUST still refresh cleanly via monotonic TTL, while GPU stays cached (< 5s)!
                fake_wall[0] -= 60.0
                fake_mono[0] += 2.0
                m2 = st.collect_metrics_sync()
                self.assertEqual(slot_calls['n'], 2, 'Wall-clock rollback must never freeze /slots monotonic TTL')
                self.assertEqual(gpu_calls['n'], 1)
                self.assertEqual(m2['slots']['items'][0]['n_decoded'], 200)

                # Advance monotonic +3.5s (total 5.5s since first GPU poll) while wall-clock still behind -> GPU refreshes!
                fake_mono[0] += 3.5
                st.collect_metrics_sync()
                self.assertEqual(gpu_calls['n'], 2, 'Wall-clock rollback must never freeze GPU/CPU monotonic TTL')
        finally:
            srv.shutdown()
            srv.server_close()

    def test_manager_single_flight_nonblocking_poller_and_sse_diff_digest(self):
        mgr = llm.Manager()
        mgr.state = 'ready'
        mgr.tunnel_ok = True
        mgr.port = 19999
        gate_evt = threading.Event()
        fetch_calls = {'n': 0}

        def slow_fetch(port, timeout=2.0):
            fetch_calls['n'] += 1
            gate_evt.wait(2.0)
            return {
                'slots': _mk_slots([
                    {'id': 0, 'is_processing': True, 'id_task': 3, 'n_decoded': 10 + 60 * fetch_calls['n']},
                    {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
                ], sample_mono=10.0 + 2.0 * fetch_calls['n']),
                'ts': 1000.0 + fetch_calls['n'],
            }

        with mock.patch.object(llm, 'fetch_vm_metrics', side_effect=slow_fetch):
            t0 = time.monotonic()
            mgr._poll_vm_metrics_async()
            mgr._poll_vm_metrics_async()  # must be skipped while first is in flight!
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.2, '_poll_vm_metrics_async must return immediately without blocking')
            gate_evt.set()
            deadline = time.time() + 2.0
            while mgr._metrics_polling and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(fetch_calls['n'], 1, 'Single-flight guard must prevent concurrent duplicate fetches')

            # Second poll produces valid live rate
            mgr._poll_vm_metrics_async()
            deadline = time.time() + 2.0
            while mgr._metrics_polling and time.time() < deadline:
                time.sleep(0.02)
            snap = mgr.live_decode.snapshot(vm_ready=True, tunnel_ok=True)
            self.assertEqual(snap['status'], 'generating')
            self.assertEqual(snap['total_tok_per_s'], 30.0)

        # SSE diff digest ignores volatile age_s / vm_metrics.ts / sample_mono when steady,
        # but changes immediately when live total_tok_per_s changes!
        base = {
            'gpu': {'state': 'ready', 'idle_s': 0},
            'inference': {
                'avg_tok_per_s': 26.0,
                'live_decode': {'status': 'generating', 'total_tok_per_s': 65.5, 'age_s': 0.5, 'slots': []},
                'vm_metrics': {'ts': 100.0, 'slots': {'sample_mono': 10.0}},
            },
            'server_time': '2026-12-25 16:00:00',
        }
        same_steady = {
            'gpu': {'state': 'ready', 'idle_s': 0},
            'inference': {
                'avg_tok_per_s': 26.0,
                'live_decode': {'status': 'generating', 'total_tok_per_s': 65.5, 'age_s': 1.8, 'slots': []},
                'vm_metrics': {'ts': 102.0, 'slots': {'sample_mono': 12.0}},
            },
            'server_time': '2026-12-25 16:00:02',
        }
        changed_rate = {
            'gpu': {'state': 'ready', 'idle_s': 0},
            'inference': {
                'avg_tok_per_s': 26.0,
                'live_decode': {'status': 'generating', 'total_tok_per_s': 68.2, 'age_s': 1.8, 'slots': []},
                'vm_metrics': {'ts': 102.0, 'slots': {'sample_mono': 12.0}},
            },
            'server_time': '2026-12-25 16:00:02',
        }
        self.assertEqual(gw_mod._state_diff_digest(base), gw_mod._state_diff_digest(same_steady))
        self.assertNotEqual(gw_mod._state_diff_digest(base), gw_mod._state_diff_digest(changed_rate))

    def test_poll_vm_metrics_rejects_cross_epoch_stale_response_and_old_errors_on_same_port(self):
        """Deterministic race repro: blocked pre-disconnect poll on same port MUST NOT pollute post-reconnect epoch."""
        mgr = llm.Manager()
        mgr.state = 'ready'
        mgr.tunnel_ok = True
        mgr.port = 19999

        old_entered = threading.Event()
        release_old = threading.Event()
        old_finished = threading.Event()
        call_idx = {'n': 0}

        def mocked_fetch(port, timeout=2.0):
            call_idx['n'] += 1
            n = call_idx['n']
            if n == 1:
                # Epoch 0 stale response: blocked across disconnect + fast reconnect on SAME port!
                old_entered.set()
                release_old.wait(3.0)
                return {
                    'slots': _mk_slots([
                        {'id': 0, 'is_processing': True, 'id_task': 3, 'n_decoded': 100},
                        {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
                    ], sample_mono=10.0, gate_id='g1'),
                    'ts': 1010.0,
                }
            if n == 2:
                # Epoch 2 first new sample after reconnect: MUST be treated as first sample ('sampling' / None), NOT 150.0 tok/s!
                return {
                    'slots': _mk_slots([
                        {'id': 0, 'is_processing': True, 'id_task': 3, 'n_decoded': 400},
                        {'id': 1, 'is_processing': False, 'id_task': -1, 'n_decoded': 0},
                    ], sample_mono=12.0, gate_id='g1'),
                    'ts': 1012.0,
                }
            # Call 3: old-epoch error (returning None after epoch bump)
            old_entered.set()
            release_old.wait(3.0)
            old_finished.set()
            return None

        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(llm, 'LOG', os.path.join(td, 'llm.log')), \
                mock.patch.object(llm, 'SESSION', os.path.join(td, 'session.json')), \
                mock.patch.object(llm, 'fetch_vm_metrics', side_effect=mocked_fetch), \
                mock.patch.object(mgr, '_repair', lambda: None), \
                mock.patch.object(mgr, '_stop', lambda reason='': None):
            # 1. Start old poll (epoch 0) and wait until it is blocked inside fetch_vm_metrics
            mgr._poll_vm_metrics_async()
            self.assertTrue(old_entered.wait(2.0))

            # 2. Trigger real disconnect (_start_repair) + fast reconnect on the EXACT SAME port (epoch 0 -> 1 -> 2)
            mgr._start_repair()
            self.assertEqual(mgr._metrics_epoch, 1)
            disc_snap = mgr.inference_telemetry_snapshot()
            self.assertEqual(disc_snap['live_decode']['status'], 'disconnected')
            with mgr.cond:
                mgr.repairing = False
                mgr.tunnel_ok = True
                mgr.tunnel_state = 'ok'
                mgr._reset_live_telemetry_locked('reconnected', clear_metrics=False)
                new_epoch = mgr._metrics_epoch
            self.assertEqual(new_epoch, 2)

            # 3. Release old epoch-0 fetch -> MUST be discarded atomically!
            release_old.set()
            time.sleep(0.15)
            snap_after_old = mgr.inference_telemetry_snapshot()
            self.assertIsNone(snap_after_old['vm_metrics'], 'Stale cross-epoch vm_metrics must be rejected')
            self.assertEqual(snap_after_old['live_decode']['status'], 'unknown')
            self.assertIsNone(snap_after_old['live_decode']['total_tok_per_s'])
            self.assertEqual(snap_after_old['live_decode']['slots'], [])

            # 4. Now run first post-reconnect poll (mono=12, n_decoded=400):
            #    MUST be 'sampling' (total None), NEVER 150.0 tok/s computed against discarded mono=10/n=100!
            mgr._poll_vm_metrics_async()
            deadline = time.time() + 2.0
            while mgr._metrics_polling_epoch is not None and time.time() < deadline:
                time.sleep(0.02)
            snap_first_new = mgr.inference_telemetry_snapshot()
            self.assertEqual(snap_first_new['live_decode']['status'], 'sampling')
            self.assertIsNone(snap_first_new['live_decode']['total_tok_per_s'])
            self.assertEqual(snap_first_new['live_decode']['slots'][0]['n_decoded'], 400)

            # 5. Stale cross-epoch fetch error (None) must NOT increment consecutive_errors in new epoch!
            old_entered.clear()
            release_old.clear()
            old_finished.clear()
            mgr._poll_vm_metrics_async()
            self.assertTrue(old_entered.wait(2.0))
            with mgr.cond:
                mgr._reset_live_telemetry_locked('reconnected', clear_metrics=False)
            release_old.set()
            self.assertTrue(old_finished.wait(2.0))
            time.sleep(0.1)
            self.assertEqual(mgr.live_decode._consecutive_errors, 0, 'Stale cross-epoch error must be ignored')

            # 6. request_stop() bumps epoch and clears vm_metrics atomically
            ep_before_stop = mgr._metrics_epoch
            mgr.request_stop('test stop')
            self.assertGreater(mgr._metrics_epoch, ep_before_stop)
            stop_snap = mgr.inference_telemetry_snapshot()
            self.assertIsNone(stop_snap['vm_metrics'])
            self.assertEqual(stop_snap['live_decode']['status'], 'offline')


if __name__ == '__main__':
    unittest.main()
