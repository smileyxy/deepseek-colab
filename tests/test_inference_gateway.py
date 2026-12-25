"""Offline regression tests for inference queueing, cancellation, SSE keepalive,
no-duplicate POST protection, 3-state session probe/repair, vm/gate.py direct guard,
and sanitized telemetry/ledger recording.

Strictly offline: uses only loopback ephemeral ports and isolated temp directories.
Never invokes real Colab CLI or allocates any GPU.
"""
import asyncio
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

import llm
from core import auth as auth_mod
from core import inference_queue as iq_mod
from core import ledger as ledger_mod
from core import watchdog as wd_mod


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _load_vm_gate():
    gate_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'vm', 'gate.py')
    spec = importlib.util.spec_from_file_location('vm_gate_test_mod', gate_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestInferenceQueue(unittest.TestCase):
    def test_fifo_concurrency_and_full_rejection(self):
        q = iq_mod.InferenceQueue(max_concurrency=2, max_queue=2, queue_timeout_s=10)
        r1 = iq_mod.InferenceRequest('r1', 'k1', 'ds41', '/v1/chat/completions', True)
        r2 = iq_mod.InferenceRequest('r2', 'k1', 'ds41', '/v1/chat/completions', True)
        r3 = iq_mod.InferenceRequest('r3', 'k1', 'ds41', '/v1/chat/completions', True)
        r4 = iq_mod.InferenceRequest('r4', 'k1', 'ds41', '/v1/chat/completions', True)
        r5 = iq_mod.InferenceRequest('r5', 'k1', 'ds41', '/v1/chat/completions', True)

        self.assertEqual(q.acquire(r1)[0], 'ok')
        self.assertEqual(q.acquire(r2)[0], 'ok')

        order = []
        results = {}
        r3_queued = threading.Event()
        r4_queued = threading.Event()

        def _worker(req, evt):
            res = q.acquire(req, on_wait_tick=lambda pos, w: evt.set(), poll_interval=0.02, tick_interval=0.05)
            results[req.request_id] = res
            if res[0] == 'ok':
                order.append(req.request_id)

        t3 = threading.Thread(target=_worker, args=(r3, r3_queued), daemon=True)
        t3.start()
        self.assertTrue(r3_queued.wait(2.0))

        t4 = threading.Thread(target=_worker, args=(r4, r4_queued), daemon=True)
        t4.start()
        self.assertTrue(r4_queued.wait(2.0))

        # Queue is now full (2 active, 2 queued): 5th must be rejected immediately
        st5, info5 = q.acquire(r5)
        self.assertEqual(st5, 'full')
        self.assertGreaterEqual(int(info5), 5)

        snap_busy = q.snapshot()
        self.assertEqual(snap_busy['active'], 2)
        self.assertEqual(snap_busy['queued'], 2)
        self.assertEqual(snap_busy['total_rejected_full'], 1)

        # Release r1 -> strictly r3 (FIFO head) must enter before r4
        q.release(r1, outcome='ok', queue_ms=0.0, ttft_ms=120.0, tok_per_s=102.5)
        t3.join(2.0)
        self.assertEqual(order, ['r3'])
        self.assertEqual(results['r3'][0], 'ok')

        # Release r2 -> r4 enters next
        q.release(r2, outcome='ok', queue_ms=0.0, ttft_ms=180.0, tok_per_s=98.5)
        t4.join(2.0)
        self.assertEqual(order, ['r3', 'r4'])
        self.assertEqual(results['r4'][0], 'ok')

        q.release(r3, outcome='ok', queue_ms=results['r3'][1], ttft_ms=200.0, tok_per_s=105.0)
        q.release(r4, outcome='ok', queue_ms=results['r4'][1], ttft_ms=220.0, tok_per_s=100.0)
        snap_end = q.snapshot()
        self.assertEqual(snap_end['active'], 0)
        self.assertEqual(snap_end['queued'], 0)
        self.assertEqual(snap_end['total_completed'], 4)
        self.assertIsNotNone(snap_end['avg_ttft_ms'])
        self.assertIsNotNone(snap_end['avg_tok_per_s'])

    def test_queue_disconnect_cancels_immediately(self):
        q = iq_mod.InferenceQueue(max_concurrency=1, max_queue=4, queue_timeout_s=30)
        r1 = iq_mod.InferenceRequest('r1', 'k1', 'ds41', '/v1/chat/completions', True)
        r2 = iq_mod.InferenceRequest('r2', 'k1', 'ds41', '/v1/chat/completions', True)
        self.assertEqual(q.acquire(r1)[0], 'ok')

        cancelled_flag = threading.Event()
        entered_wait = threading.Event()
        res = []

        def _waiter():
            res.append(q.acquire(
                r2,
                on_wait_tick=lambda pos, w: entered_wait.set(),
                check_cancelled_fn=lambda: cancelled_flag.is_set(),
                poll_interval=0.02,
                tick_interval=0.05,
            ))

        t = threading.Thread(target=_waiter, daemon=True)
        t.start()
        self.assertTrue(entered_wait.wait(2.0))
        cancelled_flag.set()
        t.join(2.0)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0][0], 'cancelled')
        self.assertEqual(q.snapshot()['queued'], 0)
        self.assertEqual(q.snapshot()['total_cancelled'], 1)
        q.release(r1, outcome='ok')

    def test_queue_timeout(self):
        q = iq_mod.InferenceQueue(max_concurrency=1, max_queue=2, queue_timeout_s=0.15)
        r1 = iq_mod.InferenceRequest('r1', 'k1', 'ds41', '/v1/chat/completions', False)
        r2 = iq_mod.InferenceRequest('r2', 'k1', 'ds41', '/v1/chat/completions', False)
        self.assertEqual(q.acquire(r1)[0], 'ok')
        st, reason = q.acquire(r2, poll_interval=0.02)
        self.assertEqual(st, 'timeout')
        self.assertEqual(reason, 'queue_timeout')
        self.assertEqual(q.snapshot()['total_queue_timeout'], 1)
        q.release(r1, outcome='ok')

    def test_extract_usage_from_sse_and_json(self):
        sse = (
            b'data: {"choices":[{"delta":{"reasoning_content":"secret thinking"}}]}\n\n'
            b'data: {"choices":[],"usage":{"prompt_tokens":50000,"completion_tokens":321},'
            b'"timings":{"predicted_n":321,"predicted_per_second":104.73}}\n\n'
            b'data: [DONE]\n\n'
        )
        toks, tps = iq_mod.extract_usage_from_payload(sse)
        self.assertEqual(toks, 321)
        self.assertAlmostEqual(tps, 104.7, places=1)

        js = json.dumps({
            'usage': {'completion_tokens': 88},
            'timings': {'predicted_per_second': 99.14},
        }).encode('utf-8')
        toks2, tps2 = iq_mod.extract_usage_from_payload(js)
        self.assertEqual(toks2, 88)
        self.assertAlmostEqual(tps2, 99.1, places=1)

    def test_duplicate_client_request_id_cannot_bypass_concurrency_limit(self):
        """P1 regression: duplicate client X-Request-Id MUST NOT overwrite _active or admit >max_concurrency."""
        q = iq_mod.InferenceQueue(max_concurrency=2, max_queue=4, queue_timeout_s=5.0)
        dup_id = 'dup-client-trace-001'
        r1 = iq_mod.InferenceRequest(dup_id, 'k1', '/v1/chat/completions', 'ds41', True)
        r2 = iq_mod.InferenceRequest(dup_id, 'k1', '/v1/chat/completions', 'ds41', True)
        r3 = iq_mod.InferenceRequest(dup_id, 'k1', '/v1/chat/completions', 'ds41', True)

        self.assertEqual(q.acquire(r1)[0], 'ok')
        self.assertEqual(q.acquire(r2)[0], 'ok')
        self.assertEqual(q.snapshot()['active'], 2)

        # Third concurrent request with identical client ID MUST queue (never be admitted as 3rd active!)
        r3_acquired = threading.Event()
        r3_out = []

        def _wait_r3():
            res = q.acquire(r3, poll_interval=0.02)
            r3_out.append(res)
            r3_acquired.set()

        t3 = threading.Thread(target=_wait_r3, daemon=True)
        t3.start()
        deadline = time.time() + 2.0
        while time.time() < deadline and q.snapshot()['queued'] < 1:
            time.sleep(0.01)
        self.assertEqual(q.snapshot()['active'], 2)
        self.assertEqual(q.snapshot()['queued'], 1)
        self.assertFalse(r3_acquired.is_set())

        # Releasing r1 frees exactly 1 slot -> r3 enters while r2 remains tracked cleanly!
        q.release(r1, outcome='ok')
        self.assertTrue(r3_acquired.wait(2.0))
        self.assertEqual(r3_out[0][0], 'ok')
        self.assertEqual(q.snapshot()['active'], 2)

        q.release(r2, outcome='ok')
        self.assertEqual(q.snapshot()['active'], 1)
        q.release(r3, outcome='ok')
        self.assertEqual(q.snapshot()['active'], 0)

    def test_sse_stream_tracker_first_token_and_completion_semantics(self):
        # 1. Comments and empty role-only delta must NOT count as first token
        tr = iq_mod.SseStreamTracker()
        self.assertFalse(tr.feed(b': keepalive wait=10s\n\n'))
        self.assertFalse(tr.saw_first_token)
        self.assertFalse(tr.feed(b'data: {"choices":[{"delta":{"role":"assistant","content":""}}]}\n\n'))
        self.assertFalse(tr.saw_first_token)
        # First real reasoning_content flips saw_first_token True
        self.assertTrue(tr.feed(b'data: {"choices":[{"delta":{"reasoning_content":"step 1"}}]}\n\n'))
        self.assertTrue(tr.saw_first_token)
        self.assertFalse(tr.completed_cleanly)
        # Either [DONE] or finish_reason completes cleanly
        tr.feed(b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n')
        self.assertTrue(tr.completed_cleanly)

        # 2. Abrupt EOF without [DONE] or finish_reason is NOT clean
        tr2 = iq_mod.SseStreamTracker()
        tr2.feed(b'data: {"choices":[{"delta":{"content":"partial"}}]}\n\n')
        tr2.flush()
        self.assertTrue(tr2.saw_first_token)
        self.assertFalse(tr2.completed_cleanly)

        # 3. Error event strictly overrides [DONE] and finish_reason
        tr3 = iq_mod.SseStreamTracker()
        tr3.feed(b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n')
        tr3.feed(b'data: {"error":{"type":"server_error","message":"boom"}}\n\n')
        tr3.feed(b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n')
        tr3.feed(b'data: [DONE]\n\n')
        tr3.flush()
        self.assertTrue(tr3.saw_error)
        self.assertEqual(tr3.error_reason, 'sse_error:server_error')
        self.assertFalse(tr3.completed_cleanly)

        # 4. Named `event: error` frame also overrides [DONE]
        tr4 = iq_mod.SseStreamTracker()
        tr4.feed(b'event: error\ndata: {"message":"overloaded"}\n\n')
        tr4.feed(b'data: [DONE]\n\n')
        tr4.flush()
        self.assertTrue(tr4.saw_error)
        self.assertFalse(tr4.completed_cleanly)


class TestThreeStateProbeAndRepair(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._patches = [
            mock.patch.object(llm, 'LOG', os.path.join(self._tmp.name, 'llm.log')),
            mock.patch.object(llm, 'SESSION', os.path.join(self._tmp.name, 'session.json')),
            mock.patch.object(llm, 'ECHO', [False]),
            mock.patch.object(llm, 'colab', side_effect=AssertionError('unit test must never invoke real colab CLI')),
            mock.patch.object(llm, 'spawn_detached', side_effect=AssertionError('unit test must never spawn real ssh/tunnel')),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def test_classify_colab_session_probe(self):
        self.assertEqual(wd_mod.classify_colab_session_probe(0, 'Active sessions:\n  [llm] G4 (m-s-abc)\n', 'llm'), 'alive')
        self.assertEqual(wd_mod.classify_colab_session_probe(0, 'No active sessions found on server.\n', 'llm'), 'gone')
        self.assertEqual(wd_mod.classify_colab_session_probe(0, 'Active sessions:\n  [other] A100 (m-s-xyz)\n', 'llm'), 'gone')
        self.assertEqual(wd_mod.classify_colab_session_probe(1, 'connection timed out', 'llm'), 'unknown')
        self.assertEqual(wd_mod.classify_colab_session_probe(-1, 'timeout', 'llm'), 'unknown')
        self.assertEqual(wd_mod.classify_colab_session_probe(0, '', 'llm'), 'unknown')

    def test_repair_preserves_g4_on_unknown_probe(self):
        mgr = llm.Manager()
        mgr.state = 'ready'
        mgr.sess = {'name': 'llm', 't0': time.time()}
        mgr.tunnel_ok = False
        mgr.repairing = True
        mgr._repair_backoffs = (0.02, 0.02)
        mgr._repair_steady_s = 0.02
        mgr._repair_gone_confirm_s = 0.02

        probes = iter(['unknown', 'unknown', 'alive'])
        stop_calls = []
        mgr.request_stop = lambda *a, **kw: stop_calls.append((a, kw))
        mgr._tunnel_up = lambda s: True

        with mock.patch.object(llm, 'probe_session_state', side_effect=lambda *a, **kw: next(probes)), \
             mock.patch.object(llm, 'kill_rec'):
            mgr._repair()

        self.assertEqual(stop_calls, [], 'unknown probe must NEVER destroy G4')
        self.assertTrue(mgr.tunnel_ok)
        self.assertEqual(mgr.tunnel_state, 'ok')
        self.assertEqual(mgr.tunnel_reconnects, 1)

    def test_repair_preserves_g4_on_slow_alive_reconnect(self):
        mgr = llm.Manager()
        mgr.state = 'ready'
        mgr.sess = {'name': 'llm', 't0': time.time()}
        mgr.tunnel_ok = False
        mgr.repairing = True
        mgr._repair_backoffs = (0.02, 0.02, 0.02)
        mgr._repair_steady_s = 0.02

        up_results = iter([False, False, True])
        stop_calls = []
        mgr.request_stop = lambda *a, **kw: stop_calls.append((a, kw))
        mgr._tunnel_up = lambda s: next(up_results)

        with mock.patch.object(llm, 'probe_session_state', return_value='alive'), \
             mock.patch.object(llm, 'kill_rec'):
            mgr._repair()

        self.assertEqual(stop_calls, [], 'slow SSH reconnect while cloud G4 alive must NEVER stop G4')
        self.assertTrue(mgr.tunnel_ok)
        self.assertEqual(mgr.tunnel_state, 'ok')
        self.assertEqual(mgr.tunnel_reconnects, 1)

    def test_repair_requires_two_consecutive_gone_before_stop(self):
        # Case A: single transient 'gone' followed by 'alive' -> must NOT stop
        mgr1 = llm.Manager()
        mgr1.state = 'ready'
        mgr1.sess = {'name': 'llm', 't0': time.time()}
        mgr1.tunnel_ok = False
        mgr1.repairing = True
        mgr1._repair_backoffs = (0.02,)
        mgr1._repair_gone_confirm_s = 0.02
        stops1 = []
        mgr1.request_stop = lambda *a, **kw: stops1.append((a, kw))
        mgr1._tunnel_up = lambda s: True
        probes1 = iter(['gone', 'alive'])
        with mock.patch.object(llm, 'probe_session_state', side_effect=lambda *a, **kw: next(probes1)), \
             mock.patch.object(llm, 'kill_rec'):
            mgr1._repair()
        self.assertEqual(stops1, [])
        self.assertTrue(mgr1.tunnel_ok)

        # Case B: two consecutive 'gone' probes -> stops cleanly
        mgr2 = llm.Manager()
        mgr2.state = 'ready'
        mgr2.sess = {'name': 'llm', 't0': time.time()}
        mgr2.tunnel_ok = False
        mgr2.repairing = True
        mgr2._repair_gone_confirm_s = 0.02
        stops2 = []
        mgr2.request_stop = lambda *a, **kw: stops2.append((a, kw))
        mgr2._tunnel_up = lambda s: False
        with mock.patch.object(llm, 'probe_session_state', return_value='gone'), \
             mock.patch.object(llm, 'kill_rec'):
            mgr2._repair()
        self.assertEqual(len(stops2), 1)
        self.assertEqual(stops2[0][0][0], 'session gone')
        self.assertEqual(mgr2.tunnel_state, 'down')


class _FakeUpstreamState:
    def __init__(self):
        self.lock = threading.Lock()
        self.post_count = 0
        self.mode = 'ok'  # ok | hold | fast_400 | slow_sse | drop_after_recv
        self.release_hold = threading.Event()
        self.entered_count = 0
        self.two_entered = threading.Event()
        self.prefill_started = threading.Event()
        self.aborted = threading.Event()
        self.prefill_delay = 0.45


def _make_fake_upstream(state):
    class FakeUpstreamHandler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == '/healthz':
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def do_POST(self):
            n = int(self.headers.get('Content-Length') or 0)
            _ = self.rfile.read(n)
            with state.lock:
                state.post_count += 1
                mode = state.mode

            if mode == 'drop_after_recv':
                # Simulate abrupt TCP drop AFTER upstream already received the POST body
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.close_connection = True
                return

            if mode == 'fast_400':
                body = json.dumps({'error': {'code': 400, 'message': 'bad prompt schema'}}).encode('utf-8')
                self.send_response(400)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if mode == 'hold':
                with state.lock:
                    state.entered_count += 1
                    if state.entered_count >= 2:
                        state.two_entered.set()
                state.release_hold.wait(5.0)
                body = json.dumps({
                    'id': 'cmpl-hold',
                    'choices': [{'message': {'role': 'assistant', 'content': 'done'}}],
                    'usage': {'completion_tokens': 5},
                }).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if mode == 'slow_sse':
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                self.wfile.flush()
                state.prefill_started.set()
                # Wait in simulated prefill while watching for gateway closing the upstream socket
                deadline = time.time() + state.prefill_delay
                while time.time() < deadline:
                    if iq_mod.is_client_socket_disconnected(self.connection):
                        state.aborted.set()
                        self.close_connection = True
                        return
                    time.sleep(0.03)
                frames = [
                    b'data: {"id":"c1","choices":[{"delta":{"reasoning_content":"step-1"}}]}\n\n',
                    b'data: {"id":"c1","choices":[{"delta":{"tool_calls":[{"id":"call_1","type":"function","function":{"name":"read","arguments":"{}"}}]}}]}\n\n',
                    b'data: {"id":"c1","choices":[{"delta":{"content":"final answer"}}]}\n\n',
                    b'data: {"id":"c1","choices":[],"usage":{"completion_tokens":42},"timings":{"predicted_per_second":105.4}}\n\n',
                    b'data: [DONE]\n\n',
                ]
                try:
                    for fr in frames:
                        self.wfile.write(b'%x\r\n%s\r\n' % (len(fr), fr))
                        self.wfile.flush()
                    self.wfile.write(b'0\r\n\r\n')
                    self.wfile.flush()
                except OSError:
                    state.aborted.set()
                return

            if mode == 'heartbeat_then_token':
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                for fr in (
                    b': upstream-ping\n\n',
                    b'data: {"id":"c2","choices":[{"delta":{"role":"assistant","content":""}}]}\n\n',
                ):
                    self.wfile.write(b'%x\r\n%s\r\n' % (len(fr), fr))
                    self.wfile.flush()
                time.sleep(0.28)
                for fr in (
                    b'data: {"id":"c2","choices":[{"delta":{"content":"real-first-token"}}]}\n\n',
                    b'data: {"id":"c2","choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"completion_tokens":20}}\n\n',
                    b'data: [DONE]\n\n',
                ):
                    self.wfile.write(b'%x\r\n%s\r\n' % (len(fr), fr))
                    self.wfile.flush()
                self.wfile.write(b'0\r\n\r\n')
                self.wfile.flush()
                return

            if mode == 'truncated_sse':
                # Clean HTTP EOF without [DONE] or finish_reason (e.g. upstream dropped mid-stream)
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                fr = b'data: {"id":"c3","choices":[{"delta":{"content":"halfway..."}}]}\n\n'
                self.wfile.write(b'%x\r\n%s\r\n' % (len(fr), fr))
                self.wfile.write(b'0\r\n\r\n')
                self.wfile.flush()
                return

            if mode == 'truncated_sse_midline':
                # Clean HTTP EOF mid-SSE line without trailing \n\n
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                fr = b'data: {"id":"c3m","choices":[{"delta":{"content":"cut-midline'
                self.wfile.write(b'%x\r\n%s\r\n' % (len(fr), fr))
                self.wfile.write(b'0\r\n\r\n')
                self.wfile.flush()
                return

            if mode == 'error_then_done':
                # SSE stream carrying an error payload followed by [DONE] must STILL be classified as upstream_error
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                for fr in (
                    b'data: {"id":"c4","choices":[{"delta":{"content":"started"}}]}\n\n',
                    b'data: {"error":{"type":"server_error","message":"upstream boom"}}\n\n',
                    b'data: [DONE]\n\n',
                ):
                    self.wfile.write(b'%x\r\n%s\r\n' % (len(fr), fr))
                    self.wfile.flush()
                self.wfile.write(b'0\r\n\r\n')
                self.wfile.flush()
                return

            # Default ok JSON
            body = json.dumps({
                'id': 'cmpl-ok',
                'choices': [{'message': {'role': 'assistant', 'content': 'hello'}}],
                'usage': {'completion_tokens': 12},
                'timings': {'predicted_per_second': 108.2},
            }).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(('127.0.0.1', 0), FakeUpstreamHandler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
    t.start()
    return srv


class TestLocalGatewayEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = self.tmp.name
        self.log_path = os.path.join(self.state_dir, 'llm.log')
        self.master_key = 'sk-test-master-gateway-key-9999'
        with open(os.path.join(self.state_dir, 'api_key'), 'w', encoding='utf-8') as f:
            f.write(self.master_key + '\n')
        self.auth_mgr = auth_mod.AuthManager(self.state_dir)
        self.auth_mgr.ensure_initialized()
        self.ledger = ledger_mod.BillingLedger(self.state_dir)

        self.up_state = _FakeUpstreamState()
        self.upstream = _make_fake_upstream(self.up_state)
        self.up_port = self.upstream.server_address[1]

        self.mgr = llm.Manager()
        self.mgr.state = 'ready'
        self.mgr.tunnel_ok = True
        self.mgr.tunnel_state = 'ok'
        self.mgr.port = self.up_port
        self.mgr.sess = {'name': 'llm', 't0': time.time(), 'stages': {'allocated': 0}}
        self.mgr.queue = iq_mod.InferenceQueue(max_concurrency=2, max_queue=2, queue_timeout_s=5)

        self.srv = llm.Server(('127.0.0.1', 0), llm.Handler)
        self.srv.mgr = self.mgr
        self.gw_port = self.srv.server_address[1]
        self.srv_thread = threading.Thread(target=self.srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        self.srv_thread.start()

        self.patches = [
            mock.patch.object(llm, 'STATE', self.state_dir),
            mock.patch.object(llm, 'KEY_FILE', os.path.join(self.state_dir, 'api_key')),
            mock.patch.object(llm, 'LOG', self.log_path),
            mock.patch.object(llm, 'ECHO', [False]),
            mock.patch.object(llm, 'get_auth', return_value=self.auth_mgr),
            mock.patch.object(llm, 'get_ledger', return_value=self.ledger),
            mock.patch.object(llm, 'api_key', return_value=self.master_key),
            mock.patch.object(llm, 'SSE_KEEPALIVE_DELAY_S', 0.15),
            mock.patch.object(llm, 'SSE_KEEPALIVE_INTERVAL_S', 0.15),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def _wait_ledger(self, min_count=1, timeout=2.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            reqs = self.ledger.recent_requests(limit=20)
            if len(reqs) >= min_count:
                return reqs
            time.sleep(0.02)
        return self.ledger.recent_requests(limit=20)

    def _post(self, payload, headers=None, timeout=10):
        conn = http.client.HTTPConnection('127.0.0.1', self.gw_port, timeout=timeout)
        hdrs = {
            'Authorization': 'Bearer ' + self.master_key,
            'Content-Type': 'application/json',
        }
        if headers:
            hdrs.update(headers)
        conn.request('POST', '/v1/chat/completions', body=json.dumps(payload).encode('utf-8'), headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        code = resp.status
        rhdrs = dict(resp.getheaders())
        conn.close()
        return code, rhdrs, body

    def test_backlog_queue_full_returns_true_429_and_retry_after(self):
        self.mgr.queue.configure(max_concurrency=2, max_queue=1, queue_timeout_s=10)
        self.up_state.mode = 'hold'
        results = []

        def _req(idx):
            code, hdrs, body = self._post({'model': 'ds41', 'messages': [{'role': 'user', 'content': 'hi'}]})
            results.append((idx, code, hdrs, body))

        t1 = threading.Thread(target=_req, args=(1,), daemon=True)
        t2 = threading.Thread(target=_req, args=(2,), daemon=True)
        t1.start(); t2.start()
        self.assertTrue(self.up_state.two_entered.wait(3.0))

        # 3rd request occupies the single queue slot
        t3 = threading.Thread(target=_req, args=(3,), daemon=True)
        t3.start()
        deadline = time.time() + 2.0
        while time.time() < deadline and self.mgr.queue.snapshot()['queued'] < 1:
            time.sleep(0.02)
        self.assertEqual(self.mgr.queue.snapshot()['queued'], 1)

        # 4th request must immediately get true HTTP 429 + Retry-After + X-Request-Id
        code4, hdrs4, body4 = self._post({'model': 'ds41', 'messages': [{'role': 'user', 'content': 'overflow'}]})
        self.assertEqual(code4, 429)
        low_hdrs = {k.lower(): v for k, v in hdrs4.items()}
        self.assertIn('retry-after', low_hdrs)
        self.assertIn('x-request-id', low_hdrs)
        self.assertIn(b'queue full', body4.lower())

        # Release held requests so slots drain cleanly
        self.up_state.release_hold.set()
        t1.join(3.0); t2.join(3.0); t3.join(3.0)
        self.assertEqual(sorted(r[1] for r in results), [200, 200, 200])

        # Verify ledger recorded 429 as queue_full (never 200!)
        reqs = self._wait_ledger(min_count=4)
        r429 = [r for r in reqs if r.get('status') == 429]
        self.assertEqual(len(r429), 1)
        self.assertEqual(r429[0]['outcome'], 'queue_full')

    def test_fast_upstream_400_preserves_http_status_for_stream(self):
        self.up_state.mode = 'fast_400'
        code, hdrs, body = self._post({'model': 'ds41', 'stream': True, 'messages': [{'role': 'user', 'content': 'bad'}]})
        self.assertEqual(code, 400, 'Fast upstream 400 must preserve native HTTP 400, not wrap as 200 SSE')
        self.assertIn(b'bad prompt schema', body)
        reqs = self._wait_ledger(min_count=1)
        self.assertEqual(reqs[0]['status'], 400)
        self.assertEqual(reqs[0]['outcome'], 'upstream_error')

    def test_delayed_sse_keepalive_preserves_reasoning_tools_and_done(self):
        self.up_state.mode = 'slow_sse'
        self.up_state.prefill_delay = 0.45
        code, hdrs, body = self._post(
            {'model': 'ds41', 'stream': True, 'messages': [{'role': 'user', 'content': 'long 80k prompt'}]},
            headers={'X-Request-Id': 'req-keepalive-test'},
        )
        self.assertEqual(code, 200)
        low_hdrs = {k.lower(): v for k, v in hdrs.items()}
        self.assertIn('text/event-stream', low_hdrs.get('content-type', ''))
        self.assertEqual(low_hdrs.get('x-request-id'), 'req-keepalive-test')

        text = body.decode('utf-8')
        # Must emit SSE comment heartbeat during slow prefill
        self.assertIn(': prefill', text)
        # Must preserve reasoning_content, tool_calls, content, usage, and [DONE] intact
        data_lines = [line[6:] for line in text.splitlines() if line.startswith('data: ')]
        self.assertEqual(data_lines[-1], '[DONE]')
        parsed = [json.loads(d) for d in data_lines[:-1]]
        self.assertEqual(parsed[0]['choices'][0]['delta']['reasoning_content'], 'step-1')
        self.assertEqual(parsed[1]['choices'][0]['delta']['tool_calls'][0]['function']['name'], 'read')
        self.assertEqual(parsed[2]['choices'][0]['delta']['content'], 'final answer')
        self.assertEqual(parsed[3]['usage']['completion_tokens'], 42)

        reqs = self._wait_ledger(min_count=1)
        self.assertEqual(reqs[0]['status'], 200)
        self.assertEqual(reqs[0]['outcome'], 'ok')
        self.assertEqual(reqs[0]['request_id'], 'req-keepalive-test')
        self.assertEqual(reqs[0]['tokens'], 42)
        self.assertAlmostEqual(reqs[0]['tok_per_s'], 105.4, places=1)
        self.assertGreaterEqual(reqs[0]['ttft_ms'], 300.0)

    def test_ttft_ignores_sse_heartbeat_and_eof_without_done_marks_truncated(self):
        # 1. Heartbeat + empty role delta followed by 280ms pause -> TTFT must reflect real first token (>=220ms)
        #    and normal stream must NOT inject any synthetic SSE error frame!
        self.up_state.mode = 'heartbeat_then_token'
        code1, _, body1 = self._post(
            {'model': 'ds41', 'stream': True, 'messages': [{'role': 'user', 'content': 'ping'}]},
            headers={'X-Request-Id': 'req-ttft-real'},
        )
        self.assertEqual(code1, 200)
        self.assertNotIn(b'eof_without_done', body1)
        reqs1 = self._wait_ledger(min_count=1)
        r_ttft = next(r for r in reqs1 if r.get('request_id') == 'req-ttft-real')
        self.assertEqual(r_ttft['outcome'], 'ok')
        self.assertGreaterEqual(r_ttft['ttft_ms'], 220.0)

        # 2. Clean HTTP EOF without [DONE] or finish_reason -> emits standard sanitized SSE error frame
        #    before chunked terminator (never silently pretends stream completed!), marks stream_truncated, excludes tok_per_s
        self.up_state.mode = 'truncated_sse'
        code2, _, body2 = self._post(
            {'model': 'ds41', 'stream': True, 'messages': [{'role': 'user', 'content': 'cut'}]},
            headers={'X-Request-Id': 'req-trunc-eof'},
        )
        self.assertEqual(code2, 200)
        text2 = body2.decode('utf-8')
        self.assertNotIn('[DONE]', text2)
        self.assertNotIn(self.master_key, text2)
        data_lines2 = [ln[6:] for ln in text2.splitlines() if ln.startswith('data: ')]
        self.assertGreaterEqual(len(data_lines2), 2)
        err_frame2 = json.loads(data_lines2[-1])
        self.assertEqual(err_frame2['error']['type'], 'upstream_error')
        self.assertEqual(err_frame2['error']['code'], 502)
        self.assertIn('eof_without_done', err_frame2['error']['message'])
        self.assertIn('req-trunc-eof', err_frame2['error']['message'])
        reqs2 = self._wait_ledger(min_count=2)
        r_trunc = next(r for r in reqs2 if r.get('request_id') == 'req-trunc-eof')
        self.assertEqual(r_trunc['outcome'], 'stream_truncated')
        self.assertEqual(r_trunc['cancel_reason'], 'eof_without_done')
        self.assertIsNone(r_trunc['tok_per_s'])

        # 2b. Mid-line truncated SSE -> newline separator ensures injected SSE error frame is still valid JSON on its own line!
        self.up_state.mode = 'truncated_sse_midline'
        code2b, _, body2b = self._post(
            {'model': 'ds41', 'stream': True, 'messages': [{'role': 'user', 'content': 'cut-mid'}]},
            headers={'X-Request-Id': 'req-trunc-mid'},
        )
        self.assertEqual(code2b, 200)
        data_lines2b = [ln[6:] for ln in body2b.decode('utf-8').splitlines() if ln.startswith('data: ')]
        err_frame2b = json.loads(data_lines2b[-1])
        self.assertEqual(err_frame2b['error']['type'], 'upstream_error')
        self.assertIn('req-trunc-mid', err_frame2b['error']['message'])

        # 3. SSE error event followed by [DONE] -> MUST record upstream_error & exclude tok_per_s
        self.up_state.mode = 'error_then_done'
        code3, _, _ = self._post(
            {'model': 'ds41', 'stream': True, 'messages': [{'role': 'user', 'content': 'boom'}]},
            headers={'X-Request-Id': 'req-sse-err-done'},
        )
        self.assertEqual(code3, 200)
        reqs3 = self._wait_ledger(min_count=4)
        r_err = next(r for r in reqs3 if r.get('request_id') == 'req-sse-err-done')
        self.assertEqual(r_err['outcome'], 'upstream_error')
        self.assertEqual(r_err['cancel_reason'], 'sse_error:server_error')
        self.assertIsNone(r_err['tok_per_s'])

    def test_client_disconnect_mid_prefill_cancels_upstream_and_frees_slot(self):
        self.mgr.queue.configure(max_concurrency=1, max_queue=2, queue_timeout_s=5)
        self.up_state.mode = 'slow_sse'
        self.up_state.prefill_delay = 5.0

        # Open raw TCP socket, send streaming POST, wait until upstream enters prefill, then abruptly close!
        s = socket.create_connection(('127.0.0.1', self.gw_port), timeout=5)
        payload = json.dumps({'model': 'ds41', 'stream': True, 'messages': [{'role': 'user', 'content': 'abort me'}]}).encode('utf-8')
        raw_req = (
            'POST /v1/chat/completions HTTP/1.1\r\n'
            'Host: 127.0.0.1:%d\r\n'
            'Authorization: Bearer %s\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: %d\r\n\r\n'
        ) % (self.gw_port, self.master_key, len(payload))
        s.sendall(raw_req.encode('utf-8') + payload)

        self.assertTrue(self.up_state.prefill_started.wait(3.0), 'upstream should enter prefill')
        s.close()

        # Upstream must observe disconnect promptly and slot must be freed
        self.assertTrue(self.up_state.aborted.wait(3.0), 'gateway must close upstream promptly on client cancel')
        deadline = time.time() + 3.0
        while time.time() < deadline and self.mgr.queue.snapshot()['active'] != 0:
            time.sleep(0.03)
        self.assertEqual(self.mgr.queue.snapshot()['active'], 0)

        # Follow-up request must succeed immediately on the freed slot
        self.up_state.mode = 'ok'
        code, _, _ = self._post({'model': 'ds41', 'messages': [{'role': 'user', 'content': 'after cancel'}]})
        self.assertEqual(code, 200)

        reqs = self._wait_ledger(min_count=2)
        cancelled = [r for r in reqs if r.get('status') == 499]
        self.assertEqual(len(cancelled), 1)
        self.assertEqual(cancelled[0]['outcome'], 'client_cancelled')

    def test_no_duplicate_post_after_request_sent(self):
        # Case A: TCP connect() refused (0 bytes ever sent) -> allowed to retry once after tunnel restore
        dead_port = _free_port()
        self.mgr.port = dead_port
        self.up_state.mode = 'ok'
        self.up_state.post_count = 0

        def _restore_tunnel(force_probe=False):
            self.mgr.port = self.up_port
            return True

        self.mgr.tunnel_failed = _restore_tunnel
        code_a, _, _ = self._post({'model': 'ds41', 'messages': [{'role': 'user', 'content': 'retry connect'}]})
        self.assertEqual(code_a, 200)
        self.assertEqual(self.up_state.post_count, 1)

        # Case B: Upstream receives POST then drops connection before headers -> MUST NOT resubmit POST!
        self.up_state.mode = 'drop_after_recv'
        self.up_state.post_count = 0
        probe_called = threading.Event()
        self.mgr.tunnel_failed = lambda force_probe=False: (probe_called.set(), False)[1]
        code_b, hdrs_b, body_b = self._post(
            {'model': 'ds41', 'messages': [{'role': 'user', 'content': 'do not duplicate'}]},
            headers={'X-Request-Id': 'req-no-dup-1'},
        )
        self.assertEqual(code_b, 502)
        self.assertEqual(self.up_state.post_count, 1, 'Already-sent POST must NEVER be auto-resubmitted')
        self.assertIn(b'not retried', body_b.lower())
        low_b = {k.lower(): v for k, v in hdrs_b.items()}
        self.assertEqual(low_b.get('x-request-id'), 'req-no-dup-1')
        self.assertTrue(probe_called.wait(2.0), 'Background tunnel health check should be triggered on drop')

        reqs = self._wait_ledger(min_count=2)
        self.assertEqual(reqs[0]['status'], 502)
        self.assertEqual(reqs[0]['outcome'], 'tunnel_error')

    def test_logs_and_ledger_never_leak_api_key_or_prompt(self):
        canary = 'SUPER_SECRET_USER_PROMPT_CANARY_9981'
        self.up_state.mode = 'ok'
        code, _, _ = self._post({'model': 'ds41', 'messages': [{'role': 'user', 'content': canary}]})
        self.assertEqual(code, 200)
        self._wait_ledger(min_count=1)

        for fname in (self.log_path, os.path.join(self.state_dir, 'requests.jsonl')):
            self.assertTrue(os.path.isfile(fname), 'expected log/ledger file: ' + fname)
            with open(fname, 'r', encoding='utf-8') as f:
                txt = f.read()
            self.assertNotIn(canary, txt, 'Prompt content leaked into ' + fname)
            self.assertNotIn(self.master_key, txt, 'API key leaked into ' + fname)


class TestVmGateAsync(unittest.TestCase):
    def test_gate_direct_concurrency_cancel_and_metrics(self):
        gate = _load_vm_gate()

        async def _scenario():
            tmp = tempfile.TemporaryDirectory()
            try:
                master = 'sk-master-gate-test-key'
                client = 'sk-client-gate-test-key'
                key_file = os.path.join(tmp.name, 'key')
                ck_file = os.path.join(tmp.name, 'client_keys.json')
                act_file = os.path.join(tmp.name, 'activity.json')
                with open(key_file, 'w', encoding='utf-8') as f:
                    f.write(master)
                with open(ck_file, 'w', encoding='utf-8') as f:
                    json.dump({'sha256_hashes': [gate.hashlib.sha256(client.encode()).hexdigest()]}, f)

                hold_evt = asyncio.Event()
                entered_two = asyncio.Event()
                aborted_evt = asyncio.Event()
                in_flight = [0]
                mode = ['hold']

                async def mock_llama(reader, writer):
                    try:
                        hdr = await reader.readuntil(b'\r\n\r\n')
                    except Exception:
                        writer.close()
                        return
                    first = hdr.split(b'\r\n', 1)[0].decode('latin-1', 'replace')
                    path = first.split(' ')[1] if len(first.split(' ')) >= 2 else '/'
                    clen = 0
                    for line in hdr.split(b'\r\n')[1:]:
                        if line.lower().startswith(b'content-length:'):
                            clen = int(line.split(b':', 1)[1].strip())
                    if clen:
                        await reader.readexactly(clen)

                    if path == '/slots':
                        body = json.dumps([{'id': 0, 'is_processing': True}, {'id': 1, 'is_processing': False}]).encode()
                        writer.write(
                            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: '
                            + str(len(body)).encode() + b'\r\nConnection: close\r\n\r\n' + body
                        )
                        await writer.drain()
                        writer.close()
                        return

                    if mode[0] == 'hold':
                        in_flight[0] += 1
                        if in_flight[0] >= 2:
                            entered_two.set()
                        await hold_evt.wait()
                        body = b'{"ok":true}'
                        writer.write(
                            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: '
                            + str(len(body)).encode() + b'\r\nConnection: close\r\n\r\n' + body
                        )
                        await writer.drain()
                        writer.close()
                        return

                    if mode[0] == 'wait_abort':
                        # Wait until gate closes our upstream TCP connection upon client disconnect
                        try:
                            data = await asyncio.wait_for(reader.read(16), timeout=3.0)
                            if data == b'':
                                aborted_evt.set()
                        except Exception:
                            aborted_evt.set()
                        writer.close()
                        return

                llama_srv = await asyncio.start_server(mock_llama, '127.0.0.1', 0)
                llama_port = llama_srv.sockets[0].getsockname()[1]

                gate.MASTER_KEY_FILE = key_file
                gate.CLIENT_KEYS_FILE = ck_file
                gate.ACTIVITY_FILE = act_file
                gate.TARGET = llama_port
                gate.MAX_CONCURRENCY = 2
                gate.MAX_QUEUE = 1
                gate.QUEUE_TIMEOUT_S = 5.0
                gate.STATE = gate.GateState()

                gate_srv = await asyncio.start_server(gate.handle, '127.0.0.1', 0)
                gate_port = gate_srv.sockets[0].getsockname()[1]

                async def send_req(method, path, token, body=b''):
                    r, w = await asyncio.open_connection('127.0.0.1', gate_port)
                    req = (
                        '%s %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\n'
                        'Content-Length: %d\r\nConnection: close\r\n\r\n'
                    ) % (method, path, gate_port, token, len(body))
                    w.write(req.encode('utf-8') + body)
                    await w.drain()
                    raw = await asyncio.wait_for(r.read(), timeout=5.0)
                    w.close()
                    await w.wait_closed()
                    status_line = raw.split(b'\r\n', 1)[0].decode('latin-1', 'replace')
                    code = int(status_line.split(' ')[1])
                    return code, raw

                try:
                    # 1. /_gate/metrics rejects client key (403) and accepts master key (200)
                    c_forb, _ = await send_req('GET', '/_gate/metrics', client)
                    self.assertEqual(c_forb, 403)
                    c_ok, raw_m = await send_req('GET', '/_gate/metrics', master)
                    self.assertEqual(c_ok, 200)
                    m_json = json.loads(raw_m.split(b'\r\n\r\n', 1)[1].decode('utf-8'))
                    self.assertIn('gate', m_json)
                    self.assertEqual(m_json['slots']['total'], 2)
                    self.assertEqual(m_json['slots']['busy'], 1)

                    # 2. Direct concurrency guard: 2 active + 1 queued + 4th rejected with 429
                    body = b'{"model":"ds41","messages":[{"role":"user","content":"hi"}]}'
                    t1 = asyncio.create_task(send_req('POST', '/v1/chat/completions', client, body))
                    t2 = asyncio.create_task(send_req('POST', '/v1/chat/completions', client, body))
                    await asyncio.wait_for(entered_two.wait(), timeout=3.0)

                    t3 = asyncio.create_task(send_req('POST', '/v1/chat/completions', client, body))
                    for _ in range(50):
                        if gate.STATE.queued >= 1:
                            break
                        await asyncio.sleep(0.02)
                    self.assertEqual(gate.STATE.queued, 1)

                    c4, raw4 = await send_req('POST', '/v1/chat/completions', client, body)
                    self.assertEqual(c4, 429)
                    self.assertIn(b'Retry-After:', raw4)

                    hold_evt.set()
                    r1, r2, r3 = await asyncio.gather(t1, t2, t3)
                    self.assertEqual([r1[0], r2[0], r3[0]], [200, 200, 200])

                    # 3. Client disconnect immediately propagates close to mock llama-server
                    mode[0] = 'wait_abort'
                    cr, cw = await asyncio.open_connection('127.0.0.1', gate_port)
                    req = (
                        'POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\n'
                        'Content-Length: %d\r\n\r\n'
                    ) % (gate_port, client, len(body))
                    cw.write(req.encode('utf-8') + body)
                    await cw.drain()
                    await asyncio.sleep(0.1)
                    cw.close()
                    await cw.wait_closed()
                    await asyncio.wait_for(aborted_evt.wait(), timeout=2.0)
                    self.assertTrue(aborted_evt.is_set())
                finally:
                    gate_srv.close()
                    await gate_srv.wait_closed()
                    llama_srv.close()
                    await llama_srv.wait_closed()
            finally:
                tmp.cleanup()

        asyncio.run(_scenario())


if __name__ == '__main__':
    unittest.main()
