"""Automated anti-reverse-optimization guardrails and SSE repetition-loop circuit-breaker tests.

Guards model quality, 2-bit IQ2_XXS/DSpark sampling integrity, cross-slot prompt cache (CACHE_RAM),
cold-start hashing latency (pfetch >16 GiB cap), client parameter non-tampering, and passive loop guard.
All tests run strictly offline in isolated temp directories.
"""
import http.client
import http.server
import json
import os
import re
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(ROOT, 'vm')
for _p in (ROOT, VM_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import llm
from core import auth as auth_mod
from core import inference_queue as iq_mod
from core import ledger as ledger_mod
from vm import models as vm_models
from vm import pfetch as vm_pfetch


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class TestPerfAndCapabilityGuards(unittest.TestCase):
    """Static & contract guards preventing silent performance, cold-start, or model-quality regressions."""

    def test_vm_scripts_preserve_prompt_cache_dspark_and_default_2bit_sampling(self):
        with open(os.path.join(VM_DIR, 'boot.sh'), 'r', encoding='utf-8') as f:
            boot_sh = f.read()
        with open(os.path.join(VM_DIR, 'serve.sh'), 'r', encoding='utf-8') as f:
            serve_sh = f.read()

        # 1. Cross-slot RAM prompt cache MUST stay >= 512 MiB (never zeroed to 0)
        m_boot = re.search(r'CACHE_RAM=\$\{CACHE_RAM:-(\d+)\}', boot_sh)
        self.assertIsNotNone(m_boot, 'boot.sh must define CACHE_RAM default')
        self.assertGreaterEqual(int(m_boot.group(1)), 512, 'CACHE_RAM default must stay >= 512 MiB to preserve prompt cache')
        m_serve = re.search(r'--cache-ram\s+"\$\{CACHE_RAM:-(\d+)\}"', serve_sh)
        self.assertIsNotNone(m_serve, 'serve.sh must define --cache-ram fallback')
        self.assertGreaterEqual(int(m_serve.group(1)), 512)

        # 2. Anti-OOM checkpoint cap & glibc arena guards remain active
        self.assertIn('CTX_CHECKPOINTS=${CTX_CHECKPOINTS:-2}', boot_sh)
        self.assertIn('MALLOC_ARENA_MAX=', serve_sh)

        # 3. Core acceleration & capacity flags remain intact
        for flag in ('-ngl 99', '-fa on', '-np 2', '--jinja', '--reasoning on', '--spec-type draft-dspark', '--slots'):
            self.assertIn(flag, serve_sh, 'serve.sh missing core flag: ' + flag)
        self.assertIn('LLAMA_MOE_DEVCACHE=1', serve_sh)
        self.assertIn('LLAMA_DSV41_CED=1', boot_sh)

        # 4. Do NOT inject global overrides that break 2-bit IQ2_XXS logit filtering or DSpark acceptance
        for forbidden in ('--temp ', '--top-k 0', '--min-p 0', '--repeat-penalty', '--dry-multiplier'):
            self.assertNotIn(forbidden, serve_sh, 'serve.sh must not hardcode sampling override: ' + forbidden)

        # 5. boot.sh must not double-hash dspark.gguf via sha256sum (pfetch already verifies <=16 GiB files)
        self.assertNotIn('sha256sum "$M/dspark.gguf"', boot_sh)

    def test_pfetch_default_sha256_avoids_engram_cold_start_stall_while_verifying_small_files(self):
        spec = vm_models.get_model_spec('1214', uncensor=True, engram_mode='full')
        # 8 GB draft model -> verified automatically
        draft_job = {
            'src_off': 0, 'dest_off': 0,
            'size': spec['draft_size'], 'dest_size': spec['draft_size'],
            'sha256': spec['draft_sha256'],
        }
        self.assertTrue(vm_pfetch.should_verify_job_sha256(draft_job))

        # 110.6 GB Engram -> skipped by default (prevents 75-220s single-thread boot stall), opt-in via verify_all=True
        engram_job = {
            'src_off': 0, 'dest_off': 0,
            'size': spec['engram_size'], 'dest_size': spec['engram_size'],
            'sha256': spec['engram_sha256'],
        }
        self.assertFalse(vm_pfetch.should_verify_job_sha256(engram_job))
        self.assertTrue(vm_pfetch.should_verify_job_sha256(engram_job, verify_all=True))

    def test_gateway_never_silently_tampers_with_explicit_client_request_params(self):
        orig_body = json.dumps({
            'model': 'ds41-max',
            'messages': [{'role': 'user', 'content': 'hi'}],
            'max_tokens': 32768,
            'temperature': 0.3,
            'top_p': 0.9,
            'reasoning_effort': 'low',
        }).encode('utf-8')
        rewritten = llm.with_effort(orig_body)
        parsed = json.loads(rewritten.decode('utf-8'))
        self.assertEqual(parsed['max_tokens'], 32768)
        self.assertEqual(parsed['temperature'], 0.3)
        self.assertEqual(parsed['top_p'], 0.9)
        self.assertEqual(parsed['reasoning_effort'], 'low', 'explicit client reasoning_effort must never be overwritten')

    def test_production_ui_and_copy_contain_no_prototype_labels(self):
        # Strictly zero-false-positive prototype/placeholder markers forbidden by DESIGN.md in shipped copy
        bad_patterns = (
            re.compile(r'方案\s*[A-Ca-c1-3]'),
            re.compile(r'样式\s*[1-3]'),
            re.compile(r'\bOption\s*[1-3]\b', re.IGNORECASE),
            re.compile(r'Lorem\s+ipsum', re.IGNORECASE),
            re.compile(r'左侧色条|轻卡'),
        )
        targets = (
            os.path.join(ROOT, 'ui', 'index.html'),
            os.path.join(ROOT, 'ui', 'app.js'),
            os.path.join(ROOT, 'core', 'pushplus.py'),
            os.path.join(ROOT, 'desktop', 'notifier.py'),
        )
        hits = []
        for path in targets:
            if not os.path.isfile(path):
                continue
            rel = os.path.relpath(path, ROOT).replace('\\', '/')
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                for lineno, line in enumerate(f, 1):
                    # Skip pure code comments/docstrings explaining internal card styles
                    stripped = line.strip()
                    if stripped.startswith(('#', '//', '/*', '*', '"""', "'''")):
                        continue
                    for rx in bad_patterns:
                        m = rx.search(line)
                        if m:
                            hits.append('%s:%d -> %r' % (rel, lineno, m.group(0)))
        self.assertEqual(hits, [], 'Prototype/placeholder labels leaked into production copy:\n' + '\n'.join(hits))


class TestRepetitionLoopDetectorUnit(unittest.TestCase):
    def test_detects_long_period_2137_char_reasoning_loop_like_shuzijimu(self):
        # Structural replica of shuzijimu step 355: ~17KB varied reasoning + 2145-char repeating verb cycle
        prefix = ''.join('Note %04d: inspect transcript file ep_%03d and verify markup stripping rules.\n' % (i, i) for i in range(220))
        verbs = ['"verb_%03d"' % i for i in range(195)]
        cycle = ', '.join(verbs) + ', '  # ~2,145 chars per cycle
        self.assertGreaterEqual(len(cycle), 2000)
        self.assertLessEqual(len(cycle), 4096)

        det = iq_mod.RepetitionLoopDetector()
        # Feed varied prefix in realistic 80-char SSE chunks -> must NOT trigger
        for i in range(0, len(prefix), 80):
            self.assertFalse(det.feed('reasoning', prefix[i:i + 80]))

        # Feed up to 5 repetitions -> still below min_repeats=6 (ultra-conservative!)
        for _ in range(5):
            for i in range(0, len(cycle), 80):
                self.assertFalse(det.feed('reasoning', cycle[i:i + 80]))

        # 6th/7th repetition MUST trip the detector early (well before 80 repeats / 72K tokens!)
        tripped = False
        for _ in range(2):
            for i in range(0, len(cycle), 80):
                if det.feed('reasoning', cycle[i:i + 80]):
                    tripped = True
                    break
            if tripped:
                break
        self.assertTrue(tripped, 'must detect 2145-char periodic reasoning loop by repeat 6-7')
        self.assertEqual(det.info['channel'], 'reasoning')
        self.assertEqual(det.info['period_chars'], len(cycle))
        self.assertGreaterEqual(det.info['repeats'], 6)

    def test_detects_short_phrase_doom_loop(self):
        det = iq_mod.RepetitionLoopDetector()
        prefix = ''.join('Phase %04d: analyze subsystem_%03d dependency graph and interfaces.\n' % (i, i) for i in range(150))
        self.assertFalse(det.feed('content', prefix))
        phrase = 'Let me check the configuration file again.\n'  # 43 chars -> needs >= 35 reps to hit 1500 span
        tripped = False
        for _ in range(60):
            if det.feed('content', phrase):
                tripped = True
                break
        self.assertTrue(tripped)
        self.assertEqual(det.info['channel'], 'content')
        self.assertGreaterEqual(det.info['span_chars'], 1500)

    def test_zero_false_positives_on_valid_code_json_tables_svg_and_long_reasoning(self):
        # 1. 45K chars of varied technical reasoning
        det1 = iq_mod.RepetitionLoopDetector()
        for i in range(600):
            self.assertFalse(det1.feed('reasoning', 'Step %04d: verify module_%04d handles edge case #%d cleanly.\n' % (i, i * 7 % 997, i)))

        # 2. Large Markdown table + repeated divider lines + zero arrays (low-diversity padding must NOT trigger)
        det2 = iq_mod.RepetitionLoopDetector()
        self.assertFalse(det2.feed('content', ''.join('Row %04d: summary metric = %d ms\n' % (i, i * 3) for i in range(320))))
        self.assertFalse(det2.feed('content', ('| ' + '--- | ' * 8 + '\n') * 200))
        self.assertFalse(det2.feed('content', ('0, 0, 0, 0, 0, 0, 0, 0, 0, 0,\n') * 200))
        self.assertFalse(det2.feed('content', ('    ' * 12 + '\n') * 200))

        # 3. Large legitimate Python boilerplate with numbered functions / JSON records
        det3 = iq_mod.RepetitionLoopDetector()
        for i in range(250):
            chunk = (
                'def handle_item_%03d(payload):\n'
                '    if not isinstance(payload, dict):\n'
                '        return {"ok": False, "id": %d}\n'
                '    return {"ok": True, "id": %d, "value": payload.get("v_%03d")}\n\n'
            ) % (i, i, i, i)
            self.assertFalse(det3.feed('content', chunk))

        # 4. Short output under min_total_chars (8192) NEVER triggers even if repetitive
        det4 = iq_mod.RepetitionLoopDetector()
        unit = 'Repeated example row in a short unit test fixture.\n'
        for _ in range(100):  # 5,100 chars < 8,192
            self.assertFalse(det4.feed('content', unit))

        # 5. Tool call arguments are NOT fed into loop detector (no false-positive abort on huge tool args)
        tr = iq_mod.SseStreamTracker(loop_guard=True)
        big_arg = 'Repeated data payload item inside a write_file tool call!\n'
        for _ in range(250):
            ev = 'data: ' + json.dumps({'choices': [{'delta': {'tool_calls': [{'index': 0, 'function': {'arguments': big_arg}}]}}]}) + '\n\n'
            tr.feed(ev.encode('utf-8'))
        self.assertFalse(tr.saw_loop)


class _LoopUpstreamServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass


class TestGatewayLoopCircuitBreakerE2E(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = self._td.name
        self._orig = (
            llm.STATE, llm.KEY_FILE, llm.SESSION, llm.LOG, llm.SETTINGS_FILE, llm.AUTH, llm.LEDGER,
            llm.LOOP_GUARD, list(llm.ECHO),
        )
        llm.STATE = self.td
        llm.SESSION = os.path.join(self.td, 'session.json')
        llm.LOG = os.path.join(self.td, 'llm.log')
        llm.SETTINGS_FILE = os.path.join(self.td, 'settings.json')
        llm.ECHO[0] = False
        llm.LOOP_GUARD = True
        self.api_key = 'sk-test-loop-guard-key-9999'
        with open(os.path.join(self.td, 'api_key'), 'w', encoding='utf-8') as f:
            f.write(self.api_key + '\n')
        llm.KEY_FILE = os.path.join(self.td, 'api_key')
        llm.AUTH = auth_mod.AuthManager(self.td, legacy_api_key_file=llm.KEY_FILE, admin_key_override='adm-ds41-LOOPTEST0000001')
        llm.AUTH.ensure_initialized()
        llm.LEDGER = ledger_mod.BillingLedger(self.td)
        self._api_key_patch = mock.patch.object(llm, 'api_key', return_value=self.api_key)
        self._api_key_patch.start()

        self.up_aborted = threading.Event()
        self.up_chunks_sent = [0]
        test_case = self

        class UpH(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            def log_message(self, *a):
                pass
            def do_POST(self):
                n = int(self.headers.get('Content-Length') or '0')
                if n:
                    self.rfile.read(n)
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                prefix = ''.join('Note %04d: designing parser rule for transcript_%03d cleanly.\n' % (i, i) for i in range(160))
                cycle = ', '.join('"act_%02d"' % i for i in range(60)) + ', '  # ~540 chars
                stream_pieces = [prefix[i:i + 400] for i in range(0, len(prefix), 400)] + [cycle] * 40
                try:
                    for piece in stream_pieces:
                        frame = ('data: ' + json.dumps({'choices': [{'delta': {'reasoning_content': piece}}]}) + '\n\n').encode('utf-8')
                        self.wfile.write(('%x\r\n' % len(frame)).encode('ascii') + frame + b'\r\n')
                        self.wfile.flush()
                        test_case.up_chunks_sent[0] += 1
                        time.sleep(0.005)
                    done = b'data: [DONE]\n\n'
                    self.wfile.write(('%x\r\n' % len(done)).encode('ascii') + done + b'\r\n0\r\n\r\n')
                    self.wfile.flush()
                except OSError:
                    test_case.up_aborted.set()

        self.up_port = _free_port()
        self.up_srv = _LoopUpstreamServer(('127.0.0.1', self.up_port), UpH)
        threading.Thread(target=self.up_srv.serve_forever, daemon=True).start()

        self.gw_port = _free_port()
        self.gw_srv = llm.Server(('127.0.0.1', self.gw_port), llm.Handler)
        self.mgr = llm.Manager()
        self.mgr.state = 'ready'
        self.mgr.tunnel_ok = True
        self.mgr.port = self.up_port
        self.gw_srv.mgr = self.mgr
        threading.Thread(target=self.gw_srv.serve_forever, daemon=True).start()

    def tearDown(self):
        try:
            self.gw_srv.shutdown()
            self.gw_srv.server_close()
        except Exception:
            pass
        try:
            self.up_srv.shutdown()
            self.up_srv.server_close()
        except Exception:
            pass
        try:
            self._api_key_patch.stop()
        except Exception:
            pass
        (
            llm.STATE, llm.KEY_FILE, llm.SESSION, llm.LOG, llm.SETTINGS_FILE, llm.AUTH, llm.LEDGER,
            llm.LOOP_GUARD, orig_echo,
        ) = self._orig
        llm.ECHO[:] = orig_echo
        self._td.cleanup()

    def test_e2e_sse_loop_aborts_upstream_frees_slot_emits_error_and_logs_loop_aborted(self):
        conn = http.client.HTTPConnection('127.0.0.1', self.gw_port, timeout=15)
        body = json.dumps({'model': 'ds41-max', 'stream': True, 'messages': [{'role': 'user', 'content': 'go'}]}).encode('utf-8')
        conn.request('POST', '/v1/chat/completions', body=body, headers={
            'Authorization': 'Bearer ' + self.api_key,
            'Content-Type': 'application/json',
            'X-Request-Id': 'req-loop-e2e-1',
        })
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        raw = resp.read().decode('utf-8', 'replace')
        conn.close()

        self.assertIn('repetition_loop_error', raw, 'client must receive standard SSE repetition_loop_error frame')
        self.assertNotIn('[DONE]', raw, 'loop-aborted stream must NOT emit fake [DONE]')
        self.assertLess(self.up_chunks_sent[0], 55, 'must abort upstream early instead of reading all 40 runaway cycles')
        self.assertTrue(self.up_aborted.wait(2.0), 'upstream socket must be aborted promptly to free llama-server slot')

        # Queue slot MUST be released cleanly
        deadline = time.time() + 2.0
        while time.time() < deadline and self.mgr.queue.snapshot()['active'] != 0:
            time.sleep(0.02)
        self.assertEqual(self.mgr.queue.snapshot()['active'], 0)

        # Ledger MUST record outcome=loop_aborted (not ok!) and tok_per_s=None
        reqs = []
        deadline = time.time() + 2.0
        while time.time() < deadline:
            reqs = llm.LEDGER.recent_requests(limit=5)
            if reqs:
                break
            time.sleep(0.02)
        self.assertTrue(reqs)
        self.assertEqual(reqs[0]['outcome'], 'loop_aborted')
        self.assertIsNone(reqs[0]['tok_per_s'])

        # Kill switch LLM_LOOP_GUARD=0 disables circuit breaking completely
        llm.LOOP_GUARD = False
        self.up_aborted.clear()
        self.up_chunks_sent[0] = 0
        conn2 = http.client.HTTPConnection('127.0.0.1', self.gw_port, timeout=15)
        conn2.request('POST', '/v1/chat/completions', body=body, headers={
            'Authorization': 'Bearer ' + self.api_key,
            'Content-Type': 'application/json',
        })
        resp2 = conn2.getresponse()
        raw2 = resp2.read().decode('utf-8', 'replace')
        conn2.close()
        self.assertNotIn('repetition_loop_error', raw2)
        self.assertIn('[DONE]', raw2)


if __name__ == '__main__':
    unittest.main()
