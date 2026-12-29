"""Bounded fair FIFO inference queue, client-disconnect detection, and passive SSE telemetry.

Pure Python stdlib. Designed to protect llama.cpp's fixed slot pool (default -np 2) from
unbounded request pileups while propagating client disconnects and tracking real latency/status
without ever inspecting or logging user prompt contents or API keys.
"""
import collections
import json
import re
import secrets
import select
import socket
import threading
import time

_REQ_ID_RE = re.compile(r'^[A-Za-z0-9._:-]{1,80}$')


def make_request_id(incoming=''):
    """Honor a safe incoming X-Request-Id / Idempotency-Key or mint a unique req_<hex> ID."""
    cand = str(incoming or '').strip()
    if cand and _REQ_ID_RE.match(cand):
        return cand
    return 'req_' + secrets.token_hex(6)


def is_client_socket_disconnected(sock):
    """Non-blocking probe whether a client TCP socket has been closed or reset by the peer.

    Uses select() + MSG_PEEK without consuming any buffered request bytes.
    Returns False if the socket is healthy/idle or if the object is not a real socket.
    """
    if sock is None:
        return False
    try:
        fd = sock.fileno()
        if fd < 0:
            return True
    except (OSError, ValueError, AttributeError):
        return False
    try:
        rlist, _, _ = select.select([sock], [], [], 0.0)
    except (OSError, ValueError):
        return True
    if not rlist:
        return False
    try:
        peek = sock.recv(1, socket.MSG_PEEK)
        return len(peek) == 0
    except BlockingIOError:
        return False
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError):
        return True


def extract_model_from_body(body):
    """Best-effort extract only the `model` string from a JSON request body (never logs prompts)."""
    if not body:
        return ''
    try:
        obj = json.loads(body)
        if isinstance(obj, dict) and obj.get('model'):
            return str(obj['model'])[:80]
    except (ValueError, TypeError, UnicodeDecodeError):
        pass
    return ''


def extract_usage_from_payload(text_or_bytes):
    """Passively extract completion token count & generation tok/s from OpenAI/llama.cpp JSON or SSE tail.

    Never returns or logs message content. Returns (tokens_or_None, tok_per_s_or_None).
    """
    if not text_or_bytes:
        return None, None
    if isinstance(text_or_bytes, (bytes, bytearray)):
        text = text_or_bytes.decode('utf-8', 'replace')
    else:
        text = str(text_or_bytes)

    tokens = None
    tps = None
    # Check SSE `data: {...}` lines from the tail backwards first, then raw JSON object
    candidates = []
    for raw_line in reversed(text.splitlines()):
        ln = raw_line.strip()
        if ln.startswith('data:'):
            payload = ln[5:].strip()
            if payload and payload != '[DONE]' and payload.startswith('{'):
                candidates.append(payload)
                if len(candidates) >= 6:
                    break
    if not candidates and text.lstrip().startswith('{'):
        candidates.append(text.strip())

    for cand in candidates:
        try:
            obj = json.loads(cand)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        timings = obj.get('timings')
        if isinstance(timings, dict):
            if tps is None and timings.get('predicted_per_second') is not None:
                try:
                    val = float(timings['predicted_per_second'])
                    if val > 0:
                        tps = round(val, 2)
                except (TypeError, ValueError):
                    pass
            if tokens is None and timings.get('predicted_n') is not None:
                try:
                    val = int(timings['predicted_n'])
                    if val >= 0:
                        tokens = val
                except (TypeError, ValueError):
                    pass
        usage = obj.get('usage')
        if isinstance(usage, dict):
            if tokens is None:
                ct = usage.get('completion_tokens')
                if ct is None:
                    ct = usage.get('output_tokens')
                if ct is not None:
                    try:
                        val = int(ct)
                        if val >= 0:
                            tokens = val
                    except (TypeError, ValueError):
                        pass
        if tokens is not None and tps is not None:
            break
    return tokens, tps


class RepetitionLoopDetector:
    """Ultra-conservative, O(1)-amortized tail periodicity detector for runaway LLM repetition loops.

    Purely passive stream observer (never modifies sampling/request params and never logs text).
    Only fires when a channel has emitted >= min_total_chars and ends with >= min_repeats
    contiguous back-to-back exact copies of a non-trivial block (period in [min_period, max_period])
    spanning at least min_repeat_span characters.
    """

    def __init__(
        self,
        min_total_chars=8192,
        min_period=20,
        max_period=4096,
        min_repeats=6,
        min_repeat_span=1500,
        min_non_ws=16,
        min_unique_chars=5,
        check_interval_chars=512,
        window_chars=32768,
    ):
        self.min_total_chars = int(min_total_chars)
        self.min_period = int(min_period)
        self.max_period = int(max_period)
        self.min_repeats = int(min_repeats)
        self.min_repeat_span = int(min_repeat_span)
        self.min_non_ws = int(min_non_ws)
        self.min_unique_chars = int(min_unique_chars)
        self.check_interval_chars = max(64, int(check_interval_chars))
        self.window_chars = max(self.max_period * self.min_repeats + 1024, int(window_chars))
        self._bufs = {'reasoning': '', 'content': ''}
        self._totals = {'reasoning': 0, 'content': 0}
        self._since_check = {'reasoning': 0, 'content': 0}
        self.triggered = False
        self.info = None

    def clear(self):
        self._bufs['reasoning'] = ''
        self._bufs['content'] = ''

    def _detect_tail_loop(self, buf):
        n = len(buf)
        anchor_len = min(20, self.min_period)
        if n < self.min_period * self.min_repeats or n < self.min_repeat_span or n <= anchor_len:
            return None
        anchor = buf[n - anchor_len:]
        low_bound = max(0, n - self.max_period - anchor_len)
        cursor = n - anchor_len
        steps = 0
        while cursor > low_bound and steps < 32:
            idx = buf.rfind(anchor, low_bound, cursor)
            if idx < 0:
                break
            steps += 1
            period = (n - anchor_len) - idx
            cursor = idx
            if period < self.min_period:
                continue
            if period > self.max_period:
                break
            unit = buf[n - period:]
            reps = 1
            pos = n - period
            while pos >= period and buf[pos - period:pos] == unit:
                reps += 1
                pos -= period
            need_reps = max(self.min_repeats, (self.min_repeat_span + period - 1) // period)
            if reps >= need_reps:
                stripped = re.sub(r'\s+', '', unit)
                if len(stripped) >= self.min_non_ws and len(set(stripped)) >= self.min_unique_chars:
                    return (period, reps, reps * period)
        return None

    def feed(self, channel, text):
        if self.triggered or not text:
            return False
        ch = 'reasoning' if channel == 'reasoning' else 'content'
        s = str(text)
        self._totals[ch] += len(s)
        buf = self._bufs[ch] + s
        if len(buf) > self.window_chars:
            buf = buf[-self.window_chars:]
        self._bufs[ch] = buf
        self._since_check[ch] += len(s)
        if self._totals[ch] < self.min_total_chars or self._since_check[ch] < self.check_interval_chars:
            return False
        self._since_check[ch] = 0
        hit = self._detect_tail_loop(buf)
        if hit is not None:
            period, reps, span = hit
            self.triggered = True
            self.info = {
                'channel': ch,
                'period_chars': period,
                'repeats': reps,
                'span_chars': span,
            }
            self.clear()
            return True
        return False


class SseStreamTracker:
    """Incremental passive SSE parser distinguishing real first token, clean completion, and truncation.

    Never stores or logs user/assistant text contents.
    """

    def __init__(self, loop_guard=False):
        self._buf = bytearray()
        self._cur_event = ''
        self.saw_first_token = False
        self.saw_done = False
        self.saw_error = False
        self.saw_loop = False
        self.loop_info = None
        self.error_reason = ''
        self.finish_reason = ''
        self.tokens = None
        self.tok_per_s = None
        self._loop_detector = (
            loop_guard if isinstance(loop_guard, RepetitionLoopDetector)
            else (RepetitionLoopDetector() if loop_guard else None)
        )

    @property
    def completed_cleanly(self):
        # Error events or loop aborts ALWAYS override [DONE] / finish_reason
        return bool((self.saw_done or self.finish_reason) and not self.saw_error and not self.saw_loop)

    def feed(self, chunk):
        if not chunk:
            return False
        prev_first = self.saw_first_token
        self._buf.extend(chunk)
        # Keep line buffer bounded even if upstream emits a giant non-newline blob
        if len(self._buf) > 262144:
            self._buf = self._buf[-131072:]
        while True:
            nl = self._buf.find(b'\n')
            if nl < 0:
                break
            raw_line = bytes(self._buf[:nl])
            del self._buf[:nl + 1]
            self._process_line(raw_line)
        return (not prev_first) and self.saw_first_token

    def flush(self):
        if self._buf:
            raw_line = bytes(self._buf)
            self._buf.clear()
            self._process_line(raw_line)

    def _process_line(self, raw_line):
        line = raw_line.decode('utf-8', 'replace').strip()
        if not line:
            self._cur_event = ''
            return
        if line.startswith(':'):
            return
        if line.startswith('event:'):
            self._cur_event = line[6:].strip().lower()
            return
        if not line.startswith('data:'):
            return
        payload = line[5:].strip()
        if not payload:
            return
        if payload == '[DONE]':
            self.saw_done = True
            return
        if self._cur_event == 'error':
            self.saw_error = True
            if not self.error_reason:
                self.error_reason = 'sse_error:event'
        if not payload.startswith('{'):
            return
        try:
            obj = json.loads(payload)
        except ValueError:
            return
        if not isinstance(obj, dict):
            return
        err_obj = obj.get('error')
        ev_type = str(obj.get('type') or '').strip().lower()
        if err_obj or ev_type in ('error', 'response.failed') or self._cur_event == 'error':
            self.saw_error = True
            if isinstance(err_obj, dict):
                etype = str(err_obj.get('type') or err_obj.get('code') or 'error').strip()[:40]
                self.error_reason = 'sse_error:' + (etype or 'error')
            elif ev_type in ('error', 'response.failed'):
                self.error_reason = 'sse_error:' + ev_type
            elif not self.error_reason:
                self.error_reason = 'sse_error:error'
        choices = obj.get('choices')
        if isinstance(choices, list):
            for ch in choices:
                if not isinstance(ch, dict):
                    continue
                fr = ch.get('finish_reason')
                if isinstance(fr, str) and fr.strip():
                    self.finish_reason = fr.strip()
                delta = ch.get('delta')
                if isinstance(delta, dict):
                    c_txt = delta.get('content')
                    r_txt = delta.get('reasoning_content')
                    if not (isinstance(r_txt, str) and len(r_txt) > 0):
                        r_txt = delta.get('reasoning')
                    has_c = isinstance(c_txt, str) and len(c_txt) > 0
                    has_r = isinstance(r_txt, str) and len(r_txt) > 0
                    has_tc = isinstance(delta.get('tool_calls'), list) and len(delta['tool_calls']) > 0
                    if not self.saw_first_token and (has_c or has_r or has_tc):
                        self.saw_first_token = True
                    if self._loop_detector is not None and not self.saw_loop:
                        if has_r and self._loop_detector.feed('reasoning', r_txt):
                            self.saw_loop = True
                            self.loop_info = dict(self._loop_detector.info)
                        elif has_c and self._loop_detector.feed('content', c_txt):
                            self.saw_loop = True
                            self.loop_info = dict(self._loop_detector.info)
                elif isinstance(ch.get('text'), str) and len(ch['text']) > 0:
                    if not self.saw_first_token:
                        self.saw_first_token = True
                    if self._loop_detector is not None and not self.saw_loop:
                        if self._loop_detector.feed('content', ch['text']):
                            self.saw_loop = True
                            self.loop_info = dict(self._loop_detector.info)
        timings = obj.get('timings')
        if isinstance(timings, dict):
            if timings.get('predicted_per_second') is not None:
                try:
                    val = float(timings['predicted_per_second'])
                    if val > 0:
                        self.tok_per_s = round(val, 2)
                except (TypeError, ValueError):
                    pass
            if timings.get('predicted_n') is not None:
                try:
                    val = int(timings['predicted_n'])
                    if val >= 0:
                        self.tokens = val
                except (TypeError, ValueError):
                    pass
        usage = obj.get('usage')
        if isinstance(usage, dict):
            ct = usage.get('completion_tokens')
            if ct is None:
                ct = usage.get('output_tokens')
            if ct is not None:
                try:
                    val = int(ct)
                    if val >= 0:
                        self.tokens = val
                except (TypeError, ValueError):
                    pass


class InferenceRequest:
    """Lifecycle record for a single proxied inference request."""

    __slots__ = (
        'slot_id', 'request_id', 'key_id', 'path', 'model', 'stream',
        'enqueued_at', 'started_at', 'first_token_at', 'finished_at',
        'state', 'phase', 'cancel_event', 'cancel_reason',
    )

    def __init__(self, request_id, key_id='local', path='/v1/chat/completions', model='', stream=False):
        # Independent unique internal slot key so duplicate client X-Request-Id can never collide in _active
        self.slot_id = 'slot_' + secrets.token_hex(8)
        self.request_id = str(request_id)
        self.key_id = str(key_id or 'local')
        self.path = str(path or '')
        self.model = str(model or '')
        self.stream = bool(stream)
        self.enqueued_at = time.time()
        self.started_at = None
        self.first_token_at = None
        self.finished_at = None
        self.state = 'queued'
        self.phase = 'queued'
        self.cancel_event = threading.Event()
        self.cancel_reason = ''

    def cancel(self, reason='cancelled'):
        if not self.cancel_reason:
            self.cancel_reason = str(reason or 'cancelled')
        self.cancel_event.set()


class _Waiter:
    __slots__ = ('req', 'cond', 'granted', 'aborted', 'abort_reason')

    def __init__(self, req, lock):
        self.req = req
        self.cond = threading.Condition(lock)
        self.granted = False
        self.aborted = False
        self.abort_reason = ''


class InferenceQueue:
    """Strict FIFO bounded request scheduler matching llama.cpp's fixed slot pool."""

    def __init__(self, max_concurrency=2, max_queue=20, queue_timeout_s=1200.0, clock_fn=time.time):
        self._lock = threading.Lock()
        self.max_concurrency = max(1, int(max_concurrency))
        self.max_queue = max(0, int(max_queue))
        self.queue_timeout_s = max(1.0, float(queue_timeout_s))
        self._clock = clock_fn

        self._active = {}  # slot_id -> InferenceRequest
        self._waitq = collections.deque()  # deque[_Waiter]

        # Rolling counters and latency samples
        self.total_admitted = 0
        self.total_completed = 0
        self.total_failed = 0
        self.total_cancelled = 0
        self.total_queue_timeout = 0
        self.total_rejected_full = 0
        self._queue_ms_samples = collections.deque(maxlen=60)
        self._ttft_ms_samples = collections.deque(maxlen=60)
        self._tps_samples = collections.deque(maxlen=60)

    def configure(self, max_concurrency=None, max_queue=None, queue_timeout_s=None):
        with self._lock:
            if max_concurrency is not None:
                self.max_concurrency = max(1, int(max_concurrency))
            if max_queue is not None:
                self.max_queue = max(0, int(max_queue))
            if queue_timeout_s is not None:
                self.queue_timeout_s = max(1.0, float(queue_timeout_s))
            self._dispatch_next_locked()

    def _dispatch_next_locked(self):
        while len(self._active) < self.max_concurrency and self._waitq:
            w = self._waitq.popleft()
            if w.aborted or w.req.cancel_event.is_set():
                continue
            w.granted = True
            now = self._clock()
            w.req.started_at = now
            w.req.state = 'active'
            w.req.phase = 'prefill'
            self._active[w.req.slot_id] = w.req
            self.total_admitted += 1
            w.cond.notify()

    def _queue_position_locked(self, waiter):
        pos = 1
        for item in self._waitq:
            if item is waiter:
                return pos
            pos += 1
        return 0

    def acquire(self, req, check_cancelled_fn=None, on_wait_tick=None, poll_interval=0.25, tick_interval=1.0):
        """Acquire a concurrency slot or wait fairly in the FIFO queue.

        Returns tuple:
          ('ok', queue_wait_ms)
          ('full', retry_after_s)
          ('cancelled', reason)
          ('timeout', reason)
        """
        t_enter = self._clock()
        req.enqueued_at = t_enter

        with self._lock:
            if len(self._active) < self.max_concurrency and not self._waitq:
                req.started_at = t_enter
                req.state = 'active'
                req.phase = 'prefill'
                self._active[req.slot_id] = req
                self.total_admitted += 1
                return 'ok', 0.0

            if len(self._waitq) >= self.max_queue:
                req.state = 'rejected'
                req.phase = 'rejected'
                req.finished_at = t_enter
                self.total_rejected_full += 1
                est_retry = max(5, min(60, 10 * (len(self._waitq) + 1) // max(1, self.max_concurrency)))
                return 'full', est_retry

            waiter = _Waiter(req, self._lock)
            self._waitq.append(waiter)
            req.state = 'queued'
            req.phase = 'queued'

            deadline = t_enter + self.queue_timeout_s
            next_tick = t_enter
            while not waiter.granted and not waiter.aborted:
                now = self._clock()
                if req.cancel_event.is_set():
                    waiter.aborted = True
                    waiter.abort_reason = req.cancel_reason or 'cancelled'
                    break
                if check_cancelled_fn is not None:
                    try:
                        if check_cancelled_fn():
                            waiter.aborted = True
                            waiter.abort_reason = 'client_disconnected_in_queue'
                            req.cancel(waiter.abort_reason)
                            break
                    except Exception:
                        pass
                if now >= deadline:
                    waiter.aborted = True
                    waiter.abort_reason = 'queue_timeout'
                    break

                pos = self._queue_position_locked(waiter)
                if on_wait_tick is not None and now >= next_tick:
                    next_tick = now + max(0.1, float(tick_interval))
                    waited_s = max(0.0, now - t_enter)
                    # Release lock while invoking callback (e.g. writing SSE keepalive to socket)
                    self._lock.release()
                    cb_err = False
                    try:
                        on_wait_tick(pos, waited_s)
                    except OSError:
                        cb_err = True
                    finally:
                        self._lock.acquire()
                    if waiter.granted:
                        break
                    if cb_err:
                        waiter.aborted = True
                        waiter.abort_reason = 'client_disconnected_in_queue'
                        req.cancel(waiter.abort_reason)
                        break
                    if waiter.aborted:
                        break

                rem = deadline - self._clock()
                if rem <= 0:
                    waiter.aborted = True
                    waiter.abort_reason = 'queue_timeout'
                    break
                waiter.cond.wait(min(max(0.02, float(poll_interval)), rem))

            if waiter.granted:
                wait_ms = round(max(0.0, (req.started_at - t_enter) * 1000.0), 1)
                self._queue_ms_samples.append(wait_ms)
                return 'ok', wait_ms

            try:
                self._waitq.remove(waiter)
            except ValueError:
                pass
            req.finished_at = self._clock()
            if waiter.abort_reason == 'queue_timeout':
                req.state = 'timeout'
                req.phase = 'timeout'
                self.total_queue_timeout += 1
                return 'timeout', 'queue_timeout'
            req.state = 'cancelled'
            req.phase = 'cancelled'
            self.total_cancelled += 1
            return 'cancelled', waiter.abort_reason or 'cancelled'

    def mark_streaming(self, req):
        with self._lock:
            if req.first_token_at is None:
                req.first_token_at = self._clock()
            req.phase = 'streaming'

    def release(self, req, outcome='ok', queue_ms=0.0, ttft_ms=None, tok_per_s=None):
        """Release an active slot, update rolling telemetry, and wake the next FIFO waiter."""
        with self._lock:
            removed = self._active.pop(req.slot_id, None)
            if removed is not None:
                req.finished_at = self._clock()
                req.state = 'done' if outcome == 'ok' else outcome
                req.phase = req.state
                if outcome == 'ok':
                    self.total_completed += 1
                elif outcome == 'client_cancelled':
                    self.total_cancelled += 1
                elif outcome == 'queue_timeout':
                    self.total_queue_timeout += 1
                else:
                    self.total_failed += 1
                if queue_ms is not None and float(queue_ms) >= 0:
                    if float(queue_ms) == 0.0:
                        self._queue_ms_samples.append(0.0)
                if ttft_ms is not None and float(ttft_ms) >= 0:
                    self._ttft_ms_samples.append(round(float(ttft_ms), 1))
                if tok_per_s is not None and float(tok_per_s) > 0:
                    self._tps_samples.append(round(float(tok_per_s), 2))
            self._dispatch_next_locked()

    def cancel_all_queued(self, reason='vm_offline'):
        with self._lock:
            while self._waitq:
                w = self._waitq.popleft()
                w.aborted = True
                w.abort_reason = reason
                w.req.cancel(reason)
                w.cond.notify()

    def snapshot(self):
        now = self._clock()
        with self._lock:
            q_avg = round(sum(self._queue_ms_samples) / len(self._queue_ms_samples), 1) if self._queue_ms_samples else None
            t_avg = round(sum(self._ttft_ms_samples) / len(self._ttft_ms_samples), 0) if self._ttft_ms_samples else None
            s_avg = round(sum(self._tps_samples) / len(self._tps_samples), 1) if self._tps_samples else None
            active_list = [
                {
                    'id': r.request_id,
                    'model': r.model,
                    'stream': r.stream,
                    'phase': r.phase,
                    'elapsed_s': round(max(0.0, now - (r.started_at or r.enqueued_at)), 1),
                }
                for r in self._active.values()
            ]
            return {
                'max_concurrency': self.max_concurrency,
                'active': len(self._active),
                'queued': len(self._waitq),
                'max_queue': self.max_queue,
                'queue_timeout_s': int(self.queue_timeout_s),
                'total_admitted': self.total_admitted,
                'total_completed': self.total_completed,
                'total_failed': self.total_failed,
                'total_cancelled': self.total_cancelled,
                'total_queue_timeout': self.total_queue_timeout,
                'total_rejected_full': self.total_rejected_full,
                'avg_queue_ms': q_avg,
                'avg_ttft_ms': t_avg,
                'avg_tok_per_s': s_avg,
                'active_requests': active_list,
            }
