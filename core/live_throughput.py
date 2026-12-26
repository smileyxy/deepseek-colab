"""Monotonic per-slot live decode throughput sampler for llama.cpp /slots telemetry.

Computes real-time decode tok/s per slot and total across all active slots strictly from
consecutive monotonic deltas of `(id_task, n_decoded)` over a sliding smoothing window
(default 8s at ~2s sample cadence).

Hard invariants:
- Never mixes prefill/prompt tokens (`n_past`, `n_prompt_tokens`, etc.) into decode rates.
- Never computes a rate across different `id_task` values, counter resets, slot switches,
  reconnects, or long sampling gaps.
- Distinguishes: `generating`, `prefill`, `idle`, `sampling`, `unknown`, `stale`,
  `disconnected`, and `offline`.
- Gracefully reports `unknown` (`supported=False`) when connected to an older VM whose
  `/_gate/metrics` slots payload does not yet include `id_task` / `n_decoded`.
"""
from collections import deque
import math
import threading
import time


def extract_slot_id_task(slot_obj):
    """Extract integer `id_task` from a llama.cpp /slots item, or None if missing/invalid."""
    if not isinstance(slot_obj, dict):
        return None
    raw = slot_obj.get('id_task')
    if raw is None or isinstance(raw, bool):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def extract_slot_n_decoded(slot_obj):
    """Extract strictly decoded token count (`n_decoded`) from a llama.cpp /slots item.

    Supports both top-level `n_decoded` and llama.cpp server's `next_token` list/dict envelope.
    NEVER reads prompt/prefill token counters (`n_past`, `n_prompt_tokens`, `n_tokens`).
    """
    if not isinstance(slot_obj, dict):
        return None
    candidates = [slot_obj.get('n_decoded')]
    nt = slot_obj.get('next_token')
    if isinstance(nt, list) and nt and isinstance(nt[0], dict):
        candidates.append(nt[0].get('n_decoded'))
    elif isinstance(nt, dict):
        candidates.append(nt.get('n_decoded'))
    for raw in candidates:
        if raw is None or isinstance(raw, bool):
            continue
        try:
            val = int(raw)
            return val
        except (TypeError, ValueError):
            continue
    return None


def _slot_is_processing(slot_obj):
    if not isinstance(slot_obj, dict):
        return False
    if slot_obj.get('is_processing'):
        return True
    raw_state = slot_obj.get('state')
    if raw_state is not None and not isinstance(raw_state, bool):
        try:
            return int(raw_state) != 0
        except (TypeError, ValueError):
            pass
    return False


def _slot_has_counter_schema(slot_obj):
    if not isinstance(slot_obj, dict):
        return False
    return ('id_task' in slot_obj) or ('n_decoded' in slot_obj) or ('next_token' in slot_obj)


class _SlotTrack:
    __slots__ = ('slot_id', 'id_task', 'state', 'tok_per_s', 'n_decoded', 'samples', 'last_sample_t')

    def __init__(self, slot_id):
        self.slot_id = int(slot_id)
        self.id_task = None
        self.state = 'idle'  # idle | prefill | sampling | generating | unknown
        self.tok_per_s = 0.0
        self.n_decoded = 0
        self.samples = deque()  # deque of (t_mono, n_decoded) strictly for current id_task with n_decoded > 0
        self.last_sample_t = None

    def clear_samples(self):
        self.samples.clear()


class LiveDecodeTracker:
    """Thread-safe monotonic sliding-window live decode throughput tracker."""

    def __init__(
        self,
        window_s=8.0,
        min_dt_s=0.4,
        max_gap_s=12.0,
        stale_after_s=10.0,
        max_consecutive_errors=3,
        monotonic_fn=time.monotonic,
    ):
        self.window_s = max(2.0, float(window_s))
        self.min_dt_s = max(0.05, float(min_dt_s))
        self.max_gap_s = max(self.window_s, float(max_gap_s))
        self.stale_after_s = max(3.0, float(stale_after_s))
        self.max_consecutive_errors = max(1, int(max_consecutive_errors))
        self._mono = monotonic_fn
        self._lock = threading.Lock()
        self._slots = {}  # slot_id -> _SlotTrack
        self._last_gate_id = None
        self._last_vm_mono = None
        self._last_ok_host_mono = None
        self._supported = None  # None = never sampled, True = supported, False = old VM without counters
        self._consecutive_errors = 0
        self._last_error_reason = ''
        self._reset_reason = 'offline'

    def reset(self, reason='offline'):
        """Clear all per-slot sample histories (call on stop, tunnel drop, or reconnect)."""
        with self._lock:
            self._slots.clear()
            self._last_gate_id = None
            self._last_vm_mono = None
            self._last_ok_host_mono = None
            self._supported = None
            self._consecutive_errors = 0
            self._last_error_reason = ''
            self._reset_reason = str(reason or 'offline')

    def record_error(self, reason='fetch_failed', now_mono=None):
        """Record a failed/timed-out telemetry sample without fabricating 0 or blocking callers."""
        host_now = float(self._mono() if now_mono is None else now_mono)
        with self._lock:
            self._consecutive_errors += 1
            self._last_error_reason = str(reason or 'fetch_failed')
            aged_out = (
                self._last_ok_host_mono is not None
                and (host_now - self._last_ok_host_mono) > self.stale_after_s
            )
            if self._consecutive_errors >= self.max_consecutive_errors or aged_out:
                # Clear per-slot histories so reconnect/recovery never computes delta across blind gap
                for tr in self._slots.values():
                    tr.clear_samples()
                    if tr.state != 'idle':
                        tr.tok_per_s = None

    def _clear_all_slot_samples(self):
        for tr in self._slots.values():
            tr.clear_samples()
            tr.id_task = None
            tr.last_sample_t = None

    def ingest_slots(self, slots_payload, now_mono=None):
        """Ingest one `/_gate/metrics` `slots` dict and update per-slot monotonic decode rates."""
        host_now = float(self._mono() if now_mono is None else now_mono)
        if not isinstance(slots_payload, dict) or not isinstance(slots_payload.get('items'), list):
            self.record_error('missing_slots', now_mono=host_now)
            return self.snapshot(vm_ready=True, tunnel_ok=True, now_mono=host_now)

        raw_items = [x for x in slots_payload['items'] if isinstance(x, dict)]
        gate_id = str(slots_payload.get('gate_id') or '').strip() or None
        raw_vm_mono = slots_payload.get('sample_mono')
        vm_mono = None
        if raw_vm_mono is not None and not isinstance(raw_vm_mono, bool):
            try:
                cand = float(raw_vm_mono)
                if math.isfinite(cand) and cand >= 0.0:
                    vm_mono = cand
            except (TypeError, ValueError):
                vm_mono = None

        explicit_support = slots_payload.get('supports_live_decode')
        if explicit_support is False:
            supported = False
        elif explicit_support is True:
            supported = True
        elif raw_items:
            supported = any(_slot_has_counter_schema(it) for it in raw_items)
        else:
            supported = False

        with self._lock:
            self._consecutive_errors = 0
            self._last_error_reason = ''
            self._reset_reason = ''
            self._supported = supported

            # Detect VM/gate restart or clock source switch -> wipe history to prevent bogus delta
            if gate_id and self._last_gate_id and gate_id != self._last_gate_id:
                self._clear_all_slot_samples()
                self._last_vm_mono = None
            if (vm_mono is None) != (self._last_vm_mono is None) and self._last_ok_host_mono is not None:
                self._clear_all_slot_samples()
                self._last_vm_mono = None

            if gate_id:
                self._last_gate_id = gate_id

            # Duplicate cached sample from gate (same VM monotonic timestamp): skip math without hiding frozen clock
            if vm_mono is not None and self._last_vm_mono is not None:
                if vm_mono < self._last_vm_mono:
                    # Monotonic clock reset (e.g. VM reboot without gate_id): clear history
                    self._clear_all_slot_samples()
                elif vm_mono == self._last_vm_mono:
                    return self._build_snapshot_locked(vm_ready=True, tunnel_ok=True, host_now=host_now)

            # Long gap since last successful poll -> clear histories before ingesting new sample
            if self._last_ok_host_mono is not None and (host_now - self._last_ok_host_mono) > self.max_gap_s:
                self._clear_all_slot_samples()

            t_sample = vm_mono if vm_mono is not None else host_now
            self._last_vm_mono = vm_mono
            self._last_ok_host_mono = host_now

            seen_ids = set()
            for idx, item in enumerate(raw_items):
                try:
                    sid = int(item.get('id', idx))
                except (TypeError, ValueError):
                    sid = idx
                seen_ids.add(sid)
                tr = self._slots.get(sid)
                if tr is None:
                    tr = _SlotTrack(sid)
                    self._slots[sid] = tr

                if not supported:
                    tr.clear_samples()
                    tr.id_task = None
                    tr.n_decoded = None
                    tr.state = 'unknown'
                    tr.tok_per_s = None
                    tr.last_sample_t = t_sample
                    continue

                proc = _slot_is_processing(item)
                if not proc:
                    tr.clear_samples()
                    tr.id_task = None
                    tr.n_decoded = 0
                    tr.state = 'idle'
                    tr.tok_per_s = 0.0
                    tr.last_sample_t = t_sample
                    continue

                id_task = extract_slot_id_task(item)
                n_dec = extract_slot_n_decoded(item)
                if id_task is None or id_task < 0 or n_dec is None or n_dec < 0:
                    tr.clear_samples()
                    tr.id_task = None
                    tr.n_decoded = None
                    tr.state = 'unknown'
                    tr.tok_per_s = None
                    tr.last_sample_t = t_sample
                    continue

                # Task switch on this slot -> strictly discard previous task history!
                if tr.id_task != id_task:
                    tr.clear_samples()
                    tr.id_task = id_task

                tr.n_decoded = n_dec

                # Still prefilling (0 decoded tokens): never mix prefill time or prompt tokens into decode window
                if n_dec == 0:
                    tr.clear_samples()
                    tr.state = 'prefill'
                    tr.tok_per_s = None
                    tr.last_sample_t = t_sample
                    continue

                # Decode counter > 0: validate monotonicity & sampling gap against previous sample of same task
                if tr.samples:
                    prev_t, prev_n = tr.samples[-1]
                    if n_dec < prev_n or t_sample <= prev_t or (t_sample - prev_t) > self.max_gap_s:
                        # Counter reset, non-monotonic timestamp, or blind gap -> re-anchor cleanly
                        tr.clear_samples()

                tr.samples.append((t_sample, n_dec))
                tr.last_sample_t = t_sample

                # Trim samples older than smoothing window, keeping at most 1 anchor right before window edge
                cutoff = t_sample - self.window_s
                while len(tr.samples) > 2 and tr.samples[1][0] <= cutoff:
                    tr.samples.popleft()
                if len(tr.samples) >= 2 and (t_sample - tr.samples[0][0]) > (self.window_s + self.max_gap_s):
                    while len(tr.samples) > 1 and (t_sample - tr.samples[0][0]) > self.window_s:
                        tr.samples.popleft()

                if len(tr.samples) >= 2:
                    dt = tr.samples[-1][0] - tr.samples[0][0]
                    dn = tr.samples[-1][1] - tr.samples[0][1]
                    if dt >= self.min_dt_s and dn >= 0:
                        tr.state = 'generating'
                        tr.tok_per_s = round(dn / dt, 1)
                    else:
                        tr.state = 'sampling'
                        tr.tok_per_s = None
                else:
                    # Brand-new decoding task (only 1 valid sample so far): never fabricate 0.0!
                    tr.state = 'sampling'
                    tr.tok_per_s = None

            for old_sid in list(self._slots.keys()):
                if old_sid not in seen_ids:
                    del self._slots[old_sid]

            return self._build_snapshot_locked(vm_ready=True, tunnel_ok=True, host_now=host_now)

    def _build_snapshot_locked(self, vm_ready=True, tunnel_ok=True, host_now=None):
        if host_now is None:
            host_now = float(self._mono())

        ordered = [self._slots[k] for k in sorted(self._slots.keys())]
        slot_rows = []
        for idx, tr in enumerate(ordered):
            slot_rows.append({
                'id': tr.slot_id,
                'label': '槽 %d' % (idx + 1),
                'state': tr.state,
                'tok_per_s': tr.tok_per_s,
                'id_task': tr.id_task,
                'n_decoded': tr.n_decoded,
                'sample_count': len(tr.samples),
            })

        if not vm_ready:
            return {
                'status': 'offline',
                'total_tok_per_s': None,
                'partial': False,
                'active_slots': 0,
                'generating_slots': 0,
                'prefill_slots': 0,
                'sampling_slots': 0,
                'total_slots': len(slot_rows),
                'supported': True if self._supported is None else bool(self._supported),
                'stale': False,
                'age_s': None,
                'window_s': self.window_s,
                'reason': self._reset_reason or 'offline',
                'slots': [],
            }

        if not tunnel_ok:
            return {
                'status': 'disconnected',
                'total_tok_per_s': None,
                'partial': False,
                'active_slots': 0,
                'generating_slots': 0,
                'prefill_slots': 0,
                'sampling_slots': 0,
                'total_slots': len(slot_rows),
                'supported': True if self._supported is None else bool(self._supported),
                'stale': True,
                'age_s': round(max(0.0, host_now - self._last_ok_host_mono), 1) if self._last_ok_host_mono is not None else None,
                'window_s': self.window_s,
                'reason': 'tunnel_disconnected',
                'slots': [dict(r, state='disconnected', tok_per_s=None) for r in slot_rows],
            }

        if self._last_ok_host_mono is None:
            return {
                'status': 'stale' if self._consecutive_errors >= self.max_consecutive_errors else 'unknown',
                'total_tok_per_s': None,
                'partial': False,
                'active_slots': 0,
                'generating_slots': 0,
                'prefill_slots': 0,
                'sampling_slots': 0,
                'total_slots': 0,
                'supported': True,
                'stale': self._consecutive_errors >= self.max_consecutive_errors,
                'age_s': None,
                'window_s': self.window_s,
                'reason': self._last_error_reason or 'awaiting_first_sample',
                'slots': [],
            }

        age_s = round(max(0.0, host_now - self._last_ok_host_mono), 1)
        is_stale = (age_s > self.stale_after_s) or (self._consecutive_errors >= self.max_consecutive_errors)
        if is_stale:
            return {
                'status': 'stale',
                'total_tok_per_s': None,
                'partial': False,
                'active_slots': 0,
                'generating_slots': 0,
                'prefill_slots': 0,
                'sampling_slots': 0,
                'total_slots': len(slot_rows),
                'supported': bool(self._supported),
                'stale': True,
                'age_s': age_s,
                'window_s': self.window_s,
                'reason': self._last_error_reason or 'stale_telemetry',
                'slots': [dict(r, state='stale', tok_per_s=None) for r in slot_rows],
            }

        if self._supported is False:
            return {
                'status': 'unknown',
                'total_tok_per_s': None,
                'partial': False,
                'active_slots': 0,
                'generating_slots': 0,
                'prefill_slots': 0,
                'sampling_slots': 0,
                'total_slots': len(slot_rows),
                'supported': False,
                'stale': False,
                'age_s': age_s,
                'window_s': self.window_s,
                'reason': 'unsupported_vm',
                'slots': slot_rows,
            }

        gen_slots = [r for r in slot_rows if r['state'] == 'generating' and r['tok_per_s'] is not None]
        pre_slots = [r for r in slot_rows if r['state'] == 'prefill']
        smp_slots = [r for r in slot_rows if r['state'] == 'sampling']
        unk_slots = [r for r in slot_rows if r['state'] == 'unknown']
        active_cnt = len(gen_slots) + len(pre_slots) + len(smp_slots) + len(unk_slots)

        if gen_slots:
            total_tps = round(sum(float(r['tok_per_s']) for r in gen_slots), 1)
            status = 'generating'
            partial = bool(smp_slots or unk_slots)
            reason = 'partial_sampling' if partial else ''
        elif smp_slots:
            total_tps = None
            status = 'sampling'
            partial = False
            reason = 'awaiting_second_sample'
        elif unk_slots:
            total_tps = None
            status = 'unknown'
            partial = False
            reason = 'missing_slot_counters'
        elif pre_slots:
            total_tps = None
            status = 'prefill'
            partial = False
            reason = 'prefill_only'
        elif slot_rows:
            total_tps = 0.0
            status = 'idle'
            partial = False
            reason = ''
        else:
            total_tps = None
            status = 'unknown'
            partial = False
            reason = 'no_slots'

        return {
            'status': status,
            'total_tok_per_s': total_tps,
            'partial': partial,
            'active_slots': active_cnt,
            'generating_slots': len(gen_slots),
            'prefill_slots': len(pre_slots),
            'sampling_slots': len(smp_slots),
            'total_slots': len(slot_rows),
            'supported': True,
            'stale': False,
            'age_s': age_s,
            'window_s': self.window_s,
            'reason': reason,
            'slots': slot_rows,
        }

    def snapshot(self, vm_ready=True, tunnel_ok=True, now_mono=None):
        host_now = float(self._mono() if now_mono is None else now_mono)
        with self._lock:
            return self._build_snapshot_locked(vm_ready=vm_ready, tunnel_ok=tunnel_ok, host_now=host_now)
