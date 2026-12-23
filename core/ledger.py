"""Dual-track CCU billing ledger and request telemetry store."""
import json
import os
import threading
import time
from collections import deque

from . import time_utils


class BillingLedger:
    """Persists session start/stop settlements (estimated + balance delta) and rolling request metrics."""

    def __init__(self, state_dir, default_rate_cu_per_hour=8.9, max_recent_requests=200):
        self.state_dir = state_dir
        self.ledger_path = os.path.join(state_dir, 'billing_ledger.jsonl')
        self.requests_path = os.path.join(state_dir, 'requests.jsonl')
        self.default_rate = float(default_rate_cu_per_hour)
        self._lock = threading.Lock()
        self._recent_requests = deque(maxlen=max_recent_requests)

    def _append_jsonl(self, path, obj):
        os.makedirs(self.state_dir, exist_ok=True)
        line = json.dumps(obj, ensure_ascii=False) + '\n'
        with self._lock:
            with open(path, 'a', encoding='utf-8') as f:
                f.write(line)

    def record_session(
        self,
        session_name,
        started_ts,
        stopped_ts,
        reason,
        model_gen='1214',
        engram_mode='full',
        images=True,
        draft=True,
        uncensor=True,
        balance_start=None,
        balance_end=None,
        rate_cu_per_hour=None,
        requests_served=0,
        avg_tok_per_s=None,
    ):
        ran_s = max(0.0, float(stopped_ts) - float(started_ts)) if started_ts else 0.0
        rate = float(rate_cu_per_hour if rate_cu_per_hour else self.default_rate)
        estimated_cu = round(ran_s / 3600.0 * rate, 4)
        delta_cu = None
        if balance_start is not None and balance_end is not None:
            delta_cu = round(max(0.0, float(balance_start) - float(balance_end)), 4)
        rec = {
            'session': session_name,
            'started_at': time_utils.format_beijing(started_ts) if started_ts else '',
            'stopped_at': time_utils.format_beijing(stopped_ts),
            'started_ts': round(float(started_ts or stopped_ts), 2),
            'stopped_ts': round(float(stopped_ts), 2),
            'ran_s': round(ran_s, 1),
            'rate_cu_per_hour': round(rate, 2),
            'estimated_cu': estimated_cu,
            'balance_start': round(float(balance_start), 3) if balance_start is not None else None,
            'balance_end': round(float(balance_end), 3) if balance_end is not None else None,
            'balance_delta_cu': delta_cu,
            'reason': str(reason or ''),
            'model_gen': str(model_gen),
            'engram_mode': str(engram_mode),
            'images': bool(images),
            'draft': bool(draft),
            'uncensor': bool(uncensor),
            'requests_served': int(requests_served or 0),
            'avg_tok_per_s': round(float(avg_tok_per_s), 2) if avg_tok_per_s is not None else None,
        }
        self._append_jsonl(self.ledger_path, rec)
        return rec

    def record_request(self, key_id, model, path, duration_s, status_code, tokens=None, tok_per_s=None, ttft_ms=None):
        rec = {
            'ts': time.time(),
            'at': time_utils.format_beijing(),
            'key_id': key_id or 'local',
            'model': model or '',
            'path': path or '',
            'duration_s': round(float(duration_s or 0.0), 2),
            'status': int(status_code or 0),
            'tokens': int(tokens) if tokens is not None else None,
            'tok_per_s': round(float(tok_per_s), 2) if tok_per_s is not None else None,
            'ttft_ms': round(float(ttft_ms), 1) if ttft_ms is not None else None,
        }
        with self._lock:
            self._recent_requests.append(rec)
        try:
            if os.path.exists(self.requests_path) and os.path.getsize(self.requests_path) > 2 * 1024 * 1024:
                os.replace(self.requests_path, self.requests_path + '.1')
        except OSError:
            pass
        self._append_jsonl(self.requests_path, rec)
        return rec

    def list_sessions(self, limit=100):
        if not os.path.exists(self.ledger_path):
            return []
        items = []
        with self._lock:
            try:
                with open(self.ledger_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                            if isinstance(obj, dict):
                                if obj.get('started_at'):
                                    obj['started_at'] = time_utils.normalize_beijing_text(obj['started_at'])
                                if obj.get('stopped_at'):
                                    obj['stopped_at'] = time_utils.normalize_beijing_text(obj['stopped_at'])
                                items.append(obj)
                        except ValueError:
                            continue
            except OSError:
                return []
        items.reverse()
        return items[:limit]

    def recent_requests(self, limit=50):
        with self._lock:
            if self._recent_requests:
                return [
                    dict(r, at=time_utils.normalize_beijing_text(r.get('at', '')))
                    for r in list(reversed(list(self._recent_requests)))[:limit]
                ]
        if not os.path.exists(self.requests_path):
            return []
        items = []
        try:
            with open(self.requests_path, 'r', encoding='utf-8') as f:
                for line in f:
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            if obj.get('at'):
                                obj['at'] = time_utils.normalize_beijing_text(obj['at'])
                            items.append(obj)
                    except ValueError:
                        continue
        except OSError:
            return []
        items.reverse()
        return items[:limit]

    def summary(self, current_balance=None):
        sessions = self.list_sessions(limit=5000)
        today_prefix = time_utils.format_beijing(fmt='%Y-%m-%d')
        month_prefix = time_utils.format_beijing(fmt='%Y-%m')
        total_est = sum(float(s.get('estimated_cu') or 0.0) for s in sessions)
        total_delta = sum(float(s.get('balance_delta_cu') or 0.0) for s in sessions if s.get('balance_delta_cu') is not None)
        today_est = sum(float(s.get('estimated_cu') or 0.0) for s in sessions if str(s.get('stopped_at', '')).startswith(today_prefix))
        month_est = sum(float(s.get('estimated_cu') or 0.0) for s in sessions if str(s.get('stopped_at', '')).startswith(month_prefix))
        total_ran_s = sum(float(s.get('ran_s') or 0.0) for s in sessions)
        reqs = self.recent_requests(limit=200)
        tps_vals = [float(r['tok_per_s']) for r in reqs if r.get('tok_per_s')]
        ttft_vals = [float(r['ttft_ms']) for r in reqs if r.get('ttft_ms')]
        return {
            'sessions_count': len(sessions),
            'total_ran_hours': round(total_ran_s / 3600.0, 2),
            'total_estimated_cu': round(total_est, 3),
            'total_balance_delta_cu': round(total_delta, 3),
            'today_estimated_cu': round(today_est, 3),
            'month_estimated_cu': round(month_est, 3),
            'current_balance': round(float(current_balance), 2) if current_balance is not None else None,
            'avg_tok_per_s': round(sum(tps_vals) / len(tps_vals), 1) if tps_vals else None,
            'avg_ttft_ms': round(sum(ttft_vals) / len(ttft_vals), 0) if ttft_vals else None,
            'last_stop_reason': sessions[0].get('reason') if sessions else None,
        }
