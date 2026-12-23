"""Multi-slot scheduled G4 auto-grabber with gentle backoff, warmup hold, and daily lock.

Pure Python stdlib. Persists configuration atomically in `state/schedules.json`.
"""
import datetime as dt
import json
import os
import re
import secrets
import threading
import time

from . import power_guard
from . import time_utils

TIME_RE = re.compile(r'^([01]\d|2[0-3]):([0-5]\d)$')
VALID_REPEATS = ('daily', 'workdays', 'weekends', 'custom', 'once')
WEEKDAY_CN = {1: '周一', 2: '周二', 3: '周三', 4: '周四', 5: '周五', 6: '周六', 7: '周日'}

DEFAULT_CONFIG = {
    'enabled': True,
    'skip_remaining_today': True,
    'warmup_hold_min': 30,
    'auto_start_tunnel': False,
    'prevent_system_sleep': True,
    'backoff_profile': 'gentle',
    'slots': [],
    'daily_grabbed_date': '',
    'daily_grabbed_slot_id': '',
    'history': [],
}


def _parse_hhmm(text):
    m = TIME_RE.match(str(text or '').strip())
    if not m:
        raise ValueError('时间格式必须为 HH:MM（00:00~23:59）')
    return int(m.group(1)), int(m.group(2))


def _normalize_days(repeat, raw_days=None):
    if repeat == 'daily':
        return [1, 2, 3, 4, 5, 6, 7]
    if repeat == 'workdays':
        return [1, 2, 3, 4, 5]
    if repeat == 'weekends':
        return [6, 7]
    if repeat == 'once':
        return [1, 2, 3, 4, 5, 6, 7]
    days = sorted({int(d) for d in (raw_days or []) if str(d).isdigit() and 1 <= int(d) <= 7})
    if not days:
        raise ValueError('自定义星期至少选择一天')
    return days


def evaluate_slot_window(slot, now_dt=None):
    """Return active window metadata for `slot` at local datetime `now_dt`."""
    now_dt = now_dt or time_utils.now_beijing_naive()
    sh, sm = _parse_hhmm(slot.get('start_time', '08:30'))
    eh, em = _parse_hhmm(slot.get('end_time', '10:00'))
    start_min = sh * 60 + sm
    end_min = eh * 60 + em
    cur_min = now_dt.hour * 60 + now_dt.minute
    repeat = slot.get('repeat', 'daily')
    days = slot.get('days') or [1, 2, 3, 4, 5, 6, 7]

    in_window = False
    anchor_date = now_dt.date()
    end_dt = now_dt.replace(hour=eh, minute=em, second=0, microsecond=0)

    if start_min < end_min:
        if start_min <= cur_min < end_min:
            in_window = True
            anchor_date = now_dt.date()
            end_dt = dt.datetime.combine(anchor_date, dt.time(eh, em))
    elif start_min > end_min:
        if cur_min >= start_min:
            in_window = True
            anchor_date = now_dt.date()
            end_dt = dt.datetime.combine(anchor_date + dt.timedelta(days=1), dt.time(eh, em))
        elif cur_min < end_min:
            in_window = True
            anchor_date = now_dt.date() - dt.timedelta(days=1)
            end_dt = dt.datetime.combine(now_dt.date(), dt.time(eh, em))

    if in_window and repeat != 'once' and anchor_date.isoweekday() not in days:
        in_window = False

    window_key = '%s_%s_%s_%s' % (anchor_date.isoformat(), slot.get('id', ''), slot.get('start_time', ''), slot.get('end_time', ''))
    remaining_s = max(0.0, (end_dt - now_dt).total_seconds()) if in_window else 0.0
    return {
        'in_window': in_window,
        'window_key': window_key,
        'anchor_date': anchor_date.isoformat(),
        'remaining_s': remaining_s,
        'end_dt': end_dt,
    }


def has_armed_schedules(config):
    return bool(config and config.get('enabled', True) and any(s.get('enabled', True) for s in (config.get('slots') or [])))


def next_upcoming_window(config, now_dt=None):
    """Find the active or soonest upcoming eligible window across the next 8 days."""
    if not config or not config.get('enabled', True):
        return None
    now_dt = now_dt or time_utils.now_beijing_naive()
    skip_today = bool(config.get('skip_remaining_today', True))
    daily_date = str(config.get('daily_grabbed_date') or '')

    best = None
    for slot in (config.get('slots') or []):
        if not slot.get('enabled', True):
            continue
        cur = evaluate_slot_window(slot, now_dt)
        if cur['in_window']:
            if slot.get('last_grabbed_window_key') == cur['window_key']:
                continue
            if skip_today and daily_date == cur['anchor_date']:
                continue
            if slot.get('last_attempt_window_key') == cur['window_key']:
                continue
            return {
                'slot_id': slot['id'],
                'label': slot.get('label') or '定时抢卡',
                'start_time': slot['start_time'],
                'end_time': slot['end_time'],
                'start_at_iso': now_dt.strftime('%Y-%m-%d %H:%M:%S'),
                'display_text': '进行中 · %s (%s–%s)' % (slot.get('label') or '定时抢卡', slot['start_time'], slot['end_time']),
                'active_now': True,
            }

        sh, sm = _parse_hhmm(slot['start_time'])
        repeat = slot.get('repeat', 'daily')
        days = slot.get('days') or [1, 2, 3, 4, 5, 6, 7]
        for offset in range(8):
            cand_date = now_dt.date() + dt.timedelta(days=offset)
            if repeat != 'once' and cand_date.isoweekday() not in days:
                continue
            cand_dt = dt.datetime.combine(cand_date, dt.time(sh, sm))
            if cand_dt <= now_dt:
                continue
            anchor_str = cand_date.isoformat()
            wkey = '%s_%s_%s_%s' % (anchor_str, slot['id'], slot['start_time'], slot['end_time'])
            if slot.get('last_grabbed_window_key') == wkey:
                continue
            if skip_today and daily_date == anchor_str:
                continue
            if best is None or cand_dt < best[0]:
                day_prefix = '今天 ' if offset == 0 else ('明天 ' if offset == 1 else (WEEKDAY_CN[cand_date.isoweekday()] + ' '))
                best = (cand_dt, {
                    'slot_id': slot['id'],
                    'label': slot.get('label') or '定时抢卡',
                    'start_time': slot['start_time'],
                    'end_time': slot['end_time'],
                    'start_at_iso': cand_dt.strftime('%Y-%m-%d %H:%M:%S'),
                    'display_text': '%s%s–%s · %s' % (day_prefix, slot['start_time'], slot['end_time'], slot.get('label') or '定时抢卡'),
                    'active_now': False,
                })
            break
    return best[1] if best else None


class ScheduleManager:
    """Supervises multi-slot G4 auto-grab windows, daily lock, warmup hold, tunnel hook, and sleep guard."""

    def __init__(self, state_dir, mgr, on_notify=None, on_auto_tunnel=None, log_fn=None):
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, 'schedules.json')
        self.mgr = mgr
        self.on_notify = on_notify or (lambda title, msg: None)
        self.on_auto_tunnel = on_auto_tunnel or (lambda: None)
        self.log_fn = log_fn or (lambda msg: None)
        self._lock = threading.RLock()
        self._stop_evt = threading.Event()
        self._started = False
        self._active = None  # {'slot_id', 'label', 'window_key', 'anchor_date', 'end_ts', 'stop_at_end', 'notified_ready'}
        self._last_awake = None
        self._config = self._load()

    def _load(self):
        cfg = json.loads(json.dumps(DEFAULT_CONFIG))
        if os.path.isfile(self.path):
            try:
                with open(self.path, 'r', encoding='utf-8') as f:
                    saved = json.load(f)
                if isinstance(saved, dict):
                    for k in DEFAULT_CONFIG:
                        if k in saved:
                            cfg[k] = saved[k]
            except (OSError, ValueError):
                pass
        if not isinstance(cfg.get('slots'), list):
            cfg['slots'] = []
        if not isinstance(cfg.get('history'), list):
            cfg['history'] = []
        return cfg

    def _save_locked(self):
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        tmp = '%s.%d.tmp' % (self.path, os.getpid())
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(json.dumps(self._config, indent=2, ensure_ascii=False).encode('utf-8'))
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def _add_history_locked(self, slot_id, label, kind, message):
        self._config.setdefault('history', []).insert(0, {
            'at': time_utils.format_beijing(),
            'slot_id': slot_id,
            'label': label,
            'kind': kind,
            'message': message,
        })
        self._config['history'] = self._config['history'][:40]

    def has_armed_schedules(self):
        with self._lock:
            return has_armed_schedules(self._config)

    def _is_queueing_unallocated(self):
        if self.mgr is None:
            return False
        st = self.mgr.status() or {}
        if str(st.get('state') or 'off') != 'starting':
            return False
        if st.get('allocated') is True:
            return False
        return 'allocated' not in (st.get('stages') or {})

    def update_policy(self, updates):
        cancel_reason = None
        is_queueing = self._is_queueing_unallocated()
        with self._lock:
            for k in ('enabled', 'skip_remaining_today', 'auto_start_tunnel', 'prevent_system_sleep'):
                if k in (updates or {}):
                    self._config[k] = bool(updates[k])
            if 'warmup_hold_min' in (updates or {}):
                try:
                    val = int(round(float(updates['warmup_hold_min'])))
                except (TypeError, ValueError):
                    raise ValueError('保底预热时长必须为 5~240 分钟')
                if not (5 <= val <= 240):
                    raise ValueError('保底预热时长必须为 5~240 分钟')
                self._config['warmup_hold_min'] = val
            if not self._config.get('enabled', True) and self._active is not None and is_queueing:
                act = self._active
                slot = self._find_slot_locked(act['slot_id'])
                if slot is not None:
                    slot['last_status'] = '总开关已关停抢'
                self._add_history_locked(act['slot_id'], act['label'], 'stopped', '定时总开关已关闭，已自动取消排队 (0.00 CU)')
                self._active = None
                cancel_reason = '定时总开关已关闭'
            self._save_locked()
        if cancel_reason and self.mgr is not None:
            self.mgr.request_stop(cancel_reason)
        return self.get_public_state()

    def upsert_slot(self, payload, now_dt=None):
        if not isinstance(payload, dict):
            raise ValueError('无效的时段参数')
        st = str(payload.get('start_time') or '').strip()
        et = str(payload.get('end_time') or '').strip()
        sh, sm = _parse_hhmm(st)
        eh, em = _parse_hhmm(et)
        if (sh * 60 + sm) == (eh * 60 + em):
            raise ValueError('开始时间与结束时间不能相同')
        repeat = str(payload.get('repeat') or 'daily').strip()
        if repeat not in VALID_REPEATS:
            raise ValueError('不支持的重复周期')
        days = _normalize_days(repeat, payload.get('days'))
        label = (str(payload.get('label') or '定时抢卡').strip() or '定时抢卡')[:40]
        stop_at_end = bool(payload.get('stop_at_end', False))
        enabled = bool(payload.get('enabled', True))
        slot_id = str(payload.get('id') or '').strip()
        now_dt = now_dt or time_utils.now_beijing_naive()
        is_queueing = self._is_queueing_unallocated()
        cancel_reason = None
        result = None

        with self._lock:
            slots = self._config.setdefault('slots', [])
            if slot_id:
                for item in slots:
                    if item.get('id') == slot_id:
                        item['label'] = label
                        item['start_time'] = '%02d:%02d' % (sh, sm)
                        item['end_time'] = '%02d:%02d' % (eh, em)
                        item['repeat'] = repeat
                        item['days'] = days
                        item['stop_at_end'] = stop_at_end
                        item['enabled'] = enabled
                        if self._active and self._active.get('slot_id') == slot_id:
                            act = self._active
                            ev = evaluate_slot_window(item, now_dt)
                            act['label'] = label
                            act['stop_at_end'] = stop_at_end
                            if not enabled:
                                if is_queueing:
                                    item['last_status'] = '已手动停用'
                                    self._add_history_locked(slot_id, label, 'stopped', '定时时段已停用，已自动取消排队 (0.00 CU)')
                                    self._active = None
                                    cancel_reason = '定时时段已停用'
                            elif ev['in_window']:
                                old_end = act.get('end_dt')
                                act['end_dt'] = ev['end_dt']
                                act['window_key'] = ev['window_key']
                                act['anchor_date'] = ev['anchor_date']
                                alloc_dl = act.get('alloc_deadline') or old_end
                                if alloc_dl is not None and ev['end_dt'] > alloc_dl:
                                    act['extended'] = True
                                item['last_attempt_window_key'] = ev['window_key']
                                if old_end is not None and ev['end_dt'] != old_end:
                                    self._add_history_locked(
                                        slot_id, label, 'updated',
                                        '进行中时段已热更新为 %s–%s' % (item['start_time'], item['end_time']),
                                    )
                            else:
                                item['last_attempt_window_key'] = ''
                                if is_queueing:
                                    item['last_status'] = '时段调整已停抢'
                                    self._add_history_locked(
                                        slot_id, label, 'stopped',
                                        '时段已调整至 %s–%s（当前不在窗口内），已自动取消排队 (0.00 CU)' % (item['start_time'], item['end_time']),
                                    )
                                    self._active = None
                                    cancel_reason = '定时时段调整不在当前窗口'
                        else:
                            item['last_attempt_window_key'] = ''
                            if enabled and item.get('last_status') in ('已手动停抢', '已暂停', '已手动停用', '时段调整已停抢', '总开关已关停抢'):
                                item['last_status'] = ''
                        self._save_locked()
                        result = dict(item)
                        break
                if result is None:
                    raise ValueError('找不到指定的定时时段')
            else:
                new_slot = {
                    'id': 'sch_' + secrets.token_hex(4),
                    'label': label,
                    'start_time': '%02d:%02d' % (sh, sm),
                    'end_time': '%02d:%02d' % (eh, em),
                    'repeat': repeat,
                    'days': days,
                    'stop_at_end': stop_at_end,
                    'enabled': enabled,
                    'last_grabbed_window_key': '',
                    'last_attempt_window_key': '',
                    'last_status': '',
                }
                slots.append(new_slot)
                self._save_locked()
                result = dict(new_slot)
        if cancel_reason and self.mgr is not None:
            self.mgr.request_stop(cancel_reason)
        return result

    def delete_slot(self, slot_id):
        cancel_reason = None
        is_queueing = self._is_queueing_unallocated()
        with self._lock:
            before = len(self._config.get('slots', []))
            self._config['slots'] = [s for s in self._config.get('slots', []) if s.get('id') != slot_id]
            if len(self._config['slots']) == before:
                return False
            if self._active and self._active.get('slot_id') == slot_id:
                act = self._active
                self._active = None
                if is_queueing:
                    self._add_history_locked(slot_id, act['label'], 'stopped', '定时时段已删除，已自动取消排队 (0.00 CU)')
                    cancel_reason = '定时时段已删除'
            self._save_locked()
        if cancel_reason and self.mgr is not None:
            self.mgr.request_stop(cancel_reason)
        return True

    def reset_daily_lock(self):
        today = time_utils.now_beijing_naive().date().isoformat()
        with self._lock:
            self._config['daily_grabbed_date'] = ''
            self._config['daily_grabbed_slot_id'] = ''
            for s in self._config.get('slots', []):
                if str(s.get('last_grabbed_window_key') or '').startswith(today + '_'):
                    s['last_grabbed_window_key'] = ''
                if str(s.get('last_attempt_window_key') or '').startswith(today + '_'):
                    s['last_attempt_window_key'] = ''
                if s.get('last_status') in ('已抢到就绪', '已达标跳过'):
                    s['last_status'] = ''
            self._add_history_locked('', '系统', 'reset', '已重置今日达标锁，允许再次按时段抢卡')
            self._save_locked()
            return self.get_public_state()

    def get_public_state(self, now_dt=None, mgr_state=None):
        now_dt = now_dt or time_utils.now_beijing_naive()
        if mgr_state is None:
            mgr_state = str((self.mgr.status() if self.mgr is not None else {}).get('state') or 'off')
        today = now_dt.date().isoformat()
        with self._lock:
            skip_today = bool(self._config.get('skip_remaining_today', True))
            daily_date = str(self._config.get('daily_grabbed_date') or '')
            daily_locked = skip_today and daily_date == today
            slots_out = []
            for s in self._config.get('slots', []):
                ev = evaluate_slot_window(s, now_dt)
                computed = '已停用'
                if s.get('enabled', True):
                    if not self._config.get('enabled', True):
                        computed = '总开关已关'
                    elif self._active and self._active.get('slot_id') == s.get('id') and str(mgr_state).startswith('starting'):
                        computed = '正在抢卡'
                    elif self._active and self._active.get('slot_id') == s.get('id') and str(mgr_state).startswith('ready'):
                        computed = '已抢到运行中'
                    elif s.get('last_grabbed_window_key') == ev['window_key']:
                        computed = '本时段已抢到'
                    elif daily_locked:
                        computed = '今日已达标跳过'
                    elif ev['in_window'] and s.get('last_attempt_window_key') == ev['window_key']:
                        computed = s.get('last_status') or '本时段已结束'
                    elif ev['in_window']:
                        computed = '窗口内待触发'
                    else:
                        computed = '等待时段'
                slots_out.append(dict(s, computed_status=computed, in_window=ev['in_window']))
            return {
                'enabled': bool(self._config.get('enabled', True)),
                'skip_remaining_today': skip_today,
                'warmup_hold_min': int(self._config.get('warmup_hold_min', 30)),
                'auto_start_tunnel': bool(self._config.get('auto_start_tunnel', False)),
                'prevent_system_sleep': bool(self._config.get('prevent_system_sleep', True)),
                'backoff_profile': self._config.get('backoff_profile', 'gentle'),
                'daily_grabbed_date': daily_date,
                'daily_locked_today': daily_locked,
                'armed': has_armed_schedules(self._config),
                'active_slot_id': self._active['slot_id'] if self._active else '',
                'next_window': next_upcoming_window(self._config, now_dt),
                'slots': slots_out,
                'history': list(self._config.get('history', []))[:20],
            }

    def _find_slot_locked(self, slot_id):
        for s in self._config.get('slots', []):
            if s.get('id') == slot_id:
                return s
        return None

    def tick(self, now_dt=None):
        """Run one deterministic scheduler supervision tick (called every 5s and by unit tests)."""
        now_dt = now_dt or time_utils.now_beijing_naive()
        mgr_status = self.mgr.status()
        mgr_state = str(mgr_status.get('state') or 'off')
        ready = mgr_state.startswith('ready')

        notify_item = None
        auto_tunnel = False

        with self._lock:
            # 1. Maintain Windows system keep-awake (screen still sleeps normally)
            want_awake = bool(self._config.get('prevent_system_sleep', True) and has_armed_schedules(self._config))
            if want_awake != self._last_awake:
                self._last_awake = want_awake
                power_guard.set_system_keep_awake(want_awake)

            # 2. Check active scheduled attempt lifecycle
            if self._active is not None:
                act = self._active
                slot = self._find_slot_locked(act['slot_id'])
                if ready and not act.get('notified_ready'):
                    act['notified_ready'] = True
                    hold_min = int(self._config.get('warmup_hold_min', 30))
                    self._config['daily_grabbed_date'] = act['anchor_date']
                    self._config['daily_grabbed_slot_id'] = act['slot_id']
                    if slot is not None:
                        slot['last_grabbed_window_key'] = act['window_key']
                        slot['last_attempt_window_key'] = act['window_key']
                        slot['last_status'] = '已抢到就绪'
                        if slot.get('repeat') == 'once':
                            slot['enabled'] = False
                    self._add_history_locked(act['slot_id'], act['label'], 'ready', '已抢到 G4 并就绪（保底预热 %d 分钟）' % hold_min)
                    self._save_locked()
                    self.log_fn('scheduler: slot %s grabbed G4 and reached READY' % act['label'])
                    auto_tunnel = bool(self._config.get('auto_start_tunnel', False))
                elif now_dt >= act['end_dt']:
                    if mgr_state == 'starting' and 'allocated' not in ((mgr_status.get('stages')) or {}):
                        self.mgr.request_stop('定时时段结束自动停抢')
                        if slot is not None:
                            slot['last_attempt_window_key'] = act['window_key']
                            slot['last_status'] = '时段结束未遇余量'
                            if slot.get('repeat') == 'once':
                                slot['enabled'] = False
                        self._add_history_locked(act['slot_id'], act['label'], 'timeout', '时段结束未遇余量，已自动停抢 (0.00 CU)')
                        self._save_locked()
                        notify_item = ('G4 定时时段结束', '时段「%s」结束仍未遇空闲 G4，已自动停抢（0.00 CU）。' % act['label'])
                        self._active = None
                    elif ready and act.get('stop_at_end') and int(mgr_status.get('active') or 0) == 0:
                        self.mgr.request_stop('定时时段结束退租 (%s)' % act['label'])
                        self._add_history_locked(act['slot_id'], act['label'], 'stop', '已到时段结束点且无进行中请求，自动退租释放 G4')
                        self._save_locked()
                        self._active = None
                elif mgr_state == 'off':
                    # Ended early (manual cancel, fatal error, old allocator timeout after window extension, or idle stop)
                    if slot is not None and not act.get('notified_ready'):
                        err = str(mgr_status.get('last_error') or '已取消/失败')
                        if (
                            act.get('extended')
                            and now_dt < act['end_dt'] - dt.timedelta(seconds=60)
                            and 'timeout' in err.lower()
                        ):
                            slot['last_attempt_window_key'] = ''
                            slot['last_status'] = '时段已延长，准备续排'
                            self._add_history_locked(
                                act['slot_id'], act['label'], 'resume',
                                '原排队超时但结束时间已延长，冷却后自动续排（复用同一请求 ID）',
                            )
                            self._save_locked()
                        else:
                            slot['last_attempt_window_key'] = act['window_key']
                            slot['last_status'] = ('已中止: ' + err)[:36]
                            self._add_history_locked(act['slot_id'], act['label'], 'stopped', '定时抢卡中止：' + err[:120])
                            self._save_locked()
                    self._active = None

            # 3. Trigger eligible window when GPU is off
            if self._active is None and self._config.get('enabled', True) and mgr_state == 'off' and time.time() >= float(getattr(self.mgr, 'fail_until', 0.0)):
                skip_today = bool(self._config.get('skip_remaining_today', True))
                daily_date = str(self._config.get('daily_grabbed_date') or '')
                for slot in self._config.get('slots', []):
                    if not slot.get('enabled', True):
                        continue
                    ev = evaluate_slot_window(slot, now_dt)
                    if not ev['in_window'] or ev['remaining_s'] < 60:
                        continue
                    if slot.get('last_grabbed_window_key') == ev['window_key']:
                        continue
                    if slot.get('last_attempt_window_key') == ev['window_key']:
                        continue
                    if skip_today and daily_date == ev['anchor_date']:
                        continue
                    hold_min = int(self._config.get('warmup_hold_min', 30))
                    started = self.mgr.start_scheduled(
                        queue_timeout_s=ev['remaining_s'],
                        backoff_profile=self._config.get('backoff_profile', 'gentle'),
                        warmup_hold_min=hold_min,
                        slot_label=slot.get('label') or '定时抢卡',
                    )
                    if started:
                        self._active = {
                            'slot_id': slot['id'],
                            'label': slot.get('label') or '定时抢卡',
                            'window_key': ev['window_key'],
                            'anchor_date': ev['anchor_date'],
                            'end_dt': ev['end_dt'],
                            'alloc_deadline': ev['end_dt'],
                            'extended': False,
                            'stop_at_end': bool(slot.get('stop_at_end', False)),
                            'notified_ready': False,
                        }
                        slot['last_attempt_window_key'] = ev['window_key']
                        slot['last_status'] = '正在排队抢卡'
                        self._add_history_locked(slot['id'], self._active['label'], 'start', '进入定时窗口 %s–%s，开始温和排队抢 G4' % (slot['start_time'], slot['end_time']))
                        self._save_locked()
                        self.log_fn('scheduler: started slot %s (%s-%s, remaining=%.0fs)' % (self._active['label'], slot['start_time'], slot['end_time'], ev['remaining_s']))
                    break

        if notify_item:
            try:
                self.on_notify(notify_item[0], notify_item[1])
            except Exception:
                pass
        if auto_tunnel:
            threading.Thread(target=self.on_auto_tunnel, daemon=True).start()

    def start(self):
        if self._started:
            return
        self._started = True

        def _loop():
            try:
                while not self._stop_evt.is_set():
                    try:
                        self.tick()
                    except Exception as exc:
                        self.log_fn('scheduler tick error: %r' % exc)
                    self._stop_evt.wait(5.0)
            finally:
                power_guard.set_system_keep_awake(False)

        threading.Thread(target=_loop, daemon=True).start()

    def stop(self):
        self._stop_evt.set()
        power_guard.set_system_keep_awake(False)
