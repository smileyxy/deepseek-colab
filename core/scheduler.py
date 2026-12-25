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
from . import watchdog as wd_mod

TIME_RE = re.compile(r'^([01]\d|2[0-3]):([0-5]\d)$')
VALID_REPEATS = ('daily', 'workdays', 'weekends', 'custom', 'once')
VALID_BACKOFF_PROFILES = ('gentle', 'balanced', 'fast')
BACKOFF_LABELS = {
    'gentle': '温和 (35–55s / 90–150s，连503渐缓至240s)',
    'balanced': '均衡 (20–35s，连503渐缓至90s)',
    'fast': '极速 (8–15s，连503渐缓至45s)',
}
STALE_IN_PROGRESS_STATUSES = (
    '正在排队抢卡',
    '正在抢卡',
    '正在取消排队',
    '切换节奏续排中',
    '时段已延长，准备续排',
    '重启待续抢',
    '手动恢复续抢',
)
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


def next_upcoming_window(config, now_dt=None, active_slot_id='', mgr_running=None):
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
            is_active_slot = bool(active_slot_id and slot.get('id') == active_slot_id)
            eligible_now = is_active_slot or (
                slot.get('last_grabbed_window_key') != cur['window_key']
                and not (skip_today and daily_date == cur['anchor_date'])
                and slot.get('last_attempt_window_key') != cur['window_key']
                and cur['remaining_s'] >= 60
            )
            if eligible_now:
                if is_active_slot or mgr_running is None:
                    disp = '进行中 · %s (%s–%s)' % (slot.get('label') or '定时抢卡', slot['start_time'], slot['end_time'])
                    active_now = True
                elif mgr_running is False:
                    disp = '待触发 · %s (%s–%s)' % (slot.get('label') or '定时抢卡', slot['start_time'], slot['end_time'])
                    active_now = False
                else:
                    disp = '窗口内待命 · %s (%s–%s)' % (slot.get('label') or '定时抢卡', slot['start_time'], slot['end_time'])
                    active_now = False
                return {
                    'slot_id': slot['id'],
                    'label': slot.get('label') or '定时抢卡',
                    'start_time': slot['start_time'],
                    'end_time': slot['end_time'],
                    'start_at_iso': now_dt.strftime('%Y-%m-%d %H:%M:%S'),
                    'display_text': disp,
                    'active_now': active_now,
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
        self._active = None  # {'slot_id', 'label', 'window_key', 'anchor_date', 'end_dt', 'stop_at_end', 'notified_ready'}
        self._last_awake = None
        self._restart_resume_window_keys = {}
        self._hot_reload_ids = set()
        self._manual_retry_ids = set()
        self._yielded_external_eps = set()
        self._config = self._load()

    def _external_g4_orphan(self):
        if self.mgr is None:
            return None
        return wd_mod.find_adoptable_g4(getattr(self.mgr, 'orphans', None) or [])

    def _cloud_scan_pending(self):
        fn = getattr(self.mgr, 'is_initial_cloud_scan_pending', None)
        return bool(callable(fn) and fn())

    def _request_mgr_stop(self, reason, preserve_nbh=False):
        if self.mgr is None:
            return
        if preserve_nbh:
            try:
                self.mgr.request_stop(reason, preserve_nbh=True)
                return
            except TypeError:
                pass
        self.mgr.request_stop(reason)

    def _load(self):
        cfg = json.loads(json.dumps(DEFAULT_CONFIG))
        had_file = os.path.isfile(self.path)
        if had_file:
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
        bp = str(cfg.get('backoff_profile') or 'gentle').strip().lower()
        if bp not in VALID_BACKOFF_PROFILES:
            cfg['backoff_profile'] = 'gentle'
        else:
            cfg['backoff_profile'] = bp

        dirty = False
        for slot in cfg['slots']:
            if not isinstance(slot, dict):
                continue
            st_txt = str(slot.get('last_status') or '').strip()
            att_key = str(slot.get('last_attempt_window_key') or '').strip()
            grab_key = str(slot.get('last_grabbed_window_key') or '').strip()
            if st_txt in STALE_IN_PROGRESS_STATUSES or st_txt.startswith('正在'):
                if att_key and att_key != grab_key:
                    self._restart_resume_window_keys[slot.get('id', '')] = att_key
                    slot['last_attempt_window_key'] = ''
                    slot['last_status'] = '重启待续抢'
                else:
                    slot['last_status'] = ''
                dirty = True

        self._config = cfg
        if dirty and had_file:
            try:
                self._save_locked()
            except OSError:
                pass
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
        preserve_nbh = False
        is_queueing = self._is_queueing_unallocated()
        with self._lock:
            old_bp = str(self._config.get('backoff_profile') or 'gentle')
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
            if 'backoff_profile' in (updates or {}):
                bp = str(updates['backoff_profile'] or '').strip().lower()
                if bp not in VALID_BACKOFF_PROFILES:
                    raise ValueError('抢卡重试节奏必须为 gentle / balanced / fast')
                self._config['backoff_profile'] = bp
            new_bp = str(self._config.get('backoff_profile') or 'gentle')
            cadence_changed = (new_bp != old_bp)

            if not self._config.get('enabled', True) and self._active is not None and is_queueing:
                act = self._active
                slot = self._find_slot_locked(act['slot_id'])
                if slot is not None:
                    slot['last_status'] = '总开关已关停抢'
                self._add_history_locked(act['slot_id'], act['label'], 'stopped', '定时总开关已关闭，已自动取消排队 (0.00 CU)')
                self._active = None
                cancel_reason = '定时总开关已关闭'
            elif cadence_changed and self._active is not None and is_queueing:
                act = self._active
                slot = self._find_slot_locked(act['slot_id'])
                if slot is not None:
                    slot['last_attempt_window_key'] = ''
                    slot['last_status'] = '切换节奏续排中'
                self._hot_reload_ids.add(act['slot_id'])
                self._add_history_locked(
                    act['slot_id'], act['label'], 'updated',
                    '重试节奏已切换为「%s」，正在热重载排队（复用原请求 ID，0.00 CU）' % BACKOFF_LABELS.get(new_bp, new_bp),
                )
                self._active = None
                cancel_reason = '切换抢卡重试节奏'
                preserve_nbh = True
            self._save_locked()
        if cancel_reason:
            self._request_mgr_stop(cancel_reason, preserve_nbh=preserve_nbh)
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
                            if not enabled:
                                self._restart_resume_window_keys.pop(slot_id, None)
                                self._hot_reload_ids.discard(slot_id)
                                self._manual_retry_ids.discard(slot_id)
                            if enabled and item.get('last_status') in ('已手动停抢', '已手动取消', '已暂停', '已手动停用', '时段调整已停抢', '总开关已关停抢', '重启待续抢'):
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
        if cancel_reason:
            self._request_mgr_stop(cancel_reason)
        return result

    def delete_slot(self, slot_id):
        cancel_reason = None
        is_queueing = self._is_queueing_unallocated()
        with self._lock:
            before = len(self._config.get('slots', []))
            self._config['slots'] = [s for s in self._config.get('slots', []) if s.get('id') != slot_id]
            if len(self._config['slots']) == before:
                return False
            self._restart_resume_window_keys.pop(slot_id, None)
            self._hot_reload_ids.discard(slot_id)
            self._manual_retry_ids.discard(slot_id)
            if self._active and self._active.get('slot_id') == slot_id:
                act = self._active
                self._active = None
                if is_queueing:
                    self._add_history_locked(slot_id, act['label'], 'stopped', '定时时段已删除，已自动取消排队 (0.00 CU)')
                    cancel_reason = '定时时段已删除'
            self._save_locked()
        if cancel_reason:
            self._request_mgr_stop(cancel_reason)
        return True

    def retry_slot(self, slot_id, now_dt=None):
        """Immediately re-arm and trigger a paused/cancelled/stopped in-window slot."""
        now_dt = now_dt or time_utils.now_beijing_naive()
        mgr_status = self.mgr.status() if self.mgr is not None else {}
        mgr_state = str(mgr_status.get('state') or 'off')
        if mgr_state != 'off':
            raise ValueError('当前已有 G4 运行或正在排队中，请先等待或取消后再重抢')
        ext_g4 = self._external_g4_orphan()
        if ext_g4:
            raise ValueError('云端已检测到外部活跃 G4 实例（%s），请先点顶部横幅「一键接管并部署 DeepSeek」或释放后再抢卡' % (ext_g4.get('display') or ext_g4.get('endpoint') or 'G4'))
        with self._lock:
            if not self._config.get('enabled', True):
                raise ValueError('定时总开关已关闭，请先开启后再重抢')
            slot = self._find_slot_locked(slot_id)
            if slot is None:
                raise KeyError('找不到指定的定时时段')
            if not slot.get('enabled', True):
                raise ValueError('该时段已停用，请先启用后再重抢')
            ev = evaluate_slot_window(slot, now_dt)
            if not ev['in_window'] or ev['remaining_s'] < 60:
                raise ValueError('当前不在该时段有效窗口内（或剩余不足 1 分钟）')
            if slot.get('last_grabbed_window_key') == ev['window_key']:
                raise ValueError('该时段已抢到过 G4，无需重复重抢')
            skip_today = bool(self._config.get('skip_remaining_today', True))
            if skip_today and str(self._config.get('daily_grabbed_date') or '') == ev['anchor_date']:
                raise ValueError('今日已达标跳过后续时段，如需再次抢卡请先重置今日达标锁')
            if self.mgr is not None and hasattr(self.mgr, 'fail_until'):
                try:
                    self.mgr.fail_until = 0.0
                except Exception:
                    pass
            slot['last_attempt_window_key'] = ''
            slot['last_status'] = '手动恢复续抢'
            self._restart_resume_window_keys.pop(slot_id, None)
            self._manual_retry_ids.add(slot_id)
            self._save_locked()
        self.tick(now_dt)
        return self.get_public_state(now_dt)

    def reset_daily_lock(self):
        today = time_utils.now_beijing_naive().date().isoformat()
        with self._lock:
            self._config['daily_grabbed_date'] = ''
            self._config['daily_grabbed_slot_id'] = ''
            self._restart_resume_window_keys.clear()
            self._hot_reload_ids.clear()
            self._manual_retry_ids.clear()
            for s in self._config.get('slots', []):
                if str(s.get('last_grabbed_window_key') or '').startswith(today + '_'):
                    s['last_grabbed_window_key'] = ''
                if str(s.get('last_attempt_window_key') or '').startswith(today + '_'):
                    s['last_attempt_window_key'] = ''
                if s.get('last_status') in ('已抢到就绪', '已达标跳过', '已手动取消'):
                    s['last_status'] = ''
            self._add_history_locked('', '系统', 'reset', '已重置今日达标锁，允许再次按时段抢卡')
            self._save_locked()
            return self.get_public_state()

    def mark_external_g4_ready(self, endpoint='', now_dt=None):
        """Sync daily lock and schedule history when an adopted external G4 reaches READY."""
        now_dt = now_dt or time_utils.now_beijing_naive()
        today = now_dt.date().isoformat()
        ep = str(endpoint or '').strip()
        auto_tunnel = False
        with self._lock:
            skip_today = bool(self._config.get('skip_remaining_today', True))
            self._config['daily_grabbed_date'] = today
            self._config['daily_grabbed_slot_id'] = 'external_adopt'
            self._yielded_external_eps.clear()
            for s in self._config.get('slots', []):
                if s.get('last_status') == '云端已有外部 G4 避让':
                    s['last_status'] = '已达标跳过' if skip_today else ''
            ep_part = (' (%s)' % ep) if ep else ''
            lock_part = '，已同步记入今日达标（跳过今日后续时段）' if skip_today else ''
            self._add_history_locked(
                'external_adopt',
                '接管外部 G4',
                'ready',
                '已接管云端 G4 实例%s并就绪%s' % (ep_part, lock_part),
            )
            self._save_locked()
            self.log_fn('scheduler: external G4%s reached READY, synced daily_grabbed_date=%s' % (ep_part, today))
            auto_tunnel = bool(self._config.get('auto_start_tunnel', False))
        if auto_tunnel:
            threading.Thread(target=self.on_auto_tunnel, daemon=True).start()
        return self.get_public_state(now_dt)

    def get_public_state(self, now_dt=None, mgr_state=None):
        now_dt = now_dt or time_utils.now_beijing_naive()
        if mgr_state is None:
            mgr_state = str((self.mgr.status() if self.mgr is not None else {}).get('state') or 'off')
        mgr_state_str = str(mgr_state or 'off')
        mgr_live = mgr_state_str.startswith(('starting', 'ready'))
        ext_g4 = self._external_g4_orphan()
        scan_pending = self._cloud_scan_pending()
        today = now_dt.date().isoformat()
        with self._lock:
            skip_today = bool(self._config.get('skip_remaining_today', True))
            daily_date = str(self._config.get('daily_grabbed_date') or '')
            daily_locked = skip_today and daily_date == today
            active_id = self._active['slot_id'] if (self._active and mgr_live) else ''
            slots_out = []
            for s in self._config.get('slots', []):
                ev = evaluate_slot_window(s, now_dt)
                computed = '已停用'
                can_retry_now = False
                if s.get('enabled', True):
                    if not self._config.get('enabled', True):
                        computed = '总开关已关'
                    elif active_id and active_id == s.get('id') and mgr_state_str.startswith('starting'):
                        computed = '正在抢卡'
                    elif active_id and active_id == s.get('id') and mgr_state_str.startswith('ready'):
                        computed = '已抢到运行中'
                    elif self._active and self._active.get('slot_id') == s.get('id') and mgr_state_str == 'stopping':
                        computed = '正在取消排队'
                    elif s.get('last_grabbed_window_key') == ev['window_key']:
                        computed = '本时段已抢到'
                    elif daily_locked:
                        computed = '今日已达标跳过'
                    elif ext_g4 and ev['in_window'] and mgr_state_str == 'off':
                        computed = '外部 G4 避让中'
                        can_retry_now = False
                    elif scan_pending and ev['in_window'] and mgr_state_str == 'off':
                        computed = '启动扫描云端中'
                        can_retry_now = False
                    elif ev['in_window'] and s.get('last_attempt_window_key') == ev['window_key']:
                        raw_st = str(s.get('last_status') or '').strip()
                        if not raw_st or raw_st in STALE_IN_PROGRESS_STATUSES or raw_st.startswith('正在'):
                            computed = '已中止（未运行）'
                        else:
                            computed = raw_st
                        if not mgr_live and mgr_state_str == 'off' and ev['remaining_s'] >= 60:
                            can_retry_now = True
                    elif ev['in_window']:
                        if self._restart_resume_window_keys.get(s.get('id')) == ev['window_key']:
                            computed = '重启待续抢'
                        elif s.get('id') in self._hot_reload_ids:
                            computed = '切换节奏续排中'
                        else:
                            computed = '窗口内待触发'
                    else:
                        computed = '等待时段'
                slots_out.append(dict(s, computed_status=computed, in_window=ev['in_window'], can_retry_now=can_retry_now))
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
                'active_slot_id': active_id,
                'external_g4_yield': bool(ext_g4),
                'external_g4_endpoint': str((ext_g4 or {}).get('endpoint') or ''),
                'external_g4_display': str((ext_g4 or {}).get('display') or ''),
                'next_window': next_upcoming_window(self._config, now_dt, active_slot_id=active_id, mgr_running=mgr_live),
                'slots': slots_out,
                'history': list(self._config.get('history', []))[:40],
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
        ext_g4 = self._external_g4_orphan()
        ext_key = str((ext_g4 or {}).get('endpoint') or (ext_g4 or {}).get('display') or '')
        ext_disp = str((ext_g4 or {}).get('display') or ext_key or 'G4')
        stop_for_ext_reason = None

        with self._lock:
            # 1. Maintain Windows system keep-awake (screen still sleeps normally)
            want_awake = bool(self._config.get('prevent_system_sleep', True) and has_armed_schedules(self._config))
            if want_awake != self._last_awake:
                self._last_awake = want_awake
                power_guard.set_system_keep_awake(want_awake)

            # 1b. Clear prior external-G4 yield markers once cloud external G4 disappears
            if ext_g4 is None and self._yielded_external_eps:
                self._yielded_external_eps.clear()
                changed_clear = False
                for s in self._config.get('slots', []):
                    if s.get('last_status') == '云端已有外部 G4 避让':
                        s['last_status'] = ''
                        changed_clear = True
                if changed_clear:
                    self._save_locked()

            # 2. Check active scheduled attempt lifecycle
            if self._active is not None:
                act = self._active
                slot = self._find_slot_locked(act['slot_id'])
                if ext_g4 is not None and mgr_state == 'starting' and 'allocated' not in ((mgr_status.get('stages')) or {}):
                    if slot is not None:
                        slot['last_attempt_window_key'] = ''
                        slot['last_status'] = '云端已有外部 G4 避让'
                    if ext_key not in self._yielded_external_eps:
                        self._yielded_external_eps.add(ext_key)
                        self._add_history_locked(
                            act['slot_id'], act['label'], 'stopped',
                            '检测到云端已存在外部 G4 实例 (%s)，已自动暂停定时排队，请点击横幅「一键接管并部署 DeepSeek」或释放后恢复' % ext_disp,
                        )
                    self._save_locked()
                    self._active = None
                    stop_for_ext_reason = '检测到云端已有外部活跃 G4，暂停排队避让'
                elif ready and not act.get('notified_ready'):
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
                        err = str(mgr_status.get('last_error') or '').strip()
                        last_stop = mgr_status.get('last_stop') or {}
                        stop_reason = str(last_stop.get('reason') or '').strip()
                        is_manual_cancel = (not err) and any(
                            tok in stop_reason.lower() for tok in ('manual', 'console', 'tray', '取消', '手动')
                        )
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
                        elif is_manual_cancel:
                            slot['last_attempt_window_key'] = act['window_key']
                            slot['last_status'] = '已手动取消'
                            self._add_history_locked(
                                act['slot_id'], act['label'], 'stopped',
                                '用户手动取消排队，已暂停本窗口自动抢卡（可点「立即重抢」恢复）',
                            )
                            self._save_locked()
                        else:
                            detail = err or stop_reason or '已取消/失败'
                            slot['last_attempt_window_key'] = act['window_key']
                            slot['last_status'] = ('已中止: ' + detail)[:36]
                            self._add_history_locked(act['slot_id'], act['label'], 'stopped', '定时抢卡中止：' + detail[:120])
                            self._save_locked()
                    self._active = None

            # 3. Trigger eligible window when GPU is off (wait for initial cloud scan; auto-yield on external G4)
            if (
                self._active is None
                and self._config.get('enabled', True)
                and mgr_state == 'off'
                and not self._cloud_scan_pending()
                and time.time() >= float(getattr(self.mgr, 'fail_until', 0.0))
            ):
                skip_today = bool(self._config.get('skip_remaining_today', True))
                daily_date = str(self._config.get('daily_grabbed_date') or '')
                bp = str(self._config.get('backoff_profile') or 'gentle')
                bp_label = BACKOFF_LABELS.get(bp, bp)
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
                    if ext_g4 is not None:
                        if slot.get('last_status') != '云端已有外部 G4 避让' or ext_key not in self._yielded_external_eps:
                            slot['last_status'] = '云端已有外部 G4 避让'
                            if ext_key not in self._yielded_external_eps:
                                self._yielded_external_eps.add(ext_key)
                                self._add_history_locked(
                                    slot['id'], slot.get('label') or '定时抢卡', 'stopped',
                                    '检测到云端已存在外部 G4 实例 (%s)，定时抢卡已自动避让，可点击顶部横幅一键接管部署' % ext_disp,
                                )
                            self._save_locked()
                        break
                    hold_min = int(self._config.get('warmup_hold_min', 30))
                    started = self.mgr.start_scheduled(
                        queue_timeout_s=ev['remaining_s'],
                        backoff_profile=bp,
                        warmup_hold_min=hold_min,
                        slot_label=slot.get('label') or '定时抢卡',
                    )
                    if started:
                        sid = slot['id']
                        self._active = {
                            'slot_id': sid,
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
                        if self._restart_resume_window_keys.get(sid) == ev['window_key']:
                            self._restart_resume_window_keys.pop(sid, None)
                            self._add_history_locked(
                                sid, self._active['label'], 'resume',
                                '检测到控制台重启，自动恢复窗口 %s–%s（%s）继续抢 G4' % (slot['start_time'], slot['end_time'], bp_label),
                            )
                        elif sid in self._hot_reload_ids:
                            self._hot_reload_ids.discard(sid)
                            self._add_history_locked(
                                sid, self._active['label'], 'resume',
                                '已按新节奏「%s」恢复窗口 %s–%s 排队抢 G4（复用原请求 ID）' % (bp_label, slot['start_time'], slot['end_time']),
                            )
                        elif sid in self._manual_retry_ids:
                            self._manual_retry_ids.discard(sid)
                            self._add_history_locked(
                                sid, self._active['label'], 'resume',
                                '用户点击立即重抢，恢复窗口 %s–%s（%s）排队抢 G4' % (slot['start_time'], slot['end_time'], bp_label),
                            )
                        else:
                            self._restart_resume_window_keys.pop(sid, None)
                            self._add_history_locked(
                                sid, self._active['label'], 'start',
                                '进入定时窗口 %s–%s，开始按「%s」节奏排队抢 G4' % (slot['start_time'], slot['end_time'], bp_label),
                            )
                        self._save_locked()
                        self.log_fn('scheduler: started slot %s (%s-%s, profile=%s, remaining=%.0fs)' % (
                            self._active['label'], slot['start_time'], slot['end_time'], bp, ev['remaining_s']
                        ))
                    break

        if stop_for_ext_reason:
            self._request_mgr_stop(stop_for_ext_reason)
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
