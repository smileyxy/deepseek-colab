"""PushPlus message push notification client, 0600 private token storage, and minimalist Style-2 HTML card renderer.

Pure Python stdlib (no third-party packages). Works identically in desktop mode and headless `llm.py serve` mode.
"""
import html
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

from core import auth as auth_mod
from core import time_utils

PUSHPLUS_ENDPOINT = 'https://www.pushplus.plus/send'
PUSHPLUS_TOKEN_FILE_NAME = 'pushplus_token'

VALID_CHANNELS = ('wechat', 'webhook', 'cp', 'mail')
CHANNEL_LABELS = {
    'wechat': '微信公众号',
    'webhook': 'Webhook 群机器人',
    'cp': '企业微信应用',
    'mail': '邮件',
}

EVENT_ORDER = (
    'allocated',
    'stopped',
    'ready',
    'failed',
    'external_g4',
    'low_ram',
    'schedule_end',
)

EVENT_LABELS = {
    'allocated': '抢到 / 接管 G4',
    'stopped': '退租释放',
    'ready': '模型就绪',
    'failed': '异常 / 崩溃 / 退租未确认',
    'external_g4': '发现外部 G4',
    'low_ram': 'VM 低内存预警',
    'schedule_end': '定时时段结束未抢到',
}

# Default: only enable Allocated (grab/adopt G4) and Stopped (release + CU summary) to avoid noise.
DEFAULT_EVENTS = {
    'allocated': True,
    'stopped': True,
    'ready': False,
    'failed': False,
    'external_g4': False,
    'low_ram': False,
    'schedule_end': False,
}

_EVENT_STYLE = {
    'allocated': ('已分配', '#1D4ED8'),
    'stopped': ('已释放', '#0F766E'),
    'ready': ('已就绪', '#0F766E'),
    'failed': ('需关注', '#B91C1C'),
    'external_g4': ('已避让', '#92400E'),
    'low_ram': ('内存偏低', '#92400E'),
    'schedule_end': ('时段结束', '#516071'),
    'test': ('连通测试', '#1D4ED8'),
}

_TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{8,128}$')
_TOPIC_RE = re.compile(r'^[A-Za-z0-9_.-]{0,64}$')
_WEBHOOK_RE = re.compile(r'^[A-Za-z0-9_.-]{0,64}$')
_WIN_PATH_RE = re.compile(r'[A-Za-z]:\\(?:[^\s"\'<>|]+\\)*[^\s"\'<>|]+')
_POSIX_HOME_RE = re.compile(r'(?:/Users/|/home/)[^\s"\'<>]+')


def mask_token(raw):
    s = str(raw or '').strip()
    if not s:
        return ''
    if len(s) <= 10:
        return s[:3] + '...' + s[-2:]
    return s[:6] + '...' + s[-4:]


def normalize_channel(raw):
    ch = str(raw or 'wechat').strip().lower()
    if not ch:
        return 'wechat'
    if ch not in VALID_CHANNELS:
        raise ValueError('推送渠道无效，仅支持：wechat / webhook / cp / mail')
    return ch


def normalize_topic(raw):
    t = str(raw or '').strip()
    if not _TOPIC_RE.match(t):
        raise ValueError('群组编码（topic）格式无效：仅支持字母、数字、下划线、点或连字符（最长 64 位）')
    return t


def normalize_webhook(raw):
    w = str(raw or '').strip()
    if not _WEBHOOK_RE.match(w):
        raise ValueError('Webhook 编码格式无效：仅支持字母、数字、下划线、点或连字符（最长 64 位）')
    return w


def normalize_events(raw):
    out = dict(DEFAULT_EVENTS)
    if isinstance(raw, dict):
        for k in EVENT_ORDER:
            if k in raw:
                out[k] = bool(raw[k])
    return out


def pushplus_token_path(state_dir):
    return os.path.join(state_dir, PUSHPLUS_TOKEN_FILE_NAME)


def _read_private_token(path):
    if not path or not os.path.isfile(path):
        return ''
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return f.read().strip()
    except OSError:
        return ''


def get_pushplus_token(state_dir):
    """Return (token, source) where source is 'env', 'file', or 'none'. Explicit env wins."""
    env_tok = (os.environ.get('PUSHPLUS_TOKEN') or '').strip()
    if env_tok:
        return env_tok, 'env'
    file_tok = _read_private_token(pushplus_token_path(state_dir))
    if file_tok:
        return file_tok, 'file'
    return '', 'none'


def save_pushplus_token(state_dir, raw_token):
    """Atomically persist or clear 0600 PushPlus token under state_dir (never stored in settings.json)."""
    tok = str(raw_token or '').strip()
    path = pushplus_token_path(state_dir)
    if not tok:
        if os.path.isfile(path):
            try:
                os.remove(path)
            except OSError:
                pass
        return token_status(state_dir)
    if not _TOKEN_RE.match(tok):
        raise ValueError('PushPlus Token 格式无效：应为 8-128 位字母/数字/下划线/连字符，且不能包含空格')
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    tmp = '%s.%d.tmp' % (path, os.getpid())
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write((tok + '\n').encode('utf-8'))
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise
    return token_status(state_dir)


def token_status(state_dir):
    tok, source = get_pushplus_token(state_dir)
    file_tok = _read_private_token(pushplus_token_path(state_dir))
    return {
        'configured': bool(tok),
        'source': source,
        'masked': mask_token(tok),
        'file_configured': bool(file_tok),
    }


def _sanitize_text(text, extra_secrets=(), max_len=140):
    s = str(text or '').strip()
    if not s:
        return ''
    s = auth_mod.redact_secrets(s, extra_secrets=extra_secrets)
    s = _WIN_PATH_RE.sub('[local-path]', s)
    s = _POSIX_HOME_RE.sub('[local-path]', s)
    s = re.sub(r'\s+', ' ', s).strip()
    if max_len and len(s) > max_len:
        s = s[: max_len - 1].rstrip() + '…'
    return s


def _short_beijing_time(ts=None):
    full = time_utils.format_beijing(ts)
    # "YYYY-MM-DD HH:MM:SS" -> "MM-DD HH:MM:SS" for crisp card density
    return full[5:] if len(full) >= 19 and full[4] == '-' else full


def _fmt_duration(seconds):
    try:
        sec = max(0, int(round(float(seconds))))
    except (TypeError, ValueError):
        return '--'
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    if h > 0:
        return '%02d:%02d:%02d' % (h, m, s)
    return '%02d:%02d' % (m, s)


def render_card_html(event_key, title, rows, badge=None, accent=None, extra_secrets=()):
    """Render minimalist Style-2 left-bar inset HTML card (WeChat WebView safe inline styles)."""
    def_badge, def_accent = _EVENT_STYLE.get(event_key, ('通知', '#1D4ED8'))
    badge_txt = html.escape(_sanitize_text(badge or def_badge, extra_secrets=extra_secrets, max_len=24), quote=True)
    accent_hex = accent or def_accent
    title_txt = html.escape(_sanitize_text(title or 'DeepSeek-Colab 通知', extra_secrets=extra_secrets, max_len=64), quote=True)

    tr_parts = []
    clean_rows = [(k, v) for (k, v) in (rows or []) if str(k or '').strip() and str(v or '').strip()]
    for k, v in clean_rows[:5]:
        k_esc = html.escape(_sanitize_text(k, extra_secrets=extra_secrets, max_len=20), quote=True)
        v_esc = html.escape(_sanitize_text(v, extra_secrets=extra_secrets, max_len=96), quote=True)
        tr_parts.append(
            '<tr>'
            '<td style="padding:3px 10px 3px 0;color:#64748B;font-size:12px;line-height:1.5;white-space:nowrap;vertical-align:top;">%s</td>'
            '<td style="padding:3px 0;color:#141B24;font-size:12px;font-weight:500;line-height:1.5;text-align:right;font-variant-numeric:tabular-nums;word-break:break-word;">%s</td>'
            '</tr>' % (k_esc, v_esc)
        )

    table_html = (
        '<div style="margin-top:8px;padding:8px 10px;background:#F8FAFC;border-radius:6px;">'
        '<table style="width:100%%;border-collapse:collapse;border-spacing:0;">%s</table>'
        '</div>' % ''.join(tr_parts)
    ) if tr_parts else ''

    return (
        '<div style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',\'PingFang SC\',\'Microsoft YaHei\',sans-serif;'
        'border-left:3px solid %s;padding:2px 0 2px 11px;color:#141B24;">'
        '<div style="font-size:11px;font-weight:600;color:%s;line-height:1.4;margin-bottom:2px;">'
        '<span style="display:inline-block;width:6px;height:6px;border-radius:999px;background:%s;vertical-align:middle;margin-right:6px;"></span>'
        '<span style="vertical-align:middle;">DeepSeek-Colab · %s</span>'
        '</div>'
        '<div style="font-size:14px;font-weight:600;color:#0F172A;line-height:1.35;">%s</div>'
        '%s'
        '</div>'
    ) % (accent_hex, accent_hex, accent_hex, badge_txt, title_txt, table_html)


def build_event_card(event_key, title, message='', meta=None, extra_secrets=()):
    """Build clean (push_title, html_content) for a specific DeepSeek-Colab event using Style-2 card."""
    m = meta if isinstance(meta, dict) else {}
    now_str = _short_beijing_time(m.get('ts'))
    rows = []

    if event_key == 'allocated':
        card_title = title or '已抢到 G4 显卡'
        src = str(m.get('source') or '').strip()
        cfg = str(m.get('config') or '').strip()
        alloc_s = m.get('alloc_s')
        adopted = bool(m.get('adopted'))
        if src:
            rows.append(('来源', src))
        if cfg:
            rows.append(('配置', cfg))
        if adopted:
            rows.append(('进度', '已接管，正在部署模型'))
        elif alloc_s is not None:
            try:
                rows.append(('耗时', '%d 秒（约 4 分钟后就绪）' % max(0, int(round(float(alloc_s))))))
            except (TypeError, ValueError):
                pass
        if not rows and message:
            rows.append(('详情', message))
        rows.append(('时间', now_str))
        push_title = 'DeepSeek-Colab · %s' % _sanitize_text(card_title, extra_secrets=extra_secrets, max_len=48)
        return push_title, render_card_html('allocated', card_title, rows, extra_secrets=extra_secrets)

    if event_key == 'stopped':
        card_title = title or 'G4 已退租停止计费'
        reason = str(m.get('reason') or '').strip()
        ran_s = m.get('ran_s')
        cu = m.get('cu')
        bal = m.get('balance')
        if reason:
            rows.append(('原因', reason))
        if ran_s is not None:
            rows.append(('时长', _fmt_duration(ran_s)))
        if cu is not None:
            try:
                est_txt = '%.2f CU' % float(cu)
                if bal is not None:
                    est_txt += '（余额 %.2f CU）' % float(bal)
                rows.append(('估算', est_txt))
            except (TypeError, ValueError):
                pass
        if not rows and message:
            rows.append(('详情', message))
        rows.append(('时间', now_str))
        push_title = 'DeepSeek-Colab · %s' % _sanitize_text(card_title, extra_secrets=extra_secrets, max_len=48)
        return push_title, render_card_html('stopped', card_title, rows, extra_secrets=extra_secrets)

    if event_key == 'ready':
        card_title = title or 'G4 模型已就绪'
        cfg = str(m.get('config') or '').strip()
        boot_s = m.get('boot_s')
        src = str(m.get('source') or '').strip()
        if src:
            rows.append(('来源', src))
        if cfg:
            rows.append(('配置', cfg))
        if boot_s is not None:
            rows.append(('耗时', _fmt_duration(boot_s)))
        if not rows and message:
            rows.append(('详情', message))
        rows.append(('时间', now_str))
        push_title = 'DeepSeek-Colab · %s' % _sanitize_text(card_title, extra_secrets=extra_secrets, max_len=48)
        return push_title, render_card_html('ready', card_title, rows, extra_secrets=extra_secrets)

    if event_key == 'failed':
        card_title = title or 'G4 运行异常'
        reason = str(m.get('reason') or '').strip()
        uptime_s = m.get('uptime_s')
        action = str(m.get('action') or '').strip()
        if reason:
            rows.append(('原因', reason))
        if uptime_s is not None:
            rows.append(('运行', _fmt_duration(uptime_s)))
        if action:
            rows.append(('处置', action))
        if not rows and message:
            rows.append(('详情', message))
        rows.append(('时间', now_str))
        push_title = 'DeepSeek-Colab · %s' % _sanitize_text(card_title, extra_secrets=extra_secrets, max_len=48)
        return push_title, render_card_html('failed', card_title, rows, extra_secrets=extra_secrets)

    if event_key == 'external_g4':
        card_title = title or '检测到外部活跃 G4'
        disp = str(m.get('display') or '云端 G4 实例').strip()
        rows.append(('实例', disp))
        rows.append(('策略', '已暂停定时抢卡避让'))
        rows.append(('操作', '前往控制台一键接管或释放'))
        rows.append(('时间', now_str))
        push_title = 'DeepSeek-Colab · %s' % _sanitize_text(card_title, extra_secrets=extra_secrets, max_len=48)
        return push_title, render_card_html('external_g4', card_title, rows, extra_secrets=extra_secrets)

    if event_key == 'low_ram':
        crit = bool(m.get('critical'))
        card_title = title or ('VM 内存严重告急' if crit else 'VM 可用内存偏低')
        avail = m.get('avail_gib')
        total = m.get('total_gib')
        shmem = m.get('shmem_gib')
        mlocked = m.get('mlocked_gib')
        if avail is not None:
            try:
                avail_s = '%.2f GiB' % float(avail)
                if total is not None:
                    avail_s += ' / %.1f GiB' % float(total)
                rows.append(('可用', avail_s))
            except (TypeError, ValueError):
                pass
        if shmem is not None or mlocked is not None:
            parts = []
            if shmem is not None:
                parts.append('shmem %s GiB' % shmem)
            if mlocked is not None:
                parts.append('mlock %s GiB' % mlocked)
            rows.append(('占用', ' · '.join(parts)))
        rows.append(('状态', '已保存诊断快照，防 OOM 监控中' if crit else '持续监控中，请留意长上下文'))
        rows.append(('时间', now_str))
        accent = '#B91C1C' if crit else '#92400E'
        badge = '内存告急' if crit else '内存偏低'
        push_title = 'DeepSeek-Colab · %s' % _sanitize_text(card_title, extra_secrets=extra_secrets, max_len=48)
        return push_title, render_card_html('low_ram', card_title, rows, badge=badge, accent=accent, extra_secrets=extra_secrets)

    if event_key == 'schedule_end':
        card_title = title or '定时抢卡时段结束'
        slot_label = str(m.get('slot_label') or '').strip()
        if slot_label:
            rows.append(('时段', slot_label))
        rows.append(('结果', '未遇空闲 G4，已自动停抢'))
        rows.append(('开销', '0.00 CU'))
        rows.append(('时间', now_str))
        push_title = 'DeepSeek-Colab · %s' % _sanitize_text(card_title, extra_secrets=extra_secrets, max_len=48)
        return push_title, render_card_html('schedule_end', card_title, rows, extra_secrets=extra_secrets)

    if event_key == 'test':
        card_title = title or 'PushPlus 推送连通成功'
        ch = str(m.get('channel') or 'wechat')
        ch_lbl = CHANNEL_LABELS.get(ch, ch)
        topic = str(m.get('topic') or '').strip()
        ev_map = normalize_events(m.get('events'))
        on_names = [EVENT_LABELS[k] for k in EVENT_ORDER if ev_map.get(k)]
        rows.append(('渠道', ch_lbl + ((' · 群组 ' + topic) if topic else ' · 个人推送')))
        rows.append(('已订阅', '、'.join(on_names) if on_names else '尚未勾选事件'))
        rows.append(('模板', '左侧色条轻卡（极简）'))
        rows.append(('时间', now_str))
        push_title = 'DeepSeek-Colab · 推送连通测试'
        return push_title, render_card_html('test', card_title, rows, extra_secrets=extra_secrets)

    # Generic fallback
    card_title = title or 'DeepSeek-Colab 通知'
    if message:
        rows.append(('详情', message))
    rows.append(('时间', now_str))
    push_title = 'DeepSeek-Colab · %s' % _sanitize_text(card_title, extra_secrets=extra_secrets, max_len=48)
    return push_title, render_card_html(event_key, card_title, rows, extra_secrets=extra_secrets)


def send_pushplus(
    token,
    title,
    content,
    channel='wechat',
    topic='',
    webhook='',
    template='html',
    timeout=8.0,
    endpoint=PUSHPLUS_ENDPOINT,
    urlopen_fn=None,
):
    """Send a single PushPlus message. Returns dict {ok, code, message, retryable} without ever leaking token."""
    tok = str(token or '').strip()
    if not tok:
        return {'ok': False, 'code': 0, 'message': '请先填写或保存 PushPlus Token', 'retryable': False}
    if not _TOKEN_RE.match(tok):
        return {'ok': False, 'code': 0, 'message': 'PushPlus Token 格式无效，请检查是否包含多余空格', 'retryable': False}
    try:
        ch = normalize_channel(channel)
        tp = normalize_topic(topic)
        wh = normalize_webhook(webhook)
    except ValueError as exc:
        return {'ok': False, 'code': 0, 'message': str(exc), 'retryable': False}

    payload = {
        'token': tok,
        'title': _sanitize_text(title, extra_secrets=(tok,), max_len=80) or 'DeepSeek-Colab 通知',
        'content': str(content or ''),
        'template': str(template or 'html'),
        'channel': ch,
    }
    if tp:
        payload['topic'] = tp
    if ch == 'webhook' and wh:
        payload['webhook'] = wh

    body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            'Content-Type': 'application/json; charset=utf-8',
            'Accept': 'application/json',
            'User-Agent': 'deepseek-colab/1.0',
        },
        method='POST',
    )
    opener = urlopen_fn or urllib.request.urlopen
    try:
        with opener(req, timeout=float(timeout)) as resp:
            raw = resp.read(65536).decode('utf-8', 'replace')
            http_status = int(getattr(resp, 'status', 200) or 200)
        try:
            data = json.loads(raw)
        except ValueError:
            return {
                'ok': False,
                'code': http_status,
                'message': 'PushPlus 返回非 JSON 响应（HTTP %d）' % http_status,
                'retryable': http_status >= 500,
            }
        code = int(data.get('code') or 0)
        raw_msg = _sanitize_text(data.get('msg') or data.get('message') or '', extra_secrets=(tok,), max_len=120)
        if code == 200:
            return {'ok': True, 'code': 200, 'message': 'PushPlus 推送成功', 'retryable': False}
        if code in (900, 901, 902):
            return {
                'ok': False,
                'code': code,
                'message': 'PushPlus Token 无效或用户未关注公众号（code=%d%s）' % (code, ('：' + raw_msg) if raw_msg else ''),
                'retryable': False,
            }
        retryable = code in (500, 502, 503, 504)
        return {
            'ok': False,
            'code': code,
            'message': 'PushPlus 返回失败（code=%d%s）' % (code, ('：' + raw_msg) if raw_msg else ''),
            'retryable': retryable,
        }
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, 'code', 0) or 0)
        retryable = code >= 500 or code == 429
        return {
            'ok': False,
            'code': code,
            'message': 'PushPlus 接口返回 HTTP %d' % code,
            'retryable': retryable,
        }
    except Exception as exc:
        return {
            'ok': False,
            'code': 0,
            'message': '无法连接 PushPlus 服务（%s）' % type(exc).__name__,
            'retryable': True,
        }


class PushPlusDispatcher:
    """Async non-blocking PushPlus event dispatcher with dedup cooldown and live status tracking."""

    def __init__(
        self,
        state_dir_fn,
        get_settings_fn,
        log_fn=None,
        urlopen_fn=None,
        sleep_fn=None,
        endpoint=PUSHPLUS_ENDPOINT,
    ):
        self._state_dir_fn = state_dir_fn
        self._get_settings_fn = get_settings_fn
        self._log_fn = log_fn or (lambda msg: None)
        self._urlopen_fn = urlopen_fn
        self._sleep_fn = sleep_fn or time.sleep
        self._endpoint = endpoint
        self._lock = threading.Lock()
        self._last = None
        self._dedup_ts = {}

    def _state_dir(self):
        return self._state_dir_fn() if callable(self._state_dir_fn) else str(self._state_dir_fn)

    def _cfg(self):
        cfg = self._get_settings_fn() if callable(self._get_settings_fn) else {}
        cfg = cfg if isinstance(cfg, dict) else {}
        try:
            ch = normalize_channel(cfg.get('pushplus_channel') or 'wechat')
        except ValueError:
            ch = 'wechat'
        try:
            tp = normalize_topic(cfg.get('pushplus_topic') or '')
        except ValueError:
            tp = ''
        try:
            wh = normalize_webhook(cfg.get('pushplus_webhook') or '')
        except ValueError:
            wh = ''
        return {
            'enabled': bool(cfg.get('pushplus_enabled', False)),
            'channel': ch,
            'topic': tp,
            'webhook': wh,
            'events': normalize_events(cfg.get('pushplus_events')),
        }

    def status(self):
        cfg = self._cfg()
        ts = token_status(self._state_dir())
        with self._lock:
            last_copy = dict(self._last) if self._last is not None else None
        return {
            'enabled': cfg['enabled'],
            'configured': ts['configured'],
            'source': ts['source'],
            'masked': ts['masked'],
            'file_configured': ts['file_configured'],
            'channel': cfg['channel'],
            'topic': cfg['topic'],
            'webhook': cfg['webhook'],
            'events': cfg['events'],
            'last': last_copy,
        }

    def _record_last(self, event_key, ok, message, code=0):
        with self._lock:
            self._last = {
                'event': str(event_key or ''),
                'ok': bool(ok),
                'code': int(code or 0),
                'message': str(message or '')[:140],
                'at': time_utils.format_beijing(),
            }

    def dispatch_async(self, event_key, title, message='', meta=None, force=False, dedup_key=None):
        """Queue a non-blocking PushPlus send if enabled and subscribed for event_key. Returns True if scheduled."""
        ev = str(event_key or '').strip()
        if not ev:
            return False
        cfg = self._cfg()
        if not force:
            if not cfg['enabled']:
                return False
            if ev not in cfg['events'] or not cfg['events'].get(ev, False):
                return False
        tok, _ = get_pushplus_token(self._state_dir())
        if not tok:
            return False

        if not force:
            cooldown = 300.0 if ev == 'low_ram' else 15.0
            dkey = (ev, str(dedup_key if dedup_key is not None else title))
            now_m = time.monotonic()
            with self._lock:
                prev = self._dedup_ts.get(dkey, 0.0)
                if prev and (now_m - prev) < cooldown:
                    return False
                self._dedup_ts[dkey] = now_m
                if len(self._dedup_ts) > 128:
                    cutoff = now_m - 600.0
                    self._dedup_ts = {k: v for k, v in self._dedup_ts.items() if v >= cutoff}

        push_title, card_html = build_event_card(ev, title, message=message, meta=meta, extra_secrets=(tok,))

        def _worker():
            res = send_pushplus(
                token=tok,
                title=push_title,
                content=card_html,
                channel=cfg['channel'],
                topic=cfg['topic'],
                webhook=cfg['webhook'],
                template='html',
                timeout=8.0,
                endpoint=self._endpoint,
                urlopen_fn=self._urlopen_fn,
            )
            if (not res.get('ok')) and res.get('retryable'):
                try:
                    self._sleep_fn(1.5)
                except Exception:
                    pass
                res = send_pushplus(
                    token=tok,
                    title=push_title,
                    content=card_html,
                    channel=cfg['channel'],
                    topic=cfg['topic'],
                    webhook=cfg['webhook'],
                    template='html',
                    timeout=8.0,
                    endpoint=self._endpoint,
                    urlopen_fn=self._urlopen_fn,
                )
            self._record_last(ev, res.get('ok'), res.get('message'), res.get('code', 0))
            if not res.get('ok'):
                self._log_fn('pushplus warn (%s): %s' % (ev, res.get('message')))

        threading.Thread(target=_worker, daemon=True).start()
        return True

    def send_test(self, candidate_token='', channel=None, topic=None, webhook=None, events=None):
        """Synchronous test send using candidate or saved token; returns {ok, code, message, pushplus}."""
        tok = str(candidate_token or '').strip()
        if not tok:
            tok, _ = get_pushplus_token(self._state_dir())
        if not tok:
            return {
                'ok': False,
                'code': 0,
                'message': '请先输入或保存 PushPlus Token 再测试',
                'pushplus': self.status(),
            }
        cfg = self._cfg()
        try:
            ch = normalize_channel(cfg['channel'] if channel is None else channel)
            tp = normalize_topic(cfg['topic'] if topic is None else topic)
            wh = normalize_webhook(cfg['webhook'] if webhook is None else webhook)
        except ValueError as exc:
            return {'ok': False, 'code': 0, 'message': str(exc), 'pushplus': self.status()}
        ev_map = normalize_events(cfg['events'] if events is None else events)

        push_title, card_html = build_event_card(
            'test',
            'PushPlus 推送连通成功',
            meta={'channel': ch, 'topic': tp, 'events': ev_map},
            extra_secrets=(tok,),
        )
        res = send_pushplus(
            token=tok,
            title=push_title,
            content=card_html,
            channel=ch,
            topic=tp,
            webhook=wh,
            template='html',
            timeout=10.0,
            endpoint=self._endpoint,
            urlopen_fn=self._urlopen_fn,
        )
        self._record_last('test', res.get('ok'), res.get('message'), res.get('code', 0))
        if res.get('ok'):
            msg = '测试卡片已发送至 PushPlus（%s），请查收微信/目标渠道' % CHANNEL_LABELS.get(ch, ch)
        else:
            msg = str(res.get('message') or '发送失败')
        return {
            'ok': bool(res.get('ok')),
            'code': int(res.get('code') or 0),
            'message': msg,
            'pushplus': self.status(),
        }
