#!/usr/bin/env python3
"""Runs DeepSeek-V4.1-Flash (1214 default + 1017 preserved) on a Google Colab G4 behind an authenticated OpenAI-compatible gateway."""
import sys

if sys.version_info < (3, 9):
    sys.exit('llm.py needs Python 3.9 or newer (this is %d.%d)' % sys.version_info[:2])
import hmac, http.client, io, json, os, queue, re, secrets, shlex, shutil, signal, socket, socketserver, subprocess, tarfile
import threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.realpath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if os.path.join(ROOT, 'vm') not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, 'vm'))

import models as vm_models
from core import accel as accel_mod
from core import allocator as g4_allocator
from core import auth as auth_mod
from core import colab_auth as colab_auth_mod
from core import gateway as admin_gw
from core import headless_keyring
from core import inference_queue as iq_mod
from core import ledger as ledger_mod
from core import live_throughput as lt_mod
from core import power_guard
from core import pushplus as pushplus_mod
from core import scheduler as scheduler_mod
from core import time_utils
from core import tunnel as tunnel_mod
from core import watchdog as wd_mod

headless_keyring.enable_headless_keyring_env()

USAGE = '''usage: python3 llm.py COMMAND [OPTIONS]
  up            set up on first use, start the G4 GPU and print the endpoint
  down          stop the GPU and the local endpoint (--all also stops foreground serve)
  status        endpoint state, Colab balance, orphans, and session
  watch         live view: GPU on or off, idle countdown to the auto-stop, cost so far
  settings      change the saved defaults (model 1214/1017, Engram, vision, DSpark, effort, idle/hard stop)
  desktop       launch the Windows native tray + WebView2 desktop console
  key ...       manage keys: list | add LABEL [--no-cold-start] [--rpm N] | revoke ID | admin-rotate
  tunnel ...    manage Cloudflare Tunnel: on [--mode gateway|vm] | off | status | config --domain D [--token-stdin]
  auth ...      portable headless OAuth2 bundle: export FILE | import FILE
  ask TEXT      send one question and stream the answer (--max for reasoning effort max)
  opencode ...  start opencode with this endpoint configured; arguments go to opencode
  logs          local log plus the GPU's boot timeline and server log
  setup         install and log in only, start nothing
  serve         run the unified gateway in the foreground (Ctrl+C stops the GPU too)
options for up: --model 1214|1017  --engram full|compact|lite  --fast  --no-vision  --no-draft  --censored  --no-wait
env: LLM_MODEL_GEN (1214|1017) LLM_ENGRAM_MODE (full|compact|lite) LLM_DRAFT (0|1) LLM_IMAGES (0|1) LLM_CONTEXT
     LLM_PROFILE (default|fast) LLM_PORT (18080) LLM_BIND (127.0.0.1) LLM_ADMIN_KEY LLM_ALLOWED_HOSTS LLM_TRUST_PROXY
     LLM_IDLE_MIN (10) LLM_MAX_HOURS (6) LLM_MIN_BALANCE (5) LLM_QUEUE_TIMEOUT_MIN (30) LLM_BUILD_CACHE (1)
     CF_TUNNEL_DOMAIN CF_TUNNEL_TOKEN HF_TOKEN LLM_YES=1 LLM_SESSION LLM_COLAB LLM_STATE LLM_VM_DIR'''

IS_WIN = os.name == 'nt'
STATE = os.path.abspath(os.environ.get('LLM_STATE') or os.path.join(ROOT, 'state'))
KEY_FILE, SSH_KEY = os.path.join(STATE, 'api_key'), os.path.join(STATE, 'id_ed25519')
SESSION, LOCK, LOG = (os.path.join(STATE, f) for f in ('session.json', 'serve.lock', 'llm.log'))
SETTINGS_FILE = os.path.join(STATE, 'settings.json')
CACHE_DIR = os.path.join(STATE, 'cache')
BUILD_CACHE_TGZ = os.path.join(CACHE_DIR, 'llama-b11963-sm120.tgz')
BUILD_CACHE_SHA = os.path.join(CACHE_DIR, 'llama-b11963-sm120.sha256')
VM_DIR = os.path.abspath(os.environ.get('LLM_VM_DIR') or os.path.join(ROOT, 'vm'))
DEFAULTS = {
    'model_gen': '1214',
    'engram_mode': 'full',
    'images': True,
    'draft': True,
    'context': 262144,
    'effort': '50',
    'idle_enabled': True,
    'idle_min': 10,
    'max_hours': 6,
    'uncensor': True,
    'queue_timeout_min': 30,
    'build_cache': True,
    'build_cache_url': '',
    'tunnel_mode': 'gateway',
    'stop_on_sleep': True,
    'notify_enabled': True,
    'notify_sound': True,
    'pushplus_enabled': False,
    'pushplus_channel': 'wechat',
    'pushplus_topic': '',
    'pushplus_webhook': '',
    'pushplus_events': dict(pushplus_mod.DEFAULT_EVENTS),
    'log_retention_days': 7,
    'close_action': 'tray',
}


def load_settings():
    try:
        with open(SETTINGS_FILE, 'r', encoding='utf-8') as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = {}
    out = dict(DEFAULTS, **{k: v for k, v in saved.items() if k in DEFAULTS}) if isinstance(saved, dict) else dict(DEFAULTS)
    out['pushplus_events'] = pushplus_mod.normalize_events(out.get('pushplus_events'))
    return out


def save_settings_dict(updates):
    """Validate and atomically persist updated settings, refreshing module globals and live watchdogs."""
    global IDLE_MIN, MAX_HOURS, QUEUE_TIMEOUT_MIN
    cur = load_settings()
    wd_changed = False
    log_ret_changed = False
    for k, v in (updates or {}).items():
        if k not in DEFAULTS:
            continue
        if k == 'model_gen':
            if str(v) not in vm_models.VALID_GENS:
                raise ValueError('model_gen must be 1214 or 1017')
            cur[k] = str(v)
        elif k == 'engram_mode':
            if str(v) not in vm_models.VALID_ENGRAM_MODES:
                raise ValueError('engram_mode must be full, compact, or lite')
            cur[k] = str(v)
        elif k == 'context':
            cv = context_value(v)
            if not cv:
                raise ValueError('context must be 4096-262144 or 32K/64K/131K/262K')
            cur[k] = cv
        elif k == 'effort':
            ev = effort_value(v)
            if not ev:
                raise ValueError('effort must be 1-100, low, high, or max')
            cur[k] = ev
        elif k == 'idle_enabled':
            nv_b = bool(v)
            if nv_b != bool(cur.get('idle_enabled', True)):
                wd_changed = True
            cur[k] = nv_b
        elif k == 'idle_min':
            nv0 = number(v, 0, 720)
            if nv0 is None:
                raise ValueError('idle_min must be 1-720 (or 0 to disable)')
            if nv0 == 0:
                cur['idle_enabled'] = False
                cur['idle_min'] = max(1, int(cur.get('idle_min') or 10))
                wd_changed = True
            else:
                if nv0 != cur.get('idle_min'):
                    wd_changed = True
                cur[k] = nv0
        elif k == 'max_hours':
            nv = number(v, 1, 24)
            if nv is None:
                raise ValueError('max_hours must be 1-24')
            if nv != cur.get('max_hours'):
                wd_changed = True
            cur[k] = nv
        elif k == 'queue_timeout_min':
            nv = number(v, 1, 180)
            if nv is None:
                raise ValueError('queue_timeout_min must be 1-180')
            cur[k] = nv
        elif k == 'tunnel_mode':
            if str(v) not in ('gateway', 'vm'):
                raise ValueError('tunnel_mode must be gateway or vm')
            cur[k] = str(v)
        elif k == 'close_action':
            if str(v) not in ('ask', 'tray', 'stop_exit', 'exit'):
                raise ValueError('close_action must be ask, tray, stop_exit, or exit')
            cur[k] = str(v)
        elif k == 'log_retention_days':
            nv = number(v, 1, 90)
            if nv is None:
                raise ValueError('log_retention_days must be 1-90')
            days = int(round(nv))
            if days != int(cur.get('log_retention_days') or 7):
                log_ret_changed = True
            cur[k] = days
        elif k == 'build_cache_url':
            raw_u = str(v or '').strip()
            accel_mod.normalize_cache_url(raw_u)
            cur[k] = raw_u
        elif k == 'pushplus_channel':
            cur[k] = pushplus_mod.normalize_channel(v)
        elif k == 'pushplus_topic':
            cur[k] = pushplus_mod.normalize_topic(v)
        elif k == 'pushplus_webhook':
            cur[k] = pushplus_mod.normalize_webhook(v)
        elif k == 'pushplus_events':
            cur[k] = pushplus_mod.normalize_events(v)
        elif k in ('images', 'draft', 'uncensor', 'build_cache', 'stop_on_sleep', 'notify_enabled', 'notify_sound', 'pushplus_enabled'):
            cur[k] = bool(v)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    tmp = '%s.%d.tmp' % (SETTINGS_FILE, os.getpid())
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(cur, f, indent=2, ensure_ascii=False)
    os.replace(tmp, SETTINGS_FILE)
    SETTINGS.clear()
    SETTINGS.update(cur)
    IDLE_MIN = float(os.environ.get('LLM_IDLE_MIN') or cur['idle_min'])
    MAX_HOURS = float(os.environ.get('LLM_MAX_HOURS') or cur['max_hours'])
    QUEUE_TIMEOUT_MIN = float(os.environ.get('LLM_QUEUE_TIMEOUT_MIN') or cur['queue_timeout_min'])
    if wd_changed and ACTIVE_MGR[0] is not None:
        push_vm_watchdog_overrides_async(ACTIVE_MGR[0])
    if log_ret_changed:
        try:
            prune_all_logs(cur.get('log_retention_days', 7))
        except Exception:
            pass
    return dict(cur)


def effective_idle_min():
    """Return effective idle timeout in minutes (0.0 means idle auto-stop disabled)."""
    env_val = os.environ.get('LLM_IDLE_MIN')
    if env_val is not None and str(env_val).strip() != '':
        try:
            return max(0.0, float(env_val))
        except ValueError:
            pass
    if not SETTINGS.get('idle_enabled', True):
        return 0.0
    return max(0.0, float(IDLE_MIN))


SETTINGS = load_settings()
NAME = os.environ.get('LLM_SESSION', 'llm-ds41')
PORT = int(os.environ.get('LLM_PORT', '18080'))
BIND = os.environ.get('LLM_BIND', '127.0.0.1')
HOST = BIND if BIND not in ('', '0.0.0.0', '::') else '127.0.0.1'
LOOPBACK = BIND in ('127.0.0.1', 'localhost', '::1')
IDLE_MIN = float(os.environ.get('LLM_IDLE_MIN') or SETTINGS['idle_min'])
MAX_HOURS = float(os.environ.get('LLM_MAX_HOURS') or SETTINGS['max_hours'])
QUEUE_TIMEOUT_MIN = float(os.environ.get('LLM_QUEUE_TIMEOUT_MIN') or SETTINGS['queue_timeout_min'])
MIN_BALANCE = float(os.environ.get('LLM_MIN_BALANCE', '5'))
TUNNEL_PORT = int(os.environ.get('LLM_TUNNEL_PORT', '0'))
POLL_S = float(os.environ.get('LLM_POLL_S', '15'))
HEALTH_S = min(1.0, POLL_S)
BOOT_TIMEOUT, FAIL_COOLDOWN, KEEPALIVE_S, MAX_BODY, UPSTREAM_TIMEOUT = 1500, 60, 5, 64 << 20, 3600
MAX_CONCURRENCY = max(1, int(os.environ.get('LLM_MAX_CONCURRENCY', '2')))
MAX_QUEUE = max(0, int(os.environ.get('LLM_MAX_QUEUE', '20')))
INFER_QUEUE_TIMEOUT_S = max(5.0, float(os.environ.get('LLM_INFER_QUEUE_TIMEOUT_S', '1200')))
SSE_KEEPALIVE_DELAY_S = max(0.0, float(os.environ.get('LLM_SSE_KEEPALIVE_DELAY_S', '8')))
SSE_KEEPALIVE_INTERVAL_S = max(1.0, float(os.environ.get('LLM_SSE_KEEPALIVE_INTERVAL_S', '15')))
LOOP_GUARD = os.environ.get('LLM_LOOP_GUARD', '1').strip().lower() not in ('0', 'false', 'off', 'no')
INFERENCE_PATHS = ('/v1/chat/completions', '/v1/completions', '/v1/embeddings', '/v1/responses')
COLAB_CLI = 'google-colab-cli>=0.8.1'
G4_CU_PER_HOUR = 8.9
# Preserved default layout table (1017 baseline; active generation layouts live in vm/models.py)
LAYOUTS = {
    'default': {'UBATCH': '2048', 'MOE_CACHE_MIB': '70430', 'DYN': '110', 'DMA': '0', 'SPEED': '105.6'},
    'fast': {'UBATCH': '3072', 'MOE_CACHE_MIB': '74231', 'DYN': '166', 'DMA': '1', 'SPEED': '118.7'},
}
CONTEXTS = {'32k': 32768, '64k': 65536, '128k': 131072, '131k': 131072, '256k': 262144, '262k': 262144}
BOOT_KEYS = ('CTX', 'UBATCH', 'MMPROJ', 'MOE_CACHE_MIB', 'DYN', 'DMA', 'DRAFT', 'UNCENSOR', 'WORKERS',
             'MODEL_GEN', 'ENGRAM_MODE', 'IDLE_MIN', 'MAX_HOURS', 'HOST_HEARTBEAT_TIMEOUT_S', 'USE_BUILD_CACHE')
VM_PORT = 18080
NO_WINDOW, DETACHED, NEW_GROUP, BREAKAWAY = 0x08000000, 0x00000008, 0x00000200, 0x01000000
CHILD_FLAGS = NO_WINDOW if IS_WIN else 0
CHILD_ENV = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
HOP = {'connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade',
       'content-length', 'host', 'accept-encoding', 'expect', 'server', 'date'}
STEPS = (
    ('encoder', r'image encoder fetched', 'image encoder downloaded (1 GB)'),
    ('patch', r'uncensor patch fetched', 'uncensored tensors ready'),
    ('draft', r'draft fetched', 'draft model downloaded (8 GB)'),
    ('model', r'backbone fetched', 'model downloaded (138 GB)'),
    ('build', r'llama\.cpp built', 'llama.cpp ready'),
    ('loaded', r'healthy', 'model loaded onto the GPU'),
    ('pinned', r'pin: ', 'RAM freed, cold experts pinned'),
    ('engram', r'engram done', 'Engram table ready'),
    ('warm', r'first token', 'warmup answer done'),
    ('watchdog', r'vm watchdog armed', 'VM dead-man watchdog armed'),
)
LATER = (
    ('loaded', 'loading the model onto the GPU'),
    ('pinned', 'freeing RAM and pinning experts'),
    ('engram', 'loading the Engram table'),
    ('warm', 'warming up'),
)
ECHO, TTY, COLOR = [True], [False], [False]
_log_lock = threading.Lock()
_cache = {}
AUTH = None
LEDGER = None
TUNNEL = None
SCHEDULER = None
COLAB_AUTH = None
PUSHPLUS = None
ACTIVE_MGR = [None]


def get_pushplus():
    global PUSHPLUS
    if PUSHPLUS is None:
        PUSHPLUS = pushplus_mod.PushPlusDispatcher(
            state_dir_fn=lambda: STATE,
            get_settings_fn=lambda: dict(SETTINGS),
            log_fn=lambda m: log(m, echo=False),
        )
    return PUSHPLUS


def get_auth():
    global AUTH
    if AUTH is None:
        AUTH = auth_mod.AuthManager(
            STATE,
            legacy_api_key_file=KEY_FILE,
            admin_key_override=os.environ.get('LLM_ADMIN_KEY') or None,
            log_fn=lambda m: log(m, echo=False),
        )
    return AUTH


def get_ledger():
    global LEDGER
    if LEDGER is None:
        LEDGER = ledger_mod.BillingLedger(STATE, default_rate_cu_per_hour=G4_CU_PER_HOUR)
    return LEDGER


def get_tunnel():
    global TUNNEL
    if TUNNEL is None:
        TUNNEL = tunnel_mod.CloudflareTunnelManager(
            STATE,
            local_port=PORT,
            on_host_change=lambda h: get_auth().set_dynamic_host(h),
            log_fn=lambda m: log(m, echo=False),
        )
    return TUNNEL


def get_scheduler(mgr=None, on_notify=None, on_auto_tunnel=None):
    global SCHEDULER

    def _wrap_sched_notify(desktop_cb):
        def _notify(title, msg):
            if desktop_cb is not None:
                try:
                    desktop_cb(title, msg)
                except Exception:
                    pass
            try:
                m_slot = re.search(r'「([^」]+)」', str(msg or ''))
                get_pushplus().dispatch_async(
                    'schedule_end',
                    title,
                    msg,
                    meta={'slot_label': m_slot.group(1) if m_slot else ''},
                )
            except Exception:
                pass
        return _notify

    if SCHEDULER is None:
        def _default_auto_tunnel():
            if mgr is None:
                return
            try:
                tm = get_tunnel()
                if tm.status().get('running'):
                    return
                if tm.load_config()['mode'] == 'vm' and mgr.ready():
                    tm.start_vm(vmx)
                elif not tm.find_binary():
                    tm.install_cloudflared_async(auto_start=True, local_port=PORT)
                else:
                    tm.start_gateway(local_port=PORT)
            except Exception as exc:
                log('scheduler auto-tunnel warning: %r' % exc, echo=False)

        SCHEDULER = scheduler_mod.ScheduleManager(
            STATE,
            mgr=mgr or Manager(),
            on_notify=_wrap_sched_notify(on_notify),
            on_auto_tunnel=on_auto_tunnel or _default_auto_tunnel,
            log_fn=lambda m: log(m, echo=False),
        )
    else:
        if mgr is not None:
            SCHEDULER.mgr = mgr
        if on_notify is not None:
            SCHEDULER.on_notify = _wrap_sched_notify(on_notify)
        if on_auto_tunnel is not None:
            SCHEDULER.on_auto_tunnel = on_auto_tunnel
    return SCHEDULER


def get_colab_auth(mgr=None):
    global COLAB_AUTH
    if COLAB_AUTH is None:
        def _resolve_exe():
            if os.environ.get('LLM_COLAB'):
                return COLAB[0] if COLAB else None
            cand = COLAB[0] if COLAB else ''
            if cand and (os.path.exists(cand) or shutil.which(cand)):
                return cand
            fresh = colab_cmd()
            fc = fresh[0] if fresh else ''
            return fc if (fc and (os.path.exists(fc) or shutil.which(fc))) else None

        def _on_auth(bal):
            target = ACTIVE_MGR[0] or mgr
            if target is not None and bal is not None:
                target.last_balance = float(bal)
                target.last_balance_ts = time.time()

        def _on_installed():
            global COLAB
            COLAB = colab_cmd()

        COLAB_AUTH = colab_auth_mod.ColabAuthManager(
            colab_exe_fn=_resolve_exe,
            install_fn=install_colab_noninteractive,
            on_authenticated=_on_auth,
            on_installed=_on_installed,
            log_fn=lambda m: log(m, echo=False),
        )
    return COLAB_AUTH


def init_console():
    """Colors and in-place status lines only on a real terminal; a pipe or NO_COLOR gets plain text."""
    TTY[0] = bool(sys.stdout and sys.stdout.isatty())
    if not TTY[0] or os.environ.get('NO_COLOR') or os.environ.get('TERM') == 'dumb':
        return
    if IS_WIN:
        try:
            import ctypes
            k32, mode = ctypes.windll.kernel32, ctypes.c_uint32()
            h = k32.GetStdHandle(-11)
            if not (k32.GetConsoleMode(h, ctypes.byref(mode)) and k32.SetConsoleMode(h, mode.value | 4)):
                return
        except (AttributeError, OSError):
            return
    COLOR[0] = True


def paint(text, *styles):
    codes = {'bold': '1', 'dim': '2', 'red': '31', 'green': '32', 'cyan': '36'}
    return '\x1b[%sm%s\x1b[0m' % (';'.join(codes[s] for s in styles), text) if COLOR[0] else text


def glyph(fancy, plain):
    utf = 'utf' in (getattr(sys.stdout, 'encoding', None) or '').lower()
    return fancy if utf and (not IS_WIN or os.environ.get('WT_SESSION')) else plain


def mmss(seconds):
    return '%d:%02d' % divmod(max(0, int(float(seconds))), 60)


def units(cu):
    return 'about %s compute units' % ('%.2f' % cu if cu < 1 else '%.1f' % cu)


def minutes(n):
    return '%g minute%s' % (n, '' if n == 1 else 's')


def cli():
    py = 'python3'
    if IS_WIN:
        names = [n for n in ('python3', 'python') if shutil.which(n) and 'windowsapps' not in shutil.which(n).lower()]
        py = names[0] if names else 'py -3' if shutil.which('py') else join_cmd([sys.executable])
    elif not shutil.which('python3'):
        py = join_cmd([sys.executable])
    here = os.path.normcase(os.path.abspath(os.getcwd())) == os.path.normcase(ROOT)
    return py + ' ' + ('llm.py' if here else join_cmd([os.path.join(ROOT, 'llm.py')]))


class Live:
    def __init__(self):
        self.width, self.n = 0, 0

    def clear(self):
        if self.width:
            sys.stdout.write('\r' + ' ' * self.width + '\r')
            self.width = 0

    def put(self, parts):
        if not TTY[0]:
            return
        cols, plain = shutil.get_terminal_size((80, 24)).columns - 1, ''.join(t for t, _ in parts)
        self.clear()
        sys.stdout.write(plain[:cols] if len(plain) > cols else ''.join(paint(t, *styles) for t, styles in parts))
        sys.stdout.flush()
        self.width = min(len(plain), cols)

    def show(self, when, text):
        spin = glyph('⣾⣽⣻⢿⡿⣟⣯⣷', '|/-\\')
        self.n += 1
        self.put([('  ', ()), ('%5s' % when, ('dim',)), ('  ', ()), (spin[self.n % len(spin)], ('cyan',)), ('  ' + text, ())])

    def line(self, text):
        self.clear()
        print(text, flush=True)


class StartError(Exception):
    def __init__(self, message='', preserve_existing=False):
        super().__init__(message)
        self.preserve_existing = bool(preserve_existing)


def split_cmd(s, win=IS_WIN):
    if os.path.exists(s):
        return [s]
    if win:
        return [t[1:-1] if t.startswith('"') else t for t in re.findall(r'"[^"]*"|\S+', s)]
    return shlex.split(s)


def join_cmd(args, win=IS_WIN):
    return subprocess.list2cmdline(args) if win else shlex.join(args)


def find_tool(name):
    if IS_WIN:
        p = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'OpenSSH', name + '.exe')
        if os.path.exists(p):
            return p
    return shutil.which(name) or name


def colab_cmd():
    if os.environ.get('LLM_COLAB'):
        return split_cmd(os.environ['LLM_COLAB']) + ['--auth', 'oauth2']
    exe = g4_allocator.find_colab_exe() or os.path.join(os.path.expanduser('~'), '.local', 'bin', 'colab.exe' if IS_WIN else 'colab')
    return [exe, '--auth', 'oauth2']


def context_value(text):
    t = str(text).strip().lower().replace(',', '')
    if t in CONTEXTS:
        return CONTEXTS[t]
    return -(-int(t) // 256) * 256 if t.isdigit() and 4096 <= int(t) <= 262144 else None


def short_context(n):
    return next((k.upper() for k, v in CONTEXTS.items() if v == n and k not in ('128k', '256k')), '{:,}'.format(n))


def active_model_gen():
    g = str(os.environ.get('LLM_MODEL_GEN') or SETTINGS.get('model_gen') or '1214')
    return g if g in vm_models.VALID_GENS else '1214'


def active_engram_mode():
    m = str(os.environ.get('LLM_ENGRAM_MODE') or SETTINGS.get('engram_mode') or 'full').lower()
    return m if m in vm_models.VALID_ENGRAM_MODES else 'full'


def active_draft():
    if os.environ.get('DRAFT') is not None:
        return os.environ['DRAFT'] not in ('0', 'false', 'False', '')
    if os.environ.get('LLM_DRAFT') is not None:
        return os.environ['LLM_DRAFT'] not in ('0', 'false', 'False', '')
    return bool(SETTINGS.get('draft', True))


def active_uncensor():
    if os.environ.get('UNCENSOR') is not None:
        return os.environ['UNCENSOR'] not in ('0', 'false', 'False', '')
    return bool(SETTINGS.get('uncensor', True))


def choice():
    """Image input and context per request in effect."""
    images, context = bool(SETTINGS['images']), context_value(SETTINGS['context']) or 262144
    preset = os.environ.get('LLM_PROFILE')
    if preset:
        if preset not in LAYOUTS:
            sys.exit('unknown LLM_PROFILE %r (use default or fast)' % preset)
        images, context = (True, 262144) if preset == 'default' else (False, 131072)
    if os.environ.get('LLM_IMAGES'):
        images = os.environ['LLM_IMAGES'] == '1'
    if os.environ.get('LLM_CONTEXT'):
        context = context_value(os.environ['LLM_CONTEXT']) or sys.exit('LLM_CONTEXT must be 4096-262144 tokens, or 32K, 64K, 131K, 262K')
    return images, context


def layout(images, context):
    return 'fast' if not images and context <= 131072 else 'default'


def layout_info(model_gen=None, images=None, context=None):
    gen = model_gen or active_model_gen()
    if images is None or context is None:
        images, context = choice()
    name = layout(images, context)
    info = vm_models.get_layout(gen, name)
    info['name'] = name
    return info


def describe(images, context):
    gen = active_model_gen()
    em = active_engram_mode()
    return 'DeepSeek %s · %s context · image %s · engram %s' % (
        gen, short_context(context), 'on' if images else 'off', em
    )


def model_efforts():
    gen = active_model_gen()
    eff = str(SETTINGS['effort'])
    return (('ds41', eff), ('ds41-max', 'max'), ('deepseek-v4.1-flash-' + gen, eff))


def profile():
    """Boot values for chosen model generation, Engram tier, vision, draft, and context."""
    images, context = choice()
    gen = active_model_gen()
    lay = vm_models.get_layout(gen, layout(images, context))
    return {
        'CTX': str(2 * context),
        'UBATCH': lay['UBATCH'],
        'MMPROJ': '1' if images else '0',
        'MOE_CACHE_MIB': lay['MOE_CACHE_MIB'],
        'DYN': lay['DYN'],
        'DMA': lay['DMA'],
        'MODEL_GEN': gen,
        'ENGRAM_MODE': active_engram_mode(),
        'DRAFT': '1' if active_draft() else '0',
        'IDLE_MIN': '0' if effective_idle_min() <= 0 else str(int(IDLE_MIN) if IDLE_MIN == int(IDLE_MIN) else IDLE_MIN),
        'MAX_HOURS': str(int(MAX_HOURS) if MAX_HOURS == int(MAX_HOURS) else MAX_HOURS),
        'HOST_HEARTBEAT_TIMEOUT_S': str(int(os.environ.get('HOST_HEARTBEAT_TIMEOUT_S', '900'))),
    }


COLAB = colab_cmd()


def api_key():
    if 'key' not in _cache:
        with open(KEY_FILE, 'r', encoding='utf-8') as f:
            _cache['key'] = f.read().strip()
    return _cache['key']


def active_hf_token():
    return accel_mod.get_hf_token(STATE)[0]


def get_accel_status():
    return {
        'hf': accel_mod.hf_token_status(STATE),
        'build_cache': accel_mod.local_cache_status(
            BUILD_CACHE_TGZ,
            BUILD_CACHE_SHA,
            VM_DIR,
            build_cache_enabled=bool(SETTINGS.get('build_cache', True)),
            remote_url=str(SETTINGS.get('build_cache_url') or ''),
        ),
    }


def redact(text):
    extras = []
    try:
        extras.append(api_key())
    except OSError:
        pass
    try:
        ak = get_auth().get_admin_key_value()
        if ak:
            extras.append(ak)
    except Exception:
        pass
    hf_tok = active_hf_token()
    if hf_tok:
        extras.append(hf_tok)
    if os.environ.get('CF_TUNNEL_TOKEN'):
        extras.append(os.environ['CF_TUNNEL_TOKEN'].strip())
    return auth_mod.redact_secrets(text, extra_secrets=extras)


def log(msg, echo=None):
    msg = redact(msg)
    with _log_lock:
        try:
            if os.path.getsize(LOG) > 1000000:
                os.replace(LOG, LOG + '.1')
        except OSError:
            pass
        try:
            with open(LOG, 'a', encoding='utf-8') as f:
                f.write(time_utils.format_beijing() + ' ' + msg + '\n')
        except OSError:
            pass
    if ECHO[0] if echo is None else echo:
        print(msg, flush=True)


def prune_all_logs(retention_days=None, now_dt=None):
    """Prune expired lines from local llm.log and security.log according to retention_days."""
    days = max(1, int(retention_days if retention_days is not None else SETTINGS.get('log_retention_days', 7)))
    with _log_lock:
        removed_local = time_utils.prune_log_file(LOG, days, now_dt=now_dt)
    if AUTH is not None:
        removed_sec = AUTH.prune_security_log(days, now_dt=now_dt)
    else:
        removed_sec = time_utils.prune_log_file(os.path.join(STATE, 'security.log'), days, now_dt=now_dt)
    return {'local': removed_local, 'security': removed_sec, 'retention_days': days}


def clear_logs(target='local'):
    """Manually clear local runtime logs and/or security audit logs."""
    kind = str(target or 'local').strip().lower()
    if kind not in ('local', 'security', 'all'):
        raise ValueError('target must be local, security, or all')
    if kind in ('local', 'all'):
        with _log_lock:
            for p in (LOG, LOG + '.1'):
                if os.path.isfile(p):
                    try:
                        if p.endswith('.1'):
                            os.remove(p)
                        else:
                            with open(p, 'w', encoding='utf-8'):
                                pass
                    except OSError:
                        pass
    if kind in ('security', 'all'):
        get_auth().clear_security_logs()
    return {'ok': True, 'target': kind}


def kill_tree(pid, hard=False):
    try:
        if IS_WIN:
            subprocess.run(['taskkill', '/PID', str(pid), '/T', '/F'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           creationflags=CHILD_FLAGS, timeout=30)
        else:
            os.killpg(pid, signal.SIGKILL if hard else signal.SIGTERM)
    except (OSError, subprocess.SubprocessError):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass


def run(cmd, timeout, input=None):
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL if input is None else subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=CHILD_ENV, creationflags=CHILD_FLAGS, start_new_session=not IS_WIN)
    except OSError as e:
        return 127, '%s: %s' % (cmd[0], e)
    try:
        out = p.communicate(None if input is None else input.encode(), timeout=timeout)[0]
    except subprocess.TimeoutExpired:
        kill_tree(p.pid, hard=True)
        try:
            p.communicate(timeout=10)
        except (subprocess.SubprocessError, OSError, ValueError):
            pass
        return 124, 'timeout'
    return p.returncode, out.decode('utf-8', 'replace')


def colab(args, timeout=120, input=None):
    return run(COLAB + args, timeout, input)


_REAL_COLAB_FN = colab


def _public_api_colab_py():
    """Return colab Python path for Public API helpers when not under CLI mock overrides."""
    if os.environ.get('LLM_COLAB') or colab is not _REAL_COLAB_FN:
        return None
    return g4_allocator.find_colab_python(COLAB[0] if COLAB else None)


def _active_session_identity():
    """Return (endpoint, runtime_name) of the currently managed G4 session if known."""
    mgr = ACTIVE_MGR[0] if ACTIVE_MGR else None
    s = (getattr(mgr, 'sess', None) if mgr is not None else None) or load_session() or {}
    if not isinstance(s, dict):
        return '', ''
    return str(s.get('endpoint') or '').strip(), str(s.get('runtime_name') or '').strip()


_VMX_STARTED_MARKER = '__VMX_STARTED__'
_VMX_RC_PREFIX = '__VMX_RC__='


def _parse_vmx_output(rc, out):
    """Strip internal vmx markers and recover real remote shell exit code when wrapper returned 0."""
    parsed_rc = None
    clean_lines = []
    for line in str(out or '').splitlines(True):
        s = line.strip()
        if s == _VMX_STARTED_MARKER:
            continue
        if s.startswith(_VMX_RC_PREFIX):
            try:
                parsed_rc = int(s[len(_VMX_RC_PREFIX):].strip())
            except ValueError:
                pass
            continue
        clean_lines.append(line)
    clean_out = ''.join(clean_lines)
    eff_rc = rc if rc != 0 else (parsed_rc if parsed_rc is not None else 0)
    return eff_rc, clean_out


def _exec_python_on_vm(
    code,
    exec_timeout=30,
    proc_timeout=45,
    allow_auth_retry=False,
    expected_endpoint=None,
    expected_runtime_name=None,
):
    """Run Python snippet on remote Colab kernel via Public-API-wrapped helper when available."""
    colab_py = _public_api_colab_py() if not os.environ.get('LLM_COLAB') else None
    if colab_py:
        ep, rt = _active_session_identity()
        if expected_endpoint is not None:
            ep = str(expected_endpoint or '').strip()
        if expected_runtime_name is not None:
            rt = str(expected_runtime_name or '').strip()
        return g4_allocator.run_exec_public_api_subprocess(
            colab_py,
            NAME,
            code,
            exec_timeout=exec_timeout,
            proc_timeout=proc_timeout,
            expected_endpoint=ep,
            expected_runtime_name=rt,
            allow_auth_retry=bool(allow_auth_retry),
        )
    return colab(['exec', '-s', NAME, '--timeout', str(int(exec_timeout))], int(proc_timeout), code)


def _refresh_public_api_session_token(s=None, timeout=25):
    """Proactively refresh sessions.json runtime proxy token via Public API GetRuntime before raw CLI calls.

    Prevents raw `colab ssh` / `colab upload` / `colab download` from triggering legacy session pruning
    when global ~/.config/colab-cli/settings.json has use_public_api=false (never mutates user settings).
    """
    colab_py = _public_api_colab_py()
    if not colab_py:
        return None
    if isinstance(s, dict):
        ep = str(s.get('endpoint') or '').strip()
        rt = str(s.get('runtime_name') or '').strip()
    else:
        ep, rt = _active_session_identity()
    try:
        return g4_allocator.run_list_runtimes_subprocess(
            colab_py,
            session_name=NAME,
            timeout=timeout,
            expected_endpoint=ep,
            expected_runtime_name=rt,
            restore_if_missing=bool(ep or rt),
            refresh_token=True,
        )
    except Exception:
        return None


def _ensure_public_api_target_binding(s=None, timeout=25):
    """Fail-closed target identity & proxy token verification before raw CLI ssh/upload/download.

    Returns (ok, reason). Never mutates global ~/.config/colab-cli/settings.json.
    """
    res = _refresh_public_api_session_token(s=s, timeout=timeout)
    if res is None:
        # Public API python unavailable or under LLM_COLAB mock override
        return (_public_api_colab_py() is None), ('token refresh failed' if _public_api_colab_py() else '')
    if not res.get('ok'):
        return False, str(res.get('error') or 'list_runtimes failed')
    if res.get('identity_mismatch'):
        return False, 'local session alias points to a different runtime'
    if not (res.get('cloud_alive') or res.get('session_alive')):
        return False, 'expected target runtime not found on cloud'
    if res.get('restore_error'):
        return False, str(res.get('restore_error'))
    return True, ''


def vmx(cmd, timeout=100, allow_auth_retry=False, expected_endpoint=None, expected_runtime_name=None):
    code = (
        'import subprocess, sys\n'
        'print(%r, flush=True)\n'
        'r = subprocess.run(%s, shell=True, capture_output=True, text=True, timeout=%d)\n'
        'out_txt = (r.stdout or "")[-20000:] + (r.stderr or "")[-4000:]\n'
        'if out_txt:\n'
        '    print(out_txt, end="" if out_txt.endswith("\\n") else "\\n", flush=True)\n'
        'print("%s%%d" %% r.returncode, flush=True)\n'
        'if r.returncode != 0:\n'
        '    sys.exit(r.returncode)\n'
    ) % (_VMX_STARTED_MARKER, json.dumps(cmd), timeout, _VMX_RC_PREFIX)
    rc, out = _exec_python_on_vm(
        code,
        exec_timeout=timeout + 20,
        proc_timeout=timeout + 40,
        allow_auth_retry=bool(allow_auth_retry),
        expected_endpoint=expected_endpoint,
        expected_runtime_name=expected_runtime_name,
    )
    return _parse_vmx_output(rc, out)


def usage():
    rc, out = colab(['usage'], 90)
    bal = re.search(r'balance: ([0-9.]+)', out)
    rate = re.search(r'rate: ([0-9.]+)', out)
    return (float(bal.group(1)) if bal else None), (float(rate.group(1)) if rate else None)


def probe_session_state(name=NAME, timeout=90, expected_endpoint=None, expected_runtime_name=None, restore_if_missing=None):
    """Return strict 3-state cloud session probe: 'alive' | 'gone' | 'unknown' (Public API first)."""
    colab_py = _public_api_colab_py()
    if colab_py:
        if expected_endpoint is not None or expected_runtime_name is not None:
            ep = str(expected_endpoint or '').strip()
            rt = str(expected_runtime_name or '').strip()
        else:
            ep, rt = _active_session_identity() if name == NAME else ('', '')
        do_restore = bool(name == NAME and (ep or rt)) if restore_if_missing is None else bool(restore_if_missing)
        res = g4_allocator.run_list_runtimes_subprocess(
            colab_py,
            session_name=name,
            timeout=min(45, int(timeout)),
            expected_endpoint=ep,
            expected_runtime_name=rt,
            restore_if_missing=do_restore,
        )
        if res.get('ok'):
            if res.get('restored'):
                log('restored pruned local Colab session %s from Public API (%s)' % (name, res.get('matched_endpoint') or ep or rt))
            elif res.get('restore_error') and (res.get('cloud_alive') or res.get('session_alive')):
                log('cloud session %s is alive (%s) but local store update failed: %s' % (
                    name, res.get('matched_endpoint') or ep or rt, res.get('restore_error')
                ), echo=False)
            is_alive = bool(res.get('cloud_alive') if 'cloud_alive' in res else res.get('session_alive'))
            return 'alive' if is_alive else 'gone'
        return 'unknown'
    rc, out = colab(['sessions'], timeout)
    return wd_mod.classify_colab_session_probe(rc, out, name)


def session_alive(name=NAME):
    return probe_session_state(name) == 'alive'


_REAL_PROBE_SESSION_STATE_FN = probe_session_state
_REAL_SESSION_ALIVE_FN = session_alive


def _probe_target_session_state(name=NAME, timeout=90, expected_endpoint='', expected_runtime_name='', restore_if_missing=False):
    """Authoritative 3-state probe ('alive'|'gone'|'unknown') honoring legacy session_alive test mocks."""
    if session_alive is not _REAL_SESSION_ALIVE_FN:
        try:
            ok = bool(session_alive(name))
        except TypeError:
            ok = bool(session_alive())
        return 'alive' if ok else 'gone'
    if probe_session_state is _REAL_PROBE_SESSION_STATE_FN:
        return probe_session_state(
            name=name,
            timeout=timeout,
            expected_endpoint=expected_endpoint,
            expected_runtime_name=expected_runtime_name,
            restore_if_missing=restore_if_missing,
        )
    try:
        st = probe_session_state(name)
    except TypeError:
        st = probe_session_state()
    return st if st in ('alive', 'gone', 'unknown') else 'unknown'


def list_orphans():
    colab_py = _public_api_colab_py()
    if colab_py:
        ep, rt = _active_session_identity()
        res = g4_allocator.run_list_runtimes_subprocess(
            colab_py, session_name=NAME, timeout=45, expected_endpoint=ep, expected_runtime_name=rt
        )
        if res.get('ok'):
            return list(res.get('orphans') or [])
    rc, out = colab(['sessions'], 60)
    if rc != 0:
        return []
    return wd_mod.find_orphan_sessions(out, NAME)


def vm_timeline():
    return vmx('cat /content/res/timeline.txt 2>/dev/null; ls /content/res/READY 2>/dev/null || true', 40, allow_auth_retry=True)


def sync_vm_client_keys():
    """Push current enabled client key SHA256 hashes (zero raw secrets) to running VM gate.py."""
    ep, rt = _active_session_identity()
    if _probe_target_session_state(NAME, expected_endpoint=ep, expected_runtime_name=rt) != 'alive':
        return False
    payload = json.dumps(get_auth().export_vm_client_keys())
    code = (
        'import os\n'
        'os.makedirs("/content/secrets", exist_ok=True)\n'
        'p="/content/secrets/client_keys.json"\n'
        'open(p+".tmp","w").write(%r)\n'
        'os.chmod(p+".tmp", 0o600)\n'
        'os.replace(p+".tmp", p)\n'
        'print("KEYS_SYNCED")\n'
    ) % payload
    rc, out = _exec_python_on_vm(
        code, exec_timeout=30, proc_timeout=45, allow_auth_retry=True,
        expected_endpoint=ep, expected_runtime_name=rt,
    )
    return rc == 0 and 'KEYS_SYNCED' in (out or '')


def sync_vm_client_keys_async(mgr=None):
    """Non-blocking VM key sync: instant no-op when GPU is off; background thread when ready."""
    if mgr is not None and mgr.state != 'ready':
        return False
    threading.Thread(target=sync_vm_client_keys, daemon=True).start()
    return True


def push_vm_watchdog_overrides_async(mgr=None):
    """Push live idle_min / max_hours changes to a running Colab VM's vm_watchdog.py."""
    if mgr is None or mgr.state != 'ready' or os.environ.get('LLM_COLAB'):
        return False
    em = effective_idle_min()
    vm_idle = 0.0 if em <= 0 else round(mgr._effective_idle_limit_s() / 60.0, 2)
    payload = json.dumps({
        'idle_min': vm_idle,
        'max_hours': float(MAX_HOURS),
        'updated_at': time.time(),
    })
    s_cur = getattr(mgr, 'sess', None) or {}
    ep = str(s_cur.get('endpoint') or '').strip() if isinstance(s_cur, dict) else ''
    rt = str(s_cur.get('runtime_name') or '').strip() if isinstance(s_cur, dict) else ''

    def _push():
        code = (
            'import os\n'
            'os.makedirs("/content/res", exist_ok=True)\n'
            'p="/content/res/watchdog_overrides.json"\n'
            'open(p+".tmp","w").write(%r)\n'
            'os.replace(p+".tmp", p)\n'
            'print("WD_OVERRIDES_OK")\n'
        ) % payload
        rc, out = _exec_python_on_vm(
            code, exec_timeout=30, proc_timeout=45, allow_auth_retry=True,
            expected_endpoint=ep, expected_runtime_name=rt,
        )
        if rc == 0 and 'WD_OVERRIDES_OK' in (out or ''):
            log('pushed live watchdog overrides to VM: %s' % payload, echo=False)

    threading.Thread(target=_push, daemon=True).start()
    return True


def _win_start(pid):
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return '?' if ctypes.get_last_error() == 5 else None
    try:
        code, times = wintypes.DWORD(), [wintypes.FILETIME() for _ in range(4)]
        if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return '?'
        if code.value != 259:
            return None
        if not k32.GetProcessTimes(h, *[ctypes.byref(t) for t in times]):
            return '?'
        return str(times[0].dwHighDateTime << 32 | times[0].dwLowDateTime)
    finally:
        k32.CloseHandle(h)


def proc_start(pid):
    if not pid:
        return None
    if IS_WIN:
        try:
            return _win_start(pid)
        except Exception:
            try:
                out = subprocess.run(['tasklist', '/FI', 'PID eq %d' % pid, '/NH', '/FO', 'CSV'], capture_output=True, text=True,
                                     creationflags=CHILD_FLAGS, timeout=30).stdout
            except (OSError, subprocess.SubprocessError):
                return '?'
            return '?' if '"%d"' % pid in out else None
    try:
        with open('/proc/%d/stat' % pid) as f:
            rest = f.read().rsplit(')', 1)[1].split()
        return None if rest[0] in ('Z', 'X') else rest[19]
    except FileNotFoundError:
        if os.path.isdir('/proc'):
            return None
    except (OSError, IndexError):
        return None
    try:
        os.kill(pid, 0)
    except PermissionError:
        return '?'
    except OSError:
        return None
    return '?'


def me():
    return {'pid': os.getpid(), 'start': proc_start(os.getpid())}


def alive(rec):
    if not rec or not rec.get('pid'):
        return False
    st = proc_start(int(rec['pid']))
    return st is not None and (st == '?' or rec.get('start') in (None, '?', st))


def kill_rec(rec):
    if alive(rec):
        kill_tree(int(rec['pid']))


def remove(path):
    for _ in range(30):
        try:
            os.remove(path)
            return
        except FileNotFoundError:
            return
        except PermissionError:
            time.sleep(0.1)


def _read(path):
    try:
        with open(path, 'rb') as f:
            return f.read()
    except OSError:
        return None


def read_lock():
    raw = _read(LOCK)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        try:
            young = time.time() - os.path.getmtime(LOCK) < 5
        except OSError:
            return None
        return {'pid': None, 'busy': True} if young else {'pid': None}


def take_lock(info):
    os.makedirs(STATE, exist_ok=True)
    for _ in range(5):
        try:
            fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raw, held = _read(LOCK), read_lock()
            if held and (held.get('busy') or alive(held)):
                return held
            if _read(LOCK) == raw:
                try:
                    os.remove(LOCK)
                except OSError:
                    time.sleep(0.2)
            continue
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(dict(info, **me()), f)
        return None
    return read_lock() or {'pid': None, 'busy': True}


def release_lock():
    held = read_lock()
    if held and held.get('pid') == os.getpid():
        remove(LOCK)


def serve_running():
    held = read_lock()
    return held if held and held.get('port') and alive(held) else None


def load_session():
    for _ in range(5):
        try:
            with open(SESSION, 'r', encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            time.sleep(0.1)
    return None


def save_session(s):
    tmp = '%s.%d.%d.tmp' % (SESSION, os.getpid(), threading.get_ident())
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(s, f, indent=1)
    for _ in range(30):
        try:
            os.replace(tmp, SESSION)
            return
        except PermissionError:
            time.sleep(0.1)
    os.replace(tmp, SESSION)


def cleanup_local(s):
    kill_rec(s.get('tunnel'))
    kill_rec(s.get('watchdog'))
    remove(SESSION)


def stop_cloud(s, reason, served=0, avg_tok_per_s=None, clear_nbh=False, external_balance_jump=False):
    """Kills tunnels, wipes VM secrets, stops target VM, and settles ledger ONLY when confirmed gone."""
    s = dict(s) if isinstance(s, dict) else {'name': NAME}
    kill_rec(s.get('tunnel'))
    try:
        t_mgr = get_tunnel()
        if t_mgr.status().get('mode') == 'vm' and t_mgr.status().get('running'):
            t_mgr.stop_vm(vmx)
    except Exception:
        pass
    target_ep = str(s.get('endpoint') or '').strip()
    target_rt = str(s.get('runtime_name') or '').strip()

    def _probe():
        return _probe_target_session_state(
            NAME,
            expected_endpoint=target_ep,
            expected_runtime_name=target_rt,
            restore_if_missing=False,
        )

    was_allocated = bool(s.get('adopted') or 'allocated' in (s.get('stages') or {}) or 'stages' not in s)
    st = _probe()
    if not was_allocated:
        if st == 'gone':
            _cache['stopped'] = (None, None)
            _cache['stop_state'] = 'gone'
            log('down (%s): cancelled before GPU allocation (0.00 CU)' % reason)
            if clear_nbh:
                g4_allocator.clear_persisted_nbh(os.path.join(STATE, 'allocator_nbh.json'))
                log('cleared persisted request ID (0 cloud assignments confirmed)', echo=False)
            cleanup_local(s)
            return False
        if st == 'unknown':
            _cache['stopped'] = (None, None)
            _cache['stop_state'] = 'unknown'
            log('down (%s): cloud state UNKNOWN before allocation; preserving local state and request ID' % reason)
            s['stopping'] = True
            s['stop_state'] = 'unknown'
            s['stop_attempts'] = int(s.get('stop_attempts') or 0) + 1
            s['last_stop_attempt_ts'] = time.time()
            save_session(s)
            return True

    if st in ('alive', 'unknown'):
        if st == 'alive':
            vmx('rm -rf /content/secrets; echo CLEANED', 30, expected_endpoint=target_ep, expected_runtime_name=target_rt)
        colab_py = _public_api_colab_py()
        for _ in range(3):
            if colab_py:
                if st == 'alive' or target_rt or target_ep:
                    g4_allocator.run_stop_session_subprocess(
                        colab_py,
                        NAME,
                        runtime_name=target_rt,
                        endpoint=target_ep,
                    )
            else:
                colab(['stop', '-s', NAME], 120)
            st = _probe()
            if st == 'gone':
                break
            time.sleep(5)

    final_st = st
    still = (final_st != 'gone')
    bal, rate = usage()
    obs_rate = float(s.get('observed_rate_cu_per_hour') or 0.0)
    eff_rate = rate if (rate and rate > 0) else (obs_rate if obs_rate > 0 else G4_CU_PER_HOUR)
    ran = time.time() - s['t0'] if (s.get('t0') and was_allocated) else None
    cu = ran / 3600 * eff_rate if ran is not None else None
    state_msg = (
        'stopped' if final_st == 'gone'
        else ('STATE UNKNOWN (local state & ledger preserved)' if final_st == 'unknown' else 'STILL ACTIVE, run: llm.py down')
    )
    log('down (%s): session %s, balance %s CU%s' % (
        reason, state_msg, bal,
        ', ran %s, about %.2f CU' % (mmss(ran), cu) if ran is not None else ''
    ))
    _cache['stopped'] = (cu, ran)
    _cache['stopped_balance'] = bal
    _cache['stop_state'] = final_st
    if s.get('t0') and was_allocated and final_st == 'gone':
        try:
            get_ledger().record_session(
                session_name=NAME,
                started_ts=s['t0'],
                stopped_ts=time.time(),
                reason=reason,
                model_gen=s.get('model_gen', active_model_gen()),
                engram_mode=s.get('engram_mode', active_engram_mode()),
                images=bool(s['choice'][0]) if s.get('choice') else True,
                draft=bool(s.get('draft', True)),
                uncensor=bool(s.get('uncensor', True)),
                balance_start=s.get('balance_start'),
                balance_end=bal,
                rate_cu_per_hour=eff_rate,
                requests_served=served,
                avg_tok_per_s=avg_tok_per_s,
                external_balance_jump=bool(external_balance_jump),
            )
        except Exception as exc:
            log('ledger write failed: %r' % exc, echo=False)
    if still:
        s['stopping'] = True
        s['stop_state'] = final_st
        s['stop_attempts'] = int(s.get('stop_attempts') or 0) + 1
        s['last_stop_attempt_ts'] = time.time()
        save_session(s)
    else:
        if was_allocated:
            nbh_path = os.path.join(STATE, 'allocator_nbh.json')
            cleared_nbh = g4_allocator.clear_persisted_nbh(
                nbh_path,
                allow_pending=False,
                matched_runtime_name=target_rt,
                matched_endpoint=target_ep,
            )
            if not cleared_nbh and os.path.isfile(nbh_path):
                log('down (%s): preserved unrelated pending allocator_nbh.json for later LRO reconciliation' % reason, echo=False)
        cleanup_local(s)
    return still


def vm_files():
    out = []
    for d, dirs, files in os.walk(VM_DIR):
        dirs[:] = sorted(x for x in dirs if x != '__pycache__')
        out += [os.path.relpath(os.path.join(d, f), VM_DIR).replace(os.sep, '/') for f in sorted(files) if not f.endswith('.pyc')]
    return out


def missing_vm_files():
    have, refs = set(vm_files()), set()
    for f in ('boot.sh', 'serve.sh', 'build.sh'):
        try:
            with open(os.path.join(VM_DIR, f), encoding='utf-8', errors='replace') as fh:
                refs |= set(re.findall(r'(?:\$V|/content/vm)/([\w.-]+\.(?:py|sh|txt|c|jinja))\b', fh.read()))
        except OSError:
            refs.add(f)
    refs |= {'boot.sh', 'serve.sh', 'build.sh', 'models.py', 'vm_watchdog.py', 'patches/series'}
    if 'patches/series' in have:
        with open(os.path.join(VM_DIR, 'patches', 'series'), encoding='utf-8') as fh:
            refs |= {'patches/' + l.strip() for l in fh if l.strip() and not l.startswith('#')}
    return sorted(r for r in refs if r not in have and '$' not in r)


def build_bundle(path):
    """Writes VM tarball with LF endings, secrets/key, SHA256-only client_keys.json, and optional hf_hdr."""
    items = [(os.path.join(VM_DIR, f), 'vm/' + f, 0o644, None) for f in vm_files()]
    items.append((KEY_FILE, 'secrets/key', 0o600, None))
    # Sync enabled client key SHA256 hashes (zero raw client keys on disk)
    try:
        ck_bytes = json.dumps(get_auth().export_vm_client_keys()).encode('utf-8')
        items.append((None, 'secrets/client_keys.json', 0o600, ck_bytes))
    except Exception:
        pass
    hf_tok = active_hf_token()
    if hf_tok:
        items.append((None, 'secrets/hf_hdr', 0o600, ('Authorization: Bearer %s\n' % hf_tok).encode()))
    cache_url = str(SETTINGS.get('build_cache_url') or '').strip()
    if SETTINGS.get('build_cache', True) and cache_url:
        try:
            direct_url, _ = accel_mod.normalize_cache_url(cache_url)
            if direct_url:
                items.append((None, 'secrets/build_cache_url', 0o600, (direct_url + '\n').encode('utf-8')))
        except ValueError:
            pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0), 0o600)
    with os.fdopen(fd, 'wb') as f, tarfile.open(fileobj=f, mode='w:gz') as tar:
        for src, arc, mode, data in items:
            if src:
                with open(src, 'rb') as fh:
                    data = fh.read().replace(b'\r\n', b'\n')
            ti = tarfile.TarInfo(arc)
            ti.size, ti.mode, ti.mtime = len(data), mode, int(time.time())
            tar.addfile(ti, io.BytesIO(data))


def boot_vars():
    env = dict(
        profile(),
        UNCENSOR='1' if active_uncensor() else '0',
        USE_BUILD_CACHE='1' if SETTINGS.get('build_cache', True) else '0',
    )
    env.update({k: os.environ[k] for k in BOOT_KEYS if k in os.environ})
    for kv in os.environ.get('LLM_BOOT_ENV', '').split():
        k, sep, v = kv.partition('=')
        if not sep:
            raise StartError('LLM_BOOT_ENV entry without "=": ' + kv)
        env[k] = v
    for k, v in env.items():
        if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', k) or "'" in v:
            raise StartError('bad boot env %s: names must be shell words, values must not contain single quotes' % k)
    return env


def boot_env():
    return ' '.join("%s='%s'" % (k, v) for k, v in boot_vars().items())


def harden_ssh_key_permissions(path):
    """Restrict SSH private key permissions so OpenSSH accepts it (0600 on POSIX, owner+SYSTEM ACL on Windows)."""
    if not path or not os.path.exists(path):
        return False
    if not IS_WIN:
        try:
            os.chmod(path, 0o600)
            return True
        except OSError:
            return False
    user = ''
    try:
        rc_w, out_w = run(['whoami'], 10)
        if rc_w == 0 and (out_w or '').strip():
            user = out_w.strip().splitlines()[0].strip()
    except Exception:
        pass
    if not user:
        user = os.environ.get('USERNAME') or ''
    if not user:
        return False
    try:
        rc, out = run(
            ['icacls', path, '/inheritance:r', '/grant:r', '*S-1-5-18:(F)', '/grant:r', '%s:(F)' % user],
            15,
        )
        if rc != 0:
            log('harden ssh key ACL warning (%s): %s' % (path, (out or '').strip()[-200:]), echo=False)
            return False
        return True
    except Exception as exc:
        log('harden ssh key ACL error: %r' % exc, echo=False)
        return False


def boot_cmd(envs):
    return ('cd /content && umask 077 && tar xzf bundle.tgz && rm -f bundle.tgz && chmod 700 secrets && chmod 600 secrets/* && '
            'gcc -shared -fPIC -O2 -o vm/libpin.so vm/pin.c -ldl -lpthread && '
            'mkdir -p res && rm -f res/timeline.txt res/build.txt && (%s setsid nohup bash vm/boot.sh > res/boot.out 2>&1 < /dev/null &) && echo BOOT_STARTED' % envs)


def ssh_cmd(port, win=IS_WIN):
    proxy = join_cmd(COLAB + ['ssh', '--proxy-mode', '-s', NAME, '-i', SSH_KEY], win).replace('%', '%%')
    base = split_cmd(os.environ['LLM_SSH_CMD'], win) if os.environ.get('LLM_SSH_CMD') else [find_tool('ssh')]
    null = 'NUL' if win else '/dev/null'
    return base + ['-N', '-F', null, '-o', 'ControlMaster=no', '-o', 'ProxyCommand=' + proxy, '-o', 'User=root', '-i', SSH_KEY, '-o', 'IdentitiesOnly=yes',
                   '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=' + null, '-o', 'LogLevel=ERROR', '-o', 'BatchMode=yes',
                   '-o', 'ServerAliveInterval=20', '-o', 'ServerAliveCountMax=3', '-o', 'ExitOnForwardFailure=yes',
                   '-L', '127.0.0.1:%d:127.0.0.1:%d' % (port, VM_PORT), NAME]


def pick_port():
    for p in (range(TUNNEL_PORT, TUNNEL_PORT + 50) if TUNNEL_PORT else [0]):
        s = socket.socket()
        try:
            s.bind(('127.0.0.1', p))
            return s.getsockname()[1]
        except OSError:
            continue
        finally:
            s.close()
    raise StartError('no free local port for the tunnel')


def http_call(port, method, path, body=None, headers=None, timeout=10, host='127.0.0.1'):
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        return conn, conn.getresponse()
    except BaseException:
        conn.close()
        raise


def tunnel_health(port, timeout=10):
    try:
        conn, r = http_call(port, 'GET', '/health', headers={'Authorization': 'Bearer ' + api_key()}, timeout=timeout)
        ok = r.status == 200 and b'ok' in r.read()
        conn.close()
        return ok
    except (OSError, http.client.HTTPException):
        return False


def tunnel_liveness(port, timeout=5):
    """Lightweight SSH tunnel check hitting gate.py /healthz (never blocked by saturated llama-server slots)."""
    if not port:
        return False
    try:
        conn, r = http_call(port, 'GET', '/healthz', headers={}, timeout=timeout)
        ok = r.status == 200 and b'ok' in r.read()
        conn.close()
        return ok
    except (OSError, http.client.HTTPException):
        return False


def fetch_vm_metrics(port, timeout=2.5):
    """Fetch read-only /_gate/metrics via existing SSH tunnel (zero Colab API calls)."""
    if not port or not os.path.exists(KEY_FILE):
        return None
    try:
        conn, r = http_call(port, 'GET', '/_gate/metrics', headers={'Authorization': 'Bearer ' + api_key()}, timeout=timeout)
        raw = r.read()
        conn.close()
        if r.status == 200 and raw:
            obj = json.loads(raw.decode('utf-8', 'replace'))
            return obj if isinstance(obj, dict) else None
    except (OSError, ValueError, http.client.HTTPException):
        pass
    return None


def fetch_vm_crash_report(port, timeout=3.0):
    """Fetch read-only redacted /_gate/crash-report via existing SSH tunnel (zero Colab API calls)."""
    if not port or not os.path.exists(KEY_FILE):
        return None
    try:
        conn, r = http_call(port, 'GET', '/_gate/crash-report', headers={'Authorization': 'Bearer ' + api_key()}, timeout=timeout)
        raw = r.read(65536)
        conn.close()
        if r.status == 200 and raw:
            obj = json.loads(raw.decode('utf-8', 'replace'))
            return obj if isinstance(obj, dict) else None
    except (OSError, ValueError, http.client.HTTPException):
        pass
    return None


def ack_vm_crash_report(port, crash_id, timeout=3.0):
    """Explicitly acknowledge durable local persistence to VM gate.py (`POST /_gate/crash-report/ack`)."""
    if not port or not os.path.exists(KEY_FILE) or crash_id is None:
        return False
    try:
        cid = int(crash_id)
    except (TypeError, ValueError):
        return False
    if cid <= 0:
        return False
    body = json.dumps({'crash_id': cid}).encode('utf-8')
    try:
        conn, r = http_call(
            port,
            'POST',
            '/_gate/crash-report/ack',
            body=body,
            headers={
                'Authorization': 'Bearer ' + api_key(),
                'Content-Type': 'application/json',
                'Content-Length': str(len(body)),
            },
            timeout=timeout,
        )
        r.read(4096)
        ok = (r.status == 200)
        conn.close()
        return ok
    except (OSError, http.client.HTTPException):
        return False


_crash_log_lock = threading.Lock()


def _crash_reports_path():
    return os.path.join(STATE, 'crash_reports.jsonl')


def _sanitize_crash_report(report):
    """Re-redact string fields and enforce bounded storage on host side."""
    if not isinstance(report, dict):
        return {}
    out = {}
    for k in (
        'crash_id', 'at', 'ts', 'boot_uptime_s', 'last_server_pid',
        'classified_cause', 'meminfo_gib', 'activity',
    ):
        if k in report:
            out[k] = report[k]
    for k, cap in (
        ('free_m', 1500), ('df_h', 1500), ('gpu_smi', 1500), ('gpu_apps', 1500),
        ('server_log_tail', 12000), ('timeline_tail', 3000),
    ):
        if report.get(k):
            out[k] = auth_mod.redact_secrets(str(report[k]))[-cap:]
    for lk, cap in (('dmesg_hits', 40), ('dmesg_tail', 20)):
        vals = report.get(lk)
        if isinstance(vals, list):
            out[lk] = [auth_mod.redact_secrets(str(x))[:400] for x in vals[-cap:]]
    out['saved_at'] = time_utils.format_beijing()
    return out


def append_crash_report(report, max_entries=50):
    """Durably persist redacted VM crash report to state/crash_reports.jsonl with serialized RMW + fsync.

    Returns sanitized dict ONLY after durable fsync + atomic replace succeeds; returns None on any I/O error
    and never clobbers existing history on read errors or concurrent writers.
    """
    clean = _sanitize_crash_report(report)
    if not clean:
        return None
    path = _crash_reports_path()
    with _crash_log_lock:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        except OSError as exc:
            log('crash report dir create failed: %s' % exc, echo=False)
            return None
        existing = []
        if os.path.isfile(path):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    existing = [ln.strip() for ln in f if ln.strip()]
            except OSError as exc:
                log('crash report history read failed (preserving existing file): %s' % exc, echo=False)
                return None
        existing.append(json.dumps(clean, ensure_ascii=False))
        if len(existing) > int(max_entries):
            existing = existing[-int(max_entries):]
        tmp = '%s.%d.%d.tmp' % (path, os.getpid(), threading.get_ident())
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                f.write('\n'.join(existing) + '\n')
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except OSError as exc:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            log('crash report durable write failed (crash_id=%s): %s' % (clean.get('crash_id'), exc), echo=False)
            return None
    return clean


def read_crash_reports(limit=20):
    """Return recent persisted VM crash reports (newest first)."""
    path = _crash_reports_path()
    if not os.path.isfile(path):
        return []
    out = []
    try:
        with open(path, 'r', encoding='utf-8') as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        out.append(obj)
                except ValueError:
                    continue
    except OSError:
        return []
    out.reverse()
    return out[:max(1, int(limit or 20))]


def _format_crash_log_summary(clean):
    cause = str(clean.get('classified_cause') or 'unknown')
    cid = clean.get('crash_id')
    up_s = float(clean.get('boot_uptime_s') or 0.0)
    mi = clean.get('meminfo_gib') if isinstance(clean.get('meminfo_gib'), dict) else {}
    mem_txt = ''
    if mi:
        mem_txt = ' mem_avail=%sGiB shmem=%sGiB mlocked=%sGiB' % (
            mi.get('MemAvailable', '?'), mi.get('Shmem', '?'), mi.get('Mlocked', '?')
        )
    dm_hits = clean.get('dmesg_hits') or []
    dm_hint = (' dmesg=%r' % (dm_hits[-1][:180],)) if dm_hits else ''
    srv_lines = [l.strip() for l in str(clean.get('server_log_tail') or '').splitlines() if l.strip()]
    srv_hint = (' server_tail=%r' % (srv_lines[-1][:180],)) if srv_lines else ''
    return 'VM crash report #%s saved: cause=%s uptime=%s%s%s%s' % (
        cid, cause, mmss(up_s), mem_txt, dm_hint, srv_hint
    )


def spawn_detached(args, out=None):
    kw = dict(stdin=subprocess.DEVNULL, stdout=out or subprocess.DEVNULL, stderr=subprocess.STDOUT if out else subprocess.DEVNULL,
              env=CHILD_ENV)
    if not IS_WIN:
        return subprocess.Popen(args, start_new_session=True, **kw)
    try:
        return subprocess.Popen(args, creationflags=DETACHED | NEW_GROUP | NO_WINDOW | BREAKAWAY, **kw)
    except OSError:
        return subprocess.Popen(args, creationflags=DETACHED | NEW_GROUP | NO_WINDOW, **kw)


def spawn_watchdog(t0):
    deadline = t0 + MAX_HOURS * 3600 + min(120.0, MAX_HOURS * 180)
    p = spawn_detached([sys.executable, os.path.realpath(__file__), '_watchdog', NAME, repr(t0), repr(deadline)])
    return {'pid': p.pid, 'start': proc_start(p.pid)}


def watchdog(name, t0, deadline):
    orphan = None
    while os.path.exists(SESSION):
        s = load_session()
        if s is not None and (s.get('name') != name or abs(s.get('t0', 0) - t0) > 1e-3):
            return
        cur_cfg = load_settings()
        eff_max_h = float(os.environ.get('LLM_MAX_HOURS') or cur_cfg.get('max_hours') or MAX_HOURS)
        eff_deadline = t0 + eff_max_h * 3600.0 + min(120.0, eff_max_h * 180.0)
        eff_idle_on = bool(cur_cfg.get('idle_enabled', True))
        orphan_wait_min = float(os.environ.get('LLM_IDLE_MIN') or cur_cfg.get('idle_min') or IDLE_MIN) if eff_idle_on else 15.0
        orphan_wait_min = max(1.0, orphan_wait_min)
        poll = max(1.0, min(30.0, orphan_wait_min * 6))
        now, why = time.time(), None
        if now >= eff_deadline:
            why = 'hard stop after %.2f h' % eff_max_h
        elif s is not None:
            orphan = None if alive(s.get('serve')) else (orphan or now)
            if orphan and now - orphan >= orphan_wait_min * 60:
                why = 'proxy gone for %.1f min' % orphan_wait_min
        if why:
            log('watchdog %s: %s, stopping the VM' % (name, why))
            kill_rec((s or {}).get('tunnel'))
            target_rt = str((s or {}).get('runtime_name') or '').strip()
            target_ep = str((s or {}).get('endpoint') or '').strip()
            final_st = 'unknown'
            for _ in range(3):
                colab_py = _public_api_colab_py()
                if colab_py:
                    g4_allocator.run_stop_session_subprocess(
                        colab_py,
                        name,
                        runtime_name=target_rt,
                        endpoint=target_ep,
                    )
                else:
                    colab(['stop', '-s', name], 120)
                final_st = _probe_target_session_state(
                    name, expected_endpoint=target_ep, expected_runtime_name=target_rt, restore_if_missing=False
                )
                if final_st == 'gone':
                    break
                time.sleep(5)
            st_lbl = 'stopped' if final_st == 'gone' else ('STATE UNKNOWN' if final_st == 'unknown' else 'STILL ACTIVE')
            log('watchdog %s: session %s' % (name, st_lbl))
            return
        time.sleep(max(0.2, min(poll, eff_deadline - now)))


def drain(p, on_create=None):
    for raw in p.stderr:
        line = raw.decode('utf-8', 'replace').strip()
        if line and not re.search(r'open failed: connect failed', line):
            log('tunnel: ' + line[-300:], echo=False)
            if on_create and re.search(r'\[colab\] Creating (runtime|session)', line):
                on_create()


class Manager:
    """VM lifecycle inside serve: idempotent G4 queueing, multi-layer watchdog, tunnel repair, and ledger settlement."""

    def __init__(self):
        self.cond = threading.Condition()
        self.state, self.steps, self.attempt, self.errors, self.begun = 'off', [], 0, {}, 0.0
        self.fail_until, self.fail_msg, self.stop_reason = 0.0, '', None
        self.active, self.last_activity, self.served = 0, time.time(), 0
        self.extra_idle_s = 0.0
        self.queue_status = ''
        self.last_heartbeat = 0.0
        self.last_vm_poll = 0.0
        self.last_balance = None
        self.last_balance_ts = 0.0
        self.live_balance = None
        self.live_cu_rate = None
        self._rate_samples = []
        self._last_usage_poll = 0.0
        self.orphans = []
        self.cancel_event = threading.Event()
        self.tunnel, self.port, self.tunnel_ok, self.repairing = None, None, False, False
        self.sess, self.closing, self.last_retry = None, False, 0.0
        self.tlock, self.no_tunnel, self.last_stop = threading.Lock(), False, None
        self._no_wait = False
        self._backoff_profile = 'standard'
        self._queue_timeout_override_s = None
        self._pending_warmup_min = 0.0
        self.scheduled_hold_until = 0.0
        self.scheduled_first_req_seen = False
        self.ready_ts = 0.0
        self.on_notify = None
        self._start_source = 'manual'
        self._start_slot_label = ''
        self._preserve_nbh_on_stop = False
        self._last_alloc_safe_clear_nbh = False
        self._adopt_external_endpoint = ''
        self._adopted_external_ep = ''
        self._last_orphan_scan = 0.0
        self._orphan_scanning = False
        self._cloud_scan_started = False
        self._cloud_scan_started_at = 0.0
        self._initial_cloud_scan_done = threading.Event()
        self._notified_external_g4_eps = set()
        self.queue = iq_mod.InferenceQueue(
            max_concurrency=MAX_CONCURRENCY,
            max_queue=MAX_QUEUE,
            queue_timeout_s=INFER_QUEUE_TIMEOUT_S,
        )
        self.tunnel_state = 'off'  # off | ok | reconnecting | session_unknown | down
        self.tunnel_reconnects = 0
        self.last_session_probe = ''
        self._tunnel_health_fails = 0
        self._last_tunnel_check = 0.0
        self._last_metrics_poll = 0.0
        self._metrics_poll_interval_s = 2.0
        self._metrics_polling = False
        self._metrics_epoch = 0
        self._metrics_polling_epoch = None
        self._session_epoch = 0
        self._last_token_refresh = 0.0
        self._hb_inflight = False
        self._hb_inflight_epoch = None
        self._hb_retry_after = 0.0
        self.vm_metrics = None
        self.last_crash = None
        self._fetched_crash_key = None
        self._fetching_crash_key = None
        self._last_low_ram_warn_ts = 0.0
        self._last_crit_ram_warn_ts = 0.0
        self._saved_low_ram_snapshot = False
        self._external_balance_jump = False
        self.live_decode = lt_mod.LiveDecodeTracker(window_s=8.0, stale_after_s=10.0)
        self._repair_backoffs = (2.0, 4.0, 8.0, 15.0, 20.0)
        self._repair_steady_s = 30.0
        self._repair_gone_confirm_s = 3.0

    def _push_config_summary(self):
        img, ctx = choice()
        ctx_k = '%dK' % int(round(int(ctx or 262144) / 1024.0))
        return 'DeepSeek %s · %s · %s' % (active_model_gen(), ctx_k, '看图' if img else '纯文本')

    def _emit_notify(self, kind, title, message):
        cb = self.on_notify
        if cb is None:
            return
        def _send():
            try:
                cb(kind, title, message)
            except Exception:
                pass
        threading.Thread(target=_send, daemon=True).start()

    def _notify_all(self, kind, title, message, push_event=None, push_meta=None):
        self._emit_notify(kind, title, message)
        try:
            ev = push_event or (kind if kind in pushplus_mod.EVENT_ORDER else None)
            if ev:
                get_pushplus().dispatch_async(ev, title, message, meta=push_meta)
        except Exception:
            pass

    def _source_label(self):
        if self._start_source == 'scheduled':
            return '定时「%s」' % (self._start_slot_label or '定时抢卡')
        if self._start_source == 'api':
            return 'API 自动唤醒'
        if self._start_source == 'adopt_external':
            return '接管外部 G4'
        if self._start_source == 'adopt':
            return '接管云端实例'
        return '手动申请'

    def ready(self):
        return self.state == 'ready' and self.tunnel_ok

    def enter(self):
        with self.cond:
            if self.ready():
                self.active += 1
                return True
        return False

    def leave(self, served=1):
        drop_hold = False
        with self.cond:
            self.active -= 1
            self.served += served
            self.last_activity = time.time()
            if served > 0 and self.scheduled_hold_until > 0 and not self.scheduled_first_req_seen:
                self.scheduled_first_req_seen = True
                self.scheduled_hold_until = 0.0
                drop_hold = True
        if drop_hold:
            push_vm_watchdog_overrides_async(self)

    def extend_idle(self, minutes_add):
        with self.cond:
            self.last_activity = time.time()
            self.extra_idle_s += max(0.0, float(minutes_add) * 60.0)

    def _effective_idle_limit_s(self):
        em = effective_idle_min()
        if em <= 0:
            return 0.0
        base_s = em * 60.0 + self.extra_idle_s
        if self.scheduled_hold_until > 0 and not self.scheduled_first_req_seen and self.ready_ts > 0:
            return max(base_s, self.scheduled_hold_until - self.ready_ts)
        return base_s

    def acquire(self, on_tick=None, every=KEEPALIVE_S):
        t0 = time.time()
        tick, mine = t0 + every, None
        while True:
            with self.cond:
                if self.ready():
                    self.active += 1
                    return None
                if mine is not None and mine in self.errors:
                    return self.errors[mine]
                if mine is None and self.state in ('off', 'stopping') and time.time() < self.fail_until:
                    return self.fail_msg
                if self.state == 'off':
                    if self.closing:
                        return 'proxy is shutting down'
                    self._backoff_profile = 'standard'
                    self._queue_timeout_override_s = None
                    self._pending_warmup_min = 0.0
                    self._start_source = 'api'
                    self._start_slot_label = ''
                    self._begin(True)
                if self.state == 'starting':
                    mine = self.attempt
                self.cond.wait(max(0.05, tick - time.time()))
            if time.time() >= tick:
                tick += every
                if on_tick:
                    on_tick(int(time.time() - t0))

    def wait_off(self, on_tick=None, limit=900, every=KEEPALIVE_S):
        t0 = time.time()
        tick = t0 + every
        while time.time() - t0 < limit:
            with self.cond:
                if self.state == 'off':
                    return os.path.exists(SESSION)
                self.cond.wait(max(0.05, tick - time.time()))
            if time.time() >= tick:
                tick += every
                if on_tick:
                    on_tick(int(time.time() - t0))
        return True

    def adopt(self):
        with self.cond:
            if self.state == 'off':
                self._start_source = 'adopt'
                self._start_slot_label = ''
                self._begin(False)

    def is_initial_cloud_scan_pending(self, max_wait_s=25.0):
        """True while startup `discover_cloud_async()` is still scanning active cloud sessions."""
        if not self._cloud_scan_started or self._initial_cloud_scan_done.is_set():
            return False
        return (time.time() - self._cloud_scan_started_at) < float(max_wait_s)

    def _notify_new_external_g4(self):
        g4 = wd_mod.find_adoptable_g4(self.orphans)
        if not g4:
            self._notified_external_g4_eps.clear()
            return
        key = str(g4.get('endpoint') or g4.get('display') or 'G4')
        if key in self._notified_external_g4_eps:
            return
        self._notified_external_g4_eps.add(key)
        disp = str(g4.get('display') or key)
        self._notify_all(
            'info',
            '检测到云端已有活跃 G4 实例',
            '发现未托管的 %s，已自动暂停定时抢卡避让；如需部署 DeepSeek 请点击顶部蓝色横幅「一键接管并部署 DeepSeek」。' % disp,
            push_event='external_g4',
            push_meta={'display': disp},
        )

    def discover_cloud_async(self):
        """Adopt local session immediately if present and proactively scan Colab cloud sessions + balance."""
        self._cloud_scan_started = True
        self._cloud_scan_started_at = time.time()
        self._initial_cloud_scan_done.clear()
        if os.path.exists(SESSION):
            self.adopt()
        if os.environ.get('LLM_COLAB') and not os.path.exists(SESSION):
            self._initial_cloud_scan_done.set()
            return

        def _probe():
            try:
                colab_py = _public_api_colab_py()
                if colab_py:
                    res = g4_allocator.run_list_runtimes_subprocess(colab_py, session_name=NAME, timeout=45)
                    if res.get('ok'):
                        self.orphans = list(res.get('orphans') or [])
                        self._last_orphan_scan = time.time()
                        self._notify_new_external_g4()
                        if res.get('session_alive') and self.state == 'off' and not (load_session() or {}).get('stopping'):
                            log('discovered live cloud session %s on startup (Public API), adopting it' % NAME)
                            self.adopt()
                        return
                rc, out = colab(['sessions'], 45)
                if rc == 0:
                    self.orphans = wd_mod.find_orphan_sessions(out, NAME)
                    self._last_orphan_scan = time.time()
                    self._notify_new_external_g4()
                    if ('[%s]' % NAME) in (out or '') and self.state == 'off' and not (load_session() or {}).get('stopping'):
                        log('discovered live cloud session %s on startup, adopting it' % NAME)
                        self.adopt()
            except Exception:
                pass
            finally:
                self._initial_cloud_scan_done.set()
            if self.last_balance is None:
                try:
                    bal, _ = usage()
                    if bal is not None:
                        self.last_balance, self.last_balance_ts = bal, time.time()
                except Exception:
                    pass

        threading.Thread(target=_probe, daemon=True).start()

    def start_async(self, no_wait=False):
        with self.cond:
            if self.state == 'off' and not self.closing:
                self._no_wait = bool(no_wait)
                self._backoff_profile = 'standard'
                self._queue_timeout_override_s = None
                self._pending_warmup_min = 0.0
                self._start_source = 'manual'
                self._start_slot_label = ''
                self._begin(True)
                return True
        return False

    def start_scheduled(self, queue_timeout_s, backoff_profile='gentle', warmup_hold_min=30, slot_label=''):
        with self.cond:
            if self.state == 'off' and not self.closing:
                self._no_wait = False
                self._backoff_profile = str(backoff_profile or 'gentle')
                self._queue_timeout_override_s = max(60.0, float(queue_timeout_s))
                self._pending_warmup_min = max(0.0, float(warmup_hold_min or 0))
                self._start_source = 'scheduled'
                self._start_slot_label = str(slot_label or '定时抢卡')
                self._begin(True)
                return True
        return False

    def refresh_orphans(self, timeout=30):
        """Query cloud sessions (Public API first, fallback CLI) and refresh `self.orphans`."""
        try:
            colab_py = _public_api_colab_py()
            if colab_py:
                res = g4_allocator.run_list_runtimes_subprocess(colab_py, session_name=NAME, timeout=timeout)
                if res.get('ok'):
                    self.orphans = list(res.get('orphans') or [])
                    self._last_orphan_scan = time.time()
                    self._notify_new_external_g4()
                    return list(self.orphans)
            rc, out = colab(['sessions'], timeout)
            if rc == 0:
                self.orphans = wd_mod.find_orphan_sessions(out, NAME)
                self._last_orphan_scan = time.time()
                self._notify_new_external_g4()
        except Exception:
            pass
        return list(self.orphans)

    def refresh_orphans_async(self):
        if self._orphan_scanning:
            return
        self._orphan_scanning = True

        def _scan():
            try:
                self.refresh_orphans(timeout=30)
            finally:
                self._orphan_scanning = False

        threading.Thread(target=_scan, daemon=True).start()

    def clean_orphans(self, endpoint=''):
        """Release specified unmanaged instance (or all orphans when endpoint is empty)."""
        ep_filter = str(endpoint or '').strip()
        cur = list(self.orphans)
        if ep_filter:
            targets = [o for o in cur if o.get('endpoint') == ep_filter or o.get('name') == ep_filter]
            if not targets:
                targets = [{'name': '?', 'endpoint': ep_filter}]
        else:
            targets = cur

        cleaned = []
        unnamed_eps = []
        rt_map = {}
        colab_py = _public_api_colab_py()
        for o in targets:
            oname = str(o.get('name') or '?')
            oep = str(o.get('endpoint') or '').strip()
            ort = str(o.get('runtime_name') or '').strip()
            if oep and ort:
                rt_map[oep] = ort
            if oname != '?':
                ok_stop = False
                if colab_py:
                    ok_stop = g4_allocator.run_stop_session_subprocess(colab_py, oname, runtime_name=ort, endpoint=oep)
                if not ok_stop:
                    rc, _ = colab(['stop', '-s', oname], 60)
                    ok_stop = (rc == 0)
                if ok_stop:
                    cleaned.append(oep or oname)
                elif oep:
                    unnamed_eps.append(oep)
            elif oep:
                unnamed_eps.append(oep)

        if unnamed_eps and not os.environ.get('LLM_COLAB'):
            colab_exe = COLAB[0] if COLAB else None
            cp = colab_py or g4_allocator.find_colab_python(colab_exe)
            if cp:
                unassigned = g4_allocator.run_unassign_endpoints_subprocess(cp, unnamed_eps, runtime_names=rt_map)
                cleaned.extend(unassigned)

        cleaned_set = set(cleaned)
        if cleaned_set:
            self.orphans = [
                o for o in self.orphans
                if (o.get('endpoint') not in cleaned_set) and (o.get('name') not in cleaned_set)
            ]
        if not os.environ.get('LLM_COLAB'):
            self.refresh_orphans(timeout=30)
        return cleaned

    def adopt_external_async(self, endpoint=''):
        """Adopt an active unmanaged cloud G4 runtime (e.g. from Colab Web UI) and deploy DeepSeek."""
        ep = str(endpoint or '').strip()
        with self.cond:
            if self.state != 'off' or self.closing:
                return False
            if ep:
                matched = next((o for o in self.orphans if o.get('endpoint') == ep), None)
                if matched and not matched.get('adoptable') and str(matched.get('accelerator') or '').upper() != 'G4':
                    raise ValueError('只能接管 G4 显卡实例，当前实例为 %s' % (matched.get('accelerator') or '非 G4'))
            else:
                g4 = wd_mod.find_adoptable_g4(self.orphans)
                if g4:
                    ep = str(g4.get('endpoint') or '').strip()
            self._adopt_external_endpoint = ep
            self._adopted_external_ep = ''
            self._no_wait = True
            self._backoff_profile = 'standard'
            self._queue_timeout_override_s = None
            self._pending_warmup_min = 0.0
            self._start_source = 'adopt_external'
            self._start_slot_label = '接管外部 G4'
            self._begin(True)
            return True

    def _begin(self, new):
        self.attempt += 1
        self._session_epoch += 1
        self._hb_inflight = False
        self._hb_inflight_epoch = None
        self._hb_retry_after = 0.0
        self.queue.cancel_all_queued('vm_restarting')
        self.cancel_event.clear()
        self._preserve_nbh_on_stop = False
        self._last_alloc_safe_clear_nbh = False
        self.state, self.steps, self.stop_reason, self.no_tunnel, self.begun = 'starting', [], None, False, time.time()
        self.extra_idle_s = 0.0
        self.queue_status = ''
        threading.Thread(target=self._run_start, args=(self.attempt, new), daemon=True).start()

    def _check_stop(self):
        if self.stop_reason or self.cancel_event.is_set():
            raise StartError('start cancelled (%s)' % (self.stop_reason or 'cancelled'))

    def _run_start(self, attempt, new):
        preserve_existing = False
        try:
            ok, err = self._start(new), None
        except StartError as e:
            ok, err = False, str(e)
            preserve_existing = bool(getattr(e, 'preserve_existing', False))
        except Exception as e:
            ok, err = False, 'internal error: %r' % e
        push_hold = False
        with self.cond:
            if ok and not self.stop_reason:
                now_ts = time.time()
                self._session_epoch += 1
                self._hb_inflight = False
                self._hb_inflight_epoch = None
                self._hb_retry_after = 0.0
                self.state, self.tunnel_ok, self.last_activity, self.queue_status = 'ready', True, now_ts, ''
                self.tunnel_state = 'ok'
                self._tunnel_health_fails = 0
                self._reset_live_telemetry_locked('ready', clear_metrics=True)
                self.last_heartbeat = now_ts
                self.ready_ts = now_ts
                self.live_cu_rate = None
                self.live_balance = None
                self._rate_samples = []
                # Trigger first live CU/h rate sample ~45s after ready, then every 5 min
                self._last_usage_poll = now_ts - 255.0
                if self._pending_warmup_min > 0:
                    self.scheduled_hold_until = now_ts + self._pending_warmup_min * 60.0
                    self.scheduled_first_req_seen = False
                    push_hold = True
                else:
                    self.scheduled_hold_until = 0.0
                    self.scheduled_first_req_seen = False
                self.cond.notify_all()
            else:
                if ok:
                    err = 'start cancelled (%s)' % self.stop_reason
                if err is None:
                    self.state = 'off'
                    self.cond.notify_all()
                    return
                was_cancelled = bool(self.stop_reason or self.cancel_event.is_set() or 'cancelled' in str(err).lower())
                if was_cancelled:
                    cancel_why = self.stop_reason or 'user cancelled'
                    self.errors[attempt] = 'start cancelled (%s)' % cancel_why
                    self.fail_msg, self.fail_until = '', 0.0
                    self.state = 'stopping'
                    self.queue_status = ''
                    self.cond.notify_all()
                    push_hold = ('cancelled', cancel_why)
                elif preserve_existing:
                    # Aborted before any new allocation because existing/cloud state is unknown or still stopping:
                    # transition back to 'off' WITHOUT invoking stop_cloud() or touching session.json!
                    self.errors[attempt], self.fail_msg, self.fail_until = err, err, time.time() + FAIL_COOLDOWN
                    self.state = 'off'
                    self.queue_status = ''
                    self.cond.notify_all()
                    push_hold = ('preserved', err)
                else:
                    self.errors[attempt], self.fail_msg, self.fail_until = err, err, time.time() + FAIL_COOLDOWN
                    self.state = 'stopping'
                    self.queue_status = ''
                    self.cond.notify_all()
                    push_hold = ('failed', err)
        if not isinstance(push_hold, tuple):
            if push_hold:
                push_vm_watchdog_overrides_async(self)
            src_txt = self._source_label()
            if self._start_source == 'scheduled' and self._pending_warmup_min > 0:
                ready_msg = '%s的 DeepSeek %s 已就绪，保底预热等待 %d 分钟，可立即对话。' % (
                    src_txt, active_model_gen(), int(self._pending_warmup_min)
                )
            else:
                idle_txt = '已关闭' if effective_idle_min() <= 0 else ('%g 分钟' % effective_idle_min())
                ready_msg = 'DeepSeek %s 已就绪（%s），空闲自动退租：%s，可立即对话。' % (
                    active_model_gen(), src_txt, idle_txt
                )
            boot_s = None
            if self.sess and self.sess.get('t0'):
                boot_s = max(0.0, time.time() - float(self.sess['t0']))
            self._notify_all(
                'ready',
                'G4 模型已就绪，可立即对话',
                ready_msg,
                push_event='ready',
                push_meta={
                    'source': src_txt,
                    'config': self._push_config_summary(),
                    'boot_s': boot_s,
                },
            )
            if self._start_source == 'adopt_external':
                try:
                    get_scheduler(self).mark_external_g4_ready(endpoint=self._adopted_external_ep)
                except Exception as exc:
                    log('scheduler external ready sync failed: %r' % exc, echo=False)
            return
        if push_hold[0] == 'cancelled':
            log('start cancelled (%s)' % push_hold[1])
            self._stop(push_hold[1])
        elif push_hold[0] == 'preserved':
            log('start aborted (preserving existing/unknown cloud state): ' + push_hold[1])
            self._notify_all(
                'failed',
                'G4 启动已避让',
                '%s（现有云端实例与本地状态均已保留）。' % str(push_hold[1])[:140],
                push_event='failed',
                push_meta={'reason': str(push_hold[1])[:120], 'action': '现有云端实例与本地状态均已保留'},
            )
        else:
            log('start failed: ' + push_hold[1])
            self._notify_all(
                'failed',
                'G4 启动失败',
                '启动异常中止：%s（详见脱敏运行日志）。' % str(push_hold[1])[:140],
                push_event='failed',
                push_meta={'reason': str(push_hold[1])[:120], 'action': '启动异常中止，详见控制台脱敏日志'},
            )
            if self._start_source == 'adopt_external':
                self._detach_adopted_external('adopt deploy failed')
            else:
                self._stop('start failed')

    def request_stop(self, reason, only_idle=False, preserve_nbh=False):
        with self.cond:
            if only_idle:
                lim = self._effective_idle_limit_s()
                if lim <= 0 or not (self.state == 'ready' and self.active == 0 and time.time() - self.last_activity > lim):
                    return
            if self.state == 'starting':
                self.stop_reason = reason
                self._preserve_nbh_on_stop = bool(preserve_nbh)
                self.cancel_event.set()
                return
            if self.state == 'stopping' or (self.state == 'off' and not os.path.exists(SESSION)):
                return
            self.state = 'stopping'
            self._session_epoch += 1
            self._hb_inflight = False
            self._hb_inflight_epoch = None
            self._reset_live_telemetry_locked('offline', clear_metrics=True)
            self.cond.notify_all()
        self.queue.cancel_all_queued('vm_stopped')
        log('stopping the VM (%s)' % reason)
        threading.Thread(target=self._stop, args=(reason,), daemon=True).start()

    def _stop(self, reason):
        with self.tlock:
            self.no_tunnel = True
            self._kill_tunnel()
        self.queue.cancel_all_queued('vm_stopped')
        was_unallocated_stop = False
        still_active = False
        stop_state = 'gone'
        try:
            served_cnt = self.served
            clear_nbh = bool(self._last_alloc_safe_clear_nbh and not self._preserve_nbh_on_stop)
            still_active = bool(stop_cloud(
                load_session(),
                reason,
                served=served_cnt,
                clear_nbh=clear_nbh,
                external_balance_jump=bool(self._external_balance_jump),
            ))
            cu, ran = _cache.get('stopped', (None, None))
            stop_state = str(_cache.get('stop_state') or ('alive' if still_active else 'gone'))
            was_unallocated_stop = (cu is None and ran is None and not still_active)
            pending_lro_after_cancel = bool(was_unallocated_stop and not clear_nbh)
            self.last_stop = {
                'reason': reason,
                'cu': cu,
                'ran': ran,
                'at': time.time(),
                'still_active': still_active,
                'stop_state': stop_state,
            }
            if reason != 'desktop exit':
                if still_active:
                    self._notify_all(
                        'failed',
                        'G4 退租未确认，请检查云端状态',
                        '原因：%s · 当前云端实例状态为 %s（尚未确认释放，本地会话已保留并将自动安全重试）。' % (
                            reason, '未知/查询失败' if stop_state == 'unknown' else '仍在线'
                        ),
                        push_event='failed',
                        push_meta={
                            'reason': '%s（云端状态：%s）' % (reason, '未知/查询失败' if stop_state == 'unknown' else '仍在线'),
                            'action': '尚未确认释放，本地会话已保留并将安全重试',
                        },
                    )
                elif cu is not None or ran is not None:
                    bal_end = _cache.get('stopped_balance')
                    if bal_end is None:
                        bal_end = self.last_balance
                    self._notify_all(
                        'stopped',
                        'G4 已退租释放',
                        '原因：%s · 本次运行 %s，估算 %.2f CU（已停止计费）。' % (reason, mmss(ran or 0), float(cu or 0.0)),
                        push_event='stopped',
                        push_meta={
                            'reason': reason,
                            'ran_s': ran,
                            'cu': cu,
                            'balance': bal_end,
                        },
                    )
        except Exception as e:
            log('stop failed: %r' % e)
        with self.cond:
            self._session_epoch += 1
            self._hb_inflight = False
            self._hb_inflight_epoch = None
            self.state, self.tunnel_ok, self.sess, self.extra_idle_s = 'off', False, None, 0.0
            self.tunnel_state = 'off'
            self._reset_live_telemetry_locked('offline', clear_metrics=True)
            self._tunnel_health_fails = 0
            self.scheduled_hold_until = 0.0
            self.scheduled_first_req_seen = False
            self.ready_ts = 0.0
            self._pending_warmup_min = 0.0
            self._backoff_profile = 'standard'
            self._queue_timeout_override_s = None
            self._preserve_nbh_on_stop = False
            self._last_alloc_safe_clear_nbh = False
            self._adopt_external_endpoint = ''
            self._adopted_external_ep = ''
            self.cond.notify_all()
        if was_unallocated_stop and reason != 'desktop exit' and not os.environ.get('LLM_COLAB'):
            self.refresh_orphans_async()
            if pending_lro_after_cancel:
                def _delayed_lro_reconcile():
                    for wait_s in (15.0, 30.0):
                        time.sleep(wait_s)
                        if self.closing or self.state != 'off':
                            return
                        self.refresh_orphans_async()
                threading.Thread(target=_delayed_lro_reconcile, daemon=True).start()

    def _detach_adopted_external(self, reason):
        """Detach local CLI binding after an external G4 adopt failure WITHOUT unassigning the user's cloud GPU."""
        with self.tlock:
            self.no_tunnel = True
            self._kill_tunnel()
        self.queue.cancel_all_queued('vm_stopped')
        try:
            s = load_session()
            if s:
                cleanup_local(s)
            if not os.environ.get('LLM_COLAB'):
                colab_exe = COLAB[0] if COLAB else None
                colab_py = g4_allocator.find_colab_python(colab_exe)
                if colab_py:
                    g4_allocator.run_detach_session_subprocess(colab_py, NAME)
            log('接管部署未完成 (%s)：已仅解绑本地会话，云端 G4 实例仍保留未释放，可修复后重试接管' % reason)
        except Exception as exc:
            log('detach adopted external error: %r' % exc, echo=False)
        with self.cond:
            self._session_epoch += 1
            self._hb_inflight = False
            self._hb_inflight_epoch = None
            self.state, self.tunnel_ok, self.sess, self.extra_idle_s = 'off', False, None, 0.0
            self.tunnel_state = 'off'
            self._reset_live_telemetry_locked('offline', clear_metrics=True)
            self._tunnel_health_fails = 0
            self.scheduled_hold_until = 0.0
            self.scheduled_first_req_seen = False
            self.ready_ts = 0.0
            self._pending_warmup_min = 0.0
            self._adopt_external_endpoint = ''
            self._adopted_external_ep = ''
            self.cond.notify_all()
        if not os.environ.get('LLM_COLAB'):
            self.refresh_orphans_async()

    def _stage(self, s, key, t0):
        s['stages'][key] = round(time.time() - t0, 1)
        save_session(s)

    def activity(self):
        if self.queue_status:
            return self.queue_status
        done = {key for key, _, _ in self.steps}
        if 'allocated' not in done:
            return 'allocating a G4 GPU'
        if 'uploaded' not in done:
            return 'uploading the boot files'
        todo = [w for k, w in (('model', 'downloading the model'), ('build', 'building llama.cpp')) if k not in done]
        rest = [w for k, w in LATER if k not in done]
        todo = [] if len(rest) < len(LATER) else todo
        return ' and '.join(todo) if todo else rest[0] if rest else 'opening the endpoint'

    def _start(self, new):
        if self._start_source == 'adopt_external':
            s = load_session()
            if s:
                if s.get('stopping'):
                    raise StartError('上一台 G4 退租未确认，请等待释放完成后再接管', preserve_existing=True)
                cleanup_local(s)
            s, already_booted = self._launch_adopted_external(self._adopt_external_endpoint)
            self._await_ready(s, adopted=already_booted)
            return True
        s = load_session()
        ep = str((s or {}).get('endpoint') or '').strip()
        rt = str((s or {}).get('runtime_name') or '').strip()
        st = _probe_target_session_state(
            NAME,
            expected_endpoint=ep,
            expected_runtime_name=rt,
            restore_if_missing=bool(s and not s.get('stopping') and (ep or rt)),
        )
        if s and s.get('stopping'):
            if st == 'gone':
                stop_cloud(s, 'stop confirmed')
                if not new:
                    return False
                s = None
            else:
                if new:
                    raise StartError('上一台 G4 退租状态未确认 (%s)，禁止重复申请新实例' % st, preserve_existing=True)
                log('pending stop for session %s still unresolved (%s); preserving session.json' % (NAME, st), echo=False)
                return False
        if st == 'alive':
            log('session %s is running, adopting it' % NAME)
            s = s or {'name': NAME, 'started': time_utils.format_beijing(), 't0': time.time(), 'stages': {}}
            s['adopted'] = True
            s.pop('stopping', None)
            s.pop('stop_state', None)
            s['serve'] = me()
            if not alive(s.get('watchdog')):
                s['watchdog'] = spawn_watchdog(s['t0'])
            save_session(s)
            self.sess = s
            self.steps += [('allocated', time.time(), None), ('uploaded', time.time(), None)]
            self._await_ready(s, adopted=True)
        elif st == 'unknown':
            if not new:
                if s:
                    log('cloud session probe returned unknown on adopt; preserving session.json', echo=False)
                return False
            raise StartError('无法确认云端实例状态 (unknown)，禁止自动新租或清理本地会话，请稍后重试', preserve_existing=True)
        elif not new:
            if s:
                cleanup_local(s)
                log('cleaned up state of the stopped session %s' % NAME)
            return False
        else:
            if s:
                cleanup_local(s)
            s = self._launch()
            self._await_ready(s, adopted=False)
        return True

    def _launch_adopted_external(self, endpoint=''):
        envs = boot_env()
        try:
            missing = missing_vm_files()
        except OSError as e:
            raise StartError('cannot read vm/ (LLM_VM_DIR %s): %s' % (VM_DIR, e))
        if missing:
            raise StartError('vm/ is incomplete, missing: ' + ', '.join(missing))
        for p in (KEY_FILE, SSH_KEY):
            if not os.path.exists(p):
                raise StartError('missing %s; run: python3 llm.py setup' % p)

        bal, _ = usage()
        if bal is not None:
            self.last_balance, self.last_balance_ts = bal, time.time()
        self._check_stop()

        nbh_path = os.path.join(STATE, 'allocator_nbh.json')
        vram_info = 'G4'
        adopted_ep = str(endpoint or '').strip()
        adopted_rt_name = ''
        if not os.environ.get('LLM_COLAB'):
            blocked = g4_allocator.find_inaccessible_colab_locks()
            if blocked:
                raise StartError('Windows lock permission error (WinError 5) on: %s' % ', '.join(blocked))
            colab_exe = COLAB[0] if COLAB else None
            colab_py = g4_allocator.find_colab_python(colab_exe)
            if not colab_py:
                raise StartError('未找到 google-colab-cli Python 运行时，无法接管外部 G4 实例')
            self.queue_status = '正在接管云端 G4 并验真 96GB 显存...'
            try:
                res = g4_allocator.run_adopt_subprocess(
                    colab_py, NAME, endpoint=adopted_ep, gpu='G4',
                    colab_exe=colab_exe, nbh_file=nbh_path, log_fn=log,
                )
            except g4_allocator.AllocationError as exc:
                self.queue_status = ''
                raise StartError(str(exc))
            self.queue_status = ''
            adopted_ep = str(res.get('endpoint') or adopted_ep)
            adopted_rt_name = str(res.get('runtime_name') or '')
            vram_info = str(res.get('vram_info') or 'G4')
        else:
            if not session_alive() and not adopted_ep:
                raise StartError('未检测到可接管的云端 G4 实例')

        self._adopted_external_ep = adopted_ep
        if adopted_ep:
            self.orphans = [o for o in self.orphans if o.get('endpoint') != adopted_ep]
        self._check_stop()

        # Probe whether DeepSeek boot timeline is already active on this external G4
        rc_tl, out_tl = vm_timeline()
        tl_lines = [l for l in (out_tl or '').splitlines() if re.match(r'^\d+s ', l)]
        tl_bad = [l for l in tl_lines if re.search(r'FAILED|died|GUARD', l)]
        t_vm = time.time()

        if rc_tl == 0 and tl_lines and not tl_bad:
            s = {
                'name': NAME,
                'started': time_utils.format_beijing(),
                'balance_start': bal,
                't0': t_vm,
                'stages': {'allocated': 0.0},
                'adopted': True,
                'adopted_external': True,
                'endpoint': adopted_ep,
                'runtime_name': adopted_rt_name,
                'serve': me(),
                'choice': list(choice()),
                'model_gen': active_model_gen(),
                'engram_mode': active_engram_mode(),
                'draft': active_draft(),
                'uncensor': active_uncensor(),
            }
            s['watchdog'] = spawn_watchdog(t_vm)
            save_session(s)
            self.sess = s
            log('adopted external G4 %s (%s) with active DeepSeek boot timeline' % (adopted_ep or NAME, vram_info))
            self.steps += [('allocated', time.time(), '已接管云端 G4'), ('uploaded', time.time(), None)]
            return s, True

        s = {
            'name': NAME,
            'started': time_utils.format_beijing(),
            'balance_start': bal,
            't0': t_vm,
            'stages': {'allocated': 0.0},
            'adopted_external': True,
            'endpoint': adopted_ep,
            'runtime_name': adopted_rt_name,
            'serve': me(),
            'choice': list(choice()),
            'model_gen': active_model_gen(),
            'engram_mode': active_engram_mode(),
            'draft': active_draft(),
            'uncensor': active_uncensor(),
        }
        save_session(s)
        self.sess = s
        s['watchdog'] = spawn_watchdog(t_vm)
        save_session(s)
        log('adopted external G4 %s (%s), deploying DeepSeek %s' % (adopted_ep or NAME, vram_info, active_model_gen()))
        self.steps.append(('allocated', time.time(), '已接管云端 G4'))
        self._notify_all(
            'allocated',
            '已接管云端 G4，正在部署 DeepSeek',
            '已接管外部 G4 实例 %s（%s），正在上传启动包并加载 DeepSeek %s。' % (
                adopted_ep or NAME, vram_info, active_model_gen()
            ),
            push_event='allocated',
            push_meta={
                'source': '接管外部 G4',
                'config': self._push_config_summary(),
                'adopted': True,
            },
        )
        bundle = os.path.join(STATE, 'bundle.tgz')
        try:
            build_bundle(bundle)
            ok_bind, err_bind = _ensure_public_api_target_binding(s)
            if not ok_bind:
                raise StartError('bundle upload blocked (target session unverified): ' + err_bind)
            rc, out = colab(['upload', '-s', NAME, bundle, '/content/bundle.tgz'], 120)
        finally:
            try:
                os.remove(bundle)
            except OSError:
                pass
        if rc != 0 or 'Upload failed' in out:
            raise StartError('bundle upload failed: ' + out.strip()[-200:])
        self._maybe_upload_build_cache()
        self._check_stop()
        rc, out = vmx(
            boot_cmd(envs), 60,
            expected_endpoint=str(s.get('endpoint') or ''),
            expected_runtime_name=str(s.get('runtime_name') or ''),
        )
        if 'BOOT_STARTED' not in out:
            raise StartError('boot start failed: ' + out.strip()[-300:])
        self._stage(s, 'boot_started', t_vm)
        self.steps.append(('uploaded', time.time(), None))
        log('boot started on adopted external G4 after %.0f s' % s['stages']['boot_started'])
        return s, False

    def _allocate_g4(self, bal):
        no_wait = self._no_wait or os.environ.get('LLM_NO_WAIT') == '1'
        queue_s = float(self._queue_timeout_override_s if self._queue_timeout_override_s is not None else float(QUEUE_TIMEOUT_MIN) * 60.0)
        bp = self._backoff_profile or 'standard'
        nbh_path = os.path.join(STATE, 'allocator_nbh.json')
        # When running against real google-colab-cli (no LLM_COLAB test override), use idempotent allocator
        if not os.environ.get('LLM_COLAB'):
            blocked = g4_allocator.find_inaccessible_colab_locks()
            if blocked:
                raise StartError('Windows lock permission error (WinError 5) on: %s' % ', '.join(blocked))
            colab_exe = COLAB[0] if COLAB else None
            colab_py = g4_allocator.find_colab_python(colab_exe)
            if colab_py:
                try:
                    self.queue_status = 'requesting G4 via official OAuth2 API'
                    res = g4_allocator.run_allocator_subprocess(
                        colab_py, NAME, gpu='G4', min_balance=MIN_BALANCE,
                        queue_timeout_s=queue_s, no_wait=no_wait, colab_exe=colab_exe,
                        cancel_event=self.cancel_event, log_fn=log,
                        status_fn=lambda msg: setattr(self, 'queue_status', msg),
                        backoff_profile=bp, nbh_file=nbh_path,
                    )
                    self.queue_status = ''
                    return res
                except g4_allocator.AllocationError as exc:
                    self.queue_status = ''
                    self._last_alloc_safe_clear_nbh = bool(getattr(exc, 'safe_to_clear_nbh', False))
                    if getattr(exc, 'code', None) in (4, 10):
                        self.refresh_orphans_async()
                    raise StartError(str(exc))
                except Exception as exc:
                    log('direct allocator unavailable (%r), falling back to CLI' % exc, echo=False)
        try:
            res = g4_allocator.allocate_via_cli_fallback(
                NAME, colab, gpu='G4', queue_timeout_s=queue_s, no_wait=no_wait,
                cancel_event=self.cancel_event, log_fn=log,
                status_fn=lambda msg: setattr(self, 'queue_status', msg),
                max_attempts_override=2 if os.environ.get('LLM_COLAB') else None,
                backoff_profile=bp,
            )
            self.queue_status = ''
            return res
        except g4_allocator.AllocationError as exc:
            self.queue_status = ''
            raise StartError(str(exc))

    def _maybe_upload_build_cache(self):
        if not SETTINGS.get('build_cache', True):
            return
        if str(SETTINGS.get('build_cache_url') or '').strip():
            log('remote build cache URL configured; skipping local upload', echo=False)
            return
        if not (os.path.exists(BUILD_CACHE_TGZ) and os.path.exists(BUILD_CACHE_SHA)):
            return
        try:
            want_fp = vm_models.compute_build_fingerprint(VM_DIR)
            with open(BUILD_CACHE_SHA, 'r', encoding='utf-8') as f:
                have_fp = f.read().strip()
            if want_fp != have_fp:
                return
            ok_bind, err_bind = _ensure_public_api_target_binding(self.sess)
            if not ok_bind:
                log('build cache upload skipped (target session unverified): %s' % err_bind, echo=False)
                return
            rc1, _ = colab(['upload', '-s', NAME, BUILD_CACHE_TGZ, '/content/llama_cache.tgz'], 180)
            rc2, _ = colab(['upload', '-s', NAME, BUILD_CACHE_SHA, '/content/llama_cache.sha256'], 60)
            if rc1 == 0 and rc2 == 0:
                log('uploaded verified llama.cpp build cache (fp=%s)' % want_fp[:12], echo=False)
        except Exception as exc:
            log('build cache upload skipped: %r' % exc, echo=False)

    def _maybe_save_build_cache(self):
        if not SETTINGS.get('build_cache', True) or os.environ.get('LLM_COLAB'):
            return
        if os.path.exists(BUILD_CACHE_TGZ) and os.path.exists(BUILD_CACHE_SHA):
            try:
                with open(BUILD_CACHE_SHA, 'r', encoding='utf-8') as f:
                    if f.read().strip() == vm_models.compute_build_fingerprint(VM_DIR):
                        return
            except OSError:
                pass
        try:
            rc, out = vmx('test -s /content/res/llama_built.tgz && echo HAS_CACHE || echo NO_CACHE', 30, allow_auth_retry=True)
            if rc != 0 or 'HAS_CACHE' not in (out or ''):
                return
            os.makedirs(CACHE_DIR, exist_ok=True)
            ok_bind, err_bind = _ensure_public_api_target_binding(self.sess)
            if not ok_bind:
                log('build cache save skipped (target session unverified): %s' % err_bind, echo=False)
                return
            rc1, _ = colab(['download', '-s', NAME, '/content/res/llama_built.tgz', BUILD_CACHE_TGZ], 180)
            rc2, _ = colab(['download', '-s', NAME, '/content/res/llama_built.sha256', BUILD_CACHE_SHA], 60)
            if rc1 == 0 and rc2 == 0:
                log('saved llama.cpp build cache for faster future cold starts', echo=False)
        except Exception as exc:
            log('build cache save skipped: %r' % exc, echo=False)

    def _launch(self):
        envs = boot_env()
        try:
            missing = missing_vm_files()
        except OSError as e:
            raise StartError('cannot read vm/ (LLM_VM_DIR %s): %s' % (VM_DIR, e))
        if missing:
            raise StartError('vm/ is incomplete, missing: ' + ', '.join(missing))
        for p in (KEY_FILE, SSH_KEY):
            if not os.path.exists(p):
                raise StartError('missing %s; run: python3 llm.py setup' % p)
        bal, rate = usage()
        if bal is None:
            try:
                get_colab_auth(self).refresh_async(force=True)
            except Exception:
                pass
            raise StartError('Colab CLI 未登录或授权已过期，请在控制台点击「立即登录 Colab」或运行 python3 llm.py setup')
        self.last_balance, self.last_balance_ts = bal, time.time()
        if bal < MIN_BALANCE:
            raise StartError('Colab balance %.2f compute units is below LLM_MIN_BALANCE %.0f' % (bal, MIN_BALANCE))
        self._check_stop()
        queue_t0 = time.time()
        s = {
            'name': NAME,
            'started': None,
            'balance_start': bal,
            'queue_t0': queue_t0,
            't0': None,
            'stages': {},
            'serve': me(),
            'choice': list(choice()),
            'model_gen': active_model_gen(),
            'engram_mode': active_engram_mode(),
            'draft': active_draft(),
            'uncensor': active_uncensor(),
        }
        save_session(s)
        self.sess = s
        log('up: %s, balance %.2f CU, hard stop after %.1f h, idle stop after %.1f min' % (
            describe(*choice()), bal, MAX_HOURS, IDLE_MIN
        ))
        alloc_res = self._allocate_g4(bal)
        self._check_stop()
        alloc_s = round(time.time() - queue_t0, 1)
        t_vm = time.time()
        s['t0'] = t_vm
        s['started'] = time_utils.format_beijing()
        s['stages']['allocated'] = alloc_s
        if isinstance(alloc_res, dict):
            if alloc_res.get('endpoint'):
                s['endpoint'] = str(alloc_res['endpoint'])
            if alloc_res.get('runtime_name'):
                s['runtime_name'] = str(alloc_res['runtime_name'])
        save_session(s)
        s['watchdog'] = spawn_watchdog(t_vm)
        save_session(s)
        t0 = t_vm
        log('G4 allocated after %.0f s' % s['stages']['allocated'])
        self.steps.append(('allocated', time.time(), 'G4 GPU allocated'))
        self._notify_all(
            'allocated',
            '已抢到 G4 显卡，正在冷启动',
            '%s已成功分配 96GB G4（耗时 %.0f 秒），正在加载 DeepSeek %s，约 4 分钟后可用。' % (
                self._source_label(), alloc_s, active_model_gen()
            ),
            push_event='allocated',
            push_meta={
                'source': self._source_label(),
                'config': self._push_config_summary(),
                'alloc_s': alloc_s,
            },
        )
        bundle = os.path.join(STATE, 'bundle.tgz')
        try:
            build_bundle(bundle)
            ok_bind, err_bind = _ensure_public_api_target_binding(s)
            if not ok_bind:
                raise StartError('bundle upload blocked (target session unverified): ' + err_bind)
            rc, out = colab(['upload', '-s', NAME, bundle, '/content/bundle.tgz'], 120)
        finally:
            try:
                os.remove(bundle)
            except OSError:
                pass
        if rc != 0 or 'Upload failed' in out:
            raise StartError('bundle upload failed: ' + out.strip()[-200:])
        self._maybe_upload_build_cache()
        self._check_stop()
        rc, out = vmx(
            boot_cmd(envs), 60,
            expected_endpoint=str(s.get('endpoint') or ''),
            expected_runtime_name=str(s.get('runtime_name') or ''),
        )
        if 'BOOT_STARTED' not in out:
            raise StartError('boot start failed: ' + out.strip()[-300:])
        self._stage(s, 'boot_started', t0)
        self.steps.append(('uploaded', time.time(), None))
        log('boot started on the GPU VM after %.0f s' % s['stages']['boot_started'])
        return s

    def _await_ready(self, s, adopted):
        was_adopted = bool(adopted or (isinstance(s, dict) and s.get('adopted')) or self._start_source == 'adopt')
        t0, seen, fails, spawns, next_tl, box = time.time(), 0, 0, 0, time.time(), None
        base = s.get('t0', t0) + s.get('stages', {}).get('boot_started', 0)
        kill_rec(s.get('tunnel'))
        while time.time() - t0 < BOOT_TIMEOUT:
            if box is None and time.time() >= next_tl:
                next_tl, box = time.time() + POLL_S, []
                threading.Thread(target=lambda b=box: b.append(vm_timeline()), daemon=True).start()
            if box:
                (rc, out), box = box[0], None
                if rc != 0:
                    log('vm timeline read failed (rc %d)' % rc, echo=False)
                lines = [l for l in out.splitlines() if re.match(r'^\d+s ', l)]
                if adopted and rc == 0 and not lines:
                    raise StartError('running session %s has no boot timeline' % NAME)
                adopted, fails = False, (0 if rc == 0 else fails + 1)
                if fails >= 5 and _probe_target_session_state(
                    NAME, expected_endpoint=str(s.get('endpoint') or ''), expected_runtime_name=str(s.get('runtime_name') or '')
                ) == 'gone':
                    raise StartError('the VM disappeared during boot')
                seen = self._take(lines, seen, base)
                bad = [l for l in lines if re.search(r'FAILED|died|GUARD', l)]
                if bad:
                    raise StartError('boot failed on VM: ' + bad[0])
            if self.tunnel is None or self.tunnel.poll() is not None:
                if spawns:
                    probe_st = _probe_target_session_state(
                        NAME, expected_endpoint=str(s.get('endpoint') or ''), expected_runtime_name=str(s.get('runtime_name') or '')
                    )
                    if probe_st == 'gone':
                        raise StartError('the VM disappeared during boot')
                    if spawns >= 5:
                        raise StartError(
                            'tunnel kept failing during boot',
                            preserve_existing=was_adopted,
                        )
                self._kill_tunnel()
                try:
                    self._spawn_tunnel(s)
                except StartError as exc:
                    if self.no_tunnel or self.stop_reason or not getattr(exc, 'preserve_existing', False):
                        raise
                    spawns += 1
                    if spawns >= 5:
                        raise
                    log('tunnel spawn attempt #%d deferred (%s); retrying gently' % (spawns, exc), echo=False)
                    self._check_stop()
                    time.sleep(min(5.0, max(0.2, HEALTH_S)))
                    continue
                spawns += 1
            elif tunnel_health(self.port, timeout=5):
                rc, out = vm_timeline()
                self._take([l for l in out.splitlines() if re.match(r'^\d+s ', l)], seen, base)
                self._stage(s, 'endpoint_ready', s.get('t0', t0))
                log('READY after %.0f s (stages %s)' % (time.time() - s.get('t0', t0), s['stages']))
                threading.Thread(target=self._maybe_save_build_cache, daemon=True).start()
                return
            self._check_stop()
            time.sleep(HEALTH_S)
        timeout_preserve = False
        if was_adopted:
            probe_to = _probe_target_session_state(
                NAME, expected_endpoint=str(s.get('endpoint') or ''), expected_runtime_name=str(s.get('runtime_name') or '')
            )
            timeout_preserve = (probe_to != 'gone')
        raise StartError('boot did not finish in %d min' % (BOOT_TIMEOUT // 60), preserve_existing=timeout_preserve)

    def _take(self, lines, seen, base):
        for l in lines[seen:]:
            log('  vm ' + l)
            m = re.match(r'^(\d+)s \S+ (.*)$', l)
            for key, rx, label in STEPS if m else ():
                if re.match(rx, m.group(2)):
                    self.steps.append((key, min(base + int(m.group(1)), time.time()), label))
        return max(seen, len(lines))

    def _spawn_tunnel(self, s):
        if not os.environ.get('LLM_SSH_CMD'):
            harden_ssh_key_permissions(SSH_KEY)
            ok_bind, err_bind = _ensure_public_api_target_binding(s)
            if not ok_bind:
                is_existing_adopted = bool((isinstance(s, dict) and s.get('adopted')) or self._start_source == 'adopt')
                raise StartError(
                    'cannot open ssh tunnel: target session unverified (%s)' % err_bind,
                    preserve_existing=is_existing_adopted,
                )
        port = pick_port()
        with self.tlock:
            if self.no_tunnel:
                raise StartError('stop in progress')
            try:
                p = subprocess.Popen(ssh_cmd(port), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                     env=CHILD_ENV, creationflags=CHILD_FLAGS, start_new_session=not IS_WIN)
            except OSError as e:
                raise StartError('cannot run ssh: %s' % e)
            self.tunnel, self.port = p, port
        threading.Thread(target=drain, args=(p, self._auto_created), daemon=True).start()
        s['tunnel'] = {'pid': p.pid, 'start': proc_start(p.pid), 'port': port}
        save_session(s)

    def _auto_created(self):
        log('ALERT: colab ssh --proxy-mode created a new session %s because it did not exist; stopping it' % NAME)
        threading.Thread(target=colab, args=(['stop', '-s', NAME], 120), daemon=True).start()
        self.request_stop('tunnel created a session')

    def _kill_tunnel(self):
        p, self.tunnel = self.tunnel, None
        if p and p.poll() is None:
            kill_tree(p.pid)
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                kill_tree(p.pid, hard=True)

    def _tunnel_up(self, s):
        try:
            self._spawn_tunnel(s)
        except StartError as exc:
            if self.no_tunnel or self.stop_reason:
                raise
            log('tunnel spawn deferred: %s' % exc, echo=False)
            return False
        t1 = time.time()
        while time.time() - t1 < 60:
            if tunnel_liveness(self.port, timeout=4) or tunnel_health(self.port, timeout=5):
                return True
            if self.tunnel is None or self.tunnel.poll() is not None:
                break
            self._check_stop()
            time.sleep(1)
        self._kill_tunnel()
        return False

    def _sleep_while_ready(self, seconds):
        end_t = time.time() + max(0.0, float(seconds))
        while time.time() < end_t:
            with self.cond:
                if self.state != 'ready' or self.closing or self.stop_reason:
                    return False
                self.cond.wait(min(0.5, max(0.05, end_t - time.time())))
        with self.cond:
            return self.state == 'ready' and not self.closing and not self.stop_reason

    def _repair(self):
        try:
            log('tunnel exited, checking cloud session state')
            s = self.sess or load_session() or {'name': NAME}
            rep_ep = str(s.get('endpoint') or '').strip()
            rep_rt = str(s.get('runtime_name') or '').strip()
            attempt = 0
            while True:
                with self.cond:
                    if self.state != 'ready' or self.closing or self.stop_reason:
                        return
                probe = _probe_target_session_state(
                    NAME, expected_endpoint=rep_ep, expected_runtime_name=rep_rt, restore_if_missing=bool(rep_ep or rep_rt)
                )
                self.last_session_probe = probe
                if probe == 'gone':
                    log('tunnel repair: cloud session appears gone, confirming with second probe')
                    if not self._sleep_while_ready(self._repair_gone_confirm_s):
                        return
                    probe2 = _probe_target_session_state(
                        NAME, expected_endpoint=rep_ep, expected_runtime_name=rep_rt, restore_if_missing=bool(rep_ep or rep_rt)
                    )
                    self.last_session_probe = probe2
                    if probe2 == 'gone':
                        self.tunnel_state = 'down'
                        log('gpu vm confirmed gone (2 consecutive probes), settling local state')
                        self.request_stop('session gone')
                        return
                    probe = probe2

                if probe != 'alive':
                    self.tunnel_state = 'session_unknown'
                    wait_s = self._repair_backoffs[min(attempt, len(self._repair_backoffs) - 1)] if attempt < len(self._repair_backoffs) else self._repair_steady_s
                    log('tunnel repair: session state unknown (network/API error), preserving G4 and retrying in %.0fs' % wait_s)
                    attempt += 1
                    if not self._sleep_while_ready(wait_s):
                        return
                    continue

                # probe == 'alive': reconnect SSH with progressive backoff; NEVER auto-destroy alive G4
                self.tunnel_state = 'reconnecting'
                if self._tunnel_up(s):
                    with self.cond:
                        self.tunnel_ok = True
                        self.tunnel_state = 'ok'
                        self.tunnel_reconnects += 1
                        self._tunnel_health_fails = 0
                        self._reset_live_telemetry_locked('reconnected', clear_metrics=False)
                        self.cond.notify_all()
                    log('tunnel restored (reconnect #%d)' % self.tunnel_reconnects)
                    return
                wait_s = self._repair_backoffs[min(attempt, len(self._repair_backoffs) - 1)] if attempt < len(self._repair_backoffs) else self._repair_steady_s
                log('tunnel repair: cloud G4 is alive but SSH reconnect attempt #%d failed; preserving G4, retrying in %.0fs' % (attempt + 1, wait_s))
                attempt += 1
                if not self._sleep_while_ready(wait_s):
                    return
        except Exception as e:
            self.tunnel_state = 'session_unknown'
            log('tunnel repair error (preserving G4): %r' % e)
        finally:
            self.repairing = False

    def tunnel_failed(self, force_probe=False):
        p = self.tunnel
        dead = (p is not None and p.poll() is not None)
        if not dead and force_probe and self.port:
            dead = not tunnel_liveness(self.port, timeout=3)
        if not dead:
            return False
        self._start_repair()
        t0 = time.time()
        with self.cond:
            while self.state == 'ready' and not self.tunnel_ok and time.time() - t0 < 90:
                self.cond.wait(1)
            return self.ready()

    def _reset_live_telemetry_locked(self, reason='offline', clear_metrics=False):
        """Advance telemetry epoch & reset live decode history atomically (caller MUST hold self.cond)."""
        self._metrics_epoch += 1
        self._metrics_polling_epoch = None
        self._metrics_polling = False
        if clear_metrics:
            self.vm_metrics = None
            self._fetched_crash_key = None
            self._fetching_crash_key = None
            self._last_low_ram_warn_ts = 0.0
            self._last_crit_ram_warn_ts = 0.0
            self._saved_low_ram_snapshot = False
            self._hb_inflight = False
            self._hb_retry_after = 0.0
        if reason in ('ready', 'offline'):
            self._external_balance_jump = False
        self.live_decode.reset(reason)

    def _start_repair(self):
        with self.cond:
            if self.state != 'ready' or self.repairing:
                return
            self.repairing, self.tunnel_ok = True, False
            self.tunnel_state = 'reconnecting'
            self._reset_live_telemetry_locked('disconnected', clear_metrics=False)
        threading.Thread(target=self._repair, daemon=True).start()

    def inference_telemetry_snapshot(self):
        """Atomic snapshot of tunnel state, vm_metrics, last_crash, and live_decode under self.cond."""
        q_snap = self.queue.snapshot()
        with self.cond:
            ready = (self.state == 'ready')
            tun_ok = bool(self.tunnel_ok)
            q_snap.update({
                'tunnel_ok': tun_ok,
                'tunnel_state': self.tunnel_state,
                'tunnel_reconnects': self.tunnel_reconnects,
                'last_session_probe': self.last_session_probe,
                'vm_metrics': self.vm_metrics,
                'last_crash': dict(self.last_crash) if isinstance(self.last_crash, dict) else None,
                'live_decode': self.live_decode.snapshot(vm_ready=ready, tunnel_ok=tun_ok),
            })
        return q_snap

    def _pull_crash_report_async(self, port, epoch, crash_key):
        def _run():
            rep = None
            try:
                rep = fetch_vm_crash_report(port, timeout=3.0)
            except Exception:
                rep = None
            saved = append_crash_report(rep) if rep else None
            if rep and not saved:
                with self.cond:
                    if self._fetching_crash_key == crash_key:
                        self._fetching_crash_key = None
                log('VM crash report #%s local save failed; skipping fetched flag, success notify, and VM ACK' % rep.get('crash_id'))
                return
            with self.cond:
                if self._fetching_crash_key == crash_key:
                    self._fetching_crash_key = None
                if saved and self._metrics_epoch == epoch:
                    self._fetched_crash_key = crash_key
                    self.last_crash = {
                        'crash_id': saved.get('crash_id'),
                        'at': saved.get('at'),
                        'classified_cause': saved.get('classified_cause'),
                        'boot_uptime_s': saved.get('boot_uptime_s'),
                        'meminfo_gib': saved.get('meminfo_gib'),
                    }
            if saved:
                cid = saved.get('crash_id')
                if cid is not None:
                    try:
                        acked = ack_vm_crash_report(port, cid, timeout=3.0)
                        if not acked:
                            log('VM crash report #%s saved locally, but VM ACK failed (bounded grace will still expire)' % cid, echo=False)
                    except Exception:
                        pass
                log(_format_crash_log_summary(saved))
                cause = str(saved.get('classified_cause') or 'unknown')
                up_s = float(saved.get('boot_uptime_s') or 0.0)
                self._notify_all(
                    'failed',
                    '云端推理异常已留证并即将退租',
                    '检测到 llama-server 崩溃（原因：%s，运行时长 %d:%02d）；脱敏诊断快照已自动回传至控制台日志页，云端死人开关将立即释放 G4 止损。' % (
                        cause, int(up_s // 60), int(up_s % 60),
                    ),
                    push_event='failed',
                    push_meta={
                        'reason': 'llama-server 崩溃（%s）' % cause,
                        'uptime_s': up_s,
                        'action': '诊断快照已回传，死人开关将自动释放止损',
                    },
                )

        threading.Thread(target=_run, daemon=True).start()

    def _poll_vm_metrics_async(self):
        """Non-blocking single-flight background /_gate/metrics sampler (~2s cadence, epoch-guarded atomic publish)."""
        with self.cond:
            epoch = self._metrics_epoch
            if self._metrics_polling_epoch == epoch or self.state != 'ready' or not self.tunnel_ok or not self.port:
                return
            self._metrics_polling_epoch = epoch
            self._metrics_polling = True
            port = self.port

        def _worker():
            m = None
            err_reason = 'fetch_failed'
            try:
                try:
                    m = fetch_vm_metrics(port, timeout=2.0)
                except Exception:
                    m = None
                    err_reason = 'fetch_exception'
                log_msgs = []
                pull_crash_key = None
                pressure_snapshot = None
                low_ram_push = None
                with self.cond:
                    if self._metrics_epoch != epoch or self.state != 'ready' or not self.tunnel_ok or self.port != port:
                        return
                    if m is not None:
                        self.vm_metrics = m
                        self.live_decode.ingest_slots(m.get('slots'))

                        cm = m.get('crash_meta') if isinstance(m.get('crash_meta'), dict) else None
                        if cm and int(cm.get('crash_id') or 0) > 0:
                            sess_t0 = round(float((self.sess or {}).get('t0') or 0.0), 1)
                            ckey = (sess_t0, int(cm['crash_id']))
                            if ckey != self._fetched_crash_key and ckey != self._fetching_crash_key:
                                self._fetching_crash_key = ckey
                                pull_crash_key = ckey

                        cpu = m.get('cpu') if isinstance(m.get('cpu'), dict) else None
                        if cpu and cpu.get('mem_avail_gib') is not None:
                            try:
                                avail_g = float(cpu['mem_avail_gib'])
                                now_w = time.time()
                                top_p = cpu.get('top_procs') if isinstance(cpu.get('top_procs'), list) else []
                                top_fmt = ', '.join(
                                    '%s(pid=%s,anon=%.0fM,shmem=%.0fM)' % (
                                        p.get('name', '?'), p.get('pid', '?'),
                                        float(p.get('anon_mib') or 0.0), float(p.get('shmem_mib') or 0.0),
                                    )
                                    for p in top_p[:6] if isinstance(p, dict)
                                )
                                if avail_g < 1.5 and (now_w - self._last_crit_ram_warn_ts) >= 120.0:
                                    self._last_crit_ram_warn_ts = now_w
                                    self._last_low_ram_warn_ts = now_w
                                    log_msgs.append(
                                        'VM CRITICAL low RAM: avail=%.2f GiB (used=%s/%s GiB, shmem=%s GiB)%s' % (
                                            avail_g, cpu.get('mem_used_gib'), cpu.get('mem_total_gib'),
                                            cpu.get('shmem_gib', '?'),
                                            (' top_procs=[%s]' % top_fmt) if top_fmt else '',
                                        )
                                    )
                                    low_ram_push = {
                                        'critical': True,
                                        'avail_gib': round(avail_g, 2),
                                        'total_gib': cpu.get('mem_total_gib'),
                                        'shmem_gib': cpu.get('shmem_gib'),
                                        'mlocked_gib': cpu.get('mlocked_gib'),
                                    }
                                    if not self._saved_low_ram_snapshot:
                                        self._saved_low_ram_snapshot = True
                                        sess_t0 = float((self.sess or {}).get('t0') or now_w)
                                        proc_lines = [
                                            '[pre-OOM /proc] %s pid=%s anon=%.1fMiB shmem=%.1fMiB rss=%.1fMiB' % (
                                                p.get('name', '?'), p.get('pid', '?'),
                                                float(p.get('anon_mib') or 0.0), float(p.get('shmem_mib') or 0.0),
                                                float(p.get('rss_mib') or 0.0),
                                            )
                                            for p in top_p[:8] if isinstance(p, dict)
                                        ]
                                        pressure_snapshot = {
                                            'crash_id': 0,
                                            'at': time_utils.format_beijing(now_w),
                                            'ts': round(now_w, 2),
                                            'boot_uptime_s': round(max(0.0, now_w - sess_t0), 1),
                                            'classified_cause': 'low_ram_pressure',
                                            'meminfo_gib': {
                                                'MemAvailable': round(avail_g, 2),
                                                'Shmem': cpu.get('shmem_gib'),
                                                'Mlocked': cpu.get('mlocked_gib'),
                                            },
                                            'dmesg_hits': proc_lines or ['avail=%.2f GiB (<1.5 GiB pre-OOM alert)' % avail_g],
                                        }
                                elif avail_g < 4.0 and (now_w - self._last_low_ram_warn_ts) >= 300.0:
                                    self._last_low_ram_warn_ts = now_w
                                    log_msgs.append(
                                        'VM low RAM warning: avail=%.2f GiB (used=%s/%s GiB, shmem=%s GiB, mlocked=%s GiB)' % (
                                            avail_g, cpu.get('mem_used_gib'), cpu.get('mem_total_gib'),
                                            cpu.get('shmem_gib', '?'), cpu.get('mlocked_gib', '?'),
                                        )
                                    )
                                    low_ram_push = {
                                        'critical': False,
                                        'avail_gib': round(avail_g, 2),
                                        'total_gib': cpu.get('mem_total_gib'),
                                        'shmem_gib': cpu.get('shmem_gib'),
                                        'mlocked_gib': cpu.get('mlocked_gib'),
                                    }
                            except (TypeError, ValueError):
                                pass
                    else:
                        self.live_decode.record_error(err_reason)

                for lm in log_msgs:
                    log(lm)
                if low_ram_push is not None:
                    try:
                        get_pushplus().dispatch_async(
                            'low_ram',
                            'VM 内存严重告急' if low_ram_push.get('critical') else 'VM 可用内存偏低',
                            meta=low_ram_push,
                            dedup_key='critical' if low_ram_push.get('critical') else 'warn',
                        )
                    except Exception:
                        pass
                if pressure_snapshot is not None:
                    if not append_crash_report(pressure_snapshot):
                        log('pre-OOM low_ram_pressure snapshot save failed', echo=False)
                        with self.cond:
                            if self._metrics_epoch == epoch:
                                self._saved_low_ram_snapshot = False
                if pull_crash_key is not None:
                    self._pull_crash_report_async(port, epoch, pull_crash_key)
            finally:
                with self.cond:
                    if self._metrics_polling_epoch == epoch:
                        self._metrics_polling_epoch = None
                        self._metrics_polling = False

        threading.Thread(target=_worker, daemon=True).start()

    def _send_kernel_heartbeat_async(self):
        """Send non-blocking 10-min Colab kernel keepalive via Public-API-safe vmx; epoch-guarded & rc-checked."""
        with self.cond:
            if self._hb_inflight or self.state != 'ready':
                return False
            sess_epoch = self._session_epoch
            s_cur = self.sess or {}
            ep = str(s_cur.get('endpoint') or '').strip() if isinstance(s_cur, dict) else ''
            rt = str(s_cur.get('runtime_name') or '').strip() if isinstance(s_cur, dict) else ''
            self._hb_inflight = True
            self._hb_inflight_epoch = sess_epoch

        def _run_hb():
            rc, out = -1, ''
            try:
                try:
                    rc, out = vmx(
                        'date +%s > /content/res/host_heartbeat',
                        20,
                        allow_auth_retry=True,
                        expected_endpoint=ep,
                        expected_runtime_name=rt,
                    )
                except Exception as exc:
                    rc, out = -1, str(exc)
                if rc != 0:
                    snippet = str(out or '').strip().splitlines()[-1:] or ['']
                    log('host kernel heartbeat failed (rc=%s), retrying in 60s: %s' % (rc, snippet[0][:160]), echo=False)
            finally:
                now_done = time.time()
                with self.cond:
                    if self._hb_inflight_epoch == sess_epoch:
                        self._hb_inflight = False
                        self._hb_inflight_epoch = None
                    if self._session_epoch != sess_epoch or self.state != 'ready':
                        return
                    if rc == 0:
                        self.last_heartbeat = now_done
                        self._hb_retry_after = 0.0
                    else:
                        self._hb_retry_after = now_done + 60.0

        threading.Thread(target=_run_hb, daemon=True).start()
        return True

    def _poll_usage_async(self):
        """Sample live Google Colab balance/rate off-thread; strictly discards stale cross-epoch results."""
        with self.cond:
            if self.state != 'ready':
                return False
            sess_epoch = self._session_epoch

        def _poll_usage():
            try:
                bal_u, rate_u = usage()
                jump_msg = None
                with self.cond:
                    if self._session_epoch != sess_epoch or self.state != 'ready':
                        return
                    if bal_u is not None:
                        if self.live_balance is not None and (float(self.live_balance) - float(bal_u)) > 30.0:
                            self._external_balance_jump = True
                            jump_msg = 'detected external CU balance drop (%.2f -> %.2f CU in one poll); excluding from session cost estimate' % (
                                float(self.live_balance), float(bal_u)
                            )
                        self.last_balance = bal_u
                        self.last_balance_ts = time.time()
                        self.live_balance = bal_u
                    if rate_u is not None and rate_u > 0.2:
                        self.live_cu_rate = float(rate_u)
                        self._rate_samples.append(float(rate_u))
                        if len(self._rate_samples) > 120:
                            self._rate_samples = self._rate_samples[-120:]
                        avg_r = round(sum(self._rate_samples) / len(self._rate_samples), 2)
                        if self.sess is not None:
                            self.sess['observed_rate_cu_per_hour'] = avg_r
                            try:
                                save_session(self.sess)
                            except Exception:
                                pass
                if jump_msg:
                    log(jump_msg, echo=False)
            except Exception:
                pass

        threading.Thread(target=_poll_usage, daemon=True).start()
        return True

    def monitor(self):
        last_log_prune = 0.0
        while True:
            time.sleep(0.5)
            now = time.time()
            if now - last_log_prune >= 3600.0:
                last_log_prune = now
                try:
                    prune_all_logs()
                except Exception:
                    pass
            with self.cond:
                st, s, p = self.state, self.sess, self.tunnel
                local_last = self.last_activity
                last_hb = self.last_heartbeat
                hb_retry_after = self._hb_retry_after
                last_vp = self.last_vm_poll
                vm_m = self.vm_metrics
                tun_ok = self.tunnel_ok
            if st in ('starting', 'ready') and s and s.get('t0') and now > s['t0'] + MAX_HOURS * 3600:
                self.request_stop('hard stop after %.2f h' % MAX_HOURS)
            elif st == 'ready':
                idle_s = now - local_last
                # Fuse VM-direct tunnel activity every 60s: prefer live SSH /_gate/metrics (zero colab exec calls)
                if not os.environ.get('LLM_COLAB') and now - last_vp >= 60.0:
                    self.last_vm_poll = now
                    vm_act = None
                    if tun_ok and isinstance(vm_m, dict) and (now - float(vm_m.get('ts') or 0.0)) < 15.0:
                        g_info = vm_m.get('gate') if isinstance(vm_m.get('gate'), dict) else {}
                        if g_info.get('last_active_ts'):
                            vm_act = {'last_active_ts': g_info['last_active_ts']}
                    if vm_act is None:
                        try:
                            rc, out = vmx('cat /content/res/activity.json 2>/dev/null || true', 20, allow_auth_retry=True)
                            if rc == 0:
                                vm_act = wd_mod.parse_vm_activity(out)
                        except Exception:
                            vm_act = None
                    if vm_act:
                        fused_idle = wd_mod.effective_idle_seconds(now, local_last, vm_act)
                        if fused_idle < idle_s:
                            with self.cond:
                                self.last_activity = now - fused_idle
                            idle_s = fused_idle
                # Send compliant activity-coupled kernel heartbeat every 10 min (non-blocking, rc-checked)
                em = effective_idle_min()
                hb_idle_min = 0.0 if em <= 0 else (em + self.extra_idle_s / 60.0)
                if (
                    not os.environ.get('LLM_COLAB')
                    and now >= hb_retry_after
                    and wd_mod.should_send_host_heartbeat(now, last_hb, idle_s, hb_idle_min)
                ):
                    self._send_kernel_heartbeat_async()
                idle_lim_s = self._effective_idle_limit_s()
                if idle_lim_s > 0:
                    self.request_stop('idle %.1f min' % (idle_lim_s / 60.0), only_idle=True)
                if p is not None and p.poll() is not None:
                    self._start_repair()
                elif self.tunnel_ok and self.port and not os.environ.get('LLM_COLAB'):
                    # Detect half-open zombie SSH tunnels via gate.py /healthz (never blocked by llama-server)
                    if now - self._last_tunnel_check >= 20.0:
                        self._last_tunnel_check = now
                        if tunnel_liveness(self.port, timeout=4):
                            self._tunnel_health_fails = 0
                        else:
                            self._tunnel_health_fails += 1
                            if self._tunnel_health_fails >= 3:
                                log('tunnel liveness /healthz failed 3 times consecutively, triggering reconnect')
                                self._kill_tunnel()
                                self._start_repair()
                    if self.tunnel_ok and now - self._last_metrics_poll >= self._metrics_poll_interval_s:
                        self._last_metrics_poll = now
                        self._poll_vm_metrics_async()
                    # Proactively refresh sessions.json runtime proxy token via Public API every 15 min
                    # (and restore if pruned) so colab ssh / exec always hold a fresh token (>45m left).
                    if now - self._last_token_refresh >= 900.0:
                        self._last_token_refresh = now
                        cp = _public_api_colab_py()
                        if cp:
                            with self.cond:
                                tok_epoch = self._session_epoch
                                ep_ref = str((self.sess or {}).get('endpoint') or '').strip()
                                rt_ref = str((self.sess or {}).get('runtime_name') or '').strip()

                            def _refresh_tok():
                                with self.cond:
                                    if self._session_epoch != tok_epoch or self.state != 'ready':
                                        return
                                g4_allocator.run_list_runtimes_subprocess(
                                    colab_py=cp,
                                    session_name=NAME,
                                    timeout=30,
                                    expected_endpoint=ep_ref,
                                    expected_runtime_name=rt_ref,
                                    restore_if_missing=bool(ep_ref or rt_ref),
                                    refresh_token=True,
                                )

                            threading.Thread(target=_refresh_tok, daemon=True).start()
                    # Sample live Google Colab consumption rate (CU/h) & balance every 5 min while running
                    if now - self._last_usage_poll >= 300.0:
                        self._last_usage_poll = now
                        self._poll_usage_async()
            elif st == 'off' and os.path.exists(SESSION):
                s_rem = load_session() or {}
                if s_rem.get('stopping'):
                    attempts_rem = int(s_rem.get('stop_attempts') or 0)
                    backoff_rem = min(300.0, 60.0 * (2 ** min(attempts_rem, 3)))
                    if now - self.last_retry > backoff_rem:
                        self.last_retry = now
                        self.request_stop('retrying the stop')
                elif s_rem.get('t0') and now > s_rem['t0'] + MAX_HOURS * 3600:
                    self.last_retry = now
                    self.request_stop('hard stop after %.2f h' % MAX_HOURS)
                elif now - self.last_retry > 60.0:
                    self.last_retry = now
                    self.adopt()
            elif st == 'off' and not os.environ.get('LLM_COLAB') and now - self._last_orphan_scan >= 45.0:
                self._last_orphan_scan = now
                self.refresh_orphans_async()
            elif (
                st == 'starting'
                and s
                and 'allocated' not in (s.get('stages') or {})
                and not os.environ.get('LLM_COLAB')
                and now - self._last_orphan_scan >= 60.0
            ):
                self._last_orphan_scan = now
                self.refresh_orphans_async()

    def shutdown(self):
        with self.cond:
            self.closing = True
            busy = self.state != 'off' or os.path.exists(SESSION)
        try:
            get_tunnel().stop_all(vmx_exec_fn=vmx if self.ready() else None)
        except Exception:
            pass
        if busy:
            log('proxy exiting: stopping the VM first (Ctrl+C again leaves it to the watchdog)')
            self.request_stop('proxy exit')
            self.wait_off()

    def status(self):
        with self.cond:
            s = self.sess or {}
            state = 'ready (tunnel reconnecting)' if self.state == 'ready' and not self.tunnel_ok else self.state
            allocated = bool(s.get('adopted') or 'allocated' in (s.get('stages') or {}))
            t0 = s.get('t0') if allocated else None
            qt0 = s.get('queue_t0')
            ran = (time.time() - t0) if (t0 and self.state != 'off') else None
            queue_s = (time.time() - qt0) if (qt0 and self.state == 'starting' and not allocated) else None
            obs_rate = float(s.get('observed_rate_cu_per_hour') or 0.0)
            bal_start = s.get('balance_start')
            bal_delta = (
                round(max(0.0, float(bal_start) - float(self.live_balance)), 4)
                if (allocated and self.state != 'off' and bal_start is not None and self.live_balance is not None and float(self.live_balance) <= float(bal_start))
                else None
            )
            base_rate = float(self.live_cu_rate or obs_rate or G4_CU_PER_HOUR)
            ext_jump = bool(self._external_balance_jump) or ledger_mod.is_anomalous_balance_delta(bal_delta, ran, base_rate)
            implied_rate = (
                (bal_delta / (ran / 3600.0))
                if (not ext_jump and bal_delta is not None and bal_delta > 0.05 and ran and ran >= 600.0)
                else 0.0
            )
            eff_rate = float(self.live_cu_rate or obs_rate or implied_rate or G4_CU_PER_HOUR)
            rate_live = bool(self.live_cu_rate or obs_rate > 0 or implied_rate > 0)
            if ext_jump:
                cu_val = (ran / 3600 * eff_rate) if ran is not None else None
                cu_source = 'rate_estimated_jump_excluded'
            else:
                cu_val = bal_delta if (bal_delta is not None and bal_delta > 0) else (ran / 3600 * eff_rate if ran is not None else None)
                cu_source = 'balance_delta' if (bal_delta is not None and bal_delta > 0) else ('observed_rate' if rate_live else 'estimated')
            return {
                'state': state,
                'allocated': allocated,
                'queue_s': queue_s,
                'stage': self.activity() if self.state == 'starting' else '',
                'session': NAME,
                'active': self.active,
                'served': self.served,
                'tunnel_ok': bool(self.tunnel_ok),
                'tunnel_state': self.tunnel_state,
                'tunnel_reconnects': self.tunnel_reconnects,
                'last_session_probe': self.last_session_probe,
                'ran': ran,
                'cu': cu_val,
                'cu_rate': round(eff_rate, 2),
                'cu_rate_live': rate_live,
                'cu_source': cu_source,
                'external_balance_jump': ext_jump,
                'last_stop': self.last_stop,
                'idle_s': round(time.time() - self.last_activity),
                'idle_enabled': effective_idle_min() > 0,
                'idle_stop_min': 0 if effective_idle_min() <= 0 else round(self._effective_idle_limit_s() / 60.0, 1),
                'max_hours': MAX_HOURS,
                'started': s.get('started'),
                'stages': s.get('stages'),
                'steps': [{'key': k, 'at': at, 'label': lbl} for k, at, lbl in self.steps if lbl],
                'last_error': self.fail_msg or None,
                'pid': os.getpid(),
            }


def with_effort(body):
    """Inject default reasoning_effort per model alias; emit JSON ints for numeric strings (1214 & 1017 safe)."""
    try:
        req = json.loads(body)
    except ValueError:
        return body
    if not isinstance(req, dict) or req.get('reasoning_effort') is not None:
        return body
    effort = dict(model_efforts()).get(req.get('model'))
    if effort is None or effort == '50':
        return body
    req['reasoning_effort'] = int(effort) if str(effort).isdigit() else effort
    return json.dumps(req).encode()


def error_obj(code, msg, kind='unavailable_error'):
    return {'error': {'code': code, 'message': msg, 'type': kind}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 1800
    disable_nagle_algorithm = True
    server_version, sys_version = 'llm-proxy', ''

    def setup(self):
        self.request.settimeout(30)
        BaseHTTPRequestHandler.setup(self)

    def log_message(self, *args):
        pass

    def chunk(self, data):
        self.wfile.write(b'%x\r\n%s\r\n' % (len(data), data))

    def send_json(self, code, obj, extra_headers=None):
        data = json.dumps(obj).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        for k, v in auth_mod.security_headers(is_html=False).items():
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def start_chunked(self, ctype, extra_headers=None):
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('X-Accel-Buffering', 'no')
        self.send_header('Transfer-Encoding', 'chunked')
        for k, v in auth_mod.security_headers(is_html=False).items():
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def fail(self, code, msg, sse=False, obj=None, extra_headers=None):
        obj = obj or error_obj(code, msg)
        if not sse:
            return self.send_json(code, obj, extra_headers=extra_headers)
        try:
            self.chunk(b'data: ' + json.dumps(obj).encode() + b'\n\n')
            self.wfile.write(b'0\r\n\r\n')
            self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True

    def _peer_ip(self):
        return self.client_address[0] if self.client_address else 'unknown'

    def _real_ip(self):
        return get_auth().real_client_ip(self._peer_ip(), self.headers)

    def _extract_bearer(self):
        got = self.headers.get('Authorization', '')
        if got.lower().startswith('bearer '):
            return got[7:].strip()
        return (self.headers.get('X-API-Key') or '').strip()

    def authed(self, control_route=False):
        ip = self._real_ip()
        tok = self._extract_bearer()
        auth_mgr = get_auth()
        if control_route:
            # Allow local CLI legacy api_key strictly from direct loopback without proxy headers
            is_direct_loopback = self._peer_ip() in ('127.0.0.1', '::1') and not self.headers.get('X-Forwarded-For') and not self.headers.get('CF-Connecting-IP')
            if auth_mgr.verify_admin_key(tok):
                return {'id': 'admin', 'allow_cold_start': True, 'rpm_limit': 6000}
            if is_direct_loopback and os.path.exists(KEY_FILE) and hmac.compare_digest(tok.encode(), api_key().encode()):
                return {'id': 'local-default', 'allow_cold_start': True, 'rpm_limit': 6000}
            banned = auth_mgr.record_auth_failure(ip, self.path.split('?')[0], 'invalid_control_key')
            self.send_json(429 if banned else 401, error_obj(429 if banned else 401, 'Invalid API Key', 'authentication_error'))
            return None
        key_rec = auth_mgr.verify_client_key(tok)
        if not key_rec and os.path.exists(KEY_FILE) and hmac.compare_digest(tok.encode(), api_key().encode()):
            key_rec = {'id': 'local-default', 'allow_cold_start': True, 'rpm_limit': 6000}
        if not key_rec:
            banned = auth_mgr.record_auth_failure(ip, self.path.split('?')[0], 'invalid_api_key')
            self.send_json(429 if banned else 401, error_obj(429 if banned else 401, 'Invalid API Key', 'authentication_error'))
            return None
        if not auth_mgr.check_and_consume_rpm(key_rec):
            self.send_json(429, error_obj(429, 'Rate limit exceeded for API key', 'rate_limit_error'))
            return None
        return key_rec

    def read_body(self):
        try:
            if 'chunked' in self.headers.get('Transfer-Encoding', '').lower():
                parts, total = [], 0
                while True:
                    n = int(self.rfile.readline(1024).split(b';')[0].strip(), 16)
                    if n == 0:
                        while self.rfile.readline(1024) not in (b'\r\n', b'\n', b''):
                            pass
                        return b''.join(parts)
                    total += n
                    if total > MAX_BODY:
                        break
                    parts.append(self.rfile.read(n))
                    self.rfile.readline(8)
            else:
                n = int(self.headers.get('Content-Length') or 0)
                if n <= MAX_BODY:
                    return self.rfile.read(n) if n > 0 else b''
            self.close_connection = True
            self.fail(413, 'request body too large', obj=error_obj(413, 'request body too large', 'invalid_request_error'))
        except ValueError:
            self.close_connection = True
            self.fail(400, 'bad request body', obj=error_obj(400, 'bad request body', 'invalid_request_error'))
        return None

    def do_GET(self):
        self.route(None)

    def do_POST(self):
        body = self.read_body()
        if body is not None:
            self.route(body)

    def do_DELETE(self):
        self.route(b'')

    def host_ok(self):
        return get_auth().host_allowed(self.headers.get('Host') or '', loopback_only=LOOPBACK)

    def models(self):
        info = profile()
        gen = info.get('MODEL_GEN', '1214')
        return {
            'object': 'list',
            'data': [
                {
                    'id': m,
                    'object': 'model',
                    'owned_by': 'deepseek-colab',
                    'created': 0,
                    'generation': gen,
                    'engram_mode': info.get('ENGRAM_MODE', 'full'),
                    'reasoning_effort': e,
                    'context_length': int(info['CTX']) // 2,
                    'image_input': info['MMPROJ'] == '1',
                }
                for m, e in model_efforts()
            ],
        }

    def _admin_ctx(self):
        mgr = self.server.mgr

        def _get_bal():
            if mgr.last_balance is not None and time.time() - mgr.last_balance_ts < 120:
                return mgr.last_balance
            return mgr.last_balance

        def _read_logs(limit):
            raw = _read(LOG)
            if raw is None:
                return []
            return [time_utils.normalize_beijing_text(redact(l)) for l in raw.decode('utf-8', 'replace').splitlines()[-limit:]]

        def _on_key_rotated(key_id):
            if key_id == 'local-default':
                _cache.pop('key', None)
                try:
                    write_opencode()
                except Exception:
                    pass

        return {
            'mgr': mgr,
            'auth': get_auth(),
            'ledger': get_ledger(),
            'tunnel': get_tunnel(),
            'scheduler': getattr(self.server, 'scheduler', None) or get_scheduler(mgr),
            'notifier': getattr(self.server, 'notifier', None),
            'state_dir': STATE,
            'host': HOST,
            'port': getattr(self.server, 'server_port', PORT),
            'get_settings': lambda: dict(SETTINGS),
            'save_settings': save_settings_dict,
            'get_layout_info': layout_info,
            'get_cached_balance': _get_bal,
            'get_orphans': lambda: list(mgr.orphans),
            'clean_orphans': lambda endpoint='': mgr.clean_orphans(endpoint=endpoint),
            'adopt_external': lambda endpoint='': mgr.adopt_external_async(endpoint=endpoint),
            'refresh_orphans': lambda: mgr.refresh_orphans(timeout=30),
            'sync_vm_keys': sync_vm_client_keys,
            'sync_vm_keys_async': lambda: sync_vm_client_keys_async(mgr),
            'on_key_rotated': _on_key_rotated,
            'shutting_down': getattr(self.server, 'shutting_down', None),
            'vmx_fn': vmx,
            'master_key': api_key,
            'start_async': mgr.start_async,
            'read_logs': _read_logs,
            'read_crash_reports': read_crash_reports,
            'clear_logs': clear_logs,
            'get_accel_status': get_accel_status,
            'build_cache_tgz': BUILD_CACHE_TGZ,
            'get_inference_status': mgr.inference_telemetry_snapshot,
            'colab_auth': get_colab_auth(mgr),
            'get_colab_auth_status': lambda: get_colab_auth(mgr).get_cached_status(),
            'save_hf_token': lambda tok: accel_mod.save_hf_token(STATE, tok),
            'test_hf_token': lambda tok='': accel_mod.test_hf_token(tok, state_dir=STATE),
            'test_cache_url': lambda url='': accel_mod.test_cache_url(url or str(SETTINGS.get('build_cache_url') or '')),
            'get_pushplus_status': lambda: get_pushplus().status(),
            'save_pushplus_token': lambda tok: pushplus_mod.save_pushplus_token(STATE, tok),
            'test_pushplus': lambda **kw: get_pushplus().send_test(**kw),
            'desktop_mode': bool(getattr(self.server, 'desktop_mode', False)),
            'desktop_unlock_token': str(getattr(self.server, 'desktop_unlock_token', '') or ''),
            'on_window_show': getattr(self.server, 'on_window_show', None),
            'on_close_decision': getattr(self.server, 'on_close_decision', None),
        }

    def route(self, body):
        mgr = self.server.mgr
        parts = self.path.split('?', 1)
        path = parts[0]
        qstr = parts[1] if len(parts) > 1 else ''
        real_ip = self._real_ip()

        if path == '/robots.txt' and body is None:
            data = b'User-agent: *\nDisallow: /\n'
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            for k, v in auth_mod.security_headers(is_html=False).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)
            return
        if path == '/healthz' and body is None:
            return self.send_json(200, {'ok': True})

        if get_auth().is_ip_banned(real_ip):
            return self.fail(429, 'too many failed authentication attempts', obj=error_obj(429, 'temporarily banned', 'rate_limit_error'))
        if not self.host_ok():
            return self.fail(403, 'unexpected Host header', obj=error_obj(403, 'unexpected Host header', 'permission_error'))

        if path.startswith('/api/admin/'):
            return admin_gw.handle_admin_request(self, path, qstr, body, real_ip, self._admin_ctx())

        if path.startswith('/_llm/'):
            return self.control(path, body)

        if path == '/v1/models' and body is None:
            if self.authed():
                self.send_json(200, self.models())
            return

        if body and path == '/v1/chat/completions':
            body = with_effort(body)

        if body is not None and path.startswith('/v1/'):
            key_rec = self.authed()
            if key_rec:
                req_id = iq_mod.make_request_id(self.headers.get('X-Request-Id') or self.headers.get('Idempotency-Key'))
                model_name = iq_mod.extract_model_from_body(body)
                if mgr.state == 'off' and not key_rec.get('allow_cold_start', True):
                    self.fail(
                        503,
                        'GPU is offline and this API key is not permitted to trigger cold start',
                        obj=error_obj(503, 'cold start disabled for this API key', 'permission_error'),
                        extra_headers={'X-Request-Id': req_id},
                    )
                    log('%s %s status=503 outcome=cold_start_denied req=%s dur=0.0s (key=%s)' % (
                        self.command, path, req_id, key_rec.get('id', 'local')
                    ), echo=False)
                    get_ledger().record_request(
                        key_rec.get('id', 'local'), model_name, path, 0.0, 503,
                        outcome='cold_start_denied', cancel_reason='cold_start_disabled', request_id=req_id,
                    )
                    return
                t0 = time.time()
                use_queue = (self.command == 'POST' and path in INFERENCE_PATHS)
                meta = self.held(body, key_id=key_rec.get('id', 'local'), req_id=req_id, model=model_name, use_queue=use_queue)
                dur = time.time() - t0
                ttft_part = (' ttft=%.0fms' % meta['ttft_ms']) if meta.get('ttft_ms') is not None else ''
                tps_part = (' %.1ftok/s' % meta['tok_per_s']) if meta.get('tok_per_s') is not None else ''
                reason_part = (' reason=%s' % meta['reason']) if meta.get('reason') else ''
                log('%s %s status=%d outcome=%s req=%s dur=%.1fs queue=%.0fms%s%s%s (key=%s)' % (
                    self.command, path, int(meta.get('status') or 0), meta.get('outcome') or 'unknown',
                    req_id, dur, float(meta.get('queue_ms') or 0.0), ttft_part, tps_part, reason_part,
                    key_rec.get('id', 'local'),
                ), echo=False)
                get_ledger().record_request(
                    key_rec.get('id', 'local'),
                    meta.get('model') or model_name,
                    path,
                    dur,
                    int(meta.get('status') or 0),
                    tokens=meta.get('tokens'),
                    tok_per_s=meta.get('tok_per_s'),
                    ttft_ms=meta.get('ttft_ms'),
                    queue_ms=meta.get('queue_ms'),
                    outcome=meta.get('outcome') or 'unknown',
                    cancel_reason=meta.get('reason') or '',
                    request_id=req_id,
                )
            return

        if body is None and path in ('/', '/index.html', '/styles.css', '/app.js', '/favicon.ico') and os.path.isfile(os.path.join(admin_gw.UI_DIR, 'index.html')):
            return admin_gw.serve_static_ui(self, path)

        if path in ('/health', '/v1/health') and body is None:
            if mgr.ready():
                return self.send_json(200, {'status': 'ok'})
            return self.send_json(503, dict(error_obj(503, 'gpu vm %s' % mgr.state), status=mgr.state))

        if path.startswith('/_gate/'):
            return self.fail(403, 'internal gate endpoint is not exposed', obj=error_obj(403, 'internal gate endpoint is not exposed', 'permission_error'))

        if body is None and path.startswith('/v1/'):
            if not self.authed():
                return
            if mgr.ready():
                return self.forward(None)
            return self.fail(503, 'gpu vm %s; a POST to /v1/... starts it' % mgr.state)

        return self.fail(
            404,
            'route not found; use OpenAI-compatible /v1/* endpoints',
            obj=error_obj(404, 'route not found; use OpenAI-compatible /v1/* endpoints', 'not_found_error'),
        )

    def _make_meta(self, status, outcome, req_id='', model='', queue_ms=0.0, ttft_ms=None, tokens=None, tok_per_s=None, reason=''):
        return {
            'status': int(status),
            'outcome': str(outcome),
            'request_id': str(req_id or ''),
            'model': str(model or ''),
            'queue_ms': round(float(queue_ms or 0.0), 1),
            'ttft_ms': round(float(ttft_ms), 1) if ttft_ms is not None else None,
            'tokens': int(tokens) if tokens is not None else None,
            'tok_per_s': round(float(tok_per_s), 2) if tok_per_s is not None else None,
            'reason': str(reason or ''),
        }

    def _emit_delayed_sse_beat(self, stream, sse_state, label, req_id):
        if not stream or sse_state is None:
            return
        now_b = time.time()
        elapsed_b = now_b - sse_state['wait_t0']
        if not sse_state['started']:
            if elapsed_b < SSE_KEEPALIVE_DELAY_S:
                return
            self.start_chunked('text/event-stream', extra_headers={'X-Request-Id': req_id} if req_id else None)
            sse_state['started'] = True
            sse_state['last_beat'] = now_b
            self.chunk((': %s\n\n' % label).encode('utf-8'))
            self.wfile.flush()
            return
        if (now_b - sse_state['last_beat']) >= SSE_KEEPALIVE_INTERVAL_S:
            sse_state['last_beat'] = now_b
            self.chunk((': %s\n\n' % label).encode('utf-8'))
            self.wfile.flush()

    def held(self, body, key_id='local', req_id='', model='', use_queue=True):
        mgr = self.server.mgr
        req_id = req_id or iq_mod.make_request_id(self.headers.get('X-Request-Id') or self.headers.get('Idempotency-Key'))
        stream = False
        try:
            stream = bool(json.loads(body).get('stream')) if body else False
        except (ValueError, AttributeError):
            pass

        sse_started = False
        entered = mgr.enter()
        if not entered:
            if not stream:
                err = mgr.acquire()
                if err:
                    self.fail(503, err, extra_headers={'X-Request-Id': req_id})
                    return self._make_meta(503, 'cold_start_failed', req_id=req_id, model=model, reason=err[:120])
            else:
                self.start_chunked('text/event-stream', extra_headers={'X-Request-Id': req_id})
                sse_started = True
                def _boot_tick(n):
                    self.chunk(b': starting gpu vm (%d s)\n\n' % n)
                    self.wfile.flush()
                try:
                    _boot_tick(0)
                    err = mgr.acquire(_boot_tick)
                except OSError:
                    self.close_connection = True
                    return self._make_meta(499, 'client_cancelled', req_id=req_id, model=model, reason='client_disconnected_cold_start')
                if err:
                    self.fail(503, err, sse=True)
                    return self._make_meta(503, 'cold_start_failed', req_id=req_id, model=model, reason=err[:120])

        with mgr.cond:
            req_session_epoch = mgr._session_epoch
        sse_state = {'started': sse_started, 'last_beat': time.time(), 'wait_t0': time.time()}
        if not use_queue:
            try:
                return self.forward(body, sse=sse_started, stream=stream, sse_state=sse_state, req_id=req_id, model=model)
            finally:
                mgr.leave()

        ireq = iq_mod.InferenceRequest(req_id, key_id=key_id, path=self.path.split('?', 1)[0], model=model, stream=stream)
        q_state, q_val = mgr.queue.acquire(
            ireq,
            check_cancelled_fn=lambda: iq_mod.is_client_socket_disconnected(self.connection),
            on_wait_tick=lambda pos, ws: self._emit_delayed_sse_beat(
                stream, sse_state, 'queued pos=%d wait=%ds req=%s' % (pos, int(ws), req_id), req_id
            ),
            poll_interval=0.2,
            tick_interval=1.0,
        )
        if q_state == 'full':
            mgr.leave(served=0)
            retry_after = max(5, int(q_val or 15))
            msg = 'inference queue full (%d/%d active, %d/%d queued, req=%s); retry after %ds' % (
                mgr.queue.snapshot()['active'], mgr.queue.max_concurrency,
                mgr.queue.snapshot()['queued'], mgr.queue.max_queue, req_id, retry_after,
            )
            self.fail(
                429, msg, sse=sse_state['started'],
                obj=error_obj(429, msg, 'queue_full_error'),
                extra_headers={'Retry-After': str(retry_after), 'X-Request-Id': req_id},
            )
            return self._make_meta(429, 'queue_full', req_id=req_id, model=model, reason='queue_full')
        if q_state == 'cancelled':
            mgr.leave(served=0)
            self.close_connection = True
            return self._make_meta(499, 'client_cancelled', req_id=req_id, model=model, reason=str(q_val or 'client_disconnected_in_queue'))
        if q_state == 'timeout':
            mgr.leave(served=0)
            msg = 'timed out waiting in inference queue after %ds (req=%s)' % (int(mgr.queue.queue_timeout_s), req_id)
            self.fail(
                504, msg, sse=sse_state['started'],
                obj=error_obj(504, msg, 'queue_timeout_error'),
                extra_headers={'X-Request-Id': req_id},
            )
            return self._make_meta(504, 'queue_timeout', req_id=req_id, model=model, queue_ms=mgr.queue.queue_timeout_s * 1000.0, reason='queue_timeout')

        queue_ms = float(q_val or 0.0)
        with mgr.cond:
            same_gpu_ready = (mgr.ready() and mgr._session_epoch == req_session_epoch)
        if not same_gpu_ready:
            mgr.queue.release(ireq, outcome='client_cancelled', queue_ms=queue_ms)
            mgr.leave(served=0)
            self.fail(
                503,
                'GPU session stopped or changed while request was queued (not migrated, req=%s)' % req_id,
                sse=sse_state['started'],
                extra_headers={'X-Request-Id': req_id},
            )
            return self._make_meta(503, 'client_cancelled', req_id=req_id, model=model, queue_ms=queue_ms, reason='vm_stopped_while_queued')

        meta = self._make_meta(500, 'internal_error', req_id=req_id, model=model, queue_ms=queue_ms)
        try:
            meta = self.forward(
                body, sse=sse_state['started'], stream=stream, sse_state=sse_state,
                ireq=ireq, req_id=req_id, model=model, queue_ms=queue_ms,
            )
            return meta
        finally:
            mgr.queue.release(
                ireq,
                outcome=meta.get('outcome') or 'error',
                queue_ms=queue_ms,
                ttft_ms=meta.get('ttft_ms'),
                tok_per_s=meta.get('tok_per_s'),
            )
            mgr.leave(served=1 if meta.get('outcome') == 'ok' else 0)

    def _abort_upstream(self, conn=None, up_sock=None, resp=None):
        """Forcefully shut down and close upstream TCP socket so gate.py/llama-server abort immediately."""
        sock = up_sock
        if sock is None and conn is not None:
            sock = getattr(conn, 'sock', None)
        if sock is None and resp is not None:
            fp = getattr(resp, 'fp', None)
            raw = getattr(fp, 'raw', None) if fp is not None else None
            sock = getattr(raw, '_sock', None) if raw is not None else None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def forward(self, body, sse=False, stream=False, sse_state=None, ireq=None, req_id='', model='', queue_ms=0.0):
        mgr = self.server.mgr
        if sse_state is None:
            sse_state = {'started': bool(sse), 'last_beat': time.time(), 'wait_t0': time.time()}
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        if req_id:
            headers['X-Request-Id'] = req_id
        # Rewrite upstream Authorization to VM master key so multi-client sk-* keys work cleanly
        if os.path.exists(KEY_FILE):
            headers['Authorization'] = 'Bearer ' + api_key()

        req_hdrs = {'X-Request-Id': req_id} if req_id else None
        conn = None
        up_sock = None
        for attempt in range(2):
            conn = http.client.HTTPConnection('127.0.0.1', mgr.port, timeout=UPSTREAM_TIMEOUT)
            try:
                conn.connect()
                up_sock = conn.sock
            except OSError as e:
                conn.close()
                conn = None
                up_sock = None
                # 0 bytes ever sent upstream -> safe to wait for tunnel reconnect and retry once
                if attempt == 0 and mgr.tunnel_failed(force_probe=True):
                    continue
                self.fail(502, 'upstream connect failed (%s)' % e.__class__.__name__, sse_state['started'], extra_headers=req_hdrs)
                return self._make_meta(502, 'tunnel_error', req_id=req_id, model=model, queue_ms=queue_ms, reason='connect:' + e.__class__.__name__)
            try:
                conn.request(self.command, self.path, body=body, headers=headers)
                break
            except (OSError, http.client.HTTPException) as e:
                self._abort_upstream(conn, up_sock)
                conn = None
                up_sock = None
                # Request bytes may already have reached upstream -> NEVER auto-resubmit POST
                self.fail(
                    502,
                    'upstream connection interrupted while sending request (%s, not retried)' % e.__class__.__name__,
                    sse_state['started'],
                    extra_headers=req_hdrs,
                )
                return self._make_meta(502, 'tunnel_error', req_id=req_id, model=model, queue_ms=queue_ms, reason='send:' + e.__class__.__name__)

        t_sent = time.time()
        resp_box, err_box = [], []
        done_evt = threading.Event()

        def _get_resp():
            try:
                resp_box.append(conn.getresponse())
            except BaseException as exc:
                err_box.append(exc)
            finally:
                done_evt.set()

        threading.Thread(target=_get_resp, daemon=True).start()
        while not done_evt.wait(0.2):
            if (ireq is not None and ireq.cancel_event.is_set()) or iq_mod.is_client_socket_disconnected(self.connection):
                self._abort_upstream(conn, up_sock)
                self.close_connection = True
                return self._make_meta(499, 'client_cancelled', req_id=req_id, model=model, queue_ms=queue_ms, reason='client_disconnected_prefill')
            if stream:
                try:
                    self._emit_delayed_sse_beat(
                        True, sse_state, 'prefill wait=%ds req=%s' % (int(time.time() - sse_state['wait_t0']), req_id), req_id
                    )
                except OSError:
                    self._abort_upstream(conn, up_sock)
                    self.close_connection = True
                    return self._make_meta(499, 'client_cancelled', req_id=req_id, model=model, queue_ms=queue_ms, reason='client_disconnected_prefill')

        if err_box:
            e = err_box[0]
            self._abort_upstream(conn, up_sock)
            # Request WAS ALREADY SENT -> NEVER resubmit!
            is_to = isinstance(e, (socket.timeout, TimeoutError))
            code = 504 if is_to else 502
            if not is_to:
                threading.Thread(target=lambda: mgr.tunnel_failed(force_probe=True), daemon=True).start()
            self.fail(
                code,
                'upstream %s after request accepted (%s, not retried)' % ('timeout' if is_to else 'disconnected', e.__class__.__name__),
                sse_state['started'],
                extra_headers=req_hdrs,
            )
            return self._make_meta(
                code,
                'upstream_timeout' if is_to else 'tunnel_error',
                req_id=req_id, model=model, queue_ms=queue_ms,
                reason=('timeout:' if is_to else 'disconnected:') + e.__class__.__name__,
            )

        resp = resp_box[0]
        try:
            if sse_state['started']:
                if resp.status != 200:
                    raw = resp.read()
                    try:
                        obj = json.loads(raw)
                    except ValueError:
                        obj = None
                    if not isinstance(obj, dict) or 'error' not in obj:
                        obj = error_obj(resp.status, raw.decode('utf-8', 'replace')[:500], 'upstream_error')
                    self.fail(resp.status, '', True, obj)
                    return self._make_meta(resp.status, 'upstream_error', req_id=req_id, model=model, queue_ms=queue_ms, reason='upstream_http_%d' % resp.status)
                return self.pipe_stream(resp, conn, True, stream=True, sse_state=sse_state, ireq=ireq, req_id=req_id, model=model, queue_ms=queue_ms, t_sent=t_sent, up_sock=up_sock)

            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in HOP:
                    self.send_header(k, v)
            for k, v in auth_mod.security_headers(is_html=False).items():
                self.send_header(k, v)
            if req_id:
                self.send_header('X-Request-Id', req_id)
            n = resp.getheader('Content-Length')
            if n is not None and not resp.chunked:
                self.send_header('Content-Length', n)
                self.end_headers()
                raw_out = self._pipe_fixed(resp, conn)
                ttft_ms = (time.time() - t_sent) * 1000.0
                tokens, tps = iq_mod.extract_usage_from_payload(raw_out) if resp.status == 200 else (None, None)
                out_ok = 200 <= resp.status < 400
                return self._make_meta(
                    resp.status,
                    'ok' if out_ok else 'upstream_error',
                    req_id=req_id, model=model, queue_ms=queue_ms,
                    ttft_ms=ttft_ms if out_ok else None,
                    tokens=tokens, tok_per_s=tps,
                    reason='' if out_ok else ('upstream_http_%d' % resp.status),
                )
            else:
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                sse_state['started'] = True
                return self.pipe_stream(resp, conn, True, stream=stream, sse_state=sse_state, ireq=ireq, req_id=req_id, model=model, queue_ms=queue_ms, t_sent=t_sent, up_sock=up_sock)
        except (OSError, http.client.HTTPException) as e:
            self._abort_upstream(conn, up_sock, resp)
            self.close_connection = True
            return self._make_meta(499, 'client_cancelled', req_id=req_id, model=model, queue_ms=queue_ms, reason='client_io:' + e.__class__.__name__)
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _pipe_fixed(self, resp, conn):
        tail = bytearray()
        while True:
            data = resp.read(65536)
            if not data:
                break
            self.wfile.write(data)
            if len(tail) < 16384:
                tail.extend(data[:16384 - len(tail)])
            else:
                tail = tail[-8192:] + data[-8192:]
        self.wfile.flush()
        return bytes(tail)

    def pipe_stream(self, resp, conn, chunked, stream=False, sse_state=None, ireq=None, req_id='', model='', queue_ms=0.0, t_sent=None, up_sock=None):
        """Stream upstream chunks verbatim with cancellable reader, disconnect propagation & delayed SSE keepalive."""
        t_sent = t_sent or time.time()
        q_chunks = queue.Queue(maxsize=32)
        stop_evt = threading.Event()
        clean_eof = False

        def _put_or_stop(item):
            while not stop_evt.is_set():
                try:
                    q_chunks.put(item, timeout=0.05)
                    return True
                except queue.Full:
                    continue
            return False

        def _reader():
            try:
                while not stop_evt.is_set():
                    data = resp.read1(65536) if chunked else resp.read(65536)
                    if stop_evt.is_set():
                        return
                    if not data:
                        _put_or_stop(('eof', None))
                        return
                    if not _put_or_stop(('data', data)):
                        return
            except BaseException as exc:
                if not stop_evt.is_set():
                    _put_or_stop(('err', exc))

        reader_t = threading.Thread(target=_reader, daemon=True)
        reader_t.start()
        is_sse_resp = bool(stream and 'text/event-stream' in str(resp.getheader('Content-Type') or '').lower())
        sse_tracker = iq_mod.SseStreamTracker(loop_guard=LOOP_GUARD) if is_sse_resp else None
        ttft_ms = None
        tail = bytearray()
        stream_active = False

        try:
            while True:
                try:
                    kind, payload = q_chunks.get(timeout=0.25)
                except queue.Empty:
                    if (ireq is not None and ireq.cancel_event.is_set()) or iq_mod.is_client_socket_disconnected(self.connection):
                        self._abort_upstream(conn, up_sock, resp)
                        self.close_connection = True
                        return self._make_meta(
                            499, 'client_cancelled', req_id=req_id, model=model, queue_ms=queue_ms,
                            ttft_ms=ttft_ms, reason='client_disconnected_streaming' if stream_active else 'client_disconnected_prefill',
                        )
                    if stream and sse_state is not None:
                        now_b = time.time()
                        elapsed_b = now_b - sse_state['wait_t0']
                        need_beat = (
                            (not stream_active and elapsed_b >= SSE_KEEPALIVE_DELAY_S and (now_b - sse_state['last_beat']) >= SSE_KEEPALIVE_INTERVAL_S)
                            or (not stream_active and elapsed_b >= SSE_KEEPALIVE_DELAY_S and sse_state['last_beat'] <= sse_state['wait_t0'] + 0.1)
                            or (stream_active and (now_b - sse_state['last_beat']) >= SSE_KEEPALIVE_INTERVAL_S)
                        )
                        if need_beat:
                            sse_state['last_beat'] = now_b
                            phase_lbl = 'keepalive' if stream_active else 'prefill'
                            try:
                                self.chunk((': %s wait=%ds req=%s\n\n' % (phase_lbl, int(elapsed_b), req_id)).encode('utf-8'))
                                self.wfile.flush()
                            except OSError:
                                self._abort_upstream(conn, up_sock, resp)
                                self.close_connection = True
                                return self._make_meta(
                                    499, 'client_cancelled', req_id=req_id, model=model, queue_ms=queue_ms,
                                    ttft_ms=ttft_ms, reason='client_disconnected_streaming' if stream_active else 'client_disconnected_prefill',
                                )
                    continue

                if kind == 'eof':
                    clean_eof = True
                    if sse_tracker is not None:
                        sse_tracker.flush()
                    out_ok = 200 <= resp.status < 400
                    if is_sse_resp and sse_tracker.saw_error:
                        self.close_connection = True
                        if chunked:
                            try:
                                self.wfile.write(b'0\r\n\r\n')
                                self.wfile.flush()
                            except OSError:
                                pass
                        return self._make_meta(
                            resp.status,
                            'upstream_error',
                            req_id=req_id, model=model, queue_ms=queue_ms,
                            ttft_ms=ttft_ms, tokens=sse_tracker.tokens, tok_per_s=None,
                            reason=sse_tracker.error_reason or 'sse_error_event',
                        )
                    if is_sse_resp and out_ok and not sse_tracker.completed_cleanly:
                        self.close_connection = True
                        if chunked:
                            try:
                                err_ev = error_obj(
                                    502,
                                    'upstream stream ended before completion (eof_without_done, req=%s)' % req_id,
                                    'upstream_error',
                                )
                                prefix = b'\n\n' if (tail and not (tail.endswith(b'\n\n') or tail.endswith(b'\r\n\r\n'))) else b''
                                self.chunk(prefix + b'data: ' + json.dumps(err_ev).encode('utf-8') + b'\n\n')
                                self.wfile.write(b'0\r\n\r\n')
                                self.wfile.flush()
                            except OSError:
                                pass
                        return self._make_meta(
                            resp.status,
                            'stream_truncated',
                            req_id=req_id, model=model, queue_ms=queue_ms,
                            ttft_ms=ttft_ms, tokens=sse_tracker.tokens, tok_per_s=None,
                            reason='eof_without_done',
                        )
                    if chunked:
                        self.wfile.write(b'0\r\n\r\n')
                        self.wfile.flush()
                    tokens = sse_tracker.tokens if sse_tracker is not None else None
                    tps = sse_tracker.tok_per_s if sse_tracker is not None else None
                    if tokens is None or tps is None:
                        fb_tok, fb_tps = iq_mod.extract_usage_from_payload(bytes(tail))
                        if tokens is None:
                            tokens = fb_tok
                        if tps is None:
                            tps = fb_tps
                    if out_ok and tps is None and tokens and ttft_ms is not None:
                        gen_s = max(0.05, (time.time() - t_sent) - ttft_ms / 1000.0)
                        if gen_s > 0.1 and tokens > 2:
                            tps = round(tokens / gen_s, 2)
                    return self._make_meta(
                        resp.status,
                        'ok' if out_ok else 'upstream_error',
                        req_id=req_id, model=model, queue_ms=queue_ms,
                        ttft_ms=ttft_ms, tokens=tokens, tok_per_s=(tps if out_ok else None),
                        reason='' if out_ok else ('upstream_http_%d' % resp.status),
                    )

                if kind == 'err':
                    self.close_connection = True
                    err_name = payload.__class__.__name__
                    if chunked and stream:
                        try:
                            err_ev = error_obj(502, 'upstream stream interrupted (%s, req=%s)' % (err_name, req_id), 'upstream_error')
                            prefix = b'\n\n' if (tail and not (tail.endswith(b'\n\n') or tail.endswith(b'\r\n\r\n'))) else b''
                            self.chunk(prefix + b'data: ' + json.dumps(err_ev).encode('utf-8') + b'\n\n')
                            self.wfile.write(b'0\r\n\r\n')
                            self.wfile.flush()
                        except OSError:
                            pass
                    return self._make_meta(
                        502, 'tunnel_error', req_id=req_id, model=model, queue_ms=queue_ms,
                        ttft_ms=ttft_ms, reason='stream_err:' + err_name,
                    )

                # kind == 'data'
                if not stream_active:
                    stream_active = True
                if sse_tracker is not None:
                    sse_tracker.feed(payload)
                    if ttft_ms is None and sse_tracker.saw_first_token:
                        ttft_ms = (time.time() - t_sent) * 1000.0
                        if ireq is not None:
                            self.server.mgr.queue.mark_streaming(ireq)
                    if sse_tracker.saw_loop:
                        li = sse_tracker.loop_info or {}
                        ch_lbl = str(li.get('channel') or 'reasoning')
                        per_c = int(li.get('period_chars') or 0)
                        reps_c = int(li.get('repeats') or 0)
                        self._abort_upstream(conn, up_sock, resp)
                        self.close_connection = True
                        if chunked:
                            try:
                                err_ev = error_obj(
                                    502,
                                    'repetition loop detected in %s stream (period=%d chars x%d, req=%s); aborted early to free GPU slot — please retry or run /compact'
                                    % (ch_lbl, per_c, reps_c, req_id),
                                    'repetition_loop_error',
                                )
                                prefix = b'\n\n' if (tail and not (tail.endswith(b'\n\n') or tail.endswith(b'\r\n\r\n'))) else b''
                                self.chunk(prefix + b'data: ' + json.dumps(err_ev).encode('utf-8') + b'\n\n')
                                self.wfile.write(b'0\r\n\r\n')
                                self.wfile.flush()
                            except OSError:
                                pass
                        return self._make_meta(
                            502, 'loop_aborted', req_id=req_id, model=model, queue_ms=queue_ms,
                            ttft_ms=ttft_ms, tokens=sse_tracker.tokens, tok_per_s=None,
                            reason='repetition_loop:%s:%dx%d' % (ch_lbl, per_c, reps_c),
                        )
                elif ttft_ms is None:
                    ttft_ms = (time.time() - t_sent) * 1000.0
                    if ireq is not None:
                        self.server.mgr.queue.mark_streaming(ireq)
                if sse_state is not None:
                    sse_state['last_beat'] = time.time()
                if len(tail) + len(payload) <= 16384:
                    tail.extend(payload)
                else:
                    tail = (tail + payload)[-16384:]
                try:
                    if chunked:
                        self.chunk(payload)
                    else:
                        self.wfile.write(payload)
                    self.wfile.flush()
                except OSError:
                    self._abort_upstream(conn, up_sock, resp)
                    self.close_connection = True
                    return self._make_meta(
                        499, 'client_cancelled', req_id=req_id, model=model, queue_ms=queue_ms,
                        ttft_ms=ttft_ms, reason='client_disconnected_streaming',
                    )
        finally:
            stop_evt.set()
            if not clean_eof:
                self._abort_upstream(conn, up_sock, resp)
            while True:
                try:
                    q_chunks.get_nowait()
                except queue.Empty:
                    break
            reader_t.join(timeout=2.0)

    def pipe(self, resp, chunked):
        while True:
            data = resp.read1(65536) if chunked else resp.read(65536)
            if not data:
                break
            if chunked:
                self.chunk(data)
            else:
                self.wfile.write(data)
        if chunked:
            self.wfile.write(b'0\r\n\r\n')

    def control(self, path, body):
        if not self.authed(control_route=True):
            return
        mgr = self.server.mgr
        if path == '/_llm/status':
            return self.send_json(200, mgr.status())
        if path not in ('/_llm/up', '/_llm/down') or body is None:
            return self.fail(404, 'unknown control request', obj=error_obj(404, 'unknown control request', 'not_found_error'))
        self.start_chunked('text/plain; charset=utf-8')
        say = lambda text: self.chunk((text + '\n').encode())
        try:
            if path == '/_llm/up':
                with mgr.cond:
                    joined = mgr.state == 'starting'
                    t0, sent = (mgr.begun if joined else time.time()), [0 if joined else len(mgr.steps)]

                def steps():
                    done = mgr.steps
                    sent[0] = 0 if sent[0] > len(done) else sent[0]
                    for _, at, label in done[sent[0]:]:
                        if label:
                            say('step %d %s' % (max(0, at - t0), label))
                    sent[0] = len(done)

                def tick(n):
                    steps()
                    say('wait %d %s' % (n, mgr.activity()))
                err = mgr.acquire(tick, every=1)
                if not err:
                    mgr.leave(served=0)
                    steps()
                say('FAILED ' + err if err else 'READY %d' % (time.time() - t0))
                self.wfile.write(b'0\r\n\r\n')
                return
            try:
                opts = json.loads(body or b'{}')
            except ValueError:
                opts = {}
            _cache.pop('stopped', None)
            mgr.request_stop('down')
            still = mgr.wait_off(lambda n: say('wait %d stopping the GPU' % n), every=1)
            cu, ran = _cache.pop('stopped', (None, None))
            say('STILL' if still else 'STOPPED %s %s' % (cu, ran))
            self.wfile.write(b'0\r\n\r\n')
            if opts.get('exit'):
                self.close_connection = True
                threading.Thread(target=self.server.shutdown, daemon=True).start()
        except OSError:
            self.close_connection = True


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = not IS_WIN

    def __init__(self, *args, **kwargs):
        self.shutting_down = threading.Event()
        super().__init__(*args, **kwargs)

    def server_bind(self):
        if IS_WIN:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):
        e = sys.exc_info()[1]
        if not isinstance(e, (OSError, http.client.HTTPException)):
            log('handler error: %r' % e, echo=False)


def _interrupt(signum, frame):
    raise KeyboardInterrupt


def serve(detached=False):
    ECHO[0] = not detached
    if not os.path.exists(KEY_FILE):
        sys.exit('missing %s; run: python3 llm.py setup' % KEY_FILE)
    get_auth().ensure_initialized()
    profile()
    held = take_lock({'port': PORT, 'detached': detached, 'choice': list(choice())})
    if held:
        sys.exit('llm.py serve is already running (pid %s, port %s)' % (held.get('pid'), held.get('port')))
    try:
        srv = Server((BIND, PORT), Handler)
    except OSError as e:
        release_lock()
        sys.exit('cannot serve on %s:%d: %s (another program on this port? set LLM_PORT)' % (BIND, PORT, e))
    srv.mgr = Manager()
    ACTIVE_MGR[0] = srv.mgr
    srv.desktop_mode = False
    srv.scheduler = get_scheduler(srv.mgr)
    srv.scheduler.start()
    for sig in ('SIGTERM', 'SIGBREAK', 'SIGHUP'):
        if hasattr(signal, sig):
            signal.signal(getattr(signal, sig), _interrupt)
    srv.mgr.discover_cloud_async()
    get_colab_auth(srv.mgr).refresh_async(force=True)
    pg = power_guard.WindowsPowerGuard(
        on_event=lambda r: srv.mgr.request_stop(r),
        enabled=bool(SETTINGS.get('stop_on_sleep', True)),
        log_fn=lambda m: log(m, echo=False),
    )
    pg.start()
    threading.Thread(target=srv.mgr.monitor, daemon=True).start()
    log('serve: http://%s:%d/v1, %s, session %s (idle stop %.1f min, hard stop %.1f h)'
        % (HOST, PORT, describe(*choice()), NAME, IDLE_MIN, MAX_HOURS))
    try:
        srv.serve_forever(0.5)
    except KeyboardInterrupt:
        log('serve: interrupted')
    finally:
        srv.scheduler.stop()
        pg.stop()
        srv.server_close()
        try:
            srv.mgr.shutdown()
        except KeyboardInterrupt:
            log('serve: second interrupt, leaving the VM to the watchdog')
        release_lock()
        log('serve: exit')


def control_call(port, path, body, timeout):
    data = None if body is None else json.dumps(body).encode()
    return http_call(port, 'GET' if body is None else 'POST', path, data,
                     {'Authorization': 'Bearer ' + api_key(), 'Content-Type': 'application/json'}, timeout, HOST)


def follow(resp, header=None):
    live = Live()
    for raw in resp:
        kind, _, rest = raw.decode('utf-8', 'replace').strip().partition(' ')
        if kind in ('step', 'wait'):
            if header:
                print(header + '\n', flush=True)
                header = None
            when, _, text = rest.partition(' ')
            if kind == 'step':
                live.line('  %s  %s  %s' % (paint('%5s' % mmss(when), 'dim'), paint(glyph('✓', '+'), 'green'), text))
            else:
                live.show(mmss(when), text)
        elif kind:
            live.clear()
            return kind, rest
    live.clear()
    return '', ''


def confirm(question):
    if os.environ.get('LLM_YES') == '1':
        return True
    if not (sys.stdin and sys.stdin.isatty()):
        return False
    try:
        return input(question + ' [Y/n] ').strip().lower() in ('', 'y', 'yes')
    except EOFError:
        return False


def effort_value(text):
    t = str(text).strip().lower()
    return t if t in ('low', 'high', 'max') or (t.isdigit() and 1 <= int(t) <= 100) else None


def number(text, low, high):
    try:
        v = float(text)
    except ValueError:
        return None
    return (int(v) if v == int(v) else v) if low <= v <= high else None


def pick(label, hint, default, parse, options=()):
    for i, (key, text) in enumerate(options):
        print('  %s%s  %s' % (paint('%-12s' % (label if i == 0 else ''), 'bold'), paint(key, 'cyan'), text))
    row = '  %s%s%s %s ' % (paint('%-12s' % ('' if options else label), 'bold'), paint('%-30s' % hint, 'dim'),
                            paint('%6s' % ('[%s]' % default), 'cyan'), paint(glyph('›', '>'), 'cyan'))
    while True:
        try:
            text = input(row).strip().lower()
        except EOFError:
            text = ''
        value = parse(text or str(default))
        if value is not None:
            return value
        print('  %s%s' % (' ' * 12, paint('not valid, try again', 'red')))


def yes_no(text):
    return {'y': True, 'yes': True, 'n': False, 'no': False}.get(text)


def speed_note(images, context):
    li = layout_info(active_model_gen(), images, context)
    note = 'about %s tok/s' % li['SPEED']
    if images:
        return note + ' · smaller contexts work but are not faster'
    fast_speed = vm_models.get_layout(active_model_gen(), 'fast')['SPEED']
    return note + ('' if context <= 131072 else ' · text only up to 131K runs at %s tok/s' % fast_speed)


def settings_summary():
    return ' · '.join((
        describe(*choice()),
        'draft %s' % ('on' if active_draft() else 'off'),
        'effort %s' % SETTINGS['effort'],
        'idle stop off' if effective_idle_min() <= 0 else ('idle stop %g min' % effective_idle_min()),
        'hard stop %g h' % MAX_HOURS,
        'uncensored' if active_uncensor() else 'standard model',
    ))


def choose_settings(force=False):
    if not (sys.stdin and sys.stdin.isatty()) or os.environ.get('LLM_YES') == '1':
        return
    if os.path.exists(SETTINGS_FILE) and not force:
        print('%s  %s' % (paint('Settings', 'bold'), settings_summary()))
        try:
            answer = input('%s%s %s ' % (' ' * 10, paint('Enter starts, c changes them', 'dim'), paint(glyph('›', '>'), 'cyan')))
        except EOFError:
            answer = ''
        print()
        if answer.strip().lower() not in ('c', 'change'):
            return
    print('%s  %s\n' % (paint('Settings', 'bold'), paint('Enter keeps the value in brackets', 'dim')))
    old, new = SETTINGS, dict(SETTINGS)
    new['model_gen'] = pick('Model Gen', '1214 (default) or 1017', old['model_gen'], lambda t: t if t in ('1214', '1017') else None)
    new['engram_mode'] = pick('Engram', 'full (110G) | compact (84G) | lite', old['engram_mode'],
                              lambda t: t if t in ('full', 'compact', 'lite') else None)
    new['images'] = pick('Images', 'image input, y or n', 'y' if old['images'] else 'n', yes_no)
    new['draft'] = pick('DSpark', 'speculative draft, y or n', 'y' if old['draft'] else 'n', yes_no)
    new['context'] = pick('Context', '32K, 64K, 131K or 262K', short_context(context_value(old['context']) or 262144), context_value)
    print('  %s%s' % (' ' * 12, paint(speed_note(new['images'], new['context']), 'dim')))
    new['effort'] = pick('Effort', 'ds41: 1-100, low, high, max', old['effort'], effort_value)
    new['idle_min'] = pick('Idle stop', 'minutes, 1-720 (0 off)', old['idle_min'], lambda t: number(t, 0, 720))
    if new['idle_min'] == 0:
        new['idle_enabled'] = False
        new['idle_min'] = max(1, int(old.get('idle_min') or 10))
    else:
        new['idle_enabled'] = True
    new['max_hours'] = pick('Hard stop', 'hours, 1-24', old['max_hours'], lambda t: number(t, 1, 24))
    new['uncensor'] = pick('Safety', 'y uncensored, n standard', 'y' if old['uncensor'] else 'n', yes_no)
    save_settings_dict(new)
    print('\n  %s Saved%s\n' % (paint(glyph('✓', '+'), 'green'), paint(' · change them later: %s settings' % cli(), 'dim')))


def watch(port):
    if not TTY[0]:
        return
    print(paint('\n  Ctrl+C closes this view; the endpoint keeps running.\n', 'dim'))
    live, prev, dots = Live(), None, (glyph('●', '*'), glyph('◌', '~'), glyph('○', 'o'))
    try:
        while True:
            try:
                conn, r = control_call(port, '/_llm/status', None, 5)
                st = json.loads(r.read())
                conn.close()
            except (OSError, ValueError, http.client.HTTPException):
                live.line('  %s  the endpoint has stopped' % paint(time_utils.format_beijing(fmt='%H:%M:%S'), 'dim'))
                return
            state = 'ready' if st['state'].startswith('ready') else st['state']
            if prev and state != prev:
                live.line('  %s  %s' % (paint(time_utils.format_beijing(fmt='%H:%M:%S'), 'dim'), watch_event(prev, state, st)))
            prev = state
            spent = 'ran %s · %s' % (mmss(st['ran']), units(st['cu'])) if st.get('ran') is not None else ''
            if state == 'ready':
                idle_lim = float(st.get('idle_stop_min') or 0)
                if idle_lim <= 0:
                    cap_left = max(0, st['max_hours'] * 3600 - (st['ran'] or 0))
                    idle_txt = 'idle stop off · cap %s' % mmss(cap_left)
                else:
                    left = min(idle_lim * 60 - st['idle_s'], st['max_hours'] * 3600 - (st['ran'] or 0))
                    idle_txt = 'idle %s · stops in %s' % (mmss(st['idle_s']), mmss(left))
                doing = ('answering %d request%s' % (st['active'], '' if st['active'] == 1 else 's') if st['active'] else idle_txt)
                live.put([('  ', ()), (dots[0] + ' GPU running', ('green', 'bold')), ('   ' + doing + '   ', ()), (spent, ('dim',))])
            elif state in ('starting', 'stopping'):
                what = 'starting · ' + st['stage'] if state == 'starting' else 'stopping'
                live.put([('  ', ()), (dots[1] + ' GPU ' + what, ('cyan',)), ('   ' + spent, ('dim',))])
            else:
                live.put([('  ', ()), (dots[2] + ' GPU off', ('bold',)), ('   starts on the next request, about 4 minutes', ('dim',))])
            time.sleep(1)
    except KeyboardInterrupt:
        live.clear()
        print('\n  Closed the live view; the endpoint keeps running.\n  %s %s watch   %s %s down'
              % (paint('Live view', 'dim'), paint(cli(), 'cyan'), paint('Stop', 'dim'), paint(cli(), 'cyan')))


def watch_event(prev, state, st):
    stop = st.get('last_stop') or {}
    if state in ('stopping', 'off') and prev in ('ready', 'starting'):
        if st.get('last_error') and prev == 'starting':
            return paint('start failed: ' + st['last_error'], 'red')
        cost = ': ran %s, %s' % (mmss(stop['ran']), units(stop['cu'])) if stop.get('ran') is not None else ''
        why = 'after %s without requests' % minutes(st['idle_stop_min']) if stop.get('reason', '').startswith('idle') else stop.get('reason', '')
        return 'GPU stopped %s%s' % (why, cost)
    if state == 'starting':
        return 'GPU starting for a new request'
    if state == 'ready':
        return paint('GPU ready', 'green')
    return 'GPU ' + state


def install_colab_noninteractive():
    """Install google-colab-cli silently without TTY confirmation prompts (for GUI onboarding)."""
    home_bin = os.path.join(os.path.expanduser('~'), '.local', 'bin')
    uv = g4_allocator._find_uv_exe()
    pipx = shutil.which('pipx')
    tool = 'uv' if uv or not pipx else 'pipx'
    if tool == 'uv' and not uv:
        rc, out = run(['powershell', '-ExecutionPolicy', 'ByPass', '-c', 'irm https://astral.sh/uv/install.ps1 | iex'] if IS_WIN
                      else ['sh', '-c', 'curl -LsSf https://astral.sh/uv/install.sh | sh'], 900)
        if rc != 0:
            log('install uv failed: ' + out[-500:], echo=False)
            return False
        uv = g4_allocator._find_uv_exe() or os.path.join(home_bin, 'uv.exe' if IS_WIN else 'uv')
    rc, out = run([uv, 'tool', 'install', COLAB_CLI] if tool == 'uv' else [pipx, 'install', COLAB_CLI], 900)
    if rc != 0:
        log('install %s failed: %s' % (COLAB_CLI, out[-500:]), echo=False)
        return False
    return True


def ensure_local_state():
    """Create local keys, admin auth, SSH key, and opencode config without requiring Colab CLI login."""
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    if not os.path.exists(KEY_FILE):
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0), 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(('sk-ds41-' + secrets.token_hex(24) + '\n').encode())
    get_auth().ensure_initialized()
    if not os.path.exists(SSH_KEY):
        keygen = find_tool('ssh-keygen')
        if shutil.which(keygen) or os.path.exists(keygen):
            rc, out = run([keygen, '-q', '-t', 'ed25519', '-N', '', '-C', 'llm-ds41', '-f', SSH_KEY], 30)
            if rc:
                log('ssh-keygen warning: ' + out[-200:], echo=False)
    harden_ssh_key_permissions(SSH_KEY)
    try:
        write_opencode()
    except Exception:
        pass
    return True


def install_colab():
    home_bin = os.path.join(os.path.expanduser('~'), '.local', 'bin')
    uv = shutil.which('uv') or next((p for p in (os.path.join(home_bin, 'uv.exe' if IS_WIN else 'uv'),) if os.path.exists(p)), None)
    pipx = shutil.which('pipx')
    tool = 'uv' if uv or not pipx else 'pipx'
    print("Google's Colab CLI is not installed yet. llm.py uses it to start and stop the GPU.", flush=True)
    if not confirm('Install %s with %s%s?' % (COLAB_CLI, tool, ' (installs uv first)' if tool == 'uv' and not uv else '')):
        return False
    print('Installing...', end=' ', flush=True)
    if tool == 'uv' and not uv:
        rc, out = run(['powershell', '-ExecutionPolicy', 'ByPass', '-c', 'irm https://astral.sh/uv/install.ps1 | iex'] if IS_WIN
                      else ['sh', '-c', 'curl -LsSf https://astral.sh/uv/install.sh | sh'], 900)
        if rc != 0:
            print('failed:\n' + out[-2000:], flush=True)
            return False
        uv = shutil.which('uv') or os.path.join(home_bin, 'uv.exe' if IS_WIN else 'uv')
    rc, out = run([uv, 'tool', 'install', COLAB_CLI] if tool == 'uv' else [pipx, 'install', COLAB_CLI], 900)
    print('done.' if rc == 0 else 'failed:\n' + out[-2000:], flush=True)
    return rc == 0


def colab_present():
    return bool(os.environ.get('LLM_COLAB')) or os.path.exists(COLAB[0]) or bool(shutil.which(COLAB[0]))


def colab_login():
    hide = (b'Current balance', b'Usage rate', b'Active assignments')
    p = subprocess.Popen(COLAB + ['usage'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=dict(CHILD_ENV, PYTHONUNBUFFERED='1'))
    buf = b''
    while True:
        chunk = os.read(p.stdout.fileno(), 4096)
        if not chunk:
            break
        *lines, buf = (buf + chunk).split(b'\n')
        keep = [l + b'\n' for l in lines if not l.lstrip().startswith(hide)]
        if buf and not any(h.startswith(buf.lstrip()) for h in hide):
            keep, buf = keep + [buf], b''
        sys.stdout.flush()
        sys.stdout.buffer.write(b''.join(keep))
        sys.stdout.buffer.flush()
    p.wait()


def setup():
    global COLAB
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    missing = [t for t in ('ssh', 'ssh-keygen') if not (shutil.which(t) or os.path.exists(find_tool(t)))]
    if missing:
        sys.exit('Missing %s. Install an OpenSSH client.' % ' and '.join(missing))
    if not colab_present():
        if not install_colab():
            sys.exit('The Colab CLI is needed. Install it with "uv tool install %s", then run again.' % COLAB_CLI)
        COLAB = colab_cmd()
        if not colab_present():
            sys.exit('Installed, but "colab" is not on PATH yet.')
    bal, _ = usage()
    if bal is None:
        if not (sys.stdin and sys.stdin.isatty()):
            sys.exit('The Colab CLI is installed but not logged in yet. Run: %s setup' % cli())
        print('\n%s: open the link below, sign in with the Google account of your Colab plan and paste the code here.'
              % paint('Google login (only once)', 'bold'), flush=True)
        colab_login()
        bal, _ = usage()
        if bal is None:
            sys.exit('The login did not work. Try again: %s setup' % cli())
        print('%s Colab balance: %.1f compute units.\n' % (paint('Logged in.', 'bold', 'green'), bal), flush=True)
    if not os.path.exists(KEY_FILE):
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0), 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(('sk-ds41-' + secrets.token_hex(24) + '\n').encode())
    get_auth().ensure_initialized()
    if not os.path.exists(SSH_KEY):
        rc, out = run([find_tool('ssh-keygen'), '-q', '-t', 'ed25519', '-N', '', '-C', 'llm-ds41', '-f', SSH_KEY], 30)
        if rc:
            sys.exit('ssh-keygen failed: ' + out)
    harden_ssh_key_permissions(SSH_KEY)
    write_opencode()
    return bal


def write_opencode(port=PORT):
    info = profile()
    gen = info.get('MODEL_GEN', '1214')
    eff = str(SETTINGS['effort'])
    image = {'attachment': True, 'modalities': {'input': ['text', 'image'], 'output': ['text']}} if info['MMPROJ'] == '1' else {}
    exported = (('ds41', eff, 65536), ('ds41-max', 'max', 131072))
    models = {
        m: dict({
            'name': 'DeepSeek-V4.1-Flash-%s, reasoning effort %s' % (gen, e),
            'tool_call': True,
            'reasoning': True,
            'interleaved': {'field': 'reasoning_content'},
            'options': {'reasoningEffort': int(e) if str(e).isdigit() else e},
            'limit': {'context': int(info['CTX']) // 2, 'output': out_lim},
        }, **image)
        for m, e, out_lim in exported
    }
    cfg = {
        '$schema': 'https://opencode.ai/config.json',
        'provider': {
            'ds41': {
                'npm': '@ai-sdk/openai-compatible',
                'name': 'DeepSeek-V4.1-Flash-%s on Colab' % gen,
                'options': {
                    'baseURL': 'http://%s:%d/v1' % (HOST, port),
                    'apiKey': '{file:%s}' % KEY_FILE.replace('\\', '/'),
                    'headerTimeout': 1800000,
                    'chunkTimeout': 900000,
                },
                'models': models,
            }
        },
        'model': 'ds41/ds41',
        'small_model': 'ds41/ds41',
    }
    with open(os.path.join(STATE, 'opencode.json'), 'w', encoding='utf-8') as f:
        json.dump(cfg, f, indent=2)


def endpoint_info(port, bal=None):
    info, me_cmd = profile(), cli()
    li = layout_info(info.get('MODEL_GEN', '1214'), *choice())
    rows = (
        ('Base URL', 'http://%s:%d/v1' % (HOST, port)),
        ('Console', 'http://%s:%d/' % (HOST, port)),
        ('API key', api_key()),
        ('Admin key', get_auth().get_admin_key_value()),
        ('Models', 'ds41 (effort %s) · ds41-max · deepseek-v4.1-flash-%s' % (SETTINGS['effort'], info['MODEL_GEN'])),
        ('Context', '%s tokens · vision %s · engram %s · about %s tok/s' % (
            '{:,}'.format(int(info['CTX']) // 2),
            'on' if info['MMPROJ'] == '1' else 'off',
            info['ENGRAM_MODE'],
            li['SPEED'],
        )),
    )
    print()
    for name, value in rows:
        print('  %-10s %s' % (name, paint(value, 'bold')))
    print()
    for name, value in (
        ('Try it', me_cmd + ' ask "Hello!"'),
        ('Desktop', me_cmd + ' desktop'),
        ('Stop', me_cmd + ' down'),
    ):
        print('  %-10s %s' % (name, paint(value, 'cyan')))
    print('\n' + paint('  About %.0f compute units per hour%s · stops after %s without requests'
                       % (G4_CU_PER_HOUR, ' · balance %.1f' % bal if bal is not None else '', minutes(IDLE_MIN)), 'dim'))


def stopped_note(kind, rest):
    if kind != 'STOPPED':
        sys.exit('The GPU may still be running. Run this again: %s down' % cli())
    cu, ran = (rest.split() + ['None', 'None'])[:2]
    done = paint(glyph('✓', '+') + ' Stopped', 'bold', 'green')
    print(done + (' · the GPU ran %s · %s' % (mmss(float(ran)), units(float(cu))) if cu != 'None'
                  else ' · nothing is running or billed now'))


def cmd_setup():
    bal = setup()
    print('Setup done. Colab balance: %.1f compute units, about %.0f GPU hours.' % (bal, bal / G4_CU_PER_HOUR))
    print('Admin key saved at: %s' % get_auth().admin_key_file)
    print('Next: %s up   (or: %s desktop)' % (cli(), cli()))


def cmd_up():
    print(paint('DeepSeek V4.1 Flash (%s) on Colab' % active_model_gen(), 'bold') + '\n')
    bal = setup()
    held = serve_running()
    if held and held.get('choice') != list(choice()):
        sys.exit('The endpoint runs with %s. To change that, stop it first: %s down'
                 % (describe(*held['choice']) if held.get('choice') else 'other settings', cli()))
    if bal < MIN_BALANCE and not (held and load_session()):
        sys.exit('Colab balance %.2f compute units is below LLM_MIN_BALANCE %.0f' % (bal, MIN_BALANCE))
    if not held:
        choose_settings()
        with open(os.path.join(STATE, 'serve.out'), 'wb') as out:
            p = spawn_detached([sys.executable, os.path.realpath(__file__), 'serve', '--detached'], out)
        t0 = time.time()
        while not held:
            if p.poll() is not None or time.time() - t0 > 30:
                sys.exit('The local endpoint did not start: %s' % (_read(os.path.join(STATE, 'serve.out')) or b'').decode('utf-8', 'replace'))
            time.sleep(0.3)
            held = serve_running()
    conn, r = control_call(held['port'], '/_llm/up', {}, 120)
    kind, rest = follow(r, paint('Starting a Colab G4 GPU', 'bold') + paint(' · about 4 minutes', 'dim'))
    conn.close()
    if kind != 'READY':
        print(paint('Start failed: ' + (rest or 'the local endpoint closed the connection'), 'red'))
        sys.exit('Details: %s logs' % cli())
    secs = int(rest or 0)
    print(paint('%s The GPU is already running' % glyph('●', '*') if secs < 2 else '\n%s Ready after %s' % (glyph('✓', '+'), mmss(secs)),
                'bold', 'green'))
    endpoint_info(held['port'], bal)
    watch(held['port'])


def cmd_down(everything=False):
    held = serve_running()
    if held:
        leave = everything or bool(held.get('detached'))
        try:
            conn, r = control_call(held['port'], '/_llm/down', {'exit': leave}, 120)
            kind, rest = follow(r)
            conn.close()
            t0 = time.time()
            while leave and alive(held) and time.time() - t0 < 30:
                time.sleep(0.3)
            if leave and alive(held):
                kill_tree(int(held['pid']), hard=True)
            return stopped_note(kind, rest)
        except (OSError, http.client.HTTPException) as e:
            log('endpoint pid %s did not answer (%s); killing it and stopping directly' % (held['pid'], e.__class__.__name__))
            kill_tree(int(held['pid']), hard=True)
            time.sleep(1)
    held = take_lock({'port': 0})
    if held:
        sys.exit('Another llm.py command holds the lock (pid %s).' % held.get('pid'))
    try:
        still = stop_cloud(load_session(), 'down')
    finally:
        release_lock()
    cu, ran = _cache.pop('stopped', (None, None))
    stopped_note('STILL' if still else 'STOPPED', '%s %s' % (cu, ran))


def cmd_status():
    held, rows = serve_running(), []
    if held:
        try:
            conn, r = control_call(held['port'], '/_llm/status', None, 10)
            st = json.loads(r.read())
            conn.close()
            gpu = {'off': 'off, starts on the next request', 'starting': 'starting: ' + st['stage']}.get(st['state'], st['state'])
            if st['state'].startswith('ready'):
                idle_lim = float(st.get('idle_stop_min') or 0)
                idle_label = 'off' if idle_lim <= 0 else minutes(idle_lim)
                gpu = '%s, idle %s of %s, %d request%s served, ran %s, %s' % (
                    st['state'], mmss(st['idle_s']), idle_label, st['served'], '' if st['served'] == 1 else 's',
                    mmss(st['ran'] or 0), units(st['cu'] or 0))
            rows += [('Endpoint', 'http://%s:%d/v1 · %s' % (HOST, held['port'], describe(*held['choice']) if held.get('choice') else '')),
                     ('GPU', gpu)]
            if st.get('last_error'):
                rows.append(('Last error', st['last_error']))
        except (OSError, ValueError, KeyError, http.client.HTTPException) as e:
            rows.append(('Endpoint', 'pid %s not answering (%s)' % (held['pid'], e.__class__.__name__)))
    else:
        rows.append(('Endpoint', 'not running (start it: %s up)' % cli()))
    bal, _ = usage()
    orphans = list_orphans()
    rows.append(('Colab', 'session %s %s, balance %s compute units' % (
        NAME, 'running' if session_alive() else 'not running', '%.1f' % bal if bal is not None else 'unknown')))
    if orphans:
        rows.append(('Orphans', ', '.join(o['name'] for o in orphans) + ' (check colab sessions!)'))
    if held and os.path.exists(KEY_FILE):
        rows.append(('API key', api_key()))
    for name, value in rows:
        print('  %-10s %s' % (name, value))


def cmd_logs():
    raw = _read(LOG)
    print(redact(raw.decode('utf-8', 'replace')[-3000:]) if raw is not None else '(no local log)')
    if session_alive():
        rc, out = vmx('cat /content/res/timeline.txt 2>/dev/null; tail -n 25 /content/res/server.log 2>/dev/null || true', 40, allow_auth_retry=True)
        print(redact(out))


def cmd_settings():
    if serve_running():
        sys.exit('The endpoint is running with: %s\nStop it first to change them: %s down' % (settings_summary(), cli()))
    if not (sys.stdin and sys.stdin.isatty()):
        sys.exit('Settings: %s\nChange them in a terminal, or edit %s' % (settings_summary(), SETTINGS_FILE))
    choose_settings(force=True)


def cmd_watch():
    held = serve_running()
    if not held:
        sys.exit('The endpoint is not running. Start it first: %s up' % cli())
    if not TTY[0]:
        sys.exit('watch needs a terminal; use "%s status" for a snapshot' % cli())
    watch(held['port'])


def cmd_key(args):
    auth_mgr = get_auth()
    sub = args[0] if args else 'list'
    if sub == 'list':
        for k in auth_mgr.list_client_keys():
            print('%s  %-22s  %s  cold_start=%s  rpm=%d  enabled=%s  reqs=%d' % (
                k['id'], k['label'], k['masked'], k['allow_cold_start'], k['rpm_limit'], k['enabled'], k.get('total_requests', 0)))
    elif sub == 'add':
        label = args[1] if len(args) > 1 and not args[1].startswith('--') else 'Client Key'
        allow_cs = '--no-cold-start' not in args
        rpm = 60
        if '--rpm' in args:
            i = args.index('--rpm')
            rpm = int(args[i + 1])
        rec = auth_mgr.add_client_key(label, allow_cold_start=allow_cs, rpm_limit=rpm)
        print('Created key %s (%s): %s' % (rec['id'], rec['label'], rec['raw_key']))
        print('Store this key securely; only its SHA-256 hash is kept.')
    elif sub == 'revoke' and len(args) > 1:
        ok = auth_mgr.update_client_key(args[1], enabled=False)
        print('Revoked.' if ok else 'Key not found.')
    elif sub == 'admin-rotate':
        val = auth_mgr.rotate_admin_key()
        print('New Admin key: ' + val)
    else:
        sys.exit('usage: llm.py key list | add LABEL [--no-cold-start] [--rpm N] | revoke ID | admin-rotate')


def cmd_tunnel(args):
    tm = get_tunnel()
    sub = args[0] if args else 'status'
    if sub == 'status':
        print(json.dumps(tm.status(), indent=2))
    elif sub == 'config':
        mode = domain = token = None
        if '--mode' in args:
            mode = args[args.index('--mode') + 1]
        if '--domain' in args:
            domain = args[args.index('--domain') + 1]
        if '--token-stdin' in args:
            token = sys.stdin.read().strip()
        print(json.dumps(tm.save_config(mode=mode, domain=domain, token=token), indent=2))
    elif sub == 'on':
        mode = args[args.index('--mode') + 1] if '--mode' in args else tm.load_config()['mode']
        if mode == 'vm':
            if not session_alive():
                sys.exit('Start the G4 VM first before enabling VM-direct tunnel.')
            print(json.dumps(tm.start_vm(vmx), indent=2))
        else:
            print(json.dumps(tm.start_gateway(local_port=PORT), indent=2))
    elif sub == 'off':
        print(json.dumps(tm.stop_all(vmx_exec_fn=vmx if session_alive() else None), indent=2))
    else:
        sys.exit('usage: llm.py tunnel on [--mode gateway|vm] | off | status | config --domain D [--mode M] [--token-stdin]')


def cmd_auth(args):
    if len(args) >= 2 and args[0] == 'export':
        n = headless_keyring.export_colab_auth(args[1], passphrase=os.environ.get('LLM_KEYRING_PASSPHRASE') or None)
        print('Exported %d OAuth2 entries to %s' % (n, args[1]))
    elif len(args) >= 2 and args[0] == 'import':
        n = headless_keyring.import_colab_auth(args[1], passphrase=os.environ.get('LLM_KEYRING_PASSPHRASE') or None)
        print('Imported %d OAuth2 entries from %s' % (n, args[1]))
    else:
        sys.exit('usage: llm.py auth export FILE | import FILE  (optional LLM_KEYRING_PASSPHRASE)')


def cmd_desktop():
    desktop_venv_py = os.path.join(ROOT, 'desktop', '.venv', 'Scripts', 'python.exe')
    win_app = os.path.join(ROOT, 'desktop', 'win_app.py')
    if not os.path.exists(win_app):
        sys.exit('desktop/win_app.py not found')
    py = desktop_venv_py if os.path.exists(desktop_venv_py) else sys.executable
    sys.exit(subprocess.call([py, win_app]))


def cmd_ask(words):
    held = serve_running()
    if not held:
        sys.exit('The endpoint is not running. Start it first: %s up' % cli())
    model = 'ds41-max' if '--max' in words else 'ds41'
    body = {'model': model, 'stream': True, 'messages': [{'role': 'user', 'content': ' '.join(w for w in words if w != '--max') or 'Hello!'}]}
    conn, r = http_call(held['port'], 'POST', '/v1/chat/completions', json.dumps(body).encode(),
                        {'Authorization': 'Bearer ' + api_key(), 'Content-Type': 'application/json'}, UPSTREAM_TIMEOUT, HOST)
    if r.status != 200:
        sys.exit('HTTP %d: %s' % (r.status, r.read()[:500].decode('utf-8', 'replace')))
    live, part, timings = Live(), None, None
    for raw in r:
        line = raw.decode('utf-8', 'replace').strip()
        wait = re.match(r': starting gpu vm \((\d+) s\)', line)
        if wait:
            live.show(mmss(wait.group(1)), 'starting the GPU, about 4 minutes')
        if not line.startswith('data: {'):
            continue
        event = json.loads(line[6:])
        if event.get('error'):
            live.clear()
            sys.exit('\nerror: %s' % event['error'].get('message', event['error']))
        timings = event.get('timings') or timings
        for ch in event.get('choices', []):
            delta = ch.get('delta') or {}
            for kind, text in (('think', delta.get('reasoning_content')), ('say', delta.get('content'))):
                if not text or (kind == 'think' and not TTY[0]):
                    continue
                live.clear()
                if part not in (None, kind):
                    sys.stdout.write('\n\n')
                part = kind
                sys.stdout.write(paint(text, 'dim') if kind == 'think' else text)
                sys.stdout.flush()
    conn.close()
    print()
    if timings and timings.get('predicted_n'):
        print(paint('%s: %d tokens at %.1f tokens/s' % (model, timings['predicted_n'], timings.get('predicted_per_second', 0)), 'dim'))


def find_opencode():
    for p in (shutil.which('opencode'), os.path.join(os.path.expanduser('~'), '.opencode', 'bin', 'opencode.exe' if IS_WIN else 'opencode')):
        if p and os.path.exists(p):
            return p
    return None


def cmd_opencode(args):
    exe = find_opencode()
    if not exe:
        sys.exit('opencode is not installed. Get it from https://opencode.ai, then run this again.')
    held = serve_running()
    if not held:
        sys.exit('The endpoint is not running. Start it first: %s up' % cli())
    if held.get('choice'):
        os.environ.pop('LLM_PROFILE', None)
        os.environ['LLM_IMAGES'], os.environ['LLM_CONTEXT'] = '1' if held['choice'][0] else '0', str(held['choice'][1])
    write_opencode(held['port'])
    sys.exit(subprocess.call([exe] + args, env=dict(os.environ, OPENCODE_CONFIG=os.path.join(STATE, 'opencode.json'))))


def _apply_cli_overrides(cmd, args):
    if cmd in ('ask', 'opencode'):
        return
    if '--fast' in args:
        os.environ['LLM_PROFILE'] = CHILD_ENV['LLM_PROFILE'] = 'fast'
    if '--no-vision' in args:
        os.environ['LLM_IMAGES'] = CHILD_ENV['LLM_IMAGES'] = '0'
    if '--no-draft' in args:
        os.environ['DRAFT'] = CHILD_ENV['DRAFT'] = '0'
        os.environ['LLM_DRAFT'] = CHILD_ENV['LLM_DRAFT'] = '0'
    if '--censored' in args:
        os.environ['UNCENSOR'] = CHILD_ENV['UNCENSOR'] = '0'
    if '--no-wait' in args:
        os.environ['LLM_NO_WAIT'] = CHILD_ENV['LLM_NO_WAIT'] = '1'
    if '--model' in args:
        i = args.index('--model')
        if i + 1 < len(args) and args[i + 1] in vm_models.VALID_GENS:
            os.environ['LLM_MODEL_GEN'] = CHILD_ENV['LLM_MODEL_GEN'] = args[i + 1]
    if '--engram' in args:
        i = args.index('--engram')
        if i + 1 < len(args) and args[i + 1] in vm_models.VALID_ENGRAM_MODES:
            os.environ['LLM_ENGRAM_MODE'] = CHILD_ENV['LLM_ENGRAM_MODE'] = args[i + 1]


def main():
    args = sys.argv[1:]
    cmd = args[0] if args else 'help'
    if sys.stdout is not None and hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(errors='replace')
    _apply_cli_overrides(cmd, args)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    init_console()
    commands = {
        'up': cmd_up,
        'down': lambda: cmd_down('--all' in args),
        'status': cmd_status,
        'logs': cmd_logs,
        'setup': cmd_setup,
        'settings': cmd_settings,
        'watch': cmd_watch,
        'desktop': cmd_desktop,
        'key': lambda: cmd_key(args[1:]),
        'tunnel': lambda: cmd_tunnel(args[1:]),
        'auth': lambda: cmd_auth(args[1:]),
        'ask': lambda: cmd_ask(args[1:]),
        'opencode': lambda: cmd_opencode(args[1:]),
    }
    try:
        if cmd == 'serve':
            serve('--detached' in args)
        elif cmd == '_watchdog' and len(args) == 4:
            ECHO[0] = False
            watchdog(args[1], float(args[2]), float(args[3]))
        elif cmd in commands:
            commands[cmd]()
        else:
            sys.exit(USAGE)
    except KeyboardInterrupt:
        print()
        if cmd == 'up' and serve_running():
            print('Interrupted. The GPU may keep starting in the background. Stop it with: %s down' % cli())
        sys.exit(130)


if __name__ == '__main__':
    main()
