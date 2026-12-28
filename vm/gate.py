"""Auth-enforcing, concurrency-bounded & telemetry-enabled async HTTP/TCP gate started after READY.

Validates Bearer / X-API-Key against /content/secrets/key (master key) and optional
/content/secrets/client_keys.json (synced SHA256 hashes of enabled client keys),
rewrites upstream Authorization to the master key for llama-server, propagates client
disconnects immediately to llama-server so cancelled slots release GPU memory/compute,
enforces a bounded FIFO concurrency guard (protecting direct VM tunnel traffic), and
exposes master-key-only read-only /_gate/metrics over the SSH tunnel.

Usage: python3 gate.py LISTEN_PORT TARGET_PORT
"""
import asyncio
import hashlib
import hmac
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

LISTEN = 18080
TARGET = 18081
SECRETS_DIR = os.environ.get('GATE_SECRETS_DIR', '/content/secrets')
MASTER_KEY_FILE = os.path.join(SECRETS_DIR, 'key')
CLIENT_KEYS_FILE = os.path.join(SECRETS_DIR, 'client_keys.json')
ACTIVITY_FILE = os.environ.get('GATE_ACTIVITY_FILE', '/content/res/activity.json')
RES_DIR = os.environ.get('GATE_RES_DIR', os.path.dirname(ACTIVITY_FILE) or '/content/res')
MAX_CONCURRENCY = max(1, int(os.environ.get('GATE_MAX_CONCURRENCY', '2')))
MAX_QUEUE = max(0, int(os.environ.get('GATE_MAX_QUEUE', '20')))
QUEUE_TIMEOUT_S = max(5.0, float(os.environ.get('GATE_QUEUE_TIMEOUT_S', '1200')))
PROBE_PATHS = ('/health', '/v1/health', '/healthz', '/metrics', '/slots', '/robots.txt', '/_gate/metrics', '/_gate/crash-report', '/_gate/crash-report/ack')
INFERENCE_PATHS = ('/v1/chat/completions', '/v1/completions', '/v1/embeddings', '/v1/responses')
MASTER_ONLY_PATHS = ('/metrics', '/slots')


class GateState:
    def __init__(self):
        self.inflight = 0
        self.queued = 0
        self.total_requests = 0
        self.auth_failures = 0
        self.rejected_full = 0
        self.cancelled = 0
        self.queue_timeouts = 0
        self.last_active_ts = time.time()
        self._keys_mtime = None
        self._master_key = ''
        self._client_hashes = set()
        self._sem = None
        self._sem_loop = None
        self._metrics_cache = None
        self._metrics_ts = 0.0
        self._slots_cache = None
        self._slots_mono = None
        self._gpu_cpu_mono = None
        self._gpu_mono = None
        self._gpu_cache = None
        self._cpu_cache = None
        self._top_procs_mono = None
        self._top_procs_cache = None
        self._hb_touch_mono = None
        self._instance_id = secrets.token_hex(6)
        self._prev_cpu = None
        self._crash_meta_stat = None
        self._crash_meta_cache = None

    def get_semaphore(self):
        loop = asyncio.get_running_loop()
        if self._sem is None or self._sem_loop is not loop:
            self._sem = asyncio.Semaphore(MAX_CONCURRENCY)
            self._sem_loop = loop
        return self._sem

    def _refresh_keys(self):
        try:
            with open(MASTER_KEY_FILE, 'r', encoding='utf-8') as f:
                self._master_key = f.read().strip()
        except OSError:
            self._master_key = ''
        try:
            mt = os.path.getmtime(CLIENT_KEYS_FILE)
        except OSError:
            self._client_hashes = set()
            self._keys_mtime = None
            return
        if mt != self._keys_mtime:
            self._keys_mtime = mt
            try:
                with open(CLIENT_KEYS_FILE, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                hashes = set()
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict) and item.get('enabled', True) and item.get('sha256'):
                            hashes.add(str(item['sha256']).lower())
                        elif isinstance(item, str):
                            hashes.add(item.lower())
                elif isinstance(data, dict):
                    for h in data.get('sha256_hashes', []):
                        hashes.add(str(h).lower())
                self._client_hashes = hashes
            except (OSError, ValueError):
                self._client_hashes = set()

    def master_key(self):
        self._refresh_keys()
        return self._master_key

    def is_master(self, token):
        self._refresh_keys()
        return bool(token and self._master_key and hmac.compare_digest(token.encode('utf-8'), self._master_key.encode('utf-8')))

    def is_authorized(self, token):
        self._refresh_keys()
        if not token:
            return False
        if self._master_key and hmac.compare_digest(token.encode('utf-8'), self._master_key.encode('utf-8')):
            return True
        if self._client_hashes:
            digest = hashlib.sha256(token.encode('utf-8')).hexdigest()
            for candidate in self._client_hashes:
                if hmac.compare_digest(digest, candidate):
                    return True
        return False

    def write_activity(self):
        d = os.path.dirname(ACTIVITY_FILE)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = '%s.%d.tmp' % (ACTIVITY_FILE, os.getpid())
        payload = {
            'inflight': self.inflight,
            'queued': self.queued,
            'total_requests': self.total_requests,
            'auth_failures': self.auth_failures,
            'rejected_full': self.rejected_full,
            'cancelled': self.cancelled,
            'last_active_ts': self.last_active_ts,
            'updated_at': time.time(),
        }
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(payload, f)
            os.replace(tmp, ACTIVITY_FILE)
        except OSError:
            pass

    def enter_request(self):
        self.inflight += 1
        self.total_requests += 1
        self.last_active_ts = time.time()
        self.write_activity()

    def leave_request(self):
        self.inflight = max(0, self.inflight - 1)
        self.last_active_ts = time.time()
        self.write_activity()

    def note_auth_fail(self):
        self.auth_failures += 1
        self.write_activity()

    def _collect_cpu_mem(self):
        cpu_pct = None
        mem_used_gib = None
        mem_total_gib = None
        mem_avail_gib = None
        shmem_gib = None
        mlocked_gib = None
        try:
            with open('/proc/stat', 'r', encoding='utf-8') as f:
                first = f.readline().strip().split()
            if first and first[0] == 'cpu' and len(first) >= 5:
                nums = [int(x) for x in first[1:9]]
                idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
                total = sum(nums)
                if self._prev_cpu is not None:
                    dt_t = total - self._prev_cpu[0]
                    dt_i = idle - self._prev_cpu[1]
                    if dt_t > 0:
                        cpu_pct = round(max(0.0, min(100.0, (dt_t - dt_i) * 100.0 / dt_t)), 1)
                self._prev_cpu = (total, idle)
        except OSError:
            pass
        try:
            info = {}
            with open('/proc/meminfo', 'r', encoding='utf-8') as f:
                for ln in f:
                    if ':' in ln:
                        k, _, v = ln.partition(':')
                        parts = v.strip().split()
                        if parts and parts[0].isdigit():
                            info[k.strip()] = int(parts[0])
            tot_kb = info.get('MemTotal')
            avail_kb = info.get('MemAvailable')
            if tot_kb:
                mem_total_gib = round(tot_kb / (1024.0 * 1024.0), 1)
                if avail_kb is not None:
                    mem_avail_gib = round(avail_kb / (1024.0 * 1024.0), 2)
                    mem_used_gib = round(max(0.0, tot_kb - avail_kb) / (1024.0 * 1024.0), 1)
            if info.get('Shmem') is not None:
                shmem_gib = round(info['Shmem'] / (1024.0 * 1024.0), 1)
            if info.get('Mlocked') is not None:
                mlocked_gib = round(info['Mlocked'] / (1024.0 * 1024.0), 1)
        except OSError:
            pass
        if cpu_pct is None and mem_total_gib is None:
            return None
        out = {'util_pct': cpu_pct, 'mem_used_gib': mem_used_gib, 'mem_total_gib': mem_total_gib}
        if mem_avail_gib is not None:
            out['mem_avail_gib'] = mem_avail_gib
        if shmem_gib is not None:
            out['shmem_gib'] = shmem_gib
        if mlocked_gib is not None:
            out['mlocked_gib'] = mlocked_gib
        return out

    @staticmethod
    def _collect_top_rss_procs(proc_root='/proc', limit=8):
        """Pure-/proc zero-fork top memory consumer reader (safe under severe low-RAM pressure)."""
        rows = []
        try:
            entries = os.listdir(proc_root)
        except OSError:
            return []
        for name in entries:
            if not name.isdigit():
                continue
            st_path = os.path.join(proc_root, name, 'status')
            try:
                proc_name = ''
                rss_kb = 0
                anon_kb = 0
                shmem_kb = 0
                with open(st_path, 'r', encoding='utf-8', errors='replace') as f:
                    for ln in f:
                        if ln.startswith('Name:'):
                            proc_name = ln.partition(':')[2].strip()
                        elif ln.startswith('VmRSS:'):
                            p = ln.partition(':')[2].strip().split()
                            if p and p[0].isdigit():
                                rss_kb = int(p[0])
                        elif ln.startswith('RssAnon:'):
                            p = ln.partition(':')[2].strip().split()
                            if p and p[0].isdigit():
                                anon_kb = int(p[0])
                        elif ln.startswith('RssShmem:'):
                            p = ln.partition(':')[2].strip().split()
                            if p and p[0].isdigit():
                                shmem_kb = int(p[0])
                if rss_kb > 0 or anon_kb > 0:
                    rows.append({
                        'pid': int(name),
                        'name': proc_name[:32] or '?',
                        'rss_mib': round(rss_kb / 1024.0, 1),
                        'anon_mib': round(anon_kb / 1024.0, 1),
                        'shmem_mib': round(shmem_kb / 1024.0, 1),
                    })
            except OSError:
                continue
        rows.sort(key=lambda r: (r['anon_mib'], r['rss_mib']), reverse=True)
        return rows[:max(1, int(limit or 8))]

    def _collect_gpu(self):
        try:
            p = subprocess.run(
                ['nvidia-smi', '--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu', '--format=csv,noheader,nounits'],
                capture_output=True, text=True, timeout=2.0,
            )
            if p.returncode == 0 and (p.stdout or '').strip():
                parts = [x.strip() for x in p.stdout.strip().splitlines()[0].split(',')]
                if len(parts) >= 4:
                    return {
                        'util_pct': int(float(parts[0])),
                        'mem_used_mib': int(float(parts[1])),
                        'mem_total_mib': int(float(parts[2])),
                        'temp_c': int(float(parts[3])),
                    }
        except Exception:
            pass
        return None

    @staticmethod
    def _extract_n_decoded(slot_obj):
        if not isinstance(slot_obj, dict):
            return None
        cands = [slot_obj.get('n_decoded')]
        nt = slot_obj.get('next_token')
        if isinstance(nt, list) and nt and isinstance(nt[0], dict):
            cands.append(nt[0].get('n_decoded'))
        elif isinstance(nt, dict):
            cands.append(nt.get('n_decoded'))
        for raw in cands:
            if raw is None or isinstance(raw, bool):
                continue
            try:
                return int(raw)
            except (TypeError, ValueError):
                continue
        return None

    def _collect_slots(self):
        try:
            hdrs = {}
            mk = self.master_key()
            if mk:
                hdrs['Authorization'] = 'Bearer ' + mk
            req = urllib.request.Request('http://127.0.0.1:%d/slots' % TARGET, headers=hdrs)
            with urllib.request.urlopen(req, timeout=1.5) as r:
                if r.status != 200:
                    return None
                raw = json.loads(r.read().decode('utf-8', 'replace'))
            sample_mono = round(time.monotonic(), 4)
            if not isinstance(raw, list):
                return None
            items = []
            busy = 0
            has_counters = False
            for idx, s in enumerate(raw):
                if not isinstance(s, dict):
                    continue
                proc = bool(s.get('is_processing') or int(s.get('state', 0) or 0) != 0)
                if proc:
                    busy += 1
                id_task = None
                raw_tid = s.get('id_task')
                if raw_tid is not None and not isinstance(raw_tid, bool):
                    try:
                        id_task = int(raw_tid)
                    except (TypeError, ValueError):
                        id_task = None
                n_dec = self._extract_n_decoded(s)
                if ('id_task' in s) or ('n_decoded' in s) or ('next_token' in s):
                    has_counters = True
                items.append({
                    'id': int(s.get('id', idx)),
                    'is_processing': proc,
                    'n_ctx': int(s.get('n_ctx', 0) or 0),
                    'id_task': id_task,
                    'n_decoded': n_dec,
                })
            return {
                'total': len(items),
                'busy': busy,
                'idle': max(0, len(items) - busy),
                'items': items,
                'sample_mono': sample_mono,
                'gate_id': self._instance_id,
                'supports_live_decode': has_counters,
            }
        except Exception:
            return None

    def _res_path(self, filename):
        base = os.path.dirname(ACTIVITY_FILE) if ACTIVITY_FILE else RES_DIR
        return os.path.join(base or RES_DIR, filename)

    def touch_host_heartbeat_throttled(self, min_interval_s=30.0):
        """Refresh /content/res/host_heartbeat over the live authenticated SSH tunnel (zero colab exec dependency)."""
        mono = time.monotonic()
        if self._hb_touch_mono is not None and (mono - self._hb_touch_mono) < float(min_interval_s):
            return False
        hb_p = self._res_path('host_heartbeat')
        parent = os.path.dirname(os.path.abspath(hb_p))
        if parent:
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError:
                return False
        tmp = '%s.%d.tmp' % (hb_p, os.getpid())
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                f.write('%d\n' % int(time.time()))
            os.replace(tmp, hb_p)
            self._hb_touch_mono = mono
            return True
        except OSError:
            return False

    def read_crash_meta(self):
        p = self._res_path('crash_report.json')
        try:
            st = os.stat(p)
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            self._crash_meta_stat = None
            self._crash_meta_cache = None
            return None
        if self._crash_meta_stat == sig and self._crash_meta_cache is not None:
            return dict(self._crash_meta_cache)
        try:
            with open(p, 'r', encoding='utf-8') as f:
                obj = json.load(f)
            if not isinstance(obj, dict):
                return None
            meta = {
                'crash_id': int(obj.get('crash_id') or 0),
                'at': str(obj.get('at') or ''),
                'classified_cause': str(obj.get('classified_cause') or 'unknown'),
                'has_report': True,
            }
            self._crash_meta_stat = sig
            self._crash_meta_cache = meta
            return dict(meta)
        except (OSError, ValueError):
            return None

    def read_crash_report(self, mark_acked=False):
        p = self._res_path('crash_report.json')
        try:
            with open(p, 'r', encoding='utf-8') as f:
                raw = f.read(65536)
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                return None
        except (OSError, ValueError):
            return None
        if mark_acked and obj.get('crash_id') is not None:
            self.ack_crash_report(obj.get('crash_id'))
        return obj

    def ack_crash_report(self, crash_id=None):
        """Idempotently and monotonically record host-confirmed crash_report persistence."""
        cid = None
        if crash_id is not None:
            try:
                cid = int(crash_id)
            except (TypeError, ValueError):
                return None
        else:
            rep = self.read_crash_report(mark_acked=False)
            if rep and rep.get('crash_id') is not None:
                try:
                    cid = int(rep['crash_id'])
                except (TypeError, ValueError):
                    cid = None
        if cid is None or cid <= 0:
            return None
        ack_p = self._res_path('crash_report_acked')
        existing = 0
        try:
            with open(ack_p, 'r', encoding='utf-8') as f:
                existing = int(f.read().strip())
        except (OSError, ValueError):
            existing = 0
        new_val = max(existing, cid)
        parent = os.path.dirname(os.path.abspath(ack_p))
        if parent:
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError:
                return None
        tmp = '%s.%d.%s.tmp' % (ack_p, os.getpid(), secrets.token_hex(4))
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                f.write('%d\n' % new_val)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, ack_p)
            return new_val
        except OSError:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            return None

    def collect_metrics_sync(self):
        now = time.time()
        mono = time.monotonic()
        # Use monotonic clock for cache TTLs so wall-clock NTP rollbacks can never freeze sampling
        if self._slots_mono is None or (mono - self._slots_mono) >= 1.5:
            self._slots_cache = self._collect_slots()
            self._slots_mono = mono
        if self._gpu_cpu_mono is None or (mono - self._gpu_cpu_mono) >= 5.0:
            self._cpu_cache = self._collect_cpu_mem()
            self._gpu_cpu_mono = mono
        avail_g = None
        if isinstance(self._cpu_cache, dict) and self._cpu_cache.get('mem_avail_gib') is not None:
            try:
                avail_g = float(self._cpu_cache['mem_avail_gib'])
            except (TypeError, ValueError):
                avail_g = None
        # Under tight RAM (<2.0 GiB), throttle nvidia-smi subprocess forks from 5s -> 30s
        gpu_ttl = 30.0 if (avail_g is not None and avail_g < 2.0) else 5.0
        if self._gpu_mono is None or (mono - self._gpu_mono) >= gpu_ttl:
            self._gpu_cache = self._collect_gpu()
            self._gpu_mono = mono
        cpu_out = dict(self._cpu_cache) if isinstance(self._cpu_cache, dict) else self._cpu_cache
        if isinstance(cpu_out, dict) and avail_g is not None and avail_g < 1.5:
            if self._top_procs_mono is None or (mono - self._top_procs_mono) >= 30.0:
                self._top_procs_cache = self._collect_top_rss_procs()
                self._top_procs_mono = mono
            if self._top_procs_cache:
                cpu_out['top_procs'] = list(self._top_procs_cache)
        payload = {
            'gate': {
                'inflight': self.inflight,
                'queued': self.queued,
                'max_concurrency': MAX_CONCURRENCY,
                'max_queue': MAX_QUEUE,
                'total_requests': self.total_requests,
                'rejected_full': self.rejected_full,
                'cancelled': self.cancelled,
                'queue_timeouts': self.queue_timeouts,
                'last_active_ts': round(self.last_active_ts, 2),
            },
            'slots': self._slots_cache,
            'gpu': self._gpu_cache,
            'cpu': cpu_out,
            'crash_meta': self.read_crash_meta(),
            'ts': round(now, 2),
        }
        self._metrics_cache = payload
        self._metrics_ts = now
        return payload


STATE = GateState()


def nodelay(w):
    s = w.get_extra_info('socket')
    if s is not None:
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


def parse_http_head(raw_head):
    text = raw_head.decode('latin-1', 'replace')
    lines = text.split('\r\n')
    if not lines or not lines[0].strip():
        return None, None, []
    parts = lines[0].split(' ', 2)
    method = parts[0] if parts else ''
    path = (parts[1] if len(parts) > 1 else '/').split('?', 1)[0]
    headers = []
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            headers.append((k.strip(), v.strip()))
    return method, path, headers


def extract_token(headers):
    for k, v in headers:
        kl = k.lower()
        if kl == 'authorization' and v.lower().startswith('bearer '):
            return v[7:].strip()
        if kl == 'x-api-key':
            return v.strip()
    return ''


def rebuild_head(request_line, headers, master_key, strip_auth=False):
    out = [request_line]
    has_auth = False
    for k, v in headers:
        kl = k.lower()
        if kl == 'authorization' or kl == 'x-api-key':
            if not has_auth and not strip_auth and master_key:
                out.append('Authorization: Bearer ' + master_key)
                has_auth = True
            continue
        if kl == 'connection':
            out.append('Connection: close')
            continue
        out.append('%s: %s' % (k, v))
    if not has_auth and not strip_auth and master_key:
        out.append('Authorization: Bearer ' + master_key)
    out.append('Connection: close')
    return ('\r\n'.join(out) + '\r\n\r\n').encode('latin-1', 'replace')


def build_response(status, reason, ctype, body, extra_headers=None):
    hdrs = [
        'HTTP/1.1 %d %s' % (status, reason),
        'Content-Type: ' + ctype,
        'Content-Length: %d' % len(body),
        'X-Robots-Tag: noindex, nofollow, noarchive, nosnippet',
        'X-Content-Type-Options: nosniff',
        'Connection: close',
    ]
    if extra_headers:
        hdrs.extend(extra_headers)
    return ('\r\n'.join(hdrs) + '\r\n\r\n').encode('latin-1') + body


async def pipe(r, w):
    """Forward stream chunks; return 'eof' on clean EOF or 'error' on broken pipe / cancel."""
    try:
        while True:
            b = await r.read(65536)
            if not b:
                return 'eof'
            w.write(b)
            await w.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        return 'error'


async def _proxy_with_cancel_propagation(cr, cw, ur, uw):
    """Bidirectional stream proxy that closes upstream immediately if the client disconnects."""
    c2u = asyncio.create_task(pipe(cr, uw))
    u2c = asyncio.create_task(pipe(ur, cw))
    cancelled_by_client = False
    try:
        done, pending = await asyncio.wait({c2u, u2c}, return_when=asyncio.FIRST_COMPLETED)
        if c2u in done and u2c in pending:
            # Client closed or reset TCP before upstream finished -> abort upstream slot immediately!
            cancelled_by_client = True
            try:
                uw.close()
            except Exception:
                pass
            u2c.cancel()
            try:
                await u2c
            except (asyncio.CancelledError, Exception):
                pass
        else:
            # Upstream response completed (or failed) -> cancel client reader cleanly
            if u2c in done and u2c.result() == 'error':
                cancelled_by_client = True
            c2u.cancel()
            try:
                await c2u
            except (asyncio.CancelledError, Exception):
                pass
    finally:
        for t in (c2u, u2c):
            if not t.done():
                t.cancel()
    return cancelled_by_client


async def handle(cr, cw):
    nodelay(cw)
    tracked = False
    acquired_sem = False
    uw = None
    try:
        buf = bytearray()
        while b'\r\n\r\n' not in buf and len(buf) < 65536:
            chunk = await asyncio.wait_for(cr.read(8192), timeout=30)
            if not chunk:
                return
            buf.extend(chunk)
        sep = buf.find(b'\r\n\r\n')
        if sep < 0:
            cw.write(build_response(431, 'Request Header Fields Too Large', 'application/json',
                                    b'{"error":{"code":431,"message":"headers too large"}}'))
            await cw.drain()
            return
        raw_head = bytes(buf[:sep])
        tail = bytes(buf[sep + 4:])
        req_line = raw_head.split(b'\r\n', 1)[0].decode('latin-1', 'replace')
        method, path, headers = parse_http_head(raw_head)
        if not path:
            return

        if path == '/robots.txt':
            cw.write(build_response(200, 'OK', 'text/plain; charset=utf-8', b'User-agent: *\nDisallow: /\n'))
            await cw.drain()
            return
        if path == '/healthz':
            cw.write(build_response(200, 'OK', 'application/json', b'{"ok":true}'))
            await cw.drain()
            return

        token = extract_token(headers)
        if path == '/_gate/metrics':
            if not STATE.is_master(token):
                STATE.note_auth_fail()
                cw.write(build_response(403, 'Forbidden', 'application/json',
                                        b'{"error":{"code":403,"message":"Master key required","type":"permission_error"}}'))
                await cw.drain()
                return
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, STATE.touch_host_heartbeat_throttled, 30.0)
            metrics = await loop.run_in_executor(None, STATE.collect_metrics_sync)
            body = json.dumps(metrics, ensure_ascii=False).encode('utf-8')
            cw.write(build_response(200, 'OK', 'application/json; charset=utf-8', body))
            await cw.drain()
            return

        if path == '/_gate/crash-report':
            if not STATE.is_master(token):
                STATE.note_auth_fail()
                cw.write(build_response(403, 'Forbidden', 'application/json',
                                        b'{"error":{"code":403,"message":"Master key required","type":"permission_error"}}'))
                await cw.drain()
                return
            loop = asyncio.get_running_loop()
            report = await loop.run_in_executor(None, STATE.read_crash_report, False)
            if report is None:
                cw.write(build_response(404, 'Not Found', 'application/json',
                                        b'{"error":{"code":404,"message":"No crash report available","type":"not_found_error"}}'))
                await cw.drain()
                return
            body = json.dumps(report, ensure_ascii=False).encode('utf-8')
            cw.write(build_response(200, 'OK', 'application/json; charset=utf-8', body))
            await cw.drain()
            return

        if path == '/_gate/crash-report/ack':
            if not STATE.is_master(token):
                STATE.note_auth_fail()
                cw.write(build_response(403, 'Forbidden', 'application/json',
                                        b'{"error":{"code":403,"message":"Master key required","type":"permission_error"}}'))
                await cw.drain()
                return
            if method.upper() != 'POST':
                cw.write(build_response(405, 'Method Not Allowed', 'application/json',
                                        b'{"error":{"code":405,"message":"POST required","type":"invalid_request_error"}}'))
                await cw.drain()
                return
            clen = 0
            for hk, hv in headers:
                if hk.lower() == 'content-length':
                    try:
                        clen = max(0, min(4096, int(hv)))
                    except ValueError:
                        clen = 0
                    break
            body_buf = bytearray(tail[:clen]) if clen > 0 else bytearray()
            while len(body_buf) < clen:
                more = await asyncio.wait_for(cr.read(min(4096, clen - len(body_buf))), timeout=5.0)
                if not more:
                    break
                body_buf.extend(more)
            req_cid = None
            if body_buf:
                try:
                    payload_ack = json.loads(body_buf.decode('utf-8', 'replace'))
                    if isinstance(payload_ack, dict) and payload_ack.get('crash_id') is not None:
                        req_cid = int(payload_ack['crash_id'])
                except (ValueError, TypeError):
                    req_cid = None
            if req_cid is None and '?' in req_line:
                try:
                    raw_q = req_line.split(' ', 2)[1].split('?', 1)[1]
                    for kv in raw_q.split('&'):
                        if kv.startswith('crash_id='):
                            req_cid = int(kv.split('=', 1)[1])
                            break
                except (IndexError, ValueError):
                    req_cid = None
            loop = asyncio.get_running_loop()
            acked_val = await loop.run_in_executor(None, STATE.ack_crash_report, req_cid)
            if acked_val is None:
                cw.write(build_response(400, 'Bad Request', 'application/json',
                                        b'{"error":{"code":400,"message":"Invalid or unavailable crash_id","type":"invalid_request_error"}}'))
                await cw.drain()
                return
            resp_body = json.dumps({'ok': True, 'acked_crash_id': acked_val}).encode('utf-8')
            cw.write(build_response(200, 'OK', 'application/json; charset=utf-8', resp_body))
            await cw.drain()
            return

        if path in MASTER_ONLY_PATHS:
            if not STATE.is_master(token):
                STATE.note_auth_fail()
                cw.write(build_response(403, 'Forbidden', 'application/json',
                                        b'{"error":{"code":403,"message":"Master key required","type":"permission_error"}}'))
                await cw.drain()
                return
        elif not STATE.is_authorized(token):
            STATE.note_auth_fail()
            cw.write(build_response(401, 'Unauthorized', 'application/json',
                                    b'{"error":{"code":401,"message":"Invalid API Key","type":"authentication_error"}}'))
            await cw.drain()
            return

        if not (path.startswith('/v1/') or path in ('/health', '/metrics', '/slots')):
            cw.write(build_response(404, 'Not Found', 'application/json',
                                    b'{"error":{"code":404,"message":"Route not exposed; use /v1/* endpoints","type":"not_found_error"}}'))
            await cw.drain()
            return

        is_probe = path in PROBE_PATHS
        is_inference = (method.upper() == 'POST' and path in INFERENCE_PATHS)
        sem = STATE.get_semaphore()
        if is_inference:
            if sem.locked():
                if STATE.queued >= MAX_QUEUE:
                    STATE.rejected_full += 1
                    STATE.write_activity()
                    err_body = json.dumps({
                        'error': {
                            'code': 429,
                            'message': 'Inference queue is full (%d active, %d/%d queued); please retry later' % (
                                STATE.inflight, STATE.queued, MAX_QUEUE
                            ),
                            'type': 'queue_full_error',
                        }
                    }).encode('utf-8')
                    cw.write(build_response(429, 'Too Many Requests', 'application/json', err_body, extra_headers=['Retry-After: 15']))
                    await cw.drain()
                    return
                STATE.queued += 1
                STATE.write_activity()
                try:
                    await asyncio.wait_for(sem.acquire(), timeout=QUEUE_TIMEOUT_S)
                    acquired_sem = True
                except asyncio.TimeoutError:
                    STATE.queue_timeouts += 1
                    STATE.write_activity()
                    err_body = json.dumps({
                        'error': {
                            'code': 504,
                            'message': 'Timed out waiting for a free inference slot after %ds' % int(QUEUE_TIMEOUT_S),
                            'type': 'queue_timeout_error',
                        }
                    }).encode('utf-8')
                    cw.write(build_response(504, 'Gateway Timeout', 'application/json', err_body))
                    await cw.drain()
                    return
                finally:
                    STATE.queued = max(0, STATE.queued - 1)
                    STATE.write_activity()
            else:
                await sem.acquire()
                acquired_sem = True

        if not is_probe:
            STATE.enter_request()
            tracked = True

        try:
            ur, uw = await asyncio.open_connection('127.0.0.1', TARGET)
        except OSError:
            err_body = json.dumps({
                'error': {
                    'code': 503,
                    'message': 'Upstream llama-server is temporarily unavailable on VM; retry shortly',
                    'type': 'server_unavailable',
                }
            }).encode('utf-8')
            cw.write(build_response(503, 'Service Unavailable', 'application/json; charset=utf-8', err_body, extra_headers=['Retry-After: 10']))
            await cw.drain()
            return
        nodelay(uw)
        filtered = [(k, v) for k, v in headers if k.lower() != 'connection']
        fwd_head = rebuild_head(req_line, filtered, STATE.master_key())
        uw.write(fwd_head)
        if tail:
            uw.write(tail)
        await uw.drain()
        cancelled = await _proxy_with_cancel_propagation(cr, cw, ur, uw)
        if cancelled and is_inference:
            STATE.cancelled += 1
            STATE.write_activity()
    except (OSError, asyncio.TimeoutError, ConnectionError, asyncio.CancelledError):
        pass
    finally:
        if tracked:
            STATE.leave_request()
        if acquired_sem:
            try:
                STATE.get_semaphore().release()
            except Exception:
                pass
        for w in (uw, cw):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


async def main():
    STATE.write_activity()
    srv = await asyncio.start_server(handle, '127.0.0.1', LISTEN, reuse_address=True)
    print('gate open %d -> %d (slots=%d max_queue=%d)' % (LISTEN, TARGET, MAX_CONCURRENCY, MAX_QUEUE), flush=True)
    async with srv:
        await srv.serve_forever()


if __name__ == '__main__':
    if len(sys.argv) > 1:
        LISTEN = int(sys.argv[1])
    if len(sys.argv) > 2:
        TARGET = int(sys.argv[2])
    asyncio.run(main())
