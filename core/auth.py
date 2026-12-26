"""Dual-privilege auth (Admin + multi-client sk-* keys), IP brute-force ban, anti-scraping & secret redaction."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque

from . import time_utils


DEFAULT_TRUSTED_PROXIES = ('127.0.0.1/8', '::1/128', '172.16.0.0/12', '192.168.0.0/16', '10.0.0.0/8')


def mask_secret(val, head=9, tail=4):
    s = (val or '').strip()
    if not s:
        return ''
    if len(s) <= head + tail + 2:
        return s[:4] + '...' if len(s) > 4 else '****'
    return '%s...%s' % (s[:head], s[-tail:])


def sha256_hex(text):
    return hashlib.sha256((text or '').encode('utf-8')).hexdigest()


def redact_secrets(text, extra_secrets=()):
    """Scrub API keys, admin keys, bearer headers, Cloudflare tunnel tokens, HF tokens, and emails."""
    out = str(text or '')
    out = re.sub(r'(Bearer\s+)\S+', r'\1***', out, flags=re.IGNORECASE)
    out = re.sub(r'\b(sk-ds41-|adm-ds41-)[A-Za-z0-9_-]{6,}', r'\1***', out)
    out = re.sub(r'\bhf_[A-Za-z0-9]{10,}', 'hf_***', out)
    out = re.sub(r'\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.?[A-Za-z0-9_-]*', 'eyJ***', out)
    out = re.sub(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '***@***', out)
    for sec in extra_secrets:
        if sec and len(sec) >= 6:
            out = out.replace(sec, '***')
    return out


def security_headers(is_html=False):
    hdrs = {
        'X-Robots-Tag': 'noindex, nofollow, noarchive, nosnippet',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
    }
    if is_html:
        hdrs['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        )
    return hdrs


class AuthManager:
    """Manages Admin credentials, cookie sessions + CSRF, multi-client sk-* keys, RPM and IP bans."""

    def __init__(
        self,
        state_dir,
        legacy_api_key_file=None,
        admin_key_override=None,
        allowed_hosts=None,
        trust_proxy=None,
        trusted_proxies=DEFAULT_TRUSTED_PROXIES,
        ban_threshold=5,
        ban_window_s=60,
        ban_duration_s=900,
        session_ttl_s=43200,
        log_fn=None,
    ):
        self.state_dir = state_dir
        self.auth_file = os.path.join(state_dir, 'auth.json')
        self.admin_key_file = os.path.join(state_dir, 'admin_key')
        self.security_log_file = os.path.join(state_dir, 'security.log')
        self.legacy_api_key_file = legacy_api_key_file or os.path.join(state_dir, 'api_key')
        self.admin_key_override = admin_key_override
        self._lock = threading.RLock()
        self._log_fn = log_fn or (lambda msg: None)

        env_hosts = os.environ.get('LLM_ALLOWED_HOSTS', '')
        self._static_allowed_hosts = {
            h.strip().lower() for h in (allowed_hosts if allowed_hosts is not None else env_hosts.split(',')) if h.strip()
        }
        self._dynamic_allowed_hosts = set()
        if trust_proxy is None:
            trust_proxy = os.environ.get('LLM_TRUST_PROXY', '0') == '1'
        self.trust_proxy = bool(trust_proxy)
        self._trusted_nets = []
        for entry in trusted_proxies:
            try:
                self._trusted_nets.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                continue

        self.ban_threshold = int(ban_threshold)
        self.ban_window_s = float(ban_window_s)
        self.ban_duration_s = float(ban_duration_s)
        self.session_ttl_s = float(session_ttl_s)

        self._sessions = {}  # sid -> {'csrf': str, 'expires_at': float, 'ip': str}
        self._fail_hits = defaultdict(deque)  # ip -> deque[ts]
        self._bans = {}  # ip -> unban_ts
        self._rpm_hits = defaultdict(deque)  # key_id -> deque[ts]
        self._recent_events = deque(maxlen=200)
        self._data = None

    def _ensure_loaded(self):
        with self._lock:
            if self._data is not None:
                return
            os.makedirs(self.state_dir, exist_ok=True)
            data = None
            if os.path.exists(self.auth_file):
                try:
                    with open(self.auth_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                except (OSError, ValueError):
                    data = None
            if not isinstance(data, dict):
                data = {'admin_key_hash': '', 'client_keys': [], 'local_admin_bypass': True}
            if 'local_admin_bypass' not in data:
                data['local_admin_bypass'] = True
            if not data.get('admin_key_hash'):
                adm = self.admin_key_override or self._read_or_create_admin_key()
                data['admin_key_hash'] = sha256_hex(adm)
                data['admin_key_masked'] = mask_secret(adm)
            self._data = data
            self._sync_legacy_key_locked()
            self._save_locked()

    def _read_or_create_admin_key(self):
        if os.path.exists(self.admin_key_file):
            try:
                with open(self.admin_key_file, 'r', encoding='utf-8') as f:
                    val = f.read().strip()
                if val:
                    return val
            except OSError:
                pass
        val = 'adm-ds41-' + secrets.token_hex(24)
        self._write_private_text(self.admin_key_file, val + '\n')
        return val

    def _write_private_text(self, path, text):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        tmp = '%s.%d.tmp' % (path, os.getpid())
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(text.encode('utf-8'))
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    def _save_locked(self):
        self._write_private_text(self.auth_file, json.dumps(self._data, indent=2, ensure_ascii=False))

    def _public_key_view(self, item, include_raw=False):
        pub = {k: v for k, v in item.items() if k != 'key_hash'}
        pub['has_raw_key'] = bool(item.get('raw_key'))
        if pub.get('created_at'):
            pub['created_at'] = time_utils.normalize_beijing_text(pub['created_at'])
        if pub.get('last_used_at'):
            pub['last_used_at'] = time_utils.normalize_beijing_text(pub['last_used_at'])
        if not include_raw:
            pub.pop('raw_key', None)
        return pub

    def _sync_legacy_key_locked(self):
        if not os.path.exists(self.legacy_api_key_file):
            return
        try:
            with open(self.legacy_api_key_file, 'r', encoding='utf-8') as f:
                raw = f.read().strip()
        except OSError:
            return
        if not raw:
            return
        h = sha256_hex(raw)
        if any(k.get('id') == 'local-default' for k in self._data.get('client_keys', [])):
            changed = False
            for k in self._data['client_keys']:
                if k.get('id') == 'local-default' and (k.get('key_hash') != h or k.get('raw_key') != raw):
                    k['key_hash'] = h
                    k['masked'] = mask_secret(raw)
                    k['raw_key'] = raw
                    changed = True
            if changed:
                self._save_locked()
            return
        if not any(k.get('key_hash') == h for k in self._data.get('client_keys', [])):
            self._data.setdefault('client_keys', []).append({
                'id': 'local-default',
                'label': '本机默认密钥 (api_key)',
                'masked': mask_secret(raw),
                'key_hash': h,
                'raw_key': raw,
                'allow_cold_start': True,
                'rpm_limit': 120,
                'enabled': True,
                'created_at': time_utils.format_beijing(),
                'total_requests': 0,
                'last_used_at': None,
            })

    def ensure_initialized(self):
        self._ensure_loaded()
        return self.get_admin_key_value()

    def get_admin_key_value(self):
        if self.admin_key_override:
            return self.admin_key_override
        self._ensure_loaded()
        if os.path.exists(self.admin_key_file):
            try:
                with open(self.admin_key_file, 'r', encoding='utf-8') as f:
                    return f.read().strip()
            except OSError:
                return ''
        return ''

    def get_local_admin_bypass(self):
        self._ensure_loaded()
        with self._lock:
            return bool(self._data.get('local_admin_bypass', True))

    def set_local_admin_bypass(self, enabled):
        self._ensure_loaded()
        with self._lock:
            val = bool(enabled)
            self._data['local_admin_bypass'] = val
            self._save_locked()
            self._record_event('ADMIN-BYPASS', 'local', '/', 'local loopback bypass=%s' % val)
            return val

    def get_admin_key_info(self, include_raw=True):
        self._ensure_loaded()
        raw = self.get_admin_key_value()
        with self._lock:
            out = {
                'masked': mask_secret(raw) if raw else str(self._data.get('admin_key_masked') or '****'),
                'local_bypass': bool(self._data.get('local_admin_bypass', False)),
                'file_path': self.admin_key_file,
                'env_override': bool(self.admin_key_override),
            }
            if include_raw:
                out['raw_key'] = raw
            return out

    def set_admin_key(self, new_key, keep_sid=None):
        """Set a custom admin key (>=12 chars, no whitespace), writing 0600 state/admin_key."""
        val = str(new_key or '').strip()
        if len(val) < 12 or len(val) > 128:
            raise ValueError('管理员密钥长度须在 12–128 个字符之间')
        if any(ch.isspace() or ord(ch) < 32 for ch in val):
            raise ValueError('管理员密钥不能包含空格、换行或控制字符')
        self._ensure_loaded()
        with self._lock:
            self.admin_key_override = None
            self._write_private_text(self.admin_key_file, val + '\n')
            self._data['admin_key_hash'] = sha256_hex(val)
            self._data['admin_key_masked'] = mask_secret(val)
            if keep_sid and keep_sid in self._sessions:
                kept = self._sessions[keep_sid]
                self._sessions = {keep_sid: kept}
            else:
                self._sessions.clear()
            self._save_locked()
            self._record_event('ADMIN-SET', 'local', '/', 'admin key updated')
            return val

    def rotate_admin_key(self, keep_sid=None):
        self._ensure_loaded()
        with self._lock:
            val = 'adm-ds41-' + secrets.token_hex(24)
            self.admin_key_override = None
            self._write_private_text(self.admin_key_file, val + '\n')
            self._data['admin_key_hash'] = sha256_hex(val)
            self._data['admin_key_masked'] = mask_secret(val)
            if keep_sid and keep_sid in self._sessions:
                kept = self._sessions[keep_sid]
                self._sessions = {keep_sid: kept}
            else:
                self._sessions.clear()
            self._save_locked()
            self._record_event('ADMIN-ROTATE', 'local', '/', 'admin key rotated')
            return val

    def verify_admin_key(self, token):
        self._ensure_loaded()
        if not token:
            return False
        got_hash = sha256_hex(token.strip())
        with self._lock:
            if self.admin_key_override:
                return hmac.compare_digest(token.strip(), self.admin_key_override)
            expect = self._data.get('admin_key_hash', '')
            return bool(expect) and hmac.compare_digest(got_hash, expect)

    def create_session(self, client_ip):
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = time.time()
        with self._lock:
            self._sessions[sid] = {
                'csrf': csrf,
                'ip': client_ip,
                'expires_at': now + self.session_ttl_s,
                'cookie_issued_at': now,
            }
        return sid, csrf

    def check_session(self, sid, csrf_token=None, require_csrf=False, slide=True):
        if not sid:
            return None
        now = time.time()
        with self._lock:
            sess = self._sessions.get(sid)
            if not sess or now > sess['expires_at']:
                self._sessions.pop(sid, None)
                return None
            if require_csrf and (not csrf_token or not hmac.compare_digest(csrf_token, sess['csrf'])):
                return None
            needs_cookie_refresh = False
            if slide:
                sess['expires_at'] = now + self.session_ttl_s
                issued_at = float(sess.get('cookie_issued_at') or 0.0)
                refresh_every = min(self.session_ttl_s * 0.25, 3600.0)
                if (now - issued_at) >= max(0.0, refresh_every):
                    sess['cookie_issued_at'] = now
                    needs_cookie_refresh = True
            out = dict(sess)
            out['needs_cookie_refresh'] = needs_cookie_refresh
            return out

    def delete_session(self, sid):
        with self._lock:
            self._sessions.pop(sid, None)

    def add_client_key(self, label, allow_cold_start=False, rpm_limit=60):
        self._ensure_loaded()
        raw = 'sk-ds41-' + secrets.token_hex(24)
        key_id = 'k_' + secrets.token_hex(6)
        rec = {
            'id': key_id,
            'label': (label or 'Client Key').strip()[:60],
            'masked': mask_secret(raw),
            'key_hash': sha256_hex(raw),
            'raw_key': raw,
            'allow_cold_start': bool(allow_cold_start),
            'rpm_limit': max(1, min(6000, int(rpm_limit or 60))),
            'enabled': True,
            'created_at': time_utils.format_beijing(),
            'total_requests': 0,
            'last_used_at': None,
        }
        with self._lock:
            self._data.setdefault('client_keys', []).append(rec)
            self._save_locked()
        return self._public_key_view(rec, include_raw=True)

    def list_client_keys(self, include_raw=False):
        self._ensure_loaded()
        with self._lock:
            self._sync_legacy_key_locked()
            return [self._public_key_view(item, include_raw=include_raw) for item in self._data.get('client_keys', [])]

    def get_client_key(self, key_id, include_raw=False):
        self._ensure_loaded()
        with self._lock:
            self._sync_legacy_key_locked()
            for item in self._data.get('client_keys', []):
                if item.get('id') == key_id:
                    return self._public_key_view(item, include_raw=include_raw)
        return None

    def update_client_key(self, key_id, enabled=None, allow_cold_start=None, rpm_limit=None, label=None):
        self._ensure_loaded()
        with self._lock:
            for item in self._data.get('client_keys', []):
                if item.get('id') == key_id:
                    if enabled is not None:
                        item['enabled'] = bool(enabled)
                    if allow_cold_start is not None:
                        item['allow_cold_start'] = bool(allow_cold_start)
                    if rpm_limit is not None:
                        item['rpm_limit'] = max(1, min(6000, int(rpm_limit)))
                    if label is not None:
                        item['label'] = str(label).strip()[:60]
                    self._save_locked()
                    return self._public_key_view(item, include_raw=True)
        return None

    def rotate_client_key(self, key_id):
        """Generate a new secret value for an existing key ID (updating api_key for local-default)."""
        self._ensure_loaded()
        raw = 'sk-ds41-' + secrets.token_hex(24)
        h = sha256_hex(raw)
        with self._lock:
            self._sync_legacy_key_locked()
            for item in self._data.get('client_keys', []):
                if item.get('id') == key_id:
                    if key_id == 'local-default':
                        self._write_private_text(self.legacy_api_key_file, raw + '\n')
                    item['raw_key'] = raw
                    item['key_hash'] = h
                    item['masked'] = mask_secret(raw)
                    self._save_locked()
                    self._record_event('KEY-ROTATE', 'local', '/api/admin/keys/rotate', key_id)
                    return self._public_key_view(item, include_raw=True)
        return None

    def delete_client_key(self, key_id):
        self._ensure_loaded()
        if key_id == 'local-default':
            raise ValueError('cannot delete local-default key; disable it or rotate api_key instead')
        with self._lock:
            before = len(self._data.get('client_keys', []))
            self._data['client_keys'] = [k for k in self._data.get('client_keys', []) if k.get('id') != key_id]
            if len(self._data['client_keys']) == before:
                return False
            self._save_locked()
            return True

    def verify_client_key(self, token):
        """Return public key record dict if token matches an enabled client key (or None)."""
        self._ensure_loaded()
        if not token:
            return None
        digest = sha256_hex(token.strip())
        with self._lock:
            self._sync_legacy_key_locked()
            for item in self._data.get('client_keys', []):
                if not item.get('enabled', True):
                    continue
                if hmac.compare_digest(digest, item.get('key_hash', '')):
                    return self._public_key_view(item, include_raw=False)
        return None

    def check_and_consume_rpm(self, key_rec):
        """Enforce per-key sliding 60-second RPM rate limit and increment usage counters."""
        key_id = key_rec['id']
        limit = int(key_rec.get('rpm_limit') or 60)
        now = time.time()
        with self._lock:
            q = self._rpm_hits[key_id]
            while q and now - q[0] > 60.0:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            for item in self._data.get('client_keys', []):
                if item.get('id') == key_id:
                    item['total_requests'] = int(item.get('total_requests') or 0) + 1
                    item['last_used_at'] = time_utils.format_beijing()
                    break
            return True

    def export_vm_client_keys(self):
        """Export enabled client key SHA256 hashes for VM gate.py enforcement (zero raw secrets)."""
        self._ensure_loaded()
        with self._lock:
            self._sync_legacy_key_locked()
            return {
                'sha256_hashes': [
                    item['key_hash']
                    for item in self._data.get('client_keys', [])
                    if item.get('enabled', True) and item.get('key_hash')
                ]
            }

    def set_dynamic_host(self, hostname):
        clean = (hostname or '').strip().lower()
        with self._lock:
            self._dynamic_allowed_hosts.clear()
            if clean:
                self._dynamic_allowed_hosts.add(clean)

    def add_allowed_host(self, hostname):
        clean = (hostname or '').strip().lower()
        if clean:
            with self._lock:
                self._static_allowed_hosts.add(clean)

    def host_allowed(self, host_header, loopback_only=True):
        host = (host_header or '').strip().lower()
        name = host.split(']')[0] + ']' if host.startswith('[') else host.rsplit(':', 1)[0]
        if name in ('127.0.0.1', 'localhost', '[::1]'):
            return True
        with self._lock:
            if name in self._static_allowed_hosts or name in self._dynamic_allowed_hosts:
                return True
        if not loopback_only and not self._static_allowed_hosts:
            return True
        return name == '' and loopback_only

    def _is_trusted_proxy(self, peer_ip):
        if not self.trust_proxy or not peer_ip:
            return False
        try:
            addr = ipaddress.ip_address(peer_ip)
        except ValueError:
            return False
        return any(addr in net for net in self._trusted_nets)

    def real_client_ip(self, peer_ip, headers):
        if self._is_trusted_proxy(peer_ip):
            for h in ('CF-Connecting-IP', 'X-Real-IP', 'X-Forwarded-For'):
                val = headers.get(h) if headers else None
                if val:
                    return val.split(',', 1)[0].strip()
        return peer_ip or 'unknown'

    def is_ip_banned(self, ip):
        now = time.time()
        with self._lock:
            until = self._bans.get(ip)
            if until is None:
                return False
            if now >= until:
                del self._bans[ip]
                return False
            return True

    def record_auth_failure(self, ip, path, reason='invalid_key'):
        now = time.time()
        banned_now = False
        with self._lock:
            q = self._fail_hits[ip]
            while q and now - q[0] > self.ban_window_s:
                q.popleft()
            q.append(now)
            if len(q) >= self.ban_threshold:
                self._bans[ip] = now + self.ban_duration_s
                q.clear()
                banned_now = True
        msg = '[AUTH-FAIL] ip=%s path=%s reason=%s%s' % (ip, path, reason, ' action=banned' if banned_now else '')
        self._record_event('AUTH-BAN' if banned_now else 'AUTH-FAIL', ip, path, reason)
        self._log_fn(msg)
        return banned_now

    def _record_event(self, kind, ip, path, reason):
        at = time_utils.format_beijing()
        entry = {'at': at, 'kind': kind, 'ip': ip, 'path': path, 'reason': reason}
        with self._lock:
            self._recent_events.appendleft(entry)
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            line = '%s [%s] ip=%s path=%s reason=%s\n' % (at, kind, ip, path, reason)
            with open(self.security_log_file, 'a', encoding='utf-8') as f:
                f.write(line)
        except OSError:
            pass

    def security_summary(self):
        now = time.time()
        with self._lock:
            active_bans = [
                {'ip': ip, 'remaining_s': max(0, int(until - now))}
                for ip, until in list(self._bans.items())
                if until > now
            ]
            events = [dict(e, at=time_utils.normalize_beijing_text(e.get('at', ''))) for e in list(self._recent_events)[:50]]
            return {
                'active_bans': active_bans,
                'recent_events': events,
                'allowed_hosts': sorted(self._static_allowed_hosts | self._dynamic_allowed_hosts),
                'trust_proxy': self.trust_proxy,
            }

    def prune_security_log(self, retention_days=7, now_dt=None):
        """Prune expired security audit entries & disk lines without lifting active IP bans."""
        import datetime as dt

        days = max(1, int(retention_days or 7))
        ref_now = now_dt or time_utils.now_beijing_naive()
        cutoff = ref_now - dt.timedelta(days=days)
        with self._lock:
            removed = time_utils.prune_log_file(self.security_log_file, days, now_dt=ref_now)
            kept_mem = []
            for e in self._recent_events:
                ts = time_utils.parse_beijing_line_ts(e.get('at', ''))
                if ts is None or ts >= cutoff:
                    kept_mem.append(e)
            if len(kept_mem) != len(self._recent_events):
                self._recent_events.clear()
                self._recent_events.extend(kept_mem)
            return removed

    def clear_security_logs(self):
        """Clear audit event history & security.log while preserving active IP bans."""
        with self._lock:
            self._recent_events.clear()
            for p in (self.security_log_file, self.security_log_file + '.1'):
                if os.path.isfile(p):
                    try:
                        if p.endswith('.1'):
                            os.remove(p)
                        else:
                            with open(p, 'w', encoding='utf-8'):
                                pass
                    except OSError:
                        pass
        return True
