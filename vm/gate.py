"""Auth-enforcing & activity-tracking async HTTP/TCP gate started only after READY.

Validates Bearer / X-API-Key against /content/secrets/key (master key) and optional
/content/secrets/client_keys.json (synced SHA256 hashes of enabled client keys),
rewrites upstream Authorization to the master key for llama-server, and records
real inference activity (inflight, total_requests, last_active_ts) to activity.json.

Usage: python3 gate.py LISTEN_PORT TARGET_PORT
"""
import asyncio
import hashlib
import hmac
import json
import os
import socket
import sys
import time

LISTEN = 18080
TARGET = 18081
SECRETS_DIR = os.environ.get('GATE_SECRETS_DIR', '/content/secrets')
MASTER_KEY_FILE = os.path.join(SECRETS_DIR, 'key')
CLIENT_KEYS_FILE = os.path.join(SECRETS_DIR, 'client_keys.json')
ACTIVITY_FILE = os.environ.get('GATE_ACTIVITY_FILE', '/content/res/activity.json')
PROBE_PATHS = ('/health', '/v1/health', '/healthz', '/metrics', '/slots', '/robots.txt')


class GateState:
    def __init__(self):
        self.inflight = 0
        self.total_requests = 0
        self.auth_failures = 0
        self.last_active_ts = time.time()
        self._keys_mtime = None
        self._master_key = ''
        self._client_hashes = set()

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
            'total_requests': self.total_requests,
            'auth_failures': self.auth_failures,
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
    try:
        while True:
            b = await r.read(65536)
            if not b:
                break
            w.write(b)
            await w.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def handle(cr, cw):
    nodelay(cw)
    tracked = False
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
        if not STATE.is_authorized(token):
            STATE.note_auth_fail()
            cw.write(build_response(401, 'Unauthorized', 'application/json',
                                    b'{"error":{"code":401,"message":"Invalid API Key","type":"authentication_error"}}'))
            await cw.drain()
            return

        is_probe = path in PROBE_PATHS
        if not is_probe:
            STATE.enter_request()
            tracked = True

        ur, uw = await asyncio.open_connection('127.0.0.1', TARGET)
        nodelay(uw)
        # Deduplicate Connection header cleanly
        filtered = [(k, v) for k, v in headers if k.lower() != 'connection']
        fwd_head = rebuild_head(req_line, filtered, STATE.master_key())
        uw.write(fwd_head)
        if tail:
            uw.write(tail)
        await uw.drain()
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
    except (OSError, asyncio.TimeoutError, ConnectionError, asyncio.CancelledError):
        pass
    finally:
        if tracked:
            STATE.leave_request()
        for w in (uw, cw):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


async def main():
    STATE.write_activity()
    srv = await asyncio.start_server(handle, '127.0.0.1', LISTEN, reuse_address=True)
    print('gate open %d -> %d' % (LISTEN, TARGET), flush=True)
    async with srv:
        await srv.serve_forever()


if __name__ == '__main__':
    if len(sys.argv) > 1:
        LISTEN = int(sys.argv[1])
    if len(sys.argv) > 2:
        TARGET = int(sys.argv[2])
    asyncio.run(main())
