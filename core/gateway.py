"""Admin REST/SSE API router and static UI server mounted on llm.py's unified gateway."""
import hashlib
import http.client
import json
import mimetypes
import os
import secrets
import time
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

from . import accel as accel_mod
from . import agent_export
from . import auth as auth_mod
from . import pushplus as pushplus_mod
from . import time_utils

UI_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'ui')
COOKIE_NAME = 'ds_admin_sess'
_STATIC_CACHE = {}  # full_path -> (mtime_ns, size, etag, ctype, is_html, data)


def _state_diff_digest(st):
    """Canonical digest of admin state ignoring volatile clock fields so idle SSE stays silent."""
    snap = dict(st)
    snap.pop('server_time', None)
    gpu = snap.get('gpu')
    if isinstance(gpu, dict) and gpu.get('state') == 'off':
        gpu_copy = dict(gpu)
        gpu_copy['idle_s'] = 0
        snap['gpu'] = gpu_copy
    inf = snap.get('inference')
    if isinstance(inf, dict):
        inf_copy = dict(inf)
        ld = inf_copy.get('live_decode')
        if isinstance(ld, dict):
            ld_copy = dict(ld)
            ld_copy.pop('age_s', None)
            inf_copy['live_decode'] = ld_copy
        vm = inf_copy.get('vm_metrics')
        if isinstance(vm, dict):
            vm_copy = dict(vm)
            vm_copy.pop('ts', None)
            sl = vm_copy.get('slots')
            if isinstance(sl, dict):
                sl_copy = dict(sl)
                sl_copy.pop('sample_mono', None)
                vm_copy['slots'] = sl_copy
            inf_copy['vm_metrics'] = vm_copy
        snap['inference'] = inf_copy
    raw = json.dumps(snap, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


def parse_cookie(cookie_header, name):
    if not cookie_header:
        return None
    c = SimpleCookie()
    try:
        c.load(cookie_header)
        morsel = c.get(name)
        return morsel.value if morsel else None
    except Exception:
        return None


def _build_session_cookie(sid, ttl_s, is_https=False):
    return '%s=%s; HttpOnly; SameSite=Strict; Path=/%s; Max-Age=%d' % (
        COOKIE_NAME, sid, '; Secure' if is_https else '', int(ttl_s)
    )


def _send_bytes(handler, code, ctype, data, extra_headers=None, is_html=False):
    handler.send_response(code)
    handler.send_header('Content-Type', ctype)
    handler.send_header('Content-Length', str(len(data)))
    for k, v in auth_mod.security_headers(is_html=is_html).items():
        handler.send_header(k, v)
    pending = getattr(handler, '_pending_admin_headers', None)
    if pending:
        handler._pending_admin_headers = None
        for k, v in pending.items():
            if not extra_headers or k not in extra_headers:
                handler.send_header(k, v)
    if extra_headers:
        for k, v in extra_headers.items():
            handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(data)


def _send_json(handler, code, obj, extra_headers=None):
    data = json.dumps(obj, ensure_ascii=False).encode('utf-8')
    _send_bytes(handler, code, 'application/json; charset=utf-8', data, extra_headers=extra_headers)


def _read_json(body):
    if not body:
        return {}
    try:
        obj = json.loads(body.decode('utf-8', 'replace'))
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def _is_direct_loopback(handler):
    """True ONLY when request arrived directly on loopback without any proxy/tunnel forwarding headers."""
    peer = ''
    if hasattr(handler, '_peer_ip'):
        peer = str(handler._peer_ip() or '')
    elif getattr(handler, 'client_address', None):
        peer = str(handler.client_address[0] or '')
    if peer not in ('127.0.0.1', '::1'):
        return False
    hdrs = getattr(handler, 'headers', None) or {}
    host_raw = ''
    for k, v in hdrs.items():
        kl = str(k).lower()
        val = str(v or '').strip()
        if kl in ('x-forwarded-for', 'cf-connecting-ip', 'x-real-ip', 'forwarded') and val:
            return False
        if kl == 'host':
            host_raw = val.lower()
    if host_raw:
        host_only = host_raw.split(']', 1)[0] + ']' if host_raw.startswith('[') else host_raw.split(':', 1)[0]
        if host_only not in ('127.0.0.1', 'localhost', '[::1]', '::1'):
            return False
    return True


def check_admin_auth(handler, auth_mgr, real_ip, is_mutating=False):
    """Accept either Bearer <admin_key> OR valid HttpOnly session cookie (+ CSRF on mutating calls)."""
    hdr_auth = handler.headers.get('Authorization', '')
    if hdr_auth.lower().startswith('bearer '):
        tok = hdr_auth[7:].strip()
        if auth_mgr.verify_admin_key(tok):
            return {'mode': 'bearer', 'csrf': ''}
        # Reject invalid bearer explicitly
        return None
    sid = parse_cookie(handler.headers.get('Cookie', ''), COOKIE_NAME)
    if sid:
        csrf = handler.headers.get('X-CSRF-Token', '')
        sess = auth_mgr.check_session(sid, csrf_token=csrf, require_csrf=is_mutating)
        if sess:
            return {
                'mode': 'cookie',
                'sid': sid,
                'csrf': sess['csrf'],
                'refresh_cookie': bool(sess.get('needs_cookie_refresh')),
            }
    return None


def serve_static_ui(handler, path, ui_root=None):
    root = ui_root or UI_DIR
    rel = 'index.html' if path in ('/', '/index.html') else path.lstrip('/')
    if '..' in rel or rel.startswith('/'):
        return _send_json(handler, 403, {'error': {'code': 403, 'message': 'forbidden'}})
    full = os.path.normpath(os.path.join(root, rel))
    if not full.startswith(os.path.normpath(root)):
        return _send_json(handler, 403, {'error': {'code': 403, 'message': 'forbidden'}})
    if not os.path.isfile(full):
        if rel == 'favicon.ico':
            fallback_ico = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'desktop', 'assets', 'app.ico')
            if os.path.isfile(fallback_ico):
                full = fallback_ico
        if not os.path.isfile(full) and '.' not in os.path.basename(rel):
            full = os.path.join(root, 'index.html')
        if not os.path.isfile(full):
            return _send_json(handler, 404, {'error': {'code': 404, 'message': 'UI not found'}})
    try:
        st = os.stat(full)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return _send_json(handler, 404, {'error': {'code': 404, 'message': 'UI not found'}})
    cached = _STATIC_CACHE.get(full)
    if cached and cached[0] == sig[0] and cached[1] == sig[1]:
        _, _, etag, ctype, is_html, data = cached
    else:
        ctype, _ = mimetypes.guess_type(full)
        if full.endswith('.ico'):
            ctype = 'image/x-icon'
        ctype = ctype or 'application/octet-stream'
        is_html = ctype.startswith('text/html')
        if ctype.startswith('text/') or ctype in ('application/javascript', 'application/json'):
            ctype += '; charset=utf-8'
        with open(full, 'rb') as f:
            data = f.read()
        etag = '"%x-%x"' % sig
        _STATIC_CACHE[full] = (sig[0], sig[1], etag, ctype, is_html, data)
    hdrs = getattr(handler, 'headers', None) or {}
    inm = ''
    for k, v in hdrs.items():
        if str(k).lower() == 'if-none-match':
            inm = str(v or '').strip()
            break
    if inm and (inm == etag or inm == 'W/' + etag):
        handler.send_response(304)
        handler.send_header('ETag', etag)
        handler.send_header('Cache-Control', 'no-cache')
        for k, v in auth_mod.security_headers(is_html=is_html).items():
            handler.send_header(k, v)
        handler.end_headers()
        return
    _send_bytes(handler, 200, ctype, data, extra_headers={'ETag': etag, 'Cache-Control': 'no-cache'}, is_html=is_html)


def _memory_breakdown(mgr_state, model_gen, images, context, engram_mode, draft):
    """Return measured/estimated G4 VRAM (96 GiB) and DDR5 RAM (188 GiB) allocation."""
    vram_total_mib = 97887
    ram_total_gib = 188.0
    if mgr_state != 'ready':
        return {
            'vram_total_mib': vram_total_mib,
            'vram_used_mib': 0,
            'vram_segments': [],
            'ram_total_gib': ram_total_gib,
            'ram_used_gib': 0.0,
            'ram_segments': [],
        }
    dense_mib = 14800 if model_gen == '1017' else 14960
    cache_mib = 70238 if (model_gen == '1214' and (images or context > 131072)) else (
        74039 if model_gen == '1214' else (70430 if (images or context > 131072) else 74231)
    )
    draft_mib = 7800 if draft else 0
    mmproj_mib = 960 if images else 0
    kv_mib = 1800 if context > 131072 else 1100
    vram_used = min(vram_total_mib, dense_mib + cache_mib + draft_mib + mmproj_mib + kv_mib)

    engram_gib = 110.6 if engram_mode == 'full' else (84.5 if engram_mode == 'compact' else 0.1)
    cold_experts_gib = 65.2
    sys_gib = 8.5
    ram_used = min(ram_total_gib, engram_gib + cold_experts_gib + sys_gib)
    return {
        'vram_total_mib': vram_total_mib,
        'vram_used_mib': vram_used,
        'vram_segments': [
            {'label': '热门专家缓存', 'mib': cache_mib, 'kind': 'cache'},
            {'label': '注意力/稠密层', 'mib': dense_mib, 'kind': 'dense'},
            {'label': 'DSpark草稿器', 'mib': draft_mib, 'kind': 'draft'},
            {'label': 'KV与计算缓冲', 'mib': kv_mib, 'kind': 'kv'},
            {'label': '视觉编码器', 'mib': mmproj_mib, 'kind': 'vision'},
        ],
        'ram_total_gib': ram_total_gib,
        'ram_used_gib': round(ram_used, 1),
        'ram_segments': [
            {'label': 'Engram拼写词典', 'gib': engram_gib, 'kind': 'engram'},
            {'label': '冷专家锁页池', 'gib': cold_experts_gib, 'kind': 'cold'},
            {'label': '系统与缓存余量', 'gib': sys_gib, 'kind': 'sys'},
        ],
    }


def build_admin_state(ctx):
    """Assemble full control-plane state dict from gateway context hooks."""
    mgr = ctx['mgr']
    st = mgr.status()
    settings = ctx['get_settings']()
    model_gen = settings.get('model_gen', '1214')
    engram_mode = settings.get('engram_mode', 'full')
    images = bool(settings.get('images', True))
    draft = bool(settings.get('draft', True))
    context = int(settings.get('context', 262144))
    uncensor = bool(settings.get('uncensor', True))
    layout_info = ctx['get_layout_info'](model_gen, images, context)
    bal = ctx['get_cached_balance']()
    ledger_sum = ctx['ledger'].summary(current_balance=bal)
    tunnel_st = ctx['tunnel'].status()
    sec_sum = ctx['auth'].security_summary()

    return {
        'gpu': st,
        'settings': settings,
        'runtime': {
            'model_gen': model_gen,
            'engram_mode': engram_mode,
            'images': images,
            'draft': draft,
            'context': context,
            'uncensor': uncensor,
            'layout': layout_info['name'],
            'expected_tok_s': float(layout_info['SPEED']),
        },
        'memory': _memory_breakdown(st['state'], model_gen, images, context, engram_mode, draft),
        'endpoint': {
            'local_url': 'http://%s:%d/v1' % (ctx['host'], ctx['port']),
            'public_url': (tunnel_st['url'].rstrip('/') + '/v1') if tunnel_st.get('url') else '',
            'tunnel': tunnel_st,
        },
        'balance': bal,
        'ledger_summary': ledger_sum,
        'recent_requests': ctx['ledger'].recent_requests(limit=20),
        'orphans': ctx['get_orphans'](),
        'security': {
            'active_bans_count': len(sec_sum['active_bans']),
            'allowed_hosts': sec_sum['allowed_hosts'],
            'local_admin_bypass': ctx['auth'].get_local_admin_bypass() if hasattr(ctx['auth'], 'get_local_admin_bypass') else False,
        },
        'schedule': ctx['scheduler'].get_public_state(mgr_state=st['state']) if ctx.get('scheduler') else None,
        'accel': ctx['get_accel_status']() if ctx.get('get_accel_status') else None,
        'inference': ctx['get_inference_status']() if ctx.get('get_inference_status') else None,
        'colab_auth': ctx['get_colab_auth_status']() if ctx.get('get_colab_auth_status') else None,
        'desktop_mode': bool(ctx.get('desktop_mode', False)),
        'last_notification': ctx['notifier'].last_notification() if ctx.get('notifier') else None,
        'pushplus': ctx['get_pushplus_status']() if ctx.get('get_pushplus_status') else None,
        'desktop_embedded': bool(ctx.get('desktop_mode')),
        'server_time': time_utils.format_beijing(),
    }


def handle_admin_request(handler, path, query_str, body, real_ip, ctx):
    """Dispatch /api/admin/* requests. Returns True when handled."""
    auth_mgr = ctx['auth']
    mgr = ctx['mgr']
    is_post_or_del = handler.command in ('POST', 'PUT', 'PATCH', 'DELETE')
    qs = parse_qs(query_str or '')

    is_https = (handler.headers.get('X-Forwarded-Proto', '').lower() == 'https')

    # Login endpoint (public, brute-force protected)
    if path == '/api/admin/login' and handler.command == 'POST':
        payload = _read_json(body)
        supplied = str(payload.get('admin_key') or payload.get('key') or '').strip()
        if not auth_mgr.verify_admin_key(supplied):
            banned = auth_mgr.record_auth_failure(real_ip, path, 'invalid_admin_key')
            return _send_json(
                handler,
                429 if banned else 401,
                {'error': {'code': 429 if banned else 401, 'message': 'Invalid admin key' + (' (IP temporarily banned)' if banned else '')}},
            )
        sid, csrf = auth_mgr.create_session(real_ip)
        cookie = _build_session_cookie(sid, auth_mgr.session_ttl_s, is_https=is_https)
        return _send_json(handler, 200, {'ok': True, 'csrf_token': csrf}, extra_headers={'Set-Cookie': cookie})

    if path == '/api/admin/desktop-unlock' and handler.command == 'POST':
        expected = str(ctx.get('desktop_unlock_token') or '')
        payload = _read_json(body)
        supplied = str(payload.get('token') or '').strip()
        if not (ctx.get('desktop_mode') and expected and supplied and _is_direct_loopback(handler) and secrets.compare_digest(supplied, expected)):
            auth_mgr.record_auth_failure(real_ip, path, 'invalid_desktop_token')
            return _send_json(handler, 401, {'error': {'code': 401, 'message': 'Admin authentication required'}})
        info = check_admin_auth(handler, auth_mgr, real_ip, is_mutating=False)
        if info and info.get('csrf'):
            extra = {'Set-Cookie': _build_session_cookie(info['sid'], auth_mgr.session_ttl_s, is_https=False)} if info.get('sid') else None
            return _send_json(handler, 200, {'ok': True, 'csrf_token': info['csrf'], 'mode': info['mode']}, extra_headers=extra)
        sid, csrf = auth_mgr.create_session(real_ip)
        cookie = _build_session_cookie(sid, auth_mgr.session_ttl_s, is_https=False)
        return _send_json(handler, 200, {'ok': True, 'csrf_token': csrf, 'mode': 'desktop'}, extra_headers={'Set-Cookie': cookie})

    if path == '/api/admin/session' and handler.command == 'GET':
        info = check_admin_auth(handler, auth_mgr, real_ip, is_mutating=False)
        if not info and hasattr(auth_mgr, 'get_local_admin_bypass') and auth_mgr.get_local_admin_bypass() and _is_direct_loopback(handler):
            sid, csrf = auth_mgr.create_session(real_ip)
            cookie = _build_session_cookie(sid, auth_mgr.session_ttl_s, is_https=False)
            return _send_json(
                handler, 200,
                {'authenticated': True, 'csrf_token': csrf, 'mode': 'local_bypass'},
                extra_headers={'Set-Cookie': cookie},
            )
        if not info:
            return _send_json(handler, 200, {'authenticated': False, 'csrf_token': ''})
        extra = {'Set-Cookie': _build_session_cookie(info['sid'], auth_mgr.session_ttl_s, is_https=is_https)} if info.get('sid') else None
        return _send_json(handler, 200, {'authenticated': True, 'csrf_token': info.get('csrf', ''), 'mode': info['mode']}, extra_headers=extra)

    # Everything else requires valid Admin authentication
    has_explicit_bearer = handler.headers.get('Authorization', '').lower().startswith('bearer ')
    direct_loopback = _is_direct_loopback(handler)
    admin_ctx = check_admin_auth(handler, auth_mgr, real_ip, is_mutating=is_post_or_del)
    if not admin_ctx:
        # When local loopback bypass is enabled, seamlessly re-mint an expired/missing session on safe GET
        # requests (keeping CSRF required on mutating POST/DELETE and strict auth on proxied/remote access).
        if (
            not is_post_or_del
            and not has_explicit_bearer
            and path != '/api/admin/logout'
            and direct_loopback
            and hasattr(auth_mgr, 'get_local_admin_bypass')
            and auth_mgr.get_local_admin_bypass()
        ):
            sid, csrf = auth_mgr.create_session(real_ip)
            admin_ctx = {'mode': 'local_bypass', 'sid': sid, 'csrf': csrf, 'refresh_cookie': True}
        else:
            # Never count stale/missing loopback cookies toward IP bans (avoids locking out local 127.0.0.1 inference).
            if not direct_loopback or has_explicit_bearer:
                auth_mgr.record_auth_failure(real_ip, path, 'admin_auth_required')
            return _send_json(handler, 401, {'error': {'code': 401, 'message': 'Admin authentication required'}})

    if admin_ctx.get('refresh_cookie') and admin_ctx.get('sid') and path != '/api/admin/logout':
        pending_hdrs = {'Set-Cookie': _build_session_cookie(admin_ctx['sid'], auth_mgr.session_ttl_s, is_https=is_https)}
        if admin_ctx.get('csrf'):
            pending_hdrs['X-CSRF-Token'] = admin_ctx['csrf']
        handler._pending_admin_headers = pending_hdrs

    if path == '/api/admin/logout' and handler.command == 'POST':
        handler._pending_admin_headers = None
        if admin_ctx.get('sid'):
            auth_mgr.delete_session(admin_ctx['sid'])
        cookie = '%s=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' % COOKIE_NAME
        return _send_json(handler, 200, {'ok': True}, extra_headers={'Set-Cookie': cookie})

    if path == '/api/admin/state' and handler.command == 'GET':
        return _send_json(handler, 200, build_admin_state(ctx))

    if path == '/api/admin/events' and handler.command == 'GET':
        handler.send_response(200)
        handler.send_header('Content-Type', 'text/event-stream; charset=utf-8')
        handler.send_header('Cache-Control', 'no-cache')
        handler.send_header('X-Accel-Buffering', 'no')
        handler.send_header('Transfer-Encoding', 'chunked')
        for k, v in auth_mod.security_headers(is_html=False).items():
            handler.send_header(k, v)
        pending = getattr(handler, '_pending_admin_headers', None)
        if pending:
            handler._pending_admin_headers = None
            for k, v in pending.items():
                handler.send_header(k, v)
        handler.end_headers()
        shut_evt = ctx.get('shutting_down')
        try:
            handler.chunk(b'retry: 2000\n\n')
            last_digest = ''
            last_gpu_state = ''
            last_push_ts = 0.0
            last_ping_ts = time.time()
            # 1s change detection with diff push: zero JSON spam when idle, <=1s reaction on transitions
            for _ in range(600):
                if shut_evt is not None and shut_evt.is_set():
                    break
                now_ts = time.time()
                st_obj = build_admin_state(ctx)
                cur_gpu_state = str((st_obj.get('gpu') or {}).get('state') or 'off')
                digest = _state_diff_digest(st_obj)
                state_switched = (cur_gpu_state != last_gpu_state)
                # When GPU is running, coalesce smooth timer ticks to 2s; on state transitions or idle changes push immediately
                should_push = (
                    not last_digest
                    or state_switched
                    or (digest != last_digest and (cur_gpu_state == 'off' or (now_ts - last_push_ts) >= 1.9))
                )
                if should_push:
                    payload = json.dumps(st_obj, ensure_ascii=False).encode('utf-8')
                    handler.chunk(b'data: ' + payload + b'\n\n')
                    handler.wfile.flush()
                    last_digest = digest
                    last_gpu_state = cur_gpu_state
                    last_push_ts = now_ts
                    last_ping_ts = now_ts
                elif (now_ts - last_ping_ts) >= 15.0:
                    handler.chunk(b': ping\n\n')
                    handler.wfile.flush()
                    last_ping_ts = now_ts
                for _tick in range(4):
                    if shut_evt is not None and shut_evt.is_set():
                        break
                    time.sleep(0.25)
            handler.wfile.write(b'0\r\n\r\n')
        except OSError:
            pass
        handler.close_connection = True
        return

    if path == '/api/admin/up' and handler.command == 'POST':
        payload = _read_json(body)
        if payload:
            ctx['save_settings'](payload)
        ctx['start_async']()
        return _send_json(handler, 202, {'ok': True, 'state': mgr.status()})

    if path == '/api/admin/down' and handler.command == 'POST':
        payload = _read_json(body)
        reason = str(payload.get('reason') or 'admin console stop')
        mgr.request_stop(reason)
        return _send_json(handler, 202, {'ok': True, 'state': mgr.status()})

    if path == '/api/admin/extend' and handler.command == 'POST':
        payload = _read_json(body)
        mins = max(1, min(240, int(payload.get('minutes') or 30)))
        mgr.extend_idle(mins)
        return _send_json(handler, 200, {'ok': True, 'extended_minutes': mins, 'state': mgr.status()})

    if path == '/api/admin/settings' and handler.command == 'POST':
        payload = _read_json(body)
        try:
            saved = ctx['save_settings'](payload)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'settings': saved})

    if path == '/api/admin/orphans/clean' and handler.command == 'POST':
        payload = _read_json(body)
        ep = str(payload.get('endpoint') or '').strip()
        fn = ctx['clean_orphans']
        try:
            cleaned = fn(ep)
        except TypeError:
            cleaned = fn()
        return _send_json(handler, 200, {'ok': True, 'cleaned': cleaned, 'orphans': ctx['get_orphans']()})

    if path == '/api/admin/orphans/refresh' and handler.command == 'POST':
        fn = ctx.get('refresh_orphans')
        orphans = fn() if fn else ctx['get_orphans']()
        return _send_json(handler, 200, {'ok': True, 'orphans': orphans})

    if path == '/api/admin/orphans/adopt' and handler.command == 'POST':
        payload = _read_json(body)
        ep = str(payload.get('endpoint') or '').strip()
        settings_patch = payload.get('settings') if isinstance(payload.get('settings'), dict) else None
        if settings_patch is None:
            runtime_keys = ('model_gen', 'engram_mode', 'context', 'images', 'draft', 'uncensor', 'build_cache', 'idle_enabled', 'idle_min', 'max_hours')
            patch = {k: payload[k] for k in runtime_keys if k in payload}
            if patch:
                settings_patch = patch
        if mgr.state != 'off':
            return _send_json(
                handler,
                409,
                {'error': {'code': 409, 'message': '当前已有 G4 正在运行或排队中，请先取消排队或退租后再接管外部实例'}},
            )
        if settings_patch:
            try:
                ctx['save_settings'](settings_patch)
            except ValueError as exc:
                return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        adopt_fn = ctx.get('adopt_external')
        if not adopt_fn:
            return _send_json(handler, 501, {'error': {'code': 501, 'message': 'adopt_external unavailable'}})
        try:
            started = adopt_fn(ep)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        if not started:
            return _send_json(
                handler,
                409,
                {'error': {'code': 409, 'message': '当前状态无法接管外部实例，请稍后重试'}},
            )
        return _send_json(handler, 202, {'ok': True, 'state': mgr.status(), 'orphans': ctx['get_orphans']()})

    if path == '/api/admin/admin-key' and handler.command == 'GET':
        return _send_json(handler, 200, auth_mgr.get_admin_key_info(include_raw=True))

    if path == '/api/admin/admin-key/update' and handler.command == 'POST':
        payload = _read_json(body)
        action = str(payload.get('action') or '').strip().lower()
        keep_sid = admin_ctx.get('sid')
        try:
            if action == 'rotate':
                auth_mgr.rotate_admin_key(keep_sid=keep_sid)
                msg = '已随机轮换管理员密钥（旧密钥已立即失效，已写入 state/admin_key）'
            elif action == 'set':
                auth_mgr.set_admin_key(payload.get('new_key'), keep_sid=keep_sid)
                msg = '已更新自定义管理员密钥（已写入 0600 state/admin_key）'
            elif action == 'toggle_bypass':
                en = auth_mgr.set_local_admin_bypass(bool(payload.get('local_bypass')))
                msg = '已开启本机 127.0.0.1 浏览器免密直进（公网访问仍强制鉴权）' if en else '已关闭本机浏览器免密，浏览器访问需验证管理员密钥'
            else:
                return _send_json(handler, 400, {'error': {'code': 400, 'message': '未知操作: ' + action}})
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'message': msg, 'admin_key': auth_mgr.get_admin_key_info(include_raw=True)})

    if path == '/api/admin/keys' and handler.command == 'GET':
        return _send_json(handler, 200, {'keys': auth_mgr.list_client_keys(include_raw=True)})

    if path == '/api/admin/keys' and handler.command == 'POST':
        payload = _read_json(body)
        label = str(payload.get('label') or 'Client Key')
        allow_cs = bool(payload.get('allow_cold_start', False))
        rpm = int(payload.get('rpm_limit') or 60)
        created = auth_mgr.add_client_key(label=label, allow_cold_start=allow_cs, rpm_limit=rpm)
        (ctx.get('sync_vm_keys_async') or ctx['sync_vm_keys'])()
        return _send_json(handler, 201, {'ok': True, 'key': created})

    if path == '/api/admin/keys/toggle' and handler.command == 'POST':
        payload = _read_json(body)
        kid = str(payload.get('id') or '')
        updated = auth_mgr.update_client_key(
            kid,
            enabled=payload.get('enabled'),
            allow_cold_start=payload.get('allow_cold_start'),
            rpm_limit=payload.get('rpm_limit'),
            label=payload.get('label'),
        )
        if not updated:
            return _send_json(handler, 404, {'error': {'code': 404, 'message': 'key not found'}})
        (ctx.get('sync_vm_keys_async') or ctx['sync_vm_keys'])()
        return _send_json(handler, 200, {'ok': True, 'key': updated})

    if path == '/api/admin/keys/rotate' and handler.command == 'POST':
        payload = _read_json(body)
        kid = str(payload.get('id') or '')
        if kid == 'local-default' and mgr.state != 'off':
            return _send_json(
                handler,
                409,
                {'error': {'code': 409, 'message': 'G4 运行中无法轮换本机默认主密钥，请先退租或直接签发/轮换独立子密钥'}},
            )
        rotated = auth_mgr.rotate_client_key(kid)
        if not rotated:
            return _send_json(handler, 404, {'error': {'code': 404, 'message': 'key not found'}})
        if ctx.get('on_key_rotated'):
            ctx['on_key_rotated'](kid)
        (ctx.get('sync_vm_keys_async') or ctx['sync_vm_keys'])()
        return _send_json(handler, 200, {'ok': True, 'key': rotated})

    if path.startswith('/api/admin/keys/') and handler.command == 'DELETE':
        kid = path.rsplit('/', 1)[-1]
        try:
            ok = auth_mgr.delete_client_key(kid)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        if not ok:
            return _send_json(handler, 404, {'error': {'code': 404, 'message': 'key not found'}})
        (ctx.get('sync_vm_keys_async') or ctx['sync_vm_keys'])()
        return _send_json(handler, 200, {'ok': True})

    if path == '/api/admin/agents/status' and handler.command == 'GET':
        kid = str((qs.get('key_id') or ['local-default'])[0])
        endpoint_mode = str((qs.get('endpoint_mode') or ['local'])[0])
        key_rec = auth_mgr.get_client_key(kid, include_raw=True)
        raw_key = (key_rec or {}).get('raw_key', '')
        tun_st = ctx['tunnel'].status()
        local_url = 'http://%s:%d/v1' % (ctx['host'], ctx['port'])
        public_url = (tun_st['url'].rstrip('/') + '/v1') if tun_st.get('url') else ''
        active_url = public_url if (endpoint_mode == 'tunnel' and public_url) else local_url
        settings = ctx['get_settings']()
        gen = str(settings.get('model_gen', '1214'))
        ctx_win = int(settings.get('context', 262144))
        return _send_json(handler, 200, {
            'key': key_rec,
            'endpoint_mode': endpoint_mode,
            'local_url': local_url,
            'public_url': public_url,
            'active_url': active_url,
            'tunnel_running': bool(tun_st.get('running')),
            'targets': agent_export.detect_targets(ctx.get('state_dir') or auth_mgr.state_dir),
            'snippets': agent_export.build_agent_snippets(raw_key, active_url, model_gen=gen, context_window=ctx_win),
        })

    if path == '/api/admin/agents/import' and handler.command == 'POST':
        payload = _read_json(body)
        kid = str(payload.get('key_id') or 'local-default')
        target = str(payload.get('target') or '').strip().lower()
        endpoint_mode = str(payload.get('endpoint_mode') or 'local').strip().lower()
        set_default = bool(payload.get('set_default', False))
        key_rec = auth_mgr.get_client_key(kid, include_raw=True)
        if not key_rec:
            return _send_json(handler, 404, {'error': {'code': 404, 'message': '找不到指定密钥'}})
        raw_key = key_rec.get('raw_key') or ''
        if not raw_key:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': '该旧密钥仅存哈希，请先点击「轮换」生成可读明文后再导入'}})
        tun_st = ctx['tunnel'].status()
        local_url = 'http://%s:%d/v1' % (ctx['host'], ctx['port'])
        public_url = (tun_st['url'].rstrip('/') + '/v1') if tun_st.get('url') else ''
        if endpoint_mode == 'tunnel':
            if not public_url:
                return _send_json(handler, 400, {'error': {'code': 400, 'message': 'Cloudflare 公网隧道尚未启用，请先开启隧道或改用本地端点'}})
            base_url = public_url
        else:
            base_url = local_url
        settings = ctx['get_settings']()
        gen = str(settings.get('model_gen', '1214'))
        ctx_win = int(settings.get('context', 262144))
        images = bool(settings.get('images', True))
        effort = str(settings.get('effort', '50'))
        state_dir = ctx.get('state_dir') or auth_mgr.state_dir
        try:
            if target == 'dsh':
                res = agent_export.import_to_dsh(raw_key, base_url, model_gen=gen, context_window=ctx_win, images=images, set_default=set_default)
            elif target == 'codex':
                res = agent_export.import_to_codex(raw_key, base_url, model_gen=gen, set_default=set_default)
            elif target == 'opencode':
                res = agent_export.import_to_opencode(raw_key, base_url, model_gen=gen, context_window=ctx_win, images=images, effort=effort, set_default=set_default, state_dir=state_dir)
            elif target == 'continue':
                res = agent_export.import_to_continue(raw_key, base_url, model_gen=gen, context_window=ctx_win)
            else:
                return _send_json(handler, 400, {'error': {'code': 400, 'message': '不支持的目标工具: ' + target}})
        except (OSError, ValueError) as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        res['base_url'] = base_url
        return _send_json(handler, 200, res)

    if path == '/api/admin/tunnel/config' and handler.command == 'POST':
        payload = _read_json(body)
        try:
            pub = ctx['tunnel'].save_config(
                mode=payload.get('mode'),
                domain=payload.get('domain'),
                token=payload.get('token'),
                access_client_id=payload.get('access_client_id'),
            )
            if payload.get('mode') in ('gateway', 'vm'):
                ctx['save_settings']({'tunnel_mode': payload['mode']})
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'config': pub})

    if path == '/api/admin/tunnel/cloudflared/install' and handler.command == 'POST':
        try:
            res = ctx['tunnel'].install_cloudflared_async(auto_start=False)
        except (RuntimeError, OSError) as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, res)

    if path == '/api/admin/tunnel/toggle' and handler.command == 'POST':
        payload = _read_json(body)
        enable = bool(payload.get('enable'))
        mode = str(payload.get('mode') or ctx['tunnel'].load_config()['mode'])
        try:
            if not enable:
                st = ctx['tunnel'].stop_all(vmx_exec_fn=ctx['vmx_fn'] if mgr.ready() else None)
            elif mode == 'vm':
                if not mgr.ready():
                    return _send_json(handler, 409, {'error': {'code': 409, 'message': 'G4 GPU must be running before starting VM-direct tunnel'}})
                ctx['sync_vm_keys']()
                ctx['tunnel'].stop_gateway()
                st = ctx['tunnel'].start_vm(ctx['vmx_fn'])
            else:
                if hasattr(ctx['tunnel'], 'find_binary') and not ctx['tunnel'].find_binary():
                    res = ctx['tunnel'].install_cloudflared_async(
                        auto_start=True,
                        local_port=ctx['port'],
                        on_before_start=(lambda: ctx['tunnel'].stop_vm(ctx['vmx_fn']) if mgr.ready() else None),
                    )
                    return _send_json(handler, 200, res)
                ctx['tunnel'].stop_vm(ctx['vmx_fn']) if mgr.ready() else None
                st = ctx['tunnel'].start_gateway(local_port=ctx['port'])
        except (RuntimeError, OSError) as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'tunnel': st})

    if path == '/api/admin/ledger' and handler.command == 'GET':
        limit = min(500, max(1, int((qs.get('limit') or ['100'])[0])))
        bal = ctx['get_cached_balance']()
        return _send_json(handler, 200, {
            'summary': ctx['ledger'].summary(current_balance=bal),
            'sessions': ctx['ledger'].list_sessions(limit=limit),
            'requests': ctx['ledger'].recent_requests(limit=50),
        })

    if path == '/api/admin/schedules' and handler.command == 'GET':
        sch = ctx.get('scheduler')
        if not sch:
            return _send_json(handler, 503, {'error': {'code': 503, 'message': 'scheduler unavailable'}})
        return _send_json(handler, 200, sch.get_public_state(mgr_state=mgr.status().get('state', 'off')))

    if path == '/api/admin/schedules/policy' and handler.command == 'POST':
        sch = ctx.get('scheduler')
        payload = _read_json(body)
        try:
            st_out = sch.update_policy(payload)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'schedule': st_out})

    if path == '/api/admin/schedules/slot' and handler.command == 'POST':
        sch = ctx.get('scheduler')
        payload = _read_json(body)
        try:
            slot = sch.upsert_slot(payload)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'slot': slot, 'schedule': sch.get_public_state(mgr_state=mgr.status().get('state', 'off'))})

    if path.startswith('/api/admin/schedules/slot/') and path.endswith('/retry') and handler.command == 'POST':
        sch = ctx.get('scheduler')
        sid = path[len('/api/admin/schedules/slot/'):-len('/retry')].strip('/')
        if not sid or '/' in sid:
            return _send_json(handler, 404, {'error': {'code': 404, 'message': 'schedule slot not found'}})
        try:
            st_out = sch.retry_slot(sid)
        except KeyError as exc:
            return _send_json(handler, 404, {'error': {'code': 404, 'message': str(exc).strip("'")}})
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'schedule': st_out})

    if path.startswith('/api/admin/schedules/slot/') and handler.command == 'DELETE':
        sch = ctx.get('scheduler')
        sid = path.rsplit('/', 1)[-1]
        if not sch.delete_slot(sid):
            return _send_json(handler, 404, {'error': {'code': 404, 'message': 'schedule slot not found'}})
        return _send_json(handler, 200, {'ok': True, 'schedule': sch.get_public_state(mgr_state=mgr.status().get('state', 'off'))})

    if path == '/api/admin/schedules/reset-today' and handler.command == 'POST':
        sch = ctx.get('scheduler')
        return _send_json(handler, 200, {'ok': True, 'schedule': sch.reset_daily_lock()})

    if path == '/api/admin/notify/test' and handler.command == 'POST':
        payload = _read_json(body)
        notifier = ctx.get('notifier')
        if notifier is None:
            return _send_json(handler, 200, {
                'ok': True,
                'desktop_sent': False,
                'flashed': False,
                'sound_played': False,
                'message': '当前为无桌面/浏览器模式，仅显示页面内 Toast 提示',
            })
        res = notifier.notify(
            'test',
            'DeepSeek-Colab 桌面提示测试',
            '桌面通知、任务栏闪烁与提示音已连通！抢到 G4、模型就绪、异常及退租时都会自动提醒。',
            force=True,
            sound_override=payload.get('sound') if 'sound' in payload else None,
        )
        return _send_json(handler, 200, res)

    if path == '/api/admin/pushplus/config' and handler.command == 'POST':
        payload = _read_json(body)
        state_dir = ctx.get('state_dir') or auth_mgr.state_dir
        save_tok_fn = ctx.get('save_pushplus_token') or (lambda tok: pushplus_mod.save_pushplus_token(state_dir, tok))
        get_pp_st = ctx.get('get_pushplus_status') or (lambda: pushplus_mod.token_status(state_dir))
        try:
            updates = {}
            if 'enabled' in payload:
                updates['pushplus_enabled'] = bool(payload.get('enabled'))
            if 'channel' in payload:
                updates['pushplus_channel'] = pushplus_mod.normalize_channel(payload.get('channel'))
            if 'topic' in payload:
                updates['pushplus_topic'] = pushplus_mod.normalize_topic(payload.get('topic'))
            if 'webhook' in payload:
                updates['pushplus_webhook'] = pushplus_mod.normalize_webhook(payload.get('webhook'))
            if 'events' in payload:
                updates['pushplus_events'] = pushplus_mod.normalize_events(payload.get('events'))
            if payload.get('clear_token'):
                save_tok_fn('')
                if 'enabled' not in payload:
                    updates['pushplus_enabled'] = False
            elif 'token' in payload and str(payload.get('token') or '').strip():
                save_tok_fn(str(payload.get('token') or '').strip())
            if updates.get('pushplus_enabled') is True:
                cur_pp = get_pp_st() or {}
                if not cur_pp.get('configured'):
                    raise ValueError('请先填写 PushPlus Token 再开启推送')
            if updates:
                ctx['save_settings'](updates)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'pushplus': get_pp_st()})

    if path == '/api/admin/pushplus/test' and handler.command == 'POST':
        payload = _read_json(body)
        test_fn = ctx.get('test_pushplus')
        if test_fn is None:
            state_dir = ctx.get('state_dir') or auth_mgr.state_dir
            disp = pushplus_mod.PushPlusDispatcher(
                state_dir_fn=lambda: state_dir,
                get_settings_fn=ctx['get_settings'],
            )
            test_fn = disp.send_test
        res = test_fn(
            candidate_token=str(payload.get('token') or '').strip(),
            channel=payload.get('channel') if 'channel' in payload else None,
            topic=payload.get('topic') if 'topic' in payload else None,
            webhook=payload.get('webhook') if 'webhook' in payload else None,
            events=payload.get('events') if 'events' in payload else None,
        )
        return _send_json(handler, 200, res)

    if path == '/api/admin/logs' and handler.command == 'GET':
        limit = min(500, max(10, int((qs.get('limit') or ['160'])[0])))
        local_lines = ctx['read_logs'](limit)
        vm_lines = []
        if qs.get('vm', ['0'])[0] == '1' and mgr.ready():
            rc, out = ctx['vmx_fn']('tail -n 60 /content/res/timeline.txt /content/res/server.log 2>/dev/null', 25)
            if rc == 0:
                vm_lines = [time_utils.normalize_beijing_text(auth_mod.redact_secrets(l)) for l in (out or '').splitlines()[-80:]]
        ret_days = int((ctx['get_settings']() or {}).get('log_retention_days', 7))
        crashes = ctx['read_crash_reports'](20) if ctx.get('read_crash_reports') else []
        return _send_json(handler, 200, {'local': local_lines, 'vm': vm_lines, 'crashes': crashes, 'retention_days': ret_days})

    if path == '/api/admin/logs/clear' and handler.command == 'POST':
        payload = _read_json(body)
        target = str(payload.get('target') or 'local').strip().lower()
        if target not in ('local', 'security', 'all'):
            return _send_json(handler, 400, {'error': {'code': 400, 'message': 'target must be local, security, or all'}})
        res = ctx['clear_logs'](target)
        return _send_json(handler, 200, res)

    if path == '/api/admin/accel/hf-token' and handler.command == 'POST':
        payload = _read_json(body)
        raw_tok = '' if payload.get('clear') else str(payload.get('token') or '')
        save_fn = ctx.get('save_hf_token') or (lambda tok: accel_mod.save_hf_token(ctx.get('state_dir') or auth_mgr.state_dir, tok))
        try:
            hf_st = save_fn(raw_tok)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'hf': hf_st})

    if path == '/api/admin/accel/hf-token/test' and handler.command == 'POST':
        payload = _read_json(body)
        cand = str(payload.get('token') or '')
        test_fn = ctx.get('test_hf_token') or (lambda tok='': accel_mod.test_hf_token(tok, state_dir=ctx.get('state_dir') or auth_mgr.state_dir))
        res = test_fn(cand)
        return _send_json(handler, 200, res)

    if path == '/api/admin/accel/cache-url' and handler.command == 'POST':
        payload = _read_json(body)
        raw_url = '' if payload.get('clear') else str(payload.get('url') or '').strip()
        try:
            ctx['save_settings']({'build_cache_url': raw_url})
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        accel_st = ctx['get_accel_status']() if ctx.get('get_accel_status') else None
        return _send_json(handler, 200, {'ok': True, 'build_cache': (accel_st or {}).get('build_cache'), 'url': raw_url})

    if path == '/api/admin/accel/cache-url/test' and handler.command == 'POST':
        payload = _read_json(body)
        cand = str(payload.get('url') or '').strip()
        test_fn = ctx.get('test_cache_url') or (lambda url='': accel_mod.test_cache_url(url))
        res = test_fn(cand)
        return _send_json(handler, 200, res)

    if path == '/api/admin/accel/cache-upload' and handler.command == 'POST':
        ca = ctx.get('colab_auth')
        if not ca:
            return _send_json(handler, 503, {'error': {'code': 503, 'message': 'colab auth manager unavailable'}})
        accel_st = ctx['get_accel_status']() if ctx.get('get_accel_status') else {}
        bc = (accel_st or {}).get('build_cache') or {}
        cache_tgz = str(ctx.get('build_cache_tgz') or bc.get('local_path') or '').strip()
        fp = str(bc.get('expected_fp') or '').strip()
        try:
            up_res = ca.upload_build_cache_to_drive(cache_tgz, fingerprint=fp)
            share_url = str(up_res.get('share_url') or '').strip()
            ctx['save_settings']({'build_cache_url': share_url})
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        except Exception as exc:
            return _send_json(handler, 500, {'error': {'code': 500, 'message': str(exc)}})
        accel_after = ctx['get_accel_status']() if ctx.get('get_accel_status') else None
        mb = float(up_res.get('size_bytes') or 0) / (1024 * 1024)
        verb = '已更新云盘同名缓存' if up_res.get('updated_existing') else '已上传至 Google 云盘'
        return _send_json(handler, 200, {
            'ok': True,
            'url': share_url,
            'file_id': up_res.get('file_id') or '',
            'size_bytes': up_res.get('size_bytes') or 0,
            'build_cache': (accel_after or {}).get('build_cache'),
            'message': '%s（%.1f MB），已设为链接只读并自动填入保存；下次开机由 Colab 机房秒拉。' % (verb, mb),
        })

    if path == '/api/admin/colab/status' and handler.command == 'GET':
        ca = ctx.get('colab_auth')
        if not ca:
            return _send_json(handler, 503, {'error': {'code': 503, 'message': 'colab auth manager unavailable'}})
        force = str((qs.get('refresh') or ['0'])[0]).lower() in ('1', 'true', 'yes')
        st_out = ca.check_status(force=force, verify_remote=True) if force else ca.get_cached_status()
        if not force and st_out.get('state') == 'checking':
            st_out = ca.check_status(force=True, verify_remote=True)
        return _send_json(handler, 200, {'ok': True, 'colab_auth': st_out})

    if path == '/api/admin/colab/install' and handler.command == 'POST':
        ca = ctx.get('colab_auth')
        if not ca:
            return _send_json(handler, 503, {'error': {'code': 503, 'message': 'colab auth manager unavailable'}})
        try:
            res = ca.start_install_async()
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        return _send_json(handler, 202, res)

    if path == '/api/admin/colab/login/start' and handler.command == 'POST':
        ca = ctx.get('colab_auth')
        if not ca:
            return _send_json(handler, 503, {'error': {'code': 503, 'message': 'colab auth manager unavailable'}})
        payload = _read_json(body)
        want_open = bool(payload.get('open_browser', False)) and bool(
            ctx.get('desktop_mode') or real_ip in ('127.0.0.1', '::1')
        )
        try:
            res = ca.start_login(open_browser=want_open)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        except Exception as exc:
            return _send_json(handler, 500, {'error': {'code': 500, 'message': str(exc)}})
        return _send_json(handler, 200, res)

    if path == '/api/admin/colab/login/complete' and handler.command == 'POST':
        ca = ctx.get('colab_auth')
        if not ca:
            return _send_json(handler, 503, {'error': {'code': 503, 'message': 'colab auth manager unavailable'}})
        payload = _read_json(body)
        code = str(payload.get('code') or '').strip()
        flow_id = str(payload.get('flow_id') or '').strip()
        try:
            res = ca.complete_login(code, flow_id=flow_id)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        except Exception as exc:
            return _send_json(handler, 500, {'error': {'code': 500, 'message': str(exc)}})
        return _send_json(handler, 200, {'ok': True, 'colab_auth': res.get('status')})

    if path == '/api/admin/colab/logout' and handler.command == 'POST':
        ca = ctx.get('colab_auth')
        if not ca:
            return _send_json(handler, 503, {'error': {'code': 503, 'message': 'colab auth manager unavailable'}})
        res = ca.logout()
        return _send_json(handler, 200, {'ok': True, 'colab_auth': res.get('status')})

    if path == '/api/admin/colab/public-api/init' and handler.command == 'POST':
        ca = ctx.get('colab_auth')
        if not ca:
            return _send_json(handler, 503, {'error': {'code': 503, 'message': 'colab auth manager unavailable'}})
        payload = _read_json(body)
        existing_pid = str(payload.get('existing_project_id') or payload.get('quota_project') or '').strip()
        try:
            res = ca.init_public_api(existing_project_id=existing_pid)
        except ValueError as exc:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': str(exc)}})
        except Exception as exc:
            return _send_json(handler, 500, {'error': {'code': 500, 'message': str(exc)}})
        return _send_json(handler, 200, res)

    if path == '/api/admin/security' and handler.command == 'GET':
        return _send_json(handler, 200, auth_mgr.security_summary())

    if path == '/api/admin/window/show' and handler.command == 'POST':
        cb = ctx.get('on_window_show')
        if cb:
            cb()
        return _send_json(handler, 200, {'ok': True})

    if path == '/api/admin/app/close-decision' and handler.command == 'POST':
        payload = _read_json(body)
        action = str(payload.get('action') or '')
        if action not in ('tray', 'stop_exit', 'exit'):
            return _send_json(handler, 400, {'error': {'code': 400, 'message': 'invalid close action'}})
        if payload.get('remember') and action in ('tray', 'stop_exit', 'exit'):
            ctx['save_settings']({'close_action': action})
        cb = ctx.get('on_close_decision')
        if cb:
            cb(action)
        return _send_json(handler, 200, {'ok': True, 'action': action})

    if path == '/api/admin/sandbox/chat' and handler.command == 'POST':
        payload = _read_json(body)
        prompt = str(payload.get('prompt') or '').strip()
        if not prompt:
            return _send_json(handler, 400, {'error': {'code': 400, 'message': 'prompt required'}})
        if not mgr.enter():
            return _send_json(handler, 503, {'error': {'code': 503, 'message': 'GPU is not ready (current state: %s)' % mgr.state}})
        content = prompt
        img_url = payload.get('image_data_url')
        if img_url:
            content = [
                {'type': 'text', 'text': prompt},
                {'type': 'image_url', 'image_url': {'url': str(img_url)}},
            ]
        req_obj = {
            'model': str(payload.get('model') or 'ds41'),
            'stream': True,
            'max_tokens': max(16, min(16384, int(payload.get('max_tokens') or 1024))),
            'messages': [{'role': 'user', 'content': content}],
        }
        if payload.get('reasoning_effort') is not None:
            req_obj['reasoning_effort'] = payload['reasoning_effort']
        req_bytes = json.dumps(req_obj).encode('utf-8')
        t0 = time.time()
        from . import inference_queue as iq_mod
        req_id = iq_mod.make_request_id()
        q = getattr(mgr, 'queue', None)
        q_req = None
        queue_ms = 0.0
        if q is not None:
            q_req = iq_mod.InferenceRequest(
                request_id=req_id,
                key_id='admin-sandbox',
                model=req_obj['model'],
                path='/api/admin/sandbox/chat',
                stream=True,
            )
            client_sock = getattr(handler, 'connection', None)
            q_status, q_info = q.acquire(
                q_req,
                check_cancelled_fn=lambda: iq_mod.is_client_socket_disconnected(client_sock),
                poll_interval=0.2,
            )
            if q_status == 'full':
                mgr.leave(served=0)
                ctx['ledger'].record_request(
                    'admin-sandbox', req_obj['model'], '/api/admin/sandbox/chat',
                    time.time() - t0, 429, outcome='queue_full', cancel_reason='queue_full', request_id=req_id,
                )
                return _send_json(
                    handler, 429,
                    {'error': {'code': 429, 'message': 'Inference queue is full; please retry shortly'}},
                    extra_headers={'Retry-After': str(max(5, int(q_info or 10))), 'X-Request-Id': req_id},
                )
            if q_status == 'timeout':
                mgr.leave(served=0)
                ctx['ledger'].record_request(
                    'admin-sandbox', req_obj['model'], '/api/admin/sandbox/chat',
                    time.time() - t0, 504, outcome='queue_timeout', cancel_reason='queue_timeout', request_id=req_id,
                )
                return _send_json(
                    handler, 504,
                    {'error': {'code': 504, 'message': 'Timed out waiting in inference queue'}},
                    extra_headers={'X-Request-Id': req_id},
                )
            if q_status == 'cancelled':
                mgr.leave(served=0)
                ctx['ledger'].record_request(
                    'admin-sandbox', req_obj['model'], '/api/admin/sandbox/chat',
                    time.time() - t0, 499, outcome='client_cancelled', cancel_reason=str(q_info or 'cancelled'), request_id=req_id,
                )
                handler.close_connection = True
                return
            queue_ms = float(q_info or 0.0)
        outcome = 'ok'
        cancel_reason = ''
        status_code = 502
        ttft_ms = None
        t_up = time.time()
        try:
            conn = http.client.HTTPConnection('127.0.0.1', mgr.port, timeout=1800)
            conn.connect()
            up_sock = conn.sock
            conn.request(
                'POST',
                '/v1/chat/completions',
                body=req_bytes,
                headers={
                    'Authorization': 'Bearer ' + ctx['master_key'](),
                    'Content-Type': 'application/json',
                    'X-Request-Id': req_id,
                },
            )
            resp = conn.getresponse()
            status_code = resp.status
            outcome = 'ok' if resp.status < 400 else 'upstream_error'
            handler.send_response(200 if resp.status == 200 else resp.status)
            handler.send_header('Content-Type', 'text/event-stream; charset=utf-8')
            handler.send_header('Cache-Control', 'no-cache')
            handler.send_header('X-Accel-Buffering', 'no')
            handler.send_header('Transfer-Encoding', 'chunked')
            handler.send_header('X-Request-Id', req_id)
            for k, v in auth_mod.security_headers(is_html=False).items():
                handler.send_header(k, v)
            handler.end_headers()
            try:
                while True:
                    chunk = resp.read1(65536) if hasattr(resp, 'read1') else resp.read(65536)
                    if not chunk:
                        break
                    if ttft_ms is None:
                        ttft_ms = round((time.time() - t_up) * 1000.0, 1)
                        if q is not None and q_req is not None:
                            q.mark_streaming(q_req)
                    handler.chunk(chunk)
                handler.wfile.write(b'0\r\n\r\n')
            except OSError:
                outcome = 'client_cancelled'
                status_code = 499
                cancel_reason = 'client_disconnected'
                handler.close_connection = True
                if up_sock is not None:
                    try:
                        up_sock.shutdown(2)
                    except OSError:
                        pass
                    try:
                        up_sock.close()
                    except OSError:
                        pass
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
                conn.close()
        except OSError:
            outcome = 'tunnel_error'
            status_code = 502
            cancel_reason = 'upstream_disconnected'
            handler.close_connection = True
        finally:
            if q is not None and q_req is not None:
                q.release(q_req, outcome=outcome, queue_ms=queue_ms, ttft_ms=ttft_ms)
            ctx['ledger'].record_request(
                'admin-sandbox', req_obj['model'], '/api/admin/sandbox/chat',
                time.time() - t0, status_code, ttft_ms=ttft_ms,
                queue_ms=queue_ms, outcome=outcome, cancel_reason=cancel_reason, request_id=req_id,
            )
            mgr.leave(served=1 if outcome == 'ok' else 0)
        return

    return _send_json(handler, 404, {'error': {'code': 404, 'message': 'unknown admin endpoint'}})
