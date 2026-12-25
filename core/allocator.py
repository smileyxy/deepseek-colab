"""Zero-risk official OAuth2 G4 auto-allocator with HTTP 412 triage & idempotent notebook_hash.

Strictly uses google-colab-cli official APIs (never browser clicking or anti-bot bypasses).
When colab_cli is installed in an isolated venv (e.g. uv tool or standalone app venv),
this module can run its allocation core inside that interpreter via JSON stdout, or fall
back cleanly to CLI subprocess calls (`colab --auth oauth2 new -s ... --gpu G4`).
"""
import datetime as dt
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
import uuid

CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)


def _win_no_window_flags():
    return CREATE_NO_WINDOW if os.name == 'nt' else 0


VALID_BACKOFF_PROFILES = ('fast', 'balanced', 'gentle', 'standard')


class AllocationError(Exception):
    def __init__(self, message, code=1, safe_to_clear_nbh=False):
        super().__init__(message)
        self.code = code
        self.safe_to_clear_nbh = bool(safe_to_clear_nbh)


def find_colab_python(colab_exe=None):
    """Locate the Python interpreter hosting google-colab-cli, if distinct from sys.executable."""
    try:
        import colab_cli  # noqa: F401
        return sys.executable
    except ImportError:
        pass
    candidates = []
    env_py = os.environ.get('LLM_COLAB_PYTHON')
    if env_py:
        candidates.append(env_py)
    colab_exe = colab_exe or shutil.which('colab')
    if colab_exe and os.path.exists(colab_exe):
        base_dir = os.path.dirname(os.path.abspath(colab_exe))
        candidates.extend([
            os.path.join(base_dir, 'python.exe'),
            os.path.join(base_dir, 'python'),
            os.path.join(os.path.dirname(base_dir), 'app', 'google-colab-cli', 'Scripts', 'python.exe'),
        ])
    candidates.extend([
        os.path.join(os.path.expanduser('~'), '.local', 'share', 'uv', 'tools', 'google-colab-cli', 'bin', 'python'),
        os.path.join(os.path.expanduser('~'), '.local', 'share', 'uv', 'tools', 'google-colab-cli', 'Scripts', 'python.exe'),
    ])
    for cand in candidates:
        if cand and os.path.exists(cand):
            return cand
    return None


def find_inaccessible_colab_locks(config_dir=None):
    """Detect Windows colab-cli .lock files blocked by elevated Administrators ACL (WinError 5).

    Ignores WinError 32 (active sharing violation).
    """
    if os.name != 'nt':
        return []
    base = config_dir or os.path.join(os.path.expanduser('~'), '.config', 'colab-cli')
    base = os.path.realpath(base)
    blocked = []
    for name in ('sessions.json.lock', 'settings.json.lock'):
        lp = os.path.join(base, name)
        if not os.path.exists(lp):
            continue
        try:
            with open(lp, 'rb'):
                pass
        except PermissionError as exc:
            if getattr(exc, 'winerror', None) != 32:
                blocked.append(lp)
        except OSError:
            pass
    return blocked


def _acc_value(obj):
    raw = getattr(obj, 'accelerator', None)
    return str(getattr(raw, 'value', raw) or '').upper()


def _safe_unassign(client, endpoints, log_fn, runtime_names=None):
    rt_map = dict(runtime_names or {})
    for ep in list(endpoints):
        rt = rt_map.get(ep) or ''
        try:
            if rt:
                try:
                    client.unassign(ep, runtime_name=rt)
                except TypeError:
                    client.unassign(ep)
            else:
                client.unassign(ep)
            log_fn('allocator: unassigned endpoint %s%s' % (ep, (' (%s)' % rt) if rt else ''))
        except Exception as exc:
            log_fn('allocator warn: unassign %s failed: %r' % (ep, exc))


def _write_nbh_file(nbh_file, session, u, op_name='', runtime_id=''):
    parent = os.path.dirname(os.path.abspath(nbh_file))
    os.makedirs(parent, exist_ok=True)
    tmp = '%s.%d.tmp' % (nbh_file, os.getpid())
    payload = {'session': session, 'nbh': str(u), 'updated_at': time.time()}
    if op_name:
        payload['op_name'] = str(op_name)
    if runtime_id:
        payload['runtime_id'] = str(runtime_id)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
    fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(json.dumps(payload).encode('utf-8'))
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, nbh_file)


def load_nbh_record(nbh_file, session, max_age_s=7200.0, clock_fn=time.time):
    """Load persisted (nbh_uuid, pending_op_name) for `session`, minting fresh UUID if expired."""
    if nbh_file and os.path.isfile(nbh_file):
        try:
            with open(nbh_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get('session') == session and data.get('nbh'):
                upd = data.get('updated_at')
                expired = (
                    max_age_s is not None
                    and upd is not None
                    and (float(clock_fn()) - float(upd)) > float(max_age_s)
                )
                if not expired:
                    u = uuid.UUID(str(data['nbh']))
                    op_name = str(data.get('op_name') or '').strip()
                    rt_id = str(data.get('runtime_id') or '').strip()
                    try:
                        _write_nbh_file(nbh_file, session, u, op_name=op_name, runtime_id=rt_id)
                    except OSError:
                        pass
                    return u, op_name
        except (OSError, ValueError, TypeError):
            pass
    u = uuid.uuid4()
    if nbh_file:
        try:
            _write_nbh_file(nbh_file, session, u)
        except OSError:
            pass
    return u, ''


def load_or_create_nbh(nbh_file, session, max_age_s=7200.0, clock_fn=time.time):
    """Return persisted notebook_hash UUID for `session` so retries in the same round reuse one ID.

    Automatically mints a fresh UUID if the previous round ended and sat idle longer than `max_age_s`.
    """
    u, _ = load_nbh_record(nbh_file, session, max_age_s=max_age_s, clock_fn=clock_fn)
    return u


def rotate_nbh(nbh_file, session):
    """Mint and persist a fresh notebook_hash ONLY after an explicit downgrade unassign."""
    u = uuid.uuid4()
    if nbh_file:
        try:
            _write_nbh_file(nbh_file, session, u)
        except OSError:
            pass
    return u


def clear_persisted_nbh(nbh_file_or_dir):
    """Remove persisted notebook_hash once a real allocated VM is confirmed stopped."""
    if not nbh_file_or_dir:
        return
    path = os.path.join(nbh_file_or_dir, 'allocator_nbh.json') if os.path.isdir(nbh_file_or_dir) else nbh_file_or_dir
    try:
        os.remove(path)
    except OSError:
        pass


def _parse_vram_result(raw):
    """Normalize structured or legacy verify_vram_fn result into ('ok'|'downgrade'|'inconclusive', info_str).

    NEVER regex-parses free-form error text: only an explicit structured status=='downgrade'
    (dict or 3-tuple) is classified as a confirmed hardware downgrade eligible for unassign.
    """
    if isinstance(raw, dict):
        status = str(raw.get('status') or '').strip().lower()
        info = str(raw.get('info') or raw.get('message') or '')
        if status == 'ok':
            return 'ok', info
        if status == 'downgrade':
            return 'downgrade', info
        return 'inconclusive', info
    if isinstance(raw, (tuple, list)):
        if len(raw) >= 3:
            ok, info, kind = raw[0], str(raw[1] or ''), str(raw[2] or '').strip().lower()
            if ok:
                return 'ok', info
            if kind == 'downgrade':
                return 'downgrade', info
            return 'inconclusive', info
        if len(raw) == 2:
            ok, info = raw[0], str(raw[1] or '')
            return ('ok', info) if ok else ('inconclusive', info)
    return 'inconclusive', str(raw or '')


def parse_retry_after(value, now_ts=None):
    """Parse HTTP Retry-After header (delta-seconds or RFC 7231 HTTP-date) into non-negative seconds."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return max(0.0, v) if v >= 0 else None
    text = str(value).strip()
    if not text:
        return None
    try:
        v = float(text)
        return max(0.0, v) if v >= 0 else None
    except ValueError:
        pass
    try:
        from email.utils import parsedate_to_datetime
        target = parsedate_to_datetime(text)
        if target is None:
            return None
        if target.tzinfo is None:
            target = target.replace(tzinfo=dt.timezone.utc)
        now = float(now_ts) if now_ts is not None else time.time()
        return max(0.0, target.timestamp() - now)
    except (TypeError, ValueError, OverflowError):
        return None


def jitter_delay(
    attempt,
    base_schedule=(20.0, 30.0, 45.0),
    retry_after=None,
    rng=random.uniform,
    backoff_profile='standard',
    is_rate_limited=False,
    consecutive_503=0,
    now_ts=None,
):
    """Decorrelated jitter backoff honoring full server Retry-After (seconds or HTTP-date) & 503 relaxation."""
    profile = str(backoff_profile or 'standard').strip().lower()
    c503 = max(0, int(consecutive_503 or 0))
    ra = parse_retry_after(retry_after, now_ts=now_ts)

    if profile == 'gentle':
        if c503 > 10:
            delay = 210.0 + rng(-30.0, 30.0)
        elif c503 > 5:
            delay = 150.0 + rng(-30.0, 30.0)
        else:
            delay = (45.0 + rng(-10.0, 10.0)) if attempt <= 2 else (120.0 + rng(-30.0, 30.0))
        if is_rate_limited:
            delay = max(delay, 90.0 + rng(0.0, 30.0))
        if ra is not None and ra > 0:
            delay = max(delay, ra + rng(0.0, 3.0))
        return max(30.0, delay)

    if profile == 'fast':
        if is_rate_limited:
            delay = 60.0 + rng(0.0, 30.0)
        elif c503 > 20:
            delay = 37.5 + rng(-7.5, 7.5)
        elif c503 > 10:
            delay = 22.5 + rng(-7.5, 7.5)
        else:
            delay = 11.5 + rng(-3.5, 3.5)
        if ra is not None and ra > 0:
            delay = max(delay, ra + rng(0.0, 3.0))
        return max(60.0 if is_rate_limited else 6.0, delay)

    if profile == 'balanced':
        if is_rate_limited:
            delay = 60.0 + rng(0.0, 30.0)
        elif c503 > 15:
            delay = 75.0 + rng(-15.0, 15.0)
        elif c503 > 6:
            delay = 47.5 + rng(-12.5, 12.5)
        else:
            delay = 27.5 + rng(-7.5, 7.5)
        if ra is not None and ra > 0:
            delay = max(delay, ra + rng(0.0, 3.0))
        return max(60.0 if is_rate_limited else 15.0, delay)

    if c503 > 10:
        delay = 105.0 + rng(-15.0, 15.0)
    elif c503 > 4:
        delay = 75.0 + rng(-15.0, 15.0)
    else:
        base = base_schedule[min(max(0, attempt - 1), len(base_schedule) - 1)]
        delay = max(5.0, base + rng(-4.0, 6.0))
    if is_rate_limited:
        delay = max(delay, 60.0 + rng(0.0, 20.0))
    if ra is not None and ra > 0:
        delay = max(delay, ra + rng(0.0, 3.0))
    return max(5.0, delay)


def _extract_retry_after(exc):
    resp = getattr(exc, 'response', None)
    headers = getattr(resp, 'headers', None) if resp is not None else None
    if not headers:
        return None
    return headers.get('Retry-After') or headers.get('retry-after')


def _extract_error_snippet(exc, max_len=140):
    """Extract a concise, secret-redacted error body snippet for 503/429 diagnostics."""
    import html as _html

    raw = getattr(exc, 'response_body', None)
    if not raw:
        resp = getattr(exc, 'response', None)
        raw = getattr(resp, 'text', None) if resp is not None else None
    text = str(raw or '').strip()
    if text.startswith(")]}'"):
        text = text.split('\n', 1)[-1].strip()
    if not text:
        return ''
    if text.lstrip().lower().startswith(('<!doctype', '<html')):
        text = re.sub(r'(?is)<(script|style)\b[^>]*>.*?</\1>', ' ', text)
        text = re.sub(r'(?s)<[^>]+>', ' ', text)
        text = _html.unescape(text)
    text = ' '.join(text.split())
    text = re.sub(r'(?i)(bearer\s+|token["\'=:\s]+)[A-Za-z0-9._~+/=-]{8,}', r'\1<REDACTED>', text)
    if len(text) > max_len:
        text = text[:max_len - 1] + '…'
    return text


def grab_with_client(
    session,
    state_obj,
    gpu='G4',
    min_balance=5.0,
    queue_timeout_s=1800.0,
    no_wait=False,
    verify_vram_fn=None,
    cancel_event=None,
    sleep_fn=time.sleep,
    clock_fn=time.time,
    log_fn=None,
    status_fn=None,
    rng=random.uniform,
    backoff_profile='standard',
    nbh_file=None,
    # Injectable class overrides for clean offline unit tests
    exc_too_many=None,
    exc_request=None,
    exc_timeout=None,
    exc_conn=None,
    status_code_fn=None,
    accelerator_enum=None,
    variant_enum=None,
    shape_enum=None,
    resolve_shape_fn=None,
    session_state_cls=None,
    post_resp_cls=None,
):
    """Testable idempotent G4 allocator core using official colab_cli Client & Store.

    Returns dict: {'ok': bool, 'adopted': bool, 'endpoint': str, 'balance': float|None,
                   'vram_info': str, 'attempts': int, 'nbh_history': list[str]}
    """
    log = log_fn or (lambda msg: None)
    on_status = status_fn or (lambda msg: None)
    gpu = gpu.upper()

    if exc_too_many is None:
        from colab_cli.client import (
            Accelerator as _Acc,
            ColabRequestError as _ReqErr,
            PostAssignmentResponse as _PostResp,
            Shape as _Shape,
            TooManyAssignmentsError as _TooMany,
            Variant as _Var,
            resolve_assign_shape as _resolve_shape,
        )
        from colab_cli.state import SessionState as _SessState
        from colab_cli.utils import get_status_code as _get_code
        import requests
        exc_too_many = _TooMany
        exc_request = _ReqErr
        exc_timeout = requests.exceptions.Timeout
        exc_conn = requests.exceptions.ConnectionError
        status_code_fn = _get_code
        accelerator_enum = _Acc
        variant_enum = _Var
        shape_enum = _Shape
        resolve_shape_fn = _resolve_shape
        session_state_cls = _SessState
        post_resp_cls = _PostResp

    target_acc = getattr(accelerator_enum, gpu, None)
    if target_acc is None or _acc_value(type('T', (), {'accelerator': target_acc})()) == 'NONE':
        raise AllocationError('unsupported GPU tier: %s' % gpu, code=1)

    # 1. Balance gate
    balance = None
    try:
        info = state_obj.client.get_consumption_user_info()
        balance = float(getattr(info, 'paid_compute_units_balance', 0.0))
        if gpu in ('G4', 'A100', 'H100') and balance < float(min_balance):
            raise AllocationError(
                'Colab balance %.2f CU is below minimum %.2f CU' % (balance, min_balance),
                code=2,
            )
    except AllocationError:
        raise
    except Exception as exc:
        log('allocator warn: could not read balance (%r), continuing' % exc)

    # 2. Sync existing sessions and adopt matching live G4
    local_sessions, assignments = state_obj.sync_sessions()
    baseline_endpoints = {a.endpoint for a in assignments}
    assignment_by_ep = {a.endpoint: a for a in assignments}

    if session in local_sessions:
        existing = local_sessions[session]
        live = assignment_by_ep.get(getattr(existing, 'endpoint', ''))
        existing_acc = _acc_value(live or existing)
        if existing_acc == gpu:
            log('allocator: adopting live %s session [%s]' % (gpu, session))
            return {
                'ok': True,
                'adopted': True,
                'endpoint': getattr(existing, 'endpoint', ''),
                'runtime_name': getattr(live, 'name', '') or getattr(existing, 'runtime_name', '') or '',
                'balance': balance,
                'vram_info': gpu,
                'attempts': 0,
                'nbh_history': [],
            }
        raise AllocationError(
            'session [%s] exists with %s (not %s); stop it first' % (session, existing_acc or 'UNKNOWN', gpu),
            code=3,
        )

    for a in assignments:
        if _acc_value(a) == gpu:
            raise AllocationError(
                'account already has an active %s instance (%s); skipping duplicate assign' % (gpu, getattr(a, 'endpoint', '?')),
                code=4,
            )

    shape = resolve_shape_fn(target_acc, high_mem=False)
    start_t = clock_fn()
    deadline = start_t + (0.0 if no_wait else max(0.0, float(queue_timeout_s)))
    attempt = 0
    consecutive_503 = 0
    if nbh_file:
        nbh, active_op_name = load_nbh_record(nbh_file, session)
    else:
        nbh, active_op_name = uuid.uuid4(), ''
    nbh_history = []
    last_timeout_err = None

    def _persist_op(op_name, rt_name=''):
        nonlocal active_op_name
        active_op_name = str(op_name or '').strip()
        if nbh_file:
            try:
                _write_nbh_file(nbh_file, session, nbh, op_name=active_op_name, runtime_id=rt_name)
            except OSError:
                pass

    def _cancelled():
        return cancel_event is not None and cancel_event.is_set()

    def _sleep(delay):
        if cancel_event is not None and sleep_fn is time.sleep:
            cancel_event.wait(max(0.0, float(delay)))
        else:
            sleep_fn(delay)

    def _past_deadline(extra_s=0.0):
        return bool(no_wait or (clock_fn() + float(extra_s)) >= deadline)

    def _inspect_after_cancel():
        """Read-only post-cancel cloud & Public API LRO check. NEVER calls unassign() on any cloud GPU."""
        # If a Public API LRO is in flight, try best-effort LRO cancel and verify whether it is actually done.
        # NEVER clear persisted nbh/op_name while the cloud LRO is still running (done=False)!
        if active_op_name and getattr(state_obj.client, 'use_public_api', False):
            cancel_fn = getattr(state_obj.client, 'cancel_operation', None)
            get_op_fn = getattr(state_obj.client, 'get_operation', None)
            if callable(cancel_fn):
                try:
                    cancel_fn(active_op_name)
                except Exception:
                    pass
            if callable(get_op_fn):
                try:
                    op_chk = get_op_fn(active_op_name)
                    if not isinstance(op_chk, dict) or not op_chk.get('done'):
                        log('allocator: Public API LRO %s still running after cancel; preserving nbh/op for reconciliation' % active_op_name)
                        return False
                    if not op_chk.get('error'):
                        log('allocator: Public API LRO %s completed cleanly during cancel; preserving runtime for adoption' % active_op_name)
                        return False
                    # Terminal error confirmed on LRO -> clear op_name and fall through to runtime list check
                    _persist_op('')
                except Exception as exc:
                    log('allocator warn: post-cancel LRO check failed (%r); preserving nbh/op' % exc)
                    return False
        try:
            cur_list = state_obj.client.list_assignments()
            new_eps = [a for a in cur_list if a.endpoint not in baseline_endpoints]
            for a in new_eps:
                if _acc_value(a) == gpu:
                    log('allocator: cancel preserved cloud %s (%s) without unassigning' % (gpu, a.endpoint))
            return len(new_eps) == 0
        except Exception as exc:
            log('allocator warn: post-cancel cloud check failed: %r' % exc)
            return False

    try:
        while True:
            if _cancelled():
                safe_clear = _inspect_after_cancel()
                raise AllocationError('allocation cancelled', code=130, safe_to_clear_nbh=safe_clear)
            if attempt > 0 and _past_deadline():
                raise last_timeout_err or AllocationError(
                    'allocation deadline reached after %ds' % int(max(0.0, clock_fn() - start_t)),
                    code=7,
                )
            attempt += 1
            res = None
            if attempt >= 2:
                try:
                    ls2, ca2 = state_obj.sync_sessions()
                except Exception as exc:
                    # Fail-closed: NEVER blindly call assign() when cloud state cannot be confirmed.
                    delay = jitter_delay(
                        attempt, rng=rng, backoff_profile=backoff_profile,
                        consecutive_503=consecutive_503, now_ts=clock_fn(),
                    )
                    err_obj = AllocationError('pre-retry cloud sync failed: %s' % exc, code=8)
                    if _past_deadline(delay):
                        raise err_obj
                    last_timeout_err = err_obj
                    on_status('cloud sync check failed, keeping request id %s, retry in %.0fs' % (nbh.hex[:8], delay))
                    log('allocator warn: pre-retry sync failed (%r), skipping assign and retrying in %.0fs' % (exc, delay))
                    _sleep(delay)
                    continue
                if session in ls2:
                    ex2 = ls2[session]
                    live2 = {x.endpoint: x for x in ca2}.get(getattr(ex2, 'endpoint', ''))
                    if _acc_value(live2 or ex2) == gpu:
                        log('allocator: pre-retry check adopted live %s session [%s]' % (gpu, session))
                        return {
                            'ok': True,
                            'adopted': True,
                            'endpoint': getattr(ex2, 'endpoint', ''),
                            'runtime_name': getattr(live2, 'name', '') or getattr(ex2, 'runtime_name', '') or '',
                            'balance': balance,
                            'vram_info': gpu,
                            'attempts': attempt - 1,
                            'nbh_history': nbh_history,
                        }
                cloud_gpus = [a for a in ca2 if _acc_value(a) == gpu]
                if cloud_gpus:
                    # Prove server-side ownership via GET /tun/m/assign?nbh=<OUR_NBH>.
                    # NEVER blindly hijack an external/web-created G4!
                    owned_res = None
                    get_assign_fn = getattr(state_obj.client, '_get_assignment', None)
                    if callable(get_assign_fn):
                        try:
                            chk = get_assign_fn(
                                nbh,
                                variant=variant_enum.GPU,
                                accelerator=target_acc,
                                shape=shape,
                            )
                            chk_ep = getattr(chk, 'endpoint', None)
                            if chk_ep and any(a.endpoint == chk_ep for a in cloud_gpus):
                                owned_res = chk
                        except Exception as chk_exc:
                            log('allocator warn: nbh ownership check failed (%r), treating cloud %s as external' % (chk_exc, gpu))
                    if owned_res is not None:
                        res = owned_res
                        nbh_history.append(str(nbh))
                        log('allocator: server confirmed nbh=%s owns %s endpoint %s, recovering cleanly' % (nbh.hex[:8], gpu, owned_res.endpoint))
                    else:
                        raise AllocationError(
                            'account already has an active %s instance (%s); skipping duplicate assign' % (gpu, getattr(cloud_gpus[0], 'endpoint', '?')),
                            code=4,
                        )
                if res is None and _past_deadline():
                    raise last_timeout_err or AllocationError(
                        'allocation deadline reached after %ds' % int(max(0.0, clock_fn() - start_t)),
                        code=7,
                    )
            if res is None:
                nbh_history.append(str(nbh))
                on_status('requesting %s (attempt #%d, waited %ds)' % (gpu, attempt, int(clock_fn() - start_t)))
                try:
                    assign_kw = {
                        'variant': variant_enum.GPU,
                        'accelerator': target_acc,
                        'shape': shape,
                    }
                    if getattr(state_obj.client, 'use_public_api', False):
                        pub_kw = dict(assign_kw)
                        if cancel_event is not None:
                            pub_kw['cancel_event'] = cancel_event
                        pub_kw['on_operation'] = _persist_op
                        if active_op_name:
                            pub_kw['resume_op_name'] = active_op_name
                        try:
                            res = state_obj.client.assign(nbh, **pub_kw)
                        except TypeError:
                            # Fallback for test doubles or future native CLI without extra kwargs
                            if cancel_event is not None:
                                try:
                                    res = state_obj.client.assign(nbh, cancel_event=cancel_event, **assign_kw)
                                except TypeError:
                                    res = state_obj.client.assign(nbh, **assign_kw)
                            else:
                                res = state_obj.client.assign(nbh, **assign_kw)
                    else:
                        res = state_obj.client.assign(nbh, **assign_kw)
                    _persist_op('')
                except InterruptedError as int_exc:
                    op_from_exc = getattr(int_exc, 'op_name', '')
                    if op_from_exc and not active_op_name:
                        _persist_op(op_from_exc, getattr(int_exc, 'runtime_id', ''))
                    safe_clear = _inspect_after_cancel()
                    raise AllocationError('allocation cancelled', code=130, safe_to_clear_nbh=safe_clear)
                except exc_too_many:
                    _persist_op('')
                    consecutive_503 = 0
                    cur_list = state_obj.client.list_assignments()
                    blocking = [
                        a for a in cur_list
                        if getattr(getattr(a, 'variant', None), 'name', '') != 'DEFAULT'
                    ]
                    if blocking:
                        desc = ', '.join('%s(%s)' % (_acc_value(a), a.endpoint) for a in blocking)
                        raise AllocationError(
                            'account already has active GPU/TPU quota occupied (HTTP 412): %s' % desc,
                            code=4,
                        )
                    # Keep identical nbh within the same grab round for GET /tun/m/assign idempotency
                    delay = jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile, now_ts=clock_fn())
                    err_obj = AllocationError('no %s free (HTTP 412 stockout) after %ds' % (gpu, int(clock_fn() - start_t)), code=5, safe_to_clear_nbh=True)
                    if _past_deadline(delay):
                        raise err_obj
                    last_timeout_err = err_obj
                    on_status('%s temporarily out of stock, keeping request id %s, retrying in %.0fs (attempt #%d)' % (gpu, nbh.hex[:8], delay, attempt))
                    log('allocator: %s 412 stockout (0 cloud leaks), preserving nbh=%s, retry in %.0fs' % (gpu, nbh.hex[:8], delay))
                    _sleep(delay)
                    continue
                except exc_request as exc:
                    code = status_code_fn(exc) if status_code_fn else getattr(exc, 'status_code', None)
                    if code == 400:
                        raise AllocationError('no entitlement or quota for %s (HTTP 400)' % gpu, code=6, safe_to_clear_nbh=True)
                    if code in (401, 403):
                        snippet = _extract_error_snippet(exc)
                        note = (' | ' + snippet) if snippet else ''
                        raise AllocationError(
                            'Colab API 鉴权或配额项目受拒 (HTTP %s)%s — 请检查登录授权或「一键开通 Public API」' % (code, note),
                            code=6,
                            safe_to_clear_nbh=True,
                        )
                    if code in (429, 500, 502, 503, 504):
                        snippet = _extract_error_snippet(exc)
                        note = (' | ' + snippet) if snippet else ''
                        is_rl = (code == 429)
                        if is_rl:
                            consecutive_503 = 0
                        else:
                            consecutive_503 += 1
                        delay = jitter_delay(
                            attempt,
                            retry_after=_extract_retry_after(exc),
                            rng=rng,
                            backoff_profile=backoff_profile,
                            is_rate_limited=is_rl,
                            consecutive_503=(0 if is_rl else consecutive_503),
                            now_ts=clock_fn(),
                        )
                        if _past_deadline(delay):
                            safe_clear_429 = False
                            if is_rl:
                                try:
                                    cur_list = state_obj.client.list_assignments()
                                    safe_clear_429 = not any(a.endpoint not in baseline_endpoints for a in cur_list)
                                except Exception:
                                    safe_clear_429 = False
                            raise AllocationError(
                                'Colab returned HTTP %s until timeout%s' % (code, note),
                                code=7,
                                # Treat 500/502/503/504 as uncertain POSTs (matching colab_cli): keep nbh for GET reconciliation
                                safe_to_clear_nbh=safe_clear_429,
                            )
                        if code != 504:
                            _persist_op('')
                        if nbh_file:
                            try:
                                _write_nbh_file(nbh_file, session, nbh, op_name=(active_op_name if code == 504 else ''))
                            except OSError:
                                pass
                        last_timeout_err = AllocationError(
                            'Colab returned HTTP %s until timeout%s' % (code, note),
                            code=7,
                            safe_to_clear_nbh=False,
                        )
                        on_status('Colab HTTP %s%s, keeping request id %s, retry in %.0fs' % (code, ' (rate limit)' if is_rl else '', nbh.hex[:8], delay))
                        log('allocator: HTTP %s%s, preserving nbh=%s, retry in %.0fs%s' % (code, ' rate-limited' if is_rl else '', nbh.hex[:8], delay, note))
                        _sleep(delay)
                        continue
                    else:
                        raise
                except (exc_timeout, exc_conn) as exc:
                    consecutive_503 = 0
                    delay = jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile, now_ts=clock_fn())
                    err_obj = AllocationError('allocation network error after timeout: %s' % exc, code=8)
                    if _past_deadline(delay):
                        raise err_obj
                    # KEEP identical nbh across timeout/drop so server can return silently created VM!
                    if nbh_file:
                        try:
                            _write_nbh_file(nbh_file, session, nbh)
                        except OSError:
                            pass
                    last_timeout_err = err_obj
                    on_status('network timeout, keeping request id %s, retry in %.0fs' % (nbh.hex[:8], delay))
                    log('allocator: timeout (%r), preserving nbh=%s, retry in %.0fs' % (exc, nbh.hex[:8], delay))
                    _sleep(delay)
                    continue

            if res is None:
                continue
            consecutive_503 = 0

            assigned_ep = res.endpoint
            assigned_rt_name = str(getattr(res, 'runtime_name', '') or getattr(res, 'name', '') or '')
            assigned_acc = _acc_value(res)
            if not assigned_acc:
                try:
                    for a in state_obj.client.list_assignments():
                        if a.endpoint == assigned_ep or (assigned_rt_name and getattr(a, 'name', '') == assigned_rt_name):
                            assigned_acc = _acc_value(a)
                            if not assigned_rt_name:
                                assigned_rt_name = str(getattr(a, 'name', '') or '')
                            break
                except Exception:
                    pass

            if assigned_acc and assigned_acc != gpu:
                log('allocator: downgrade detected (%s != %s), unassigning %s immediately' % (assigned_acc, gpu, assigned_ep))
                _safe_unassign(state_obj.client, {assigned_ep}, log, runtime_names={assigned_ep: assigned_rt_name})
                nbh = rotate_nbh(nbh_file, session) if nbh_file else uuid.uuid4()
                delay = jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile, now_ts=clock_fn())
                err_obj = AllocationError('received downgraded GPU %s instead of %s' % (assigned_acc, gpu), code=9)
                if _past_deadline(delay):
                    raise err_obj
                last_timeout_err = err_obj
                _sleep(delay)
                continue

            # Persist SessionState matching google-colab-cli schema
            if post_resp_cls and isinstance(res, post_resp_cls):
                token = res.runtime_proxy_info.token
                url = res.runtime_proxy_info.url
                exp_at = res.runtime_proxy_info.expires_at()
            else:
                rpi = getattr(res, 'runtime_proxy_info', None)
                token = rpi.token if rpi else getattr(res, 'runtime_proxy_token', '')
                url = rpi.url if rpi else ''
                exp_at = rpi.expires_at() if (rpi and hasattr(rpi, 'expires_at')) else (
                    dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)
                )
            if exp_at.tzinfo is None:
                exp_at = exp_at.replace(tzinfo=dt.timezone.utc)

            sess_kw = dict(
                name=session,
                token=token,
                url=url,
                endpoint=assigned_ep,
                token_expires_at=exp_at,
                variant=variant_enum.GPU.value,
                accelerator=target_acc.value,
                machine_shape=shape_enum.HIGH_RAM.name if shape == shape_enum.HIGH_RAM else shape_enum.STANDARD.name,
            )
            if assigned_rt_name:
                try:
                    sess_state = session_state_cls(runtime_name=assigned_rt_name, **sess_kw)
                except TypeError:
                    sess_state = session_state_cls(**sess_kw)
            else:
                sess_state = session_state_cls(**sess_kw)
            state_obj.store.add(sess_state)

            # Live nvidia-smi verification (structured verdict; NEVER regex-parse error text!)
            vram_info = gpu
            if verify_vram_fn is not None:
                vram_status, vram_info = _parse_vram_result(verify_vram_fn(session))
                if vram_status == 'downgrade':
                    log('allocator: confirmed VRAM downgrade (%s), unassigning %s immediately' % (vram_info, assigned_ep))
                    _safe_unassign(state_obj.client, {assigned_ep}, log, runtime_names={assigned_ep: assigned_rt_name})
                    try:
                        state_obj.store.remove(session)
                    except Exception:
                        pass
                    nbh = rotate_nbh(nbh_file, session) if nbh_file else uuid.uuid4()
                    delay = jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile, now_ts=clock_fn())
                    err_obj = AllocationError('GPU hardware verification failed (downgrade): %s' % vram_info, code=10)
                    if _past_deadline(delay):
                        raise err_obj
                    last_timeout_err = err_obj
                    _sleep(delay)
                    continue
                if vram_status != 'ok':
                    log('allocator: hardware check inconclusive (%s), preserving cloud %s (%s) without unassigning' % (vram_info, gpu, assigned_ep))
                    try:
                        state_obj.store.remove(session)
                    except Exception:
                        pass
                    raise AllocationError(
                        'G4 显存验真超时/通信异常（已保留云端 G4 %s 未释放，请在顶部横幅一键接管）：%s' % (assigned_ep, vram_info),
                        code=10,
                    )

            log('allocator: %s ready (%s, endpoint=%s%s)' % (
                gpu, vram_info, assigned_ep, (', runtime=%s' % assigned_rt_name) if assigned_rt_name else ''
            ))
            return {
                'ok': True,
                'adopted': False,
                'endpoint': assigned_ep,
                'runtime_name': assigned_rt_name,
                'balance': balance,
                'vram_info': vram_info,
                'attempts': attempt,
                'nbh_history': nbh_history,
            }
    except KeyboardInterrupt:
        _inspect_after_cancel()
        raise AllocationError('allocation interrupted', code=130)


def allocate_via_cli_fallback(
    session,
    colab_runner,
    gpu='G4',
    queue_timeout_s=1800.0,
    no_wait=False,
    cancel_event=None,
    sleep_fn=time.sleep,
    clock_fn=time.time,
    log_fn=None,
    status_fn=None,
    max_attempts_override=None,
    backoff_profile='standard',
):
    """Fallback queue allocator driving `colab new -s NAME --gpu G4` (used when LLM_COLAB is mocked)."""
    log = log_fn or (lambda msg: None)
    on_status = status_fn or (lambda msg: None)
    start_t = clock_fn()
    deadline = start_t + (0.0 if no_wait else max(0.0, float(queue_timeout_s)))
    attempt = 0
    last_out = ''
    while True:
        if cancel_event is not None and cancel_event.is_set():
            raise AllocationError('allocation cancelled', code=130)
        if attempt > 0 and (no_wait or clock_fn() >= deadline):
            raise AllocationError(
                'no %s GPU from Colab (none free, or plan has no compute units for it): %s' % (gpu, last_out[-200:]),
                code=5,
            )
        attempt += 1
        on_status('allocating %s GPU (attempt #%d)' % (gpu, attempt))
        rc, out = colab_runner(['new', '-s', session, '--gpu', gpu], 300)
        last_out = (out or '').strip()
        if rc == 0 and 'READY' in last_out:
            return {'ok': True, 'adopted': False, 'attempts': attempt, 'output': last_out}
        log('allocation attempt %d failed: %s' % (attempt, last_out[-300:]))
        if '400' in last_out or 'entitlement' in last_out.lower():
            raise AllocationError('no entitlement for %s: %s' % (gpu, last_out[-200:]), code=6)
        delay = jitter_delay(attempt, backoff_profile=backoff_profile, now_ts=clock_fn())
        if no_wait or (max_attempts_override is not None and attempt >= max_attempts_override) or (clock_fn() + delay) >= deadline:
            raise AllocationError(
                'no %s GPU from Colab (none free, or plan has no compute units for it): %s' % (gpu, last_out[-200:]),
                code=5,
            )
        on_status('%s temporarily unavailable, retrying in %.0fs' % (gpu, delay))
        sleep_fn(delay)


def run_allocator_subprocess(
    colab_py,
    session,
    gpu='G4',
    min_balance=5.0,
    queue_timeout_s=1800.0,
    no_wait=False,
    colab_exe=None,
    cancel_event=None,
    log_fn=None,
    status_fn=None,
    backoff_profile='standard',
    nbh_file=None,
):
    """Run grab_with_client inside google-colab-cli's Python interpreter with live streamed logs & cancel support."""
    log = log_fn or (lambda msg: None)
    on_status = status_fn or (lambda msg: None)
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_code = (
        'import json, os, subprocess, sys, time\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj\n'
        'from core.allocator import grab_with_client, AllocationError\n'
        'from core.colab_public_api import wrap_state_for_public_api\n'
        'colab_bin = %r\n'
        'def _emit(tag, msg):\n'
        '    print(tag + str(msg), flush=True)\n'
        'try:\n'
        '    _, _using_pub = wrap_state_for_public_api(state_obj, require_public_api=True, log_fn=lambda m: _emit("ALLOC_LOG=", m))\n'
        '    if _using_pub:\n'
        '        _emit("ALLOC_LOG=", "allocator: using Colab Public API (colaboratory.googleapis.com LRO, quota_project=" + str(getattr(state_obj.client, "quota_project", "")) + ")")\n'
        'except RuntimeError as _pub_err:\n'
        '    print("ALLOC_ERR=" + json.dumps({"message": str(_pub_err), "code": 6, "safe_to_clear_nbh": True}, ensure_ascii=False), flush=True)\n'
        '    sys.exit(6)\n'
        'def verify_vram(sess):\n'
        '    code = "import json, subprocess\\nr=subprocess.run([\'nvidia-smi\',\'--query-gpu=name,memory.total\',\'--format=csv,noheader,nounits\'],capture_output=True,text=True)\\nif r.returncode==0:\\n    for ln in r.stdout.splitlines():\\n        if \',\' in ln:\\n            p=[x.strip() for x in ln.split(\',\')]\\n            try:\\n                mib=int(float(p[-1]))\\n                print(\'VRAM_JSON=\' + json.dumps({\'name\': p[0], \'mib\': mib}))\\n                break\\n            except ValueError: pass\\nelse:\\n    print(r.stderr.strip() or r.stdout.strip())"\n'
        '    last_err = "nvidia-smi no output"\n'
        '    for _try in range(2):\n'
        '        try:\n'
        '            p = subprocess.run([colab_bin, "--auth", "oauth2", "exec", "--timeout", "45", "-s", sess], input=code, text=True, capture_output=True, timeout=75, creationflags=(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0))\n'
        '        except subprocess.TimeoutExpired:\n'
        '            last_err = "colab exec timeout"\n'
        '            if _try == 0: time.sleep(4)\n'
        '            continue\n'
        '        txt = (p.stdout or "") + (p.stderr or "")\n'
        '        if p.returncode == 0:\n'
        '            for ln in txt.splitlines():\n'
        '                if ln.startswith("VRAM_JSON="):\n'
        '                    try:\n'
        '                        obj = json.loads(ln[10:])\n'
        '                        mib = int(obj["mib"])\n'
        '                        info = f"{obj.get(\'name\', \'GPU\')} ({mib} MiB)"\n'
        '                        return {"status": ("ok" if mib >= 85000 else "downgrade"), "info": info, "mib": mib}\n'
        '                    except Exception: pass\n'
        '        last_err = (txt.strip() or f"exec rc={p.returncode}")[:200]\n'
        '        if _try == 0: time.sleep(4)\n'
        '    return {"status": "inconclusive", "info": last_err}\n'
        'try:\n'
        '    _bl = [a.endpoint for a in state_obj.client.list_assignments()]\n'
        '    print("ALLOC_BASELINE=" + json.dumps(_bl), flush=True)\n'
        'except Exception:\n'
        '    pass\n'
        'try:\n'
        '    res = grab_with_client(session=%r, state_obj=state_obj, gpu=%r, min_balance=%r, queue_timeout_s=%r, no_wait=%r, verify_vram_fn=verify_vram, backoff_profile=%r, nbh_file=%r, log_fn=lambda m: _emit("ALLOC_LOG=", m), status_fn=lambda m: _emit("ALLOC_STATUS=", m))\n'
        '    print("ALLOC_JSON=" + json.dumps(res), flush=True)\n'
        'except AllocationError as e:\n'
        '    print("ALLOC_ERR=" + json.dumps({"message": str(e), "code": e.code, "safe_to_clear_nbh": bool(getattr(e, "safe_to_clear_nbh", False))}), flush=True)\n'
        '    sys.exit(e.code)\n'
        'except Exception as e:\n'
        '    import traceback; traceback.print_exc()\n'
        '    print("ALLOC_ERR=" + json.dumps({"message": repr(e), "code": 1}), flush=True)\n'
        '    sys.exit(1)\n'
    ) % (repo_root, colab_exe or shutil.which('colab') or 'colab', session, gpu, float(min_balance), float(queue_timeout_s), bool(no_wait), str(backoff_profile or 'standard'), nbh_file)
    sub_env = dict(
        os.environ,
        COLAB_CLI_ASSIGN_RETRIES='0',
        COLAB_CLI_REQUEST_TIMEOUT='90',
        PYTHONUTF8='1',
        PYTHONIOENCODING='utf-8',
    )
    proc = subprocess.Popen(
        [colab_py, '-u', '-c', helper_code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding='utf-8',
        errors='replace',
        env=sub_env,
        creationflags=_win_no_window_flags(),
    )
    import threading
    lines = []
    result_box = {'baseline': None}

    def _reader():
        try:
            for raw in proc.stdout:
                line = raw.rstrip('\r\n')
                if line.startswith('ALLOC_LOG='):
                    log(line[10:])
                elif line.startswith('ALLOC_STATUS='):
                    on_status(line[13:])
                elif line.startswith('ALLOC_BASELINE='):
                    try:
                        result_box['baseline'] = json.loads(line[15:])
                    except ValueError:
                        pass
                elif line.startswith('ALLOC_JSON='):
                    result_box['ok'] = json.loads(line[11:])
                elif line.startswith('ALLOC_ERR='):
                    result_box['err'] = json.loads(line[10:])
                else:
                    lines.append(line)
        except Exception:
            pass

    rt = threading.Thread(target=_reader, daemon=True)
    rt.start()
    deadline = time.time() + max(120, int(queue_timeout_s) + 120)
    cancelled = False
    while proc.poll() is None:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            proc.terminate()
            break
        if time.time() >= deadline:
            proc.kill()
            break
        time.sleep(0.25)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    rt.join(timeout=5)
    if proc.stdout:
        proc.stdout.close()
    if cancelled:
        # Read-only post-cancel inspection: NEVER call client.unassign() on cancel so
        # pre-existing or newly web-grabbed cloud G4s can NEVER be destroyed.
        had_baseline = result_box.get('baseline') is not None
        known_baseline = list(result_box.get('baseline') or [])
        inspect_code = (
            'import json, sys\n'
            'sys.path.insert(0, %r)\n'
            'from colab_cli.common import state as state_obj\n'
            'from core.allocator import _acc_value\n'
            'from core.colab_public_api import wrap_state_for_public_api\n'
            'had_baseline = %r\n'
            'baseline = set(%r)\n'
            'try:\n'
            '    wrap_state_for_public_api(state_obj, require_public_api=False)\n'
            '    cur = list(state_obj.client.list_assignments())\n'
            '    found = [{"endpoint": getattr(a, "endpoint", ""), "accelerator": _acc_value(a)} for a in cur]\n'
            '    print("CANCEL_CLOUD=" + json.dumps(found), flush=True)\n'
            '    new_eps = [x for x in found if (not had_baseline) or (x["endpoint"] not in baseline)]\n'
            '    try:\n'
            '        state_obj.store.remove(%r)\n'
            '    except Exception:\n'
            '        pass\n'
            '    if not new_eps:\n'
            '        print("INSPECT_CLEAN=1", flush=True)\n'
            '    else:\n'
            '        print("INSPECT_PRESERVED=" + json.dumps(new_eps), flush=True)\n'
            'except Exception:\n'
            '    pass\n'
        ) % (repo_root, had_baseline, known_baseline, session)
        safe_clear = False
        try:
            sp = subprocess.run([colab_py, '-u', '-c', inspect_code], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, env=sub_env, creationflags=_win_no_window_flags())
            inspect_out = (sp.stdout or b'').decode('utf-8', 'replace') if isinstance(sp.stdout, bytes) else str(sp.stdout or '')
            safe_clear = ('INSPECT_CLEAN=1' in inspect_out)
            for ln in inspect_out.splitlines():
                if ln.startswith('INSPECT_PRESERVED='):
                    log('allocator: cancel preserved cloud instances (not unassigned): %s' % ln[18:][:160])
        except Exception:
            safe_clear = False
        raise AllocationError('allocation cancelled', code=130, safe_to_clear_nbh=safe_clear)
    if 'ok' in result_box:
        return result_box['ok']
    if 'err' in result_box:
        err = result_box['err']
        raise AllocationError(
            err.get('message', 'allocation failed'),
            code=err.get('code', 1),
            safe_to_clear_nbh=bool(err.get('safe_to_clear_nbh', False)),
        )
    raise AllocationError('allocator exited (%s): %s' % (proc.returncode, '\n'.join(lines)[-400:]), code=proc.returncode or 1)


def adopt_external_assignment(
    session,
    state_obj,
    endpoint='',
    gpu='G4',
    verify_vram_fn=None,
    nbh_file=None,
    log_fn=None,
    session_state_cls=None,
):
    """Bind an existing unmanaged cloud G4 assignment (e.g. from Colab Web UI) to local CLI `session`.

    NEVER unassigns the user's cloud runtime on failure; only adds/removes the local SessionStore alias.
    """
    log = log_fn or (lambda msg: None)
    gpu = str(gpu or 'G4').upper()
    endpoint = str(endpoint or '').strip()

    if session_state_cls is None:
        from colab_cli.state import SessionState as _SessState
        session_state_cls = _SessState

    local_sessions, assignments = state_obj.sync_sessions()
    if not assignments:
        raise AllocationError('云端未检测到活跃的 Colab 实例（可能已释放）', code=11)

    target = None
    if endpoint:
        for a in assignments:
            a_ep = getattr(a, 'endpoint', '')
            a_name = getattr(a, 'name', '') or ''
            if a_ep == endpoint or a_name == endpoint or a_name == ('runtimes/' + endpoint):
                target = a
                break
        if target is None:
            raise AllocationError('未在云端找到指定实例 %s（可能已释放）' % endpoint, code=11)
    else:
        bound_eps = {getattr(s, 'endpoint', '') for n, s in local_sessions.items() if n != session}
        for a in assignments:
            if _acc_value(a) == gpu and getattr(a, 'endpoint', '') not in bound_eps:
                target = a
                break
        if target is None:
            for a in assignments:
                if _acc_value(a) == gpu:
                    target = a
                    break
        if target is None:
            raise AllocationError('云端未检测到可接管的活跃 %s 实例' % gpu, code=11)

    actual_acc = _acc_value(target)
    if actual_acc != gpu:
        raise AllocationError('只能接管 %s 显卡实例，当前所选实例为 %s' % (gpu, actual_acc or 'UNKNOWN'), code=3)

    rpi = getattr(target, 'runtime_proxy_info', None)
    token = rpi.token if rpi is not None else getattr(target, 'runtime_proxy_token', '')
    url = rpi.url if rpi is not None else getattr(target, 'url', '')
    if rpi is not None and hasattr(rpi, 'expires_at'):
        exp_at = rpi.expires_at()
    else:
        exp_at = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)
    if getattr(exp_at, 'tzinfo', None) is None:
        exp_at = exp_at.replace(tzinfo=dt.timezone.utc)

    raw_var = getattr(target, 'variant', None)
    variant_str = getattr(raw_var, 'name', None) or (raw_var.value if hasattr(raw_var, 'value') else str(raw_var or 'GPU'))
    if str(variant_str).isdigit():
        variant_str = 'GPU'
    raw_shape = getattr(target, 'machine_shape', None)
    shape_str = getattr(raw_shape, 'name', None) or str(raw_shape or 'STANDARD')
    if str(shape_str).upper() not in ('STANDARD', 'HIGH_RAM'):
        shape_str = 'HIGH_RAM' if str(shape_str) == '1' else 'STANDARD'

    sess_state = session_state_cls(
        name=session,
        token=token,
        url=url,
        endpoint=target.endpoint,
        token_expires_at=exp_at,
        variant=str(variant_str).upper(),
        accelerator=actual_acc,
        machine_shape=str(shape_str).upper(),
    )
    state_obj.store.add(sess_state)

    vram_info = actual_acc
    if verify_vram_fn is not None:
        vstatus, vram_info = _parse_vram_result(verify_vram_fn(session))
        if vstatus != 'ok':
            try:
                state_obj.store.remove(session)
            except Exception:
                pass
            raise AllocationError('接管实例显存验真失败（未释放你的云端实例）：%s' % vram_info, code=10)

    clear_persisted_nbh(nbh_file)
    rt_name = str(getattr(target, 'name', '') or '')
    log('allocator: adopted external %s assignment %s (%s) as session [%s]' % (gpu, target.endpoint, vram_info, session))
    return {
        'ok': True,
        'adopted': True,
        'adopted_external': True,
        'endpoint': target.endpoint,
        'runtime_name': rt_name,
        'accelerator': actual_acc,
        'machine_shape': str(shape_str).upper(),
        'vram_info': vram_info,
    }


def run_adopt_subprocess(
    colab_py,
    session,
    endpoint='',
    gpu='G4',
    colab_exe=None,
    nbh_file=None,
    log_fn=None,
):
    """Run adopt_external_assignment inside google-colab-cli's Python interpreter."""
    log = log_fn or (lambda msg: None)
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_code = (
        'import json, os, subprocess, sys, time\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj\n'
        'from core.allocator import adopt_external_assignment, AllocationError\n'
        'from core.colab_public_api import wrap_state_for_public_api\n'
        'wrap_state_for_public_api(state_obj, require_public_api=False)\n'
        'colab_bin = %r\n'
        'def _emit(tag, msg):\n'
        '    print(tag + str(msg), flush=True)\n'
        'def verify_vram(sess):\n'
        '    code = "import json, subprocess\\nr=subprocess.run([\'nvidia-smi\',\'--query-gpu=name,memory.total\',\'--format=csv,noheader,nounits\'],capture_output=True,text=True)\\nif r.returncode==0:\\n    for ln in r.stdout.splitlines():\\n        if \',\' in ln:\\n            p=[x.strip() for x in ln.split(\',\')]\\n            try:\\n                mib=int(float(p[-1]))\\n                print(\'VRAM_JSON=\' + json.dumps({\'name\': p[0], \'mib\': mib}))\\n                break\\n            except ValueError: pass\\nelse:\\n    print(r.stderr.strip() or r.stdout.strip())"\n'
        '    last_err = "nvidia-smi no output"\n'
        '    for _try in range(2):\n'
        '        try:\n'
        '            p = subprocess.run([colab_bin, "--auth", "oauth2", "exec", "--timeout", "45", "-s", sess], input=code, text=True, capture_output=True, timeout=75, creationflags=(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0))\n'
        '        except subprocess.TimeoutExpired:\n'
        '            last_err = "colab exec timeout"\n'
        '            if _try == 0: time.sleep(4)\n'
        '            continue\n'
        '        txt = (p.stdout or "") + (p.stderr or "")\n'
        '        if p.returncode == 0:\n'
        '            for ln in txt.splitlines():\n'
        '                if ln.startswith("VRAM_JSON="):\n'
        '                    try:\n'
        '                        obj = json.loads(ln[10:])\n'
        '                        mib = int(obj["mib"])\n'
        '                        info = f"{obj.get(\'name\', \'GPU\')} ({mib} MiB)"\n'
        '                        return {"status": ("ok" if mib >= 85000 else "downgrade"), "info": info, "mib": mib}\n'
        '                    except Exception: pass\n'
        '        last_err = (txt.strip() or f"exec rc={p.returncode}")[:200]\n'
        '        if _try == 0: time.sleep(4)\n'
        '    return {"status": "inconclusive", "info": last_err}\n'
        'try:\n'
        '    res = adopt_external_assignment(session=%r, state_obj=state_obj, endpoint=%r, gpu=%r, verify_vram_fn=verify_vram, nbh_file=%r, log_fn=lambda m: _emit("ADOPT_LOG=", m))\n'
        '    print("ADOPT_JSON=" + json.dumps(res, ensure_ascii=False), flush=True)\n'
        'except AllocationError as e:\n'
        '    print("ADOPT_ERR=" + json.dumps({"message": str(e), "code": e.code}, ensure_ascii=False), flush=True)\n'
        '    sys.exit(e.code)\n'
        'except Exception as e:\n'
        '    print("ADOPT_ERR=" + json.dumps({"message": repr(e), "code": 1}, ensure_ascii=False), flush=True)\n'
        '    sys.exit(1)\n'
    ) % (repo_root, colab_exe or shutil.which('colab') or 'colab', session, str(endpoint or ''), str(gpu or 'G4'), nbh_file)
    sub_env = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
    proc = subprocess.run(
        [colab_py, '-u', '-c', helper_code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding='utf-8',
        errors='replace',
        timeout=90,
        env=sub_env,
        creationflags=_win_no_window_flags(),
    )
    out_ok = None
    out_err = None
    for raw in (proc.stdout or '').splitlines():
        line = raw.strip()
        if line.startswith('ADOPT_LOG='):
            log(line[10:])
        elif line.startswith('ADOPT_JSON='):
            try:
                out_ok = json.loads(line[11:])
            except ValueError:
                pass
        elif line.startswith('ADOPT_ERR='):
            try:
                out_err = json.loads(line[10:])
            except ValueError:
                pass
    if out_ok is not None:
        return out_ok
    if out_err is not None:
        raise AllocationError(out_err.get('message', 'adopt failed'), code=out_err.get('code', 1))
    raise AllocationError('adopt subprocess failed (%s): %s' % (proc.returncode, (proc.stdout or '')[-300:]), code=proc.returncode or 1)


def run_list_runtimes_subprocess(colab_py, session_name='llm', timeout=30):
    """List active cloud runtimes via Public API first (fallback legacy), refreshing local proxy token.

    Returns dict:
      {'ok': bool, 'via_public_api': bool, 'session_alive': bool, 'matched_endpoint': str,
       'matched_runtime_name': str, 'orphans': list[dict], 'assignments': list[dict], 'error': str}
    """
    if not colab_py:
        return {'ok': False, 'error': 'colab python not found'}
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_code = (
        'import json, sys\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj, _apply_proxy_info\n'
        'from core.allocator import _acc_value\n'
        'from core.colab_public_api import wrap_state_for_public_api, normalize_proxy_url\n'
        'sess_name = %r\n'
        'try:\n'
        '    _, via_pub = wrap_state_for_public_api(state_obj, require_public_api=False)\n'
        '    local_s = state_obj.store.list()\n'
        '    assignments = list(state_obj.client.list_assignments())\n'
        '    by_ep = {getattr(s, "endpoint", ""): (n, s) for n, s in local_s.items() if getattr(s, "endpoint", "")}\n'
        '    by_url = {normalize_proxy_url(getattr(s, "url", "")): (n, s) for n, s in local_s.items() if normalize_proxy_url(getattr(s, "url", ""))}\n'
        '    out_items = []\n'
        '    orphans = []\n'
        '    matched_ep = ""\n'
        '    matched_rt = ""\n'
        '    sess_alive = False\n'
        '    for a in assignments:\n'
        '        ep = str(getattr(a, "endpoint", "") or "")\n'
        '        rt_name = str(getattr(a, "name", "") or "")\n'
        '        acc = _acc_value(a)\n'
        '        raw_v = getattr(a, "variant", None)\n'
        '        var_s = str(getattr(raw_v, "name", raw_v) or "GPU").upper()\n'
        '        raw_sh = getattr(a, "machine_shape", None)\n'
        '        sh_s = str(getattr(raw_sh, "name", raw_sh) or "STANDARD")\n'
        '        rpi = getattr(a, "runtime_proxy_info", None)\n'
        '        a_url = normalize_proxy_url(getattr(rpi, "url", "") if rpi else "")\n'
        '        hit = by_ep.get(ep) or (by_url.get(a_url) if a_url else None)\n'
        '        local_name = hit[0] if hit else "?"\n'
        '        if hit and rpi is not None:\n'
        '            try:\n'
        '                _apply_proxy_info(hit[1], rpi)\n'
        '                if ep and (not hit[1].endpoint or ep.startswith("m-s-")):\n'
        '                    hit[1].endpoint = ep\n'
        '                state_obj.store.add(hit[1])\n'
        '            except Exception:\n'
        '                pass\n'
        '        if local_name == sess_name:\n'
        '            sess_alive = True\n'
        '            matched_ep = ep\n'
        '            matched_rt = rt_name\n'
        '        else:\n'
        '            label_ep = ep or rt_name\n'
        '            disp = f"{acc} ({label_ep})" if acc and label_ep else (label_ep or acc or local_name)\n'
        '            orphans.append({\n'
        '                "name": local_name,\n'
        '                "endpoint": ep or rt_name,\n'
        '                "runtime_name": rt_name,\n'
        '                "accelerator": acc,\n'
        '                "shape": sh_s,\n'
        '                "variant": var_s,\n'
        '                "adoptable": acc == "G4",\n'
        '                "display": disp,\n'
        '                "raw": f"[{local_name}] {label_ep} | Hardware: {acc} | Shape: {sh_s}",\n'
        '                "orphan": local_name == "?",\n'
        '            })\n'
        '        out_items.append({"name": local_name, "endpoint": ep, "runtime_name": rt_name, "accelerator": acc})\n'
        '    print("RUNTIMES_JSON=" + json.dumps({"ok": True, "via_public_api": via_pub, "session_alive": sess_alive, "matched_endpoint": matched_ep, "matched_runtime_name": matched_rt, "orphans": orphans, "assignments": out_items}, ensure_ascii=False), flush=True)\n'
        'except Exception as exc:\n'
        '    print("RUNTIMES_JSON=" + json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), flush=True)\n'
    ) % (repo_root, str(session_name or 'llm'))
    sub_env = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
    try:
        proc = subprocess.run(
            [colab_py, '-u', '-c', helper_code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=int(timeout),
            env=sub_env,
            creationflags=_win_no_window_flags(),
        )
        for raw in reversed((proc.stdout or '').splitlines()):
            if raw.startswith('RUNTIMES_JSON='):
                return json.loads(raw[14:])
    except Exception as exc:
        return {'ok': False, 'error': str(exc)}
    return {'ok': False, 'error': 'no output from list helper'}


def run_stop_session_subprocess(colab_py, session_name, runtime_name='', endpoint='', timeout=45):
    """Stop & unassign a managed Colab session via Public API first (fallback legacy) and remove local state."""
    if not colab_py:
        return False
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_code = (
        'import json, sys\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj\n'
        'from core.colab_public_api import wrap_state_for_public_api\n'
        'sname, rt_hint, ep_hint = %r, %r, %r\n'
        'try:\n'
        '    wrap_state_for_public_api(state_obj, require_public_api=False)\n'
        '    s = state_obj.store.get(sname)\n'
        '    ep = (getattr(s, "endpoint", "") if s else "") or ep_hint\n'
        '    rt = (getattr(s, "runtime_name", "") if s else "") or rt_hint\n'
        '    url = getattr(s, "url", "") if s else ""\n'
        '    if ep or rt or url:\n'
        '        try:\n'
        '            state_obj.client.unassign(ep, runtime_name=rt or None, url=url or None)\n'
        '        except TypeError:\n'
        '            if ep:\n'
        '                state_obj.client.unassign(ep)\n'
        '    try:\n'
        '        state_obj.store.remove(sname)\n'
        '    except Exception:\n'
        '        pass\n'
        '    print("STOP_OK=1", flush=True)\n'
        'except Exception as exc:\n'
        '    print("STOP_ERR=" + str(exc), flush=True)\n'
    ) % (repo_root, str(session_name or 'llm'), str(runtime_name or ''), str(endpoint or ''))
    sub_env = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
    try:
        proc = subprocess.run(
            [colab_py, '-u', '-c', helper_code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=int(timeout),
            env=sub_env,
            creationflags=_win_no_window_flags(),
        )
        return 'STOP_OK=1' in (proc.stdout or '')
    except Exception:
        return False


def run_unassign_endpoints_subprocess(colab_py, endpoints, runtime_names=None):
    """Unassign one or more cloud endpoints/runtimes cleanly via Public API first (fallback legacy)."""
    eps = [str(e).strip() for e in (endpoints or []) if str(e).strip()]
    rt_map = {str(k).strip(): str(v).strip() for k, v in (runtime_names or {}).items() if str(k).strip() and str(v).strip()}
    if (not eps and not rt_map) or not colab_py:
        return []
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_code = (
        'import json, sys\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj\n'
        'from core.colab_public_api import wrap_state_for_public_api\n'
        'wrap_state_for_public_api(state_obj, require_public_api=False)\n'
        'targets = set(%r)\n'
        'rt_map = %r\n'
        'done = []\n'
        'local_s = state_obj.store.list()\n'
        'for ep in list(targets):\n'
        '    rt = rt_map.get(ep) or ""\n'
        '    try:\n'
        '        try:\n'
        '            state_obj.client.unassign(ep, runtime_name=rt or None)\n'
        '        except TypeError:\n'
        '            state_obj.client.unassign(ep)\n'
        '        done.append(ep)\n'
        '    except Exception:\n'
        '        pass\n'
        'for name, s in list(local_s.items()):\n'
        '    if getattr(s, "endpoint", "") in targets:\n'
        '        try:\n'
        '            state_obj.store.remove(name)\n'
        '        except Exception:\n'
        '            pass\n'
        'print("UNASSIGNED=" + json.dumps(done), flush=True)\n'
    ) % (repo_root, eps, rt_map)
    sub_env = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
    try:
        proc = subprocess.run(
            [colab_py, '-u', '-c', helper_code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=45,
            env=sub_env,
            creationflags=_win_no_window_flags(),
        )
        for raw in (proc.stdout or '').splitlines():
            if raw.startswith('UNASSIGNED='):
                return json.loads(raw[11:])
    except Exception:
        pass
    return []


def run_detach_session_subprocess(colab_py, session):
    """Remove local CLI SessionStore alias WITHOUT calling client.unassign() (leaves cloud VM intact)."""
    if not colab_py or not session:
        return False
    helper_code = (
        'from colab_cli.common import state as state_obj\n'
        'try:\n'
        '    state_obj.store.remove(%r)\n'
        '    print("DETACHED=1", flush=True)\n'
        'except Exception:\n'
        '    print("DETACHED=0", flush=True)\n'
    ) % (session,)
    sub_env = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
    try:
        proc = subprocess.run(
            [colab_py, '-u', '-c', helper_code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=20,
            env=sub_env,
            creationflags=_win_no_window_flags(),
        )
        return 'DETACHED=1' in (proc.stdout or '')
    except Exception:
        return False
