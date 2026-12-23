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
import shutil
import subprocess
import sys
import time
import uuid

CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)


def _win_no_window_flags():
    return CREATE_NO_WINDOW if os.name == 'nt' else 0


class AllocationError(Exception):
    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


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


def _safe_unassign(client, endpoints, log_fn):
    for ep in list(endpoints):
        try:
            client.unassign(ep)
            log_fn('allocator: unassigned endpoint %s' % ep)
        except Exception as exc:
            log_fn('allocator warn: unassign %s failed: %r' % (ep, exc))


def _write_nbh_file(nbh_file, session, u):
    parent = os.path.dirname(os.path.abspath(nbh_file))
    os.makedirs(parent, exist_ok=True)
    tmp = '%s.%d.tmp' % (nbh_file, os.getpid())
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
    fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(json.dumps({'session': session, 'nbh': str(u), 'updated_at': time.time()}).encode('utf-8'))
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, nbh_file)


def load_or_create_nbh(nbh_file, session):
    """Return persisted notebook_hash UUID for `session` so retries reuse one stable request ID."""
    if nbh_file and os.path.isfile(nbh_file):
        try:
            with open(nbh_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get('session') == session and data.get('nbh'):
                return uuid.UUID(str(data['nbh']))
        except (OSError, ValueError, TypeError):
            pass
    u = uuid.uuid4()
    if nbh_file:
        try:
            _write_nbh_file(nbh_file, session, u)
        except OSError:
            pass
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


def jitter_delay(attempt, base_schedule=(20.0, 30.0, 45.0), retry_after=None, rng=random.uniform, backoff_profile='standard'):
    """Decorrelated jitter backoff obeying optional Retry-After header."""
    if backoff_profile == 'gentle':
        delay = (45.0 + rng(-10.0, 10.0)) if attempt <= 2 else (120.0 + rng(-30.0, 30.0))
        if retry_after is not None:
            try:
                ra = float(retry_after)
                if ra > 0:
                    delay = max(delay, min(300.0, ra + rng(0.0, 3.0)))
            except (TypeError, ValueError):
                pass
        return max(30.0, delay)
    if retry_after is not None:
        try:
            ra = float(retry_after)
            if ra > 0:
                return max(5.0, min(180.0, ra + rng(0.0, 3.0)))
        except (TypeError, ValueError):
            pass
    base = base_schedule[min(max(0, attempt - 1), len(base_schedule) - 1)]
    return max(5.0, base + rng(-4.0, 6.0))


def _extract_retry_after(exc):
    resp = getattr(exc, 'response', None)
    headers = getattr(resp, 'headers', None) if resp is not None else None
    if not headers:
        return None
    return headers.get('Retry-After') or headers.get('retry-after')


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
    nbh = load_or_create_nbh(nbh_file, session) if nbh_file else uuid.uuid4()
    nbh_history = []
    recovered_ep = None

    def _cancelled():
        return cancel_event is not None and cancel_event.is_set()

    def _sweep_leaked():
        try:
            cur_eps = {a.endpoint for a in state_obj.client.list_assignments()}
            leaked = cur_eps - baseline_endpoints
            if recovered_ep:
                leaked.add(recovered_ep)
            if leaked:
                _safe_unassign(state_obj.client, leaked, log)
        except Exception as exc:
            log('allocator warn: leak sweep failed: %r' % exc)

    try:
        while True:
            if _cancelled():
                _sweep_leaked()
                raise AllocationError('allocation cancelled', code=130)
            attempt += 1
            if attempt >= 2:
                try:
                    ls2, ca2 = state_obj.sync_sessions()
                    if session in ls2:
                        ex2 = ls2[session]
                        live2 = {x.endpoint: x for x in ca2}.get(getattr(ex2, 'endpoint', ''))
                        if _acc_value(live2 or ex2) == gpu:
                            log('allocator: pre-retry check adopted live %s session [%s]' % (gpu, session))
                            return {
                                'ok': True,
                                'adopted': True,
                                'endpoint': getattr(ex2, 'endpoint', ''),
                                'balance': balance,
                                'vram_info': gpu,
                                'attempts': attempt - 1,
                                'nbh_history': nbh_history,
                            }
                    for a in ca2:
                        if _acc_value(a) == gpu:
                            raise AllocationError(
                                'account already has an active %s instance (%s); skipping duplicate assign' % (gpu, getattr(a, 'endpoint', '?')),
                                code=4,
                            )
                except AllocationError:
                    raise
                except Exception as exc:
                    log('allocator warn: pre-retry sync skipped (%r)' % exc)
            nbh_history.append(str(nbh))
            res = None
            on_status('requesting %s (attempt #%d, waited %ds)' % (gpu, attempt, int(clock_fn() - start_t)))
            try:
                res = state_obj.client.assign(
                    nbh,
                    variant=variant_enum.GPU,
                    accelerator=target_acc,
                    shape=shape,
                )
            except exc_too_many:
                cur_list = state_obj.client.list_assignments()
                new_eps = [a for a in cur_list if a.endpoint not in baseline_endpoints]
                if new_eps:
                    picked = new_eps[0]
                    if _acc_value(picked) == gpu:
                        res = picked
                        recovered_ep = picked.endpoint
                        log('allocator: recovered %s endpoint %s after 412 race' % (gpu, picked.endpoint))
                    else:
                        log('allocator: 412 race returned %s, unassigning immediately' % _acc_value(picked))
                        _safe_unassign(state_obj.client, {picked.endpoint}, log)
                        nbh = rotate_nbh(nbh_file, session) if nbh_file else uuid.uuid4()
                else:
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
                    if no_wait or clock_fn() >= deadline:
                        raise AllocationError('no %s free (HTTP 412 stockout) after %ds' % (gpu, int(clock_fn() - start_t)), code=5)
                    delay = jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile)
                    on_status('%s temporarily out of stock, keeping id %s, retrying in %.0fs (attempt #%d)' % (gpu, nbh.hex[:8], delay, attempt))
                    log('allocator: %s 412 stockout, preserving nbh=%s, retry in %.0fs' % (gpu, nbh.hex[:8], delay))
                    sleep_fn(delay)
                    continue
            except exc_request as exc:
                code = status_code_fn(exc) if status_code_fn else getattr(exc, 'status_code', None)
                if code == 400:
                    raise AllocationError('no entitlement or quota for %s (HTTP 400)' % gpu, code=6)
                if code in (429, 500, 502, 503, 504):
                    if no_wait or clock_fn() >= deadline:
                        raise AllocationError('Colab returned HTTP %s until timeout' % code, code=7)
                    # KEEP identical nbh across uncertain 429/5xx to prevent zombie double allocation!
                    delay = jitter_delay(attempt, retry_after=_extract_retry_after(exc), rng=rng, backoff_profile=backoff_profile)
                    on_status('Colab HTTP %s, keeping request id %s, retry in %.0fs' % (code, nbh.hex[:8], delay))
                    log('allocator: HTTP %s, preserving nbh=%s, retry in %.0fs' % (code, nbh.hex[:8], delay))
                    sleep_fn(delay)
                    continue
                raise
            except (exc_timeout, exc_conn) as exc:
                if no_wait or clock_fn() >= deadline:
                    raise AllocationError('allocation network error after timeout: %s' % exc, code=8)
                # KEEP identical nbh across timeout/drop so server can return silently created VM!
                delay = jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile)
                on_status('network timeout, keeping request id %s, retry in %.0fs' % (nbh.hex[:8], delay))
                log('allocator: timeout (%r), preserving nbh=%s, retry in %.0fs' % (exc, nbh.hex[:8], delay))
                sleep_fn(delay)
                continue

            if res is None:
                continue

            assigned_ep = res.endpoint
            assigned_acc = _acc_value(res)
            if not assigned_acc:
                try:
                    for a in state_obj.client.list_assignments():
                        if a.endpoint == assigned_ep:
                            assigned_acc = _acc_value(a)
                            break
                except Exception:
                    pass

            if assigned_acc and assigned_acc != gpu:
                log('allocator: downgrade detected (%s != %s), unassigning %s immediately' % (assigned_acc, gpu, assigned_ep))
                _safe_unassign(state_obj.client, {assigned_ep}, log)
                nbh = rotate_nbh(nbh_file, session) if nbh_file else uuid.uuid4()
                if no_wait or clock_fn() >= deadline:
                    raise AllocationError('received downgraded GPU %s instead of %s' % (assigned_acc, gpu), code=9)
                sleep_fn(jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile))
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

            sess_state = session_state_cls(
                name=session,
                token=token,
                url=url,
                endpoint=assigned_ep,
                token_expires_at=exp_at,
                variant=variant_enum.GPU.value,
                accelerator=target_acc.value,
                machine_shape=shape_enum.HIGH_RAM.name if shape == shape_enum.HIGH_RAM else shape_enum.STANDARD.name,
            )
            state_obj.store.add(sess_state)

            # Live nvidia-smi verification (2-second downgrade / fault catch)
            vram_info = gpu
            if verify_vram_fn is not None:
                ok_hw, vram_info = verify_vram_fn(session)
                if not ok_hw:
                    log('allocator: hardware check failed (%s), unassigning %s' % (vram_info, assigned_ep))
                    _safe_unassign(state_obj.client, {assigned_ep}, log)
                    try:
                        state_obj.store.remove(session)
                    except Exception:
                        pass
                    nbh = rotate_nbh(nbh_file, session) if nbh_file else uuid.uuid4()
                    if no_wait or clock_fn() >= deadline:
                        raise AllocationError('GPU hardware verification failed: %s' % vram_info, code=10)
                    sleep_fn(jitter_delay(attempt, rng=rng, backoff_profile=backoff_profile))
                    continue

            log('allocator: %s ready (%s, endpoint=%s)' % (gpu, vram_info, assigned_ep))
            return {
                'ok': True,
                'adopted': False,
                'endpoint': assigned_ep,
                'balance': balance,
                'vram_info': vram_info,
                'attempts': attempt,
                'nbh_history': nbh_history,
            }
    except KeyboardInterrupt:
        _sweep_leaked()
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
        attempt += 1
        on_status('allocating %s GPU (attempt #%d)' % (gpu, attempt))
        rc, out = colab_runner(['new', '-s', session, '--gpu', gpu], 300)
        last_out = (out or '').strip()
        if rc == 0 and 'READY' in last_out:
            return {'ok': True, 'adopted': False, 'attempts': attempt, 'output': last_out}
        log('allocation attempt %d failed: %s' % (attempt, last_out[-300:]))
        if '400' in last_out or 'entitlement' in last_out.lower():
            raise AllocationError('no entitlement for %s: %s' % (gpu, last_out[-200:]), code=6)
        if no_wait or (max_attempts_override is not None and attempt >= max_attempts_override) or clock_fn() >= deadline:
            raise AllocationError(
                'no %s GPU from Colab (none free, or plan has no compute units for it): %s' % (gpu, last_out[-200:]),
                code=5,
            )
        delay = jitter_delay(attempt, backoff_profile=backoff_profile)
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
        'import json, os, subprocess, sys\n'
        'sys.path.insert(0, %r)\n'
        'from colab_cli.common import state as state_obj\n'
        'from core.allocator import grab_with_client, AllocationError\n'
        'colab_bin = %r\n'
        'def _emit(tag, msg):\n'
        '    print(tag + str(msg), flush=True)\n'
        'def verify_vram(sess):\n'
        '    code = "import subprocess\\nr=subprocess.run([\'nvidia-smi\',\'--query-gpu=name,memory.total\',\'--format=csv,noheader,nounits\'],capture_output=True,text=True)\\nprint(r.stdout.strip() or r.stderr.strip())"\n'
        '    p = subprocess.run([colab_bin, "--auth", "oauth2", "exec", "--timeout", "45", "-s", sess], input=code, text=True, capture_output=True, timeout=75, creationflags=(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0))\n'
        '    txt = (p.stdout or "") + (p.stderr or "")\n'
        '    if p.returncode != 0: return False, txt.strip()[:200]\n'
        '    for ln in txt.splitlines():\n'
        '        if "," in ln:\n'
        '            parts = [x.strip() for x in ln.split(",")]\n'
        '            try:\n'
        '                mib = int(float(parts[-1]))\n'
        '                return (mib >= 85000, f"{parts[0]} ({mib} MiB)")\n'
        '            except ValueError: pass\n'
        '    return False, txt.strip()[:200]\n'
        'try:\n'
        '    _bl = [a.endpoint for a in state_obj.client.list_assignments()]\n'
        '    print("ALLOC_BASELINE=" + json.dumps(_bl), flush=True)\n'
        'except Exception:\n'
        '    print("ALLOC_BASELINE=[]", flush=True)\n'
        'try:\n'
        '    res = grab_with_client(session=%r, state_obj=state_obj, gpu=%r, min_balance=%r, queue_timeout_s=%r, no_wait=%r, verify_vram_fn=verify_vram, backoff_profile=%r, nbh_file=%r, log_fn=lambda m: _emit("ALLOC_LOG=", m), status_fn=lambda m: _emit("ALLOC_STATUS=", m))\n'
        '    print("ALLOC_JSON=" + json.dumps(res), flush=True)\n'
        'except AllocationError as e:\n'
        '    print("ALLOC_ERR=" + json.dumps({"message": str(e), "code": e.code}), flush=True)\n'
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
    result_box = {'baseline': []}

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
        sweep_code = (
            'import json, sys\n'
            'sys.path.insert(0, %r)\n'
            'from colab_cli.common import state as state_obj\n'
            'baseline = set(%r)\n'
            'try:\n'
            '    for a in state_obj.client.list_assignments():\n'
            '        if a.endpoint not in baseline:\n'
            '            try:\n'
            '                state_obj.client.unassign(a.endpoint)\n'
            '                print("SWEPT=" + a.endpoint, flush=True)\n'
            '            except Exception:\n'
            '                pass\n'
            '    try:\n'
            '        state_obj.store.remove(%r)\n'
            '    except Exception:\n'
            '        pass\n'
            'except Exception:\n'
            '    pass\n'
        ) % (repo_root, list(result_box.get('baseline') or []), session)
        try:
            subprocess.run([colab_py, '-u', '-c', sweep_code], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, env=sub_env, creationflags=_win_no_window_flags())
        except Exception:
            pass
        raise AllocationError('allocation cancelled', code=130)
    if 'ok' in result_box:
        return result_box['ok']
    if 'err' in result_box:
        err = result_box['err']
        raise AllocationError(err.get('message', 'allocation failed'), code=err.get('code', 1))
    raise AllocationError('allocator exited (%s): %s' % (proc.returncode, '\n'.join(lines)[-400:]), code=proc.returncode or 1)
